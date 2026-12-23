import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'package:nop/nop.dart' as nop;
import 'package:socks5_proxy/socks.dart';
import 'package:tg_api/account.dart';
import 'package:tg_api/api.dart';
import 'package:tg_api/auth.dart';
import 'package:tg_api/help.dart';

import '../auth_key.dart';
import '../decoders.dart';
import '../diffie_hellman.dart';
import '../encoders.dart';
import '../frame.dart';
import '../obfuscation.dart';
import '../tg_task_mixin.dart';
import 'auth_key_data.dart';

Future<AuthorizationKey> getTgAuthKey(
  Stream<Uint8List> receiver,
  Sink<List<int>> sender,
  Obfuscation obfuscation,
  int dcId,
) {
  return AuthKeyClient(sender, receiver, obfuscation).exchangeAndClosed(dcId);
}

/// One MTProto connection: socket, key exchange, framing, encryption and ping.
///
/// Everything here is protocol state only — no application objects, no task
/// registry. Bytes are consumed in the order they leave the socket, so a frame
/// that arrives while the key exchange is still running is buffered instead of
/// dropped.
final class TgWire {
  TgWire({
    required this.dcOption,
    required this.authData,
    required this.apiId,
    required this.appVersion,
    required this.langCode,
    required this.proxySettings,
    required this.createTask,
    required this.onFrame,
    required this.onError,
    required this.onStart,
    required this.onConnected,
    required this.onDone,
    required this.onTimeout,
  });

  final DcOption dcOption;
  final AuthKeyData authData;
  final int apiId;
  final String appVersion;
  final String? langCode;
  final ProxySettings? proxySettings;

  /// Creates a task for requests the connection issues itself (ping).
  final MtTask Function(TlMethod method) createTask;

  final void Function(Frame frame) onFrame;
  final void Function(Object error, StackTrace stack) onError;
  final void Function() onStart;
  final void Function() onConnected;
  final void Function() onDone;
  final void Function() onTimeout;

  static final _random = Random();

  /// A session id is an int64 that stays positive for the uint64 writer.
  final _sessionId =
      (_random.nextInt(1 << 31) << 32) | _random.nextInt(1 << 32);

  final _backlog = <Uint8List>[];
  void Function(Uint8List bytes)? _sink;

  Socket? _socket;
  BaseTransformer? _transformer;
  StreamSubscription<Frame>? _frameSub;
  PingTask? _pingTask;

  var _inited = false;
  var _closed = false;

  bool get isClosed => _closed;

  Duration? _pingInterval;
  Duration? get pingInterval => _pingInterval;

  set pingInterval(Duration? v) {
    _pingInterval = v;
    _pingTask?.setPingInterval(v);
  }

  Future<void>? _connectTask;
  Future<void> connect() => _connectTask ??= _connect();

  Future<void> _connect() async {
    if (_closed) return;
    onStart();

    final socket = await dcOption.createSocket(proxySettings);
    if (_closed) {
      socket.destroy();
      return;
    }

    authData.updateObf(dcOption.id);
    final obf = authData.obfuscation;
    socket.add(obf.preamble);

    _socket = socket;
    _inited = false;
    socket.listen(
      _receive,
      onDone: _onSocketDone,
      onError: (Object e, StackTrace s) => _onSocketDone(),
    );

    final AuthorizationKey key;
    if (authData.key case var exist?) {
      key = exist;
    } else {
      final handshake = StreamController<Uint8List>();
      _sink = handshake.add;
      try {
        key = await getTgAuthKey(handshake.stream, socket, obf, dcOption.id);
      } finally {
        _sink = null;
        await handshake.close();
      }
      if (_closed) return;
    }

    _install(key);

    _pingTask?.close();
    _pingTask = PingTask(this)..setPingInterval(_pingInterval);
    onConnected();
  }

  /// Single entry of socket bytes: the key exchange and the frame decoder take
  /// turns, bytes arriving in between are kept.
  void _receive(Uint8List bytes) {
    if (_closed) return;
    _pingTask?.pingKey = null;
    final sink = _sink;
    if (sink == null) {
      _backlog.add(bytes);
      return;
    }
    sink(bytes);
  }

  void _install(AuthorizationKey key) {
    authData.updateAuthKey(key);
    _frameSub?.cancel();
    _transformer?.dispose();

    final transformer = _transformer = BaseTransformer(
      authData.obfuscation,
      key.key,
    );
    _frameSub = transformer.stream.listen(
      onFrame,
      onError: onError,
      onDone: onDone,
    );
    _sink = transformer.readFrame;

    for (final bytes in _backlog) {
      transformer.readFrame(bytes);
    }
    _backlog.clear();
  }

  void send(MtTask task) {
    final socket = _socket;
    if (socket == null) return;
    final inited = _inited;
    _inited = true;
    socket.add(
      authData.encrypt(
        wrapInLayer(task.method, inited),
        task.idSeq,
        _sessionId,
      ),
    );
  }

  void sendMsgAck(MsgsAck msg, IdSeq idSeq) {
    _socket?.add(authData.encrypt(msg, idSeq, _sessionId));
  }

  TlMethod wrapInLayer(TlMethod method, bool inited) {
    if (!inited) {
      method = InitConnectionMethod(
        apiId: apiId,
        deviceModel: Platform.localHostname,
        systemVersion: Platform.operatingSystem,
        appVersion: '${Platform.operatingSystem} $appVersion',
        systemLangCode: langCode ?? 'en',
        langPack: '',
        langCode: langCode ?? 'en',
        query: method,
      );
    }

    switch (method) {
      case GetConfigMethod():
      case GetCdnConfigMethod():
      case ExportAuthorizationMethod():
      case ImportAuthorizationMethod():
      case InitConnectionMethod():
      case RegisterDeviceMethod():
        return InvokeWithLayerMethod(layer: layer, query: method);
    }

    return method;
  }

  void _onSocketDone() {
    _socket = null;
    if (_closed) return;
    onDone();
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _socket?.destroy();
    _socket = null;
    _sink = null;
    _backlog.clear();
    _frameSub?.cancel();
    _frameSub = null;
    _pingTask?.close();
    _pingTask = null;
    _transformer?.dispose();
    _transformer = null;
  }
}

final class PingTask {
  PingTask(this.wire);

  final TgWire wire;
  Timer? _pingTimer;
  var _isClosed = false;

  bool get isClosed => _isClosed || wire.isClosed;

  Duration? _pingInterval;

  void setPingInterval(Duration? interval) {
    _pingInterval = interval;
    startPing();
  }

  void startPing() {
    final interval = _pingInterval;
    _pingTimer?.cancel();
    if (interval == null) return;
    if (isClosed) return;

    _pingTimer = Timer(interval, _start);
  }

  Object? pingKey;

  void _start() {
    final interval = _pingInterval;
    if (interval == null) return;
    if (isClosed) return;

    _ping(interval);
    _pingTimer?.cancel();
    final local = pingKey = Object();
    _pingTimer = Timer(interval, () {
      if (pingKey == local) {
        _reconnect();
      } else {
        startPing();
      }
    });
  }

  void _reconnect() {
    if (isClosed) return;
    wire.onTimeout();
  }

  MtTask? _lastPingTask;
  Future<void> _ping(Duration interval) async {
    final id = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    _lastPingTask?.completeError();

    if (isClosed) return;

    final task = _lastPingTask = wire.createTask(
      PingDelayDisconnectMethod(
        pingId: id,
        disconnectDelay: interval.inSeconds * 2,
      ),
    );

    final res = await task.future;
    _lastPingTask = null;
    assert(nop.Log.w('pong ${res.result?.msgId}'));

    if (res.result case Pong pong?) {
      startPing();
      assert(pong.pingId == id || nop.Log.e('ping error.'));
    }
  }

  void close() {
    _isClosed = true;
    _pingTimer?.cancel();
    _pingTimer = null;
  }
}

extension on DcOption {
  Future<Socket> createSocket(ProxySettings? proxy) async {
    if (proxy case var proxy?) {
      return SocksTCPClient.connect([proxy], InternetAddress(ipAddress), port);
    } else {
      return Socket.connect(
        ipAddress,
        port,
        timeout: const Duration(seconds: 5),
      );
    }
  }
}
