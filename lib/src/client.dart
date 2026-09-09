import 'dart:async';
import 'dart:io';
import 'dart:math';

import 'package:nop/nop.dart' as nop;
import 'package:socks5_proxy/socks.dart';
import 'package:tg/tg.dart';
import 'package:tg_api/account.dart';
import 'package:tg_api/api.dart';
import 'package:tg_api/auth.dart';
import 'package:tg_api/help.dart';

import 'diffie_hellman.dart';
import 'encoders.dart';
import 'frame.dart';

Future<AuthorizationKey> getTgAuthKey(
  Stream<Uint8List> receiver,
  Sink<List<int>> sender,
  Obfuscation obfuscation,
  int dcId,
) {
  return AuthKeyClient(sender, receiver, obfuscation).exchangeAndClosed(dcId);
}

final class AuthKeyData {
  AuthKeyData();
  AuthorizationKey? _key;
  Obfuscation? _obfuscation;

  AuthorizationKey? get key => _key;
  Obfuscation get obfuscation => _obfuscation!;

  void updateAuthKey(AuthorizationKey? authKey) {
    _key = authKey;
  }

  void updateObf(int dcId) {
    _obfuscation = Obfuscation.random(false, dcId);
  }

  Uint8List encrypt(TlObject obj, IdSeq idSeq, int sessionId) {
    if (key case var key?) {
      final buffer = encodeWithAuth(obj, idSeq, sessionId, key);

      obfuscation.send.encryptDecrypt(buffer, buffer.length);
      return buffer;
    }
    return sendBase(obj, idSeq);
  }

  Uint8List sendBase(TlObject obj, IdSeq idSeq) {
    final buffer = encodeNoAuth(obj, idSeq);
    obfuscation.send.encryptDecrypt(buffer, buffer.length);
    return buffer;
  }
}

enum ConnectionType {
  connectionStart,
  connectionSuccess,
  connectionClosed,
  connectionDone,
  connectionTimeout,
}

mixin TgClientInterface {
  int get apiId;
  String get appVersion;
  String? get langCode;
  AuthKeyData get authData;

  Duration? pingInterval;

  ProxySettings? get proxySettings;

  MtTask createTask(TlMethod method);
  void receiveData(Frame frame);
  void onError(dynamic error, dynamic stack) {}

  void updateConnectionStatus(ConnectionType type, TgAuthClient delegate);

  void connectStart(TgAuthClient delegate) {
    updateConnectionStatus(ConnectionType.connectionStart, delegate);
  }

  void connectSuccess(TgAuthClient delegate) {
    updateConnectionStatus(ConnectionType.connectionSuccess, delegate);
  }

  void timeout(TgAuthClient delegate) {
    updateConnectionStatus(ConnectionType.connectionTimeout, delegate);
  }

  void connectionClosed(TgAuthClient delegate) {
    updateConnectionStatus(ConnectionType.connectionClosed, delegate);
  }

  void onDone(TgAuthClient delegate) {
    nop.Log.w('messageReciver done.');
    updateConnectionStatus(ConnectionType.connectionDone, delegate);
  }
}

final class TgAuthClient {
  TgAuthClient({required this.client, required this.dcOption});

  AuthKeyData get keyData => client.authData;

  int get apiId => client.apiId;
  String? get langCode => client.langCode;
  String get appVersion => client.appVersion;

  final DcOption dcOption;
  final TgClientInterface client;

  PingTask? _pingTask;
  Socket? _socket;

  var _isClosed = false;
  bool get isClosed => _isClosed;

  Duration? _pingInterval;
  Duration? get pingInverval => _pingInterval;

  set pingInverval(Duration? v) {
    _pingInterval = v;
    _pingTask?.setPingInterval(v);
  }

  Uint8List encrypt(TlObject obj, IdSeq idSeq, int sessionId) {
    return keyData.encrypt(obj, idSeq, sessionId);
  }

  Future<void>? _connectTask;
  Future<void> connect() => _connectTask ??= _connect();

  Future<void> _connect() async {
    if (_isClosed) {
      return;
    }
    _socket = null;

    client.connectStart(this);
    final socket = await dcOption.createSocket(client.proxySettings);

    if (_isClosed) {
      socket.destroy();
      return;
    }

    keyData.updateObf(dcOption.id);
    final obf = keyData.obfuscation;

    socket.add(obf.preamble);
    final receiver = socket.asBroadcastStream();
    final key =
        keyData.key ?? await getTgAuthKey(receiver, socket, obf, dcOption.id);

    if (_isClosed) return;
    socket.done.whenComplete(onDone);

    _socket = socket;
    _init = false;

    receiver.listen(
      _onData,
      onDone: () {
        if (_socket == socket) {
          _socket = null;
        }
      },
      onError: (e, s) {
        if (_socket == socket) {
          _socket = null;
        }
      },
    );

    _update(key);
    _pingTask?.close();
    _pingInterval = client.pingInterval;
    _pingTask = PingTask(this)..setPingInterval(_pingInterval);
    client.connectSuccess(this);
  }

  void _onData(Uint8List bytes) {
    _transformer?.readFrame(bytes);
    if (_pingTask?.pingKey != null) {
      _pingTask?.pingKey = null;
    }
  }

  void onDone() {
    if (_isClosed) return;
    close();
    client.onDone(this);
  }

  void _update(AuthorizationKey key) {
    _upateAuthKey(key, keyData.obfuscation);
    keyData.updateAuthKey(key);
  }

  StreamSubscription? _sub;
  BaseTransformer? _transformer;

  void _upateAuthKey(AuthorizationKey key, Obfuscation obfuscation) {
    _sub?.cancel();
    _transformer?.dispose();
    final t = _transformer = BaseTransformer(obfuscation, key.key);
    _sub = t.stream.listen(
      client.receiveData,
      onError: client.onError,
      onDone: onDone,
    );
  }

  static final rng = Random();
  static int generateSessionId() => rng.nextInt(1 << 31);

  /// Telegram session
  final _tgTempSession = generateSessionId();

  var _init = false;

  void send(MtTask task) {
    final socket = _socket;
    if (socket != null) {
      final inited = _init == true;
      _init = true;
      socket.add(
        encrypt(wrapInLayer(task.method, inited), task.idSeq, _tgTempSession),
      );
    }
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

  void close() {
    if (_isClosed) return;
    _isClosed = true;
    client.connectionClosed(this);
    _socket?.destroy();
    _socket = null;
    _sub?.cancel();
    _pingTask?.close();
    _transformer?.dispose();
  }
}

final class PingTask {
  PingTask(this.delegate);
  Timer? _pingTimer;
  var _isClosed = false;

  TgClientInterface get client => delegate.client;
  final TgAuthClient delegate;
  bool get isClosed => _isClosed;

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
    if (_isClosed) return;

    _ping(interval);
    _pingTimer?.cancel();
    final local = pingKey = Object();
    _pingTimer = Timer(interval, () {
      if (pingKey == local) {
        _reconnect();
        assert(nop.Log.e('timeout.'));
      } else {
        startPing();
        assert(nop.Log.w('timeout ignore.'));
      }
    });
  }

  void _reconnect() {
    if (_isClosed) return;
    client.timeout(delegate);
  }

  MtTask? _lastPingTask;
  Future<void> _ping(Duration interval) async {
    final id = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    _lastPingTask?.completeError();

    if (_isClosed) return;

    final task = _lastPingTask = client.createTask(
      PingDelayDisconnectMethod(
        pingId: id,
        disconnectDelay: interval.inSeconds * 2,
      ),
    );

    final res = await task.future;
    _lastPingTask = null;
    assert(nop.Log.w("pong ${res.result?.msgId}"));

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
