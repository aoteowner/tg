import 'package:nop/nop.dart' as nop;
import 'package:socks5_proxy/socks.dart';
import 'package:tg_api/api.dart';

import 'encoders.dart';
import 'frame.dart';
import 'tg_task_mixin.dart';
import 'wire/auth_key_data.dart';
import 'wire/tg_wire.dart';

export 'wire/auth_key_data.dart';
export 'wire/tg_wire.dart' show PingTask, TgWire, getTgAuthKey;

enum ConnectionType {
  connectionStart,
  connectionSuccess,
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

  void onDone(TgAuthClient delegate) {
    nop.Log.w('messageReciver done.');
    updateConnectionStatus(ConnectionType.connectionDone, delegate);
  }
}

/// One connection of a [TgClientInterface]: owns a [TgWire] and reports the
/// connection lifecycle back to the client it belongs to.
final class TgAuthClient {
  TgAuthClient({required this.client, required this.dcOption}) {
    _wire = TgWire(
      dcOption: dcOption,
      authData: client.authData,
      apiId: client.apiId,
      appVersion: client.appVersion,
      langCode: client.langCode,
      proxySettings: client.proxySettings,
      createTask: client.createTask,
      onFrame: client.receiveData,
      onError: client.onError,
      onStart: () => client.connectStart(this),
      onConnected: () => client.connectSuccess(this),
      onDone: () => client.onDone(this),
      onTimeout: () => client.timeout(this),
    );
  }

  final DcOption dcOption;
  final TgClientInterface client;

  late final TgWire _wire;

  AuthKeyData get keyData => client.authData;

  bool get isClosed => _wire.isClosed;

  Duration? get pingInverval => _wire.pingInterval;

  set pingInverval(Duration? v) {
    _wire.pingInterval = v;
  }

  Future<void> connect() => _wire.connect();

  void send(MtTask task) => _wire.send(task);

  void sendMsgAck(MsgsAck msg, IdSeq idSeq) => _wire.sendMsgAck(msg, idSeq);

  Future<void> close() => _wire.close();
}
