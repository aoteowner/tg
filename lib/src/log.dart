import 'package:nop/nop.dart' as nop;
import 'package:tg_api/api.dart';

/// Dumps of whole TL objects while handling protocol traffic.
///
/// `TlObject.toString()` builds the full JSON of the object, so logging a
/// page-sized response (hundreds of messages plus their users and chats) costs
/// seconds on the isolate that receives it. Enable with
/// `--dart-define=tg.logProtocol=true` when debugging the wire.
const bool logProtocol = bool.fromEnvironment('tg.logProtocol');

void logReceive(TlObject object) {
  if (logProtocol) nop.Log.w('receive: $object');
}

void logSend(TlMethod method) {
  if (logProtocol) nop.Log.i('send: $method');
}
