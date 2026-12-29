import 'dart:math';

import 'package:tg_api/api.dart';

import '../auth_key.dart';
import '../encoders.dart';
import '../obfuscation.dart';

/// Key material of one connection: the authorization key plus the obfuscation
/// state of the socket it was negotiated on.
///
/// Obfuscation is a stream cipher, so its state belongs to a single byte
/// stream: a new socket needs [updateObf], and a new key exchange unless the
/// key of the same data center is reused.
final class AuthKeyData {
  AuthKeyData() : sessionId = _newSessionId();

  static final _random = Random();

  static int _newSessionId() {
    final hi = _random.nextInt(1 << 31);
    final lo = _random.nextInt(1 << 32);
    return (hi << 32) | lo;
  }

  /// Stable MTProto session id for this client. Reusing it across TCP
  /// reconnects avoids opening a second parallel main session for the same
  /// auth key (which Telegram answers with AUTH_KEY_DUPLICATED).
  final int sessionId;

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
