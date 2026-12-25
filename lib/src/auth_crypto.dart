import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Encrypts stored session keys with AES-256-GCM using a key held in the
/// system keychain.
abstract final class AuthCrypto {
  static Uint8List? _key;

  static bool get ready => _key != null;

  static void setKey(Uint8List key) {
    if (key.length != 32) {
      throw ArgumentError.value(key.length, 'key', 'Must be 32 bytes');
    }
    _key = Uint8List.fromList(key);
  }

  static Uint8List randomBytes(int length) {
    final random = Random.secure();
    return Uint8List.fromList(
      List<int>.generate(length, (_) => random.nextInt(256)),
    );
  }

  static String encryptString(String plain) {
    final key = _key;
    if (key == null) throw StateError('AuthCrypto key is not initialized');
    final iv = randomBytes(12);
    final cipher = GCMBlockCipher(AESEngine())
      ..init(true, AEADParameters(KeyParameter(key), 128, iv, Uint8List(0)));
    final encrypted = cipher.process(Uint8List.fromList(utf8.encode(plain)));
    return '${base64Encode(iv)}.${base64Encode(encrypted)}';
  }

  static String decryptString(String payload) {
    final key = _key;
    if (key == null) throw StateError('AuthCrypto key is not initialized');
    final sep = payload.indexOf('.');
    if (sep <= 0) throw FormatException('Invalid encrypted payload');
    final iv = base64Decode(payload.substring(0, sep));
    final data = base64Decode(payload.substring(sep + 1));
    final cipher = GCMBlockCipher(AESEngine())
      ..init(false, AEADParameters(KeyParameter(key), 128, iv, Uint8List(0)));
    final plain = cipher.process(data);
    return utf8.decode(plain);
  }
}
