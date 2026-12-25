import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Encrypts stored session keys with AES-256-GCM using a key held in the
/// system keychain.
abstract final class AuthCrypto {
  static final List<Uint8List> _keys = [];

  static bool get ready => _keys.isNotEmpty;

  static Uint8List? get _key => _keys.firstOrNull;

  static void setKey(Uint8List key) {
    if (key.length != 32) {
      throw ArgumentError.value(key.length, 'key', 'Must be 32 bytes');
    }
    _keys
      ..clear()
      ..add(Uint8List.fromList(key));
  }

  /// Adds a key that is only tried when decrypting older payloads.
  static void addLegacyKey(Uint8List key) {
    if (key.length != 32) return;
    if (_keys.any((k) => _sameBytes(k, key))) return;
    _keys.add(Uint8List.fromList(key));
  }

  static bool _sameBytes(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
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
    if (_keys.isEmpty) throw StateError('AuthCrypto key is not initialized');
    final sep = payload.indexOf('.');
    if (sep <= 0) throw FormatException('Invalid encrypted payload');
    final iv = base64Decode(payload.substring(0, sep));
    final data = base64Decode(payload.substring(sep + 1));
    Object? lastError;
    for (final key in _keys) {
      try {
        final cipher = GCMBlockCipher(AESEngine())
          ..init(
            false,
            AEADParameters(KeyParameter(key), 128, iv, Uint8List(0)),
          );
        final plain = cipher.process(data);
        return utf8.decode(plain);
      } catch (e) {
        lastError = e;
      }
    }
    throw lastError ?? StateError('Unable to decrypt payload');
  }
}
