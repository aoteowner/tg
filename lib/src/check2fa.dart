import 'dart:convert';
import 'dart:math';

import 'package:pointycastle/export.dart';
import 'package:tg_api/account.dart';
import 'package:tg_api/api.dart';

import 'crypto.dart';
import 'extensions.dart';
import 'private.dart';

/// Builds the SRP proof `auth.checkPassword` answers to.
///
/// [accountPassword] is the `account.password` the server hands out,
/// [password] the cloud password the user typed. [randomA] pins the 256-byte
/// client secret the proof is built from; production leaves it null and draws
/// a fresh one from a secure generator.
InputCheckPasswordSRP check2FA(
  Password accountPassword,
  String password, {
  Uint8List? randomA,
}) {
  final algo = accountPassword.currentAlgo;
  final srpB = accountPassword.srpB;
  final srpId = accountPassword.srpId;
  if (algo
          is! PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow ||
      srpB == null ||
      srpId == null) {
    throw StateError('The account has no SRP password parameters.');
  }

  final salt1 = algo.salt1;
  final salt2 = algo.salt2;
  final g = BigInt.from(algo.g);
  final p = bigEndianInteger(algo.p);
  checkGoodPrime(p, algo.g);

  // x = PH2(password, salt1, salt2)
  final hash0 = sha256([...salt1, ...utf8.encode(password), ...salt1]);
  final hash1 = sha256([...salt2, ...hash0, ...salt2]);
  final pbkdf2 = PBKDF2KeyDerivator(HMac.withDigest(SHA512Digest()))
    ..init(Pbkdf2Parameters(Uint8List.fromList(salt1), 100000, 64));
  final derived = pbkdf2.process(Uint8List.fromList(hash1));
  final x = bigEndianInteger(sha256([...salt2, ...derived, ...salt2]));
  final v = g.modPow(x, p);

  final g256 = g.to256Bytes();
  final p256 = p.to256Bytes();
  final k = bigEndianInteger(sha256([...p256, ...g256]));
  final kv = (k * v) % p;

  final aSecret = randomA ?? _random256();
  final a = bigEndianInteger(aSecret);
  final gA = g.modPow(a, p);
  final gA256 = gA.to256Bytes();
  final gB256 = bigEndianInteger(srpB).to256Bytes();

  final u = bigEndianInteger(sha256([...gA256, ...gB256]));
  var t = (bigEndianInteger(gB256) - kv) % p;
  if (t.isNegative) t += p;
  final sA = t.modPow(a + u * x, p);
  final kA = sha256(sA.to256Bytes());

  // M1 = H(H(p) xor H(g) | H(salt1) | H(salt2) | g_a | g_b | k_a)
  final pHash = sha256(p256);
  final gHash = sha256(g256);
  for (var i = 0; i < pHash.length; i++) {
    pHash[i] ^= gHash[i];
  }
  final m1 = sha256([
    ...pHash,
    ...sha256(salt1),
    ...sha256(salt2),
    ...gA256,
    ...gB256,
    ...kA,
  ]);

  return InputCheckPasswordSRPHashd27ff082(
    a: gA256,
    m1: Uint8List.fromList(m1),
    srpId: srpId,
  );
}

Uint8List _random256() {
  final random = Random.secure();
  final bytes = Uint8List(256);
  for (var i = 0; i < bytes.length; i++) {
    bytes[i] = random.nextInt(256);
  }
  return bytes;
}

/// Computes the `new_password_hash` for `account.updatePasswordSettings`
/// from the server supplied [Password.newAlgo].
Uint8List computeNewPasswordHash(Password accountPassword, String password) {
  final algo = accountPassword.newAlgo;
  if (algo
      is! PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow) {
    throw StateError('Unsupported password KDF algorithm.');
  }
  final salt1 = algo.salt1;
  final salt2 = algo.salt2;
  final hash0 = sha256([...salt1, ...utf8.encode(password), ...salt1]);
  final hash1 = sha256([...salt2, ...hash0, ...salt2]);
  final pbkdf2 = PBKDF2KeyDerivator(HMac.withDigest(SHA512Digest()))
    ..init(Pbkdf2Parameters(Uint8List.fromList(salt1), 100000, 64));
  final derived = pbkdf2.process(Uint8List.fromList(hash1));
  return Uint8List.fromList(sha256([...salt2, ...derived, ...salt2]));
}
