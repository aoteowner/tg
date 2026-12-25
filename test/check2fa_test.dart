import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tg/tg.dart';
import 'package:tg_api/account.dart';
import 'package:tg_api/api.dart';

// Reference vector for the SRP variant Telegram uses, computed with a
// separate implementation from the formulas on core.telegram.org/api/srp.
const _p =
    'c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f'
    '48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c37'
    '20fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f64'
    '2477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4'
    'a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754'
    'fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4'
    'e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f'
    '0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b';
const _salt1 = '0102030405060708090a0b0c0d0e0f10';
const _salt2 = '1112131415161718191a1b1c1d1e1f20';
const _a =
    '030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc'
    'e3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bc'
    'c3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959c'
    'a3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c'
    '838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c'
    '636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c'
    '434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c'
    '232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc';
const _srpId = 1234567890123;
const _srpB =
    '0455569ff8431432b3c0e66b52165a998861909300c30c1d391358bf25caa0df'
    '28f9ebef0436f3c64aea522c7ca9e491f256694ba30029b1625cd59c76052be9'
    '4df2384bee5f79cd86f91520f82235a4ebd3e2bce7ef995423413ef1f994c514'
    'b54ca29d605b6a43b6e0334ba3ee09e68e6f5b8da08f5e4a4ad7481bc73e80ec'
    'cb357d6197507bd71bdd3a16e0c59e9d684b8e3c19fd27c50421664dca09d8bf'
    '9cbc8c2e7d4f28d2d50b80c63c95789c455b668ed567610136631ae2aa7989ea'
    '962fb67883f1ae219bfce022aa4848e3bd33861682a30e9825d5c068a686850e'
    'd1e649beb0eae5614d07bd31a08f83273c8d6b0f1f70f11cd80b49575cb606fc';
const _gA =
    'ad9320f2ddbd39d8f8f96bef56cafa4768fe1ba1c59d18516b733c7fe834982e'
    'c0ca288deae491f845bb4d39f0b9c7bd79649ee775903fae0428b073c7500377'
    '44a763407097957ebc00c63ab1c31017c0df4c1677c8090130c24854c57f984e'
    '6cad87248715c437becbf817e9d6c05fe0d14d6b817beae992e490dc9a4f568e'
    '1b94c279559a9c7f93b3a81a4077d30a1160a64cc4f0717bb99cd2725273d383'
    '023e63c32b98b6d1cf70c5de0575841627f2b26ad8ba3f7361bb0ea6828e9309'
    'e41287285d7162345197ff2515f9c94515008aa752a256677edb98f565b7b860'
    '023fd14ff3fc9c3d9d99e8996d04c0a1487da0ee2870c90df4f87c55aac4dd31';
const _m1 = '91e50a7f95d2e4ecf2b879d30fbf4e8e99f6d1c50fdb8d12a10d9a38473fcc64';

Uint8List _hex(String value) {
  final bytes = Uint8List(value.length ~/ 2);
  for (var i = 0; i < bytes.length; i++) {
    bytes[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return bytes;
}

String _hexOf(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

final _algo = PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow(
  salt1: Uint8List.fromList([
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
  ]),
  salt2: Uint8List.fromList([
    17,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    28,
    29,
    30,
    31,
    32,
  ]),
  g: 3,
  p: Uint8List.fromList([]),
);

void main() {
  test('SRP proof matches the reference vector', () {
    final password = PasswordHash957b50fb(
      hasPassword: true,
      currentAlgo:
          PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow(
            salt1: _hex(_salt1),
            salt2: _hex(_salt2),
            g: 3,
            p: _hex(_p),
          ),
      srpB: _hex(_srpB),
      srpId: _srpId,
      newAlgo: _algo,
      newSecureAlgo:
          SecurePasswordKdfAlgoPBKDF2HMACSHA512iter100000Hashbbf2dda0(
            salt: Uint8List(8),
          ),
      secureRandom: Uint8List(32),
    );

    final proof = check2FA(password, 'hunter2', randomA: _hex(_a));
    final result = proof as InputCheckPasswordSRPHashd27ff082;
    expect(result.srpId, _srpId);
    expect(_hexOf(result.a), _gA);
    expect(_hexOf(result.m1), _m1);
  });

  test('a password with no SRP parameters is rejected', () {
    final password = PasswordHash957b50fb(
      newAlgo: _algo,
      newSecureAlgo:
          SecurePasswordKdfAlgoPBKDF2HMACSHA512iter100000Hashbbf2dda0(
            salt: Uint8List(8),
          ),
      secureRandom: Uint8List(32),
    );
    expect(() => check2FA(password, 'hunter2'), throwsStateError);
  });
}
