import 'dart:typed_data';

import 'package:pointycastle/export.dart';

List<int> sha256(List<int> data) {
  return SHA256Digest().process(Uint8List.fromList(data));
}

List<int> sha1(List<int> data) {
  return SHA1Digest().process(Uint8List.fromList(data));
}

/// SHA256 of [prefix] followed by [data], without joining them first: message
/// keys hash a 32-byte key prefix with a body that can be a megabyte.
List<int> sha256Parts(Uint8List prefix, Uint8List data) {
  final digest = SHA256Digest()
    ..update(prefix, 0, prefix.length)
    ..update(data, 0, data.length);
  final out = Uint8List(32);
  digest.doFinal(out, 0);
  return out;
}
