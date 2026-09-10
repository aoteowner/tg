import 'dart:async';
import 'dart:typed_data';

import 'package:nop/nop.dart';

import 'frame.dart';
import 'obfuscation.dart';

class BaseTransformer {
  BaseTransformer(this._obfuscation, this.key);

  BaseTransformer.unEncrypted(this._obfuscation) : key = const [];

  Future<void> dispose() async {
    _streamController.close();
  }

  final _streamController = StreamController<Frame>.broadcast();
  Stream<Frame> get stream => _streamController.stream;

  final Obfuscation _obfuscation;
  Uint8List _read = Uint8List(0);
  final List<int> key;
  int? _frameLength;

  void readFrame(Uint8List l) {
    final length = l.length + _read.length;
    final buf = Uint8List(length);
    buf.setRange(0, _read.length, _read);
    buf.setRange(_read.length, length, l);
    _read = buf;

    final temp = Uint8List(4);
    for (;;) {
      if (_read.length < 4) break;

      final length = _frameLength ??= () {
        temp.setRange(0, 4, _read);
        _obfuscation.recv.encryptDecrypt(temp, 4);
        return temp.buffer.asByteData(0, 4).getInt32(0, Endian.little);
      }();

      if (length < 0) {
        Log.e("error: length $length.");
        _streamController.addError("error: length $length.");
        dispose();
        _read = Uint8List(0);
        _frameLength = null;
        return;
      }

      final end = length + 4;
      if (_read.length < end) break;
      final buffer = _read.sublist(4, end);
      _read = _read.sublist(end);
      _frameLength = null;

      try {
        final frame = Frame.parse(buffer, _obfuscation, key);
        _streamController.add(frame);
      } catch (e, s) {
        _streamController.addError(e, s);
        dispose();
        Log.e('parse error: $e\n$length, $_read\n$s');
        return;
      }

      // _read = _read.sublist(length);
    }
  }
}
