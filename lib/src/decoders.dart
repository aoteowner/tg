import 'dart:async';
import 'dart:typed_data';

import 'package:nop/nop.dart';

import 'frame.dart';
import 'obfuscation.dart';

/// Splits the TCP byte stream into frames.
///
/// A large response (a history page, a dialog list) arrives as one frame that
/// spans hundreds of socket chunks. The buffer therefore grows in place and
/// frames are carved out with a read offset: concatenating the pending bytes on
/// every chunk copied the same prefix over and over, which cost hundreds of
/// milliseconds for a one megabyte response.
class BaseTransformer {
  BaseTransformer(this._obfuscation, this.key);

  BaseTransformer.unEncrypted(this._obfuscation) : key = const [];

  Future<void> dispose() async {
    if (!_streamController.isClosed) _streamController.close();
  }

  final _streamController = StreamController<Frame>.broadcast();
  Stream<Frame> get stream => _streamController.stream;

  final Obfuscation _obfuscation;
  final List<int> key;

  Uint8List _buf = Uint8List(64 * 1024);
  int _start = 0;
  int _end = 0;

  int? _frameLength;
  final _head = Uint8List(4);
  var _failed = false;

  /// Largest frame accepted: a corrupted length field must not grow the buffer
  /// to gigabytes before the stream is dropped.
  static const _maxFrameLength = 32 << 20;

  void readFrame(Uint8List l) {
    if (_failed) return;
    _append(l);

    for (;;) {
      if (_end - _start < 4) break;

      final length = _frameLength ??= () {
        _head.setRange(0, 4, _buf, _start);
        _obfuscation.recv.encryptDecrypt(_head, 4);
        return _head.buffer.asByteData(0, 4).getInt32(0, Endian.little);
      }();

      if (length <= 0 || length > _maxFrameLength) {
        _fail('error: length $length.', 'error: length $length.');
        return;
      }

      final end = _start + length + 4;
      if (_end < end) break;

      // A view: parsing decrypts these bytes in place, and they are dropped
      // right after, so there is nothing to copy.
      final buffer = Uint8List.sublistView(_buf, _start + 4, end);
      _start = end;
      _frameLength = null;

      try {
        final frame = Frame.parse(buffer, _obfuscation, key);
        _streamController.add(frame);
      } catch (e, s) {
        // A message key mismatch means the stream is out of sync and cannot
        // be trusted anymore. A TL deserialization error, on the other hand,
        // is contained in this length-delimited frame: the frame boundary and
        // cipher state are already known, so drop it and keep the connection.
        if (e is FormatException && e.message == 'Message key mismatch.') {
          Log.e('parse error: $e\n$length, $_end - $_start pending\n$s');
          _fail('parse error: $e', e, s);
          return;
        }
        Log.e('drop invalid frame: $e\n$length, $_end - $_start pending\n$s');
        continue;
      }
    }

    if (_start == _end) _reset();
  }

  void _fail(String message, [Object? error, StackTrace? stack]) {
    _failed = true;
    _reset();
    if (_streamController.isClosed) return;
    if (error == null) {
      _streamController.addError(message);
    } else {
      _streamController.addError(error, stack);
    }
    _streamController.close();
  }

  void _reset() {
    _start = 0;
    _end = 0;
    _frameLength = null;
  }

  void _append(Uint8List chunk) {
    final pending = _end - _start;
    if (pending + chunk.length > _buf.length) {
      var capacity = _buf.length;
      while (capacity < pending + chunk.length) {
        capacity *= 2;
      }
      final next = Uint8List(capacity);
      next.setRange(0, pending, _buf, _start);
      _buf = next;
      _start = 0;
      _end = pending;
    } else if (_end + chunk.length > _buf.length) {
      // Reuse the room of the consumed prefix instead of growing.
      _buf.setRange(0, pending, _buf, _start);
      _start = 0;
      _end = pending;
    }
    _buf.setRange(_end, _end + chunk.length, chunk);
    _end += chunk.length;
  }
}

