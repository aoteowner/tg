import 'package:test/test.dart';
import 'package:tg/src/decoders.dart';
import 'package:tg/src/encoders.dart';
import 'package:tg/src/frame.dart';
import 'package:tg/src/obfuscation.dart';
import 'package:tg_api/api.dart';

/// Builds the receive side of an obfuscated connection together with an
/// encoder that produces the matching keystream, so the test can put bytes on
/// the wire the way a server does.
(Obfuscation, AesCtr) _wirePair(int dcId) {
  final random = Uint8List(58);
  for (var i = 0; i < random.length; i++) {
    random[i] = (i * 37 + 11) & 0xFF;
  }

  final obfuscation = Obfuscation.preamble(random, false, dcId);

  // Mirrors Obfuscation.preamble: the receive key is the preamble before it is
  // reversed for the send key.
  final preamble = Uint8List(64)..setRange(0, 58, random);
  preamble[62] = preamble[56];
  preamble[63] = preamble[57];
  preamble[56] = preamble[57] = preamble[58] = preamble[59] = 0xEE;
  preamble[60] = dcId;
  preamble[61] = dcId >> 8;

  final key = Uint8List.fromList(preamble.sublist(8, 40));
  final iv = Uint8List.fromList(preamble.sublist(40, 56));
  return (obfuscation, AesCtr(key, iv));
}

Uint8List _encode(List<TlObject> messages, AesCtr encoder) {
  final bytes = <int>[];
  var id = 1000;
  for (final message in messages) {
    bytes.addAll(encodeNoAuth(message, IdSeq(id++, 0, 0)));
  }
  final wire = Uint8List.fromList(bytes);
  encoder.encryptDecrypt(wire, wire.length);
  return wire;
}

Future<List<Frame>> _feed(
  BaseTransformer transformer,
  Uint8List wire,
  int chunkSize,
) async {
  final frames = <Frame>[];
  final subscription = transformer.stream.listen(frames.add);
  for (var offset = 0; offset < wire.length; offset += chunkSize) {
    final end = offset + chunkSize;
    transformer.readFrame(
      Uint8List.sublistView(
        wire,
        offset,
        end > wire.length ? wire.length : end,
      ),
    );
  }
  await Future<void>.delayed(Duration.zero);
  await subscription.cancel();
  return frames;
}

void main() {
  List<TlObject> pongs(int count) => [
    for (var i = 0; i < count; i++) Pong(msgId: i, pingId: i),
  ];

  for (final chunkSize in [1, 7, 137, 4096]) {
    test('keeps every frame when chunks are $chunkSize bytes', () async {
      final messages = pongs(5);
      final (obfuscation, encoder) = _wirePair(2);
      final wire = _encode(messages, encoder);

      final frames = await _feed(
        BaseTransformer(obfuscation, const []),
        wire,
        chunkSize,
      );

      expect(frames, hasLength(messages.length));
      expect(
        frames.map((e) => e.message).whereType<Pong>(),
        hasLength(messages.length),
      );
    });
  }

  test('emits frames as soon as they are complete', () async {
    final messages = pongs(3);
    final (obfuscation, encoder) = _wirePair(2);
    final wire = _encode(messages, encoder);

    final transformer = BaseTransformer(obfuscation, const []);
    final frames = <Frame>[];
    final subscription = transformer.stream.listen(frames.add);

    // One frame per read: the listener sees each frame without waiting for the
    // rest of the stream.
    final firstLength = 4 + 20 + messages.first.asUint8List().length;
    transformer.readFrame(Uint8List.sublistView(wire, 0, firstLength));
    await Future<void>.delayed(Duration.zero);
    expect(frames, hasLength(1));

    transformer.readFrame(Uint8List.sublistView(wire, firstLength));
    await Future<void>.delayed(Duration.zero);
    expect(frames, hasLength(3));

    await subscription.cancel();
  });

  test('reuses the buffer of consumed frames', () async {
    final messages = pongs(400);
    final (obfuscation, encoder) = _wirePair(2);
    final wire = _encode(messages, encoder);

    final frames = await _feed(
      BaseTransformer(obfuscation, const []),
      wire,
      256,
    );

    expect(frames, hasLength(messages.length));
  });
}
