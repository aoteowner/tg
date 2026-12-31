import 'package:test/test.dart';
import 'package:tg/src/auth_key.dart';
import 'package:tg/src/crypto.dart';
import 'package:tg/src/dh.dart';
import 'package:tg/src/decoders.dart';
import 'package:tg/src/encoders.dart';
import 'package:tg/src/extensions.dart';
import 'package:tg/src/frame.dart';
import 'package:tg/src/obfuscation.dart';
import 'package:tg/src/private.dart';
import 'package:tg_api/api.dart';

/// Server side of an obfuscated connection: the receive side of the client
/// paired with an encoder that produces the matching keystream.
(Obfuscation, AesCtr) _wirePair(int dcId) {
  final random = Uint8List(58);
  for (var i = 0; i < random.length; i++) {
    random[i] = (i * 37 + 11) & 0xFF;
  }

  final obfuscation = Obfuscation.preamble(random, false, dcId);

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

Uint8List _authKey() {
  final key = Uint8List(256);
  for (var i = 0; i < key.length; i++) {
    key[i] = (i * 61 + 7) & 0xFF;
  }
  return key;
}

/// Builds a frame exactly the way a server does: message key over
/// `auth_key[96..128]` and the aes key of the receive direction.
Uint8List _encodeServerFrame(
  TlObject message,
  IdSeq idSeq,
  int sessionId,
  AuthorizationKey auth,
) {
  final messageBuffer = message.asUint8List();
  final padding = (0x7FFFFFF0 - messageBuffer.length - 32) % 16;
  final paddingData = Uint8List(padding + (2 + rng.nextInt(14)) * 16);
  rng.getBytes(paddingData);

  final clear = <int>[
    ...auth.key.skip(96).take(32),
    ...auth.salt.asUint64List(),
    ...sessionId.asUint64List(),
    ...idSeq.id.asUint64List(),
    ...idSeq.seqno.asUint32List(),
    ...messageBuffer.length.asUint32List(),
    ...messageBuffer,
    ...paddingData,
  ];

  final msgKey = Uint8List.fromList(sha256(clear));
  final encrypted = encryptDecryptMessage(
    Uint8List.fromList(clear.skip(32).toList()),
    true,
    8,
    auth.key,
    msgKey,
    8,
  );

  return Uint8List.fromList([
    ...(8 + 16 + encrypted.length).asUint32List(),
    ...auth.id.asUint64List(),
    ...msgKey.skip(8).take(16),
    ...encrypted,
  ]);
}

void main() {
  final key = _authKey();
  final auth = AuthorizationKey(0x1122334455667788, key, 0x1234);

  test(
    'drops an unknown TL constructor without closing the connection',
    () async {
      final (obfuscation, encoder) = _wirePair(2);
      final messages = <TlObject>[
        const Pong(msgId: 1, pingId: 1),
        const _UnknownConstructor(0x494c5055),
        const Pong(msgId: 2, pingId: 2),
      ];
      final writer = BytesBuilder();
      for (var i = 0; i < messages.length; i++) {
        writer.add(
          _encodeServerFrame(messages[i], IdSeq(1000 + i * 4, i, i), 7, auth),
        );
      }
      final wire = writer.takeBytes();
      encoder.encryptDecrypt(wire, wire.length);

      final transformer = BaseTransformer(obfuscation, key);
      final frames = <Frame>[];
      final errors = <Object>[];
      var done = false;
      final subscription = transformer.stream.listen(
        frames.add,
        onError: errors.add,
        onDone: () => done = true,
      );
      transformer.readFrame(wire);
      await Future<void>.delayed(Duration.zero);

      expect(errors, isEmpty);
      expect(done, isFalse);
      expect(frames, hasLength(2));
      expect((frames[0].message as Pong).pingId, 1);
      expect((frames[1].message as Pong).pingId, 2);
      await subscription.cancel();
    },
  );

  test('decrypts an aes ige view that is not 8 byte aligned', () {
    final plain = Uint8List(96);
    for (var i = 0; i < plain.length; i++) {
      plain[i] = (i * 13 + 5) & 0xFF;
    }
    final keys = AesKeyIV(Uint8List(32)..fillRange(0, 32, 9), Uint8List(32));

    final encrypted = aesIgeEncryptDecrypt(
      Uint8List.fromList(plain),
      keys,
      true,
    );

    // A view with an odd offset: the transformer hands out views like this.
    final padded = Uint8List(encrypted.length + 4)
      ..setRange(3, 3 + encrypted.length, encrypted);
    final view = Uint8List.sublistView(padded, 3, 3 + encrypted.length);

    expect(aesIgeEncryptDecrypt(view, keys, false), plain);
  });

  for (final chunkSize in [1, 11, 333, 4096]) {
    test('parses encrypted frames in chunks of $chunkSize', () async {
      final (obfuscation, encoder) = _wirePair(2);
      final messages = [
        for (var i = 0; i < 4; i++) Pong(msgId: 100 + i, pingId: i),
      ];
      final writer = BytesBuilder();
      for (var i = 0; i < messages.length; i++) {
        writer.add(
          _encodeServerFrame(messages[i], IdSeq(1000 + i * 4, i, i), 7, auth),
        );
      }
      final wire = writer.takeBytes();
      encoder.encryptDecrypt(wire, wire.length);

      final transformer = BaseTransformer(obfuscation, key);
      final frames = <Frame>[];
      final errors = <Object>[];
      final subscription = transformer.stream.listen(
        frames.add,
        onError: errors.add,
      );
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

      expect(errors, isEmpty);
      expect(frames, hasLength(messages.length));
      for (var i = 0; i < messages.length; i++) {
        expect(frames[i].messageId, 1000 + i * 4);
        expect((frames[i].message as Pong).pingId, messages[i].pingId);
      }
    });
  }

  test('drops a frame whose message key does not match', () async {
    final (obfuscation, encoder) = _wirePair(2);
    final wire = _encodeServerFrame(
      Pong(msgId: 1, pingId: 1),
      IdSeq(1000, 0, 0),
      7,
      auth,
    );
    // Flip one byte of the body before obfuscation, as a desynchronised stream
    // would.
    wire[wire.length - 24] ^= 0xFF;
    encoder.encryptDecrypt(wire, wire.length);

    final transformer = BaseTransformer(obfuscation, key);
    final frames = <Frame>[];
    final errors = <Object>[];
    final subscription = transformer.stream.listen(
      frames.add,
      onError: errors.add,
    );
    transformer.readFrame(wire);
    await Future<void>.delayed(Duration.zero);
    await subscription.cancel();

    expect(frames, isEmpty);
    expect(errors, hasLength(1));
  });
}

class _UnknownConstructor extends TlObject {
  const _UnknownConstructor(this.id);
  final int id;

  @override
  void serialize(List<int> buffer) {
    buffer.writeInt32(id);
  }

  @override
  Map<String, dynamic> toJson() => {'\$hash': id.toRadixString(16)};

  @override
  List<Object?> get props => [id];
}
