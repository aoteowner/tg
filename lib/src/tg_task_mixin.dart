import 'dart:async';

import 'package:archive/archive.dart';
import 'package:nop/nop.dart' as l;
import 'package:tg_api/api.dart';

import 'encoders.dart';
import 'frame.dart';

mixin TgTask {
  final idSeq = MessageIdSequenceGenerator();

  bool get preferEncryption;
  IdSeq get nextTaskId => idSeq.next(preferEncryption);

  void send(MtTask task);

  final _tasks = <Object, MtTask>{};

  bool get taskIdle => _tasks.isEmpty;

  Object getKey(MtTask task) {
    return task.idSeq.id;
  }

  void msgAck(MsgsAck msgAck) {}

  MtTask createTask(TlMethod method) {
    final task = MtTask(nextTaskId, method);
    _tasks[getKey(task)] = task;
    send(task);
    return task;
  }

  void removeAndCreateNew(Object? id) {
    final oldTask = _tasks.remove(id);
    if (oldTask != null) {
      final newTask = oldTask._copy(nextTaskId);
      _tasks[getKey(newTask)] = newTask;
      send(newTask);
    }
  }

  void resend() {
    final list = _tasks.keys.toList();
    for (var id in list) {
      removeAndCreateNew(id);
    }
  }

  bool complete(Result result, Object id) {
    final task = _tasks.remove(id);
    if (task != null) {
      msgAck(MsgsAck(msgIds: [task.idSeq.id]));
    }
    task?._complete(result);
    return task != null;
  }

  bool completeError(Object id) {
    final task = _tasks.remove(id);
    if (task != null) {
      msgAck(MsgsAck(msgIds: [task.idSeq.id]));
    }
    task?._completeError();
    return task != null;
  }

  void close() {
    final local = Map.of(_tasks);
    _tasks.clear();
    for (var entry in local.entries) {
      entry.value._complete(
        Result.error(RpcError(errorCode: -1, errorMessage: 'closed')),
      );
    }
  }
}

mixin HandleMessageMixin on TgTask {
  void updateSalt(int newSalt);
  void onReceiverData(TlObject data);

  void receiveData(Frame frame) {
    _handleIncomingMessage(frame.message);
  }

  void _handleIncomingMessage(TlObject msg) {
    switch (msg) {
      case MessageHash():
        _handleIncomingMessage(msg.body);
      case MessageContainer():
        for (final message in msg.messages) {
          _handleIncomingMessage(message);
        }

      case BadServerSaltHashedab447b salt:
        updateSalt(salt.newServerSalt);
        removeAndCreateNew(msg.badMsgId);
      case NewSessionCreated(serverSalt: var serverSalt):
        updateSalt(serverSalt);
        l.Log.w('$msg');

      // case MsgsAck(:var msgIds):
      //   for (var msgId in msgIds) {
      //     completeError(msgId);
      //   }
      case RpcResult():
        final result = msg.result;
        switch (result) {
          case RpcError():
            complete(Result.error(result), msg.reqMsgId);
          case GzipPacked():
            final gZippedData = const GZipDecoder().decodeBytes(
              result.packedData,
            );
            final newObj = BinaryReader(gZippedData).readObject();
            final newRpcResult = RpcResult(
              reqMsgId: msg.reqMsgId,
              result: newObj,
            );
            _handleIncomingMessage(newRpcResult);
          case _:
            complete(Result.ok(msg.result), msg.reqMsgId);
        }

      case GzipPacked():
        final gZippedData = const GZipDecoder().decodeBytes(msg.packedData);
        final newObj = BinaryReader(gZippedData).readObject();
        _handleIncomingMessage(newObj);
      case var v:
        try {
          final msgId = v.msgId ?? '';
          if (!complete(Result.ok(msg), msgId)) {
            onReceiverData(v);
          }
        } catch (_) {
          onReceiverData(v);
        }
    }
  }
}

final class MtTask {
  MtTask(this.idSeq, this.method, [Completer<Result>? c])
    : _completer = c ?? Completer<Result>();
  final IdSeq idSeq;
  final TlMethod method;

  final Completer<Result> _completer;

  MtTask _copy(IdSeq newIdSeq) {
    return MtTask(newIdSeq, method, _completer);
  }

  Future<Result> get future => _completer.future;

  void _complete(Result value) {
    if (_completer.isCompleted) return;
    _completer.complete(value);
  }

  void _completeError() {
    if (_completer.isCompleted) return;
    _completer.complete(
      Result.error(
        RpcError(errorCode: -1, errorMessage: 'msg ack: ${idSeq.id}.'),
      ),
    );
  }

  void completeError() {
    if (_completer.isCompleted) return;
    _completer.complete(
      Result.error(RpcError(errorCode: -1, errorMessage: 'removed.')),
    );
  }

  void complete(TlObject value) {
    if (_completer.isCompleted) return;
    _completer.complete(Result.ok(value));
  }
}
