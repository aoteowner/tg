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

  /// A resend loop the server keeps rejecting must end somewhere; three tries
  /// is what a wrong clock offset or a broken session needs to settle.
  static const _maxResends = 3;

  void removeAndCreateNew(Object? id, {bool resetRetries = false}) {
    final oldTask = _tasks.remove(id);
    if (oldTask == null) return;
    if (!resetRetries && oldTask.retries >= _maxResends) {
      oldTask._completeError('resend limit ${oldTask.retries}.');
      return;
    }
    final newTask = oldTask._copy(
      nextTaskId,
      resetRetries ? 0 : oldTask.retries + 1,
    );
    _tasks[getKey(newTask)] = newTask;
    send(newTask);
  }

  void resend() {
    final list = _tasks.keys.toList();
    for (var id in list) {
      removeAndCreateNew(id, resetRetries: true);
    }
  }

  bool complete(Result result, Object id) {
    final task = _tasks.remove(id);
    task?._complete(result);
    return task != null;
  }

  bool completeError(Object id) {
    final task = _tasks.remove(id);
    task?._completeError();
    return task != null;
  }

  /// Gives up on every pending request: a closed client must not leave callers
  /// awaiting a reply that can never arrive.
  void failPendingTasks() {
    final local = Map.of(_tasks);
    _tasks.clear();
    for (var task in local.values) {
      task._completeError('closed.');
    }
  }

  void close() => failPendingTasks();
}

mixin HandleMessageMixin on TgTask {
  void updateSalt(int newSalt);
  void onReceiverData(TlObject data);

  /// Received message ids still waiting for their `msgs_ack`.
  final _ackIds = <int>[];
  Timer? _ackTimer;

  /// One second is the largest clock error the server accepts, so the offset is
  /// nudged in that step until the notification stops.
  static const _ticksPerSecond = 10000000;

  void receiveData(Frame frame) {
    _ack(frame.messageId);
    _handleIncomingMessage(frame.message, frame.messageId);
  }

  void _ack(int msgId) {
    if (msgId == 0) return;
    _ackIds.add(msgId);
    _ackTimer ??= Timer(const Duration(milliseconds: 200), _flushAcks);
  }

  void _flushAcks() {
    _ackTimer?.cancel();
    _ackTimer = null;
    if (_ackIds.isEmpty) return;
    final ids = _ackIds.toList();
    _ackIds.clear();
    msgAck(MsgsAck(msgIds: ids));
  }

  @override
  void failPendingTasks() {
    _ackTimer?.cancel();
    _ackTimer = null;
    _ackIds.clear();
    super.failPendingTasks();
  }

  void _handleIncomingMessage(TlObject msg, [int? frameId]) {
    switch (msg) {
      case MessageHash(:var body, :var msgId):
        if (msgId != frameId) _ack(msgId);
        _handleIncomingMessage(body, msgId);
      case MessageContainer(:var messages):
        for (final message in messages) {
          _handleIncomingMessage(message, frameId);
        }

      case BadServerSaltHashedab447b salt:
        updateSalt(salt.newServerSalt);
        removeAndCreateNew(msg.badMsgId);
      case BadMsgNotificationHasha7eff811(:var errorCode, :var badMsgId):
        // 16/17 mean this side's message id is outside the server window, i.e.
        // the clock offset is wrong; 18..20 and 32..35 are seqno/id reuse. A
        // fresh id fixes the latter, so the request is resent instead of left
        // hanging.
        if (errorCode == 16) {
          idSeq.serverTicksOffset += _ticksPerSecond;
        } else if (errorCode == 17) {
          idSeq.serverTicksOffset -= _ticksPerSecond;
        }
        l.Log.w('bad msg notification $errorCode for $badMsgId.');
        removeAndCreateNew(badMsgId);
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
  MtTask(this.idSeq, this.method, [Completer<Result>? c, this.retries = 0])
    : _completer = c ?? Completer<Result>();
  final IdSeq idSeq;
  final TlMethod method;

  /// How often this request was already sent under a previous message id.
  final int retries;

  final Completer<Result> _completer;

  MtTask _copy(IdSeq newIdSeq, int retries) {
    return MtTask(newIdSeq, method, _completer, retries);
  }

  Future<Result> get future => _completer.future;

  void _complete(Result value) {
    if (_completer.isCompleted) return;
    _completer.complete(value);
  }

  void _completeError([String message = 'msg ack']) {
    if (_completer.isCompleted) return;
    _completer.complete(
      Result.error(
        RpcError(errorCode: -1, errorMessage: '$message ${idSeq.id}.'),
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
