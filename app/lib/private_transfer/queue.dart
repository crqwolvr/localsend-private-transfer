import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';

import 'package:ffi/ffi.dart';
import 'package:flutter/services.dart';
import 'package:localsend_isolates/util/android_channel.dart' as saf;
import 'package:path/path.dart' as p;

const native = MethodChannel('org.localsend.localsend_app/localsend');
typedef Json = Map<String, dynamic>;
const _hex = '0123456789abcdef';
String randomId(int bytes) {
  final r = Random.secure();
  return List.generate(bytes, (_) {
    final b = r.nextInt(256);
    return _hex[b >> 4] + _hex[b & 15];
  }).join();
}

dynamic _call(Json data) {
  final lib = DynamicLibrary.open(
    Platform.isWindows ? p.join(p.dirname(Platform.resolvedExecutable), 'rust_lib_localsend_app.dll') : 'librust_lib_localsend_app.so',
  );
  final call = lib.lookupFunction<Pointer<Utf8> Function(Pointer<Utf8>), Pointer<Utf8> Function(Pointer<Utf8>)>('localsend_private_call');
  final free = lib.lookupFunction<Void Function(Pointer<Utf8>), void Function(Pointer<Utf8>)>('localsend_private_free');
  final req = jsonEncode(data).toNativeUtf8();
  try {
    final ptr = call(req);
    try {
      final v = jsonDecode(ptr.toDartString()) as Map;
      if (!v.containsKey('ok')) throw const FormatException('密碼、檔案完整性、權限或可用空間有誤。');
      return v['ok'];
    } finally {
      free(ptr);
    }
  } finally {
    req.cast<Uint8>().asTypedList(req.length).fillRange(0, req.length, 0);
    malloc.free(req);
  }
}

Future<dynamic> crypto(Json args) => Isolate.run(() => _call(args));
Future<Json?> pickSource() async {
  if (Platform.isAndroid) {
    try {
      return (await native.invokeMapMethod<String, dynamic>('privatePick'));
    } on PlatformException catch (e) {
      if (e.code == 'CANCELED') return null;
      rethrow;
    }
  }
  final path = await crypto({'op': 'pick'}) as String?;
  return path == null ? null : {'path': path, 'name': p.basename(path)};
}

Future<Json> source(String path) async => path.startsWith('content://') ? {'fd': await saf.getFileDescriptorAndroid(uri: path)} : {'input': path};

Future<bool> restoreFile(String input, String password) async {
  // Authenticates every record, including padding and EOF, before a destination is created.
  final info = await crypto({'op': 'probe', ...await source(input), 'password': password}) as Map;
  Json target;
  String? uri;
  if (Platform.isAndroid) {
    String? folder;
    try {
      folder = await native.invokeMethod<String>('privateFolder');
    } on PlatformException catch (e) {
      if (e.code == 'CANCELED') return false;
      rethrow;
    }
    if (folder == null) return false;
    final src = await source(input);
    late saf.CreatedFileAndroid created;
    try {
      created = await saf.createFileAndroid(parentUri: folder, fileName: info['name'] as String);
    } catch (_) {
      await native.invokeMethod('privateCloseFd', {'fd': src['fd']});
      rethrow;
    }
    uri = created.uri;
    target = {...src, 'outFd': created.fileDescriptor};
  } else {
    final dest = await crypto({'op': 'pick', 'name': info['name']}) as String?;
    if (dest == null) return false;
    if (await File(dest).exists()) throw const FormatException('請使用尚未存在的檔名。');
    target = {'input': input, 'out': dest};
  }
  try {
    await crypto({'op': 'open', ...target, 'password': password, 'expected': info});
    return true;
  } catch (_) {
    if (uri != null) await native.invokeMethod('privateDelete', {'uri': uri});
    rethrow;
  }
}

class QueueJob {
  final String id;
  final Json data;
  String phase;
  QueueJob(this.id, this.data, this.phase);
  bool get encrypted => data['encrypted'] == true;
  String get alias => data['alias'] as String;
  String get fingerprint => data['peer'] as String;
}

class PrivateQueue {
  static final instance = PrivateQueue._();
  PrivateQueue._();
  late Directory root;
  late String key;
  RandomAccessFile? _owner;
  final jobs = <QueueJob>[];
  Future<void>? _loading;
  Future<void> load() => _loading ??= _load().catchError((Object e) {
    _loading = null;
    throw e;
  });
  File file(String id, String ext) => File(p.join(root.path, '$id.$ext'));
  Future<void> _load() async {
    final dir = Platform.isAndroid
        ? await native.invokeMethod<String>('privateRoot')
        : p.join(Platform.environment['LOCALAPPDATA']!, 'LocalSend Private');
    root = await Directory(p.join(dir!, 'private-transfer-v1')).create(recursive: true);
    // A second process must never sweep another process's unfinished snapshot.
    if (_owner == null) {
      final lock = await File(p.join(root.path, 'queue.lock')).open(mode: FileMode.append);
      try {
        await lock.lock(FileLock.exclusive);
        _owner = lock;
      } catch (_) {
        await lock.close();
        throw const FormatException('另一個實例正在使用待發送佇列。');
      }
    }
    key = Platform.isAndroid
        ? (await native.invokeMethod<String>('privateKey'))!
        : await crypto({'op': 'device', 'path': p.join(root.path, 'device.key')}) as String;
    final entries = await root.list(followLinks: false).where((e) => e is File).cast<File>().toList();
    final names = RegExp(r'^([0-9a-f]{32})\.(ready|flight|sent)$');
    final loaded = <QueueJob>[];
    for (final f in entries) {
      final match = names.firstMatch(p.basename(f.path));
      if (match == null) continue;
      final raw = await crypto({'op': 'unwrap', 'key': key, 'text': await f.readAsString()});
      loaded.add(QueueJob(match[1]!, jsonDecode(raw as String) as Json, match[2]!));
    }
    // Only sweep after every manifest authenticated. An unreadable queue is never discarded.
    for (final f in entries) {
      final m = RegExp(r'^([0-9a-f]{32})\.(part|blob|new)$').firstMatch(p.basename(f.path));
      if (m != null && !loaded.any((j) => j.id == m[1])) await f.delete();
    }
    jobs
      ..clear()
      ..addAll(loaded);
  }

  Future<QueueJob> stage(Json input, String peer, String alias, bool encrypted, String password, bool remove) async {
    await load();
    final id = randomId(16), path = input['path'] as String;
    if (remove && jobs.any((j) => j.data['source'] == path)) throw const FormatException('已有工作等待刪除此來源。');
    final secret = encrypted ? password : randomId(32);
    var flags = 0, committed = false;
    try {
      final info =
          await crypto({'op': 'seal', ...await source(path), 'out': file(id, 'part').path, 'name': input['name'], 'password': secret}) as Map;
      if (remove && Platform.isAndroid) flags = (await native.invokeMethod<int>('privateHold', {'uri': path}))!;
      final data = <String, dynamic>{
        'peer': peer,
        'alias': alias,
        'encrypted': encrypted,
        if (!encrypted) ...{'password': secret, 'name': info['name'], 'size': info['size']},
        if (remove) ...{'source': path, 'digest': info['digest'], 'flags': flags},
      };
      final manifest = await crypto({'op': 'wrap', 'key': key, 'text': jsonEncode(data)}) as String;
      await file(id, 'new').writeAsString(manifest, flush: true);
      await file(id, 'part').rename(file(id, 'blob').path);
      await file(id, 'new').rename(file(id, 'ready').path);
      committed = true;
      final job = QueueJob(id, data, 'ready');
      jobs.add(job);
      return job;
    } finally {
      if (!committed) {
        for (final ext in ['part', 'blob', 'new']) {
          final f = file(id, ext);
          if (await f.exists()) await f.delete();
        }
        if (flags != 0) await native.invokeMethod('privateRelease', {'uri': path, 'flags': flags});
      }
    }
  }

  Future<void> phase(QueueJob j, String next) async {
    if (j.phase == next) return;
    await file(j.id, j.phase).rename(file(j.id, next).path);
    j.phase = next;
  }

  Future<void> finish(QueueJob j) async {
    if (j.phase != 'sent') throw StateError('未確認送達');
    final path = j.data['source'] as String?;
    if (path != null) {
      if (Platform.isAndroid) {
        final digest = await crypto({'op': 'hash', ...await source(path)});
        if (digest != j.data['digest']) throw const FormatException('原檔已改變，已保留。');
        if (await native.invokeMethod<bool>('privateDelete', {'uri': path}) != true) throw const FormatException('系統未允許刪除原檔。');
      } else if (await File(path).exists()) {
        await crypto({'op': 'remove', 'input': path, 'digest': j.data['digest']});
      }
    }
    await discard(j);
  }

  Future<void> discard(QueueJob j) async {
    if (Platform.isAndroid && (j.data['flags'] ?? 0) != 0) {
      await native.invokeMethod('privateRelease', {'uri': j.data['source'], 'flags': j.data['flags']});
    }
    // Removing the manifest first makes interrupted cleanup recoverable at next launch.
    await file(j.id, j.phase).delete();
    jobs.remove(j);
    final blob = file(j.id, 'blob');
    if (await blob.exists()) await blob.delete();
  }
}
