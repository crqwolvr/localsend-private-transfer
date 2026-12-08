import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:localsend_app/model/cross_file.dart';
import 'package:localsend_app/private_transfer/queue.dart';
import 'package:localsend_app/provider/favorites_provider.dart';
import 'package:localsend_app/provider/network/nearby_devices_provider.dart';
import 'package:localsend_app/provider/network/send_provider.dart';
import 'package:localsend_isolates/model/device.dart';
import 'package:localsend_isolates/model/file_type.dart';
import 'package:refena_flutter/refena_flutter.dart';

bool get privatePlatform => Platform.isWindows || Platform.isAndroid;
final _queue = PrivateQueue.instance;
bool _busy = false;
final _working = ValueNotifier<String?>(null);
final _seen = <String>{};
Future<void> _run(BuildContext c, Future<void> Function() task) async {
  if (_busy) return;
  _busy = true;
  try {
    await task();
  } catch (e) {
    if (c.mounted) _message(c, e is FormatException ? e.message : '操作未完成。请检查文件权限、存储空间和设备连接。');
  } finally {
    _working.value = null;
    _busy = false;
  }
}

void _message(BuildContext c, String s) {
  ScaffoldMessenger.of(c).showSnackBar(SnackBar(content: Text(s)));
}

Future<bool> _ask(BuildContext c, String title, String detail, String accept) async =>
    await showDialog<bool>(
      context: c,
      builder: (d) => AlertDialog(
        title: Text(title),
        content: Text(detail),
        actions: [
          TextButton(onPressed: () => Navigator.pop(d, false), child: const Text('稍后')),
          FilledButton(onPressed: () => Navigator.pop(d, true), child: Text(accept)),
        ],
      ),
    ) ??
    false;

class _Options {
  final String password;
  final bool pending, remove;
  _Options(this.password, this.pending, this.remove);
}

class _PasswordDialog extends StatefulWidget {
  final bool decrypt;
  const _PasswordDialog({required this.decrypt});
  @override
  State<_PasswordDialog> createState() => _PasswordState();
}

class _PasswordState extends State<_PasswordDialog> {
  final password = TextEditingController(), again = TextEditingController();
  bool pending = false, remove = false;
  String? error;
  @override
  void dispose() {
    password.dispose();
    again.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext c) => AlertDialog(
    title: Text(widget.decrypt ? '解密文件' : '加密传输'),
    content: SingleChildScrollView(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          TextField(
            controller: password,
            obscureText: true,
            enableSuggestions: false,
            autocorrect: false,
            autofocus: true,
            decoration: InputDecoration(labelText: '密码', errorText: error),
          ),
          if (!widget.decrypt) ...[
            TextField(
              controller: again,
              obscureText: true,
              enableSuggestions: false,
              autocorrect: false,
              decoration: const InputDecoration(labelText: '再次输入密码'),
            ),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('待发送（Pending to send）'),
              value: pending,
              onChanged: (b) => setState(() {
                pending = b!;
                if (pending) remove = true;
              }),
            ),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('加密传输后删除源文件'),
              subtitle: const Text('仅在接收端确认接收成功后删除'),
              value: remove,
              onChanged: pending ? null : (b) => setState(() => remove = b!),
            ),
          ],
        ],
      ),
    ),
    actions: [
      TextButton(onPressed: () => Navigator.pop(c), child: const Text('取消')),
      FilledButton(
        onPressed: () {
          final p = password.text;
          if (p.isEmpty || (!widget.decrypt && (p.runes.length < 8 || again.text != p))) {
            setState(() => error = widget.decrypt ? '请输入密码' : '请输入至少 8 个字符，两次输入须一致');
            return;
          }
          Navigator.pop(c, _Options(p, pending, remove));
        },
        child: const Text('继续'),
      ),
    ],
  );
}

Map<String, Device> _online(BuildContext c) => Map.fromEntries(
  c.ref.read(nearbyDevicesProvider).devices.entries.where((e) => e.value.https && e.value.ip != null && e.value.fingerprint.isNotEmpty),
);
Future<(String, String)?> _target(BuildContext c, bool pending) async {
  final available = _online(c);
  final peers = <String, String>{
    if (pending)
      for (final f in c.ref.read(favoritesProvider)) f.fingerprint: f.alias,
    for (final d in available.values) d.fingerprint: d.alias,
  };
  return showDialog<(String, String)>(
    context: c,
    builder: (d) => SimpleDialog(
      title: const Text('选择接收设备'),
      children: [
        for (final e in peers.entries)
          ListTile(
            title: Text(e.value),
            subtitle: Text(available.containsKey(e.key) ? '附近设备' : '收藏设备 · 离线'),
            onTap: () => Navigator.pop(d, (e.key, e.value)),
          ),
        if (pending) ListTile(title: const Text('下次发现设备时再选'), onTap: () => Navigator.pop(d, ('', '待选设备'))),
        if (!pending && peers.isEmpty) const Padding(padding: EdgeInsets.all(20), child: Text('未发现启用 HTTPS 的附近设备。可先加入待发送，或在 LocalSend 中刷新。')),
        TextButton(onPressed: () => Navigator.pop(d), child: const Text('取消')),
      ],
    ),
  );
}

Future<void> _send(BuildContext c, QueueJob j, Device d) async {
  if (!d.https || (j.fingerprint.isNotEmpty && d.fingerprint != j.fingerprint)) throw const FormatException('接收端身份不符。');
  final blob = _queue.file(j.id, 'blob');
  final notifier = c.ref.notifier(sendProvider);
  String? stream, sessionId;
  bool delivered = false;
  try {
    if (!j.encrypted) {
      await crypto({'op': 'probe', 'input': blob.path, 'password': j.data['password']});
      stream = await crypto({'op': 'register', 'input': blob.path, 'password': j.data['password']}) as String;
    }
    final file = CrossFile(
      name: j.encrypted ? j.id : j.data['name'] as String,
      fileType: FileType.other,
      size: j.encrypted ? await blob.length() : j.data['size'] as int,
      path: stream ?? blob.path,
      asset: null,
      bytes: null,
      thumbnail: null,
      lastModified: null,
      lastAccessed: null,
    );
    await _queue.phase(j, 'flight');
    _working.value = '等待接收方确认并传输…';
    await notifier.startSession(
      target: d,
      files: [file],
      background: true,
      onFileDelivered: () => delivered = true,
      onPrivateSession: (s) => sessionId = s,
    );
    if (!delivered) {
      await _queue.phase(j, 'ready');
      throw const FormatException('未确认送达，已保留原文件及待发送任务。');
    }
    await _queue.phase(j, 'sent');
    try {
      await _queue.finish(j);
    } catch (_) {
      throw const FormatException('接收方已确认送达，源文件或队列清理尚未完成。请在「管理待发送」重试清理。');
    }
    if (c.mounted) _message(c, '已送达，待发送副本已清除。');
  } finally {
    if (stream != null) await crypto({'op': 'unregister', 'token': stream});
    if (sessionId != null) notifier.closeSession(sessionId!);
  }
}

Future<void> _compose(BuildContext c, bool encrypted) async {
  final src = await pickSource();
  if (src == null || !c.mounted) return;
  final opts = encrypted ? await showDialog<_Options>(context: c, builder: (_) => const _PasswordDialog(decrypt: false)) : _Options('', true, false);
  if (opts == null || !c.mounted) return;
  final target = await _target(c, opts.pending);
  if (target == null || !c.mounted) return;
  final online = _online(c);
  _working.value = '正在加密并验证暂存文件…';
  final j = await _queue.stage(src, target.$1, target.$2, encrypted, opts.password, opts.remove);
  if (!c.mounted) return;
  if (!opts.pending && online[target.$1] != null) {
    await _send(c, j, online[target.$1]!);
    return;
  }
  for (final d in online.values) {
    _seen.add('${j.id}/${d.fingerprint}');
  }
  _message(c, '已加密暂存。设备上线后将询问是否发送。');
}

Future<void> _restore(BuildContext c) async {
  final src = await pickSource();
  if (src == null || !c.mounted) return;
  final opts = await showDialog<_Options>(context: c, builder: (_) => const _PasswordDialog(decrypt: true));
  if (opts == null) return;
  _working.value = '正在验证附件并解密…';
  final ok = await restoreFile(src['path'] as String, opts.password);
  if (ok && c.mounted) _message(c, '文件已验证并解密。');
}

Future<void> _confirmSend(BuildContext c, QueueJob j, Device d) async {
  final question = j.phase == 'flight' ? '上次传输的送达状态未知，可能重复发送。' : '将发送到 ${d.alias}。';
  if (await _ask(c, '是否现在上传？', question, '发送给 ${d.alias}') && c.mounted) await _send(c, j, d);
}

Future<void> _manager(BuildContext c) async {
  await _queue.load();
  if (!c.mounted) return;
  final j = await showDialog<QueueJob>(
    context: c,
    builder: (d) => SimpleDialog(
      title: const Text('待发送'),
      children: [
        if (_queue.jobs.isEmpty) const Padding(padding: EdgeInsets.all(20), child: Text('没有待发送任务')),
        for (final job in _queue.jobs)
          ListTile(
            title: Text('${job.encrypted ? "加密" : "普通"} · ${job.alias}'),
            subtitle: Text(job.phase == 'sent' ? '已送达，待清理' : job.id.substring(0, 8)),
            onTap: () => Navigator.pop(d, job),
          ),
      ],
    ),
  );
  if (j == null || !c.mounted) return;
  final action = await showDialog<int>(
    context: c,
    builder: (d) => SimpleDialog(
      title: Text(j.alias),
      children: [
        ListTile(title: Text(j.phase == 'sent' ? '重试清理' : '现在发送'), onTap: () => Navigator.pop(d, 1)),
        ListTile(title: const Text('移除任务，保留源文件'), onTap: () => Navigator.pop(d, 2)),
      ],
    ),
  );
  if (action == null || !c.mounted) return;
  if (action == 2) {
    if (await _ask(c, '移除待发送任务？', '将清除本机暂存副本。', '移除')) await _queue.discard(j);
  } else if (j.phase == 'sent') {
    await _queue.finish(j);
  } else {
    var d = _online(c)[j.fingerprint];
    if (j.fingerprint.isEmpty) {
      final target = await _target(c, false);
      if (target != null && c.mounted) d = _online(c)[target.$1];
    }
    if (d == null) {
      if (c.mounted) _message(c, '设备尚未连接');
      return;
    }
    if (c.mounted) await _confirmSend(c, j, d);
  }
}

class PrivateButtons extends StatelessWidget {
  final bool receive;
  const PrivateButtons({super.key, this.receive = false});
  @override
  Widget build(BuildContext c) {
    if (!privatePlatform) return const SizedBox.shrink();
    if (receive) {
      return OutlinedButton.icon(onPressed: () => _run(c, () => _restore(c)), icon: const Icon(Icons.lock_open), label: const Text('解密文件'));
    }
    return Wrap(
      alignment: WrapAlignment.center,
      spacing: 8,
      runSpacing: 4,
      children: [
        FilledButton.icon(onPressed: () => _run(c, () => _compose(c, true)), icon: const Icon(Icons.lock_outline), label: const Text('加密传输')),
        OutlinedButton(onPressed: () => _run(c, () => _compose(c, false)), child: const Text('普通文件待发送')),
        TextButton(onPressed: () => _run(c, () => _manager(c)), child: const Text('管理待发送')),
      ],
    );
  }
}

class QueueMonitor extends StatefulWidget {
  const QueueMonitor({super.key});
  @override
  State<QueueMonitor> createState() => _MonitorState();
}

class _MonitorState extends State<QueueMonitor> {
  Timer? timer;
  @override
  void initState() {
    super.initState();
    if (privatePlatform) timer = Timer.periodic(const Duration(seconds: 4), (_) => _tick());
  }

  Future<void> _tick() async {
    if (_busy || !mounted || WidgetsBinding.instance.lifecycleState != AppLifecycleState.resumed || ModalRoute.of(context)?.isCurrent != true) return;
    await _run(context, () async {
      await _queue.load();
      if (!mounted || ModalRoute.of(context)?.isCurrent != true) return;
      final online = _online(context);
      final pairs = <String>{
        for (final j in _queue.jobs)
          for (final d in online.values) '${j.id}/${d.fingerprint}',
      };
      _seen.removeWhere((k) => !pairs.contains(k));
      for (final j in _queue.jobs.toList()) {
        if (j.phase == 'sent') continue;
        for (final d in online.values) {
          if (j.fingerprint.isNotEmpty && d.fingerprint != j.fingerprint) continue;
          if (!_seen.add('${j.id}/${d.fingerprint}')) continue;
          await _confirmSend(context, j, d);
          return;
        }
      }
    });
  }

  @override
  void dispose() {
    timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext c) => ValueListenableBuilder<String?>(
    valueListenable: _working,
    builder: (c, s, _) => s == null
        ? const SizedBox.shrink()
        : Align(
            alignment: Alignment.bottomCenter,
            child: Material(
              elevation: 4,
              child: Padding(
                padding: const EdgeInsets.all(10),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)),
                    const SizedBox(width: 10),
                    Text(s),
                  ],
                ),
              ),
            ),
          ),
  );
}
