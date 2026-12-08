# LocalSend 私密文件传输

这是基于 LocalSend v1.19.0 的独立修改版。Windows 和 Android 共用附件格式和 Rust 加密实现。普通 LocalSend 接收端可以直接保存加密附件。解密需要把附件交给本修改版并输入原密码。

## 使用

1. 打开两端的 LocalSend，确保设备之间的 IP 地址和 LocalSend 端口可以互相访问。私密发送使用 HTTPS。此修改沿用 LocalSend 的发现和传输机制，两台设备只有互联网连接时，普通聊天应用也可以用来转发已经收到的加密附件。
2. 在发送端点击「加密传输」，选文件、输入两次密码，再选接收设备。「加密传输后删除源文件」适用于直接发送。接收端看到的是一个没有扩展名的随机文件名。
3. 在接收端点击「接收」里的「解密文件」，选收到的附件，输入密码并选保存位置。解密前程序会验证完整附件。保存过程中强行终止应用可能在所选的最终位置留下部分明文。
4. 延后发送时，加密文件勾选「待发送」，普通文件使用「普通文件待发送」。两类文件都以密文暂存。回到前台发现接收设备时，应用会询问是否现在发送。「管理待发送」可以手动发送、取消或在已经送达后重试清理。
5. 加密待发送任务在确认送达后删除内容仍匹配的源文件。普通待发送任务保留源文件，接收方直接收到普通文件。关闭应用造成送达结果未知时，重新发送可能让接收方收到第二份。
6. Windows 的开机自启动可在 LocalSend 设置中打开。Android 系统文件提供程序决定是否允许删除源文件，用户可以撤销授权。文件可能被其他程序同时写入时，应避免使用发送后自动删除。

## 附件格式和本地存储

每个附件使用新的 32 字节随机盐。Argon2id v1.3 固定使用 64 MiB 内存、3 次迭代、1 条并行通道，派生 Camellia-256-CTR 和 HMAC-SHA-256 的独立密钥。每页使用独立计数器区间，认证覆盖上下文、页号和密文。文件名、原始大小、内容摘要都放在认证加密的元数据页。总长度为 64 KiB 的倍数，仍会暴露大致大小及传输时间。这个自定义格式没有经过独立密码学审计。

暂存区只写附件密文和加密的任务信息。普通待发送任务使用独立随机密钥，发送时流式还原。解密、收件和原文件是用户可见的持久文件。本修改关闭应用内传输历史，接收端、操作系统、备份、文件提供程序和底层存储可能各自保留记录或副本。删除采用文件系统的删除语义。

## 从源码构建

Flutter 版本见 `.fvmrc`。Windows 需要 Visual Studio 的 C++ 桌面工作负载和 Rust MSVC 工具链。Android 需要 Android SDK、NDK、与 Gradle 兼容的 JDK 和 Rust Android 目标。默认由 Cargokit 从当前源码编译 Rust 库。

```powershell
cd app
flutter pub get
flutter build windows --release
flutter build apk --release --target-platform android-arm64,android-x64
```

Android release 构建前请依照 `app/android/app/build.gradle` 设置自己的发布签名，可使用 `app/android/key.properties`。更新已安装的 APK 需要沿用相同证书。Windows 分发时要保留 Release 文件夹里的 DLL 和 data 目录。

附件实现和回归测试位于 `packages/private_transfer`，队列和界面位于 `app/lib/private_transfer`，Android 文件和密钥访问位于 `MainActivity.kt`。
