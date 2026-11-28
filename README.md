# 密文伪装 Pro (TextCipher Pro)

一款纯离线、零权限的 Android 任意文本伪装加密工具，基于 **Android 原生 AES-256-GCM** 加密引擎，可将任意文本（中文、英文、代码、Emoji）加密并伪装成任意指定字符或词句的外观（例如使用单个字母 `a` 加密，输出结果在视觉上完全呈现为一串 `aaaa...`）。

## 主要特性

- **原生 AES-256-GCM 认证加密**
  - 使用 Android 原生 `javax.crypto.Cipher` (`AES/GCM/NoPadding`, 128-bit Auth Tag)。
  - 采用 RFC 2898 `PBKDF2-HMAC-SHA256`（60,000 次迭代）结合 96-bit 随机盐与 96-bit 随机 IV 派生 256 位密钥，相同明文每次加密结果均不相同，篡改或口令错误直接拒绝解密。
- **双模式任意文本伪装**
  - **纯外观隐写模式**：支持单字符载体（如 `a`、`🐟`）或任意词句，输出视觉上完全只由载体构成。
  - **纯可见进制模式**：不使用任何不可见字符，抗聊天软件过滤；解密时自动识别模式。
- **底部三栏应用框架**
  - **加解密**：加密/解密切换、载体预设、可选附加口令、原生剪贴板一键粘贴复制、送去反向验证。
  - **历史记录**：本地持久化存储（`SharedPreferences`），支持搜索、按类型筛选、查看 AES IV 与字节详情、一键载入复用、单条删除与清空。
  - **公告与设置**：内置版本/安全/指南公告中心（支持未读红点与分类筛选）、外观设置与内核信息。
- **启动前免责声明**
  - 首次进入软件前强制弹出免责声明弹窗，支持勾选同意后进入或直接退出，并提供**「下次进入不再提醒」**开关（可在设置页随时恢复）。
- **个性化与国际化**
  - 全局字体大小无级调节（`12px–19px` + 四档快捷字号）。
  - 白天 / 夜间双主题，自动联动 Android 原生状态栏与导航栏配色。
  - 内置 5 种语言完整本地化（简体中文、繁體中文、English、日本語、한국어），覆盖免责声明与全部页面。
- **零联网权限**：`AndroidManifest.xml` 未申请任何敏感或网络权限，全部数据严格留在本机。

## 下载安装

前往本仓库的 [Releases](../../releases) 页面下载最新版的 `TextCipher-AES.apk`，传至 Android 7.0+ 设备直接安装即可。

## 目录结构

```text
├── AndroidManifest.xml                                 # 应用清单（零权限、Android 7.0+）
├── assets/index.html                                   # 移动端三栏界面、多语言与 WebCrypto 回退
├── res/                                                # 图标（mdpi~xxxhdpi）与深色主题样式
├── src/com/antigravity/textcipher/
│   ├── AesCryptoEngine.java                            # 原生 AES-256-GCM + PBKDF2 加密与伪装编码
│   └── MainActivity.java                               # WebView 宿主与原生桥接（加解密/剪贴板/存储/主题）
└── build-apk.ps1                                       # Windows 一键编译与签名脚本
```

## 本地构建

需提前安装 JDK 17 与 Android SDK（`platforms;android-34`、`build-tools;34.0.0`），并配置 `JAVA_HOME` 与 `ANDROID_HOME` 环境变量后运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\build-apk.ps1
```
