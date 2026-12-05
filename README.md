# 密文伪装 Pro (TextCipher Pro)

一款纯离线、零权限的 Android 任意文本伪装加密工具，基于 **Android 原生 AES-256-GCM** 加密引擎，可将任意文本（中文、英文、代码、Emoji）加密并伪装成任意指定字符或词句的外观（例如使用单个字母 `a` 加密，输出结果在视觉上完全呈现为一串 `aaaa...`）。

## 主要特性

- **多算法认证对称加密（自由切换，解密自动识别）**
  - **AES-256-GCM**：原生 `AES/GCM/NoPadding`（128-bit Auth Tag）。
  - **ChaCha20-Poly1305**：标准 RFC 8439 实现（通过 RFC 8439 官方向量验证）。
  - **Twofish-256-CTR + HMAC-SHA256**：标准 Schneier Twofish-256（通过官方 KAT 向量验证）。
  - **国密 SM4-CTR + HMAC-SHA256**：标准 GB/T 32907-2016（通过国标官方向量验证）。
  - 统一采用 RFC 2898 `PBKDF2-HMAC-SHA256`（60,000 次迭代）+ 96-bit 随机盐 + 96-bit 随机 IV，篡改或错口令立即拦截。
- **全套进制与文本编码（支持标准直出或叠加载体文本伪装）**
  - **进制编码**：**二进制**（8-bit Binary）、**八进制**（000–377 Octal）、**十进制**（0–255 Decimal）、**十六进制**（Hex）。
  - **常用编码**：**Base64**（RFC 4648）、**URL 编码**（RFC 3986）。
- **双模式任意文本伪装**
  - **纯外观隐写模式**：支持单字符载体（如 `a`、`🐟`）或任意词句，输出视觉上完全只由载体构成。
  - **纯可见进制模式**：不使用任何不可见字符，抗聊天软件过滤；解密时自动识别模式。
- **液态玻璃（Liquid Glass）交互体系**
  - 底部三栏悬浮胶囊与首页「文本 / 文件」「加密 / 解密」模式切换框全面采用液态玻璃弹性折射水珠滑块，均支持轻点切换与按住左右跟手滑动切换。
  - **加解密（文本 / 文件双工作台）**：
    - **文本加解密**：加密/解密切换、4 种对称加密 + 4 种进制编码 + 2 种常用编码自由选择、载体预设、可选附加口令、原生剪贴板一键粘贴复制、一键转发好友与送去反向验证。
    - **文件加解密 & 图片伪装（图种）**：64KB 流式分块加密（支持大文件不爆内存、实时进度与取消），兼容全部 4 种对称算法与自动识别，原始文件名加密隐藏；支持一键**伪装成普通 `.jpg` 照片（Polyglot 图种）**（可选相册封面或内置风景封面），零存储权限 SAF 保存与转发好友。
  - **历史记录**：本地持久化存储（`SharedPreferences`），支持搜索、按类型筛选、查看 IV 与字节详情、一键载入复用、单条删除与清空；支持**导出为本地 TXT / JSON 文件**（Android SAF 零权限保存），以及**一键以文本或文件附件转发给朋友**。
  - **设置（极简分组入口 + 推入式二级子页）**：将白天/夜间双主题、全局字号调节与**自定义背景图片（原生相册选图 / 精选氛围背景 / 遮罩虚化与卡片透明度）**统一整合为**「主题」**子页；另含 20 国语言切换、隐私与数据管理、安全机制说明、关于与特别感谢（连续点击 5 次可解锁 Gemini 4 Neon 2D 物理引擎交互彩蛋）。
- **启动前免责声明**
  - 首次进入软件前强制弹出免责声明弹窗，支持勾选同意后进入或直接退出，并提供**「下次进入不再提醒」**开关（可在设置页随时恢复）。
- **个性化与国际化**
  - 全局字体大小无级调节（`12px–19px` + 四档快捷字号）。
  - 白天 / 夜间双主题，自动联动 Android 原生状态栏与导航栏配色。
  - 内置 **20 种语言**完整本地化（简中、繁中、English、日本語、한국어、Français、Deutsch、Español、Português、Русский、Italiano、العربية、हिन्दी、ไทย、Tiếng Việt、Bahasa Indonesia、Türkçe、Nederlands、Polski、Українська）。
- **零联网权限**：`AndroidManifest.xml` 未申请任何敏感或网络权限，全部数据严格留在本机。

## 下载安装

前往本仓库的 [Releases](../../releases) 页面下载最新版的 `TextCipher-AES.apk`，传至 Android 7.0+ 设备直接安装即可。

## 目录结构

```text
├── AndroidManifest.xml                                 # 应用清单（零权限、Android 7.0+、只读 ShareFileProvider）
├── assets/index.html                                   # 移动端三栏界面（加解密 / 历史记录 / 设置）、五国语言与回退
├── res/                                                # 高清图标（mdpi~xxxhdpi）与主题样式
├── src/com/antigravity/textcipher/
│   ├── AesCryptoEngine.java                            # 多算法调度（AES-256-GCM / ChaCha20 / Twofish / SM4）与全进制/常用编码
│   ├── ChaCha20Poly1305.java                           # 标准 RFC 8439 ChaCha20-Poly1305 AEAD 实现
│   ├── TwofishEngine.java                              # 标准 Bruce Schneier Twofish-256 分组密码与 CTR 实现
│   ├── Sm4Engine.java                                  # 国标 GB/T 32907-2016 国密 SM4 分组密码与 CTR 实现
│   ├── ShareFileProvider.java                          # 零依赖只读文件分享 ContentProvider
│   └── MainActivity.java                               # WebView 宿主与原生桥接（加解密/剪贴板/SAF导出/系统分享/主题）
└── build-apk.ps1                                       # Windows 一键编译与签名脚本
```

## 本地构建

需提前安装 JDK 17 与 Android SDK（`platforms;android-34`、`build-tools;34.0.0`），并配置 `JAVA_HOME` 与 `ANDROID_HOME` 环境变量后运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\build-apk.ps1
```
