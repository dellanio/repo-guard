<div align="center">

<img src="assets/logo.png" alt="repo-guard 标志" width="128" />

# repo-guard (repoguard)

**面向 Git 仓库的本地发布前安全与隐私关口：密钥与历史记录、禁止提交的文件、安全默认值、有风险的代码模式、GitHub Actions、依赖与许可证、包来源与哈希值、个人数据、作者与 AI 痕迹、不可见字符、隐藏元数据、隐私政策、Android 源码与已发布的 APK/AAB，以及 GitHub 仓库设置，汇总为一个结论**

[![Release](https://img.shields.io/github/v/release/dellanio/repo-guard?style=flat)](https://github.com/dellanio/repo-guard/releases)
[![CI](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-下载与快速开始)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-下载与快速开始)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-安全与隐私模型)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)
[![Checks](https://img.shields.io/badge/Checks-131%20rules%20%C2%B7%2025%20connectors-6f42c1.svg?style=flat)](#概览)

*在推送之前、仓库公开之前或在 CI 中运行它。repo-guard 只读取仓库，从不运行仓库中的任何内容，并告诉你是否可以安全发布。*

[English](README.md) · [Português](README.pt-BR.md) · [Español](README.es.md) · [Français](README.fr.md) · **简体中文**

</div>

---

## ⚡ 问题

仓库的泄露方式，只看最新一次提交是发现不了的：

- 在最后一次提交中删除的令牌**仍然留在历史记录中**以及 Git Notes 里，任何人克隆仓库后都能读到；
- 一次不经意的 `git add .` 就会把 `.env` 文件、签名密钥、`local.properties` 和构建产物提交进去；
- 一个用调试密钥签名的 APK 被附加到公开的 Release 上，因为工作流在缺少签名密钥时悄悄回退到了 debug 构建；
- 某个配置文件悄悄关闭了 TLS 证书验证，重新启用了 TLS 1.0，或者固定了一份会丢掉后量子保护的密钥交换列表；
- 没有锁文件的 Gradle 或 npm 项目，被一个从未读取其依赖的工具判定为“干净”；
- 个人电子邮件、用户路径和税号留在历史记录里，GPS 坐标藏在截图中，AI 智能体的文件夹和对话记录随代码一起被提交；
- GitHub Actions 按标签引用或存在脚本注入风险，主分支没有保护，密钥扫描处于关闭状态；
- Semgrep、Bandit 等扫描器的行内抑制注释会让发现静默，却没有记录是谁决定的、为什么这么做。

每一项都需要不同的工具、不同的配置，以及不同的结果解读方式。而一个无法检查某项内容的工具，往往什么也不会说。

---

## 💡 解决方案：repo-guard

**repo-guard**（`repoguard`）是一个单文件命令行程序，它对仓库运行一组检查，并回答一个问题：**这个仓库可以发布吗？**

repo-guard 提供 **25 个连接器和 131 条规则**，通过四个命令使用：`repoguard scan`（仓库本身，离线）、`repoguard github check`（GitHub 上的仓库设置）、`repoguard github content`（仓库在 Git 之外公开的内容）和 `repoguard artifact check`（已发布的 APK 和 AAB 文件）。

1. **检查 Git 保存的一切内容：** 当前工作树、历史中的每一次提交以及 Git Notes。
2. **运行原生检查和固定版本的外部扫描器**（Gitleaks、Opengrep、Safe Anything、zizmor、actionlint 和 OSV-Scanner），每个都相互隔离、离线运行并有时间限制。
3. **应用策略：** 配置档（`poc`、`standard`、`production`）、仓库可见性（公开或私有）以及有时限的例外（waiver）。
4. **给出结论和退出码**，供 CI 使用，并提供文本、JSON 或 Markdown 格式的报告。

> **失败即关闭（fail closed）：** 无法运行的检查绝不会显示为 `ok`。缺少工具、崩溃或超时都会变成 `not_verified`（未验证），结论中会如实说明。

---

## 📸 报告示例

以下是 `repoguard scan --format text` 的真实输出节选，运行于一个小型演示仓库：其中提交了一个 `.env`（虚构的值）、一个启用 TLS 1.0 的 nginx 文件、一个使用未固定 action 的工作流，并且没有 `SECURITY.md` 和许可证。为便于阅读已作精简（`[...]` 表示省略的行）。该次运行未安装外部工具，所以报告也展示了失败即关闭的行为：`secrets` 是 `not_verified`，绝不是 `ok`。结论为 `unsafe`（退出码 `1`）。

```text
repoguard 1.0.0 — 档位 standard，可见性：私有
技术栈：github_actions

安全： 不安全
发布： 不适用（私有仓库）
管理： 正常

== 发现项 — 安全（5） ==
[high] error — forbidden-files.committed-env — .env
    已提交的 `.env` 文件
    证据： .env
    修复方法： 将该文件从 Git 中移除，把 `.env` 加入 `.gitignore`，只保留带占位符的 `.env.example`。
[medium] warning — actions.unpinned-action — .github/workflows/ci.yml:7
    action 未按哈希固定
    证据： actions/checkout@v4
    修复方法： 将每个 action 固定到 40 位字符的提交 SHA 哈希，并在注释中保留版本号。
[medium] warning — secure-defaults.legacy-tls-protocol — deploy/nginx.conf:3
    启用了旧版 TLS 协议或排除了 TLS 1.3
    证据： ssl_protocols TLSv1
    修复方法： 删除显式配置并使用服务器默认值，或只列出 `TLSv1.2` 和 `TLSv1.3`（最低 TLS 1.2，并允许 TLS 1.3）。
[...]

== 发现项 — 发布（1） ==
[high] warning — licenses.missing-license — tracked
    仓库没有许可证
    证据： 仓库根目录没有许可证文件（LICENSE、LICENCE、COPYING 或 UNLICENSE）
    修复方法： 添加 `LICENSE` 文件，选用一种 SPDX 许可证。

== 发现项 — 管理（5） ==
[low] warning — hygiene.missing-security-md — tracked
    没有 `SECURITY.md`
    证据： 根目录或 .github/ 中没有 SECURITY.md
    修复方法： 创建 `SECURITY.md`，写明报告渠道和后续流程。
[...]

== 未验证 ==
- [secrets] 整个校验器: repo-guard 的工具文件夹中没有安装 gitleaks 8.30.1；请运行 `repoguard doctor --install`
[...]
```

用 `--lang pt-BR|es|fr|zh-CN` 切换其他语言，用 `--format json` 或 `--format markdown` 生成供工具和 CI 摘要使用的输出（见[报告格式](#报告格式)）。当某项必需的检查没有完成时，无论结论如何，摘要都会以列出相关连接器的 `覆盖情况：` 行开头。

---

## 🚀 主要特性

- 📦 **单一二进制文件，使用 Rust 编写：** 无需运行时、无需安装程序、无需管理员权限。可在 Windows x64、Linux x64 和 Linux ARM64 上运行。
- 🛡️ **从不执行被扫描的仓库：** 不运行构建脚本，不触发钩子，也不调用 `git` 二进制文件。Git 通过 [gix](https://github.com/GitoxideLabs/gitoxide) 在进程内读取。
- 🔌 **默认离线扫描：** 除非传入 `--github OWNER/REPO`，`scan` 从不访问网络；仅有 `.repoguard.yml` 中的 `github.repo` 绝不会让它联网。除此之外，只有 `github check`（读取 `api.github.com`）和 `doctor`（`--install` 和 `--update-db`）会使用网络。
- 🔐 **经过验证的外部工具：** 内置清单为每个平台固定了每个工具的版本、URL 和 SHA-256。在打开安装包之前先校验哈希，不匹配则不安装任何内容。
- 🙈 **密钥不会离开扫描器：** Gitleaks 只写出每个发现的规则、文件、行和列，从不写出值，报告中用 `[REDACTED:gitleaks:<rule>]` 代替。
- 🚫 **被扫描的仓库无法悄悄关闭检查：** 其 `.gitleaks.toml`、`.gitleaksignore` 以及行内的 Gitleaks 抑制注释都会被忽略。`.repoguard.yml` 中的 `disabled:` 和 `ignored:` 确实存在，但它们从扫描中去掉的内容会显示为 `not_verified`（退出码 `2`），绝不会是 `safe`。要接受它，请使用带有作者、原因和到期日期（最长 90 天）的 waiver。
- 🧭 **区分公开与私有：** 有些检查只有在仓库已经公开或即将公开时才有意义。
- 🧩 **每项检查一个文件夹：** 每个连接器位于 `src/conectores/<id>/`，规则用 YAML 编写；目录在构建时生成。参见[连接器指南](docs/connectors.md)。
- 🧾 **机器可读的输出：** 带有 `schema_version` 的 JSON、稳定的规则 id，以及为 CI 设计的退出码。
- 🏷️ **可验证的发布：** 每个 [Release](https://github.com/dellanio/repo-guard/releases) 都附带 `SHA256SUMS`、CycloneDX SBOM 和构建来源证明，可用 `gh attestation verify` 校验。
- 🐙 **`github check`：** 通过 GitHub REST API 读取仓库设置：分支保护与规则集、密钥扫描与推送保护、Dependabot、Actions 令牌、运行器、发布标签、code scanning、部署密钥、webhook、SHA 固定和外部协作者。
- 📱 **`artifact check`：** 检查实际发布的 APK 和 AAB（调试证书、debuggable 标志、签名方案），而不仅仅是源码。
- 🌍 **5 种语言的报告：** English、Português (pt-BR)、Español、Français 和 简体中文，使用 `--lang`。

---

## 🧰 repo-guard 安装并运行的工具

除了用 Rust 写在二进制里的自有检查之外，repo-guard 还会安装并运行下列第三方程序。这是完整清单：不会下载或运行其他任何东西，从不调用 `git` 可执行文件，也从不运行被扫描仓库中的代码。

| 工具 | 版本 | 使用者 | 在其中的作用 | 安装后大小（Windows x64） | 许可证 | 安装方式 |
|---|:---:|---|---|---|---|---|
| [Gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | `secrets` | 工作树、完整历史和 Git Notes 中的密钥 | 22 MB | MIT | `doctor --install` |
| [Opengrep](https://github.com/opengrep/opengrep) | 2.1.0 | `sast`、`secure-defaults`（应用代码） | Go、Python、JS/TS、Java/Kotlin 和 C# 中的弱加密与 TLS 退化，使用为 repo-guard 编写的规则 | 200 MB | LGPL-2.1 | `doctor --install` |
| [Safe Anything](https://github.com/erkamyaman/safe-anything) | 1.2.1 | `patterns` | 代码和配置中的风险模式 | 5 MB | MIT | `doctor --install` |
| [zizmor](https://github.com/zizmorcore/zizmor) | 1.33.1 | `actions` | GitHub Actions 工作流和 Dependabot 配置的安全审计 | 36 MB | MIT | `doctor --install` |
| [actionlint](https://github.com/rhysd/actionlint) | 1.7.12 | `actions` | 工作流中的语法和类型错误 | 6 MB | MIT | `doctor --install` |
| [OSV-Scanner](https://github.com/google/osv-scanner) | 2.7.1 | `dependencies` | 基于本地 OSV 数据库检查锁文件中的已知漏洞和恶意包 | 57 MB | Apache-2.0 | `doctor --install` |
| apksigner | 来自你的 Android SDK | `android-artifact` | 已发布 `.apk` 的签名方案和证书 | — | Apache-2.0 | **不会安装**：仅当它在 `PATH` 或 SDK 的 `build-tools`（`ANDROID_HOME`、`ANDROID_SDK_ROOT`）中时使用；没有它，这部分为 `not_verified` |
| OSV 数据库（数据，不是程序） | 由你更新 | `dependencies` | 每个生态一个 zip（npm、PyPI、Go、Packagist、Maven、RubyGems、crates.io、NuGet） | 约 312 MB | 取决于数据来源（[osv.dev](https://osv.dev)） | `doctor --install`、`doctor --update-db` |

**如何安装：** `repoguard doctor --install` 只下载缺失的部分，通过 HTTPS 从各项目自己的 GitHub Release 获取。编译进二进制的清单为每个平台的每个包固定版本、URL 和 SHA-256；打开压缩包之前先校验哈希，不匹配则什么都不安装。不需要管理员权限。`PATH` 中同名工具的副本会被忽略。

**如何运行：** 每个工具都在独立进程中运行，使用干净的环境、时间限制和输出上限，结束时终止其整个子进程树；工作目录是被扫描仓库之外的临时文件夹（为空，或只含该副本），处理的是扫描范围内文件的副本。被扫描仓库自己的工具配置（`.gitleaks.toml`、`.gitleaksignore`、Semgrep/Opengrep 规则等）从不交给这些工具，每个工具在有离线模式时都以离线模式运行（zizmor、OSV-Scanner、Safe Anything），并且只使用本地规则（Opengrep、Gitleaks）。

**缺少工具时：** 依赖它的连接器结果为 `not_verified`，绝不是 `ok`，裁决中也会说明。文件夹、大小和环境变量见[外部工具](#外部工具)和[漏洞数据库](#漏洞数据库)。

---

## 🔍 repo-guard 检查什么

每条发现都包含规则 id、严重级别、说明（`why`）、修复方法（`how_to_fix`）、确认方法（`how_to_verify`）以及主要来源。`repoguard explain <rule>` 会将这些全部打印出来。

**严重级别：** 🔴 严重 · 🟠 高 · 🟡 中 · 🔵 低 · ⚪ 信息 · 🌐 = 仅对公开仓库评估（`--public`）。

### 概览

| 连接器 | 覆盖内容 | 引擎 | 运行时机 | 规则数 |
|---|---|---|---|:---:|
| [`secrets`](#secrets密钥gitleaks-8301) | 当前代码、历史记录和 Git Notes 中的凭据 | Gitleaks 8.30.1 | 始终运行 | 2 |
| [`forbidden-files`](#forbidden-files不应纳入版本控制的文件) | 密钥、`.env`、构建产物、智能体文件夹等不应纳入版本控制的文件 | 原生 | 始终运行 | 9 |
| [`secure-defaults`](#secure-defaults安全默认值的退化) | TLS 验证被关闭、旧版 TLS、固定的密钥交换列表、被削弱的默认值 | 原生 + Opengrep 2.1.0 | 始终运行 | 5 |
| [`hygiene`](#hygiene仓库规范) | README、`SECURITY.md`、`.gitignore`、Dependabot、拉取请求上的 CI 等仓库基础项 | 原生 | 始终运行 | 13 |
| [`loose-suppressions`](#loose-suppressions-和-waivers受控的例外) | 在没有记录原因的情况下让扫描器静默的行内注释 | 原生 | 始终运行 | 1 |
| [`waivers`](#loose-suppressions-和-waivers受控的例外) | 已过期或无效的限时例外 | 原生 | 始终运行 | 2 |
| [`sast`](#sast弱加密opengrep-210) | 弱哈希与弱加密、ECB 模式（为 repo-guard 编写的规则） | Opengrep 2.1.0 | 始终运行 | 3 |
| [`patterns`](#patterns风险模式safe-anything-121) | 代码和配置中的风险模式 | Safe Anything 1.2.1 | 始终运行 | 1 |
| [`actions`](#actionsgithub-actions-工作流zizmor-1331-和-actionlint-1712) | 未按哈希固定的 action、脚本注入、有风险的触发器、过宽的权限 | 原生 + zizmor 1.33.1, actionlint 1.7.12 | 检测到 GitHub Actions 工作流 | 9 |
| [`dependencies`](#dependencies已知漏洞osv-scanner-271) | 锁文件中的已知漏洞和恶意软件包（离线 OSV 数据库） | OSV-Scanner 2.7.1 | 始终运行 | 2 |
| [`supply-chain`](#supply-chain依赖来自哪里无需外部工具) | 不安全或未知的包来源、未固定提交的 Git 依赖、缺失的哈希值、未经校验的 Gradle Wrapper 和安装脚本 | 原生 | 始终 | 6 |
| [`licenses`](#licenses许可证无需外部工具) | 缺少项目许可证、不兼容的依赖许可证、没有声明的第三方资源 | 原生 | 始终运行 | 6 |
| [`personal-data`](#personal-data个人数据与基础设施痕迹无需外部工具) | 税号、电子邮件、电话、私有 IP、用户路径和私有黑名单词条 | 原生 | 始终运行 | 8 |
| [`authors`](#authors提交作者无需外部工具) | 提交作者、提交者和标签创建者的个人电子邮件 | 原生 | 仅公开仓库（`--public`） | 1 |
| [`ai-traces`](#ai-tracesai-对话与智能体会话痕迹无需外部工具) | AI 对话记录、提示词封装、对话链接、智能体署名行 | 原生 | 始终运行 | 9 |
| [`hidden-text`](#hidden-text不可见字符与双向字符无需外部工具) | 双向控制字符、藏在不可见字符中的文本和零宽字符 | 原生 | 始终运行 | 3 |
| [`metadata`](#metadata图片视频和文档中的隐藏元数据无需外部工具) | 隐藏在图片、视频和文档中的 GPS、作者名和本地路径 | 原生 | 始终运行 | 2 |
| [`privacy`](#privacy隐私政策无需外部工具) | 缺少隐私政策 | 原生 | 始终运行 | 1 |
| [`android-manifest`](#android-manifestandroid-buildandroid-webview-和-android-pipelineandroid-源码无外部工具) | `debuggable`、明文流量、导出的组件、备份、危险权限 | 原生 | 检测到 Android 技术栈 | 6 |
| [`android-build`](#android-manifestandroid-buildandroid-webview-和-android-pipelineandroid-源码无外部工具) | Gradle 中的签名密码、未启用代码压缩、过旧的 `targetSdk` | 原生 | 检测到 Android 技术栈 | 4 |
| [`android-webview`](#android-manifestandroid-buildandroid-webview-和-android-pipelineandroid-源码无外部工具) | 文件访问、JavaScript 桥、调试、薄弱的 CSP | 原生 | 检测到 Android 技术栈 | 5 |
| [`android-pipeline`](#android-manifestandroid-buildandroid-webview-和-android-pipelineandroid-源码无外部工具) | 用 debug 任务构建或回退到 debug 的发布 | 原生 | 检测到 Android 技术栈 | 2 |
| [`github`](#githubgithub-仓库设置github-rest-api) | 分支保护、密钥扫描、Dependabot、Actions 令牌、规则集、code scanning、部署密钥、webhook、清单 | 原生（GitHub REST API） | `github check`、`scan --github` | 23 |
| [`github-content`](#github-contentgit-之外公开的内容) | Git 之外公开的内容：议题、拉取请求、评论、审查、Release 和 Actions 日志 | 原生（GitHub REST API）+ Gitleaks 8.30.1 | `github content` | 2 |
| [`android-artifact`](#android-artifact已发布的-apk-和-aab无外部工具apksigner-可选) | 已发布的 APK 和 AAB 中的调试证书、debuggable 标志和薄弱的签名 | 原生（`apksigner` 可选） | `artifact check`、`scan --github` | 6 |

**合计：25 个连接器，131 条规则。**

`actions.zizmor.*`、`patterns.*` 和 `dependencies.cve` 是规则族：具体的规则 id 来自外部工具（zizmor、Safe Anything、OSV-Scanner），因此上面的数量把每个规则族只算一次。`github.inventory.*` 也是一个规则族。

### 目前可用

#### `secrets`：密钥（Gitleaks 8.30.1）

在范围（工作树、历史和 notes）的临时副本上运行清单中指定的 Gitleaks，不使用被扫描仓库的任何配置。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `secrets.secret-in-code` | 🔴 | 查找当前代码中的凭据：任何有权访问仓库的人都可以使用它们。 |
| `secrets.secret-in-history` | 🔴 | 查找过往提交和 Git Notes 中的凭据：在最新提交中删除密钥并不会把它从历史中移除。 |

#### `forbidden-files`：不应纳入版本控制的文件

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `forbidden-files.signing-key` | 🔴 | 签名密钥和密钥库：持有者可以冒用你的名义签署伪造的发布版本。 |
| `forbidden-files.committed-env` | 🟠 | 已提交的 `.env` 文件，通常包含凭据和基础设施地址。 |
| `forbidden-files.google-services-server-key` | 🟠 | 客户端配置文件中的 Firebase 服务器密钥，他人可借此滥用该项目。 |
| `forbidden-files.agent-trace` | 🟠 | AI 智能体的目录和文件（`.claude/`、`AGENTS.md`、`docs/superpowers/`……），会暴露对话和内部工作。 |
| `forbidden-files.owner-denylist` | 🟠 | 提交到仓库中的拒绝列表文件，会一次性公开其所有者的全部私有词条。 |
| `forbidden-files.local-properties` | 🟡 | `local.properties`，包含本机路径，有时还有 API 密钥。 |
| `forbidden-files.build-artifact` | 🟡 | 已提交的 APK、AAB 和 JAR 文件，可能隐藏过时或调试代码，并使仓库膨胀。 |
| `forbidden-files.cloud-client-config` | 🟡 🌐 | `google-services.json`、`GoogleService-Info.plist` 及类似文件，会暴露云项目标识符。 |
| `forbidden-files.large-binary` | 🔵 | 大型二进制文件，即使删除后也会让仓库永久膨胀。 |

#### `secure-defaults`：安全默认值的退化

读取 nginx、Apache、HAProxy、Caddy 和 Traefik 的配置，`go.mod`、`go.work` 和 `//go:debug`，以及 `Cargo.toml`。安装 Opengrep 后，还会读取 Go、Python、JavaScript/TypeScript、Java/Kotlin 和 C# 的应用代码（关闭证书验证、旧版 TLS、固定的密钥交换组列表）；没有 Opengrep 时，这项代码检查会列为未验证。在应用代码中，发现的证据是规则本身的消息，绝不是那一行代码。没有配置意味着采用运行时默认值，此时不会报告任何内容。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `secure-defaults.tls-verification-disabled` | 🟠 | 关闭了 TLS 证书验证：网络上的任何一方都可以冒充服务器，读取或篡改流量。 |
| `secure-defaults.legacy-tls-protocol` | 🟡 | 启用了 SSLv3、TLS 1.0 或 TLS 1.1（RFC 8996 和 RFC 9325 已禁止），或排除了 TLS 1.3。 |
| `secure-defaults.fixed-key-exchange-groups` | 🟡 | 固定的密钥交换组列表只包含经典曲线，会禁用 `X25519MLKEM768`，使流量暴露在“现在截获，日后解密”的风险之下。 |
| `secure-defaults.weakening-godebug` | 🟡 | Go 的 `godebug` 设置关闭了混合后量子密钥交换，或重新启用了弱算法。 |
| `secure-defaults.rustls-without-post-quantum` | 🔵 | `rustls` 仅使用 `ring` 提供者构建，只能协商经典组。 |

#### `hygiene`：仓库规范

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `hygiene.agent-folder-not-ignored` | 🟡 | 本地智能体目录没有被忽略，下一次 `git add .` 就会把它提交进去。 |
| `hygiene.missing-readme` | 🟡 | 没有 README：没人知道项目是做什么的，也不知道怎么用。 |
| `hygiene.gitignore-without-secrets` | 🟡 | `.gitignore` 没有忽略 `.env` 文件和密钥。 |
| `hygiene.incomplete-readme` | 🟡 🌐 | README 缺少安装、构建与测试或限制说明章节。 |
| `hygiene.env-example-mismatch` | 🟡 🌐 | 代码读取的变量在 `.env.example` 中缺失。 |
| `hygiene.security-md-without-pvr` | 🟡 🌐 | `SECURITY.md` 没有指向 GitHub 私密漏洞报告（Private Vulnerability Reporting），或暴露了个人邮箱。 |
| `hygiene.hardcoded-path-in-build` | 🟡 🌐 | 构建脚本中的机器绝对路径，会让其他人无法构建项目。 |
| `hygiene.incomplete-gitignore` | 🔵 | `.gitignore` 缺少针对该技术栈的块（构建输出、IDE、操作系统、截图等）。 |
| `hygiene.missing-security-md` | 🔵 | 没有 `SECURITY.md`：发现漏洞的人不知道如何报告。 |
| `hygiene.missing-dependabot` | 🔵 | 没有用 Dependabot 或 Renovate 来保持依赖和 Actions 为最新。 |
| `hygiene.missing-pr-ci` | 🔵 | 没有在拉取请求上运行构建和测试的 CI。 |
| `hygiene.missing-contributing` | 🔵 🌐 | 公开项目中没有 `CONTRIBUTING.md`。 |
| `hygiene.missing-gitattributes` | 🔵 🌐 | 没有 `.gitattributes`，LF 与 CRLF 换行符会在不同系统间造成嘈杂的 diff。 |

#### `loose-suppressions` 和 `waivers`：受控的例外

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `loose-suppressions.suppression-comment` | 🟡 | 让 Semgrep、Bandit、Gitleaks 等扫描器静默、却没有记录原因的 waiver 的行内注释。 |
| `waivers.expired` | 🟡 | 已过期的 waiver：例外已经结束，检查重新生效。 |
| `waivers.invalid` | 🟡 | 不完整或与任何发现都不匹配的 waiver。 |

`.repoguard.yml` 中的 `disabled:` 和 `ignored:` 确实存在，但它们从扫描中去掉的内容在任何配置下都会显示为 `not_verified`（退出码 `2`），绝不会是 `safe`。要接受它，请写一个带有作者、原因和到期日期（最长 90 天）的 waiver：

- **被关闭的检查：** `id: <连接器>` 加 `scope: repository`。
- **被忽略的文件：** `id: scope` 加 `folder`、`file` 或 `scope: repository`。每个被隐藏的路径都必须被覆盖。
- **有漏洞的依赖：** `dependencies.cve` 把每个有漏洞的软件包都列为一条发现。waiver 需要 `package` 和 `vulnerability`，且只对它们有效。在命令行中，`waiver add` 使用 `--package` 和 `--vulnerability`。
- **依赖来源：** `supply-chain.insecure-source`、`.unknown-source`、`.unpinned-git` 和 `.wrapper-unverified` 的豁免必须给出 `host`，与证据中显示的完全一致（只写主机名：不含协议、路径、端口或 `*`），且只覆盖该主机。命令行中对 `waiver add` 使用 `--host`。豁免会接受该范围内该主机的所有包。没有主机名的发现，以及指向官方注册表中另一个包的地址，不能豁免：请修改文件。

```yaml
waivers:
  - id: secrets              # disabled check
    scope: repository
    reason: Another scanner covers this in CI
    author: your-name
    expires_on: 2027-03-01
  - id: scope                # ignored files
    folder: docs/generated
    reason: Generated output, reviewed elsewhere
    author: your-name
    expires_on: 2027-03-01
  - id: dependencies.cve     # one package, one vulnerability
    file: package-lock.json
    package: example-package
    vulnerability: GHSA-xxxx-xxxx-xxxx
    reason: No fixed version yet
    author: your-name
    expires_on: 2027-03-01
  - id: supply-chain.unknown-source   # 一个主机
    file: package-lock.json
    host: npm.example.com
    reason: 公司镜像
    author: your-name
    expires_on: 2027-03-01
```

限制：提出 pull request 的人也可以在其中加入一个 waiver。它会显示在报告顶部，对 `.repoguard.yml` 的改动需要经过审查。在私有仓库中，发布类检查从不改变退出码，因此关闭其中一项也不会改变它。

**可信的例外：`--policy`。** 写改动的人也能写 `.repoguard.yml`。`repoguard scan --policy 文件` 从该文件读取全部配置：profile、可见性、waiver、`disabled`、`ignored`、允许的代理文件和 releases。

- 该文件与 `.repoguard.yml` 格式相同。它必须位于被扫描的仓库之外，路径也不能经过该仓库。
- 仓库里的 waiver 不起任何作用。报告只统计它们，并在 JSON 的 `proposed_waivers` 中列出。
- 命令行参数仍然优先。损坏的 `.repoguard.yml` 仍是错误（退出码 `3`），其中的 `language:` 仍决定文本语言。
- 如果你在协调一个代理，请自己用 `--policy` 运行扫描。

waiver 的两个可选字段可以收紧批准范围。`finding` 是报告中显示的发现项 id（12 个十六进制字符）：waiver 只接受这一个发现，绝不接受 `not_verified` 项或 `scope`。`approved_on` 是批准日期；不能是将来的日期，也不改变 90 天上限。`waiver add` 支持 `--finding` 和 `--approved-on`。

#### `sast`：弱加密（Opengrep 2.1.0）

用清单中的 Opengrep 扫描工作树的副本，规则是为 repo-guard 编写并内置在二进制文件中的（Python、JavaScript/TypeScript、Java、Kotlin、Go、C#、PHP 和 Ruby）。它没有自己的代码，是一个声明式连接器（见[连接器指南](docs/connectors.md#the-declarative-flavor)，英文）。`tests/` 和 `vendor/` 等文件夹同样会被扫描。发现的证据是规则本身的消息，绝不是那一行代码，因此报告不会带出文件中的值。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `sast.weak-hash` | 🟡 | 通过标准哈希 API 使用 MD5 或 SHA-1（Opengrep 加自有规则）。 |
| `sast.weak-cipher` | 🟠 | 通过标准加密 API 使用 DES、Triple DES 或 RC4。 |
| `sast.ecb-mode` | 🟠 | ECB 模式的分组密码，包括 Java 的 `Cipher.getInstance("AES")`。 |

#### `patterns`：风险模式（Safe Anything 1.2.1）

用清单中的 Safe Anything 扫描工作树的副本。每个发现都会变成 `patterns.<Safe Anything 规则>`（例如 `patterns.code.eval`），证据是 Safe Anything 自己的消息，而不是文件中的片段。问题归属于其他连接器（密钥、弱加密、TLS、GitHub Actions）的发现，只有在该连接器也检查这个文件时才会被丢弃，因此同一个问题不会被报告两次，归属连接器从不检查的文件中的发现也不会被丢弃：PHP 或 Rust 中关闭的 TLS 验证，或 `site.conf` 中的旧版 TLS，仍会作为 `patterns.*` 报告。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `patterns.*` | 取决于来源 | 代码或配置中的风险模式。 |

#### `actions`：GitHub Actions 工作流（zizmor 1.33.1 和 actionlint 1.7.12）

应用自带规则，并离线运行 zizmor 和 actionlint 检查工作树中的工作流。在应当是值的位置写了表达式的工作流（例如 `runs-on: ${{ matrix.os }}`）会进入 `manual_review`，绝不会是 `ok`。如果两个工具之一失败，该连接器为部分 `not_verified`，其余部分的发现仍会输出。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `actions.self-hosted-runner` | 🔴 🌐 | 公开仓库中的自托管 runner，外部 PR 可以在 runner 机器上运行代码。 |
| `actions.script-injection` | 🟠 | `run:` 中包含第三方数据的 `${{ }}` 表达式，会导致任意命令执行。 |
| `actions.unsafe-pull-request-target` | 🟠 | `pull_request_target` 在持有密钥和写权限的情况下检出不受信任的 PR 代码。 |
| `actions.unsafe-workflow-run` | 🟠 | `workflow_run` 工作流信任来自不受信任 PR 的产物或代码。 |
| `actions.broad-permissions` | 🟡 | 工作流令牌的权限超出所需。 |
| `actions.unpinned-action` | 🟡 | 通过标签或分支而不是提交哈希引用 Actions。 |
| `actions.checkout-persists-credentials` | 🟡 | `actions/checkout` 没有设置 `persist-credentials: false`，令牌会留在 `.git` 中。 |
| `actions.missing-top-level-permissions` | 🔵 | 工作流顶层没有 `permissions:` 块。 |
| `actions.zizmor.*` | 取决于来源 | zizmor 对工作流、action 和 Dependabot 配置的其他审计（例如缓存投毒）。 |

#### `dependencies`：已知漏洞（OSV-Scanner 2.7.1）

在只包含锁文件的副本上，以 `--offline` 运行清单中的 OSV-Scanner，对照 OSV 漏洞数据库的本地副本（8 个生态：npm、PyPI、Go、Packagist、Maven、RubyGems、crates.io 和 NuGet，约 312 MB，参见[漏洞数据库](#漏洞数据库)）。扫描期间不会产生任何网络流量。发现的级别取自其漏洞组的 OSV 评分（9.0 及以上为严重，7.0 到 8.9 为高，4.0 到 6.9 为中，低于 4.0 或没有评分为低），恶意软件包（任何 `MAL-*` 通告）一律为严重。有清单但没有锁文件、锁文件无法读取或 OSV-Scanner 没有读取、以及缺少数据库的生态，都会显示为 `not_verified` 并附带修复方法，绝不会是 `ok`。数据库的时效按仓库所用生态中最旧的一个计算：超过 7 天会增加一条低级别发现，使用 `production` 配置时超过 30 天会让该连接器变为 `not_verified`。每个有漏洞的软件包都是一条独立的发现，对应的 waiver 需要 `package` 和 `vulnerability`。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `dependencies.cve` | 取决于来源 | 依赖在 OSV 数据库中存在已知漏洞。 |
| `dependencies.outdated-database` | 🔵 | 超过 7 天的离线漏洞数据库。 |

#### `supply-chain`：依赖来自哪里（无需外部工具）

不联网、不执行任何内容，读取 npm（`package-lock.json` 和 `npm-shrinkwrap.json` v2 与 v3、`pnpm-lock.yaml` 5、6 和 9）、Cargo（`Cargo.lock`）、Composer（`composer.lock`）和 pip（`requirements*.txt`）的锁文件，所有 `*.gradle` 和 `*.gradle.kts` 文件中的仓库地址与 `apply from` 地址、Gradle Wrapper 以及项目的 `package.json`。只读取工作区。证据是主机名、数量和包名，绝不包含 URL。发现会合并：不安全和未知来源按文件与主机各一条（Gradle 中每处声明一条），缺失哈希值和安装脚本按文件各一条。本检查无法按包管理器的读法理解的内容（其他锁文件格式、`requirements*.txt` 中不认识的行或选项、`pnpm-lock.yaml` 中不认识的顶层小节、`Cargo.lock` 中不认识的表、pnpm `resolution` 内不认识的字段、YAML 锚点或合并键、没有可读主机名的来源、不是字面量的 Gradle 地址、Gradle 文件中单独的回车符、npm 或 pnpm 锁文件中列出但没有 `package.json` 的项目目录（pnpm 的目录也可以是 `package.yaml` 或 `package.json5`）、超过大小限制的文件，`Cargo.lock` 的限制为 8 MiB）记为 `not_verified`，因此使用这些内容的仓库以退出码 2 结束。其他不认识的字段会被忽略：JSON 锁文件（npm、Composer）中的字段，`pnpm-lock.yaml` 的包、快照和导入者条目中的字段，`Cargo.lock` 的 `[[package]]` 条目中的字段，这两种文件中单一值的顶层键，以及 Wrapper 属性中的键。

局限：不会将版本与清单文件比较；当根项目、工作区或覆盖项（override）声明了指向官方注册表中另一个包的别名时，该别名会被接受，只在锁文件内部声明的别名（依赖的依赖）列为需人工核查，不记为发现（`string-width`、`strip-ansi` 和 `wrap-ansi` 的 `-cjs` 名称除外）；通过原仓库地址访问到的分叉提交无法区分（npm、pnpm、Cargo、Composer）；对于不含 `/-/` 的镜像地址，不会将路径与包名比较；npm v2 锁文件中的旧版 `dependencies` 部分不会读取；在 pnpm 中，指向仓库之外目录的 `link:` 会被接受；在 Composer 中，Packagist 包的 `dist` 与 `source` 位于不同 Git 主机时列为需人工核查，但两者都换成同一个别的仓库时不会报告任何内容，下载地址的路径不与包名比较，插件读取的 `extra` 部分也不检查；对于 Gradle，不读取 `sourceControl`，包住 `project.repositories` 的 `publishing` 块会使其被忽略，不会跟踪以参数接收地址的辅助函数（`addRepo("…")`），看不到保存在变量中并在 `repositories` 之外赋给仓库的地址（`r.url = address`），在 `x.apply { }` 块或 `publishing` 内的块中只检查带字面量地址的 `from`。

公司镜像或 JitPack 这类附加仓库是正当的：可以用豁免接受该主机（`--host`）。

| 规则 | 严重程度 | 说明 |
|---|:---:|---|
| `supply-chain.insecure-source` | 🟠 | 通过 `http`、`ftp`、`svn` 或不带 TLS 的 `git` 下载的包或仓库，或启用了 `allowInsecureProtocol` 的 Gradle 仓库。 |
| `supply-chain.unknown-source` | 🟡 | 来源不是该生态系统的官方注册表。 |
| `supply-chain.unpinned-git` | 🟡 | Git 依赖没有指向某个提交。 |
| `supply-chain.missing-integrity` | 🟡 | 记录时没有哈希值的依赖（pip 中为带 `==` 但没有 `--hash`）。 |
| `supply-chain.wrapper-unverified` | 🟡 | Gradle Wrapper 没有 `distributionSha256Sum`，或发行版来自其他主机。 |
| `supply-chain.install-script` | 🔵 | 安装时运行脚本（`preinstall`、`install`、`postinstall`）的包或项目本身。 |

#### `licenses`：许可证（无需外部工具）

用 Rust 读取仓库，不使用外部工具，也不联网。它把许可证文件与内置于二进制文件中的 SPDX 文本比对，以识别项目许可证。在公开扫描中，它还会检查依赖的许可证（npm、Composer、Gradle、Maven 和 Cargo）、没有署名的 CC-BY-SA 内容（规则 `licenses.cc-by-sa-without-attribution`）和第三方资源。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `licenses.missing-license` | 🟠 | 没有许可证，任何人都无权合法使用代码或为其贡献。 |
| `licenses.incompatible-dependency` | 🟠 🌐 | 宽松许可的项目中使用了强 copyleft 依赖（GPL、AGPL）。 |
| `licenses.cc-by-sa-without-attribution` | 🟡 🌐 | 使用了 CC-BY-SA 内容但没有署名。 |
| `licenses.assets-without-notice` | 🟡 🌐 | 第三方字体、图标、音频或模型没有 `NOTICE`。 |
| `licenses.non-spdx` | 🟡 | 许可证不是可识别的 SPDX 标识符。 |
| `licenses.asset-without-origin` | 🔵 | 资源没有声明来源。 |

#### `personal-data`：个人数据与基础设施痕迹（无需外部工具）

用 Rust 读取工作树（已跟踪和未跟踪的文件）、历史、提交与标签信息以及 Git Notes，无需外部工具，也不联网。发现的值绝不会输出：报告只显示规则、位置和一个已遮蔽的类型。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `personal-data.tax-id` | 🟠 | 巴西 CPF 或 CNPJ 号码。 |
| `personal-data.real-data-in-fixture` | 🟠 | 测试 fixture 中的真实个人数据。 |
| `personal-data.pix-key` | 🟠 | Pix 密钥，可识别个人并接收付款。 |
| `personal-data.private-term` | 🟠 | 你的私有黑名单（保存在所有仓库之外）中的任何词条出现在仓库里。 |
| `personal-data.email` | 🟡 | 个人电子邮箱地址。 |
| `personal-data.phone` | 🟡 | 电话号码。 |
| `personal-data.private-ip` | 🔵 | 私有 IP 或 Tailscale IP 地址，会暴露你的网络布局。 |
| `personal-data.user-path` | 🔵 | 用户路径，例如 `C:\Users\name`。 |

#### `authors`：提交作者（无需外部工具）

仅限公开仓库（`--public`）。读取历史中作者、提交者和标签者的邮箱，并标出 `allowed_git_emails` 不允许的邮箱，每个邮箱只报一次。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `authors.personal-email` | 🟡 🌐 | 公开提交中的个人电子邮箱地址。 |

#### 私有黑名单（denylist）

`personal-data.private-term` 规则和 `authors` 验证器需要你的**私有黑名单**：这是属于你的 YAML 文件，**绝不能放进仓库**（误提交的副本会被 `forbidden-files.owner-denylist` 标出）。repo-guard 只在内存中读取它，绝不写入磁盘或报告。

- **存放位置：**Windows 上为 `%LOCALAPPDATA%\repoguard\owner-denylist.yml`，Linux 上为 `~/.config/repoguard/owner-denylist.yml`，也可以用环境变量 `REPOGUARD_DENYLIST` 指定路径。
- **有意公开的邮箱：**把它们列入 `allowed_git_emails`。`personal-data.email` 规则也遵守这个列表，所以已公开的地址不会在文件、提交信息或备注中被标出。锁文件（`Cargo.lock`、`package-lock.json`、`yarn.lock`、`composer.lock` 等）里的邮箱不检查，因为它们属于第三方。
- **字段：**`literals`（精确词条，不区分大小写）、`regex`（正则表达式）和 `allowed_git_emails`（可以公开的提交邮箱模式）。
- **无效正则：**无法编译的正则表达式属于配置错误（退出码 3），输出中不会重复该模式。
- **没有黑名单：**公开扫描无法证明仓库里没有你的私有词条，也无法证明提交里没有个人邮箱，所以 `personal-data` 和 `authors` 会显示为 `not_verified`，仓库也永远得不到“可以发布”的结论。

```yaml
literals:
  - example-private-term
regex:
  - 'ACME-[0-9]{4}'
allowed_git_emails:
  - "*@users.noreply.github.com"
```

#### `ai-traces`：AI 对话与智能体会话痕迹（无需外部工具）

用 Rust 读取工作树（已跟踪和未跟踪的文件）、历史、提交和标签信息以及 Git Notes，不使用外部工具，也不联网。证据只有标记本身，可变部分会被遮盖（例如 `claude.ai/share/[REDACTED]`）：对话内容绝不会进入报告。像文档那样放在反引号或引号中引用的提示标签、聊天用语或对话备注不算痕迹；带 ID 的对话链接即使被引用也会报告，因为链接仍然可以打开。Git Note 中的痕迹记为 `ai-traces.git-notes`，提交或标签信息中的痕迹记为 `ai-traces.commit-message`。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `ai-traces.transcript` | 🟠 | AI 会话的对话记录和转储。 |
| `ai-traces.prompt-envelope` | 🟠 | 粘贴进文件的提示词或系统封装（例如 `<system-reminder>`）。 |
| `ai-traces.dialogue` | 🟠 | 粘贴进仓库的 `User:` / `Assistant:` 对话。 |
| `ai-traces.conversation-link` | 🟠 | AI 对话的公开分享链接。 |
| `ai-traces.git-notes` | 🟠 | 存放在 `refs/notes/*` 中的对话。 |
| `ai-traces.chat-phrase` | 🟡 | 典型的聊天回答用语（置信度较低）。 |
| `ai-traces.commit-message` | 🟡 | 带有对话摘录的提交信息。 |
| `ai-traces.agent-trailer` | 🟡 🌐 | 公开提交中的 AI `Co-Authored-By` 和 `Generated with ...` 尾注。 |
| `ai-traces.conversation-note` | 🟡 🌐 | 诸如“在对话中决定”之类的内部备注。 |

#### `hidden-text`：不可见字符与双向字符（无需外部工具）

用 Rust 读取工作树（已跟踪和未跟踪的文件）、用 `git add` 暂存且与磁盘文件不同的内容，以及提交信息和附注标签信息，不使用外部工具，也不联网。不读取历史提交中的文件，也不读取 Git Notes。证据只有字符名称和出现次数，绝不包含该行文本。文件开头的 BOM、用 U+200D 连接的表情符号、由标签字符组成的地区旗帜，以及不在拉丁字母之间的 U+200C 或 U+200D 不算发现。合法的从右到左译文可能使用方向控制字符：请对该文件设置豁免。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `hidden-text.bidi-control` | 🟠 | 双向控制字符（U+202A 至 U+202E、U+2066 至 U+2069），使屏幕上的代码与实际执行的代码不一致。 |
| `hidden-text.invisible-payload` | 🟠 | 藏在标签字符或连续 8 个及以上变体选择符中的文本。 |
| `hidden-text.zero-width` | 🟡 | 文本中间的 U+200B、U+2060 或 U+FEFF，以及拉丁字母之间的 U+200C 或 U+200D。 |

#### `metadata`：图片、视频和文档中的隐藏元数据（无需外部工具）

只读取工作树和历史中下列文件的元数据，从不读取像素、声音或文档正文。数值从不输出：证据是遮盖后的类型，例如 `[REDACTED:gps]`。不符合格式的文件、加密的文件，以及含有读取器无法打开或超出读取上限部分的文件，会列入覆盖范围，并使该连接器部分为 `not_verified`。在公开扫描中，`docs/` 下或 README 链接的图片会进入 `manual_review`，提醒你亲自查看截图。

| 文件 | 读取内容 |
|---|---|
| `.png`、`.jpg`、`.jpeg`、`.webp` | EXIF、XMP、PNG 文本块以及其他元数据块中的本地路径 |
| `.heic`、`.heif`、`.avif` | EXIF、XMP 以及文件内保存的动态照片视频 |
| `.mp4`、`.m4v`、`.mov` | 位置、作者、设备厂商、型号和序列号、XMP |
| `.m4a` | 仅位置和本地路径：艺术家属于音乐本身 |
| `.pdf` | Info 字典、未压缩的 XMP，以及用 Flate 压缩的元数据流和对象流 |
| Office（`.docx`、`.xlsx`、`.pptx`、`.docm`、`.xlsm`、`.pptm`、`.ppsx`、`.ppsm`、`.dotx`、`.dotm`、`.xltx`、`.xltm`、`.potx`、`.potm`） | 作者、公司、经理、批注和修订的作者、链接中的路径，以及内部图片 |
| OpenDocument（`.odt`、`.ods`、`.odp`、`.odg`、`.ott`、`.ots`、`.otp`） | 作者、批注和修订的作者、链接中的路径，以及内部图片 |
| `.ipynb`（nbformat 4 或更高） | 单元格输出和附件中 Base64 编码的图片和 PDF、`metadata.authors`，以及 Colab 记录在 `executionInfo` 中的用户名 |

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `metadata.gps` | 🟠 | 照片和文件元数据中的 GPS 坐标。 |
| `metadata.author-serial-or-path` | 🟡 | 文件元数据中的作者姓名、序列号或本地路径。 |

#### `privacy`：隐私政策（无需外部工具）

无论可见性如何，带有敏感权限（短信、通知、位置）的 Android 应用或使用 Firebase 的项目都需要 `PRIVACY.md`、README 中的隐私章节或指向隐私政策的链接。在公开扫描中，每个项目都需要其中之一。README 章节通过标题识别：标题中含有 README 五种语言之一的“隐私”一词，且其后有正文；代码块中的标题不算。链接只在两种情况下算数：指向仓库中的隐私文件，或链接文字恰好是“隐私政策”（或 README 其他语言中的同义词），且上下文没有表明该政策属于他人。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `privacy.missing-policy` | 🟡 | 需要隐私政策的地方没有隐私政策。 |

#### `android-manifest`、`android-build`、`android-webview` 和 `android-pipeline`：Android 源码（无外部工具）

只有检测到 Android 技术栈（存在 `AndroidManifest.xml`，或应用了 `com.android.application` 的 `build.gradle(.kts)`）时才运行。它们只读取源文件：从不运行 Gradle，也不执行仓库中的任何内容。debug 和测试源码集（`src/debug/`、`src/<flavor>Debug/`、`src/test*/`、`src/androidTest*/`）会被读取，但从不产生问题，因为它们不会进入 release。生成输出的目录（`build/`、`.gradle/`）被排除。只有构建时才能解析的值（变量、版本目录条目、清单占位符、`@bool/` 资源）会成为带原因的部分 `not_verified`，绝不是 `ok`，也绝不猜测。

- **`android-manifest`** 用内置的小型 XML 读取器读取每个 `AndroidManifest.xml`。当模块的 `build.gradle(.kts)` 应用了 Android 应用插件（见 `android-build`），或在没有构建文件、类型无法确定时其清单含有启动 activity，该模块即为应用模块。缺失属性的检查（`allowBackup`、`networkSecurityConfig`）只在应用模块的 `main` 清单上进行：其他源码集会合并到它之上，库的清单会合并到应用的清单中。未设置的 `allowBackup` 只有在 `targetSdk` 低于 31 时才算开启：从 Android 12 起，`adb backup` 不再复制应用数据，但云备份和设备间迁移默认仍然开启。`targetSdk` 来自模块的 `build.gradle(.kts)`（取最小的字面值，以覆盖各个 flavor；`lint {}` 和 `testOptions {}` 中的不算），Gradle 未声明时取 `<uses-sdk>`；在应用模块中两者都无法解析时，`not_verified` 会说明它是缺失还是不是字面量。`usesCleartextTraffic="true"`，或被引用的网络安全配置的 `<base-config>` 中有 `cleartextTrafficPermitted="true"`，都算明文流量；`<domain-config>` 中的例外不算问题。组件在以下情况下算导出：明确声明；有 `<intent-filter>` 且 `targetSdk` 低于 31；或是没有 `android:exported` 且 `targetSdk` 低于 17 的 `<provider>`。必须导出的组件不计入：启动 activity、所有过滤器都是启动过滤器或真正深层链接过滤器（`VIEW` + `BROWSABLE` + 带 scheme 的 `<data>`）的 activity，以及过滤器中只有仅由系统发送的广播（`BOOT_COMPLETED`、`LOCKED_BOOT_COMPLETED`、`MY_PACKAGE_REPLACED`、`PACKAGE_REPLACED`、`TIMEZONE_CHANGED`、`TIME_SET`、`LOCALE_CHANGED`、`USER_PRESENT`）的 receiver；带 `android:permission`（或同时带 `readPermission` 和 `writePermission`）的组件也不计入。这类 receiver 仍会接收任何应用发来的显式 intent，因此其 `onReceive` 必须检查 action。证据是属性或组件名，绝不是文件内容。
- **`android-build`** 去掉注释后，按 `{}` 块读取 `build.gradle` 和 `build.gradle.kts`，耗时与文件大小成线性关系。模块应用了 `com.android.application`，或应用了名称中含 `application` 的插件 alias 或 id（`libs.plugins.android.application`、`androidApplication`、`nowinandroid.android.application` 这类 convention plugin）时，即为应用模块；带 `apply false` 的声明（根构建）不算。代码压缩和 `targetSdk` 只在应用模块中判断；该文件中没有 `release` 块或没有 `targetSdk` 的应用模块会成为部分 `not_verified`（可能来自 convention plugin）。有 `android {` 块、或 `main` 清单中有 `<application>`，但无法确定是应用还是库的模块，会成为点名该模块的部分 `not_verified`，绝不会静默为 `ok`。没有 `isMinifyEnabled` 的 `release` 块算问题，因为 Android Gradle Plugin 的默认值是关闭。签名密码的值中有不含 `$` 的带引号字面量时会被报告：单独出现、作为后备值（`?: "…"`、`|| "…"`、`.orElse("…")`、`getOrElse { "…" }`、`getProperty(key, "…")`）、出现在 `if/else`、`when` 或三元表达式的分支中，或被拼接（`+`）；单独的空字符串不算；证据会被遮蔽（`[REDACTED:storePassword]`）。`targetSdk` 的下限是 35，即当前 Google Play 的要求。同一个 `not_verified`（文件和设置）只报告一次。
- **`android-webview`** 用简单的模式读取 Kotlin 和 Java，跳过注释和字符串，耗时与文件大小成线性关系。对每个 JavaScript 桥接，如果传入对象的类在同一文件或同一目录的文件中，就列出它的 `@JavascriptInterface` 方法；否则问题中会注明未能解析该类，并在 `manual_review` 中添加一项。当外层代码块、同一行或上一行的 `if` 检查了 `BuildConfig.DEBUG`（不带 `!`）或 `FLAG_DEBUGGABLE`（不与 `== 0` 比较）时，调试视为受保护。CSP 检查读取 `src/<set>/assets/` 和 `res/raw/` 下的 HTML（跳过 HTML 注释），并标记在 `default-src`、`script-src`、`connect-src` 或 `frame-src` 中含有 `'unsafe-inline'`、`'unsafe-eval'` 或 `*` 来源的 meta Content-Security-Policy。
- **`android-pipeline`** 读取 GitHub Actions 工作流。job 使用 `softprops/action-gh-release`、`actions/create-release`、`actions/upload-release-asset`、`ncipollo/release-action`、`r0adkll/upload-google-play`、`svenstaro/upload-release-action`、`marvinpinto/action-automatic-releases` 或 `wzieba/Firebase-Distribution-Github-Action`，或运行 `gh release create|upload` 或 `firebase appdistribution:distribute` 时，即为发布。发布且构建或上传 debug 变体（`assemble*Debug`、`bundle*Debug`、`*-debug.apk`）的 job 属于 `release-with-debug`；发布时下载其所依赖 job 的产物、而该 job 构建并上传了 debug 变体的，同样属于此类。job 构建了 debug，但每个发布步骤都只指名了非 debug 的字面文件时，该情况改为放入 `manual_review`。当签名密钥或变量（名称含 `KEYSTORE`、`SIGN`、`STORE_PASS`、`KEY_PASS` 或 `KEY_ALIAS`）为空或不存在时（`if: secrets.X == ''`、`!env.X`，或 shell 的 `-z`/`-n` 判断）运行的 debug 任务，若位于发布 job 或其所依赖的 job 中，属于 `debug-fallback`；`!env.ACT` 这类条件不算。在同样的 job 中，形如 `<release 构建或签名命令> || <Gradle *Debug 任务>`（`assemble*Release`、`bundle*Release`、`apksigner`、`jarsigner`）的 shell 行，即使没有密钥条件，也属于 `debug-fallback`。在会发布的工作流中，调用可复用工作流的 job，或运行任务名来自工作流表达式（`assemble${{ matrix.variant }}`）的 Gradle 任务的 job，会成为点名该 job 的部分 `not_verified`。没有任何工作流时，该连接器被跳过。

| 规则 | 级别 | 目标 |
|---|:---:|---|
| `android-manifest.debuggable` | 🔴 | 在 debug 源码集之外设置 `android:debuggable="true"`。 |
| `android-manifest.cleartext` | 🟠 | 清单或基础网络安全配置允许明文 HTTP。 |
| `android-manifest.exported-without-permission` | 🟠 | 任何已安装应用都能触发的导出组件。 |
| `android-manifest.allow-backup` | 🟡 | `allowBackup` 开启（明确设置，或在 `targetSdk` 低于 31 时默认开启）。 |
| `android-manifest.missing-network-security-config` | 🔵 | 没有明确的 `networkSecurityConfig`。 |
| `android-manifest.dangerous-permission` | ⚪ | 危险权限（短信、位置、联系人、相机、麦克风、通话记录、存储、通知）。 |
| `android-build.signing-password-in-git` | 🔴 | 签名密码以字面量写在 `build.gradle(.kts)` 中。 |
| `android-build.no-minify` | 🟡 | release 构建类型未启用代码压缩。 |
| `android-build.old-target-sdk` | 🟡 | `targetSdk` 低于 Google Play 的下限（35）。 |
| `android-build.lint-abort-disabled` | 🔵 | 关闭了 `abortOnError` 或 `checkReleaseBuilds`。 |
| `android-webview.allow-file-access` | 🟠 | 开启了 WebView 文件访问（三种变体）。 |
| `android-webview.debugging-outside-debug` | 🟠 | 未加 debug 保护就开启了 WebView 调试。 |
| `android-webview.javascript-bridge` | 🟡 | JavaScript 桥接，以及它暴露的 `@JavascriptInterface` 方法。 |
| `android-webview.file-scheme` | 🟡 | WebView 加载 `file://` URL。 |
| `android-webview.weak-csp` | 🟡 | 内嵌 HTML 的 Content-Security-Policy 较弱。 |
| `android-pipeline.release-with-debug` | 🔴 | 工作流发布了用 debug 任务构建的 Release。 |
| `android-pipeline.debug-fallback` | 🔴 | 缺少签名密钥时工作流改为构建 debug，而不是失败。 |

这些连接器负责 Safe Anything 的 Android 问题（`mobile.android-debuggable`、`-allow-backup`、`-cleartext`、`-exported-provider`、`mobile.webview-js-bridge` 和 `-file-access`）：在这些连接器读取的文件中，`patterns` 会丢弃这些问题，使同一问题只报告一次。

#### `github`：GitHub 仓库设置（GitHub REST API）

只有在你指定仓库时才运行：`repoguard github check OWNER/REPO` 或 `repoguard scan --github OWNER/REPO`（`.repoguard.yml` 中的 `github.repo` 只是 `github check` 和 `github content` 的默认目标）。它读取默认分支的经典保护及其生效的 rulesets、`security_and_analysis`（包括非提供商模式和有效性检查）、Dependabot 警报、Actions 令牌的默认权限、fork pull request 的审批策略、self-hosted runner、`v*` 发布标签的 rulesets Immutable Releases、部署密钥、仓库 webhook、是否要求将 actions 固定到 SHA，以及有写入权限的外部协作者。在公开报告中，它还会检查默认分支上的 code scanning。使用 `--public` 时，它还会列出发布前清单；当 GitHub 仍显示仓库为私有时，会查找会随仓库一同公开的 issue、已关闭的 pull request、评论和旧的 Actions 运行记录。在公开报告中，当存在 Actions 运行、议题、拉取请求或评论时，它还会在 `manual_review` 中提醒运行 `repoguard github content`；该提醒不改变结论。

- **令牌：** 依次为 `GH_TOKEN`、`GITHUB_TOKEN`、`gh auth token` 的输出（`gh` 二进制在时间限制内运行，不经过 shell）。大多数检查（经典保护、Dependabot 警报、Actions 权限与 SHA 固定、fork 审批、runner、Immutable Releases、`security_and_analysis`、code scanning 默认设置和部署密钥）需要 `Administration: read`（fine-grained 令牌）、`repo` 范围（经典令牌）或管理员权限。code scanning 分析需要 `Code scanning alerts: read`，webhook 需要 `Webhooks: read`（经典令牌：`repo`），协作者列表需要对仓库的写入权限（fine-grained 令牌：`Metadata: read`；经典令牌：`repo` 和 `read:org`）；组织仓库还要求令牌的用户是组织成员。rulesets、仓库的编程语言、issue、pull request 和 Actions 运行记录用读取权限即可。令牌绝不会出现在日志、错误或报告中。
- **没有令牌或没有权限：** 每个无法读取的设置都会成为部分 `not_verified`，并写明缺少的权限，绝不会是 `ok`。在 `production` 下它影响结论，在 `--public` 下影响 `can_publish`；在 `standard` 下，只有完全无法读取的仓库才会让结论变为 `not_verified`。
- **未提供仓库或仓库不存在：** 没有目标时，报告以 `GitHub not validated: not provided`（使用报告语言）结尾，结论不变。只有当令牌的登录名（`GET /user`）就是所有者本人，且令牌是带 `repo` 范围的经典令牌（`X-OAuth-Scopes` 响应头）时，404 才表示“不存在”：报告以 `GitHub not validated: repository does not exist` 结尾，结论不变。其他情况下（没有令牌、其他登录名、所有者是组织、fine-grained 令牌或只有 `public_repo` 的令牌），可能只是令牌看不到该仓库：报告以 `GitHub not validated: repository does not exist or the token cannot see it` 结尾，整个 `github` 记为 `not_verified`。只要没有验证任何内容，`github check` 的退出码至少为 `2`。
- **套餐和可见性限制：** GitHub 不向此私有仓库提供的功能（“Upgrade to GitHub Pro”答复、只在公开仓库存在的 Private Vulnerability Reporting 和 fork 审批，或管理员也拿不到的 `security_and_analysis`）会连同功能名和限制一起报告，绝不会当作缺少权限：使用 `--public` 时它是部分 `not_verified`，因此缺少该检查时 `can_publish` 绝不会是 `yes`；在私有报告中它归入 `manual_review`。其他拒绝会在 `not_verified` 的原因中保留 GitHub 的消息（一行，最多 200 个字符）和端点；部署密钥、webhook 和协作者的拒绝不会重复 GitHub 的消息。提到 SAML 或 SSO 的拒绝会给出固定消息，要求为组织授权该令牌。
- **计数：** 按游标分页的列表（如 issue）会逐页读取；超过 10 页上限时，计数显示为 `≥N`。
- **可见性：** 没有 `--public`/`--private`，且 `.repoguard.yml` 中没有 `visibility:` 时，使用 GitHub 报告的可见性。
- **免费套餐：** 在免费账户的私有仓库上，分支保护和 rulesets 不会生效；这会以 `github.plan-without-protection` 报告一次，取代各项分支规则。
- **Code scanning（仅公开报告）：** 已配置默认设置即可；最近 90 天内默认分支上有任意工具的一次无错误分析也可以。只有当默认设置读出为未配置、没有这样的分析且仓库含有 CodeQL 可分析的语言时，才会报告。对用 `--public` 检查且未启用 Code Security 的私有仓库，这是一项限制，而不是发现。
- **部署密钥、webhook、SHA、协作者：** 当 webhook 未被停用，并且使用 `http://`、不验证 TLS 或没有密钥时会被报告。报告只给出部署密钥或 webhook 的 id，或协作者的数量，绝不给出 URL、密钥标题或登录名。当 Actions 已关闭或只允许所有者自己的 actions 时，不报告 SHA 固定。个人仓库中，所有者以外的每位协作者都计入；待接受的邀请不计入。不读取组织的 webhook 和组织的 secrets。
- **你的提交邮箱：** 每一份读取了 GitHub 的公开报告都会在 `manual_review` 中要求开启 “Keep my email addresses private”（repo-guard 无法读取该设置）。这条提醒不改变结论。
- **Waivers：** `target: github` 覆盖这些发现，`id: github` 加 `target: github` 的 waiver 覆盖它的 `not_verified` 项。

| 规则 | 严重程度 | 目标 |
|---|:---:|---|
| `github.self-hosted-runner` | 🔴 🌐 | 在公开仓库上注册了自托管 runner。 |
| `github.unprotected-branch` | 🟠 | 默认分支没有保护。 |
| `github.force-push-allowed` | 🟠 | 受保护分支允许强制推送。 |
| `github.secret-scanning-disabled` | 🟠 | 密钥扫描（secret scanning）已关闭。 |
| `github.push-protection-disabled` | 🟠 | 推送保护已关闭，包含已知密钥的推送不会被拦截。 |
| `github.history-outside-git` | 🟠 🌐 | Issue、PR、评论和 Actions 日志会随仓库一起变为公开。 |
| `github.branch-deletion-allowed` | 🟡 | 受保护分支可以被删除。 |
| `github.missing-status-checks` | 🟡 | 合并前没有要求必须通过的状态检查。 |
| `github.dependabot-disabled` | 🟡 | Dependabot 警报和安全更新已关闭。 |
| `github.actions-token-write` | 🟡 | `GITHUB_TOKEN` 默认具有写权限。 |
| `github.fork-pr-without-approval` | 🟡 🌐 | 来自 fork PR 的工作流无需批准即可运行。 |
| `github.pvr-disabled` | 🟡 🌐 | 私密漏洞报告（Private Vulnerability Reporting）已关闭。 |
| `github.unprotected-release-tags` | 🟡 🌐 | 发布标签可以被移动到不同的代码上。 |
| `github.plan-without-protection` | 🟡 | 免费套餐上的私有仓库，分支保护不会强制执行。 |
| `github.code-scanning-disabled` | 🟡 🌐 | 默认分支上没有启用的 code scanning。 |
| `github.deploy-key-write` | 🟡 | 有写入权限的部署密钥。 |
| `github.insecure-webhook` | 🟡 | 使用 `http://`、不验证 TLS 或没有密钥的 webhook。 |
| `github.secret-scanning-without-extras` | 🔵 🌐 | 密钥扫描没有自定义模式或有效性检查。 |
| `github.mutable-releases` | 🔵 🌐 | 发布后二进制文件仍可被替换的 Release。 |
| `github.sha-pinning-not-required` | 🔵 | 未要求将 actions 固定到提交 SHA。 |
| `github.human-review` | ⚪ | 合并前不要求人工审查。 |
| `github.outside-collaborators` | ⚪ | 有多少外部协作者可以写入。 |
| `github.inventory.*` | ⚪ 🌐 | 发布前清单：`actions-runs`、`issues`、`pull-requests`、`comments`、`wiki` 和 `pages`（只列出存在的内容）。 |

#### `github-content`：Git 之外公开的内容

通过 `repoguard github content OWNER/REPO` 运行（`.repoguard.yml` 中的 `github.repo` 是默认目标）。它把仓库在 Git 之外公开的内容下载到临时文件夹，用 Gitleaks 搜索密钥并搜索私有列表中的词语，然后删除该文件夹。发现项给出条目类型、链接、密钥类型和行数，绝不给出密钥值、词语或正文。

- **读取的内容：** 议题和拉取请求（标题和正文）及其评论、审查评论、审查和提交评论，Release（名称、正文、标签、附件名称和标注，以及文本附件的内容），以及最新的 Actions 运行的作业日志。
- **不读取的内容：** Discussions、wiki、Projects、工作流构件、作业摘要和注解、编辑历史、已删除的条目、标签（labels）、里程碑、运行标题、作业名称、分支名称、压缩文件内部和图片。压缩和二进制的 Release 文件合并计入一个 `manual_review` 条目，最多列出其中 20 个（名称或 id，以及大小）；由于这些文件未被读取，安全摘要此时最多为 `safe_with_remarks`，仅此一项时退出码仍为 `0`。
- **令牌：** 来源与 `github check` 相同，只发送到 `api.github.com`；日志下载会重定向到 GitHub 的日志存储主机，不带令牌。细粒度令牌需要 `Metadata: read`、`Issues: read`、`Pull requests: read`、`Contents: read` 和 `Actions: read`；经典令牌读公开仓库不需要任何权限范围，读私有仓库需要 `repo`。只有能写入仓库的令牌才能看到草稿 Release。没有令牌时，GitHub 每小时只允许 60 次请求，且不提供日志。
- **请求数和时间：** 仓库本身一次，每个列表每 100 个条目一次，每个拉取请求一次（审查），每次 Actions 运行一次（作业），每个作业一次（日志），每个 Release 文件一次。下载在 8 分钟后停止，整个检查在 10 分钟后停止。
- **限制：** 每个列表最多 100 页，`--runs` 次运行（默认 50），`public_releases` 个 Release（默认 20，最多 100），每个日志或 Release 文件 100 MB，每次执行共 1 GiB。未读取的内容为 `not_verified`，绝不为 `ok`，并在所有配置档中计入结论。因限制而未读取的内容在一个条目中按类型计数（未查看的运行记为 `actions-run`，日志记为 `actions-log`），在页数上限处被截断的列表另有自己的条目。带 `id: github-content` 和 `scope: repository` 的豁免只接受这两类。它不接受因时间、API 速率限制或错误而未读取的内容、无法读取或被拒绝的列表、无法搜索的文本，也不接受缺少 Gitleaks 或私有列表。因此，运行次数超过 `--runs` 的仓库会以 `2` 退出，直到调高该值或添加豁免。
- **分批搜索：** Gitleaks 分批扫描下载的文本。某一批失败（例如匹配过多）时，会报告为未搜索密钥的条目，其他批次的结果照常有效。私有词语搜索在 Gitleaks 之前运行，最多 3 分钟，且最多占剩余时间的一半；任一搜索未能及时覆盖的内容为 `not_verified`。
- **缺少工具或列表：** 没有 Gitleaks 时，密钥搜索为 `not_verified`。没有私有列表时，公开仓库在发布方面为 `not_verified`，私有仓库则在 `manual_review` 中得到一个条目。
- **豁免：** `file:` 填写发现项中显示的位置，例如 `issues/12#issuecomment-34`，只覆盖该条目。

| 规则 | 严重级别 | 目的 |
|---|:---:|---|
| `github-content.secret` | 🔴 | 议题、拉取请求、评论、审查、Release 或 Actions 日志中的密钥。 |
| `github-content.private-term` | 🟠 | 这些内容中出现私有列表中的词语。 |

#### `android-artifact`：已发布的 APK 和 AAB（无外部工具；`apksigner` 可选）

读取用户真正安装的东西，而不是源码：已发布的 APK 或 AAB。通过 `repoguard artifact check FILE.apk|FILE.aab`（可一次多个文件）运行；在 Android 项目上使用 `scan --github OWNER/REPO` 或 `artifact check --github OWNER/REPO` 时，读取 GitHub 最新 Release 中的 APK 和 AAB 资源。普通的离线 `scan` 从不查找产物，也从不查找 `build/`：此时它为 `skipped`（`poc`、`standard`）或 `not_verified`（`production`），并注明“没有评估任何产物”。

- **读取内容：** 二进制清单（APK）或 protobuf 清单（AAB）、APK Signing Block（v2 和 v3 方案）、`META-INF/` 下的 v1 签名文件以及签名证书。全部解析都在 repo-guard 内完成，并限制大小、条目数、深度和压缩率；无法读取的产物为部分 `not_verified`，绝不是 `ok`。
- **签名：** 读取证书并与 Android debug 证书（`CN=Android Debug`）比较。安装了 Android SDK build-tools（`PATH`、`ANDROID_HOME` 或 `ANDROID_SDK_ROOT`）时，用 `apksigner verify` 验证签名本身；在 Windows 上运行 `java -jar lib/apksigner.jar`，因此还需要 Java。没有它时（AAB 则始终如此），报告以部分 `not_verified` 写明“已读取证书，签名未经密码学验证”。`doctor` 显示是否找到 `apksigner`；repo-guard 从不下载它。
- **GitHub Release：** 资源下载到运行结束时删除的临时文件夹，每个资源最多 300 MiB，每次运行最多 1 GiB；token 只发送给 `api.github.com`（下载重定向只去往 GitHub 自己的下载主机，不带 token）。公开扫描时还会读取最近的 Release（`.repoguard.yml` 中的 `public_releases`，默认 20，最多 100）用于 `insecure-old-release`。
- **过时：** `outdated` 将产物的 `versionCode` 和 `versionName` 与 app 模块 `defaultConfig` 中的字面量比较。任何一方未知时，会在覆盖范围中说明，而不是猜测。

| 规则 | 严重度 | 目标 |
|---|:---:|---|
| `android-artifact.debug-certificate` | 🔴 | 已发布的产物使用 debug 证书签名。 |
| `android-artifact.debuggable` | 🔴 | 已发布的产物可调试。 |
| `android-artifact.missing-v2-v3-signature` | 🟠 | APK 仅使用 v1 方案签名。 |
| `android-artifact.insecure-old-release` | 🟠 🌐 | 仍不安全且仍可下载的旧公开 release。 |
| `android-artifact.allow-backup` | 🟡 | 已发布的 APK 或 AAB 启用了 `allowBackup`。 |
| `android-artifact.outdated` | 🔵 | 已发布的产物与当前代码不一致。 |

---

## 🏗️ 架构与数据流

```mermaid
flowchart TD
    subgraph Repo ["被扫描的仓库（只读）"]
        Tree["当前工作树"]
        History["提交历史"]
        Notes["Git Notes"]
    end

    subgraph Core ["repo-guard"]
        Scope["范围读取器（gix，进程内）"]
        Detect["技术栈检测"]
        Native["原生连接器（Rust）"]
        Mat["范围的临时副本"]
        Tools["外部工具（固定版本 + SHA-256）"]
        Policy["策略：配置档、可见性、waiver"]
    end

    subgraph Out ["输出"]
        Report["报告：文本 / JSON / Markdown"]
        Exit["结论 + 退出码"]
    end

    Tree & History & Notes --> Scope
    Scope --> Detect
    Detect --> Native
    Detect --> Mat
    Mat -->|"隔离、离线、有时间限制"| Tools
    Native --> Policy
    Tools --> Policy
    Policy --> Report
    Policy --> Exit
```

- **语言：** Rust（edition 2024，MSRV 1.95）
- **Git 访问：** [gix](https://github.com/GitoxideLabs/gitoxide)；从不调用 `git` 二进制文件
- **规则目录：** 每个连接器一个 `conector.yml`，由 `build.rs` 编译进二进制文件
- **外部工具：** 每个工具都在干净的环境中运行，有时间限制和输出上限，工作目录为被扫描仓库之外的空文件夹
- **设计文档：** 设计理由、原则与取舍见 [docs/design.md](docs/design.md)（英文）

---

## 📦 下载与快速开始

### 从 Release 安装

每个 [GitHub Release](https://github.com/dellanio/repo-guard/releases) 都附带适用于 Windows x64（`.zip`）、Linux x64 和 Linux ARM64（`.tar.gz`）的预编译二进制文件，以及 `SHA256SUMS`、CycloneDX SBOM（`.cdx.json`）和构建来源证明。压缩包内是一个文件夹，包含 `repoguard` 二进制文件（Windows 上为 `repoguard.exe`）、`LICENSE` 和 `NOTICE`。

Windows x64（PowerShell）：下载，用 `SHA256SUMS` 校验 SHA-256，然后解压。

```powershell
# 使用最新版本；按你的平台调整目标。
$v = (Invoke-RestMethod "https://api.github.com/repos/dellanio/repo-guard/releases/latest").tag_name.TrimStart("v")
$t = "x86_64-pc-windows-msvc"
$base = "https://github.com/dellanio/repo-guard/releases/download/v$v"
Invoke-WebRequest "$base/repoguard-$v-$t.zip" -OutFile "repoguard-$v-$t.zip"
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
# 与 SHA256SUMS 中对应的行比较
$expected = ((Select-String -Path SHA256SUMS -Pattern "repoguard-$v-$t.zip").Line -split "\s+")[0]
$actual = (Get-FileHash "repoguard-$v-$t.zip" -Algorithm SHA256).Hash
if ($expected -ne $actual) { throw "SHA-256 不匹配" }
Expand-Archive "repoguard-$v-$t.zip" -DestinationPath .
.\repoguard-$v-$t\repoguard.exe --version
```

Linux x64 或 ARM64（bash）：下载、校验并安装。

```bash
# 使用最新版本；按你的平台调整目标。
v=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/dellanio/repo-guard/releases/latest); v=${v##*/v}
t=x86_64-unknown-linux-gnu   # aarch64-unknown-linux-gnu
base="https://github.com/dellanio/repo-guard/releases/download/v$v"
curl -fsSLO "$base/repoguard-$v-$t.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf "repoguard-$v-$t.tar.gz"
mkdir -p ~/.local/bin
install -m 755 "repoguard-$v-$t/repoguard" ~/.local/bin/repoguard
repoguard --version
```

这些 URL 指向 `$v` / `v` 所指版本的 Release，文件名里也带有该版本号。上面的命令会自动取最新的 Release；如需安装其他版本，请把 `$v` / `v` 改成对应的版本号，例如 `1.1.0`（见 [Releases 页面](https://github.com/dellanio/repo-guard/releases)）。

用 [GitHub CLI](https://cli.github.com/) 确认文件的构建位置和方式（文件名要与你下载的一致）：

```bash
gh attestation verify "repoguard-$v-$t.tar.gz" --repo dellanio/repo-guard
```

然后把 `repoguard` 二进制文件放进 `PATH`，运行 `repoguard --version`。

### 从源码构建

从源码构建需要稳定版 Rust 1.95 或更高版本。

```powershell
git clone https://github.com/dellanio/repo-guard.git
cd repo-guard
cargo build --release
```

二进制文件位于 `target/release/repoguard`（Windows 上为 `repoguard.exe`）。把它放进 `PATH`，然后检查版本：

```powershell
repoguard --version
```

### 外部工具

部分连接器需要外部工具。目前有 Gitleaks（`secrets`）、Opengrep（`sast`，以及 `secure-defaults` 的代码部分）、Safe Anything（`patterns`）、zizmor 和 actionlint（`actions`），以及 OSV-Scanner（`dependencies`，单个约 59 MB 的二进制文件）。为你的平台安装缺失的工具（`doctor --install` 会下载这六个）：

```powershell
repoguard doctor --install
```

`doctor --install` 只通过 HTTPS 下载缺失的工具，在打开安装包之前根据内置清单校验 SHA-256，哈希不匹配则不安装任何内容。它不需要管理员权限。Opengrep 最大：在 Linux 上下载约 160 MB，在 Windows 上解压后约 200 MB（压缩包 zip 约 44 MB）。它还会获取缺失的 OSV 漏洞数据库（见下文）。

| 设置 | 值 |
|---|---|
| Windows 上的工具目录 | `%LOCALAPPDATA%\repoguard\tools` |
| Linux 上的工具目录 | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | 更改工具目录。仅限绝对路径：相对路径会相对于当前目录解析，而当前目录可能就是被扫描的仓库。 |
| 在 `PATH` 中找到的工具 | 被忽略。只认清单指定的副本；任何其他版本都视为缺失。 |

如果缺少工具，`scan` 会在 stderr 上给出警告并继续运行。受影响的连接器结果为 `not_verified`，绝不会是 `ok`：

```
Missing 1 tool: gitleaks (secrets)
→ run: repoguard doctor --install
```

### 漏洞数据库

`dependencies` 读取 OSV 数据库的本地副本：每个生态一个 zip（npm、PyPI、Go、Packagist、Maven、RubyGems、crates.io 和 NuGet），合计约 312 MB。`doctor --install` 会获取缺失的 zip，`repoguard doctor --update-db` 会更新全部。`doctor` 会显示数据库的时效。数据库超过 7 天时 `scan` 会给出警告；使用 `--profile production` 时，超过 30 天该连接器为 `not_verified`。

| 设置 | 值 |
|---|---|
| Windows 上的数据库目录 | `%LOCALAPPDATA%\repoguard\osv-db` |
| Linux 上的数据库目录 | `~/.local/share/repoguard/osv-db` |
| `REPOGUARD_OSV_DB_DIR` | 更改数据库目录。仅限绝对路径，原因与 `REPOGUARD_TOOLS_DIR` 相同。 |

仓库用到、但没有数据库的生态会显示为 `not_verified`，修复方法是 `repoguard doctor --update-db`，绝不会是 `ok`。

在运行连接器之前，如果仓库中有某个生态的锁文件而没有对应的数据库，`scan` 会在 stderr 上给出警告。它从不下载任何内容。

---

## ⌨️ 主要命令

```powershell
# 扫描当前文件夹并打印文本报告
repoguard scan

# 按公开（或即将公开）的仓库进行评估
repoguard scan --public

# 供工具使用的 JSON，供 CI 步骤摘要使用的 Markdown
repoguard scan --format json --out report.json
repoguard scan --format markdown

# 更严格的配置档，遇到中等及以上级别的发现时让构建失败
repoguard scan --profile production --fail-on medium

# 显示检测到的技术栈以及将运行哪些连接器
repoguard detect

# 解释一条规则：为什么重要、如何修复、如何验证、来源
repoguard explain secrets.secret-in-history

# 检查仓库在 GitHub 上的设置（需要 GH_TOKEN、GITHUB_TOKEN 或 gh auth login）
repoguard github check OWNER/REPO
repoguard github check OWNER/REPO --public

# 在议题、拉取请求、评论、审查、Release 和 Actions 日志中搜索密钥和私有词语
repoguard github content OWNER/REPO
repoguard github content OWNER/REPO --runs 200

# 在同一份报告中扫描并验证 GitHub（scan 联网的唯一方式）
repoguard scan --public --github OWNER/REPO

# 检查已发布的 Android 产物（本地文件或 GitHub 最新 Release）
repoguard artifact check app-release.apk app-release.aab
repoguard artifact check --github OWNER/REPO --public

# 创建包含配置档、可见性和 GitHub 仓库的 .repoguard.yml
repoguard init --profile standard --private

# 记录一个有时限的例外（最长 90 天）
repoguard waiver add --rule hygiene.missing-security-md --repository-scope --reason "Internal tool" --author "your-name" --expires-on 2027-03-01

# 针对某个有漏洞依赖的例外（必须提供 package 和 vulnerability）
repoguard waiver add --rule dependencies.cve --file package-lock.json --package example-package --vulnerability GHSA-xxxx-xxxx-xxxx --reason "No fixed version yet" --author "your-name" --expires-on 2027-03-01
# 依赖来源某个主机的例外（必须提供 --host）
repoguard waiver add --rule supply-chain.unknown-source --file package-lock.json --host npm.example.com --reason "公司镜像" --author "your-name" --expires-on 2027-03-01

# 显示已安装和缺失的工具、黑名单，以及生效的配置档和可见性
repoguard doctor

# 说明一次 scan 会遗漏哪些检查，不运行扫描，也不使用网络
repoguard doctor --check

# 下载或更新 OSV 漏洞数据库（8 个生态，约 312 MB）
repoguard doctor --update-db
```

### `scan` 选项

| 选项 | 说明 |
|---|---|
| `[PATH]` | 要扫描的仓库（默认：`.`） |
| `--public` · `--private` | 用于评估的可见性。仅限公开的规则（🌐）在 `--public` 下运行。 |
| `--profile <poc\|standard\|production>` | 策略配置档（默认：`standard`，或 `.repoguard.yml` 中指定的值） |
| `--format <text\|json\|markdown>` | 报告格式（默认：`text`） |
| `--out <file>` | 将完整报告写入文件，只打印摘要 |
| `--fail-on <critical\|high\|medium\|low\|never>` | 只改变退出码的阈值 |
| `--github <OWNER/REPO>` | 同时验证仓库在 GitHub 上的设置（见上文的 `github` 连接器）。不加此选项时，`scan` 保持离线 |
| `--lang <en\|pt-BR\|es\|fr\|zh-CN>` | 报告和消息的语言（全局选项，对任何命令有效；默认 `en`）。参见[报告语言](#报告语言) |

### `doctor --check` 选项

`repoguard doctor [PATH] --check` 按与 `scan` 相同的规则，显示每个连接器会运行、不会运行（及原因）还是不适用。它检查工具及其执行权限、仓库所用每个生态的 OSV 数据库、denylist 和临时文件夹。它不运行连接器，也不使用网络。支持 `--profile`、`--public` · `--private` 和 `--format <text|json>`。覆盖完整时退出码为 `0`，部分覆盖时为 `2`，配置错误时为 `3`。取决于文件内容的问题（无法读取或过大的文件、工具运行失败）只会在 `scan` 中出现。不带 `--check` 时，`doctor` 的行为与以前相同。

### `github check` 选项

`repoguard github check [OWNER/REPO]` 接受 `--path <文件夹>`（读取 `.repoguard.yml` 的位置，默认 `.`）、`--public` · `--private`、`--profile`、`--format`、`--out` 和 `--fail-on`，与 `scan` 相同。其报告格式相同，本地覆盖范围为空（`"history": "not_scanned"`）。

### `github content` 选项

`repoguard github content [OWNER/REPO]` 接受 `github check` 的全部选项，另有 `--runs <N>`：读取最新的多少次 Actions 运行的日志（默认 50，范围 0 到 1000）。

### `artifact check` 选项

`repoguard artifact check [FILE...]` 接受 APK 和 AAB 文件以及 `--github <OWNER/REPO>`（至少其一），另有 `--path <文件夹>`（读取 `.repoguard.yml` 和 `outdated` 所用代码的位置，默认 `.`）、`--public` · `--private`、`--profile`、`--format`、`--out` 和 `--fail-on`，与 `scan` 相同。其报告格式相同，只含 `android-artifact`，本地覆盖范围为空（`"history": "artifact_only"`）。某个产物无法读取或只部分验证（例如没有 `apksigner`）时，安全摘要为 `not_verified`，绝不是 `safe`，退出码至少为 `2`（使用 `--fail-on never` 时为 `0`）。

### 配置档

| 配置档 | 从此级别开始阻止 | 必需的连接器 |
|---|---|---|
| `poc` | 🔴 严重 | `secrets` 和 `forbidden-files` |
| `standard` *（默认）* | 🟠 高 | 适用于所检测技术栈的所有连接器 |
| `production` | 🟡 中 | 所有连接器 |

### 退出码

| 退出码 | 含义 |
|:---:|---|
| `0` | `safe`（安全）或 `safe_with_remarks`（安全但有备注） |
| `1` | `unsafe`（不安全）、`can_publish = no`，或管理错误 |
| `2` | `not_verified`（未验证），且没有触发 `1` 的原因 |
| `3` | 用法错误或 repo-guard 内部错误 |

`1` 的优先级高于 `2`。用 `disabled:` 关闭检查或用 `ignored:` 隐藏文件，同样得到 `2`，除非有 waiver 覆盖。

### 报告格式

`text` 面向人，`markdown` 适合放进拉取请求或 CI 步骤摘要，`json` 面向工具。JSON 带有 `"schema_version": 3`：`manual_review`（需要人工检查的项目）是对象列表，包含 `validator`、`what`、`reason`、`file` 和 `line`；`missing_tools` 列出缺失的工具，包含 `tool`、`version` 和 `connectors`。它还包含 `"language"` 和稳定的 `code` 字段（参见[报告语言](#报告语言)）。`coverage_status`（`complete` 或 `partial`）表示当前配置档的必需检查（公开仓库时还包括 `can_publish` 所依赖的检查）是否有未完成的；`coverage_gaps` 列出每个缺口，包含 `validator`、`code`、`required`、`how_to_resolve` 和 `accepted`（已由 waiver 接受）；`missing_databases` 列出没有 OSV 数据库的生态；每个校验器带有 `partial`（已运行但仍有内容未检查）和 `findings_omitted`（从列表中截掉的发现项）。

所有字段、`outcome` 与 `exit_code` 对照表以及错误 JSON 见 [docs/json-schema.md](docs/json-schema.md)（英文）。代理可以根据 `outcome` 做决定。

### 报告语言

报告、规则文本和命令行消息默认使用**英语**。你可以选择巴西葡萄牙语（`pt-BR`）、西班牙语（`es`）、法语（`fr`）或简体中文（`zh-CN`）。以下顺序中，先存在的优先：

1. `--lang <代码>`，全局选项，对任何命令都有效；
2. 环境变量 `REPOGUARD_LANG`（为空视为未设置）；
3. 仓库的 `.repoguard.yml` 中的 `language:`；
4. `en`。

```bash
repoguard scan . --lang es                 # 1. 选项，适用于任何命令
REPOGUARD_LANG=fr repoguard scan .         # 2. 环境变量
repoguard scan .                           # 3. 在 ./.repoguard.yml 中设置 "language: pt-BR"
```

```yaml
# .repoguard.yml
profile: standard
visibility: public
language: pt-BR   # en（默认）、pt-BR、es、fr 或 zh-CN
```

代码不区分大小写，并接受用 `_` 代替 `-`（`pt_br` 可用）。未知的值，无论来自选项、环境变量还是文件，都属于使用错误：退出码为 3，并列出可接受的代码。repo-guard 不会读取操作系统语言。`doctor` 和 `explain` 也从仓库的 `.repoguard.yml` 读取 `language:`，与 `scan` 使用同一个文件。

语言只改变写给人看的文本。JSON 的键、规则 id、枚举值、结论、发现项的 `id` 和退出码在任何语言下都相同。JSON 在 `"schema_version"` 之后紧跟 `"language"`，每个带动态文本的条目都有稳定的 `code`（`not_verified[].code`、`manual_review[].code`、`coverage.excluded[].code`、`validators[].reason_code`、`findings[].evidence_code`，以及 `remarks`，它是 `{code, text}` 的列表），因此工具无需匹配翻译后的文字：

```json
{
  "schema_version": 3,
  "language": "pt-BR",
  "remarks": [
    { "code": "report.visibility_assumed_private", "text": "visibilidade não informada: assumida privada" }
  ],
  "validators": [
    { "id": "secrets", "status": "not_verified", "reason": "…", "reason_code": "secrets.gitleaks_missing" }
  ]
}
```

`--help` 保持英语，`how_to_verify` 也是（它是要运行的命令）。翻译在 AI 协助下完成，欢迎通过 pull request 提出修正：编辑 `src/i18n/<代码>.yml` 或 `src/conectores/<id>/texts.<代码>.yml`（参见 [Translating](docs/connectors.md#translating)，英文）。某种语言缺少的文本会以英语输出。

---

## 🔒 安全与隐私模型

- **只读：** repo-guard 从不运行被扫描仓库中的代码、脚本、钩子或构建文件，也从不调用 `git` 二进制文件（只有 Safe Anything 会调用，Opengrep 也可能调用，两者都被限制在副本内；见限制）。
- **离线扫描：** `scan` 不建立任何网络连接。`doctor` 是唯一使用网络的命令（`--install` 和 `--update-db`），并且只获取内置清单中的 URL，以及 `osv-vulnerabilities.storage.googleapis.com` 上的 OSV 数据库 zip。
- **经过验证的下载：** 仅限 HTTPS，工具的上限为 200 MiB，解压前校验 SHA-256，并以原子方式安装。OSV 数据库的 zip 没有公布校验和（参见下文“限制”）。
- **隔离的工具：** 外部工具在清空的环境中运行，时间限制为 100 秒，输出上限为 64 MiB，工作目录位于被扫描仓库之外。
- **已脱敏的密钥：** repo-guard 读取的 Gitleaks 结果从不包含密钥值。任何报告格式都不会显示绝对路径。
- **无遥测：** 不会向任何地方发送数据。私有黑名单保存在你的机器上（Windows 上为 `%LOCALAPPDATA%\repoguard\owner-denylist.yml`，Linux 上为 `~/.config/repoguard/owner-denylist.yml`，或通过 `REPOGUARD_DENYLIST` 指定）。

---

## 🛠️ 构建与测试

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

运行真实工具（Gitleaks、Opengrep、Safe Anything、zizmor、actionlint 和 OSV-Scanner）的测试只有在执行 `repoguard doctor --install`（它也会获取 OSV 数据库）之后、并设置 `REPOGUARD_TEST_TOOLS=1` 时才会运行。CI 在 Windows 和 Linux 上运行相同的步骤，然后用 repo-guard 自身扫描本仓库，并把报告发布到运行摘要中。参见 [CONTRIBUTING](CONTRIBUTING.md)。各版本的变更见 [CHANGELOG](CHANGELOG.md)（英文）。

---

## ⚠️ 限制

- 目前所有连接器都会运行。`github` 只在使用 `github check` 或 `scan --github` 时运行，`github-content` 只在使用 `github content` 时运行，`android-artifact` 只在使用 `artifact check` 或 `scan --github` 时运行。
- Android 源码连接器是启发式的。`android-webview` 看不到写成提前返回（`if (!BuildConfig.DEBUG) return`）或否定判断的 `else` 分支的保护，因此会把它们报告为未受保护；它只在同一文件或同一目录中查找桥接类；完全没有 CSP 的 HTML 不算问题。`android-build` 不会跟踪通过变量、`ext` 块或 convention plugin 传递的值（它们会成为 `not_verified`），看不到像 `android.buildTypes.release.minifyEnabled = false` 这样的单行设置，也不读取 `gradle.properties`。`android-manifest` 读取的是源清单而不是合并后的清单：看不到构建时从库合并进来的清单，`release` 清单用 `tools:replace` 覆盖 `main` 的属性也不会消除 `main` 上的问题。因只监听系统广播而被豁免的 receiver 仍会收到其他应用发来的显式 `Intent`，因此其 `onReceive` 必须检查 action；该连接器不会读取代码来确认这一点。`android-pipeline` 只读取 GitHub Actions，不跟进可复用工作流或脚本。
- 在应用代码中，`secure-defaults` 只能看到写在代码里的 TLS 设置。程序运行时才读取的值（环境变量、配置文件）不会被检查。这包括从环境变量读取的密钥交换组列表。
- `secure-defaults` 不会跟随对本身不是候选文件的相对 `include`（例如 nginx 中的 `include snippets/tls.inc;`）。对仓库之外文件的 `include` 同样不会被跟随：它会列在 `coverage.excluded`（覆盖范围之外）下，不影响结论。
- `secrets` 扫描的是范围的扁平化临时副本，因此 Gitleaks 默认的文件夹排除规则（如 `node_modules/` 和 `vendor/`）不会生效。这只会增加发现。Gitleaks 还会按文件名和开头字节跳过文件（`package-lock.json`、`*.svg`、`*.pdf`、`gradlew`、`*.gz` 等）：这些文本会以中性名称或在中性首行之后交给它，因此会被扫描；对 PDF 或压缩文件而言，扫描的是原始字节，而不是其内部压缩的内容。这类内容以及 UTF-32 文本也会在覆盖范围中列为可能未扫描。有两类内容不会被扫描，并列在覆盖范围中：`go.sum`、`go.work.sum` 和 `verification-metadata.xml`（其中的校验和会被 Gitleaks 当作密钥上报），以及二进制内容（前 8 KiB 中含 NUL 字节），Gitleaks 可能不会扫描它。超过 5,000,000 字节的文件会被跳过，并连同原因列在覆盖范围中。超过 100,000 字节的内容会分成相互重叠 16 KiB 的若干部分交给 Gitleaks，避免密钥丢失在它的读取块之间；二进制内容（前 8 KiB 中含 NUL 字节）仍整体传递，因此位于其两个读取块之间的密钥可能无法发现。长于 16 KiB（无论是否经过编码）且跨两个部分的密钥也可能无法发现；私钥若起始于切分点之前最多 64 KiB 且能放入一个部分，则保持完整。当切分点落在一行中间时，整个内容也会完整地交给它一次，因此切分不会丢失 Gitleaks 在未切分内容中能发现的东西。
- 刻意构造、使 Gitleaks 内存占用超过 3 GB 的内容会被报告为未搜索。
- 检测到但没有专属连接器的技术栈，评估结果为部分评估。
- `github` 只与 `api.github.com` 通信（不支持 GitHub Enterprise Server），并且不跟随重定向，因此重命名的仓库需要使用新名称。Dependabot 警报和 Immutable Releases 端点返回的 404 只有在令牌拥有仓库管理员权限时才算“已关闭”；否则记为 `not_verified` 或 `manual_review` 项。组织共享的 runner 不会出现在仓库端点中，会归入 `manual_review`。列表最多读取 10 页和 20 个标签 ruleset。不读取组织的 webhook 和组织的 secrets。CodeQL 对工作流文件的分析不算作一种语言。没有默认设置时，没有推送的仓库需要定时分析才能保持在 90 天之内，已归档的仓库也不例外。待接受的邀请不计为协作者；对 code scanning 而言，任意工具的分析都算数，无论它覆盖了什么。`github check` 不扫描议题、评论和 Actions 日志的内容：那是 `github content` 的工作。
- `github content` 不读取 Discussions、wiki、Projects、工作流构件、作业摘要和注解、编辑历史、已删除的条目、标签（labels）、里程碑、运行标题、作业名称、分支名称、压缩文件内部和图片；没有令牌时每小时限 60 次请求，且不读取日志。文本按与 `secrets` 相同的方式切分成若干部分交给 Gitleaks：长于 16 KiB（无论是否经过编码）且跨两个部分的密钥可能无法发现；私钥若起始于切分点之前最多 64 KiB 且能放入一个部分，则保持完整。当切分点落在一行中间时，整个内容也会完整地交给它一次，因此切分不会丢失 Gitleaks 在未切分内容中能发现的东西；仅限不超过 5,000,000 字节的内容，因为 Gitleaks 会跳过更大的文件。充斥密钥的文本可能耗尽搜索时间；其余内容将报告为未搜索。紧接在损坏的终端转义序列之后的密钥或私有词条可能丢失首字母而被漏掉。
- `android-artifact` 只读取 `.apk` 和 `.aab`（不读取 `.apks`、`.xapk` 或 v4 签名文件），不运行 MobSF，目前也没有针对导出组件的规则。AAB 的签名从不进行密码学验证。当清单以资源引用的形式给出 `debuggable` 或 `allowBackup` 时，不解析其值，该项为部分 `not_verified`；缺少 `allowBackup` 时按开启处理，与平台一致。
- 仅存在于历史中的内容（大型二进制文件、云客户端配置）暂不评估，会显示在 `manual_review` 中。
- `sast`、`patterns`、`actions` 以及 `secure-defaults` 的代码部分只查看工作树（已跟踪的文件，以及 Git 没有忽略的未跟踪文件），不查看历史。`secrets`、`forbidden-files`、`personal-data`、`authors`、`ai-traces` 和 `metadata` 会查看历史。
- `metadata` 并不读取所有可能带有元数据的内容：
  - 超过 5 MiB（PNG、JPEG、WebP、PDF）、100 MiB（视频、音频、HEIC、AVIF、文档）或 32 MiB（notebook）的文件不做验证，缺少实际内容的 Git LFS 指针同样如此。
  - GoPro 和 `camm` 遥测轨道以及 Canon 厂商 box 报告为未验证。其他定时元数据轨道（部分 iPhone 视频）不读取，也不报告。附加在 JPEG 结尾之后的视频（动态照片）不读取。
  - 旧版二进制 Office 文件（`.doc`、`.xls`、`.ppt`）、`.xlsb`、文档中嵌入的文档、SVG、GIF 和 TIFF 不读取。
  - 在 notebook 中，`metadata.widgets` 以及 Markdown 或 HTML 里的 `data:` URI 不读取。早于 nbformat 4 的 notebook 不做验证。
  - 在 PDF 中，以独立对象存放的值最多跟踪 16 次；无法跟踪时，该文件视为未验证。
  - 在文档和 notebook 中，忽略程序自行写入的作者名：`python-docx`、`openpyxl`、`Apache POI`、`Microsoft Office User` 和 `Unknown Author`。
  - `personal-data`、`ai-traces` 和 `hidden-text` 仍不读取超过 5 MiB 的文件，因此即使 `metadata` 读过该文件，扫描仍为 `not_verified`。
  - `metadata` 运行 100 秒后停止，保留已发现的内容，并将其余部分报告为未验证。
- `hidden-text` 只读取工作树、暂存内容以及提交信息和附注标签信息：不读取历史提交中的文件，也不读取 Git Notes，因此在后续提交中删除的字符不会被报告。二进制文件（前 8 KB 中含空字节，或不是有效 UTF-8 的文件中任意位置含空字节；带 BOM 的 UTF-16 会被读取）不做检查，超过 5 MiB 的文件报告为未验证。较短的变体选择符序列（不超过 7 个）以及不在拉丁字母之间的连接符不会被报告，因此仍可能用这种方式隐藏数据。
- `supply-chain` 只读取工作区，不读取历史。这里没有读取器的锁文件（`yarn.lock`、`bun.lock`、`poetry.lock`、`uv.lock`、`Pipfile.lock`、`pdm.lock`、`pylock.toml`、`go.mod`、`pom.xml`、`gradle.lockfile`、`Gemfile.lock`、`packages.lock.json`、`conan.lock`、`pubspec.lock`、`mix.lock` 以及 `package-lock.json` v1）记为未验证。版本目录、`apply from` 下载的脚本（只检查其地址）和 `gradle/verification-metadata.xml` 不读取，通过插件或辅助函数声明的仓库看不到。pnpm 9 不在锁文件中记录哪些包运行脚本，因此这一项进入 `manual_review`；pnpm 也不为注册表中的包写入注册表地址，所以只有写明了 tarball 地址时才能看到镜像。可以重定向注册表的 `.npmrc`、`pip.conf`、环境变量和 `.cargo/config.toml` 不读取。
- `ai-traces` 只在同时包含对话双方的数据文件（`.json`、`.jsonl`、`.log`、`.txt`、`.md` 以及无扩展名的文件）中报告 JSON 对话记录，因此调用 AI API 的代码不会被标记。`privacy` 只根据标题识别 README 章节，不看其内容。
- 用于配置工具的文件不会交给这些工具：`.gitignore`、`.semgrepignore`、`.safe-anything-ignore`、`osv-scanner.toml`、`zizmor.yml`/`zizmor.yaml` 和 `actionlint.yml`/`actionlint.yaml`，任何文件夹中的都一样。`.github/workflows/` 下的工作流是例外：即使名为 `zizmor.yml` 或 `actionlint.yml` 也从不扣留，因为 zizmor 和 actionlint 运行时已关闭自身配置，仍会审计这个文件。每个被扣留的文件都会列在覆盖范围中（`coverage.tool_config_withheld`），因此仓库无法靠附带其中之一来隐藏发现。
- Opengrep 运行时关闭了默认的忽略列表，因此 `tests/`、`vendor/` 等文件夹也会被扫描。Opengrep 始终跳过 `*.min.js` 文件，它们会列在覆盖范围中（`coverage.tool_skipped`）。
- Safe Anything 没有关闭行内抑制注释的选项，因此以这种方式被静默的发现不会被报告。`loose-suppressions` 会指出这些注释。
- Safe Anything 会自己运行 `git ls-files`，使用你 `PATH` 中的 `git`。repo-guard 把它限制在工作树副本内，因此它看不到其他仓库，也看不到系统的 Git 配置。Opengrep 也以同样的限制运行，以防它调用 `git`。Safe Anything 跳过的文件会列在覆盖范围中。被跳过的文件夹（如依赖文件夹）和按扩展名跳过的文件（图片、字体、音频和视频、压缩包、可执行文件和库、`.map`、`.jsonl`、`.log`）按数量归并。可能藏有代码的文件（`*.min.js`、超过大小限制的文件，以及前 8 KB 中含有 NUL 字节的文件）则逐个列出。空文件不会列出。
- zizmor 只离线运行，因此它的在线审计不在检查之列。
- Opengrep 和 zizmor 不发布校验和文件：它们的完整性依赖固定的 SHA-256 摘要，该摘要由 GitHub 为每个发布文件显示。Cosign 签名不会被校验。
- `secure-defaults` 的代码部分需要 Opengrep。没有它时，配置检查仍会运行，报告会说明代码部分未被验证。
- 在 Windows 上，每个工具都在一个 Job Object 中运行，它会结束该工具的整个进程树。工具在被关联到 Job 之前的几微秒内启动的孙进程可能逃脱。
- 在 Unix 上，每个工具都在自己的进程组中运行，因此对 repo-guard 按 Ctrl+C 不会传到工具的进程：它们会继续运行，直到自行结束。
- OSV 服务器没有为其数据库 zip 发布签名或校验和。`doctor` 只检查每个 zip 能否打开、每个条目能否通过 CRC32，因此只能发现损坏的下载，发现不了篡改。
- 只扫描数据库所含 8 个生态的锁文件。其他生态（Conan、Pub、Hex 等）的锁文件会在覆盖范围中列为未扫描。
- 在所在文件夹或上级文件夹中没有锁文件的清单（`package.json`、`pyproject.toml`、`Cargo.toml`、`Gemfile`、`composer.json`、`build.gradle`、`*.csproj`、`*.fsproj`、`*.vbproj`，或只有 `gradle/libs.versions.toml`）会显示为 `not_verified` 并附带说明。它绝不会是 `ok`，也绝不会按版本范围的最低版本去猜。此外，只声明插件的 `build.gradle` 或 `build.gradle.kts`（在 `buildscript { }` 和 `subprojects { }` 之外没有 `dependencies` 块），如果同一文件夹中有 `buildscript-gradle.lockfile`，就算已锁定。
- requirements 文件只有在每个依赖都用 `==` 固定时才会被扫描。带有 `-r` 或 `-c` 引用时，只有被引用的仓库内文件也全部固定，才算固定（引用链上限为深度 32 和 1000 个文件）。否则该文件不会发送给 OSV-Scanner，并显示为未验证。OSV-Scanner 只读取文件名中 `requirements` 和 `.txt` 都是小写的 requirements 文件，因此像 `Requirements.txt` 这样的文件也不会发送，并显示为未验证。
- repo-guard 无法交给 OSV-Scanner 的锁文件（超过 5,000,000 字节、符号链接、无法读取或文件名不可移植），以及 OSV-Scanner 收到但没有读取的锁文件，都会显示为未验证，绝不会是 `ok`。OSV-Scanner 读取后没有找到任何包的锁文件会列在覆盖范围中。当 OSV-Scanner 以退出码 1 结束并写出 repo-guard 无法识别的错误行时，该连接器同样会部分未验证。
- 从 `pom.xml` 中只读取带字面版本号的直接依赖，该文件会列在覆盖范围中。
- `gradle/dependency-locks/` 中的 Gradle 锁文件不会被 OSV-Scanner 读取：该模块会显示为“格式不受支持”。`gradle.lockfile` 和 `buildscript-gradle.lockfile` 会被发送。
- OSV-Scanner 还会把信息性通告（例如 RustSec 的 “unmaintained” 通告）作为 `dependencies.cve` 报告，没有评分时级别为低。对本仓库的扫描会显示一条（chrono 0.4.45，RUSTSEC-2026-0543）。恶意软件包（任何 `MAL-*` 通告）显示为严重。
- 项目许可证的识别方式是：把许可证文件与内置于二进制文件中的 21 个 SPDX 文本比对（词二元组 Dice 系数至少 0.90），或者文件中只有 `SPDX-License-Identifier` 行，且其中每个标识符都在 SPDX 许可证列表中（已内置，共 740 个标识符）或是 `LicenseRef-*` 标识符；其他任何标识符都会给出 `licenses.non-spdx`。这 21 个之外的有效 SPDX 标识符或 `LicenseRef-*` 标识符会被识别，但按非宽松许可处理。括号嵌套超过 64 层的表达式不会被识别。文本和标识符列表来自 `spdx/license-list-data` v3.29.0。
- 依赖的许可证从 `package-lock.json` 和 `npm-shrinkwrap.json`（lockfileVersion 2 或 3；在其所在文件夹中以 shrinkwrap 为准）、`composer.lock` 读取；Gradle、Maven 和 Cargo 见下一条。其他所有生态（包括已固定的 requirements），以及所在文件夹或上级文件夹中没有其包管理器锁文件的依赖清单（例如没有 `package-lock.json` 的 `package.json`，或没有 `Cargo.lock` 的 `Cargo.toml`），合起来只会给出一条“依赖许可证不可用”的未验证项，且仅限公开扫描。只有项目许可证被识别且为宽松许可时才会执行该检查。开发依赖不在检查范围内，LGPL 不会被标记。GPL 常见的非 SPDX 写法（`GPLv2`、`GPLv3`、`GPL-2`、`GPL-3`、`GPL2`、`GPL3` 和 `AGPLv3`，也包括带 `+` 或 `-or-later` 的写法）按强 copyleft 处理。用文字写出的 "GPLv3 or later" 按 `GPLv3+` 处理。缺失、括号嵌套超过 64 层，或依赖于非 SPDX 标识符的词（例如 "GPLv3 or any later version"）的依赖许可证无法解析，其锁文件会被报告为未验证。
- Gradle、Maven 和 Cargo 项目的依赖许可证从包管理器的本地缓存读取，离线进行，不执行任何程序：Gradle 读取 `gradle.lockfile` 和 `gradle/dependency-locks/*.lockfile`（按配置的锁文件；只算生产配置，即名称含 `classpath` 且不含 `test`；构建类路径 `buildscript-gradle.lockfile` 算作已读取，没有包），Maven 读取 `pom.xml`（只看直接依赖；`test`、`provided` 和 `system` 作用域不计，并会给出未验证项 `licenses.pom_direct_only`，说明传递依赖未检查），Cargo 读取 `Cargo.lock`（不含开发依赖和构建依赖）。每个包的 POM 或 `Cargo.toml` 会在 `GRADLE_USER_HOME`（默认 `~/.gradle`）、`REPOGUARD_MAVEN_REPO`（默认 `~/.m2/repository`）和 `CARGO_HOME`（默认 `~/.cargo`）中查找；Java 坐标会同时在 Gradle 和 Maven 缓存中查找。因此结果取决于运行扫描的机器上缓存了什么：缓存中缺少的包会为每个锁文件增加一条未验证项 `licenses.dependency_not_in_cache`，并提示先在该机器上构建项目（`gradle build`、`mvn dependency:resolve` 或 `cargo fetch`）。无法对应到 SPDX 标识符的 POM 许可证名称按未读取处理，绝不会被当作兼容。
- CC-BY-SA 署名检查（规则 `licenses.cc-by-sa-without-attribution`）和第三方资源检查都是启发式的。CC-BY-SA 扫描会在覆盖范围中列出超过 1 MiB 的文本文件和无法读取的文件。
- 英语以外的翻译在 AI 协助下完成，可能有错误；缺少的文本会以英语输出（参见[报告语言](#报告语言)）。

---

## 🤝 添加检查

每个连接器都是一个文件夹，其中包含 `conector.yml`（规则、严重级别、说明和来源），如果有原生代码，还包含 `mod.rs`。从 `src/conectores/_template/` 开始，并参照[连接器指南](docs/connectors.md)。

---

## 📄 许可证

本项目采用 **Apache License 2.0**（暂定）授权。详情请参见 [LICENSE](LICENSE) 文件。[NOTICE](NOTICE) 文件注明了内置于二进制文件中的 SPDX License List 文本的出处（`spdx/license-list-data` v3.29.0）；该仓库没有声明明确的许可证，因此这是一种礼节性的署名。
