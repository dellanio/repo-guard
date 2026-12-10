<div align="center">

<img src="assets/logo.png" alt="repo-guard 标志" width="128" />

# repo-guard (repoguard)

**面向 Git 仓库的本地发布前安全检查：泄露的密钥、禁止提交的文件、不安全的 TLS 默认值和仓库规范，汇总为一个结论**

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-安装)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-安装)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-安全与隐私模型)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)

*在推送之前、仓库公开之前或在 CI 中运行它。repo-guard 只读取仓库，从不运行仓库中的任何内容，并告诉你是否可以安全发布。*

[English](README.md) · [Português](README.pt-BR.md) · [Español](README.es.md) · [Français](README.fr.md) · **简体中文**

</div>

---

## ⚡ 问题

仓库的泄露方式，只看最新一次提交是发现不了的：

- 在最后一次提交中删除的令牌**仍然留在历史记录中**以及 Git Notes 里，任何人克隆仓库后都能读到；
- 一次不经意的 `git add .` 就会把 `.env` 文件、签名密钥、`local.properties` 和构建产物提交进去；
- 某个配置文件悄悄关闭了 TLS 证书验证，重新启用了 TLS 1.0，或者固定了一份会丢掉后量子保护的密钥交换列表；
- Semgrep、Bandit 等扫描器的行内抑制注释会让发现静默，却没有记录是谁决定的、为什么这么做；
- AI 智能体的目录和对话记录、缺失的 `README`/`SECURITY.md`、没有密钥屏蔽块的 `.gitignore`，最终都会和代码一起公开。

每一项都需要不同的工具、不同的配置，以及不同的结果解读方式。

---

## 💡 解决方案：repo-guard

**repo-guard**（`repoguard`）是一个单文件命令行程序，它对仓库运行一组检查，并回答一个问题：**这个仓库可以发布吗？**

1. **检查 Git 保存的一切内容：** 当前工作树、历史中的每一次提交以及 Git Notes。
2. **运行原生检查和固定版本的外部扫描器**（目前是 Gitleaks），每个都相互隔离、离线运行并有时间限制。
3. **应用策略：** 配置档（`poc`、`padrao`、`producao`）、仓库可见性（公开或私有）以及有时限的例外（waiver）。
4. **给出结论和退出码**，供 CI 使用，并提供文本、JSON 或 Markdown 格式的报告。

> **失败即关闭（fail closed）：** 无法运行的检查绝不会显示为 `ok`。缺少工具、崩溃或超时都会变成 `nao_verificado`（未验证），结论中会如实说明。

---

## 🚀 主要特性

- 📦 **单一二进制文件，使用 Rust 编写：** 无需运行时、无需安装程序、无需管理员权限。可在 Windows x64、Linux x64 和 Linux ARM64 上运行。
- 🛡️ **从不执行被扫描的仓库：** 不运行构建脚本，不触发钩子，也不调用 `git` 二进制文件。Git 通过 [gix](https://github.com/GitoxideLabs/gitoxide) 在进程内读取。
- 🔌 **100% 离线扫描：** `scan` 从不访问网络。只有 `doctor --install` 会下载内容。
- 🔐 **经过验证的外部工具：** 内置清单为每个平台固定了每个工具的版本、URL 和 SHA-256。在打开安装包之前先校验哈希，不匹配则不安装任何内容。
- 🙈 **密钥不会离开扫描器：** Gitleaks 以 `--redact` 运行，报告中显示 `[MASCARADO:gitleaks:<rule>]` 而不是原始值。
- 🚫 **被扫描的仓库无法关闭检查：** 其 `.gitleaks.toml`、`.gitleaksignore` 以及行内的 Gitleaks 抑制注释都会被忽略。只有带有作者、原因和到期日期（最长 90 天）的 waiver 才有效。
- 🧭 **区分公开与私有：** 有些检查只有在仓库已经公开或即将公开时才有意义。
- 🧩 **每项检查一个文件夹：** 每个连接器位于 `src/conectores/<id>/`，规则用 YAML 编写；目录在构建时生成。参见[连接器指南](docs/conectores.md)。
- 🧾 **机器可读的输出：** 带有 `schema_version` 的 JSON、稳定的规则 id，以及为 CI 设计的退出码。

---

## 🔍 repo-guard 检查什么

每条发现都包含规则 id、严重级别、说明（`por_que`）、修复方法（`como_corrigir`）、确认方法（`como_verificar`）以及主要来源。`repoguard explain <rule>` 会将这些全部打印出来。

**严重级别：** 🔴 严重 · 🟠 高 · 🟡 中 · 🔵 低 · ⚪ 信息 · 🌐 = 仅对公开仓库评估（`--publico`）。

### 目前可用

#### `segredos`：密钥（Gitleaks 8.30.1）

在范围（工作树、历史和 notes）的临时副本上运行清单中指定的 Gitleaks，不使用被扫描仓库的任何配置。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `segredos.segredo-no-codigo` | 🔴 | 查找当前代码中的凭据：任何有权访问仓库的人都可以使用它们。 |
| `segredos.segredo-no-historico` | 🔴 | 查找过往提交和 Git Notes 中的凭据：在最新提交中删除密钥并不会把它从历史中移除。 |

#### `arquivos-proibidos`：不应纳入版本控制的文件

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `arquivos-proibidos.chave-de-assinatura` | 🔴 | 签名密钥和密钥库：持有者可以冒用你的名义签署伪造的发布版本。 |
| `arquivos-proibidos.env-versionado` | 🟠 | 已提交的 `.env` 文件，通常包含凭据和基础设施地址。 |
| `arquivos-proibidos.google-services-chave-servidor` | 🟠 | 客户端配置文件中的 Firebase 服务器密钥，他人可借此滥用该项目。 |
| `arquivos-proibidos.rastro-de-agente` | 🟠 | AI 智能体的目录和文件（`.claude/`、`AGENTS.md`、`docs/superpowers/`……），会暴露对话和内部工作。 |
| `dados-pessoais.termo-privado` | 🟠 | 你的私有黑名单（保存在所有仓库之外）中的任何词条出现在仓库里。 |
| `arquivos-proibidos.local-properties` | 🟡 | `local.properties`，包含本机路径，有时还有 API 密钥。 |
| `arquivos-proibidos.artefato-de-build` | 🟡 | 已提交的 APK、AAB 和 JAR 文件，可能隐藏过时或调试代码，并使仓库膨胀。 |
| `arquivos-proibidos.config-cliente-cloud` | 🟡 🌐 | `google-services.json`、`GoogleService-Info.plist` 及类似文件，会暴露云项目标识符。 |
| `arquivos-proibidos.binario-grande` | 🔵 | 大型二进制文件，即使删除后也会让仓库永久膨胀。 |

#### `padrao-seguro`：安全默认值的退化

读取 nginx、Apache、HAProxy、Caddy 和 Traefik 的配置，`go.mod`、`go.work` 和 `//go:debug`，以及 `Cargo.toml`。没有配置意味着采用运行时默认值，此时不会报告任何内容。

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `padrao-seguro.verificacao-tls-desligada` | 🟠 | 关闭了 TLS 证书验证：网络上的任何一方都可以冒充服务器，读取或篡改流量。 |
| `padrao-seguro.protocolo-tls-antigo` | 🟡 | 启用了 SSLv3、TLS 1.0 或 TLS 1.1（RFC 8996 和 RFC 9325 已禁止），或排除了 TLS 1.3。 |
| `padrao-seguro.lista-fixa-de-grupos` | 🟡 | 固定的密钥交换组列表只包含经典曲线，会禁用 `X25519MLKEM768`，使流量暴露在“现在截获，日后解密”的风险之下。 |
| `padrao-seguro.godebug-enfraquece` | 🟡 | Go 的 `godebug` 设置关闭了混合后量子密钥交换，或重新启用了弱算法。 |
| `padrao-seguro.rustls-sem-pos-quantica` | 🔵 | `rustls` 仅使用 `ring` 提供者构建，只能协商经典组。 |

#### `higiene`：仓库规范

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `higiene.agente-sem-gitignore` | 🟡 | 本地智能体目录没有被忽略，下一次 `git add .` 就会把它提交进去。 |
| `higiene.sem-readme` | 🟡 | 没有 README：没人知道项目是做什么的，也不知道怎么用。 |
| `higiene.gitignore-sem-segredos` | 🟡 | `.gitignore` 没有忽略 `.env` 文件和密钥。 |
| `higiene.readme-incompleto` | 🟡 🌐 | README 缺少安装、构建与测试或限制说明章节。 |
| `higiene.env-example-incoerente` | 🟡 🌐 | 代码读取的变量在 `.env.example` 中缺失。 |
| `higiene.security-md-sem-pvr` | 🟡 🌐 | `SECURITY.md` 没有指向 GitHub 私密漏洞报告（Private Vulnerability Reporting），或暴露了个人邮箱。 |
| `higiene.caminho-fixo-no-build` | 🟡 🌐 | 构建脚本中的机器绝对路径，会让其他人无法构建项目。 |
| `higiene.gitignore-incompleto` | 🔵 | `.gitignore` 缺少针对该技术栈的块（构建输出、IDE、操作系统、截图等）。 |
| `higiene.sem-security-md` | 🔵 | 没有 `SECURITY.md`：发现漏洞的人不知道如何报告。 |
| `higiene.sem-dependabot` | 🔵 | 没有用 Dependabot 或 Renovate 来保持依赖和 Actions 为最新。 |
| `higiene.sem-ci-em-pr` | 🔵 | 没有在拉取请求上运行构建和测试的 CI。 |
| `higiene.sem-contributing` | 🔵 🌐 | 公开项目中没有 `CONTRIBUTING.md`。 |
| `higiene.sem-gitattributes` | 🔵 🌐 | 没有 `.gitattributes`，LF 与 CRLF 换行符会在不同系统间造成嘈杂的 diff。 |

#### `ignores-soltos` 和 `waivers`：受控的例外

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `ignores-soltos.comentario-de-supressao` | 🟡 | 让 Semgrep、Bandit、Gitleaks 等扫描器静默、却没有记录原因的 waiver 的行内注释。 |
| `waivers.vencido` | 🟡 | 已过期的 waiver：例外已经结束，检查重新生效。 |
| `waivers.invalido` | 🟡 | 不完整或与任何发现都不匹配的 waiver。 |

### 路线图

这些连接器已在目录中（因此 `repoguard explain` 认识它们的规则），但尚未运行。在运行之前，它们在报告中显示为 `nao_verificado`（“尚不可用”），绝不会显示为 `ok`。

<details>
<summary><b>GitHub Actions</b>（<code>actions</code>，8 条规则）</summary>

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `actions.runner-self-hosted` | 🔴 🌐 | 公开仓库中的自托管 runner，外部 PR 可以在 runner 机器上运行代码。 |
| `actions.injecao-de-script` | 🟠 | `run:` 中包含第三方数据的 `${{ }}` 表达式，会导致任意命令执行。 |
| `actions.pull-request-target` | 🟠 | `pull_request_target` 在持有密钥和写权限的情况下检出不受信任的 PR 代码。 |
| `actions.workflow-run-inseguro` | 🟠 | `workflow_run` 工作流信任来自不受信任 PR 的产物或代码。 |
| `actions.permissoes-amplas` | 🟡 | 工作流令牌的权限超出所需。 |
| `actions.action-sem-hash` | 🟡 | 通过标签或分支而不是提交哈希引用 Actions。 |
| `actions.checkout-persiste-credenciais` | 🟡 | `actions/checkout` 没有设置 `persist-credentials: false`，令牌会留在 `.git` 中。 |
| `actions.sem-permissions-no-topo` | 🔵 | 工作流顶层没有 `permissions:` 块。 |

</details>

<details>
<summary><b>GitHub 仓库设置</b>（<code>github</code>，18 条规则）</summary>

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `github.runner-self-hosted` | 🔴 🌐 | 在公开仓库上注册了自托管 runner。 |
| `github.sem-protecao-da-branch` | 🟠 | 默认分支没有保护。 |
| `github.force-push-permitido` | 🟠 | 受保护分支允许强制推送。 |
| `github.secret-scanning-desligado` | 🟠 | 密钥扫描（secret scanning）已关闭。 |
| `github.push-protection-desligado` | 🟠 | 推送保护已关闭，包含已知密钥的推送不会被拦截。 |
| `github.historico-fora-do-git` | 🟠 🌐 | Issue、PR、评论和 Actions 日志会随仓库一起变为公开。 |
| `github.exclusao-da-branch-permitida` | 🟡 | 受保护分支可以被删除。 |
| `github.sem-status-checks` | 🟡 | 合并前没有要求必须通过的状态检查。 |
| `github.dependabot-desligado` | 🟡 | Dependabot 警报和安全更新已关闭。 |
| `github.actions-token-com-escrita` | 🟡 | `GITHUB_TOKEN` 默认具有写权限。 |
| `github.fork-pr-sem-aprovacao` | 🟡 🌐 | 来自 fork PR 的工作流无需批准即可运行。 |
| `github.pvr-desligado` | 🟡 🌐 | 私密漏洞报告（Private Vulnerability Reporting）已关闭。 |
| `github.tag-de-release-sem-protecao` | 🟡 🌐 | 发布标签可以被移动到不同的代码上。 |
| `github.plano-sem-protecao` | 🟡 | 免费套餐上的私有仓库，分支保护不会强制执行。 |
| `github.secret-scanning-sem-extras` | 🔵 🌐 | 密钥扫描没有自定义模式或有效性检查。 |
| `github.releases-mutaveis` | 🔵 🌐 | 发布后二进制文件仍可被替换的 Release。 |
| `github.revisao-humana` | ⚪ | 合并前不要求人工审查。 |
| `github.inventario.*` | ⚪ 🌐 | 发布前对 Actions 运行记录、Issue、PR、wiki 和 Pages 的清点。 |

</details>

<details>
<summary><b>Android</b>（<code>android-manifesto</code>、<code>android-build</code>、<code>android-webview</code>、<code>android-pipeline</code>、<code>android-artefato</code>，22 条规则）</summary>

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `android-manifesto.debuggable` | 🔴 | 生产环境中的应用可调试，容易被调试器附加和提取数据。 |
| `android-manifesto.cleartext` | 🟠 | `usesCleartextTraffic` 允许未加密的 HTTP。 |
| `android-manifesto.exported-sem-permissao` | 🟠 | 任何已安装的应用都可以触发的导出组件。 |
| `android-manifesto.allow-backup` | 🟡 | `allowBackup` 会把应用数据复制到设备之外。 |
| `android-manifesto.sem-network-security-config` | 🔵 | 没有显式的 `networkSecurityConfig`。 |
| `android-manifesto.permissao-perigosa` | ⚪ | 危险权限（短信、通知、位置）需要说明理由和隐私政策。 |
| `android-build.senha-de-assinatura-no-git` | 🔴 | `build.gradle` 中的密钥库密码和路径。 |
| `android-build.sem-minify` | 🟡 | Release 构建没有启用 `isMinifyEnabled`。 |
| `android-build.target-sdk-antigo` | 🟡 | 过旧的 `targetSdk` 会失去平台提供的保护。 |
| `android-build.lint-abort-desligado` | 🔵 | Lint 被配置为遇到严重问题时不中止构建。 |
| `android-webview.allow-file-access` | 🟠 | WebView 启用了 `allowFileAccess`。 |
| `android-webview.debug-fora-de-debug` | 🟠 | Release 构建中调用了 `setWebContentsDebuggingEnabled(true)`。 |
| `android-webview.ponte-js` | 🟡 | 向页面 JavaScript 暴露了 `@JavascriptInterface` 方法。 |
| `android-webview.file-scheme` | 🟡 | WebView 加载 `file://` URL。 |
| `android-webview.csp-fraca` | 🟡 | 内嵌 HTML 没有严格的 Content-Security-Policy。 |
| `android-pipeline.release-com-debug` | 🔴 | 使用 `assemble*Debug` 任务构建了 release。 |
| `android-pipeline.fallback-para-debug` | 🔴 | 缺少签名密钥时，流水线会发布 debug 构建。 |
| `android-artefato.certificado-debug` | 🔴 | 已发布的产物使用 debug 证书签名。 |
| `android-artefato.debuggable` | 🔴 | 已发布的产物可调试。 |
| `android-artefato.sem-assinatura-v2-v3` | 🟠 | APK 仅使用 v1 方案签名。 |
| `android-artefato.release-antigo-inseguro` | 🟠 🌐 | 仍不安全且仍可下载的旧公开 release。 |
| `android-artefato.allow-backup` | 🟡 | 已发布的 APK 或 AAB 启用了 `allowBackup`。 |
| `android-artefato.defasado` | 🔵 | 已发布的产物与当前代码不一致。 |

</details>

<details>
<summary><b>个人数据、元数据、作者与隐私</b>（<code>dados-pessoais</code>、<code>metadados</code>、<code>autores</code>、<code>privacidade</code>，11 条规则）</summary>

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `dados-pessoais.documento` | 🟠 | 巴西 CPF 或 CNPJ 号码。 |
| `dados-pessoais.dado-real-em-fixture` | 🟠 | 测试 fixture 中的真实个人数据。 |
| `dados-pessoais.chave-pix` | 🟠 | Pix 密钥，可识别个人并接收付款。 |
| `dados-pessoais.email` | 🟡 | 个人电子邮箱地址。 |
| `dados-pessoais.telefone` | 🟡 | 电话号码。 |
| `dados-pessoais.ip-privado` | 🔵 | 私有 IP 或 Tailscale IP 地址，会暴露你的网络布局。 |
| `dados-pessoais.caminho-de-usuario` | 🔵 | 用户路径，例如 `C:\Users\name`。 |
| `metadados.gps` | 🟠 | 照片和文件元数据中的 GPS 坐标。 |
| `metadados.autor-serial-ou-caminho` | 🟡 | 文件元数据中的作者姓名、序列号或本地路径。 |
| `autores.email-pessoal` | 🟡 🌐 | 公开提交中的个人电子邮箱地址。 |
| `privacidade.sem-politica` | 🟡 | 需要隐私政策的地方没有隐私政策。 |

</details>

<details>
<summary><b>AI 痕迹</b>（<code>rastro-ia</code>，9 条规则）</summary>

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `rastro-ia.transcricao` | 🟠 | AI 会话的对话记录和转储。 |
| `rastro-ia.envelope-de-prompt` | 🟠 | 粘贴进文件的提示词或系统封装（例如 `<system-reminder>`）。 |
| `rastro-ia.dialogo` | 🟠 | 粘贴进仓库的 `User:` / `Assistant:` 对话。 |
| `rastro-ia.link-de-conversa` | 🟠 | AI 对话的公开分享链接。 |
| `rastro-ia.git-notes` | 🟠 | 存放在 `refs/notes/*` 中的对话。 |
| `rastro-ia.frase-de-chat` | 🟡 | 典型的聊天回答用语（置信度较低）。 |
| `rastro-ia.mensagem-de-commit` | 🟡 | 带有对话摘录的提交信息。 |
| `rastro-ia.trailer-de-agente` | 🟡 🌐 | 公开提交中的 AI `Co-Authored-By` 和 `Generated with ...` 尾注。 |
| `rastro-ia.nota-de-conversa` | 🟡 🌐 | 诸如“在对话中决定”之类的内部备注。 |

</details>

<details>
<summary><b>许可证、依赖与静态分析</b>（<code>licencas</code>、<code>dependencias</code>、<code>sast</code>、<code>padroes</code>）</summary>

| 规则 | 严重级别 | 目标 |
|---|:---:|---|
| `licencas.sem-licenca` | 🟠 | 没有许可证，任何人都无权合法使用代码或为其贡献。 |
| `licencas.dependencia-incompativel` | 🟠 | 宽松许可的项目中使用了强 copyleft 依赖（GPL、AGPL）。 |
| `licencas.cc-by-sa-sem-atribuicao` | 🟡 🌐 | 使用了 CC-BY-SA 内容但没有署名。 |
| `licencas.assets-sem-notice` | 🟡 🌐 | 第三方字体、图标、音频或模型没有 `NOTICE`。 |
| `licencas.nao-spdx` | 🟡 | 许可证不是可识别的 SPDX 标识符。 |
| `licencas.asset-sem-origem` | 🔵 | 资源没有声明来源。 |
| `dependencias.cve` | 取决于来源 | 依赖在 OSV 数据库中存在已知漏洞。 |
| `dependencias.base-desatualizada` | 🔵 | 离线漏洞数据库已过时。 |
| `sast.*` | 取决于来源 | 来自 Opengrep 的静态分析发现。 |
| `padroes.*` | 取决于来源 | 代码、配置或密钥中的风险模式。 |

</details>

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

---

## 📦 安装

repo-guard 目前需要从源码构建。你需要稳定版 Rust 1.95 或更高版本。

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

部分连接器需要外部工具。目前是 `segredos` 使用的 Gitleaks。为你的平台安装缺失的工具：

```powershell
repoguard doctor --install
```

`doctor --install` 只通过 HTTPS 下载缺失的工具，在打开安装包之前根据内置清单校验 SHA-256，哈希不匹配则不安装任何内容。它不需要管理员权限。

| 设置 | 值 |
|---|---|
| Windows 上的工具目录 | `%LOCALAPPDATA%\repoguard\tools` |
| Linux 上的工具目录 | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | 更改工具目录。仅限绝对路径：相对路径会相对于当前目录解析，而当前目录可能就是被扫描的仓库。 |
| 在 `PATH` 中找到的工具 | 被忽略。只认清单指定的副本；任何其他版本都视为缺失。 |

如果缺少工具，`scan` 会在 stderr 上给出警告并继续运行。受影响的连接器结果为 `nao_verificado`，绝不会是 `ok`：

```
Falta 1 ferramenta: gitleaks (segredos)
→ rode: repoguard doctor --install
```

---

## ⌨️ 主要命令

```powershell
# 扫描当前文件夹并打印文本报告
repoguard scan

# 按公开（或即将公开）的仓库进行评估
repoguard scan --publico

# 供工具使用的 JSON，供 CI 步骤摘要使用的 Markdown
repoguard scan --format json --out report.json
repoguard scan --format markdown

# 更严格的配置档，遇到中等及以上级别的发现时让构建失败
repoguard scan --profile producao --fail-on medio

# 显示检测到的技术栈以及将运行哪些连接器
repoguard detect

# 解释一条规则：为什么重要、如何修复、如何验证、来源
repoguard explain segredos.segredo-no-historico

# 创建包含配置档、可见性和 GitHub 仓库的 .repoguard.yml
repoguard init --profile padrao --privado

# 记录一个有时限的例外（最长 90 天）
repoguard waiver add --regra higiene.sem-security-md --escopo-repositorio --motivo "Internal tool" --autor "your-name" --expira-em 2027-03-01

# 显示已安装和缺失的工具、黑名单，以及生效的配置档和可见性
repoguard doctor
```

### `scan` 选项

| 选项 | 说明 |
|---|---|
| `[PATH]` | 要扫描的仓库（默认：`.`） |
| `--publico` / `--public` · `--privado` | 用于评估的可见性。仅限公开的规则（🌐）在 `--publico` 下运行。 |
| `--profile <poc\|padrao\|producao>` | 策略配置档（默认：`padrao`，或 `.repoguard.yml` 中指定的值） |
| `--format <text\|json\|markdown>` | 报告格式（默认：`text`） |
| `--out <file>` | 将完整报告写入文件，只打印摘要 |
| `--fail-on <critico\|alto\|medio\|baixo\|never>` | 只改变退出码的阈值 |

### 配置档

| 配置档 | 从此级别开始阻止 | 必需的连接器 |
|---|---|---|
| `poc` | 🔴 严重 | `segredos` 和 `arquivos-proibidos` |
| `padrao` *（默认）* | 🟠 高 | 适用于所检测技术栈的所有连接器 |
| `producao` | 🟡 中 | 所有连接器 |

### 退出码

| 退出码 | 含义 |
|:---:|---|
| `0` | `seguro`（安全）或 `com_ressalvas`（安全但有备注） |
| `1` | `inseguro`（不安全）、`pode_publicar = nao`，或管理错误 |
| `2` | `nao_verificado`（未验证），且没有触发 `1` 的原因 |
| `3` | 用法错误或 repo-guard 内部错误 |

`1` 的优先级高于 `2`。

### 报告格式

`text` 面向人，`markdown` 适合放进拉取请求或 CI 步骤摘要，`json` 面向工具。JSON 带有 `"schema_version": 2`：`conferir_a_mao`（需要人工检查的项目）是对象列表，包含 `validador`、`o_que`、`motivo`、`arquivo` 和 `linha`；`ferramentas_ausentes` 列出缺失的工具，包含 `ferramenta`、`versao` 和 `conectores`。

### 报告语言

目前，报告、规则文本和命令行消息均为**巴西葡萄牙语**。路线图中计划以英语作为默认语言，并提供葡萄牙语、西班牙语、法语和简体中文作为可选项。

---

## 🔒 安全与隐私模型

- **只读：** repo-guard 从不运行被扫描仓库中的代码、脚本、钩子或构建文件，也从不调用 `git` 二进制文件。
- **离线扫描：** `scan` 不建立任何网络连接。`doctor --install` 是唯一使用网络的命令，并且只获取内置清单中的 URL。
- **经过验证的下载：** 仅限 HTTPS，上限 200 MiB，解压前校验 SHA-256，并以原子方式安装。
- **隔离的工具：** 外部工具在清空的环境中运行，时间限制为 100 秒，输出上限为 64 MiB，工作目录位于被扫描仓库之外。
- **已脱敏的密钥：** 密钥值在 repo-guard 读取结果之前就已由 Gitleaks 脱敏。任何报告格式都不会显示绝对路径。
- **无遥测：** 不会向任何地方发送数据。私有黑名单保存在你的机器上（Windows 上为 `%LOCALAPPDATA%\repoguard\owner-denylist.yml`，Linux 上为 `~/.config/repoguard/owner-denylist.yml`，或通过 `REPOGUARD_DENYLIST` 指定）。

---

## 🛠️ 构建与测试

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

运行真实 Gitleaks 的测试只有在执行 `repoguard doctor --install` 之后、并设置 `REPOGUARD_TESTES_FERRAMENTAS=1` 时才会运行。CI 在 Windows 和 Linux 上运行相同的步骤，然后用 repo-guard 自身扫描本仓库，并把报告发布到运行摘要中。参见 [CONTRIBUTING](CONTRIBUTING.md)。

---

## ⚠️ 限制

- 目前只有 `segredos`、`arquivos-proibidos`、`padrao-seguro`、`higiene`、`ignores-soltos` 和 `waivers` 会运行。其他连接器显示为 `nao_verificado`（“尚不可用”）。
- `padrao-seguro` 目前还不读取源代码；代码规则将在后续版本中提供。
- `padrao-seguro` 不会跟随对本身不是候选文件的相对 `include`（例如 nginx 中的 `include snippets/tls.inc;`）。对仓库之外文件的 `include` 同样不会被跟随：它会列在 `cobertura.fora`（覆盖范围之外）下，不影响结论。
- `segredos` 扫描的是范围的扁平化临时副本，因此 Gitleaks 默认的文件夹排除规则（如 `node_modules/` 和 `vendor/`）不会生效。这可能增加发现，但绝不会隐藏发现。超过 5,000,000 字节的文件会被跳过，并连同原因列在覆盖范围中。
- 检测到但没有专属连接器的技术栈，评估结果为部分评估。
- 仅存在于历史中的内容（大型二进制文件、云客户端配置）暂不评估，会显示在 `conferir_a_mao` 中。
- 报告和消息目前只有巴西葡萄牙语（参见[报告语言](#报告语言)）。

---

## 🤝 添加检查

每个连接器都是一个文件夹，其中包含 `conector.yml`（规则、严重级别、说明和来源），如果有原生代码，还包含 `mod.rs`。从 `src/conectores/_modelo/` 开始，并参照[连接器指南](docs/conectores.md)。

---

## 📄 许可证

本项目采用 **Apache License 2.0**（暂定）授权。详情请参见 [LICENSE](LICENSE) 文件。
