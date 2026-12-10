<div align="center">

<img src="assets/logo.png" alt="repo-guard logo" width="128" />

# repo-guard (repoguard)

**A local pre-publication security check for Git repositories: leaked secrets, forbidden files, insecure TLS defaults and repository hygiene, in one verdict**

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-installation)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-installation)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-security--privacy-model)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)

*Run it before you push, before you open the repository to the public, or in CI. repo-guard reads the repository, never runs anything from it, and tells you whether it is safe to publish.*

**English** · [Português](README.pt-BR.md) · [Español](README.es.md) · [Français](README.fr.md) · [简体中文](README.zh-CN.md)

</div>

---

## ⚡ The Problem

A repository leaks in ways that a quick look at the latest commit does not show:

- A token deleted in the last commit is **still in the history** and in the Git Notes, readable by anyone who clones it;
- `.env` files, signing keys, `local.properties` and build artifacts get committed by a careless `git add .`;
- A config file quietly turns off TLS certificate verification, re-enables TLS 1.0, or pins a key-exchange list that drops post-quantum protection;
- Inline suppression comments for Semgrep, Bandit and other scanners silence findings with no record of who decided it, or why;
- Folders and transcripts from AI agents, missing `README`/`SECURITY.md`, and a `.gitignore` with no secrets block end up public along with the code.

Each of these needs a different tool, a different configuration and a different way of reading the result.

---

## 💡 The Solution: repo-guard

**repo-guard** (`repoguard`) is a single command-line binary that runs a set of checks against a repository and answers one question: **can this be published?**

1. **It inspects everything Git keeps:** the current tree, every commit in the history and the Git Notes.
2. **It runs native checks and pinned external scanners** (Gitleaks today), each one isolated, offline and with a time limit.
3. **It applies a policy:** a profile (`poc`, `padrao`, `producao`), the repository's visibility (public or private) and time-boxed exceptions (waivers).
4. **It gives a verdict and an exit code** that CI can use, plus a report in text, JSON or Markdown.

> **Fail closed:** a check that could not run never shows up as `ok`. A missing tool, a crash or a timeout turns into `nao_verificado` (not verified), and the verdict says so.

---

## 🚀 Key Features

- 📦 **Single binary, written in Rust:** no runtime, no installer, no administrator rights. Runs on Windows x64, Linux x64 and Linux ARM64.
- 🛡️ **Never executes the scanned repository:** no build scripts, no hooks, no `git` binary. Git is read in-process with [gix](https://github.com/GitoxideLabs/gitoxide).
- 🔌 **100% offline scan:** `scan` never touches the network. Only `doctor --install` downloads anything.
- 🔐 **Verified external tools:** a built-in manifest pins each tool's version, URL and SHA-256 per platform. The hash is checked before the package is opened; a mismatch installs nothing.
- 🙈 **Secrets never leave the scanner:** Gitleaks runs with `--redact`, and the report shows `[MASCARADO:gitleaks:<rule>]` instead of the value.
- 🚫 **The scanned repository cannot switch checks off:** its `.gitleaks.toml`, `.gitleaksignore` and inline Gitleaks suppressions are ignored. Only waivers with an author, a reason and an expiry date (90 days at most) count.
- 🧭 **Public or private aware:** some checks only matter when the repository is, or is about to become, public.
- 🧩 **One folder per check:** every connector lives in `src/conectores/<id>/` with its rules in YAML; the catalog is generated at build time. See the [connector guide](docs/conectores.md).
- 🧾 **Machine-readable output:** JSON with `schema_version`, stable rule ids, and exit codes made for CI.

---

## 🔍 What repo-guard Checks

Each finding has a rule id, a severity, an explanation (`por_que`), a fix (`como_corrigir`), a way to confirm it (`como_verificar`) and primary sources. `repoguard explain <rule>` prints all of them.

**Severity:** 🔴 Critical · 🟠 High · 🟡 Medium · 🔵 Low · ⚪ Info · 🌐 = only evaluated for public repositories (`--publico`).

### Available now

#### `segredos`: secrets (Gitleaks 8.30.1)

Runs the manifest's Gitleaks on a temporary copy of the scope (tree, history and notes), with no configuration from the scanned repository.

| Rule | Severity | Objective |
|---|:---:|---|
| `segredos.segredo-no-codigo` | 🔴 | Find credentials in the current code: anyone with access to the repository can use them. |
| `segredos.segredo-no-historico` | 🔴 | Find credentials in past commits and Git Notes: deleting a secret in the latest commit does not remove it from history. |

#### `arquivos-proibidos`: files that should not be versioned

| Rule | Severity | Objective |
|---|:---:|---|
| `arquivos-proibidos.chave-de-assinatura` | 🔴 | Signing keys and keystores: whoever holds one can sign fake releases in your name. |
| `arquivos-proibidos.env-versionado` | 🟠 | Committed `.env` files, which usually hold credentials and infrastructure addresses. |
| `arquivos-proibidos.google-services-chave-servidor` | 🟠 | A Firebase server key inside a client config file, which lets others abuse the project. |
| `arquivos-proibidos.rastro-de-agente` | 🟠 | AI agent folders and files (`.claude/`, `AGENTS.md`, `docs/superpowers/`…) that expose conversations and internal work. |
| `dados-pessoais.termo-privado` | 🟠 | Any term from your private denylist (kept outside every repository) showing up in the repository. |
| `arquivos-proibidos.local-properties` | 🟡 | `local.properties`, which carries local machine paths and sometimes API keys. |
| `arquivos-proibidos.artefato-de-build` | 🟡 | Committed APK, AAB and JAR files, which may hide outdated or debug code and bloat the repository. |
| `arquivos-proibidos.config-cliente-cloud` | 🟡 🌐 | `google-services.json`, `GoogleService-Info.plist` and similar files exposing cloud project identifiers. |
| `arquivos-proibidos.binario-grande` | 🔵 | Large binaries that bloat the repository forever, even after deletion. |

#### `padrao-seguro`: regressions from secure defaults

Reads nginx, Apache, HAProxy, Caddy and Traefik configuration, `go.mod`, `go.work` and `//go:debug`, and `Cargo.toml`. No configuration means the runtime default applies, and nothing is reported.

| Rule | Severity | Objective |
|---|:---:|---|
| `padrao-seguro.verificacao-tls-desligada` | 🟠 | TLS certificate verification turned off: any party on the network can impersonate the server and read or change the traffic. |
| `padrao-seguro.protocolo-tls-antigo` | 🟡 | SSLv3, TLS 1.0 or TLS 1.1 enabled (forbidden by RFC 8996 and RFC 9325), or TLS 1.3 excluded. |
| `padrao-seguro.lista-fixa-de-grupos` | 🟡 | A fixed key-exchange group list with classical curves only, which disables `X25519MLKEM768` and leaves traffic open to "capture now, decrypt later". |
| `padrao-seguro.godebug-enfraquece` | 🟡 | A Go `godebug` setting that turns off hybrid post-quantum key exchange or brings back a weak algorithm. |
| `padrao-seguro.rustls-sem-pos-quantica` | 🔵 | `rustls` built with the `ring` provider only, which negotiates classical groups only. |

#### `higiene`: repository hygiene

| Rule | Severity | Objective |
|---|:---:|---|
| `higiene.agente-sem-gitignore` | 🟡 | A local agent folder that is not ignored and will be committed by the next `git add .`. |
| `higiene.sem-readme` | 🟡 | No README: nobody knows what the project does or how to use it. |
| `higiene.gitignore-sem-segredos` | 🟡 | A `.gitignore` that does not ignore `.env` files and keys. |
| `higiene.readme-incompleto` | 🟡 🌐 | A README without installation, build and test, or limitations sections. |
| `higiene.env-example-incoerente` | 🟡 🌐 | Variables read by the code that are missing from `.env.example`. |
| `higiene.security-md-sem-pvr` | 🟡 🌐 | A `SECURITY.md` that does not point to GitHub Private Vulnerability Reporting, or exposes a personal e-mail. |
| `higiene.caminho-fixo-no-build` | 🟡 🌐 | Absolute machine paths in build scripts, which stop other people from building the project. |
| `higiene.gitignore-incompleto` | 🔵 | A `.gitignore` missing blocks for the stack (build output, IDE, OS, captures). |
| `higiene.sem-security-md` | 🔵 | No `SECURITY.md`: whoever finds a flaw does not know how to report it. |
| `higiene.sem-dependabot` | 🔵 | No Dependabot or Renovate to keep dependencies and actions up to date. |
| `higiene.sem-ci-em-pr` | 🔵 | No CI running build and tests on pull requests. |
| `higiene.sem-contributing` | 🔵 🌐 | No `CONTRIBUTING.md` in a public project. |
| `higiene.sem-gitattributes` | 🔵 🌐 | No `.gitattributes`, so LF and CRLF line endings cause noisy diffs across systems. |

#### `ignores-soltos` and `waivers`: exceptions under control

| Rule | Severity | Objective |
|---|:---:|---|
| `ignores-soltos.comentario-de-supressao` | 🟡 | Inline comments that silence Semgrep, Bandit, Gitleaks and similar scanners with no waiver that records the reason. |
| `waivers.vencido` | 🟡 | A waiver past its expiry date: the exception is over and the check applies again. |
| `waivers.invalido` | 🟡 | A waiver that is incomplete or does not match any finding. |

### On the roadmap

These connectors are already in the catalog (so `repoguard explain` knows their rules) but do not run yet. Until they do, they appear in the report as `nao_verificado` ("not available yet"), never as `ok`.

<details>
<summary><b>GitHub Actions</b> (<code>actions</code>, 8 rules)</summary>

| Rule | Severity | Objective |
|---|:---:|---|
| `actions.runner-self-hosted` | 🔴 🌐 | Self-hosted runners in a public repository, where an outside PR can run code on the runner machine. |
| `actions.injecao-de-script` | 🟠 | `${{ }}` expressions with third-party data inside `run:`, which allow arbitrary commands. |
| `actions.pull-request-target` | 🟠 | `pull_request_target` checking out untrusted PR code while holding secrets and write access. |
| `actions.workflow-run-inseguro` | 🟠 | `workflow_run` workflows that trust artifacts or code from an untrusted PR. |
| `actions.permissoes-amplas` | 🟡 | Workflow tokens with more permissions than needed. |
| `actions.action-sem-hash` | 🟡 | Actions referenced by tag or branch instead of a commit hash. |
| `actions.checkout-persiste-credenciais` | 🟡 | `actions/checkout` without `persist-credentials: false`, leaving the token in `.git`. |
| `actions.sem-permissions-no-topo` | 🔵 | Workflows without a top-level `permissions:` block. |

</details>

<details>
<summary><b>GitHub repository settings</b> (<code>github</code>, 18 rules)</summary>

| Rule | Severity | Objective |
|---|:---:|---|
| `github.runner-self-hosted` | 🔴 🌐 | Self-hosted runners registered on a public repository. |
| `github.sem-protecao-da-branch` | 🟠 | Default branch without protection. |
| `github.force-push-permitido` | 🟠 | Force push allowed on the protected branch. |
| `github.secret-scanning-desligado` | 🟠 | Secret scanning turned off. |
| `github.push-protection-desligado` | 🟠 | Push protection turned off, so pushes with known secrets are not blocked. |
| `github.historico-fora-do-git` | 🟠 🌐 | Issues, PRs, comments and Actions logs that would become public with the repository. |
| `github.exclusao-da-branch-permitida` | 🟡 | The protected branch can be deleted. |
| `github.sem-status-checks` | 🟡 | No required status checks before merging. |
| `github.dependabot-desligado` | 🟡 | Dependabot alerts and security updates turned off. |
| `github.actions-token-com-escrita` | 🟡 | `GITHUB_TOKEN` with write access by default. |
| `github.fork-pr-sem-aprovacao` | 🟡 🌐 | Workflows from fork PRs run without approval. |
| `github.pvr-desligado` | 🟡 🌐 | Private Vulnerability Reporting turned off. |
| `github.tag-de-release-sem-protecao` | 🟡 🌐 | Release tags that can be moved to different code. |
| `github.plano-sem-protecao` | 🟡 | A private repository on a free plan, where branch protection is not enforced. |
| `github.secret-scanning-sem-extras` | 🔵 🌐 | Secret scanning without custom patterns or validity checks. |
| `github.releases-mutaveis` | 🔵 🌐 | Releases whose binaries can be replaced after publication. |
| `github.revisao-humana` | ⚪ | Human review not required before merging. |
| `github.inventario.*` | ⚪ 🌐 | Pre-publication inventory of Actions runs, issues, PRs, wiki and Pages. |

</details>

<details>
<summary><b>Android</b> (<code>android-manifesto</code>, <code>android-build</code>, <code>android-webview</code>, <code>android-pipeline</code>, <code>android-artefato</code>, 22 rules)</summary>

| Rule | Severity | Objective |
|---|:---:|---|
| `android-manifesto.debuggable` | 🔴 | A debuggable app in production, open to debuggers and data extraction. |
| `android-manifesto.cleartext` | 🟠 | `usesCleartextTraffic` allowing unencrypted HTTP. |
| `android-manifesto.exported-sem-permissao` | 🟠 | Exported components that any installed app can trigger. |
| `android-manifesto.allow-backup` | 🟡 | `allowBackup` copying app data off the device. |
| `android-manifesto.sem-network-security-config` | 🔵 | No explicit `networkSecurityConfig`. |
| `android-manifesto.permissao-perigosa` | ⚪ | Dangerous permissions (SMS, notifications, location) that need a justification and a privacy policy. |
| `android-build.senha-de-assinatura-no-git` | 🔴 | Keystore password and path in `build.gradle`. |
| `android-build.sem-minify` | 🟡 | Release builds without `isMinifyEnabled`. |
| `android-build.target-sdk-antigo` | 🟡 | An old `targetSdk` that loses platform protections. |
| `android-build.lint-abort-desligado` | 🔵 | Lint configured not to stop the build on serious problems. |
| `android-webview.allow-file-access` | 🟠 | WebView with `allowFileAccess`. |
| `android-webview.debug-fora-de-debug` | 🟠 | `setWebContentsDebuggingEnabled(true)` in release builds. |
| `android-webview.ponte-js` | 🟡 | `@JavascriptInterface` methods exposed to page JavaScript. |
| `android-webview.file-scheme` | 🟡 | WebView loading `file://` URLs. |
| `android-webview.csp-fraca` | 🟡 | Embedded HTML without a restrictive Content-Security-Policy. |
| `android-pipeline.release-com-debug` | 🔴 | A release built with an `assemble*Debug` task. |
| `android-pipeline.fallback-para-debug` | 🔴 | A pipeline that publishes a debug build when the signing secret is missing. |
| `android-artefato.certificado-debug` | 🔴 | A published artifact signed with the debug certificate. |
| `android-artefato.debuggable` | 🔴 | A published artifact that is debuggable. |
| `android-artefato.sem-assinatura-v2-v3` | 🟠 | An APK signed with scheme v1 only. |
| `android-artefato.release-antigo-inseguro` | 🟠 🌐 | Old public releases that are still insecure and still downloadable. |
| `android-artefato.allow-backup` | 🟡 | A published APK or AAB with `allowBackup`. |
| `android-artefato.defasado` | 🔵 | A published artifact that differs from the current code. |

</details>

<details>
<summary><b>Personal data, metadata, authors and privacy</b> (<code>dados-pessoais</code>, <code>metadados</code>, <code>autores</code>, <code>privacidade</code>, 11 rules)</summary>

| Rule | Severity | Objective |
|---|:---:|---|
| `dados-pessoais.documento` | 🟠 | Brazilian CPF or CNPJ numbers. |
| `dados-pessoais.dado-real-em-fixture` | 🟠 | Real personal data inside test fixtures. |
| `dados-pessoais.chave-pix` | 🟠 | Pix keys, which identify a person and can receive payments. |
| `dados-pessoais.email` | 🟡 | Personal e-mail addresses. |
| `dados-pessoais.telefone` | 🟡 | Phone numbers. |
| `dados-pessoais.ip-privado` | 🔵 | Private or Tailscale IP addresses that reveal your network layout. |
| `dados-pessoais.caminho-de-usuario` | 🔵 | User paths such as `C:\Users\name`. |
| `metadados.gps` | 🟠 | GPS coordinates in photo and file metadata. |
| `metadados.autor-serial-ou-caminho` | 🟡 | Author names, serial numbers or local paths in file metadata. |
| `autores.email-pessoal` | 🟡 🌐 | Personal e-mail addresses in public commits. |
| `privacidade.sem-politica` | 🟡 | No privacy policy where one is needed. |

</details>

<details>
<summary><b>AI traces</b> (<code>rastro-ia</code>, 9 rules)</summary>

| Rule | Severity | Objective |
|---|:---:|---|
| `rastro-ia.transcricao` | 🟠 | AI session transcripts and dumps. |
| `rastro-ia.envelope-de-prompt` | 🟠 | Prompt or system envelopes (for example `<system-reminder>`) pasted into files. |
| `rastro-ia.dialogo` | 🟠 | `User:` / `Assistant:` dialogues pasted into the repository. |
| `rastro-ia.link-de-conversa` | 🟠 | Public share links to AI conversations. |
| `rastro-ia.git-notes` | 🟠 | Conversations stored in `refs/notes/*`. |
| `rastro-ia.frase-de-chat` | 🟡 | Typical chat-answer phrases (lower confidence). |
| `rastro-ia.mensagem-de-commit` | 🟡 | Commit messages carrying conversation excerpts. |
| `rastro-ia.trailer-de-agente` | 🟡 🌐 | AI `Co-Authored-By` and `Generated with ...` trailers in public commits. |
| `rastro-ia.nota-de-conversa` | 🟡 🌐 | Internal notes such as "decided in the conversation". |

</details>

<details>
<summary><b>Licenses, dependencies and static analysis</b> (<code>licencas</code>, <code>dependencias</code>, <code>sast</code>, <code>padroes</code>)</summary>

| Rule | Severity | Objective |
|---|:---:|---|
| `licencas.sem-licenca` | 🟠 | No license, so nobody may legally use or contribute to the code. |
| `licencas.dependencia-incompativel` | 🟠 | Strong copyleft dependencies (GPL, AGPL) in a permissive project. |
| `licencas.cc-by-sa-sem-atribuicao` | 🟡 🌐 | CC-BY-SA excerpts without attribution. |
| `licencas.assets-sem-notice` | 🟡 🌐 | Third-party fonts, icons, audio or models without a `NOTICE`. |
| `licencas.nao-spdx` | 🟡 | A license that is not a recognized SPDX identifier. |
| `licencas.asset-sem-origem` | 🔵 | Assets with no declared origin. |
| `dependencias.cve` | from the source | Dependencies with a known vulnerability in the OSV database. |
| `dependencias.base-desatualizada` | 🔵 | An outdated offline vulnerability database. |
| `sast.*` | from the source | Static analysis findings from Opengrep. |
| `padroes.*` | from the source | Risky patterns in code, configuration or secrets. |

</details>

---

## 🏗️ Architecture & Data Flow

```mermaid
flowchart TD
    subgraph Repo ["Scanned repository (read only)"]
        Tree["Current tree"]
        History["Commit history"]
        Notes["Git Notes"]
    end

    subgraph Core ["repo-guard"]
        Scope["Scope reader (gix, in process)"]
        Detect["Stack detection"]
        Native["Native connectors (Rust)"]
        Mat["Temporary copy of the scope"]
        Tools["External tools (pinned version + SHA-256)"]
        Policy["Policy: profile, visibility, waivers"]
    end

    subgraph Out ["Output"]
        Report["Report: text / JSON / Markdown"]
        Exit["Verdict + exit code"]
    end

    Tree & History & Notes --> Scope
    Scope --> Detect
    Detect --> Native
    Detect --> Mat
    Mat -->|"isolated, offline, time limit"| Tools
    Native --> Policy
    Tools --> Policy
    Policy --> Report
    Policy --> Exit
```

- **Language:** Rust (edition 2024, MSRV 1.95)
- **Git access:** [gix](https://github.com/GitoxideLabs/gitoxide); the `git` binary is never called
- **Rule catalog:** one `conector.yml` per connector, compiled into the binary by `build.rs`
- **External tools:** each runs with a clean environment, a time limit and capped output, from an empty working folder outside the scanned repository

---

## 📦 Installation

repo-guard is built from source for now. You need stable Rust 1.95 or later.

```powershell
git clone https://github.com/dellanio/repo-guard.git
cd repo-guard
cargo build --release
```

The binary is `target/release/repoguard` (`repoguard.exe` on Windows). Put it on your `PATH` and check the version:

```powershell
repoguard --version
```

### External tools

Some connectors need an external tool. Today that is Gitleaks, used by `segredos`. Install what is missing for your platform:

```powershell
repoguard doctor --install
```

`doctor --install` downloads only the missing tools over HTTPS, checks the SHA-256 from the built-in manifest before opening the package, and installs nothing if the hash does not match. It needs no administrator rights.

| Setting | Value |
|---|---|
| Tools folder on Windows | `%LOCALAPPDATA%\repoguard\tools` |
| Tools folder on Linux | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | Changes the tools folder. Absolute paths only: a relative path would resolve against the current folder, which may be the scanned repository. |
| Tool found on `PATH` | Ignored. Only the manifest copy counts; any other version counts as missing. |

If a tool is missing, `scan` warns on stderr and keeps going. The affected connectors come out as `nao_verificado`, never `ok`:

```
Falta 1 ferramenta: gitleaks (segredos)
→ rode: repoguard doctor --install
```

---

## ⌨️ Main Commands

```powershell
# Scan the current folder and print a text report
repoguard scan

# Evaluate it as a repository that is (or is about to become) public
repoguard scan --publico

# JSON for tooling, Markdown for a CI step summary
repoguard scan --format json --out report.json
repoguard scan --format markdown

# Stricter profile, failing the build on medium findings or worse
repoguard scan --profile producao --fail-on medio

# Show detected stacks and which connectors would run
repoguard detect

# Explain a rule: why it matters, how to fix it, how to verify, sources
repoguard explain segredos.segredo-no-historico

# Create a .repoguard.yml with the profile, visibility and GitHub repository
repoguard init --profile padrao --privado

# Record a time-boxed exception (90 days at most)
repoguard waiver add --regra higiene.sem-security-md --escopo-repositorio --motivo "Internal tool" --autor "your-name" --expira-em 2027-03-01

# Show installed and missing tools, the denylist, and the effective profile and visibility
repoguard doctor
```

### `scan` options

| Option | Description |
|---|---|
| `[PATH]` | Repository to scan (default: `.`) |
| `--publico` / `--public` · `--privado` | Visibility to evaluate against. Public-only rules (🌐) run with `--publico`. |
| `--profile <poc\|padrao\|producao>` | Policy profile (default: `padrao`, or the one in `.repoguard.yml`) |
| `--format <text\|json\|markdown>` | Report format (default: `text`) |
| `--out <file>` | Writes the full report to a file and prints only the summary |
| `--fail-on <critico\|alto\|medio\|baixo\|never>` | Changes only the exit code threshold |

### Profiles

| Profile | Blocks from | Required connectors |
|---|---|---|
| `poc` | 🔴 Critical | `segredos` and `arquivos-proibidos` |
| `padrao` *(default)* | 🟠 High | every connector that applies to the detected stacks |
| `producao` | 🟡 Medium | all connectors |

### Exit codes

| Code | Meaning |
|:---:|---|
| `0` | `seguro` (safe) or `com_ressalvas` (safe with remarks) |
| `1` | `inseguro` (unsafe), `pode_publicar = nao`, or an administrative error |
| `2` | `nao_verificado` (not verified), with no reason for `1` |
| `3` | Usage error or an internal repo-guard error |

`1` wins over `2`.

### Report formats

`text` is for people, `markdown` fits a pull request or a CI step summary, and `json` is for tooling. The JSON carries `"schema_version": 2`: `conferir_a_mao` (items to check by hand) is a list of objects with `validador`, `o_que`, `motivo`, `arquivo` and `linha`, and `ferramentas_ausentes` lists missing tools with `ferramenta`, `versao` and `conectores`.

### Report language

The report, the rule texts and the CLI messages are in **Brazilian Portuguese** today. English as the default language, with Portuguese, Spanish, French and Simplified Chinese as options, is on the roadmap.

---

## 🔒 Security & Privacy Model

- **Read only:** repo-guard never runs code, scripts, hooks or build files from the scanned repository, and never calls the `git` binary.
- **Offline scan:** `scan` makes no network connections. `doctor --install` is the only command that uses the network, and it only fetches the URLs in the built-in manifest.
- **Verified downloads:** HTTPS only, a 200 MiB cap, the SHA-256 checked before extraction, and an atomic install.
- **Isolated tools:** external tools run with a cleared environment, a 100-second time limit, 64 MiB output caps, and a working folder outside the scanned repository.
- **Redacted secrets:** secret values are redacted by Gitleaks before repo-guard reads the result. No report format shows absolute paths.
- **No telemetry:** nothing is sent anywhere. The private denylist stays on your machine (`%LOCALAPPDATA%\repoguard\owner-denylist.yml` on Windows, `~/.config/repoguard/owner-denylist.yml` on Linux, or `REPOGUARD_DENYLIST`).

---

## 🛠️ Building & Testing

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The tests that run the real Gitleaks only run with `REPOGUARD_TESTES_FERRAMENTAS=1`, after `repoguard doctor --install`. CI runs the same steps on Windows and Linux, then scans this repository with repo-guard itself and publishes the report in the run summary. See [CONTRIBUTING](CONTRIBUTING.md).

---

## ⚠️ Limitations

- Only `segredos`, `arquivos-proibidos`, `padrao-seguro`, `higiene`, `ignores-soltos` and `waivers` run today. The other connectors appear as `nao_verificado` ("not available yet").
- `padrao-seguro` does not read source code yet; code rules come in a later version.
- `padrao-seguro` does not follow a relative `include` of a file that is not itself a candidate (for example `include snippets/tls.inc;` in nginx). An `include` of a file outside the repository is not followed either: it is listed under `cobertura.fora` (out of coverage) and does not change the verdict.
- `segredos` scans a flattened temporary copy of the scope, so Gitleaks' default folder exclusions (such as `node_modules/` and `vendor/`) do not apply. This can add findings, never hide them. Files over 5,000,000 bytes are skipped and listed in the coverage with the reason.
- Detected stacks without their own connector come out as a partial evaluation.
- Content that exists only in history (large binaries, cloud client config) is not evaluated yet and shows up in `conferir_a_mao`.
- Reports and messages are in Brazilian Portuguese only for now (see [Report language](#report-language)).

---

## 🤝 Adding a Check

Every connector is a folder with a `conector.yml` (rules, severity, explanations and sources) and, when it has native code, a `mod.rs`. Start from `src/conectores/_modelo/` and follow the [connector guide](docs/conectores.md).

---

## 📄 License

This project is licensed under the **Apache License 2.0** (provisional). See the [LICENSE](LICENSE) file for details.
