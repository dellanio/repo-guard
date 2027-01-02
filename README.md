<div align="center">

<img src="assets/logo.png" alt="repo-guard logo" width="128" />

# repo-guard (repoguard)

**A local pre-publication security and privacy gate for Git repositories: secrets and history, forbidden files, secure defaults, risky code patterns, GitHub Actions, dependencies and licenses, package sources and hashes, personal data, authors and AI traces, invisible characters, hidden metadata, privacy policy, Android source and published APK/AAB, and GitHub repository settings, in one verdict**

[![Release](https://img.shields.io/github/v/release/dellanio/repo-guard?style=flat)](https://github.com/dellanio/repo-guard/releases)
[![CI](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-download--getting-started)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-download--getting-started)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-security--privacy-model)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)
[![Checks](https://img.shields.io/badge/Checks-131%20rules%20%C2%B7%2025%20connectors-6f42c1.svg?style=flat)](#at-a-glance)

*Run it before you push, before you open the repository to the public, or in CI. repo-guard reads the repository, never runs anything from it, and tells you whether it is safe to publish.*

**English** · [Português](README.pt-BR.md) · [Español](README.es.md) · [Français](README.fr.md) · [简体中文](README.zh-CN.md)

</div>

---

## ⚡ The Problem

A repository leaks in ways that a quick look at the latest commit does not show:

- A token deleted in the last commit is **still in the history** and in the Git Notes, readable by anyone who clones it;
- `.env` files, signing keys, `local.properties` and build artifacts get committed by a careless `git add .`;
- A debug-signed APK ends up attached to a public Release because a workflow quietly falls back to the debug build when the signing secret is missing;
- A config file quietly turns off TLS certificate verification, re-enables TLS 1.0, or pins a key-exchange list that drops post-quantum protection;
- A Gradle or npm project with no lockfile is scanned "clean" by a tool that never read its dependencies;
- Personal e-mails, user paths and tax IDs sit in the history, GPS coordinates hide in screenshots, and AI agent folders and transcripts get committed with the code;
- GitHub Actions are pinned to a tag or open to script injection, the main branch is unprotected and secret scanning is off;
- Inline suppression comments for Semgrep, Bandit and other scanners silence findings with no record of who decided it, or why.

Each of these needs a different tool, a different configuration and a different way of reading the result. And a tool that cannot check something usually says nothing at all.

---

## 💡 The Solution: repo-guard

**repo-guard** (`repoguard`) is a single command-line binary that runs a set of checks against a repository and answers one question: **can this be published?**

repo-guard ships **25 connectors and 131 rules** behind four commands: `repoguard scan` (the repository, offline), `repoguard github check` (the repository's settings on GitHub), `repoguard github content` (what it publishes outside Git) and `repoguard artifact check` (published APK and AAB files).

1. **It inspects everything Git keeps:** the current tree, every commit in the history and the Git Notes.
2. **It runs native checks and pinned external scanners** (Gitleaks, Opengrep, Safe Anything, zizmor, actionlint and OSV-Scanner), each one isolated, offline and with a time limit.
3. **It applies a policy:** a profile (`poc`, `standard`, `production`), the repository's visibility (public or private) and time-boxed exceptions (waivers).
4. **It gives a verdict and an exit code** that CI can use, plus a report in text, JSON or Markdown.

> **Fail closed:** a check that could not run never shows up as `ok`. A missing tool, a crash or a timeout turns into `not_verified` (not verified), and the verdict says so.

---

## 📸 Sample Report

A real excerpt of `repoguard scan --format text`, run on a small demo repository with a committed `.env` (a made-up value), an nginx file that enables TLS 1.0, a workflow with an unpinned action, and no `SECURITY.md` or license. The excerpt is trimmed for reading (`[...]` marks omitted lines). The external tools were not installed in that run, so the report also shows the fail-closed behavior: `secrets` is `not_verified`, never `ok`. The verdict is `unsafe` (exit code `1`).

```text
repoguard 1.0.0 — profile standard, visibility: private
Stacks: github_actions

Security: unsafe
Publication: not applicable (private repository)
Administrative: ok

== Findings — Security (5) ==
[high] error — forbidden-files.committed-env — .env
    `.env` file committed
    evidence: .env
    how to fix: Remove the file from Git, add `.env` to `.gitignore` and keep only a `.env.example` with placeholders.
[medium] warning — actions.unpinned-action — .github/workflows/ci.yml:7
    Action not pinned by hash
    evidence: actions/checkout@v4
    how to fix: Pin each action to the 40-character commit SHA hash and keep the version in a comment.
[medium] warning — secure-defaults.legacy-tls-protocol — deploy/nginx.conf:3
    Old TLS protocol enabled or TLS 1.3 excluded
    evidence: ssl_protocols TLSv1
    how to fix: Remove the explicit configuration and use the server default, or list only `TLSv1.2` and `TLSv1.3` (minimum TLS 1.2, with TLS 1.3 allowed).
[...]

== Findings — Publication (1) ==
[high] warning — licenses.missing-license — tracked
    Repository without a license
    evidence: no license file (LICENSE, LICENCE, COPYING or UNLICENSE) at the repository root
    how to fix: Add a `LICENSE` file with an SPDX license of your choice.

== Findings — Administrative (5) ==
[low] warning — hygiene.missing-security-md — tracked
    No `SECURITY.md`
    evidence: no SECURITY.md at the root or in .github/
    how to fix: Create the `SECURITY.md` with the reporting channel and what to expect.
[...]

== Not verified ==
- [secrets] whole validator: gitleaks 8.30.1 is not installed in the repo-guard tools folder; run `repoguard doctor --install`
[...]
```

Add `--lang pt-BR|es|fr|zh-CN` for another language, and `--format json` or `--format markdown` for tooling and CI summaries (see [Report formats](#report-formats)). When a required check was not done, the summary opens with a `Coverage:` line that names the connectors, whatever the verdict.

---

## 🚀 Key Features

- 📦 **Single binary, written in Rust:** no runtime, no installer, no administrator rights. Runs on Windows x64, Linux x64 and Linux ARM64.
- 🛡️ **Never executes the scanned repository:** no build scripts, no hooks, no `git` binary. Git is read in-process with [gix](https://github.com/GitoxideLabs/gitoxide).
- 🔌 **Offline scan by default:** `scan` never touches the network unless you pass `--github OWNER/REPO`; `github.repo` in `.repoguard.yml` alone never makes it go online. Besides that, only `github check` (which reads `api.github.com`) and `doctor` (`--install` and `--update-db`) use the network.
- 🔐 **Verified external tools:** a built-in manifest pins each tool's version, URL and SHA-256 per platform. The hash is checked before the package is opened; a mismatch installs nothing.
- 🙈 **Secrets never leave the scanner:** Gitleaks writes only the rule, file, line and column of each finding, never the value, and the report shows `[REDACTED:gitleaks:<rule>]` in its place.
- 🚫 **The scanned repository cannot switch checks off in silence:** its `.gitleaks.toml`, `.gitleaksignore` and inline Gitleaks suppressions are ignored. `disabled:` and `ignored:` in `.repoguard.yml` exist, but what they take out of the scan comes out as `not_verified` (exit code `2`), never as `safe`. To accept it, use a waiver with an author, a reason and an expiry date (90 days at most).
- 🧭 **Public or private aware:** some checks only matter when the repository is, or is about to become, public.
- 🧩 **One folder per check:** every connector lives in `src/conectores/<id>/` with its rules in YAML; the catalog is generated at build time. See the [connector guide](docs/connectors.md).
- 🧾 **Machine-readable output:** JSON with `schema_version`, stable rule ids, and exit codes made for CI.
- 🏷️ **Verifiable releases:** every [Release](https://github.com/dellanio/repo-guard/releases) ships `SHA256SUMS`, a CycloneDX SBOM and a build provenance attestation that you can check with `gh attestation verify`.
- 🐙 **`github check`:** reads the repository's settings through the GitHub REST API: branch protection and rulesets, secret scanning and push protection, Dependabot, the Actions token, runners, release tags, code scanning, deploy keys, webhooks, SHA pinning and outside collaborators.
- 📱 **`artifact check`:** inspects the APK and AAB that were actually published (debug certificate, debuggable flag, signature schemes), not only the source.
- 🌍 **Reports in 5 languages:** English, Português (pt-BR), Español, Français and 简体中文, with `--lang`.

---

## 🧰 Tools repo-guard Installs and Runs

Besides its own checks, written in Rust inside the binary, repo-guard installs and runs the third-party programs below. This is the complete list: nothing else is downloaded or executed, the `git` binary is never called, and no code from the scanned repository is ever run.

| Tool | Version | Used by | What it does there | Size installed (Windows x64) | License | Installed by |
|---|:---:|---|---|---|---|---|
| [Gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | `secrets` | Secrets in the tree, the full history and Git Notes | 22 MB | MIT | `doctor --install` |
| [Opengrep](https://github.com/opengrep/opengrep) | 2.1.0 | `sast`, `secure-defaults` (application code) | Weak cryptography and TLS regressions in Go, Python, JS/TS, Java/Kotlin and C#, with rules written for repo-guard | 200 MB | LGPL-2.1 | `doctor --install` |
| [Safe Anything](https://github.com/erkamyaman/safe-anything) | 1.2.1 | `patterns` | Risky patterns in code and configuration | 5 MB | MIT | `doctor --install` |
| [zizmor](https://github.com/zizmorcore/zizmor) | 1.33.1 | `actions` | Security audits of GitHub Actions workflows and of the Dependabot configuration | 36 MB | MIT | `doctor --install` |
| [actionlint](https://github.com/rhysd/actionlint) | 1.7.12 | `actions` | Syntax and type errors in workflows | 6 MB | MIT | `doctor --install` |
| [OSV-Scanner](https://github.com/google/osv-scanner) | 2.7.1 | `dependencies` | Known vulnerabilities and malicious packages in lockfiles, against the local OSV database | 57 MB | Apache-2.0 | `doctor --install` |
| apksigner | from your Android SDK | `android-artifact` | Signature schemes and certificate of published `.apk` files | — | Apache-2.0 | **not installed**: used only if found on `PATH` or in the SDK `build-tools` (`ANDROID_HOME`, `ANDROID_SDK_ROOT`); without it, that part is `not_verified` |
| OSV database (data, not a program) | updated by you | `dependencies` | One zip per ecosystem (npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io, NuGet) | ~312 MB | per data source ([osv.dev](https://osv.dev)) | `doctor --install`, `doctor --update-db` |

**How they are installed:** `repoguard doctor --install` downloads only what is missing, over HTTPS, from each project's own GitHub Release. A manifest compiled into the binary pins the version, the URL and the SHA-256 of every package per platform; the hash is checked before the archive is opened, and a mismatch installs nothing. No administrator rights are needed. A copy of the same tool found on `PATH` is ignored.

**How they are run:** each tool runs as a separate process, with a clean environment, a time limit, capped output and its tree of child processes killed at the end, from a temporary folder outside the scanned repository (empty, or holding only that copy), on a copy of the files in scope. The scanned repository's own tool configuration (`.gitleaks.toml`, `.gitleaksignore`, Semgrep/Opengrep rules and the like) is never handed to the tools, and every tool runs in its offline mode where it has one (zizmor, OSV-Scanner, Safe Anything) and with local rules only (Opengrep, Gitleaks).

**When a tool is missing:** the connectors that need it come out as `not_verified`, never `ok`, and the verdict says so. Folders, sizes and the environment variables are in [External tools](#external-tools) and [Vulnerability database](#vulnerability-database).

---

## 🔍 What repo-guard Checks

Each finding has a rule id, a severity, an explanation (`why`), a fix (`how_to_fix`), a way to confirm it (`how_to_verify`) and primary sources. `repoguard explain <rule>` prints all of them.

**Severity:** 🔴 Critical · 🟠 High · 🟡 Medium · 🔵 Low · ⚪ Info · 🌐 = only evaluated for public repositories (`--public`).

### At a glance

| Connector | What it covers | Engine | When it runs | Rules |
|---|---|---|---|:---:|
| [`secrets`](#secrets-secrets-gitleaks-8301) | Credentials in the current code, in history and in Git Notes | Gitleaks 8.30.1 | always | 2 |
| [`forbidden-files`](#forbidden-files-files-that-should-not-be-versioned) | Keys, `.env`, build artifacts, agent folders and other files that should not be versioned | native | always | 9 |
| [`secure-defaults`](#secure-defaults-regressions-from-secure-defaults) | TLS verification off, legacy TLS, fixed key-exchange lists, weakened defaults | native + Opengrep 2.1.0 | always | 5 |
| [`hygiene`](#hygiene-repository-hygiene) | README, `SECURITY.md`, `.gitignore`, Dependabot, CI on pull requests and other repository basics | native | always | 13 |
| [`loose-suppressions`](#loose-suppressions-and-waivers-exceptions-under-control) | Inline comments that silence scanners with no recorded reason | native | always | 1 |
| [`waivers`](#loose-suppressions-and-waivers-exceptions-under-control) | Expired or invalid time-boxed exceptions | native | always | 2 |
| [`sast`](#sast-weak-cryptography-opengrep-210) | Weak hashes and ciphers, ECB mode (rules written for repo-guard) | Opengrep 2.1.0 | always | 3 |
| [`patterns`](#patterns-risky-patterns-safe-anything-121) | Risky patterns in code and configuration | Safe Anything 1.2.1 | always | 1 |
| [`actions`](#actions-github-actions-workflows-zizmor-1331-and-actionlint-1712) | Unpinned actions, script injection, risky triggers, broad permissions | native + zizmor 1.33.1, actionlint 1.7.12 | GitHub Actions workflows detected | 9 |
| [`dependencies`](#dependencies-known-vulnerabilities-osv-scanner-271) | Known vulnerabilities and malicious packages in lockfiles (offline OSV database) | OSV-Scanner 2.7.1 | always | 2 |
| [`supply-chain`](#supply-chain-where-dependencies-come-from-no-external-tool) | Insecure or unknown package sources, unpinned Git dependencies, missing hashes, unverified Gradle Wrapper and install scripts | native | always | 6 |
| [`licenses`](#licenses-licenses-no-external-tool) | Missing project license, incompatible dependency licenses, assets without notice | native | always | 6 |
| [`personal-data`](#personal-data-personal-data-and-infrastructure-footprint-no-external-tool) | Tax IDs, e-mails, phones, private IPs, user paths and private denylist terms | native | always | 8 |
| [`authors`](#authors-commit-authors-no-external-tool) | Personal e-mails of commit authors, committers and taggers | native | public repos only (`--public`) | 1 |
| [`ai-traces`](#ai-traces-ai-conversations-and-agent-session-traces-no-external-tool) | AI transcripts, prompt envelopes, conversation links, agent trailers | native | always | 9 |
| [`hidden-text`](#hidden-text-invisible-and-bidirectional-characters-no-external-tool) | Bidirectional controls, text hidden in invisible characters and zero-width characters | native | always | 3 |
| [`metadata`](#metadata-hidden-metadata-in-images-videos-and-documents-no-external-tool) | GPS, author names and local paths hidden in images, videos and documents | native | always | 2 |
| [`privacy`](#privacy-privacy-policy-no-external-tool) | Missing privacy policy | native | always | 1 |
| [`android-manifest`](#android-manifest-android-build-android-webview-and-android-pipeline-android-source-no-external-tool) | `debuggable`, cleartext traffic, exported components, backup, dangerous permissions | native | Android stack detected | 6 |
| [`android-build`](#android-manifest-android-build-android-webview-and-android-pipeline-android-source-no-external-tool) | Signing passwords in Gradle, no minification, old `targetSdk` | native | Android stack detected | 4 |
| [`android-webview`](#android-manifest-android-build-android-webview-and-android-pipeline-android-source-no-external-tool) | File access, JavaScript bridges, debugging, weak CSP | native | Android stack detected | 5 |
| [`android-pipeline`](#android-manifest-android-build-android-webview-and-android-pipeline-android-source-no-external-tool) | Releases built with debug tasks or with a debug fallback | native | Android stack detected | 2 |
| [`github`](#github-github-repository-settings-github-rest-api) | Branch protection, secret scanning, Dependabot, Actions token, rulesets, code scanning, deploy keys, webhooks, inventory | native (GitHub REST API) | `github check`, `scan --github` | 23 |
| [`github-content`](#github-content-what-is-published-outside-git) | What is published outside Git: issues, pull requests, comments, reviews, Releases and Actions logs | native (GitHub REST API) + Gitleaks 8.30.1 | `github content` | 2 |
| [`android-artifact`](#android-artifact-published-apk-and-aab-no-external-tool-apksigner-optional) | Debug certificate, debuggable flag and weak signature in published APK and AAB | native (`apksigner` optional) | `artifact check`, `scan --github` | 6 |

**Total: 25 connectors, 131 rules.**

`actions.zizmor.*`, `patterns.*` and `dependencies.cve` are families: their concrete rule ids come from the external tool (zizmor, Safe Anything, OSV-Scanner), so the count above lists each family once. `github.inventory.*` is a family too.

### Available now

#### `secrets`: secrets (Gitleaks 8.30.1)

Runs the manifest's Gitleaks on a temporary copy of the scope (tree, history and notes), with no configuration from the scanned repository.

| Rule | Severity | Objective |
|---|:---:|---|
| `secrets.secret-in-code` | 🔴 | Find credentials in the current code: anyone with access to the repository can use them. |
| `secrets.secret-in-history` | 🔴 | Find credentials in past commits and Git Notes: deleting a secret in the latest commit does not remove it from history. |

#### `forbidden-files`: files that should not be versioned

| Rule | Severity | Objective |
|---|:---:|---|
| `forbidden-files.signing-key` | 🔴 | Signing keys and keystores: whoever holds one can sign fake releases in your name. |
| `forbidden-files.committed-env` | 🟠 | Committed `.env` files, which usually hold credentials and infrastructure addresses. |
| `forbidden-files.google-services-server-key` | 🟠 | A Firebase server key inside a client config file, which lets others abuse the project. |
| `forbidden-files.agent-trace` | 🟠 | AI agent folders and files (`.claude/`, `AGENTS.md`, `docs/superpowers/`…) that expose conversations and internal work. |
| `forbidden-files.owner-denylist` | 🟠 | A denylist file committed to the repository, which would publish every private term of its owner at once. |
| `forbidden-files.local-properties` | 🟡 | `local.properties`, which carries local machine paths and sometimes API keys. |
| `forbidden-files.build-artifact` | 🟡 | Committed APK, AAB and JAR files, which may hide outdated or debug code and bloat the repository. |
| `forbidden-files.cloud-client-config` | 🟡 🌐 | `google-services.json`, `GoogleService-Info.plist` and similar files exposing cloud project identifiers. |
| `forbidden-files.large-binary` | 🔵 | Large binaries that bloat the repository forever, even after deletion. |

#### `secure-defaults`: regressions from secure defaults

Reads nginx, Apache, HAProxy, Caddy and Traefik configuration, `go.mod`, `go.work` and `//go:debug`, and `Cargo.toml`. With Opengrep, it also reads application code in Go, Python, JavaScript/TypeScript, Java/Kotlin and C# (certificate verification turned off, old TLS versions, fixed key-exchange group lists); without Opengrep, that code check is listed as not verified. In application code, the evidence of a finding is the rule's own message, never the line of code. No configuration means the runtime default applies, and nothing is reported.

| Rule | Severity | Objective |
|---|:---:|---|
| `secure-defaults.tls-verification-disabled` | 🟠 | TLS certificate verification turned off: any party on the network can impersonate the server and read or change the traffic. |
| `secure-defaults.legacy-tls-protocol` | 🟡 | SSLv3, TLS 1.0 or TLS 1.1 enabled (forbidden by RFC 8996 and RFC 9325), or TLS 1.3 excluded. |
| `secure-defaults.fixed-key-exchange-groups` | 🟡 | A fixed key-exchange group list with classical curves only, which disables `X25519MLKEM768` and leaves traffic open to "capture now, decrypt later". |
| `secure-defaults.weakening-godebug` | 🟡 | A Go `godebug` setting that turns off hybrid post-quantum key exchange or brings back a weak algorithm. |
| `secure-defaults.rustls-without-post-quantum` | 🔵 | `rustls` built with the `ring` provider only, which negotiates classical groups only. |

#### `hygiene`: repository hygiene

| Rule | Severity | Objective |
|---|:---:|---|
| `hygiene.agent-folder-not-ignored` | 🟡 | A local agent folder that is not ignored and will be committed by the next `git add .`. |
| `hygiene.missing-readme` | 🟡 | No README: nobody knows what the project does or how to use it. |
| `hygiene.gitignore-without-secrets` | 🟡 | A `.gitignore` that does not ignore `.env` files and keys. |
| `hygiene.incomplete-readme` | 🟡 🌐 | A README without installation, build and test, or limitations sections. |
| `hygiene.env-example-mismatch` | 🟡 🌐 | Variables read by the code that are missing from `.env.example`. |
| `hygiene.security-md-without-pvr` | 🟡 🌐 | A `SECURITY.md` that does not point to GitHub Private Vulnerability Reporting, or exposes a personal e-mail. |
| `hygiene.hardcoded-path-in-build` | 🟡 🌐 | Absolute machine paths in build scripts, which stop other people from building the project. |
| `hygiene.incomplete-gitignore` | 🔵 | A `.gitignore` missing blocks for the stack (build output, IDE, OS, captures). |
| `hygiene.missing-security-md` | 🔵 | No `SECURITY.md`: whoever finds a flaw does not know how to report it. |
| `hygiene.missing-dependabot` | 🔵 | No Dependabot or Renovate to keep dependencies and actions up to date. |
| `hygiene.missing-pr-ci` | 🔵 | No CI running build and tests on pull requests. |
| `hygiene.missing-contributing` | 🔵 🌐 | No `CONTRIBUTING.md` in a public project. |
| `hygiene.missing-gitattributes` | 🔵 🌐 | No `.gitattributes`, so LF and CRLF line endings cause noisy diffs across systems. |

#### `loose-suppressions` and `waivers`: exceptions under control

| Rule | Severity | Objective |
|---|:---:|---|
| `loose-suppressions.suppression-comment` | 🟡 | Inline comments that silence Semgrep, Bandit, Gitleaks and similar scanners with no waiver that records the reason. |
| `waivers.expired` | 🟡 | A waiver past its expiry date: the exception is over and the check applies again. |
| `waivers.invalid` | 🟡 | A waiver that is incomplete or does not match any finding. |

`disabled:` and `ignored:` in `.repoguard.yml` exist, but what they take out of the scan comes out as `not_verified` (exit code `2`) in every profile, never as `safe`. To accept it, write a waiver with an author, a reason and an expiry date (90 days at most):

- **Disabled check:** `id: <connector>` and `scope: repository`.
- **Ignored files:** `id: scope` and `folder`, `file` or `scope: repository`. Every hidden path must be covered.
- **Vulnerable dependency:** `dependencies.cve` reports each vulnerable package as its own finding. The waiver needs `package` and `vulnerability` and covers only them. On the command line, use `--package` and `--vulnerability` with `waiver add`.
- **Source of a dependency:** `supply-chain.insecure-source`, `.unknown-source`, `.unpinned-git` and `.wrapper-unverified` waivers need `host`, exactly as shown in the evidence (only the host: no scheme, path, port or `*`), and cover only that host. On the command line, use `--host` with `waiver add`. The waiver accepts every package of that host in that scope. A finding with no host, or for an official-registry address of another package, cannot be waived: fix the file.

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
  - id: supply-chain.unknown-source   # one host
    file: package-lock.json
    host: npm.example.com
    reason: Company mirror
    author: your-name
    expires_on: 2027-03-01
```

Limit: whoever proposes a pull request can also include a waiver in it. It shows at the top of the report, and changes to `.repoguard.yml` need review. In a private repository, publication checks never change the exit code, so turning one off does not either.

**Exceptions you can trust: `--policy`.** Whoever writes the change can also write `.repoguard.yml`. `repoguard scan --policy FILE` takes the whole configuration from that file: profile, visibility, waivers, `disabled`, `ignored`, allowed agents and releases.

- The file has the same format as `.repoguard.yml`. It must be outside the scanned repository, and its path cannot go through it.
- The repository's waivers have no effect. The report only counts them and lists them in `proposed_waivers` (JSON).
- Command-line flags still win. A broken `.repoguard.yml` is still an error (exit code `3`), and its `language:` still applies to the texts.
- If you coordinate an agent, run the scan yourself with `--policy`.

Two optional waiver fields narrow an approval. `finding` is the finding id shown in the report (12 hex characters): the waiver accepts only that finding, and never a `not_verified` item or `scope`. `approved_on` is the approval date; it cannot be in the future and does not change the 90-day limit. `waiver add` takes `--finding` and `--approved-on`.

#### `sast`: weak cryptography (Opengrep 2.1.0)

Runs the manifest's Opengrep on a copy of the working tree, with rules written for repo-guard and embedded in the binary (Python, JavaScript/TypeScript, Java, Kotlin, Go, C#, PHP and Ruby). It has no code of its own: it is a declarative connector (see the [connector guide](docs/connectors.md#the-declarative-flavor), in English). Folders such as `tests/` and `vendor/` are scanned too. The evidence of a finding is the rule's own message, never the line of code, so the report does not carry values from the file.

| Rule | Severity | Objective |
|---|:---:|---|
| `sast.weak-hash` | 🟡 | MD5 or SHA-1 through a standard hashing API (Opengrep with our own rules). |
| `sast.weak-cipher` | 🟠 | DES, Triple DES or RC4 through a standard cipher API. |
| `sast.ecb-mode` | 🟠 | A block cipher in ECB mode, including Java's `Cipher.getInstance("AES")`. |

#### `patterns`: risky patterns (Safe Anything 1.2.1)

Runs the manifest's Safe Anything on a copy of the working tree. Each finding becomes `patterns.<Safe Anything rule>` (for example `patterns.code.eval`), and the evidence is Safe Anything's own message instead of a snippet of the file. A finding whose problem another connector owns (secrets, weak cryptography, TLS, GitHub Actions) is dropped only when that connector also examines the file, so nothing is reported twice and nothing is dropped from a file the owner never examines: TLS verification turned off in PHP or Rust, or an old TLS version in a `site.conf`, still comes out as `patterns.*`. When Opengrep is installed, a SQL injection or XSS finding in JavaScript or TypeScript that comes only from constants written in place (literals and ternaries between literals in a query passed to a database method, or a fixed literal assigned to `innerHTML`) becomes `info`, with its `reason_code`; a variable, `const` included, is never proven ([design](docs/design.md#constant-proof)).

| Rule | Severity | Objective |
|---|:---:|---|
| `patterns.*` | from the source | Risky patterns in code or configuration. |

#### `actions`: GitHub Actions workflows (zizmor 1.33.1 and actionlint 1.7.12)

Applies rules of its own and runs zizmor and actionlint, offline, on the workflows of the working tree. A workflow that puts an expression where a value is expected (such as `runs-on: ${{ matrix.os }}`) goes to `manual_review`, never `ok`. If one of the two tools fails, the connector is partially `not_verified` and the findings of the rest still come out.

| Rule | Severity | Objective |
|---|:---:|---|
| `actions.self-hosted-runner` | 🔴 🌐 | Self-hosted runners in a public repository, where an outside PR can run code on the runner machine. |
| `actions.script-injection` | 🟠 | `${{ }}` expressions with third-party data inside `run:`, which allow arbitrary commands. |
| `actions.unsafe-pull-request-target` | 🟠 | `pull_request_target` checking out untrusted PR code while holding secrets and write access. |
| `actions.unsafe-workflow-run` | 🟠 | `workflow_run` workflows that trust artifacts or code from an untrusted PR. |
| `actions.broad-permissions` | 🟡 | Workflow tokens with more permissions than needed. |
| `actions.unpinned-action` | 🟡 | Actions referenced by tag or branch instead of a commit hash. |
| `actions.checkout-persists-credentials` | 🟡 | `actions/checkout` without `persist-credentials: false`, leaving the token in `.git`. |
| `actions.missing-top-level-permissions` | 🔵 | Workflows without a top-level `permissions:` block. |
| `actions.zizmor.*` | from the source | Other zizmor audits of workflows, actions and the Dependabot configuration (for example cache poisoning). |

#### `dependencies`: known vulnerabilities (OSV-Scanner 2.7.1)

Runs the manifest's OSV-Scanner with `--offline` on a copy that holds only the lockfiles, against a local copy of the OSV vulnerability database (8 ecosystems: npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io and NuGet; about 312 MB, see [Vulnerability database](#vulnerability-database)). Nothing goes over the network during the scan. The level of a finding comes from the OSV score of its vulnerability group (9.0 or more is critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, below 4.0 or no score low), and a malicious package (any `MAL-*` advisory) is always critical. A manifest with no lockfile, a lockfile that cannot be read or that OSV-Scanner did not read, and an ecosystem with no database come out as `not_verified` with the fix, never as `ok`. The database age is the one of the oldest ecosystem the repository uses: more than 7 days adds a low finding, and with the `production` profile more than 30 days makes the connector `not_verified`. Each vulnerable package is its own finding, and its waiver needs `package` and `vulnerability`.

| Rule | Severity | Objective |
|---|:---:|---|
| `dependencies.cve` | from the source | A dependency with a known vulnerability in the OSV database. |
| `dependencies.outdated-database` | 🔵 | An offline vulnerability database older than 7 days. |

#### `supply-chain`: where dependencies come from (no external tool)

Reads, without the network and without running anything, the lockfiles of npm (`package-lock.json` and `npm-shrinkwrap.json` v2 and v3, `pnpm-lock.yaml` 5, 6 and 9), Cargo (`Cargo.lock`), Composer (`composer.lock`) and pip (`requirements*.txt`), the repository and `apply from` addresses in every `*.gradle` and `*.gradle.kts` file, the Gradle Wrapper and the project's `package.json` files. Only the working tree is read. The evidence is the host, a count and package names, never the URL. Findings are grouped: one per file and host for insecure and unknown sources (in Gradle, one per declaration), one per file for missing hashes and install scripts. What this check does not understand the way the package manager reads it (another lockfile format, an unknown line or option in `requirements*.txt`, an unknown top-level section in `pnpm-lock.yaml`, an unknown table in `Cargo.lock`, an unknown field inside a pnpm `resolution`, YAML anchors or merge keys, a source without a readable host, a Gradle address that is not a literal, a lone carriage return in a Gradle file, a project folder listed in an npm or pnpm lockfile without a `package.json` (a pnpm folder may have `package.yaml` or `package.json5`), a file over the size limit, which is 8 MiB for `Cargo.lock`) is `not_verified`, so a repository that uses it exits with code 2. Other unknown fields are ignored: in the JSON lockfiles (npm, Composer), in the package, snapshot and importer entries of `pnpm-lock.yaml`, in the `[[package]]` entries of `Cargo.lock`, as single-value top-level keys of those two files and as keys of the Wrapper properties.

Limits: versions are not compared with the manifest; an alias to another package of the official registry is accepted when the root, a workspace or an override declares it, and one declared only inside the lockfile (a dependency of a dependency) is listed for manual review, not reported (except the `-cjs` names of `string-width`, `strip-ansi` and `wrap-ansi`); commits of a fork reached through the original repository's address are not told apart (npm, pnpm, Cargo, Composer); in a mirror address without `/-/` the path is not compared with the package name; in npm v2 lockfiles the legacy `dependencies` section is not read; in pnpm, a `link:` to a folder outside the repository is accepted; in Composer, a `dist` and a `source` on different Git hosts in a Packagist package are listed for manual review, but when both are changed to the same other repository nothing is reported, the path of the download address is not compared with the package name, and the `extra` section that plugins read is not checked; in Gradle, `sourceControl` is not read, a `publishing` block that wraps `project.repositories` hides it, a helper function that receives the address as an argument (`addRepo("…")`) is not followed, an address held in a variable and assigned to a repository outside `repositories` (`r.url = address`) is not seen, and in an `x.apply { }` block or one inside `publishing`, only a `from` with a literal address is checked.

A company mirror or an extra repository such as JitPack is legitimate: accept that host with a waiver ([`--host`](#loose-suppressions-and-waivers-exceptions-under-control)).

| Rule | Severity | Objective |
|---|:---:|---|
| `supply-chain.insecure-source` | 🟠 | A package or repository downloaded over `http`, `ftp`, `svn` or `git` without TLS, or a Gradle repository with `allowInsecureProtocol`. |
| `supply-chain.unknown-source` | 🟡 | A source that is not the official registry of the ecosystem. |
| `supply-chain.unpinned-git` | 🟡 | A Git dependency that does not point to a commit. |
| `supply-chain.missing-integrity` | 🟡 | A dependency recorded without a hash (in pip, `==` without `--hash`). |
| `supply-chain.wrapper-unverified` | 🟡 | A Gradle Wrapper without `distributionSha256Sum`, or with a distribution from another host. |
| `supply-chain.install-script` | 🔵 | A package or the project itself that runs a script on install (`preinstall`, `install`, `postinstall`). |

#### `licenses`: licenses (no external tool)

Reads the repository in Rust, with no external tool and no network. It recognizes the project license by comparing the license file with SPDX texts embedded in the binary. In public scans it also checks the licenses of the dependencies (npm, Composer, Gradle, Maven and Cargo), CC-BY-SA excerpts without attribution and third-party assets.

| Rule | Severity | Objective |
|---|:---:|---|
| `licenses.missing-license` | 🟠 | No license, so nobody may legally use or contribute to the code. |
| `licenses.incompatible-dependency` | 🟠 🌐 | Strong copyleft dependencies (GPL, AGPL) in a permissive project. |
| `licenses.cc-by-sa-without-attribution` | 🟡 🌐 | CC-BY-SA excerpts without attribution. |
| `licenses.assets-without-notice` | 🟡 🌐 | Third-party fonts, icons, audio or models without a `NOTICE`. |
| `licenses.non-spdx` | 🟡 | A license that is not a recognized SPDX identifier. |
| `licenses.asset-without-origin` | 🔵 | Assets with no declared origin. |

#### `personal-data`: personal data and infrastructure footprint (no external tool)

Reads the tree (tracked and untracked files), history, commit and tag messages and Git Notes in Rust, with no external tool and no network. Found values are never printed: the report shows only the rule, the place and a masked type.

| Rule | Severity | Objective |
|---|:---:|---|
| `personal-data.tax-id` | 🟠 | Brazilian CPF or CNPJ numbers. |
| `personal-data.real-data-in-fixture` | 🟠 | Real personal data inside test fixtures. |
| `personal-data.pix-key` | 🟠 | Pix keys, which identify a person and can receive payments. |
| `personal-data.private-term` | 🟠 | Any term from your private denylist (kept outside every repository) showing up in the repository. |
| `personal-data.email` | 🟡 | Personal e-mail addresses. |
| `personal-data.phone` | 🟡 | Phone numbers. |
| `personal-data.private-ip` | 🔵 | Private or Tailscale IP addresses that reveal your network layout. |
| `personal-data.user-path` | 🔵 | User paths such as `C:\Users\name`. A drive path with no user folder is `info`. |

Nothing below leaves the report; only the level and confidence change:

- **Local paths are grouped by file:** one finding with the first line and `occurrences`, one group for paths with a user folder (`Users`, `home`, `Usuarios`, at any depth) and another for drive paths without one (`info`, low confidence, `reason_code: drive_path_without_user`). In history, `occurrences` counts the different paths not already reported.
- **Disposable e-mails in test or fixture code** (`mailinator.com`, `yopmail.com`, `guerrillamail.com`, `10minutemail.com` and a few others, exact domain) are `info`, low confidence, `reason_code: disposable_email_in_test`. Outside tests they are ordinary e-mails.
- **Public service accounts** (`support@github.com`, `action@github.com`, `securetoken@system.gserviceaccount.com`) are not reported, here or in `authors`. Only the exact address: other addresses of those domains are.

#### `authors`: commit authors (no external tool)

Public repositories only (`--public`). Reads the author, committer and tagger e-mails of the history and flags any that is not allowed by `allowed_git_emails`, once per e-mail.

| Rule | Severity | Objective |
|---|:---:|---|
| `authors.personal-email` | 🟡 🌐 | Personal e-mail addresses in public commits. |

#### The private denylist

The `personal-data.private-term` rule and the `authors` validator need your **private denylist**, a YAML file that belongs to you and **never goes into a repository** (a copy committed by mistake is flagged by `forbidden-files.owner-denylist`). repo-guard reads it only into memory and never writes it to disk or to a report.

- **Where it lives:** `%LOCALAPPDATA%\repoguard\owner-denylist.yml` on Windows, `~/.config/repoguard/owner-denylist.yml` on Linux, or the path in the `REPOGUARD_DENYLIST` environment variable.
- **E-mails you publish on purpose:** list them in `allowed_git_emails`. `personal-data.email` respects that list too, so a published address is not flagged in files, commit messages or notes. E-mails inside lockfiles (`Cargo.lock`, `package-lock.json`, `yarn.lock`, `composer.lock` and similar) are not checked, because they belong to third parties.
- **Fields:** `literals` (exact terms, case-insensitive), `regex` (regular expressions) and `allowed_git_emails` (patterns of commit e-mails that are fine to publish).
- **Invalid regex:** a regular expression that does not compile is a configuration error (exit code 3), and the pattern is not echoed.
- **Without a denylist:** a public scan cannot prove the repository is free of your private terms or personal commit e-mails, so `personal-data` and `authors` show up as `not_verified` and the repository never gets a "yes" to publish.

```yaml
literals:
  - example-private-term
regex:
  - 'ACME-[0-9]{4}'
allowed_git_emails:
  - "*@users.noreply.github.com"
```

#### `ai-traces`: AI conversations and agent session traces (no external tool)

Reads the tree (tracked and untracked files), history, commit and tag messages and Git Notes in Rust, with no external tool and no network. The evidence is only the marker, with the variable part masked (for example `claude.ai/share/[REDACTED]`): the conversation itself never reaches the report. A prompt tag, chat phrase or conversation note quoted between backticks or quotation marks, as documentation does, is not a trace; a conversation link with an ID is reported even when quoted, because the link still works. A trace inside a Git Note becomes `ai-traces.git-notes`, and one inside a commit or tag message becomes `ai-traces.commit-message`.

| Rule | Severity | Objective |
|---|:---:|---|
| `ai-traces.transcript` | 🟠 | AI session transcripts and dumps. |
| `ai-traces.prompt-envelope` | 🟠 | Prompt or system envelopes (for example `<system-reminder>`) pasted into files. |
| `ai-traces.dialogue` | 🟠 | `User:` / `Assistant:` dialogues pasted into the repository. |
| `ai-traces.conversation-link` | 🟠 | Public share links to AI conversations. |
| `ai-traces.git-notes` | 🟠 | Conversations stored in `refs/notes/*`. |
| `ai-traces.chat-phrase` | 🟡 | Typical chat-answer phrases (lower confidence). |
| `ai-traces.commit-message` | 🟡 | Commit messages carrying conversation excerpts. |
| `ai-traces.agent-trailer` | 🟡 🌐 | AI `Co-Authored-By` and `Generated with ...` trailers in public commits. |
| `ai-traces.conversation-note` | 🟡 🌐 | Internal notes such as "decided in the conversation". |

#### `hidden-text`: invisible and bidirectional characters (no external tool)

Reads the tree (tracked and untracked files), content staged with `git add` that differs from the file on disk, and commit and annotated tag messages in Rust, with no external tool and no network. It does not read the files of past commits or Git Notes. The evidence is only the character name and how many times it appears, never the text of the line. A byte order mark at the start of a file, emoji joined with U+200D, subdivision flags built from tags and U+200C or U+200D outside Latin letters are not findings. A legitimate right-to-left translation can use directional controls: accept it with a waiver for that file.

| Rule | Severity | Objective |
|---|:---:|---|
| `hidden-text.bidi-control` | 🟠 | Bidirectional controls (U+202A to U+202E, U+2066 to U+2069) that make the code on screen differ from the code that runs. |
| `hidden-text.invisible-payload` | 🟠 | Text hidden in tag characters or in 8 or more variation selectors in a row. |
| `hidden-text.zero-width` | 🟡 | U+200B, U+2060 or U+FEFF in the middle of a text, and U+200C or U+200D between Latin letters. |

#### `metadata`: hidden metadata in images, videos and documents (no external tool)

Reads only the metadata of the files below, in the tree and in history, never the pixels, the sound or the text of documents. Values are never printed: the evidence is a masked type such as `[REDACTED:gps]`. A file that does not follow its format, that is encrypted, or that has a part the reader cannot open or is over a reading limit is listed in the coverage and makes the connector partially `not_verified`. In public scans, images under `docs/` or linked from the README go to `manual_review`, as a reminder to look at the screenshots themselves.

| Files | What is read |
|---|---|
| `.png`, `.jpg`, `.jpeg`, `.webp` | EXIF, XMP, PNG text chunks and local paths in the other metadata blocks |
| `.heic`, `.heif`, `.avif` | EXIF, XMP and the video of a motion photo stored in the file |
| `.mp4`, `.m4v`, `.mov` | Location, author, device make, model and serial number, XMP |
| `.m4a` | Location and local paths only: the artist belongs to the music |
| `.pdf` | Info dictionary, uncompressed XMP, and Flate-compressed metadata and object streams |
| Office (`.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.ppsx`, `.ppsm`, `.dotx`, `.dotm`, `.xltx`, `.xltm`, `.potx`, `.potm`) | Authors, company, manager, authors of comments and tracked changes, paths in links, and the images inside |
| OpenDocument (`.odt`, `.ods`, `.odp`, `.odg`, `.ott`, `.ots`, `.otp`) | Authors, authors of comments and tracked changes, paths in links, and the images inside |
| `.ipynb` (nbformat 4 or later) | Base64 images and PDFs in cell outputs and attachments, `metadata.authors` and the user name Colab records in `executionInfo` |

| Rule | Severity | Objective |
|---|:---:|---|
| `metadata.gps` | 🟠 | GPS coordinates in photo and file metadata. |
| `metadata.author-serial-or-path` | 🟡 | Author names, serial numbers or local paths in file metadata. |

#### `privacy`: privacy policy (no external tool)

In any visibility, an Android app with a sensitive permission (SMS, notifications, location) or a project that uses Firebase needs a `PRIVACY.md`, a privacy section in the README or a link to a privacy policy. In public scans every project needs one. The README section is recognized by a heading with the word for privacy in any of the five README languages, followed by some text; a heading inside a code block does not count. The link counts when it points to a privacy file in the repository, or when its text is exactly "Privacy Policy" (or the same in another README language) and nothing around it says the policy belongs to someone else.

| Rule | Severity | Objective |
|---|:---:|---|
| `privacy.missing-policy` | 🟡 | No privacy policy where one is needed. |

#### `android-manifest`, `android-build`, `android-webview` and `android-pipeline`: Android source (no external tool)

They run only when the Android stack is detected (an `AndroidManifest.xml`, or a `build.gradle(.kts)` that applies `com.android.application`). They read source files only: Gradle is never run and nothing from the repository is executed. Debug and test source sets (`src/debug/`, `src/<flavor>Debug/`, `src/test*/`, `src/androidTest*/`) are read but never produce findings, because they do not ship in a release. Folders of generated output (`build/`, `.gradle/`) are left out. A value that only the build can resolve (a variable, a version catalog entry, a manifest placeholder, an `@bool/` resource) is a partial `not_verified` with the reason, never `ok` and never a guess.

- **`android-manifest`** reads every `AndroidManifest.xml` with a small built-in XML reader. A module is an app module when its `build.gradle(.kts)` applies the Android application plugin (see `android-build`), or, with no build file or an undetermined type, when its manifest has the launcher activity. The checks for a missing attribute (`allowBackup`, `networkSecurityConfig`) run only on the `main` manifest of an app module: other source sets are merged on top of it, and a library manifest is merged into the app's. `allowBackup` that is not set counts as on only when `targetSdk` is below 31: from Android 12 on, `adb backup` no longer copies the app's data, although cloud backup and device-to-device transfer stay on by default. `targetSdk` comes from the module's `build.gradle(.kts)` (the lowest literal value, so flavors count; `lint {}` and `testOptions {}` do not), or from `<uses-sdk>` when Gradle does not declare it; when neither resolves it in an app module, the `not_verified` says whether it is missing or not a literal. Cleartext counts on `usesCleartextTraffic="true"` or on `cleartextTrafficPermitted="true"` in the `<base-config>` of the referenced network security config; a `<domain-config>` exception is not a finding. A component is exported when it says so, when it has an `<intent-filter>` with `targetSdk` below 31, or when it is a `<provider>` without `android:exported` and `targetSdk` below 17. Components that must be exported are left out: the launcher activity, activities whose intent filters are all launcher or real deep-link filters (`VIEW` + `BROWSABLE` + a `<data>` with a scheme), and receivers whose filters hold only broadcasts that only the system sends (`BOOT_COMPLETED`, `LOCKED_BOOT_COMPLETED`, `MY_PACKAGE_REPLACED`, `PACKAGE_REPLACED`, `TIMEZONE_CHANGED`, `TIME_SET`, `LOCALE_CHANGED`, `USER_PRESENT`); so are components with `android:permission` (or both `readPermission` and `writePermission`). Such a receiver still accepts explicit intents from any app, so its `onReceive` must check the action. The evidence is the attribute or the component name, never the file content.
- **`android-build`** reads `build.gradle` and `build.gradle.kts` by their `{}` blocks, after removing comments, in time linear in the file size. A module is an app module when it applies `com.android.application`, or a plugin alias or id whose name contains `application` (`libs.plugins.android.application`, `androidApplication`, a convention plugin such as `nowinandroid.android.application`); a declaration with `apply false` (the root build) does not count. Minification and `targetSdk` are judged only in app modules; an app module with no `release` block or no `targetSdk` in that file is a partial `not_verified` (it may come from a convention plugin). A module with an `android {` block, or with a `main` manifest that has `<application>`, whose app or library type cannot be determined is a partial `not_verified` that names the module, never a silent `ok`. A `release` block without `isMinifyEnabled` is a finding, because the Android Gradle Plugin default is off. A signing password is reported when a quoted literal with no `$` is its value, alone, as a fallback (`?: "…"`, `|| "…"`, `.orElse("…")`, `getOrElse { "…" }`, `getProperty(key, "…")`), in a branch of `if/else`, `when` or the ternary, or concatenated (`+`); an empty string alone is not; the evidence is masked (`[REDACTED:storePassword]`). The `targetSdk` floor is 35, the current Google Play requirement. The same `not_verified` (file and setting) is reported once.
- **`android-webview`** reads Kotlin and Java with simple patterns, outside comments and strings, in time linear in the file size. For each JavaScript bridge it lists the `@JavascriptInterface` methods of the class passed in, when that class is in the same file or in a file of the same folder; otherwise the finding says the class was not resolved and an item goes to `manual_review`. Debugging counts as guarded when an enclosing block, the same line, or an `if` on the line before tests `BuildConfig.DEBUG` (without `!`) or `FLAG_DEBUGGABLE` (not compared `== 0`). The CSP check reads the HTML under `src/<set>/assets/` and `res/raw/`, outside HTML comments, and flags a meta Content-Security-Policy with `'unsafe-inline'`, `'unsafe-eval'`, or the `*` source in `default-src`, `script-src`, `connect-src` or `frame-src`.
- **`android-pipeline`** reads the GitHub Actions workflows. A job publishes when it uses `softprops/action-gh-release`, `actions/create-release`, `actions/upload-release-asset`, `ncipollo/release-action`, `r0adkll/upload-google-play`, `svenstaro/upload-release-action`, `marvinpinto/action-automatic-releases` or `wzieba/Firebase-Distribution-Github-Action`, or runs `gh release create|upload` or `firebase appdistribution:distribute`. A publishing job that builds or uploads a debug variant (`assemble*Debug`, `bundle*Debug`, `*-debug.apk`) is `release-with-debug`; so is a publishing job that downloads the artifact of a job it needs that built a debug variant and uploaded it. When the job builds debug but every publishing step names literal files that are not debug ones, the case goes to `manual_review` instead. A debug task that runs when a signing secret or variable (a name with `KEYSTORE`, `SIGN`, `STORE_PASS`, `KEY_PASS` or `KEY_ALIAS`) is empty or absent (`if: secrets.X == ''`, `!env.X`, or a shell `-z`/`-n` test), in the publishing job or in a job it needs, is `debug-fallback`; conditions such as `!env.ACT` do not count. In the same jobs, a shell line `<release build or signing command> || <Gradle *Debug task>` (`assemble*Release`, `bundle*Release`, `apksigner`, `jarsigner`) is also `debug-fallback`, with no secret condition. In a workflow that publishes, a job that calls a reusable workflow, or runs a Gradle task whose name comes from a workflow expression (`assemble${{ matrix.variant }}`), is a partial `not_verified` that names the job. Without any workflow the connector is skipped.

| Rule | Severity | Objective |
|---|:---:|---|
| `android-manifest.debuggable` | 🔴 | `android:debuggable="true"` outside a debug source set. |
| `android-manifest.cleartext` | 🟠 | Cleartext HTTP allowed by the manifest or by the base network security config. |
| `android-manifest.exported-without-permission` | 🟠 | Exported components that any installed app can trigger. |
| `android-manifest.allow-backup` | 🟡 | `allowBackup` on, explicitly or by default with `targetSdk` below 31. |
| `android-manifest.missing-network-security-config` | 🔵 | No explicit `networkSecurityConfig`. |
| `android-manifest.dangerous-permission` | ⚪ | Dangerous permissions (SMS, location, contacts, camera, microphone, call log, storage, notifications). |
| `android-build.signing-password-in-git` | 🔴 | A signing password written as a literal in `build.gradle(.kts)`. |
| `android-build.no-minify` | 🟡 | A release build type without minification. |
| `android-build.old-target-sdk` | 🟡 | A `targetSdk` below the Google Play floor (35). |
| `android-build.lint-abort-disabled` | 🔵 | `abortOnError` or `checkReleaseBuilds` turned off. |
| `android-webview.allow-file-access` | 🟠 | WebView file access turned on (three variants). |
| `android-webview.debugging-outside-debug` | 🟠 | WebView debugging turned on without a debug guard. |
| `android-webview.javascript-bridge` | 🟡 | A JavaScript bridge, with the `@JavascriptInterface` methods it exposes. |
| `android-webview.file-scheme` | 🟡 | WebView loading `file://` URLs. |
| `android-webview.weak-csp` | 🟡 | Embedded HTML with a weak Content-Security-Policy. |
| `android-pipeline.release-with-debug` | 🔴 | A workflow that publishes a Release built with a debug task. |
| `android-pipeline.debug-fallback` | 🔴 | A workflow that builds debug when the signing secret is missing, instead of failing. |

These connectors own the Android findings of Safe Anything (`mobile.android-debuggable`, `-allow-backup`, `-cleartext`, `-exported-provider`, `mobile.webview-js-bridge` and `-file-access`): `patterns` drops them in the files these connectors read, so one problem is reported once.

#### `github`: GitHub repository settings (GitHub REST API)

Runs only when you name the repository: `repoguard github check OWNER/REPO` or `repoguard scan --github OWNER/REPO` (`github.repo` in `.repoguard.yml` is the default target of `github check` and `github content` only). It reads the default branch's classic protection together with its effective rulesets, `security_and_analysis` (including non-provider patterns and validity checks), Dependabot alerts, the default permission of the Actions token, the fork pull request approval policy, self-hosted runners, the rulesets of the `v*` release tags, Immutable Releases, deploy keys, repository webhooks, whether actions must be pinned to a SHA, and outside collaborators with write access. In a public report it also checks code scanning on the default branch. With `--public` it also lists a pre-publication inventory and, when GitHub still says the repository is private, looks for issues, closed pull requests, comments and old Actions runs that would become public with it. In a public report, when there are Actions runs, issues, pull requests or comments, it also reminds you in `manual_review` to run `repoguard github content`; the reminder does not change the verdict.

- **Token:** `GH_TOKEN`, then `GITHUB_TOKEN`, then the output of `gh auth token` (the `gh` binary runs with a time limit and no shell). Most checks (classic protection, Dependabot alerts, Actions permissions and SHA pinning, fork approval, runners, Immutable Releases, `security_and_analysis`, code scanning default setup and deploy keys) need `Administration: read` (fine-grained token), the `repo` scope (classic token) or an admin. Code scanning analyses need `Code scanning alerts: read`, webhooks need `Webhooks: read` (classic token: `repo`), and the collaborator list needs write access to the repository (fine-grained token: `Metadata: read`; classic token: `repo` and `read:org`); for the repository of an organization, the token's user must be a member of the organization. Rulesets, the repository languages, issues, pull requests and Actions runs work with read access. The token never appears in a log, an error or a report.
- **Without a token or without permission:** each setting that cannot be read is a partial `not_verified` that names the missing permission, never `ok`. It weighs on the verdict with `production` and on `can_publish` with `--public`; with `standard`, only a repository that could not be read at all makes the verdict `not_verified`.
- **No repository given, or repository not found:** without a target, the report ends with `GitHub not validated: not provided` and the verdict does not change. A 404 means "does not exist" only when the token's login (`GET /user`) is the owner itself and the token is a classic one with the `repo` scope (the `X-OAuth-Scopes` header): the report ends with `GitHub not validated: repository does not exist`, and the verdict does not change. In every other case (no token, another login, an organization owner, a fine-grained token or a `public_repo`-only token) the token may simply not see the repository: the report ends with `GitHub not validated: repository does not exist or the token cannot see it`, and `github` is `not_verified` as a whole. `github check` exits with at least `2` whenever nothing was validated.
- **Plan and visibility limits:** a feature that GitHub does not offer to this private repository (the "Upgrade to GitHub Pro" answer, Private Vulnerability Reporting and fork approval, which exist only on public repositories, or `security_and_analysis` missing for an admin) is reported with the feature and the limit, never as a missing permission: with `--public` it is a partial `not_verified`, so `can_publish` is never `yes` without that check; in a private report it goes to `manual_review`. Other refusals keep GitHub's message (one line, at most 200 characters) and the endpoint in the `not_verified` reason; for deploy keys, webhooks and collaborators, GitHub's message is not repeated. A refusal that mentions SAML or SSO gets a fixed message asking to authorize the token for the organization.
- **Counts:** lists paged by cursor (such as issues) are read page by page; past the 10-page cap the count shows as `≥N`.
- **Visibility:** with no `--public`/`--private` and no `visibility:` in `.repoguard.yml`, the visibility GitHub reports is used.
- **Free plan:** on a private repository of a free account, branch protection and rulesets are not enforced; that is reported once as `github.plan-without-protection` instead of the branch rules.
- **Code scanning (public reports only):** configured default setup is enough, and so is one analysis without error, from any tool, on the default branch in the last 90 days. The finding needs default setup read as not configured, no such analysis and a language that CodeQL analyzes. On a private repository checked with `--public` without Code Security, it is a limit, not a finding.
- **Deploy keys, webhooks, SHA pinning, collaborators:** a webhook is reported when it is not inactive and uses `http://`, does not verify TLS or has no secret. The report gives the key or webhook id, or the number of collaborators, never the URL, the key title or a login. SHA pinning is not reported when Actions is turned off or allows only the owner's own actions. On a personal repository every collaborator other than the owner counts; pending invitations are not counted. Organization webhooks and organization secrets are not read.
- **Your commit email:** every public report that reads GitHub asks in `manual_review` to turn on "Keep my email addresses private", which repo-guard cannot read. This reminder does not change the verdict.
- **Waivers:** `target: github` covers these findings, and a waiver with `id: github` and `target: github` covers its `not_verified` items.

| Rule | Severity | Objective |
|---|:---:|---|
| `github.self-hosted-runner` | 🔴 🌐 | Self-hosted runners registered on a public repository. |
| `github.unprotected-branch` | 🟠 | Default branch without protection. |
| `github.force-push-allowed` | 🟠 | Force push allowed on the protected branch. |
| `github.secret-scanning-disabled` | 🟠 | Secret scanning turned off. |
| `github.push-protection-disabled` | 🟠 | Push protection turned off, so pushes with known secrets are not blocked. |
| `github.history-outside-git` | 🟠 🌐 | Issues, PRs, comments and Actions logs that would become public with the repository. |
| `github.branch-deletion-allowed` | 🟡 | The protected branch can be deleted. |
| `github.missing-status-checks` | 🟡 | No required status checks before merging. |
| `github.dependabot-disabled` | 🟡 | Dependabot alerts and security updates turned off. |
| `github.actions-token-write` | 🟡 | `GITHUB_TOKEN` with write access by default. |
| `github.fork-pr-without-approval` | 🟡 🌐 | Workflows from fork PRs run without approval. |
| `github.pvr-disabled` | 🟡 🌐 | Private Vulnerability Reporting turned off. |
| `github.unprotected-release-tags` | 🟡 🌐 | Release tags that can be moved to different code. |
| `github.plan-without-protection` | 🟡 | A private repository on a free plan, where branch protection is not enforced. |
| `github.code-scanning-disabled` | 🟡 🌐 | No active code scanning on the default branch. |
| `github.deploy-key-write` | 🟡 | A deploy key with write access. |
| `github.insecure-webhook` | 🟡 | A webhook over `http://`, without TLS verification or without a secret. |
| `github.secret-scanning-without-extras` | 🔵 🌐 | Secret scanning without custom patterns or validity checks. |
| `github.mutable-releases` | 🔵 🌐 | Releases whose binaries can be replaced after publication. |
| `github.sha-pinning-not-required` | 🔵 | Actions are not required to be pinned to a commit SHA. |
| `github.human-review` | ⚪ | Human review not required before merging. |
| `github.outside-collaborators` | ⚪ | How many outside collaborators can write. |
| `github.inventory.*` | ⚪ 🌐 | Pre-publication inventory: `actions-runs`, `issues`, `pull-requests`, `comments`, `wiki` and `pages` (only what exists). |

#### `github-content`: what is published outside Git

Runs with `repoguard github content OWNER/REPO` (`github.repo` in `.repoguard.yml` is the default target). It downloads to a temporary folder what the repository publishes outside Git, searches it with Gitleaks and for the terms of [the private denylist](#the-private-denylist), and deletes the folder. A finding gives the kind of item, its link, the kind of secret and the number of lines, never the value, the term or the text.

- **What it reads:** issues and pull requests (title and text), their comments, review comments, reviews and commit comments, Releases (name, text, tag, asset names and labels, and the content of text assets), and the job logs of the newest Actions runs.
- **What it does not read:** Discussions, the wiki, Projects, workflow artifacts, job summaries and annotations, edit history, deleted items, labels, milestones, run titles, job names, branch names, the inside of compressed files, and images. Compressed and binary Release files are counted in one `manual_review` item that names up to 20 of them (name or id, and size); since they were not read, the security summary is then `safe_with_remarks` at best, and that alone leaves the exit code at `0`.
- **Token:** the same sources as `github check`, sent only to `api.github.com`; a log download is redirected to a GitHub log storage host, without the token. A fine-grained token needs `Metadata: read`, `Issues: read`, `Pull requests: read`, `Contents: read` and `Actions: read`; a classic token needs no scope for a public repository and `repo` for a private one. Draft Releases are only visible to a token that can write to the repository. Without a token, GitHub allows 60 requests an hour and no logs.
- **Requests and time:** one for the repository, one per 100 items of each list, one per pull request (reviews), one per Actions run (jobs), one per job (log) and one per Release file. Downloads stop after 8 minutes and the whole check after 10.
- **Limits:** up to 100 pages per list, `--runs` runs (default 50), `public_releases` Releases (default 20, at most 100), 100 MB per log or Release file and 1 GiB per invocation. What was not read is `not_verified`, never `ok`, and weighs in every profile. What a limit left out is counted by kind in one item (`actions-run` for runs not looked at, `actions-log` for logs), and a list cut at the page limit has its own item. A waiver with `id: github-content` and `scope: repository` accepts those two only. It does not accept what the time, the API rate limit or an error left out, a list that could not be read or was refused, a text that could not be searched, or a missing Gitleaks or private list. So a repository with more runs than `--runs` exits with `2` until you raise it or waive it.
- **Search in batches:** Gitleaks runs over the downloaded text in batches. A batch that fails (for example, one with too many matches) is reported as items not searched for secrets, and the other batches still count. The search for private terms runs before Gitleaks, for at most 3 minutes and at most half of the time left; what either search did not reach in time is `not_verified`.
- **Missing tool or list:** without Gitleaks, the secret search is `not_verified`. Without the private list, a public repository is `not_verified` on the publication side, and a private one gets a `manual_review` item.
- **Waivers:** `file:` takes the location shown in the finding, such as `issues/12#issuecomment-34`, and covers only that item.

| Rule | Severity | Objective |
|---|:---:|---|
| `github-content.secret` | 🔴 | A secret in an issue, pull request, comment, review, Release or Actions log. |
| `github-content.private-term` | 🟠 | A term of the private list in that content. |

#### `android-artifact`: published APK and AAB (no external tool; `apksigner` optional)

Reads what users actually install, not the source: the APK or AAB that was published. It runs with `repoguard artifact check FILE.apk|FILE.aab` (several files at once) and with `scan --github OWNER/REPO` or `artifact check --github OWNER/REPO` on an Android project, where it reads the APK and AAB assets of the latest GitHub Release. A plain offline `scan` never looks for artifacts, and never in `build/`: there it is `skipped` (`poc`, `standard`) or `not_verified` (`production`) with "no artifact evaluated".

- **What it reads:** the binary manifest (APK) or the protobuf manifest (AAB), the APK Signing Block (v2 and v3 schemes) and the v1 signature files under `META-INF/`, and the signing certificate. All parsing is done inside repo-guard, with caps on size, entries, depth and compression ratio; an artifact that cannot be read is a partial `not_verified`, never `ok`.
- **Signature:** the certificate is read and compared with the Android debug certificate (`CN=Android Debug`). The signature itself is verified with `apksigner verify` when the Android SDK build-tools are installed (`PATH`, `ANDROID_HOME` or `ANDROID_SDK_ROOT`; on Windows it runs `java -jar lib/apksigner.jar`, so it also needs Java). Without it, and always for an AAB, the report says "certificate read, signature not cryptographically verified" as a partial `not_verified`. `doctor` shows whether `apksigner` was found; repo-guard never downloads it.
- **GitHub Releases:** assets are downloaded to a temporary folder that is deleted at the end, up to 300 MiB per asset and 1 GiB per run, with the token sent only to `api.github.com` (the download redirect goes only to GitHub's own download hosts, without the token). In public scans it also reads the most recent Releases (`public_releases` in `.repoguard.yml`, default 20, at most 100) for `insecure-old-release`.
- **Staleness:** `outdated` compares the artifact's `versionCode` and `versionName` with the literals in the app module's `defaultConfig`. When either side is unknown it says so in the coverage instead of guessing.

| Rule | Severity | Objective |
|---|:---:|---|
| `android-artifact.debug-certificate` | 🔴 | A published artifact signed with the debug certificate. |
| `android-artifact.debuggable` | 🔴 | A published artifact that is debuggable. |
| `android-artifact.missing-v2-v3-signature` | 🟠 | An APK signed with scheme v1 only. |
| `android-artifact.insecure-old-release` | 🟠 🌐 | Old public releases that are still insecure and still downloadable. |
| `android-artifact.allow-backup` | 🟡 | A published APK or AAB with `allowBackup`. |
| `android-artifact.outdated` | 🔵 | A published artifact that differs from the current code. |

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
- **Design:** the rationale, principles and trade-offs are in [docs/design.md](docs/design.md) (in English)

---

## 📦 Download & Getting Started

### Install from a Release

Each [GitHub Release](https://github.com/dellanio/repo-guard/releases) ships a prebuilt binary for Windows x64 (`.zip`), Linux x64 and Linux ARM64 (`.tar.gz`), plus `SHA256SUMS`, a CycloneDX SBOM (`.cdx.json`) and a build provenance attestation. The archive holds a folder with the `repoguard` binary (`repoguard.exe` on Windows), `LICENSE` and `NOTICE`.

Windows x64 (PowerShell): download, check the SHA-256 against `SHA256SUMS` and unpack.

```powershell
# The latest version; adjust the target for your platform.
$v = (Invoke-RestMethod "https://api.github.com/repos/dellanio/repo-guard/releases/latest").tag_name.TrimStart("v")
$t = "x86_64-pc-windows-msvc"
$base = "https://github.com/dellanio/repo-guard/releases/download/v$v"
Invoke-WebRequest "$base/repoguard-$v-$t.zip" -OutFile "repoguard-$v-$t.zip"
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
# Compare with the matching line of SHA256SUMS
$expected = ((Select-String -Path SHA256SUMS -Pattern "repoguard-$v-$t.zip").Line -split "\s+")[0]
$actual = (Get-FileHash "repoguard-$v-$t.zip" -Algorithm SHA256).Hash
if ($expected -ne $actual) { throw "SHA-256 does not match" }
Expand-Archive "repoguard-$v-$t.zip" -DestinationPath .
.\repoguard-$v-$t\repoguard.exe --version
```

Linux x64 or ARM64 (bash): download, check and install.

```bash
# The latest version; adjust the target for your platform.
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

The URLs point to the release of the version in `$v` / `v`, and the file names carry that version. The commands above pick up the latest Release; to install another one, set `$v` / `v` to its number, such as `1.1.0` (see the [Releases page](https://github.com/dellanio/repo-guard/releases)).

Check where and how the file was built, with the [GitHub CLI](https://cli.github.com/) (the file name must match the one you downloaded):

```bash
gh attestation verify "repoguard-$v-$t.tar.gz" --repo dellanio/repo-guard
```

Then put the `repoguard` binary on your `PATH` and run `repoguard --version`.

### Build from source

Building needs stable Rust 1.95 or later.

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

Some connectors need external tools. Today they are Gitleaks (`secrets`), Opengrep (`sast`, and the code part of `secure-defaults`), Safe Anything (`patterns`), zizmor and actionlint (`actions`), and OSV-Scanner (`dependencies`, a single binary of about 59 MB). Install what is missing for your platform (`doctor --install` downloads all six):

```powershell
repoguard doctor --install
```

`doctor --install` downloads only the missing tools over HTTPS, checks the SHA-256 from the built-in manifest before opening the package, and installs nothing if the hash does not match. It needs no administrator rights. Opengrep is the big one: about 160 MB to download on Linux, and about 200 MB unpacked on Windows (from a 44 MB zip). It also fetches the OSV vulnerability databases that are missing (see below).

| Setting | Value |
|---|---|
| Tools folder on Windows | `%LOCALAPPDATA%\repoguard\tools` |
| Tools folder on Linux | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | Changes the tools folder. Absolute paths only: a relative path would resolve against the current folder, which may be the scanned repository. |
| Tool found on `PATH` | Ignored. Only the manifest copy counts; any other version counts as missing. |

If a tool is missing, `scan` warns on stderr and keeps going. The affected connectors come out as `not_verified`, never `ok`:

```
Missing 1 tool: gitleaks (secrets)
→ run: repoguard doctor --install
```

### Vulnerability database

`dependencies` reads a local copy of the OSV database: one zip per ecosystem (npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io and NuGet), about 312 MB in all. `doctor --install` fetches the zips that are missing and `repoguard doctor --update-db` refreshes all of them. `doctor` shows the age of the database. A scan warns when it is older than 7 days, and with `--profile production` the connector is `not_verified` when it is older than 30 days.

| Setting | Value |
|---|---|
| Database folder on Windows | `%LOCALAPPDATA%\repoguard\osv-db` |
| Database folder on Linux | `~/.local/share/repoguard/osv-db` |
| `REPOGUARD_OSV_DB_DIR` | Changes the database folder. Absolute paths only, for the same reason as `REPOGUARD_TOOLS_DIR`. |

An ecosystem that the repository uses and that has no database comes out as `not_verified`, with `repoguard doctor --update-db` as the fix, never as `ok`.

Before the connectors run, `scan` warns on stderr when the repository has a lockfile of an ecosystem with no database. It never downloads anything.

---

## ⌨️ Main Commands

```powershell
# Scan the current folder and print a text report
repoguard scan

# Evaluate it as a repository that is (or is about to become) public
repoguard scan --public

# JSON for tooling, Markdown for a CI step summary
repoguard scan --format json --out report.json
repoguard scan --format markdown

# Stricter profile, failing the build on medium findings or worse
repoguard scan --profile production --fail-on medium

# Show detected stacks and which connectors would run
repoguard detect

# Explain a rule: why it matters, how to fix it, how to verify, sources
repoguard explain secrets.secret-in-history

# Check the repository's settings on GitHub (needs GH_TOKEN, GITHUB_TOKEN or gh auth login)
repoguard github check OWNER/REPO
repoguard github check OWNER/REPO --public

# Search issues, pull requests, comments, reviews, Releases and Actions logs for secrets and private terms
repoguard github content OWNER/REPO
repoguard github content OWNER/REPO --runs 200

# Scan and validate GitHub in the same report (the only way scan goes online)
repoguard scan --public --github OWNER/REPO

# Check published Android artifacts, local or from the latest GitHub Release
repoguard artifact check app-release.apk app-release.aab
repoguard artifact check --github OWNER/REPO --public

# Create a .repoguard.yml with the profile, visibility and GitHub repository
repoguard init --profile standard --private

# Record a time-boxed exception (90 days at most)
repoguard waiver add --rule hygiene.missing-security-md --repository-scope --reason "Internal tool" --author "your-name" --expires-on 2027-03-01

# Exception for one vulnerable dependency (package and vulnerability are required)
repoguard waiver add --rule dependencies.cve --file package-lock.json --package example-package --vulnerability GHSA-xxxx-xxxx-xxxx --reason "No fixed version yet" --author "your-name" --expires-on 2027-03-01
# Exception for one host of a dependency source (--host is required)
repoguard waiver add --rule supply-chain.unknown-source --file package-lock.json --host npm.example.com --reason "Company mirror" --author "your-name" --expires-on 2027-03-01

# Show installed and missing tools, the denylist, and the effective profile and visibility
repoguard doctor

# Say what a scan would leave unverified, without running it or using the network
repoguard doctor --check

# Download or refresh the OSV vulnerability database (8 ecosystems, about 312 MB)
repoguard doctor --update-db
```

### `scan` options

| Option | Description |
|---|---|
| `[PATH]` | Repository to scan (default: `.`) |
| `--public` · `--private` | Visibility to evaluate against. Public-only rules (🌐) run with `--public`. |
| `--profile <poc\|standard\|production>` | Policy profile (default: `standard`, or the one in `.repoguard.yml`) |
| `--format <text\|json\|markdown>` | Report format (default: `text`) |
| `--out <file>` | Writes the full report to a file and prints only the summary |
| `--fail-on <critical\|high\|medium\|low\|never>` | Changes only the exit code threshold |
| `--github <OWNER/REPO>` | Also validates the repository's settings on GitHub (see the `github` connector above). Without it, `scan` stays offline |
| `--lang <en\|pt-BR\|es\|fr\|zh-CN>` | Language of the report and messages (global option, works on any command; default `en`). See [Report language](#report-language) |

### `doctor --check` options

`repoguard doctor [PATH] --check` shows, for each connector, whether it would run, would not run (and why) or does not apply, using the same rules as `scan`. It checks the tools and their execute permission, the OSV database of each ecosystem the repository uses, the denylist and the temporary folder. It does not run connectors or use the network. It takes `--profile`, `--public` · `--private` and `--format <text|json>`. It exits `0` if the coverage would be complete, `2` if it would be partial and `3` on a configuration error. What depends on the content of the files (unreadable or too large files, a tool failing) only shows up in `scan`. Without `--check`, `doctor` works as before.

### `github check` options

`repoguard github check [OWNER/REPO]` takes `--path <folder>` (where `.repoguard.yml` is read from, default `.`), `--public` · `--private`, `--profile`, `--format`, `--out` and `--fail-on`, as `scan` does. Its report has the same format, with the local coverage empty (`"history": "not_scanned"`).

### `github content` options

`repoguard github content [OWNER/REPO]` takes the options of `github check` plus `--runs <N>`: how many of the newest Actions runs have their logs read (default 50, from 0 to 1000).

### `artifact check` options

`repoguard artifact check [FILE...]` takes APK and AAB files and `--github <OWNER/REPO>` (at least one of the two), plus `--path <folder>` (where `.repoguard.yml` and the code used for `outdated` are read from, default `.`), `--public` · `--private`, `--profile`, `--format`, `--out` and `--fail-on`, as `scan` does. Its report has the same format, with only `android-artifact` and the local coverage empty (`"history": "artifact_only"`). When an artifact could not be read or was only partly verified (for example, without `apksigner`), the security summary is `not_verified`, never `safe`, and the exit code is at least `2` (`0` with `--fail-on never`).

### Profiles

| Profile | Blocks from | Required connectors |
|---|---|---|
| `poc` | 🔴 Critical | `secrets` and `forbidden-files` |
| `standard` *(default)* | 🟠 High | every connector that applies to the detected stacks |
| `production` | 🟡 Medium | all connectors |

### Exit codes

| Code | Meaning |
|:---:|---|
| `0` | `safe` (safe) or `safe_with_remarks` (safe with remarks) |
| `1` | `unsafe` (unsafe), `can_publish = no`, or an administrative error |
| `2` | `not_verified` (not verified), with no reason for `1` |
| `3` | Usage error or an internal repo-guard error |

`1` wins over `2`. A check turned off with `disabled:` or files hidden with `ignored:` also give `2`, unless a waiver covers them.

### Report formats

`text` is for people, `markdown` fits a pull request or a CI step summary, and `json` is for tooling. The JSON carries `"schema_version": 3`: `manual_review` (items to check by hand) is a list of objects with `validator`, `what`, `reason`, `file` and `line`, and `missing_tools` lists missing tools with `tool`, `version` and `connectors`. It also carries `"language"` and stable `code` fields (see [Report language](#report-language)). `coverage_status` (`complete` or `partial`) says whether a required check of the profile (or, in public scans, one that `can_publish` needs) was left undone; `coverage_gaps` lists each gap with `validator`, `code`, `required`, `how_to_resolve` and `accepted` (by a waiver); `missing_databases` lists the OSV ecosystems without a database; each validator has `partial` (it ran but left something unverified) and `findings_omitted` (findings cut from the list). Each finding also has `context` (from its path: `production`, `test`, `fixture`, `documentation`, `evidence`, `example`, `generated`, `third_party` or `infrastructure`; when in doubt, `production`), `confidence` (`high`, `medium` or `low`), `reason_code` (why its treatment changed, or `null`), `occurrences`, `blocking` (an active error of the profile that the context does not release; `--fail-on` does not change it) and `needs_review` (low confidence at `high` or `critical`). `patterns.code.sql-injection`, `patterns.code.xss-*` and `sast.weak-hash` in test or fixture code keep their level and stay listed with `blocking: false` and `reason_code: test_context`, and do not change the exit code.

All fields, the `outcome` and `exit_code` tables and error documents are in [docs/json-schema.md](docs/json-schema.md). An agent can decide from `outcome` alone.

### Report language

The report, the rule texts and the CLI messages come out in **English** by default. You can ask for Brazilian Portuguese (`pt-BR`), Spanish (`es`), French (`fr`) or Simplified Chinese (`zh-CN`). The first one that exists wins:

1. `--lang <code>`, a global option that works on any command;
2. the `REPOGUARD_LANG` environment variable (empty counts as not set);
3. `language:` in the repository's `.repoguard.yml`;
4. `en`.

```bash
repoguard scan . --lang es                 # 1. flag, on any command
REPOGUARD_LANG=fr repoguard scan .         # 2. environment variable
repoguard scan .                           # 3. "language: pt-BR" in ./.repoguard.yml
```

```yaml
# .repoguard.yml
profile: standard
visibility: public
language: pt-BR   # en (default), pt-BR, es, fr or zh-CN
```

Codes ignore case and accept `_` for `-` (`pt_br` works). An unknown value, in the flag, the variable or the file, is a usage error: exit code 3, with the accepted codes listed. repo-guard does not look at the operating system language. `doctor` and `explain` read `language:` from the repository's `.repoguard.yml` too, the same file `scan` uses.

The language changes only the text written for people. JSON keys, rule ids, enum values, the verdict, finding ids and exit codes are the same in every language. The JSON adds `"language"` right after `"schema_version"`, and each item that has a dynamic text carries a stable `code` (`not_verified[].code`, `manual_review[].code`, `coverage.excluded[].code`, `validators[].reason_code`, `findings[].evidence_code`, and `remarks`, a list of `{code, text}`), so tooling never has to match on translated words:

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

`--help` stays in English, and so does `how_to_verify` (it is a command to run). The translations were made with AI help and accept corrections by pull request: edit `src/i18n/<code>.yml` or `src/conectores/<id>/texts.<code>.yml` (see [Translating](docs/connectors.md#translating)). A text that is missing in a language comes out in English.

---

## 🔒 Security & Privacy Model

- **Read only:** repo-guard never runs code, scripts, hooks or build files from the scanned repository, and never calls the `git` binary (only Safe Anything does, and Opengrep may, both confined to the copy; see Limitations).
- **Offline scan:** `scan` makes no network connections. `doctor` is the only command that uses the network (`--install` and `--update-db`), and it only fetches the URLs in the built-in manifest and the OSV database zips from `osv-vulnerabilities.storage.googleapis.com`.
- **Verified downloads:** HTTPS only, a 200 MiB cap for tools, the SHA-256 checked before extraction, and an atomic install. The OSV database zips have no published checksum (see Limitations).
- **Isolated tools:** external tools run with a cleared environment, a 100-second time limit, 64 MiB output caps, and a working folder outside the scanned repository.
- **Redacted secrets:** the Gitleaks result that repo-guard reads never contains secret values. No report format shows absolute paths.
- **No telemetry:** nothing is sent anywhere. The private denylist stays on your machine (`%LOCALAPPDATA%\repoguard\owner-denylist.yml` on Windows, `~/.config/repoguard/owner-denylist.yml` on Linux, or `REPOGUARD_DENYLIST`).

---

## 🛠️ Building & Testing

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The tests that run the real tools (Gitleaks, Opengrep, Safe Anything, zizmor, actionlint and OSV-Scanner) only run with `REPOGUARD_TEST_TOOLS=1`, after `repoguard doctor --install` (which also fetches the OSV database). CI runs the same steps on Windows and Linux, then scans this repository with repo-guard itself and publishes the report in the run summary. See [CONTRIBUTING](CONTRIBUTING.md). Changes in each version are listed in the [CHANGELOG](CHANGELOG.md).

---

## ⚠️ Limitations

- Every connector runs today. `github` runs only with `github check` or `scan --github`, `github-content` only with `github content`, and `android-artifact` only with `artifact check` or `scan --github`.
- The Android source connectors are heuristic. `android-webview` does not see a guard written as an early return (`if (!BuildConfig.DEBUG) return`) or as the `else` of a negated test, so it reports those as unguarded; it finds the bridge class only in the same file or folder; HTML with no CSP at all is not a finding. `android-build` does not follow values through variables, `ext` blocks or convention plugins (they come out as `not_verified`), does not see a one-line setting such as `android.buildTypes.release.minifyEnabled = false`, and does not read `gradle.properties`. `android-manifest` reads the source manifests, not the merged one: manifests merged in from libraries are not seen, and a `release` manifest that overrides an attribute of `main` with `tools:replace` does not clear the finding on `main`. A receiver exempted because it listens only to system broadcasts still receives explicit intents from other apps, so its `onReceive` must check the action; the connector does not read the code to confirm that. `android-pipeline` reads GitHub Actions only, and does not follow reusable workflows or scripts.
- In application code, `secure-defaults` only sees TLS settings written in the code itself. A value read when the program runs (an environment variable, a configuration file) is not checked. This includes a key-exchange group list read from an environment variable.
- `secure-defaults` does not follow a relative `include` of a file that is not itself a candidate (for example `include snippets/tls.inc;` in nginx). An `include` of a file outside the repository is not followed either: it is listed under `coverage.excluded` (out of coverage) and does not change the verdict.
- `secrets` scans a flattened temporary copy of the scope, so Gitleaks' default folder exclusions (such as `node_modules/` and `vendor/`) do not apply. That can only add findings. Gitleaks also skips files by name and by their first bytes (`package-lock.json`, `*.svg`, `*.pdf`, `gradlew`, `*.gz` and others): text is handed to it under a neutral name or after a neutral first line, so it is searched; of a PDF or a compressed file that means its raw bytes, not what is compressed inside. Such content, and UTF-32 text, is also listed in the coverage as possibly not searched. Two things are not, and are listed in the coverage: `go.sum`, `go.work.sum` and `verification-metadata.xml`, whose checksums Gitleaks reports as secrets, and binary content (a NUL byte in its first 8 KiB), which Gitleaks may not search. Files over 5,000,000 bytes are skipped and listed in the coverage with the reason. Content larger than 100,000 bytes is handed to Gitleaks in parts that overlap by 16 KiB, so a secret is not lost between its read blocks; binary content (a NUL byte in its first 8 KiB) goes whole, and a secret that sits between two blocks of it can be missed. So can a secret longer than 16 KiB (encoded or not) that falls between two parts; a private key is kept whole when it starts at most 64 KiB before the cut and fits in one part. When a cut falls in the middle of a line, the whole content is also handed over once, so splitting does not lose what Gitleaks finds in the unsplit content.
- Content built to make Gitleaks use more than 3 GB of memory is reported as not searched.
- Detected stacks without their own connector come out as a partial evaluation.
- `github` talks only to `api.github.com` (GitHub Enterprise Server is not supported) and does not follow redirects, so a renamed repository needs its new name. A 404 from the Dependabot alerts and Immutable Releases endpoints counts as "off" only when the token has admin rights on the repository; otherwise it is `not_verified` or a `manual_review` item. Runners shared by an organization are not listed by the repository endpoint and go to `manual_review`. Lists are read up to 10 pages and 20 tag rulesets. Organization webhooks and organization secrets are not read. CodeQL's analysis of workflow files is not counted as a language. Without default setup, a repository with no pushes needs a scheduled analysis to stay within 90 days, and an archived repository is not exempt. Pending invitations are not counted as collaborators, and for code scanning an analysis from any tool counts, whatever it covers. `github check` does not scan the content of issues, comments or Actions logs: that is `github content`.
- `github content` does not read Discussions, the wiki, Projects, workflow artifacts, job summaries and annotations, edit history, deleted items, labels, milestones, run titles, job names, branch names, the inside of compressed files or images, and without a token it is limited to 60 requests an hour and reads no logs. Text is handed to Gitleaks in parts, cut as in `secrets`: a secret longer than 16 KiB (encoded or not) that falls between two parts can be missed; a private key is kept whole when it starts at most 64 KiB before the cut and fits in one part. When a cut falls in the middle of a line, the whole content is also handed over once, so splitting does not lose what Gitleaks finds in the unsplit content; only for content up to 5,000,000 bytes, because Gitleaks skips larger files. A text packed with secrets can use up the search time; the rest is then reported as not searched. A secret or private term glued to a broken terminal escape sequence may lose its first letter and be missed.
- `android-artifact` reads `.apk` and `.aab` only (not `.apks`, `.xapk` or the v4 signature file), does not run MobSF, and has no rule for exported components yet. An AAB's signature is never verified cryptographically. When the manifest gives `debuggable` or `allowBackup` as a resource reference, the value is not resolved and the item is a partial `not_verified`; an absent `allowBackup` counts as on, as the platform does.
- Content that exists only in history (large binaries, cloud client config) is not evaluated yet and shows up in `manual_review`.
- `sast`, `patterns`, `actions` and the code part of `secure-defaults` look only at the working tree (tracked files, and untracked files that Git does not ignore), not at history. `secrets`, `forbidden-files`, `personal-data`, `authors`, `ai-traces` and `metadata` do look at history.
- `metadata` does not read everything that can carry metadata:
  - Files over 5 MiB (PNG, JPEG, WebP, PDF), 100 MiB (video, audio, HEIC, AVIF, documents) or 32 MiB (notebooks) are not verified, and neither are Git LFS pointers without their content.
  - GoPro and `camm` telemetry tracks and Canon maker boxes are reported as not verified. Other timed metadata tracks (some iPhone videos) are not read and not reported. A video appended after the end of a JPEG (motion photo) is not read.
  - Old binary Office files (`.doc`, `.xls`, `.ppt`), `.xlsb`, documents embedded in documents, SVG, GIF and TIFF are not read.
  - In notebooks, `metadata.widgets` and `data:` URIs in Markdown or HTML are not read. A notebook older than nbformat 4 is not verified.
  - In a PDF, a value stored as a separate object is followed up to 16 times; one that cannot be followed leaves the file not verified.
  - In documents and notebooks, the author names that programs write by themselves are ignored: `python-docx`, `openpyxl`, `Apache POI`, `Microsoft Office User` and `Unknown Author`.
  - `personal-data`, `ai-traces` and `hidden-text` still do not read files over 5 MiB, so such a file keeps the scan `not_verified` even when `metadata` read it.
  - `metadata` stops after 100 seconds, keeps what it found and reports the rest as not verified.
- `hidden-text` reads the working tree, staged content and commit and annotated tag messages only: it does not read the files of past commits or Git Notes, so a character removed in a later commit is not reported. A binary file (a NUL byte in its first 8 KB, or anywhere in a file that is not valid UTF-8; UTF-16 with a byte order mark is read) is not checked, and files over 5 MiB are reported as not verified. Short runs of variation selectors (up to 7) and joiners outside Latin letters are not reported, so data can still be hidden that way.
- `supply-chain` reads the working tree only, not history. Lockfiles with no reader here (`yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `go.mod`, `pom.xml`, `gradle.lockfile`, `Gemfile.lock`, `packages.lock.json`, `conan.lock`, `pubspec.lock`, `mix.lock` and `package-lock.json` v1) are reported as not verified. Version catalogs, the scripts that `apply from` downloads (only their address is checked) and `gradle/verification-metadata.xml` are not read, and a repository declared through a plugin or a helper function is not seen. pnpm 9 does not record in the lockfile which packages run scripts, so that goes to `manual_review`; pnpm also leaves the registry address out of registry packages, so a mirror shows up only when a tarball address is written. `.npmrc`, `pip.conf`, environment variables and `.cargo/config.toml`, which can redirect a registry, are not read.
- `ai-traces` reports a JSON transcript only in data files (`.json`, `.jsonl`, `.log`, `.txt`, `.md` and files with no extension) that hold both sides of a conversation, so code that calls an AI API is not flagged. `privacy` recognizes a README section by its heading only, not by what it says.
- The files that configure the tools never reach them: `.gitignore`, `.semgrepignore`, `.safe-anything-ignore`, `osv-scanner.toml`, `zizmor.yml`/`zizmor.yaml` and `actionlint.yml`/`actionlint.yaml`, in any folder. A workflow under `.github/workflows/` is the exception: it is never withheld, even when it is named `zizmor.yml` or `actionlint.yml`, because zizmor and actionlint run with their own configuration switched off and still audit it. Each withheld file is listed in the coverage (`coverage.tool_config_withheld`), so a repository cannot hide findings by shipping one of them.
- Opengrep runs with its default ignore list turned off, so `tests/`, `vendor/` and similar folders are scanned. Opengrep always skips `*.min.js` files; they are listed in the coverage (`coverage.tool_skipped`).
- Safe Anything has no option to switch off its inline suppression comment, so a finding silenced that way is not reported. `loose-suppressions` points those comments out.
- Safe Anything runs `git ls-files` itself, with the `git` found on your `PATH`. repo-guard confines it to the copy of the working tree, so it never sees another repository or the system Git configuration. Opengrep runs with the same confinement, in case it calls `git`. The files Safe Anything skips are listed in the coverage. Skipped folders (such as dependency folders) and files skipped by extension (images, fonts, audio and video, archives, executables and libraries, `.map`, `.jsonl`, `.log`) are grouped with a count. The files that could hide code (`*.min.js`, files over the size limit and files with a NUL byte in their first 8 KB) are listed one by one. Empty files are not listed.
- zizmor runs offline only, so its online audits are left out.
- Opengrep and zizmor publish no checksums file: their integrity comes from the pinned SHA-256 digest that GitHub shows for each release asset. Cosign signatures are not verified.
- The code part of `secure-defaults` needs Opengrep. Without it, the configuration checks still run and the report says the code part was not verified.
- On Windows, each tool runs in a Job Object that ends its whole process tree. A grandchild process that the tool starts in the microseconds before it is assigned to the Job can escape it.
- On Unix, each tool runs in its own process group, so Ctrl+C on repo-guard does not reach the tool's processes: they keep running until they finish on their own.
- The OSV server publishes no signature or checksum for its database zips. `doctor` only checks that each zip opens and that every entry passes its CRC32, so it catches a damaged download, not tampering.
- Only the lockfiles of the 8 ecosystems in the database are scanned. Lockfiles of other ecosystems (Conan, Pub, Hex and others) are listed in the coverage as not scanned.
- A manifest with no lockfile in its folder or in a folder above it (`package.json`, `pyproject.toml`, `Cargo.toml`, `Gemfile`, `composer.json`, `build.gradle`, `*.csproj`, `*.fsproj`, `*.vbproj`, or only `gradle/libs.versions.toml`) is reported as `not_verified` with an instruction. It is never `ok`, and never a guess based on the lowest version of a range. A `build.gradle` or `build.gradle.kts` that declares only plugins (no `dependencies` block outside `buildscript { }` and `subprojects { }`) counts as locked by a `buildscript-gradle.lockfile` in the same folder.
- A requirements file is scanned only if every requirement is pinned with `==`. With `-r` or `-c` includes, it counts as pinned only if every included file in the repository is pinned too (include chains are capped at depth 32 and 1000 files). Otherwise the file is not sent to OSV-Scanner and is reported as not verified. OSV-Scanner reads a requirements file only when `requirements` and `.txt` in its name are in lowercase, so a file such as `Requirements.txt` is not sent either and is reported as not verified.
- A lockfile that repo-guard cannot hand to OSV-Scanner (over 5,000,000 bytes, a symbolic link, unreadable, or with a name that is not portable) and a lockfile that OSV-Scanner receives but does not read come out as not verified, never as `ok`. A lockfile that OSV-Scanner reads and finds no packages in is listed in the coverage. When OSV-Scanner exits with code 1 and writes an error line that repo-guard does not recognize, the connector is also partly not verified.
- From `pom.xml`, only direct dependencies with a literal version are read, and the file is listed in the coverage.
- Gradle lockfiles in `gradle/dependency-locks/` are not read by OSV-Scanner: the module is reported as "format unsupported". `gradle.lockfile` and `buildscript-gradle.lockfile` are sent.
- OSV-Scanner also reports informational advisories, such as RustSec "unmaintained" notices, as `dependencies.cve`, at level low when they carry no score. The scan of this repository shows one (chrono 0.4.45, RUSTSEC-2026-0543). A malicious package (any `MAL-*` advisory) comes out as critical.
- The project license is recognized by comparing the license file with 21 SPDX texts embedded in the binary (word-bigram Dice coefficient of at least 0.90), or when the file holds only `SPDX-License-Identifier` lines whose ids are all on the SPDX license list (embedded, 740 ids) or are `LicenseRef-*` ids; any other id gives `licenses.non-spdx`. A valid SPDX id outside those 21, or a `LicenseRef-*` id, is recognized but treated as not permissive. An expression nested more than 64 parentheses deep is not recognized. The texts and the id list come from `spdx/license-list-data` v3.29.0.
- Dependency licenses are read from `package-lock.json` and `npm-shrinkwrap.json` (lockfileVersion 2 or 3; the shrinkwrap wins in its folder), from `composer.lock` and, for Gradle, Maven and Cargo, as described in the next item. Every other ecosystem, including pinned requirements, and every dependency manifest with no lockfile of its manager in its folder or above (for example `package.json` without `package-lock.json`, or `Cargo.toml` without `Cargo.lock`) add up to one "dependency licenses unavailable" not-verified item, in public scans only. The check runs only when the project license is recognized and permissive. Development dependencies are left out, and LGPL is not flagged. Common non-SPDX spellings of the GPL (`GPLv2`, `GPLv3`, `GPL-2`, `GPL-3`, `GPL2`, `GPL3` and `AGPLv3`, also with `+` or `-or-later`) count as strong copyleft. "GPLv3 or later" written in words counts as `GPLv3+`. A dependency license that is missing, nested more than 64 parentheses deep, or that depends on a word that is not an SPDX id (for example "GPLv3 or any later version") is not parsed, and its lockfile is reported as not verified.
- Dependency licenses of Gradle, Maven and Cargo projects are read from the package managers' local caches, offline, without running anything: Gradle from `gradle.lockfile` and `gradle/dependency-locks/*.lockfile` (per-configuration locks; only production configurations count, that is, names that contain `classpath` and not `test`; the build classpath `buildscript-gradle.lockfile` counts as read, with no packages), Maven from `pom.xml` (direct dependencies only; the `test`, `provided` and `system` scopes are left out, and a `licenses.pom_direct_only` not-verified item says the transitive ones were not checked) and Cargo from `Cargo.lock` (without dev and build dependencies). The POM or `Cargo.toml` of each package is looked up in `GRADLE_USER_HOME` (default `~/.gradle`), `REPOGUARD_MAVEN_REPO` (default `~/.m2/repository`) and `CARGO_HOME` (default `~/.cargo`); a Java coordinate is searched in both the Gradle and the Maven cache. The result therefore depends on what is cached on the machine that runs the scan: packages missing from the cache add one `licenses.dependency_not_in_cache` not-verified item per lockfile, with the hint to build the project on that machine first (`gradle build`, `mvn dependency:resolve` or `cargo fetch`). A POM license name that does not map to an SPDX id counts as unread, never as compatible.
- The CC-BY-SA attribution check and the third-party asset check are heuristic. The CC-BY-SA scan lists in the coverage the text files over 1 MiB and the files it cannot read.
- Translations other than English were made with AI help and may have mistakes; a missing text comes out in English (see [Report language](#report-language)).

---

## 🤝 Adding a Check

Every connector is a folder with a `conector.yml` (rules, severity, explanations and sources) and, when it has native code, a `mod.rs`. Start from `src/conectores/_template/` and follow the [connector guide](docs/connectors.md).

---

## 📄 License

This project is licensed under the **Apache License 2.0** (provisional). See the [LICENSE](LICENSE) file for details. The [NOTICE](NOTICE) file credits the SPDX License List texts embedded in the binary (`spdx/license-list-data` v3.29.0); that repository states no explicit license, so the credit is a courtesy.
