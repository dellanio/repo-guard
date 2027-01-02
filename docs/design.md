# repo-guard: design

This document describes how repo-guard is designed and why. It covers the 1.x behavior as implemented. For
usage, see the [README](../README.md); for adding a check, see the [connector guide](connectors.md).

## 1. Purpose and problem

Repositories leak in ways that a look at the latest commit does not reveal. Real failures of this kind are
common:

- a debug APK published in a Release;
- a Gradle project with no lockfile that passes dependency scanners "clean" because nothing was read;
- a scanner warning silenced by an inline comment, with no record of who decided it;
- a token stored without encryption in an Android app;
- a credential deleted in the latest commit but still present in history or in Git Notes;
- AI agent folders, transcripts and session traces committed next to the code;
- personal data and infrastructure details (paths, private addresses, e-mails) that become public the day the
  repository is opened.

Each of these needs a different tool, a different configuration and a different way of reading the result.
repo-guard is a single command-line binary that runs a set of checks against a repository and reports whether
it can be published. Its caller (a person, a script or an agent) receives a report of findings, each with
evidence, a fix and a way to confirm the fix.

The report answers four questions:

1. Is the application safe, according to the chosen profile?
2. Is the GitHub repository configured as it should be?
3. Is the repository free of AI agent traces and AI conversations?
4. When the project is or will be public: can it be opened without leaking anything (personal data,
   infrastructure, history, old Releases, license)?

## 2. Goals, non-goals and anti-goals

### Goals

- One command that detects the stack, runs the checks that apply and prints a report with a verdict, findings
  with evidence, how to fix them and how to prove the fix.
- A trustworthy report: what did not run is shown as `not_verified`, never as approved.
- Everything local and private. Code and dependency lists do not leave the machine.
- A light binary for Windows x64, Linux x64 and Linux ARM64.
- Machine-readable output with a stable, versioned schema and exit codes suited to CI.
- Checks that can be added by pull request, one folder each, without changing the core.

### Non-goals

- Blocking CI, merges or pushes. repo-guard is an evaluator, not a gate. What to do with the report is the
  caller's decision; whoever wants to block uses the exit code on their side.
- Changing GitHub settings. repo-guard only reads them.
- Running anything from the scanned repository.
- Active scanning of running applications (DAST) and attack agents.
- A graphical interface, a server, a database or telemetry.
- Third-party services (hosted scanners or analysis clouds).

### Anti-goals

These are outcomes that would make the product fail even if it "works":

- A clean report when a check did not run, ran only partially, or had nothing to evaluate.
- Noise to the point that people and agents learn to ignore the report.
- Anything from the project (code, secrets, package lists) sent out without being asked.
- The report itself leaking the data it found. Evidence is always masked.
- A finding that disappears without a record of who accepted it, why, and until when.

### No numeric score

repo-guard deliberately has no numeric security score. A number invites trading findings against each other
and hides the fact that one critical finding or one unchecked area outweighs any amount of passing checks. The
output is a verdict, a list of findings with levels, and an explicit list of what was not verified.

## 3. Principles

1. **Fail closed.** Nothing unverified ends `ok`. A missing tool, a crash, a timeout, unreadable output,
   unexpected exit code, shallow clone or zero items scanned all become `not_verified`, with a reason and a
   fix. A connector with zero findings and zero scanned items is `not_verified`, not `ok`.
2. **Never execute the target.** No build scripts, wrapper scripts, package managers, hooks or executable
   configuration from the scanned repository run. Everything is file and Git reading. Symbolic links that
   point outside the repository are not followed.
3. **Git through a library.** The history is read in-process with the `gix` library. The `git` binary is
   never called by repo-guard. (Two bundled tools may call it themselves; they are confined to a copy of the
   working tree, see section 11.)
4. **Nothing leaves the machine by default.** `scan` is offline. The only network use is on explicit commands:
   `github check` (and `scan --github`), `github content`, `artifact check --github`, and `doctor --install` / `--update-db`.
5. **The target cannot weaken the scan.** Files that configure scanners (`.gitleaks.toml`, `.gitleaksignore`,
   `.semgrepignore`, `.safe-anything-ignore`, `osv-scanner.toml`, `zizmor.yml`, `actionlint.yml`) are never
   handed to the tools, and each withheld file is listed in the coverage. Inline suppression is turned off
   where the tool allows it, and a leftover suppression comment is itself a finding. The only sanctioned
   exception mechanism is the waiver (section 8). `disabled:` and `ignored:` in `.repoguard.yml` are not an
   exception: what they take out of the scan is `not_verified` until a waiver accepts it.
6. **Evidence is masked.** The report shows the file, line and kind of a finding, never the secret, the
   personal value or the conversation. The scanner never writes a secret value into the result repo-guard reads. The
   mask applies identically in text, JSON and Markdown, so pasting a report into a pull request leaks nothing.
7. **One owner per rule.** Every rule belongs to exactly one connector, and only that connector emits it. The
   same problem never becomes two findings. A finding emitted outside its owner is an internal error and turns
   that connector into `not_verified`.
8. **Pinned and verified tooling.** External tools are fetched by pinned version and checked against a SHA-256
   before the package is opened.

## 4. Architecture and data flow

```
repoguard scan [PATH] [--github OWNER/REPO] [--public|--private] [--profile ...]

  CLI
   |
   v
  1. scope + index        tracked files, untracked files not ignored, staged content that
   |                      differs from the disk, full history (all refs,
   |                      annotated tags, refs/notes/*); shallow clone detected
   v
  2. stack detection      file markers -> list of stacks
   v
  3. plan                 connectors that apply (universal + per stack), tools they need;
   |                      missing tools reported up front on stderr
   v
  4. connectors           own checks (Rust) and external tools (isolated, offline, time-limited)
   |                      -> raw findings + coverage
   v
  5. validator (core)     owner check, coverage rule, external-value rule, masking
   v
  6. policy               profile, visibility, waivers -> final states, verdict, exit code
   v
  7. report               text | json | markdown
```

**Scope.** The scan covers the tracked files, the untracked files that `.gitignore` does not ignore (because
`git add .` would send them), and the history: all refs, annotated tags and Git Notes. Ignored files are not
read, which is what keeps a properly ignored local agent folder from generating noise. The coverage in the
report states how many files of each group, how many commits, refs and notes were read, and what was left out
and why. Without a `.git` directory only the folder group exists and every history check is `not_verified`.
A shallow clone makes every history check `not_verified` with the fix "fetch the full history".

`.repoguard.yml` can list connectors in `disabled:` and globs in `ignored:`. A disabled connector that would
apply does not run, and it comes out as `not_verified` as a whole, with the fix "remove it from `disabled:` or
register a waiver". Each `ignored:` glob that hid at least one path comes out as one `not_verified` item of the
`scope` check, with the glob and how many paths it hid; a glob that hid nothing produces no item. Security
files and agent-trace files stay evaluated even if a glob matches them. Both are `not_verified` in every
profile, so neither can end in `safe` without a waiver (section 8). Publication checks never change
the exit code of a private repository, so turning one off there does not either.

**Connectors** produce findings and a coverage record. External tools run on a temporary copy of the scope
that contains only what the tool should see, with a cleared environment, no network, a time limit and capped
output, from an empty working folder outside the scanned repository. Tool arguments are paths and fixed flags;
no command is ever assembled from repository content.

**Validator (core).** After the connectors, the core enforces the cross-cutting rules: a connector with zero
findings and zero items scanned is `not_verified`; empty output, unreadable JSON, an unexpected exit code or a
timeout is `not_verified`; a finding outside its owner is an internal error; a value that comes from outside
the repository (an environment variable, an include outside the root, a secret manager) is never `ok` and goes
to `manual_review`.

**Report.** The JSON output carries `"schema_version": 3` and a `"language"` field; every field is described in
[json-schema.md](json-schema.md). Keys, rule ids, enum
values, verdicts and exit codes are identical in every language. The report text, rule texts and CLI messages
exist in five languages: English (default), Brazilian Portuguese (`pt-BR`), Spanish (`es`), French (`fr`) and
Simplified Chinese (`zh-CN`). Dynamic texts carry a stable `code` so tooling never matches translated words.
The language comes from `--lang`, then `REPOGUARD_LANG`, then `language:` in `.repoguard.yml`, then English;
a missing translation falls back to English.

The JSON holds the verdict, profile, visibility and stacks; a summary per category; the coverage; the list of
validators with status and duration; the findings; the active waivers and allowed agent files; the missing
tools; the GitHub section or the "not validated" note; the `not_verified` list; and `manual_review`, the items
that need human eyes (for example, the content of screenshots or a console-side key restriction).

## 5. Connector model

Each check is a **connector**: a folder `src/conectores/<id>/`. Connectors are compiled into the binary; there
are no separately installed plugins, because unreviewed third-party code running with access to a repository is
exactly the supply-chain risk repo-guard exists to flag.

```
src/conectores/<id>/
  conector.yml        declaration: id, category, stack, tools, rules and their texts
  mod.rs              implementation (flavor "rust"); absent in the declarative flavor
  texts.<lang>.yml    translations of the rule texts (optional per language)
  fixtures/           failing and clean cases used by the tests
```

- **Declaration.** `conector.yml` states the id, the category (`security`, `publication`, `administrative`),
  the stack it applies to (`universal`, `android`, and so on), whether it is `public_only`, its status
  (`active` or `planned`), its flavor, the external tools it uses (names from the tool manifest) and its rules.
  Each rule has an id prefixed with the connector id, a severity (or `from the source`), whether it is
  public-only, a title, why it matters, how to fix it, how to verify it and primary sources. `build.rs` reads
  every declaration and generates the rule catalog and the list of expected validators. An invalid declaration
  breaks the build, never the scan. An unknown field is an error.
- **Flavor `rust`.** `mod.rs` implements the validator trait: applicability by file markers, execution with a
  timeout, findings and an honest coverage record. A test guarantees every `rust` folder is registered.
- **Flavor `declarative`.** No code. The declaration names the manifest tool to run, the arguments (only the
  placeholders for the working folder, the output file and the configuration, never repository text), the
  output format and the mapping of levels and rules. The `sast` connector is declarative.
- **Planned connectors.** A connector with status `planned` appears as `not_verified` ("not available yet"),
  so nothing disappears silently.
- **Applicability.** A connector either applies to the detected stacks and visibility, or is `skipped` with a
  reason. Turning a connector off in `disabled:` is not a reason to skip it: see section 4. Detected stacks that have no stack-specific connector are listed as "partial evaluation": they are
  still covered by the universal connectors, so the verdict does not change, but the report says so.
- **Acceptance criteria for a contributed connector:** failing and clean fixtures, primary sources on security
  rules, honest coverage, no network access and no execution of the target.

The connectors implemented in 1.x are listed below.

| Group | Connectors |
|---|---|
| Universal, security | `secrets`, `forbidden-files`, `patterns`, `dependencies`, `sast`, `secure-defaults`, `actions`, `loose-suppressions`, `hidden-text`, `supply-chain` |
| Universal, publication | `personal-data`, `metadata`, `authors`, `licenses`, `privacy` |
| Universal, administrative | `ai-traces`, `hygiene`, `waivers` |
| Android | `android-manifest`, `android-build`, `android-webview`, `android-pipeline`, `android-artifact` |
| GitHub | `github` (repository settings through the REST API), `github-content` (what is published outside Git) |

Several connectors are written in Rust with no external tool: `forbidden-files`, `personal-data`, `metadata`,
`authors`, `licenses`, `privacy`, `ai-traces`, `hidden-text`, `supply-chain`, `hygiene`, `loose-suppressions`,
`secure-defaults` (configuration part), `actions` (own rules), and all Android source connectors. The Android
artifact reader parses APK and AAB files (binary manifest, protobuf manifest, signing block, signing
certificate) inside repo-guard, with caps on size, entries, depth and compression ratio, and without Java.

## 6. Verdicts, statuses, profiles and exit codes

### Category, level and kind

- The **category** says what a rule is about: `security` (a flaw that allows attack or abuse), `publication`
  (privacy, infrastructure or legal exposure if the repository is public) or `administrative` (AI traces,
  hygiene, repository good practice).
- The **level** says how severe a finding is: `critical`, `high`, `medium`, `low`, `info`. It is fixed per rule
  in the catalog. Scanner findings are converted by a fixed table (for example, Gitleaks findings are critical;
  OSV findings follow the CVSS score of the vulnerability group; a malicious-package advisory is critical).
- The **kind** (`error` or `warning`) says whether a finding counts in a given report. It is computed from the
  level, the profile and the visibility. In a private repository, `publication` findings are always warnings.
  Rules marked public-only use a `medium` threshold for `can_publish` regardless of category.

### Finding states

| State | Meaning |
|---|---|
| `ok` | The connector ran, covered what it should and found nothing. |
| finding (`error`, `warning`, `info`) | A finding, by kind. |
| `not_verified` | Could not be verified, in whole or in part, with a reason and a fix. |
| `skipped` | Does not apply to the detected stacks or the visibility, with a reason. A connector turned off in `disabled:` is `not_verified`, not `skipped`. |
| `accepted` | Covered by a valid waiver; still visible. |
| `allowed` | An agent instruction file declared as allowed in a private repository; still visible. |
| `manual_review` | Something repo-guard cannot see and a person must check. |

### Summary and verdict

The top of the report has one line per category.

- **Security verdict:** `unsafe` when an `error` exists; `not_verified` when there is no error but a required
  security connector for the profile was `not_verified`, wholly or partly; `safe_with_remarks` with only
  warnings or accepted items; `safe` otherwise. `safe` always carries the sentence that it is according to the
  chosen profile and the listed connectors, and is not a guarantee of security.
- **Publication, `can_publish`** (only for public scans): `no` when an active finding of level `medium` or
  above exists in `publication` or `administrative`, a public-only rule of `medium` or above fired, or any
  critical security finding exists; `not_verified` when none of those but something required for publication
  could not be verified (for example, no private denylist, or a shallow clone); `yes` otherwise.
- **Administrative:** `ok`, "N errors, M warnings", or `not_verified`.

### Agent files in private repositories

In a repository declared private (`--private`, `.repoguard.yml` or the GitHub API),
`forbidden-files.agent-trace` is a warning in every profile and does not change the exit code. When visibility
was not provided, private is only assumed and the finding keeps its usual type. The content of those files is
still read by `secrets`, `personal-data` and `ai-traces`.

### Profiles

| Profile | Required connectors | Findings become errors from | A required connector that is `not_verified` |
|---|---|---|---|
| `poc` | `secrets`, `forbidden-files` | `critical` | warning (the report says it is not for production) |
| `standard` (default) | every connector that applies to the detected stacks | `high` | makes the verdict `not_verified` |
| `production` | all connectors, including artifacts and GitHub when given | `medium` | makes the verdict `not_verified` |

The profile comes from `--profile` or `.repoguard.yml`. Using a profile weaker than the configured one requires
an explicit flag, and the report records the downgrade. With `production`, the vulnerability database must be
at most 30 days old, and a scan with no artifact to evaluate is `not_verified` for the artifact connector.

### Visibility

Visibility is a separate axis from the profile. It comes, in order, from `--public` / `--private`, from
`visibility:` in `.repoguard.yml`, from the visibility GitHub reports (when GitHub is queried), and finally
defaults to private with a remark that it was assumed. Public mode turns on the public-only rules, makes the
private denylist mandatory (without it, `personal-data` and `authors` are `not_verified`) and adds
`can_publish`. It applies in every profile, because even a public proof of concept must not leak.

When a repository that GitHub still reports as private is scanned with `--public`, repo-guard checks for issues,
closed pull requests, comments and old Actions runs. Making a repository public exposes all of these, and they
live outside Git. The recommendation is to publish the sanitized tree and history into a fresh repository when
agents have operated in the old one.

### Exit codes

| Code | Meaning |
|:---:|---|
| `0` | `safe` or `safe_with_remarks`, no administrative error and, in public scans, `can_publish = yes` |
| `1` | `unsafe`, `can_publish = no`, or an administrative error |
| `2` | `not_verified`, with no reason for `1` |
| `3` | Usage error or an internal repo-guard error |

`1` wins over `2`. `--fail-on critical|high|medium|low|never` changes only the exit code threshold; the report
itself is unchanged. The code informs the caller and never blocks anything by itself.

### Context

Each finding has a context taken from its path alone, by whole folder name and file suffix; when in doubt it is
`production`, and the file under evaluation cannot declare its own. Only a closed list of rules behaves
differently: `patterns.code.sql-injection`, `patterns.code.xss-*` and `sast.weak-hash` in `test` or `fixture`
keep their level and type and stay listed, but are not `blocking`: they do not make the security summary
`unsafe`, do not change `can_publish` or the exit code (also with `--fail-on`), and the report says why.
Secrets, dependencies and personal data are never on the list.

### Constant proof

The SQL injection and XSS rules of `patterns` look only at text. For JavaScript and TypeScript files with such
a finding, repo-guard runs Opengrep with an internal rule that marks two shapes: a template whose every
interpolation is a literal or `name ? 'literal' : 'literal'`, passed to a database method, and a statement
that assigns a fixed literal to `innerHTML`. Variables are not followed, `const` included: a destructuring that
shadows the name would pass as constant. Each marked span is erased (by byte offset, keeping line breaks) in a
temporary copy and Safe Anything scans it again. Only the finding (file, line, rule) that disappeared becomes
`info` with low confidence, because the tool reports one finding per rule and line. No finding is added, the
repository is not changed, and without Opengrep, or on any error, timeout or incomplete second scan, every
finding stays as it was.

### Coverage

Apart from the verdict, the report says whether the scan was complete. `coverage_status` is `partial` when a
check required by the profile was `not_verified`, wholly or partly, and no valid waiver accepts it. In public
scans, a check that `can_publish` depends on is required too, even if the profile does not require it, so a
`not_verified` summary always comes with `partial`. The same holds when `github check`, `github content` or
`artifact check` force exit code `2` because nothing was validated or evaluated: `coverage_gaps` carries an item
for it, also with `--fail-on never`. When partial, the summary starts with a coverage line, so an `unsafe` verdict does not hide that
something was not checked.

`doctor [PATH] --check` answers the same question before a scan, with the same applicability and requirement
rules: each connector only confirms what it needs (tool and execute permission, OSV database, denylist,
history, temporary folder). It runs no connector and uses no network, so it cannot foresee gaps that depend on
file content or on a tool failing. It exits `0` for complete coverage, `2` for partial and `3` for a usage or
configuration error.

## 7. What the connectors check

Only the principles and contracts that shape the design are summarized here; the README holds the per-rule
catalog and `repoguard explain <rule>` prints the full text of any rule, with its primary sources.

- **Secrets** are searched in the tree, the history and the Git Notes, with Gitleaks run on a
  copy, without any configuration from the target, and with a report that holds only rule, file, line and
  column. What bounds its memory is a limit on the process (3 GB; Linux and Windows): over it, the search
  fails and is not verified. On Linux it needs a readable `/proc`, and a child that opens its own session
  escapes the measurement. Large copies go in several runs, which keeps ordinary content far below the limit.
  A `generic-api-key` finding whose line only assigns an environment variable reference (`env.X`, `c.env.X` or
  `Bun.env.X` in JavaScript and TypeScript) is `info`; the line is re-read from the temporary copy and discarded.
  A finding that exists only in the history says whether its file is still in the tree and asks for human review;
  its level and what it blocks do not change.
- **Forbidden files** covers signing keys, environment files, build artifacts, large binaries, cloud client
  configuration (public scans) and the traces of AI agents (instruction files, session folders, transcripts,
  MCP configuration), in the tree or anywhere in history. A local agent folder that is ignored, outside the
  history and outside `git ls-files` is not a finding; if it exists and is not ignored, `hygiene` reports it
  before `git add .` sends it. A private repository may declare specific agent instruction files as intended
  through `allowed_agents` (exact paths, no wildcards, no expiry, always shown at the top). The list is ignored
  in public scans, where each such file needs a waiver. Session folders, transcripts and MCP configuration can
  never be allowed.
- **AI traces** reads files, patch history, commit and tag messages and Git Notes for session transcripts,
  pasted prompt envelopes, multi-turn dialogues, public conversation links and typical chat phrases. In public
  scans it also flags agent trailers in commits and internal conversation notes. Evidence is the minimal masked
  marker, never the conversation.
- **Personal data** combines heuristics (tax ids, phone numbers, payment keys, private and Tailscale IPs,
  absolute machine paths, including in source maps and binary strings) with the private denylist.
- **Metadata** reads the metadata of images, videos and audio, PDF, Office and OpenDocument files and Jupyter
  notebooks (including the images inside documents and notebooks), never pixels, sound or document text; public
  scans add a reminder to look at screenshots under `docs/` and in the README.
- **Authors** flags commit, committer and tagger e-mails that are not in `allowed_git_emails`.
- **Licenses** recognizes the project license against SPDX texts embedded in the binary (word-bigram Dice
  coefficient, threshold 0.90) and reads dependency licenses from `package-lock.json`, `npm-shrinkwrap.json`
  and `composer.lock`, and, from the package managers' local caches (offline, running nothing), for Gradle
  (`gradle.lockfile` and `gradle/dependency-locks/*.lockfile`, production configurations only; the build
  classpath `buildscript-gradle.lockfile` is excluded), Maven (`pom.xml`, direct dependencies only) and Cargo
  (`Cargo.lock`, without dev and build dependencies). The caches are `GRADLE_USER_HOME` (default `~/.gradle`),
  `REPOGUARD_MAVEN_REPO` (default `~/.m2/repository`) and `CARGO_HOME` (default `~/.cargo`), so the result
  depends on what is cached on the machine: what is missing is `not_verified`, with the hint to build the
  project there first. A POM license name that does not map to an SPDX id counts as unread. Other ecosystems
  are `not_verified` in public scans. No external tool, no network.
- **Dependencies** runs OSV-Scanner offline against a local copy of the OSV database. Each vulnerable package
  is its own finding, so one lockfile can produce several `dependencies.cve` findings. An ecosystem with a
  manifest and no lockfile, a lockfile that could not be read, or an ecosystem with no database is
  `not_verified`, never `ok`. A `build.gradle(.kts)` that declares only plugins counts as locked by a
  `buildscript-gradle.lockfile` in the same folder. A database older than 7 days adds a warning; with `production`, older than 30
  days makes the connector `not_verified`.
- **Supply chain** reads the working tree only, without the network and without running anything: npm, pnpm,
  Cargo, Composer and pip lockfiles, Gradle repositories, the Gradle Wrapper and the project's `package.json`
  files. It reports sources without encryption or outside the official registry, unpinned Git dependencies,
  missing hashes, an unverified wrapper and install scripts, grouped by file and host. Evidence is the host, a
  count and package names, never the URL. A lockfile with no reader, a source with no readable host and a
  Gradle address that is not a literal are `not_verified`, and so is anything a reader does not understand the
  way the package manager reads it.
- **Secure defaults** reports only an explicit regression from a secure runtime default (TLS verification
  turned off, legacy TLS, a fixed key-exchange group list that excludes every hybrid post-quantum group, a Go
  `godebug` that weakens defaults, `rustls` without a post-quantum provider). No configuration means the
  runtime default applies and nothing is reported.
- **Actions** audits workflows (script injection, `pull_request_target` and `workflow_run` misuse, broad
  permissions, unpinned actions, credential persistence, self-hosted runners on public repositories).
- **Android** connectors read sources only (manifest, Gradle, WebView code, workflows), never running Gradle.
  `android-artifact` evaluates the published APK or AAB, including the latest GitHub Release assets, for the
  debug certificate, `debuggable`, v1-only signing and staleness. Signature verification uses `apksigner` when
  available; otherwise it reports "certificate read, signature not cryptographically verified" as partial
  `not_verified`. repo-guard never downloads `apksigner`.
- **GitHub** reads branch protection together with effective rulesets, `security_and_analysis`, Dependabot
  alerts, the Actions token permission, fork pull request approval, self-hosted runners, release-tag rules,
  Immutable Releases, deploy keys, repository webhooks, the SHA pinning requirement, outside collaborators and,
  in a public report, code scanning on the default branch (default setup, or a recent analysis from any tool).
  Organization webhooks and secrets are not read. A setting that cannot be read is `not_verified` and names the
  missing permission. A repository that is not given, or that does not exist, ends the report with a note and
  does not change the verdict. The token comes from `GH_TOKEN`, `GITHUB_TOKEN` or `gh auth token`, is only used
  to read (listing collaborators needs push access) and never appears in logs or reports.
- **GitHub content** (`github content`) downloads what the repository publishes outside Git to a temporary
  folder, runs Gitleaks and the private-list search over it, and deletes it. Evidence is the kind of item, its
  link and the kind of secret, never the value, the term or the text. Log downloads follow one redirect, only
  to GitHub's log storage host and without the token. Whatever a limit, the time or an error leaves out is
  `not_verified`, in every profile.

When a value that the connector needs comes from outside the repository (`${VAR}`, `process.env`, an include
outside the root, a secret manager), that single item is never `ok`: it becomes a `manual_review` entry with
file, line and what to check, and if the whole check depends on it, the connector is partly `not_verified`.

## 8. Waivers and the private denylist

### Waivers

A waiver records "this finding is known and accepted for now". It replaces an inline ignore comment, which
hides a finding without a trace. Waivers live in `.repoguard.yml` and require a rule id, a scope (a file, a
file and line, a folder, the `github` target, or an explicit repository-wide scope that the report highlights),
a reason, an author and an expiry date.

Besides the rule waiver, four kinds cover what would otherwise stay unverified or too broad:

- **A disabled connector:** `id: <connector>` and `scope: repository`.
- **Ignored files:** `id: scope` and `folder`, `file` or `scope: repository`. The item of a glob becomes
  `accepted` only when every path it hid is covered by a valid waiver; one uncovered path keeps it
  `not_verified`.
- **A vulnerable dependency:** `dependencies.cve` needs `package` and `vulnerability`, and the waiver covers
  only that package and that vulnerability (compared with the ids and aliases of the group). Without both, or
  with either on another rule, the waiver is invalid and covers nothing. `repoguard waiver add` takes
  `--package` and `--vulnerability`.
- **A source of a dependency:** `supply-chain.insecure-source`, `.unknown-source`, `.unpinned-git` and
  `.wrapper-unverified` need `host`, the host shown in the evidence (compared without case and without a
  trailing dot; no scheme, path, port, user or wildcard), and the waiver covers only that host. Without it, or
  with it on another rule, the waiver is invalid and covers nothing. A finding with no host, and an
  official-registry address of another package, cannot be waived. The waiver accepts every package of that
  host in its scope. `repoguard waiver add` takes `--host`.

- **A line is tied to its content.** `repoguard waiver add --line` records `line_hash`, and the waiver applies
  only while that line is the same (in the file, or in that commit's version for a finding in history). If it
  changed or cannot be read, the waiver does not apply and the report says so. A waiver with `line` does not
  accept a finding that groups more than one occurrence (`personal-data.user-path` groups by file), and the
  report says why.
- **Maximum 90 days.** An expiry more than 90 days after the scan date makes the waiver invalid.
- **Always visible.** Every active waiver is listed at the top of the report, right under the summary.
- **Expired or incomplete waivers do not apply.** The finding returns and an additional finding records the
  expired or invalid waiver.
- **A waiver covers findings and `not_verified` items**, which then become `accepted` and stay visible.
- **A waiver does not switch other rules off.** An accepted agent instruction file is still scanned for
  personal data and AI traces.
- **Trust model.** repo-guard trusts what is written, including the author field. Accountability comes from
  the waiver being visible, time-boxed and in version control.
- Paths ignored through configuration leave the scope but are always listed at the top of the report, and they
  are `not_verified` until a waiver accepts them (see above); security files and agent-trace files stay
  evaluated even if a glob matches them, so ignoring cannot act as a silent waiver. `repoguard waiver add|list`
  helps write the file.
- **Limit.** Whoever proposes a pull request can include a waiver in it. The waiver is visible in the report,
  but nothing in repo-guard stops it from being merged, so changes to `.repoguard.yml` need review.
  `scan --policy <FILE>` closes this: the whole configuration (profile, visibility, waivers, `disabled`,
  `ignored`, `allowed_agents`, releases) comes from a file that whoever proposes the change cannot reach. The
  file must be outside the evaluated root, following the path as given (every folder and link hop) and the
  canonical path; missing, inside, not a regular file or invalid is a configuration error (exit 3), never a
  fall back to the repository's file. The repository's waivers are only reported as `proposed_waivers`.
  Whoever coordinates an agent should use it, since the agent can edit `.repoguard.yml`. Flags still win, a
  broken `.repoguard.yml` is still an error and its `language:` still picks the language of the texts. The
  protection ends where the author of the change can write the policy file or change the command line.
- **Approval fields.** `finding` (12 hex, the finding's id) narrows a waiver to that one finding, on top of
  every other condition; it is invalid on a validator id or `scope`. `approved_on` is informative and cannot
  be in the future; the 90-day limit is unchanged.

### The private owner denylist

Some publication risks cannot be detected by heuristics: a person's private terms, names of internal systems,
specific e-mail addresses, hostnames. The **owner denylist** is a YAML file that belongs to the user and lists
exact terms (`literals`), regular expressions (`regex`) and the commit e-mail patterns that are fine to publish
(`allowed_git_emails`).

- It lives outside every repository (a per-user configuration folder, or the path in `REPOGUARD_DENYLIST`) and
  never inside `.repoguard.yml`, since that file would leak the data when the repository is opened.
- repo-guard reads it into memory only. It is never written to disk, copied to a report or echoed in an error;
  an invalid regular expression is a configuration error that does not print the pattern.
- `doctor` says whether it exists and how many entries it has, without showing the content.
- A copy committed to a repository is itself a finding.
- In public scans, a missing or empty denylist makes `personal-data` and `authors` `not_verified`, so a
  repository never gets a "yes" to publish on the strength of an unchecked list. In private scans only the
  heuristics run, and the coverage says the denylist is absent.

## 9. External tools

External tools are used where mature scanners exist, and each is pinned by an embedded manifest
(`src/ferramentas/manifesto.yml`) that lists, per platform, the URL, the SHA-256, the archive format and the
executable to extract. `build.rs` validates the manifest; an invalid value breaks the build.

| Tool | Version | Used by |
|---|---|---|
| Gitleaks | 8.30.1 | `secrets` |
| Opengrep | 2.1.0 | `sast`, code part of `secure-defaults` |
| Safe Anything | 1.2.1 | `patterns` |
| zizmor | 1.33.1 | `actions` |
| actionlint | 1.7.12 | `actions` |
| OSV-Scanner | 2.7.1 | `dependencies` |

- **Install.** `repoguard doctor --install` downloads the missing tools over HTTPS (size-capped), checks the
  SHA-256 from the manifest before the archive is opened, rejects unsafe archive paths and installs
  atomically; a hash mismatch installs nothing. It needs no administrator rights. It also fetches the OSV
  database for eight ecosystems; `doctor --update-db` refreshes it.
- **Only the manifest copy counts.** A tool found on `PATH`, or installed at another version, is treated as
  missing. The tools folder can be changed through an absolute path in `REPOGUARD_TOOLS_DIR`.
- **Missing tools do not stop the scan.** At the start of `scan`, repo-guard computes which connectors apply,
  gathers the tools they declare and reports the missing ones on stderr (to keep JSON on stdout clean), with
  the affected connectors and the fix command. The affected connectors become `not_verified`, and the JSON
  carries `missing_tools`.
- **Isolation.** Each tool runs with a cleared environment, a time limit, capped output and a working folder
  outside the repository, and on a copy that contains only what it should read. On Windows each tool runs in a
  Job Object; on Unix in its own process group.
- **Integrity sources.** For tools that publish a checksums file, the pinned hash matches it. Opengrep and
  zizmor publish no checksums file, so their hash comes from the digest GitHub reports for the release asset.
  Signatures (such as Cosign) are not verified. The OSV database zips have no published checksum, so `doctor`
  only checks that each zip opens and passes its CRC32, which catches damage but not tampering.
- **Choosing tools.** Tools were chosen because they have native builds on all three target platforms and can
  run offline. Scanners that need telemetry, a cloud service, a language runtime or a container were left out;
  where a tool did not fit (license scanning, for example), the check was written in Rust instead.

## 10. Distribution

repo-guard is distributed through GitHub Releases. Each release contains:

- binaries for Windows x64 (`.zip`), Linux x64 and Linux ARM64 (`.tar.gz`);
- a `SHA256SUMS` file;
- a CycloneDX SBOM (`.cdx.json`);
- a build provenance attestation, verifiable with `gh attestation verify <file> --repo <owner>/<repo>`.

The release workflow checks that the version, the tag and the branch agree before building, runs with
no default permissions and grants each job only what it needs. The repository follows what it checks: actions
are pinned by commit hash, `persist-credentials` is off, and CI scans the repository with repo-guard itself and
publishes the report in the run summary. CI runs on Windows and Linux. The MSRV is Rust 1.95.

Building from source needs stable Rust only; there is no runtime dependency for the core.

## 11. Limitations

The README lists limitations per connector; the ones that shape the design are:

- **Heuristic connectors.** The Android source connectors and several publication checks read text with
  bounded, linear-time patterns. They do not follow values through variables, convention plugins, merged
  manifests or reusable workflows; such cases are `not_verified` or `manual_review`, never `ok`.
- **Working tree only for some tools.** `sast`, `patterns`, `actions` and the code part of `secure-defaults`
  scan the working tree, not history. `secrets`, `forbidden-files`, `personal-data`, `authors`, `ai-traces` and
  `metadata` do read history; `hidden-text` reads only staged content and commit and tag messages, and
  `supply-chain` reads no history.
- **Stacks.** Android has stack-specific connectors. Other stacks are detected and listed as partial
  evaluation; the universal connectors still cover their code.
- **Two tools may call `git` themselves.** Safe Anything runs `git ls-files`, and Opengrep may call `git`.
  repo-guard confines both to the copy of the working tree, so they never see another repository or the system
  Git configuration. repo-guard itself never calls `git`.
- **Inline suppression in Safe Anything** cannot be turned off; `loose-suppressions` flags such comments.
- **zizmor runs offline only**, so its online audits are left out.
- **Process cleanup.** On Windows, a grandchild process started in the instants before the Job Object is
  assigned can escape it. On Unix, Ctrl+C on repo-guard does not reach the tool's process group.
- **Dependencies.** Only the lockfiles of eight ecosystems are scanned; other lockfiles are listed as not
  scanned. Gradle lock files under `gradle/dependency-locks/` are not read by OSV-Scanner and are reported as
  an unsupported format. A requirements file is scanned only when every requirement is pinned.
- **Supply chain.** Only the lockfiles of npm, pnpm, Cargo, Composer and pip are read; the other lockfiles
  are `not_verified`. Version catalogs, the scripts that `apply from` downloads, Gradle `sourceControl` and
  the files that redirect a registry (`.npmrc`, `pip.conf`, `.cargo/config.toml`) are not read. Versions are
  not compared with the manifest; an alias declared only inside the lockfile goes to `manual_review`; commits
  of a fork reached through the original repository's address are not told apart; the path of a Composer
  download address is not compared with the package name; the legacy `dependencies` section of npm v2
  lockfiles is not read and a Gradle helper function that receives the address as an argument is not followed.
- **Licenses.** Dependency licenses are read from npm and Composer lockfiles and, for Gradle, Maven (direct
  dependencies only) and Cargo, from the local caches of the package managers, so they depend on what the
  machine has cached.
- **GitHub.** Only `api.github.com` is supported (not GitHub Enterprise Server). `github check` and `scan` do
  not read the content of issues, comments or Actions logs; `github content` does, but not Discussions, the
  wiki, Projects, workflow artifacts, job summaries and annotations, edit history, deleted items, the inside
  of compressed files or images.
- **Artifacts.** `.apk` and `.aab` only. An AAB signature is never verified cryptographically.
- **Metadata** covers PNG, JPEG, WebP, HEIC, AVIF, MP4, MOV, M4V, M4A, PDF, OOXML, OpenDocument and Jupyter
  notebooks. Old binary Office files, SVG, GIF, TIFF, documents embedded in documents and most timed metadata
  tracks are not read.
- **Translations** other than English were produced with AI assistance and accept corrections by pull request.
- **Not a guarantee.** A `safe` verdict means no listed connector found a problem under the chosen profile. It
  does not prove the absence of vulnerabilities.

## 12. Post-v1 roadmap

Directions, in no committed order and without dates:

- Stack-specific connectors beyond Android: Kotlin and Java, Python, TypeScript and Rust, each using that
  ecosystem's mature scanners.
- `--changed`, to scan only what changed.
- SARIF output, a reusable GitHub Action and instructions for agents.
- A thin MCP layer on top of the CLI.
- Watching many repositories of an account and comparing reports over time.
- Containers and infrastructure as code, Firebase rules and SBOM-related checks.
- Further repository checks: code of conduct, issue and PR templates, `CODEOWNERS`, repository metadata,
  Release notes and provenance checks, CodeQL, OpenSSF Scorecard.
- Translations of the rule texts by the community.

Compiling third-party tools and hosting them in repo-guard's own Releases, applying GitHub configuration, and
any numeric score are not planned.
