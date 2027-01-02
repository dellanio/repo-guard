# Changelog

Changes that matter to people who use repo-guard. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- The JSON report has `outcome` (`pass`, `fail`, `review_required`, `not_verified`) and `exit_code` at the
  top, so a tool can decide from the JSON alone. `--fail-on` changes `exit_code`, never `outcome`.
  `schema_version` stays 3.
- With `--format json`, an operational error of `scan`, `github check`, `github content` and
  `artifact check` also prints a JSON document on stdout, with `outcome: error` and a stable `error.code`.
  The line on stderr and the exit code do not change.
- [docs/json-schema.md](docs/json-schema.md) documents every field and the compatibility rules of schema 3.
- `scan --policy <FILE>` takes the whole configuration from a file outside the scanned repository. The
  repository's waivers then have no effect and are only listed as proposed.
- Optional waiver fields `finding` (accept only that finding id) and `approved_on`, also as
  `waiver add --finding` and `--approved-on`.
- JSON: `policy.source`, `proposed_waivers`, and `finding` and `approved_on` in `active_waivers` and
  `findings[].waiver`. `schema_version` stays 3.

## [1.1.4] - 2027-01-01

A repository that failed only because of SQL injection, XSS or weak hash findings in test or fixture code,
a private one that failed only because of AI agent files, or one whose only secret findings were plain
environment variable references, now passes: see "Changed".

### Added

- Each finding in the JSON report has `context` (where the file is: `production`, `test`, `fixture`,
  `documentation`, `evidence`, `example`, `generated`, `third_party` or `infrastructure`, from the path
  alone), `confidence`, `reason_code`, `occurrences`, `blocking` and `needs_review`. `schema_version` stays 3.
- A secret found only in the history now says whether that file still exists in the tree and asks for human
  review (`reason_code` `history_file_in_tree` or `history_file_removed`, `needs_review` true, and a `note`
  in the report). Its level and what it blocks do not change.
- A rule in `conector.yml` may declare `confidence: high|medium|low` (`medium` when absent).
- Constant proof in JavaScript and TypeScript. When Opengrep is installed, a `patterns.code.sql-injection`
  finding becomes `info` with low confidence (`reason_code: sql_constant_interpolation`) if every
  interpolation of the template is a literal or a ternary between literals, written right there, and the
  template is passed to a database method (`query`, `prepare`, `execute`, `exec`, `all`, `get`, `run`,
  `raw`, `each`, `$queryRawUnsafe`, `$executeRawUnsafe`). A `patterns.code.xss-*` finding does the same
  (`reason_code: html_constant_literal`) when `innerHTML` receives a fixed literal. A variable, `const`
  included, is never proven, and anything that fails keeps the finding as before.
- The text and Markdown reports show `occurrences` when a finding groups more than one.

### Changed

- `patterns.code.sql-injection`, `patterns.code.xss-*` and `sast.weak-hash` in test or fixture code keep
  their level and stay in the report, but no longer change the exit code, the security summary to `unsafe`
  or `can_publish`, with or without `--fail-on`. The report says so. Code anywhere else is treated as
  before, and so are secrets, dependencies and personal data everywhere.
- A waiver with `line` no longer accepts a finding that groups more than one occurrence.
- A `generic-api-key` finding of Gitleaks whose whole line only assigns `env.X`, `c.env.X` or `Bun.env.X`
  (JavaScript and TypeScript, upper-case name) is now `info`, with `reason_code` `env_reference`. A default,
  concatenation, ternary, comment or second statement on the line, a continuation on the next line, any other
  rule or any doubt keeps it critical. `process.env.X`, `import.meta.env.X`, `os.environ[...]`,
  `os.getenv(...)` and `${X}` were already not reported by Gitleaks.
- In a repository declared private (`--private`, `.repoguard.yml` or the GitHub API), AI agent files and
  folders (`forbidden-files.agent-trace`) are a warning in every profile and no longer change the exit code.
  Public repositories, scans where visibility was not provided, and secrets inside those folders are treated
  as before.
- `personal-data.user-path` is now one finding per file (with the first line and the total in `occurrences`)
  instead of one per line, in two separate groups: paths with a user folder, `low` as before, and drive paths
  without one (such as `D:\data\reports`), now `info` with low confidence and `reason_code:
  drive_path_without_user`. The limit of 200 listed findings applies to each group separately.
- **Finding ids and waivers for `personal-data.user-path`:** the findings for the second and following lines of
  a file no longer exist, and drive paths without a user have a new `id` (evidence `[REDACTED:drive-path]`). A
  waiver for a file, folder or repository works as before. A waiver with `line` still works when the file has a
  single occurrence in its group, on that line; if the group has more than one, or the line is not the first,
  it accepts nothing: replace it with a waiver for the file. The report says so when the group is the reason.
- In test or fixture code, an e-mail of a known disposable service is `info` with low confidence
  (`reason_code: disposable_email_in_test`, evidence `[REDACTED:disposable-email]`, new `id`). Other e-mails
  and personal documents there are `high` as before.
- `securetoken@system.gserviceaccount.com`, the public account that signs Firebase tokens, is no longer
  reported by `personal-data` or `authors`. Only this exact address.

## [1.1.3] - 2026-12-29

An incomplete scan could look complete. It now says so, and `doctor --check` tells you before you scan. A
repository that passed with 1.1.2 may now fail if it has a waiver for a line that changed: see "Fixed".

### Added

- `repoguard doctor [PATH] --check [--format text|json]` says, for each connector, whether a scan would run
  it, would not (and why) or does not apply, without running connectors or using the network. It exits `0`
  for complete coverage, `2` for partial and `3` for a configuration error. It takes `--profile`, `--public`
  and `--private`. `doctor` without `--check` is unchanged.
- The text and Markdown summaries open with a `Coverage:` line when a check required by the profile (or, for a
  public repository, needed to decide whether it can be published) was not done, whatever the verdict, also
  with `--out` and `--fail-on never`.
- `github check`, `github content` and `artifact check` report `partial` coverage, with the `Coverage:` line,
  when they exit `2` because nothing was validated or evaluated. In `artifact check`, what was left
  unverified in an artifact is required in every profile.
- JSON, still `schema_version` 3: `coverage_status`, `coverage_gaps`, `missing_databases`, and in each
  validator `partial` and `findings_omitted`.
- `scan` warns on stderr, before the connectors run, when the repository has a lockfile of an ecosystem with
  no OSV database. It still downloads nothing.

### Changed

- The `personal-data` item about findings cut from the list now gives the total.

### Fixed

- When `dependencies` had no OSV database at all, or one too old for the `production` profile,
  `how_to_resolve` did not mention `repoguard doctor --update-db`.
- A waiver with `line` and `line_hash` (what `waiver add --line` writes) no longer accepts a finding after
  that line changes: the hash was recorded but never checked, so a new problem of the same rule on the same
  line was accepted. Such a waiver now stops applying when the line changed or cannot be read, the report
  says so, and a scan that passed may now fail. Check the line, delete the old entry from `.repoguard.yml` and
  run `repoguard waiver add --file <FILE> --line <N>` again. A waiver written by hand with `line` and no
  `line_hash` works as before.

## [1.1.2] - 2026-12-27

This version carries security fixes and also new checks: a repository that passed with 1.1.1 may now fail or
become not verified. If your CI depends on the result, read "Added" before you upgrade.

### Security

Earlier versions could approve a repository that they should not have. Upgrade and scan again.

- `secrets` could miss a secret that sat on the edge between two of Gitleaks' read blocks, and report no
  finding for it, in files, past versions and Git Notes larger than about 100,000 bytes. It is not known
  since which version. Such content is now handed to Gitleaks in overlapping parts, so `scan` may report
  more than before. A private key that starts at most 64 KiB before a cut is kept in one part.
- `secrets` missed secrets in text files that Gitleaks skips by name or by their first bytes, such as
  `package-lock.json`, `yarn.lock`, `*.svg`, `*.pdf`, `*.bin`, `gradlew`, `*.min.js` of some libraries,
  `*.gz` or a text starting with `MZ` or `%PDF`, and counted those files as scanned. They are now searched,
  so `scan` may report more. `go.sum`, `go.work.sum` and `verification-metadata.xml` are still not
  searched, because of false findings, and binary content may not be: the coverage now says both. Of a PDF or
  a compressed file the raw bytes are searched, not its streams; the coverage lists such content, and UTF-32
  text, as possibly not searched.
- A repository whose only content is files that `secrets` does not search, such as `go.sum`, is now
  `not_verified` (exit code `2`) instead of passing: nothing was read.
- `secrets` found nothing when the temporary folder sat under a path that Gitleaks ignores, such as a
  `TMPDIR` inside `node_modules/`.
- `scan` no longer lets the content of a repository drive Gitleaks to gigabytes of memory (long lines or
  large folders full of token-like values): the Gitleaks process has a 3 GB memory limit (Linux and Windows),
  and what goes over it is reported as not searched, also in `github content`. The report it asks for no longer
  copies the matched line, and large repositories are searched in several runs. Findings are the same.

### Added

- New command `repoguard github content [OWNER/REPO]` (`github-content` connector): downloads what the
  repository publishes outside Git (issues, pull requests, comments, reviews, commit comments, Releases and
  their text files, and the job logs of the newest Actions runs, 50 by default, `--runs`), searches it with
  Gitleaks and for the terms of the private list, reports links and never values, and deletes what it
  downloaded. The new rules are `github-content.secret` (critical) and `github-content.private-term` (high).
  What a limit, the time or an error leaves out is `not_verified`; a waiver with `id: github-content`
  accepts only what a limit left out and lists cut at the page limit. In a public report, `github check` now adds
  a `manual_review` line pointing to the command when the repository has runs, issues, pull requests or
  comments; the line does not change the verdict.
- New `hidden-text` connector: finds bidirectional control characters (Trojan Source), text hidden in tag
  characters or variation selectors, and zero-width characters, in the working tree, in staged content that
  differs from the file on disk and in commit and tag messages. The new rules are `hidden-text.bidi-control`
  (high), `hidden-text.invisible-payload` (high) and `hidden-text.zero-width` (medium), so a repository that
  passed before may now fail. Files of past commits and Git Notes are not read.
- New `supply-chain` connector: reads npm, pnpm, Cargo, Composer and pip lockfiles, Gradle repositories, the
  Gradle Wrapper and `package.json`, without the network and without running anything. The new rules are
  `supply-chain.insecure-source` (high), `supply-chain.unknown-source`, `supply-chain.unpinned-git`,
  `supply-chain.missing-integrity`, `supply-chain.wrapper-unverified` (medium) and
  `supply-chain.install-script` (low). A repository that passed before may now fail or become not verified:
  for example, a `requirements.txt` pinned without `--hash`, a Gradle Wrapper without
  `distributionSha256Sum`, or a lockfile that this connector does not read (`yarn.lock`, `poetry.lock`,
  `go.mod`, `pom.xml`, `gradle.lockfile`, `Gemfile.lock` and others).
- Waivers of `supply-chain.insecure-source`, `.unknown-source`, `.unpinned-git` and `.wrapper-unverified` are
  bound to a host: the new `host` field (and `waiver add --host`) is required, and the waiver covers only
  that host. It is refused for every other rule.
- Five new `github` rules: `github.code-scanning-disabled` (medium, public reports only),
  `github.deploy-key-write`, `github.insecure-webhook` (medium), `github.sha-pinning-not-required` (low) and
  `github.outside-collaborators` (info). A public report that reads GitHub also reminds you in `manual_review`
  to turn on "Keep my email addresses private"; the reminder does not change the verdict. `github check` and
  `scan --github` may now report more, and a token without `Webhooks: read`, `Code scanning alerts: read` or
  admin rights leaves more items `not_verified`.
- `metadata` now also reads videos and audio (`.mp4`, `.mov`, `.m4v`, `.m4a`), HEIC and AVIF images, Office
  and OpenDocument files and the images inside Jupyter notebooks, besides PNG, JPEG, WebP and PDF. A
  repository that passed before may now fail or become not verified.

### Fixed

- A line crafted with very many user paths no longer makes the scan take minutes.

## [1.1.1] - 2026-12-22

### Security

Earlier versions could approve a repository that they should not have. Upgrade and scan again.

- Content staged with `git add` that differs from the file on disk is now scanned.
- `core.worktree` and `core.excludesFile` set by the evaluated repository can no longer redirect the scan or
  hide files.
- A secret or personal data in a UTF-16 file is now found.
- A literal or escaped `$` in an Android signing password no longer makes it pass as interpolation.
- Android flavors whose name only starts with `test` are no longer treated as test code, and a Gradle
  configuration is only a test one when `test` is a whole word of its name.
- `apply from` and other ways of declaring dependencies no longer let a `build.gradle` count as
  plugins only.
- The `requirements` folder and `.fsproj` / `.vbproj` projects are now recognized as dependencies, and a
  requirements file included with `-r` that OSV-Scanner does not receive is reported as not verified.
- Renamed Cargo workspace dependencies and `node_modules` folders inside npm workspaces are no longer left
  out of the license check.
- Hostile repositories can no longer hang or crash the scan with shared Git trees, YAML alias bombs or
  very deep nesting, huge Gradle or `Cargo.lock` files, large WebView sources or overlapping metadata. What goes
  over a limit is reported as not verified.
- `--out` no longer follows a symbolic link planted in the evaluated repository.

### Changed

- Histories with many repeated trees are scanned faster.
- The published binaries stop on integer overflow instead of continuing with a wrong number.

### Fixed

- Android emulator addresses are no longer reported as private IPs.
- The line and identifier of a conversation link finding no longer count the preceding line break.

## [1.1.0] - 2026-12-18

### Added

- Dependency licenses for Gradle, Maven and Cargo, read offline from the local package manager caches. A
  license that is not in the cache is reported as not verified.

### Changed

- A `build.gradle(.kts)` that declares only plugins counts as locked by the `buildscript-gradle.lockfile`
  in the same folder, instead of being reported as having no lockfile.
- `WITH Classpath-exception-2.0` licenses no longer count as strong copyleft.

## [1.0.1] - 2026-12-17

### Security

Earlier versions could approve a repository that they should not have.

- `disabled:` and `ignored:` in `.repoguard.yml` could remove a check or a file and still end in `safe`.
  What they take out is now `not_verified` until a waiver accepts it.
- Only one vulnerable dependency per lockfile was shown, so a waiver for it accepted the others. All are
  shown now.

### Changed

- A `dependencies.cve` waiver requires `package` and `vulnerability` and covers only them
  (`repoguard waiver add --package --vulnerability`). Older waivers without both are invalid.
- Projects that use `disabled:` or `ignored:` may now exit with code 2 until they record a waiver.

## [1.0.0] - 2026-12-16

### Added

- First release: `scan`, `github check` and `artifact check`, with 22 connectors and 115 rules in one
  verdict.
- Reports in text, JSON and Markdown, in English, Portuguese, Spanish, French and Simplified Chinese.
- Binaries for Windows x64, Linux x64 and Linux ARM64, with `SHA256SUMS`, an SBOM and build provenance.

[Unreleased]: https://github.com/dellanio/repo-guard/compare/v1.1.4...HEAD
[1.1.4]: https://github.com/dellanio/repo-guard/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/dellanio/repo-guard/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/dellanio/repo-guard/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/dellanio/repo-guard/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/dellanio/repo-guard/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/dellanio/repo-guard/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/dellanio/repo-guard/releases/tag/v1.0.0
