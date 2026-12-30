# Connector guide

This guide is for people who want to add a check to repo-guard. It is the reference for contributors; the
[README](../README.md) summarizes what each connector does today and the known limitations.

Note: the texts that repo-guard shows to users (rule titles, explanations, reports) are written in English
and can be translated (see [Translating](#translating)). Names, IDs, keys and flags are in English.

## What a connector is

A connector is a folder at `src/conectores/<id>/` that holds everything about one check:

- `conector.yml`: the declaration. It says where the connector applies, which external tools it uses, and
  describes every rule it can emit, with the texts the report shows;
- `mod.rs`: the code that performs the check (flavor `rust`);
- `fixtures/`: failing and clean cases used by the tests.

`build.rs` reads every `conector.yml` and generates the rule catalog and the list of expected validators. An
invalid declaration breaks the **build**, never the `scan`, and the message names the file and the field.
Adding a connector does not change the core.

### Single owner

Every rule has exactly one owner connector, and only that connector emits it. The rule id starts with the
connector id (`secrets.secret-in-code` belongs to `secrets`). The same problem never becomes two findings:
a secret in code belongs to `secrets`, and no other connector repeats it.

If a connector emits a finding for a rule that is not its own, the core treats it as an internal error and
marks that connector as `not_verified`. This is called a finding outside the owner: it never disappears
silently and never reaches the report as a finding. So if your connector sees a problem that belongs to
another one, do not emit it; let the owner handle it.

## The `_template` folder

`src/conectores/_template/` is the starting point. It has a commented `conector.yml`, an example `mod.rs`
and a short `README.md`. `build.rs` ignores folders that start with `_`, and a test checks that the template
stays valid. Copy the folder to `src/conectores/<id>/` and replace `example` with your id, in
`conector.yml` and in `mod.rs`.

## The `conector.yml` schema, field by field

An unknown field is an error: the schema rejects any key that is not on this list.

### On the connector

| Field | What it is |
|---|---|
| `id` | Same as the folder name: lowercase letters, digits and `-`. |
| `kind` | `validator` (the default, a check run by `scan`) or `core`. `core` is only valid for `github` (the `github check` command) and `waivers` (the exceptions policy), which own rules outside `scan`. A new connector is always a `validator`. A `core` connector does not declare `stacks`, `public_only`, `flavor`, `tools` or `order`. |
| `category` | `security`, `publication` or `administrative`. It weighs on the verdict when the connector ends up `not_verified`. |
| `stacks` | Required on a `validator`, with **exactly one** entry: `universal`, `python`, `node`, `typescript`, `jvm`, `kotlin`, `android`, `rust`, `go`, `containers`, `iac`, `github-actions`, `firebase`, `shell` or `web-frontend`. Use `[universal]` to run on every project. |
| `public_only` | `true` when the connector only runs on a public repository. Required on a `validator`. |
| `status` | `active` or `planned`. `planned` shows up in the report as `not_verified` ("not available yet"), so nothing disappears silently. Required on a `validator`. |
| `flavor` | `rust` (has a `mod.rs`) or `declarative` (no code: the `run` block runs one tool from the manifest). Required on a `validator`. |
| `run` | Only on a `declarative` connector, where it is required: `args` (with the placeholders `{pasta}`, `{saida}` and `{config}`; `{saida}` is required), `output` (`opengrep-json`), `exit_codes` (not empty) and `files` (globs). |
| `tools` | Names of tools from the manifest (`src/ferramentas/manifesto.yml`) that the connector uses, such as `[gitleaks]`. Empty when the connector only uses its own code. `scan` uses this list to warn up front which tools are missing. |
| `order` | A number that fixes the connector position in the report and in `detect`. Without it, the connector goes last, by id. |
| `rules` | The connector rule list (below). |
| `messages` | Optional. The messages the connector builds, in English: `key: "text"`, or `key: {one: "...", other: "..."}` for a plural. Keys start with the connector id. See "Translating". |

### On each rule

| Field | What it is |
|---|---|
| `id` | `<connector id>.<name>`, lowercase letters, digits and `-`. Never repeated in the catalog. Scanner families end in `.*` (for example `patterns.*`). The id is a public contract: `explain` and waivers use it. |
| `level` | `critical`, `high`, `medium`, `low`, `info` or `from_source`. `from_source` is only for scanner families, where the level comes from the tool. |
| `confidence` | Optional: `high`, `medium` (default) or `low`. A finding may override it, as it may override the level (`Ajuste` in `src/modelo.rs`). |
| `category` | Optional. Only set it when the rule differs from the connector category. |
| `public_only` | `true` when the rule only applies to a public repository. |
| `title` | One line that names the problem. |
| `why` | One sentence about the risk, with no statistic that cannot be checked at the source. |
| `how_to_fix` | What to do to fix it. |
| `how_to_verify` | How to check after fixing, for example `repoguard scan --format json (filter the rule ...)`. |
| `sources` | A list of `https://` URLs. On a `security` rule, at least one checked primary source (below). |
| `outside_prefix` | A prefix exception, with the justification in writing. Only valid for the rules listed in `EXCECOES_DE_PREFIXO`, in `src/conectores/esquema.rs`: today the list is empty. On a rule that already starts with the connector id, the field is an error. Growing that list is a core decision, reviewed separately. |

The English texts (`title`, `why`, `how_to_fix`, `how_to_verify`) live only in the owner `conector.yml`.
No rule text in Rust code. Translations live next to it (see "Translating" below).

## Flavors

- **`rust`**: `mod.rs` implements the `Validador` trait with id, applicability, execution, findings and
  coverage. Registration is one line in `todos()`, in `src/conectores/mod.rs`; a test guarantees that every
  active `rust` folder is registered and vice versa. A `rust` connector can also use a manifest tool (`dependencies`
  runs OSV-Scanner) or none at all (`licenses` reads the repository itself).
- **`declarative`**: no code. A `run` block runs the single manifest tool and a `rules/` folder holds its
  rules. See [The declarative flavor](#the-declarative-flavor).

## What `doctor --check` asks a connector

`Validador::conferir_requisitos` says, without running the connector, what `executar` would be missing: an
`Err` when it would fail outright (a tool, a database, a configuration) and partial `not_verified` items for
the rest. The default says it runs. A connector that needs an external tool, a database, the history or the
denylist has to implement it, and share the code that builds those items with `executar`, so `scan` and
`doctor --check` agree. It runs no tool, uses no network and does not search file content.

## The declarative flavor

A declarative connector has a `conector.yml` and, when it uses its own rules, a `rules/` folder. There is no
`mod.rs` and nothing to register: the build finds the connector and the core runs it. Today `sast` is
declarative, and the code part of `secure-defaults` uses the same engine from Rust.

```yaml
flavor: declarative
tools: [opengrep]            # exactly one tool from the manifest
run:
  args: ["scan", "--config", "{config}", "--no-rewrite-rule-ids", "--disable-nosem",
         "--x-ignore-semgrepignore-files", "--quiet", "--no-progress-bar", "--json",
         "--output", "{saida}", "{pasta}"]
  output: opengrep-json
  exit_codes: [0]
  files: ["**/*.py", "**/*.go"]
```

`--x-ignore-semgrepignore-files` turns off the default ignore list that Opengrep applies when there is no
ignore file, so folders such as `tests/` and `vendor/` are scanned too.

### The `run` fields

| Field | What it is |
|---|---|
| `args` | The tool arguments, fixed in the declaration. They hold only literal text and the three placeholders below, never text from the repository. |
| `output` | The format of the tool output. The only one accepted is `opengrep-json` (the JSON of Opengrep: `results`, `errors` and `paths.scanned`). It is JSON and not SARIF because the SARIF of Opengrep names a file it could not analyze only inside free text, so it cannot give honest coverage. |
| `exit_codes` | The exit codes that mean "the tool ran". Not empty. Any other code, or a process ended by a signal, makes the validator `not_verified`. |
| `files` | Globs of the files the tool receives. A validator applies only when some file of the scope matches; when none does, it is `skipped` with the message `validator.no_matching_files`. Matching `files` does not make a file scanned: only a file the tool received that comes back in `paths.scanned`, and not in `errors`, counts as scanned (see [Coverage](#coverage)). |

### The placeholders

| Placeholder | Replaced by |
|---|---|
| `{pasta}` | The folder with the copy of the working tree that the tool scans. |
| `{saida}` | The file where the tool writes its output. Required in `args`. |
| `{config}` | The folder with the connector rules. Requires a `rules/` folder with at least one file. |

Any other `{...}` marker breaks the build.

### The `rules/` folder

The files `src/conectores/<id>/rules/*.yml` are Opengrep rules. `build.rs` embeds them in the binary, and
every run writes them to a temporary folder that becomes `{config}`. Each run uses `--no-rewrite-rule-ids`,
so the `check_id` that Opengrep prints is the rule `id` as written:

- the `id` of every Opengrep rule must be the id of a **catalog rule of the same connector**; the build
  fails otherwise, and this holds for any connector that has a `rules/` folder;
- write **one Opengrep rule per id**: Opengrep keeps the first rule with a repeated id and drops the others
  with just a warning, and the build refuses a repeated id. In a rule that covers several languages,
  Opengrep parses each `pattern` with the first language of `languages` only and matches the result
  against files of every language: every `pattern` must be valid in that first language, and syntax that
  exists only in another language goes in a `pattern-regex` (see `src/conectores/sast/rules/weak-crypto.yml`
  and `src/conectores/secure-defaults/rules/tls-code.yml`);
- the level of a finding comes from the catalog and is fixed per rule, so a rule of a declarative connector
  cannot use `level: from_source`;
- the `message` of a rule is the evidence of its findings, because the report never shows the matched code
  (`extra.lines` is never read). Write it as static text, with no metavariable such as `$X`, which Opengrep
  would replace with code from the repository; a test checks every embedded rule.

### Coverage

The engine reads the coverage from the tool output, never from the repository:

- a file the tool received (it matches `files` and was copied) that appears in `paths.scanned` is scanned;
- a file that Opengrep reports in `errors` (it could not analyze it) is not counted as scanned and is
  listed in `coverage.excluded` with the reason;
- a file the tool received but silently skipped (it is neither in `paths.scanned` nor in `errors`, for
  example `*.min.js`) is listed in `coverage.excluded` with the code `coverage.tool_skipped`;
- zero findings with zero scanned files, an empty or unreadable output, an unexpected exit code, an error
  of the tool outside any file (including in the embedded rules) and a timeout are `not_verified`, never
  `ok`;
- a path that is not valid on every platform (such as `aux.py` or a name with `:`) is never given to the
  tool: it is listed with `coverage.path_not_portable`.

The tool runs on a copy that keeps the original layout, with a clean environment, its own empty home folder,
`GIT_CEILING_DIRECTORIES` set to the folder above the copy and `GIT_CONFIG_NOSYSTEM=1` (a `git` the tool calls
never finds a repository around the copy nor the system Git configuration), and a time limit. On a timeout, the whole process tree is ended.

### Files that configure tools never reach them

The repository must not be able to switch a check off, so these files are left out of every copy given to a
tool: `.gitignore`, `.semgrepignore`, `.safe-anything-ignore`, `osv-scanner.toml`, `zizmor.yml`,
`zizmor.yaml`, `actionlint.yml` and `actionlint.yaml`. They are compared by base name, in any folder, ignoring case. One
exception: a file under `.github/workflows/` is a workflow, never tool configuration, even when it is named
`zizmor.yml`, `zizmor.yaml`, `actionlint.yml` or `actionlint.yaml` (zizmor runs with `--no-config` and
actionlint with an explicit `-config-file`, so neither reads it as configuration). Each withheld file is
listed in `coverage.excluded` with the code `coverage.tool_config_withheld`. The list is
`CONFIGS_DE_FERRAMENTA`, in `src/materializar.rs`.

## How to register a new connector

1. Copy `src/conectores/_template/` to `src/conectores/<id>/` and adjust `conector.yml`.
2. In `mod.rs`, replace `Exemplo`/`"example"` and implement the check.
3. In `src/conectores/mod.rs`, add the `mod` (with `#[path]` if the id has a `-`) and one line in `todos()`.
4. Put failing and clean cases in `fixtures/`, and write the tests in `tests/`.
5. Run `cargo fmt`, `cargo clippy --all-targets --locked -- -D warnings` and `cargo test --locked`.

Give fixtures names that do **not** match the files the active connectors look for (`nginx.conf`, `go.mod`,
`Dockerfile` and similar). Use a suffix, like `nginx.conf.fixture`, and load it with `include_str!`.
Otherwise repo-guard self-scan sees the fixture as a real project configuration.

When a test needs a value that looks like a secret, build it at run time (join pieces with `format!` or
`concat()`), so the source code does not contain a value that Gitleaks detects.

## How to declare a tool in `manifesto.yml`

`repoguard` only uses a tool listed in `src/ferramentas/manifesto.yml`, at the exact manifest version. A copy
on the `PATH` is ignored, and another installed version counts as missing. `doctor --install` downloads only
the packages from the manifest. `doctor` is the only command that uses the network: `--install` also fetches the
OSV databases that are missing, and `--update-db` refreshes all of them.

To add a tool, edit only that file:

```yaml
tools:
  - name: example-tool
    version: 1.2.3
    packages:
      - platform: linux-x64
        url: https://github.com/org/tool/releases/download/v1.2.3/tool_1.2.3_linux_x64.tar.gz
        sha256: <64 hexadecimal characters, from the release checksum list>
        format: tar.gz
        member: tool
```

- `name`: lowercase letters, digits and `-`. It is the name `conector.yml` cites in `tools:`.
- `version`: the exact version. The tool is installed at `<folder>/<name>/<version>/`.
- `packages`: one item per supported platform.
- `platform`: `windows-x64`, `linux-x64` or `linux-arm64`. A platform without a package leaves the connector
  `not_verified` there, with the reason.
- `url`: `https://`, of the package published by the tool project, ending in `.tar.gz` or `.zip` according to
  `format` (no suffix rule for `binary`).
- `sha256`: the package hash. `doctor --install` checks it before opening the file and installs nothing if it
  does not match. Copy it from the release own checksum list and check it yourself; do not use a hash computed
  over a download you did not verify.
- `format`: `tar.gz`, `zip` or `binary` (the asset is the executable itself).
- `member`: the executable: its name at the package root, or `folder/name` (one folder). It is installed under
  its base name (with `.exe` on Windows). With `binary`, it is the name the download is saved as.
- `companions`: optional list of files from the same folder as the member (for example DLLs), extracted with
  it and required to be present. Not allowed with `binary`. No other file of the package is extracted.

`build.rs` validates the manifest, and an invalid value breaks the build. Then run
`repoguard doctor --install` and check the tool with `repoguard doctor`.

The tools folder is `%LOCALAPPDATA%\repoguard\tools` (Windows) or `~/.local/share/repoguard/tools` (Linux).
The `REPOGUARD_TOOLS_DIR` variable changes the folder, and only an **absolute** path is accepted. The tests
use it.

## A value that comes from outside the repository

When the connector finds the configuration but the effective value comes from outside (`${VAR}`, `$VAR`,
`{env.X}`, `os.Getenv`, `process.env`), that item **never** counts as `ok` and never becomes a finding. It
goes to `manual_review`, with the file, the line, what to check and the reason (each item is an object in
the JSON). If the whole check depends on the external value, the connector becomes `not_verified`.

An `include` (or `Include`, `import`) of a file outside the repository is different: it is a scope limit, not
an external value of a directive. The target, as written, goes to `coverage.excluded` with the reason
"include outside the repository: not analyzed" (in Portuguese for now), and does not prevent the `safe`
verdict.

## Primary sources

On every `security` rule, cite at least one checked primary source: the specification (RFC, CWE), the
official documentation of the software or platform, or the tool official repository. Blog posts, forum
answers and third-party summaries do not count. Check that the URL opens and says what the rule claims. The
build rejects a source that does not start with `https://`, but only a person checks that it is the right one.

## Tests that use the real tool

Ordinary tests use no network and no external tool. The ones that run the real Gitleaks (in
`tests/v_segredos.rs`, `tests/isolamento.rs` and `auto_varredura_sem_segredos`, in `tests/cli_scan.rs`) only
run when `REPOGUARD_TEST_TOOLS=1`; without the variable they finish early, saying why, on `stderr`. To run
them:

```
REPOGUARD_TOOLS_DIR=/absolute/path/to/tools cargo run -- doctor --install
REPOGUARD_TOOLS_DIR=/absolute/path/to/tools REPOGUARD_TEST_TOOLS=1 cargo test --locked
```

The tests that run the real OSV-Scanner (in `tests/v_dependencias.rs`) also read the vulnerability database, which
`doctor --install` or `doctor --update-db` puts in the OSV database folder (`REPOGUARD_OSV_DB_DIR` changes it):

```
REPOGUARD_TOOLS_DIR=/absolute/path/to/tools REPOGUARD_OSV_DB_DIR=/absolute/path/to/osv-db REPOGUARD_TEST_TOOLS=1 cargo test --locked
```

The `instala_gitleaks_real` test (in `tests/ferramentas.rs`) really downloads Gitleaks and is therefore
marked `#[ignore]`: it only runs when requested, with network:

```
cargo test --locked -- --ignored instala_gitleaks_real
```

In CI the variable is on for every system. With the variable on and the tool missing, the test fails
instead of passing without running.

## Translating

English is the only language a connector PR needs. Everything a person reads comes out in English unless a
translation exists, and a missing translation never breaks the build or CI.

- **Where the files are.** In the connector folder: the English texts live in `conector.yml` (the rule
  `title`, `why` and `how_to_fix`, plus a `messages:` section), and each translation is a file
  `texts.<language>.yml` next to it, with `<language>` one of `pt-BR`, `es`, `fr`, `zh-CN`. English is never
  a `texts` file.
- **What a `texts` file holds.** Top-level keys are rule ids of this connector (including a rule declared
  with `outside_prefix`), each with any of `title`, `why` and `how_to_fix`; and a `messages:` section with
  the translated messages, under the same keys as the English ones. `how_to_verify` is a command and
  `sources` are links, so neither is translated (writing them in a `texts` file is an error).
- **Messages.** The messages a connector builds (what could not be verified, what to check by hand, what
  was left out) are keys that start with the connector id (`secrets.file_too_large`), written in
  `messages:` as `key: "text with {placeholders}"`. A plural has `one` and `other`. A placeholder is
  `{name}` with `name` in lowercase letters and `_`; any other brace is literal text. Rule texts are plain
  text, never placeholder templates.
- **What the build checks** (it fails, naming the file and the key):
  1. every rule has `title`, `why` and `how_to_fix` in English, not empty;
  2. every `texts.<language>.yml` uses a known language, and only keys that exist in English (a stale key
     is usually a renamed rule id);
  3. every translated message uses exactly the same placeholders as the English one (the `one` form may
     leave out `{count}`);
  4. a plural message has `one` and `other` in English (the `zh-CN` file may have only `other`);
  5. every key used in code exists in English: each English key becomes a `msg::<key>(...)` function with
     typed arguments, so a missing key or argument is a compile error.

  It also refuses a message key that starts with another connector's id, and two keys that become the same
  function name.
- **Fallback.** A translation that is missing, whole file or single field, falls back to English, field by
  field. Before a release, `cargo test --locked -- --ignored translations_complete` lists what is still
  missing per language.

## Acceptance checklist

A connector is only accepted when it meets all of this:

- failing and clean fixtures, with names that do not match the candidates of any connector;
- checked `https://` primary sources on every `security` rule;
- honest coverage: the report says what was scanned and what was left out, with the reason, and zero findings
  with zero items scanned becomes `not_verified`, never `ok`;
- no network access (only `doctor --install` uses the network);
- no execution of anything from the evaluated repository: no scripts, no hooks, no build;
- external tool only through the manifest, with SHA-256, receiving paths and never commands built from target
  content;
- rule prefix equal to the connector id, and message keys that start with it;
- it only emits its own rules; what belongs to another connector stays with it;
- a value that comes from outside the repository goes to `manual_review`; an `include` outside the
  repository goes to `coverage.excluded`.
