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
| `category` | Optional. Only set it when the rule differs from the connector category. |
| `public_only` | `true` when the rule only applies to a public repository. |
| `title` | One line that names the problem. |
| `why` | One sentence about the risk, with no statistic that cannot be checked at the source. |
| `how_to_fix` | What to do to fix it. |
| `how_to_verify` | How to check after fixing, for example `repoguard scan --format json (filter the rule ...)`. |
| `sources` | A list of `https://` URLs. On a `security` rule, at least one checked primary source (below). |
| `outside_prefix` | A prefix exception, with the justification in writing. Only valid for the rules listed in `EXCECOES_DE_PREFIXO`, in `src/conectores/esquema.rs`: today, `personal-data.private-term`, which lives in `forbidden-files`. On a rule that already starts with the connector id, the field is an error. Growing that list is a core decision, reviewed separately. |

The English texts (`title`, `why`, `how_to_fix`, `how_to_verify`) live only in the owner `conector.yml`.
No rule text in Rust code. Translations live next to it (see "Translating" below).

## Flavors

- **`rust`**: `mod.rs` implements the `Validador` trait with id, applicability, execution, findings and
  coverage. Registration is one line in `todos()`, in `src/conectores/mod.rs`; a test guarantees that every
  active `rust` folder is registered and vice versa.
- **`declarative`**: no code. The `run` block says how to run the single manifest tool (arguments with
  placeholders only, never text from the repository), the output format and the files it receives. Opengrep
  rules live in `rules/*.yml`, embedded in the binary; each rule id must be a catalog rule of the same
  connector. Opengrep keeps only the first rule with a given id and drops the others with just a warning,
  so write one rule per id. In a rule that covers several languages, Opengrep parses each `pattern` with
  the first language of `languages` only and matches the result against files of every language: every
  `pattern` must be valid in that first language, and syntax that exists only in another language goes in a
  `pattern-regex` (see `src/conectores/sast/rules/weak-crypto.yml` and
  `src/conectores/secure-defaults/rules/tls-code.yml`).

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
the packages from the manifest, and it is the only command that uses the network.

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
