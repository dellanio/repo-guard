# How to contribute

Thank you for wanting to help. This file is short on purpose. By taking part, you agree to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Before opening a PR

Run, at the repository root, the same steps as CI:

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

CI repeats these steps on Windows and Linux, and then runs the tests again with the external tools
installed. To run them on your machine:

```
cargo run -- doctor --install
REPOGUARD_TEST_TOOLS=1 cargo test --locked
```

If you changed the tools folder with `REPOGUARD_TOOLS_DIR`, use the same value (an absolute path) in both
commands. Without `REPOGUARD_TEST_TOOLS=1`, the tests that need the real Gitleaks finish early and say why.

## Before a release

A missing translation never breaks the build or CI: the text comes out in English. Before a release, list
what is still missing in each language and translate it:

```
cargo test --locked -- --ignored translations_complete
```

## Cutting a release

1. In a PR, bump `version` in `Cargo.toml` and `Cargo.lock`, and in [CHANGELOG.md](CHANGELOG.md) give the
   unreleased entries the version and its date and update the comparison links. Then merge it.
   A squash merge is authored with the e-mail of your GitHub account: turn on **Keep my email addresses
   private** in GitHub's e-mail settings, or merge with `gh pr merge --squash --author-email <noreply address>`.
2. On `main`, tag the merge commit `vX.Y.Z` (the tag must match `Cargo.toml`) and push the tag.
3. The `Release` workflow builds Windows x64, Linux x64 and Linux ARM64, then creates a **draft** Release with
   the archives, `SHA256SUMS`, the SBOM and the provenance attestation.
4. Review the draft (notes, files, checksums) and publish it by hand.

To rehearse without a tag, run Actions → Release → Run workflow. It builds and packages everything and keeps
the files as workflow artifacts, but creates no Release and no attestation.

## Translations

- A PR that adds or changes a check only needs the English texts. A missing translation is not a reason to
  reject it.
- To fix or add a translation, edit the catalog of that language: `src/i18n/<code>.yml` for the core and
  `src/conectores/<id>/texts.<code>.yml` for a connector, with `<code>` one of `pt-BR`, `es`, `fr`,
  `zh-CN`. English lives in `src/i18n/en.yml` and in each `conector.yml`. The formats are in the
  [connector guide](docs/connectors.md#translating).
- The translations were made with AI help, so corrections by PR are welcome. Keep the same placeholders
  (`{name}`) as the English text; the build fails if they differ.
- `--help` and `how_to_verify` stay in English; they are not translated.

## Project rules

- `scan` is offline and never runs anything from the evaluated repository. Only `doctor --install` uses the
  network.
- Names, IDs, keys, flags and documentation are in English. The texts that repo-guard shows to users (rule
  titles, explanations, report messages) come out in English by default, and also in `pt-BR`, `es`, `fr` and
  `zh-CN`; keep them direct and simple.
- Tests do not use `std::env::set_var`. Pass variables to the child process with `Command::env`.
- No personal data, local paths or real secrets in code, fixtures or documentation. A test value that looks
  like a secret is built at run time.

## Commits

- Short message, in English (Portuguese is also accepted), in the format `type: what changed` (`feat`, `fix`, `test`, `docs`, `ci`,
  `refactor`).
- Small commits, each with its own code and tests.
- No agent signatures: no `Co-Authored-By` and no "Generated with" in the commit message.
- One PR per subject.

## Connectors

To add or change a check, read the [connector guide](docs/connectors.md). It explains `conector.yml`, the
manifest of external tools and the list of what a connector needs to be accepted.

## Security

To report a vulnerability, do not open a public issue; contact the maintainer through a private channel.
