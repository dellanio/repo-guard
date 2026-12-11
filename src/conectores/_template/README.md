# Connector template

Each repo-guard check is a connector: a folder `src/conectores/<id>/`, embedded in the binary at build time
(section 4.2 of the design). This folder is the starting point. `build.rs` ignores folders that start
with `_`.

The full guide, with the `conector.yml` schema field by field, the tool manifest and the acceptance
checklist, is in [`docs/connectors.md`](../../../docs/connectors.md). This file is only a summary.

## How to create a connector

1. Copy this folder to `src/conectores/<id>/`, with `<id>` in lowercase letters, digits and `-`.
2. In `conector.yml`, replace `example` with the id and declare the rules. Every rule id starts with
   `<id>.`. The English texts (`title`, `why`, `how_to_fix`, `how_to_verify`) live here and nowhere else,
   together with the `messages:` the connector builds (keys start with `<id>.`).
3. In `mod.rs`, replace `Exemplo`/`"example"` and implement the check.
4. In `src/conectores/mod.rs`, add the `mod` (with `#[path]` if the id has a `-`) and one line in
   `todos()`. A test checks that every active `rust` folder is registered and vice versa.
5. Put failing and clean cases in `fixtures/`, and the tests that use them.

The build validates each `conector.yml` (`src/conectores/esquema.rs`) and fails, naming the file and the
field, on: an unknown field, an invalid level or category, an id different from the folder name, a rule
that does not start with the connector id, a repeated rule id, a source that does not start with
`https://`, and `flavor: declarative` (only accepted in a future version).

## Translating

A connector PR only needs English. Translations are optional files next to `conector.yml`:
`texts.<language>.yml`, with `<language>` one of `pt-BR`, `es`, `fr`, `zh-CN` (see `texts.pt-BR.yml` here).
Top-level keys are this connector's rule ids (each with any of `title`, `why`, `how_to_fix`) and a
`messages:` section with the translated messages. `how_to_verify` and `sources` are never translated.

The build checks that the language is known, that every key exists in English, that each translated message
uses exactly the English placeholders, and that a plural has `one` and `other` in English. A missing
translation, a whole file or one field, falls back to English. The full explanation is the "Translating"
section of [`docs/connectors.md`](../../../docs/connectors.md).

## What a connector needs to be accepted

- failing and clean fixtures;
- at least one checked `https://` primary source on every `security` rule;
- honest coverage: what was scanned and what was left out, with the reason;
- no network access and no execution of anything from the evaluated repository;
- it only emits its own rules: a finding for someone else rule makes the connector `not_verified`.
