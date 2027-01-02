# JSON report (schema 3)

`repoguard scan`, `github check`, `github content` and `artifact check` print this document with
`--format json`, on stdout or in the file given by `--out`. With `--out`, stdout carries the text summary.
Warnings go to stderr. `doctor --check --format json` has its own, smaller document, not described here.

## Compatibility

Within `schema_version` 3:

- an existing field keeps its name, type and meaning;
- new fields may appear at any depth, and new values may appear in open lists (rule ids, `code`s,
  `reason_code`, connector ids). **Ignore fields you do not know.** Treat an unknown `outcome` as not passed;
- keys, ids, enum values and exit codes are the same in every language. Only the texts written for people
  change, so never match on them.

## `outcome` and `exit_code`

`outcome` is the single answer about the repository. `--fail-on` never changes it. The first row that applies
wins:

| `outcome` | When |
|---|---|
| `fail` | `verdict` is `unsafe`, or `summary.can_publish` is `no`, or `summary.administrative` is `has_findings` |
| `not_verified` | `verdict`, `can_publish` or `administrative` is `not_verified`, or the command could not check its own subject (`github check` and `github content` with nothing validated, `artifact check` with no artifact fully evaluated) |
| `review_required` | an active finding has `needs_review`, or a security check left an item in `manual_review` for a person |
| `pass` | none of the above |
| `error` | there is no report: see [Errors](#errors) |

`exit_code` is the code the process exits with:

| `exit_code` | Without `--fail-on` | With `--fail-on` |
|:---:|---|---|
| `0` | `outcome` is `pass` or `review_required` | `never` always gives `0` |
| `1` | `outcome` is `fail` | an active finding at that level or above, or `can_publish` is `no` |
| `2` | `outcome` is `not_verified` | `not_verified` and nothing gives `1` |
| `3` | `outcome` is `error` | the same |

One exception: `github check` and `github content` that validated nothing exit `2` (unless `--fail-on never`)
even when `outcome` is `fail`, for example because of an invalid waiver.

## Coverage and `outcome`

`coverage_status` is `partial` when a required check was left undone and no waiver accepts it. It is a
separate question from `outcome`:

| `outcome` | `complete` | `partial` |
|---|:---:|:---:|
| `pass` | yes | yes: the gap does not weigh on any summary (for example a publication check in a private repository) |
| `fail` | yes | yes: something failed and something else was not checked |
| `not_verified` | no | yes |
| `review_required` | yes | yes |
| `error` | there is no coverage | there is no coverage |

## How an agent decides

Whoever coordinates the agent should run the scan with `--policy`, and check that `policy.source` is `file`:
otherwise the author of a change can also accept its findings in `.repoguard.yml`.

```bash
repoguard scan . --format json > report.json || true   # the decision comes from the JSON
case "$(jq -r '.outcome' report.json)" in
  pass)            jq -e '.coverage_status == "complete"' report.json >/dev/null && echo go || echo "go, with gaps" ;;
  fail)            jq -r '.findings[] | select(.blocking) | "\(.rule) \(.file):\(.line) \(.how_to_fix)"' report.json ;;
  not_verified)    jq -r '.coverage_gaps[] | select(.required and (.accepted | not)) | "\(.validator): \(.how_to_resolve)"' report.json ;;
  review_required) jq '[.findings[] | select(.needs_review)], .manual_review' report.json ;;
  error)           jq -r '.error | "\(.code): \(.message)"' report.json ;;
  *)               echo "stop: unknown or missing outcome" ;;
esac
```

A `fail` can come from `can_publish` or from an administrative error with no `blocking` finding in the
security category: then look at all `findings` whose `type` is `error` or `warning`.

## Errors

With `--format json`, an operational error of the four commands (configuration, `--policy` file, scope, GitHub target,
artifact input, `--out` that cannot be written, internal error) prints one JSON document on stdout, besides
the usual line on stderr, and exits `3`:

```json
{
  "schema_version": 3,
  "language": "en",
  "repoguard_version": "x.y.z",
  "outcome": "error",
  "exit_code": 3,
  "error": { "code": "scope.cannot_access", "message": "could not access …: …" }
}
```

`error.code` is stable and does not depend on the language. `error.message` is for people and does not repeat
values from the command line, the repository or your machine (they show as `…`): the full line is on stderr.

A command line that cannot be parsed, and an unknown language in `--lang` or `REPOGUARD_LANG`, are usage
errors: exit `3`, **stderr only**, empty stdout. So always handle an empty or missing document as a failure.

## Fields

### Top level

| Field | Type | Content |
|---|---|---|
| `schema_version` | number | `3` |
| `language` | string | `en`, `pt-BR`, `es`, `fr` or `zh-CN` |
| `repoguard_version` | string | Version of the binary |
| `outcome` | string | See above |
| `exit_code` | number | See above |
| `verdict` | string | Security summary: `safe`, `safe_with_remarks`, `not_verified`, `unsafe` |
| `profile` | string | `poc`, `standard`, `production` |
| `visibility` | string | `public`, `private` |
| `stacks` | string[] | Detected stacks |
| `partial_evaluation` | string[] | Stacks that have no specific check yet |
| `summary` | object | `security` (same as `verdict`), `caveat` (string), `can_publish` (`yes`, `no`, `not_verified`, or null in private), `administrative` (`ok`, `has_findings`, `not_verified`), `administrative_errors`, `administrative_warnings` (numbers) |
| `remarks` | object[] | `code`, `text` |
| `missing_tools` | object[] | `tool`, `version`, `connectors` (string[]) |
| `coverage` | object | `tracked`, `untracked`, `commits`, `refs`, `notes` (numbers), `history` (`complete`, `shallow`, `no_git`, `not_scanned`, `artifact_only`), `root` (folder name), `requested` (string or null), `excluded` (object[] of `code`, `what`, `reason`) |
| `validators` | object[] | See below |
| `findings` | object[] | See below |
| `active_waivers` | object[] | `id`, `scope`, `reason`, `author`, `expires_on`, `package`, `vulnerability`, `host`, `finding`, `approved_on` |
| `policy` | object | `source`: `repository` (`.repoguard.yml`, or the defaults) or `file` (`scan --policy`) |
| `proposed_waivers` | object[] | With `--policy`, the waivers of the repository, **without any effect**. Same fields as `active_waivers`. Empty without `--policy` |
| `allowed_agents` | object[] | `path`, `reason` |
| `disabled` | string[] | Connectors turned off in the configuration |
| `ignored` | object[] | `glob`, `count`, `paths`, `non_ignorable` |
| `github` | object | `validated` (boolean), `note` (string) |
| `not_verified` | object[] | `code`, `validator`, `what`, `reason`, `how_to_resolve`, `accepted` |
| `manual_review` | object[] | `code`, `validator`, `what`, `reason`, `file` (string or null), `line` (number or null) |
| `coverage_status` | string | `complete`, `partial` |
| `coverage_gaps` | object[] | `validator`, `code`, `required` (boolean), `how_to_resolve`, `accepted` (boolean) |
| `missing_databases` | string[] | OSV ecosystems without a database |

### `validators[]`

| Field | Type | Content |
|---|---|---|
| `id`, `tool` | string | Connector and tool |
| `version` | string or null | Tool version |
| `status` | string | `ok`, `has_findings`, `not_verified`, `skipped` |
| `reason`, `reason_code` | string or null | Why it was skipped or not verified |
| `duration_ms`, `items_scanned` | number | |
| `partial` | boolean | It ran and left something unverified |
| `findings_omitted` | number | Findings cut from the list |
| `coverage` | object | `items_scanned`, `excluded` (`code`, `what`, `reason`) |

### `findings[]`

| Field | Type | Content |
|---|---|---|
| `id` | string | Stable id of the finding |
| `rule` | string | Rule id (`repoguard explain <rule>`) |
| `category` | string | `security`, `publication`, `administrative` |
| `level` | string | `info`, `low`, `medium`, `high`, `critical` |
| `type` | string | `error`, `warning`, `info`, `accepted` (by a waiver), `allowed` (agent file) |
| `would_be_type` | string or null | Type without the waiver or permission |
| `file`, `commit` | string or null | |
| `line` | number or null | |
| `group` | string | `tracked`, `untracked`, `history`, `notes`, `github`, `artifact` |
| `evidence` | string | Masked: never the secret value |
| `evidence_code` | string or null | |
| `title`, `why`, `how_to_fix`, `how_to_verify` | string | Texts for people |
| `tool` | string | |
| `waiver` | object or null | `id`, `reason`, `author`, `expires_on`, `package`, `vulnerability`, `host`, `finding`, `approved_on` |
| `context` | string | `production`, `test`, `fixture`, `documentation`, `evidence`, `example`, `generated`, `third_party`, `infrastructure` |
| `confidence` | string | `high`, `medium`, `low` |
| `reason_code` | string or null | Why the treatment changed, for example `test_context` |
| `note` | string or null | The same, for people |
| `occurrences` | number | Occurrences grouped in the finding |
| `blocking` | boolean | An active error that the context does not release; `--fail-on` does not change it |
| `needs_review` | boolean | A person must decide |
