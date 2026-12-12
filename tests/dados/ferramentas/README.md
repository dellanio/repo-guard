# Saídas reais das ferramentas (Plano 2b-1, Tarefa 0)

Cada arquivo é a saída verbatim de uma execução real no Windows x64, em 2026-12-11, com ambiente limpo
(só `PATH`, `SystemRoot`, `TEMP` e `TMP`; `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA` e `XDG_*` numa pasta vazia).
A única edição é trocar o caminho absoluto da pasta de teste por `<PASTA>`. Os testes das Tarefas 4 a 8 leem estes arquivos.
Nenhum contém marcador de supressão. As versões são as fixadas: Opengrep 2.1.0, zizmor 1.33.1, actionlint 1.7.12, Safe Anything 1.2.1.

`<exe>` é o executável da ferramenta. `<alvo>` é a pasta de teste: `.` (com a pasta de trabalho dentro dela) ou o caminho absoluto, como indicado.

## opengrep/

Regras: duas regras locais de teste (`sast.weak-hash` para `hashlib.md5(...)` em Python, `sast.ecb-mode` para `Cipher.getInstance("AES")` em Java).

| Arquivo | Comando | Pasta de teste |
|---|---|---|
| `sarif-com-achados.sarif` | `<exe> scan --config <regras> --no-rewrite-rule-ids --disable-nosem --quiet --no-progress-bar --sarif --output <arq> <alvo absoluto>` | `py/hash.py`, `java/Hash.java` |
| `sarif-com-achados-alvo-relativo.sarif` | mesmo comando, com `<alvo>` = `.` | idem |
| `sarif-sem-achados.sarif` | mesmo comando, alvo absoluto | só `js/ev.js` (nenhuma regra casa) |
| `sarif-arquivo-nao-analisado.sarif` | mesmo comando, alvo absoluto | idem à primeira, mais `py/broken.py` com erro de sintaxe |
| `json-arquivo-nao-analisado.json` | mesmo comando, com `--json` no lugar de `--sarif` | idem à anterior |

Código de saída: 0 em todos (com e sem achados).

## zizmor/

| Arquivo | Comando | Código de saída |
|---|---|---|
| `json-alvo-ponto.json` | `<exe> --offline --no-config --no-ignores --format=json --no-progress .` | 14 |
| `json-alvo-absoluto.json` | mesmo comando, com `<alvo>` absoluto no lugar de `.` | 14 |
| `json-sem-achados.json` | mesmo comando, num workflow limpo (`permissions: {}`, só `run: echo hi`) | 0 |

Pasta de teste: `.github/workflows/inj.yml` (`pull_request_target`, sem bloco `permissions:`, `${{ github.event.issue.title }}` em `run:`)
e `.github/workflows/wr.yml` (`workflow_run`, `runs-on: self-hosted`). Só o stdout é gravado; o stderr traz logs.

## actionlint/

| Arquivo | Comando | Código de saída |
|---|---|---|
| `json-expressao-nao-confiavel.json` | `<exe> -config-file <arquivo com {}> -shellcheck= -pyflakes= -no-color -format '{{json .}}' .github/workflows/inj.yml .github/workflows/wr.yml` | 1 |
| `json-syntax-check.json` | mesmo comando, num `bad.yml` com YAML inválido | 1 |
| `json-sem-achados.json` | mesmo comando, num workflow limpo | 0 |

## safe-anything/

| Arquivo | Comando | Pasta de teste |
|---|---|---|
| `json-achados.json` | `<exe> --offline --include-tests --fail-on never --json .` | `js/ev.js`, `go/tls.go`, `java/Hash.java`, `py/hash.py`, `js/secret.txt` (chave AWS de exemplo da documentação da AWS), `.github/workflows/inj.yml`. Achados `code.*`, `secret.*` e `config.gha-*` |
| `json-sem-achados.json` | idem | só `src/ok.py` |
| `json-unreadable.json` | idem | `src/a.js` e `src/locked.js`, este aberto sem compartilhamento por outro processo, para não poder ser lido (campo `unreadable`) |

Código de saída: 0 em todos (por causa de `--fail-on never`). Em `json-unreadable.json` o stderr trouxe
`warning: the scan did not finish: 1 file or folder could not be read and was not scanned: src/locked.js.`

## osv-scanner/

Saídas do OSV-Scanner 2.7.1 (Plano 2b-2, Tarefa 4), com o próprio README: lá os caminhos viram `{pasta}` e `{base}`.
