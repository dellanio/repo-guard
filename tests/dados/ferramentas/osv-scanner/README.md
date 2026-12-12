# Saídas reais do OSV-Scanner 2.7.1 (Plano 2b-2, Tarefa 4)

Cada par é a saída de uma execução real no Windows x64, em 2026-12-12, com ambiente limpo e a base
offline do OSV numa pasta local. `json-*.json` é o arquivo de `--output-file` (o stdout fica vazio);
`stderr-*.txt` é o stderr da mesma execução. As únicas edições são os marcadores no lugar dos caminhos:

- `{pasta}`: a pasta varrida. No JSON (`source.path`) ela vem absoluta, com `/`; na linha
  `Error during extraction` vem **sem a raiz** (relativa a `C:\`, a raiz da busca do OSV-Scanner);
  nas linhas `Scanned` vem com `\`;
- `{base}`: a pasta da base offline (`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`);
- `{raiz}`: a raiz da busca (`C:\`).

O teste troca `{pasta}` pela pasta de teste na forma certa para cada arquivo. Nenhum arquivo tem
caminho de usuário.

Comando, salvo onde indicado (`<copia>` é a pasta varrida, `<vazio.toml>` um arquivo vazio):

```
osv-scanner scan source --offline --no-call-analysis=all --recursive --no-ignore --all-packages \
  --config <vazio.toml> --format json --output-file <saida.json> <copia>
```

| Par | Pasta varrida | Base | Código |
|---|---|---|---|
| `cargo-vulneravel` | `Cargo.lock` com `time 0.1.43` | completa | 1 |
| `lockfile-ilegivel` | o mesmo `Cargo.lock` e `sub/package-lock.json` truncado | completa | 1 |
| `zip-corrompido` | o mesmo `Cargo.lock` | `crates.io/all.zip` trocado por texto | 127 |
| `misto-sem-base-rubygems` (*) | o mesmo `Cargo.lock` e um `Gemfile.lock` com `rack 2.0.1` | só `crates.io` | 1 |
| `npm-sem-base` (*) | `package-lock.json` v3 com `lodash 4.17.15` | sem `npm` | 127 (JSON com `results: []`) |
| `npm-lodash` (*) | o mesmo `package-lock.json` | com `npm` | 1 (cinco grupos) |
| `nenhum-pacote` (*) | só um `README.md` | — | 128, sem JSON (só o stderr) |
| `nao-lido-e-vazio` | o `Cargo.lock` acima, `sub/package-lock.json` v3 sem pacote e um `Requirements.txt` fixado, que a ferramenta ignora sem aviso (só a linha `Scanned` dos outros dois) | completa | 1 |
| `config-invalida` | o `Cargo.lock` e o `Gemfile.lock` acima, com `--config` apontando para um TOML quebrado | completa | 127, sem JSON (só o stderr) |

(*) Execuções da pesquisa da Tarefa 0 (`docs/superpowers/plans/2026-12-12-plano-2b2-fatos-ferramentas.md`,
seções 1.4 e 1.10), com `--offline --format json --config <vazio.toml>` e o alvo `.`, sem `--recursive`,
`--no-ignore`, `--all-packages` e `--no-call-analysis=all`. O formato do JSON e do stderr é o mesmo;
sem `--all-packages`, só os pacotes com vulnerabilidade aparecem em `packages`.
