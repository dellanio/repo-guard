# Viabilidade das ferramentas e das bibliotecas

Data da verificação: 2026-12-10. Plataformas consideradas: `windows-x64`, `linux-x64`, `linux-arm64`.

## Resumo da decisão

- Os sete scanners têm asset oficial nativo nas três plataformas. Não há lacuna de binário.
- As lacunas são de verificação de integridade (Opengrep e zizmor não publicam arquivo de checksums) e de
  supressão inline (Safe Anything e Trivy não têm opção confirmada para desligá-la). Cada uma tem a limitação
  documentada na seção "Lacunas e limitações".
- O `gix` 0.91.0 cobre todos os itens exigidos (seção "Bibliotecas Rust"). Nenhuma capacidade ficou
  "não confirmada" nele.
- `serde_yaml_ng` 0.10.0 segue como escolha, com ressalva de manutenção lenta; `serde_norway` é a reserva.

## Scanners

Nas seções abaixo, "checksums" quer dizer um arquivo de somas publicado junto da release. O GitHub também exibe um
digest SHA-256 por asset em todas as releases (campo `digest` da API), mas isso não substitui um arquivo assinado
pelo projeto.

### Opengrep

- Versão verificada: v2.1.0 (2026-11-25). Licença LGPL-2.1.
- Assets: `opengrep_windows_x86.zip` (windows-x64; o sufixo `x86` designa x86-64 e o repositório tem workflow
  `build-test-windows-x86.yml`; a arquitetura exata deve ser reconfirmada com `--version` no Plano 2),
  `opengrep_linux_x86` (linux-x64), `opengrep_linux_aarch64` (linux-arm64). O pacote do Windows traz
  `opengrep.exe` e DLLs que precisam ficar juntas.
- Windows: há build nativo oficial, o que justifica a escolha em relação ao Semgrep CE (sem build nativo no Windows).
- Checksums: não há arquivo de somas. Cada asset tem `.sig` e `.cert` (assinatura Cosign), verificáveis com `cosign verify-blob`.
- Saída JSON: sim, `--json` (confirmado no código-fonte da CLI, `Scan_CLI.ml`). Também há SARIF.
- Modo offline: não há flag única. Offline na prática é usar regras locais (`--config <arquivo-ou-pasta>`) e
  `--disable-version-check` (flag presente no código-fonte). Sem regras locais, o scan tenta o registro de regras.
  Telemetria (`--metrics`): não confirmada nesta verificação.
- Desligar a supressão inline: sim, `--disable-nosem` (confirmado no código-fonte da CLI).

### zizmor

- Versão verificada: v1.33.1 (2026-11-22). Licença MIT.
- Assets: `zizmor-x86_64-pc-windows-msvc.zip`, `zizmor-x86_64-unknown-linux-gnu.tar.gz`,
  `zizmor-aarch64-unknown-linux-gnu.tar.gz`.
- Checksums: não há arquivo de somas na release; apenas o digest SHA-256 exibido pelo GitHub por asset.
- Saída JSON: sim, `--format=json` (alias de `json-v1`). Também SARIF.
- Modo offline: sim, `--offline` (ou `ZIZMOR_OFFLINE`). Auditorias que dependem da API do GitHub ficam de fora.
- Desligar a supressão inline: sim, `--no-ignores` (desde a v1.25.0; desliga comentários `# zizmor: ignore[...]` e
  regras de ignorar do `zizmor.yml`).
- Códigos de saída: 0 sem achados; 11 a 14 com achados (por severidade máxima); 1 erro; 3 sem entradas.

### actionlint

- Versão verificada: v1.7.12 (2026-03-30). Licença MIT.
- Assets: `actionlint_1.7.12_windows_amd64.zip`, `actionlint_1.7.12_linux_amd64.tar.gz`,
  `actionlint_1.7.12_linux_arm64.tar.gz`.
- Checksums: sim, `actionlint_1.7.12_checksums.txt`.
- Saída JSON: sim, via modelo: `-format '{{json .}}'` (um array) ou `-format '{{range $err := .}}{{json $err}}{{end}}'`
  (uma linha por erro). Campos: `Message`, `Snippet`, `Kind`, `Filepath`, `Line`, `Column`, `EndColumn`.
- Modo offline: a documentação não trata do assunto; o programa lê arquivos locais e não há flag de rede
  (comportamento sem rede é inferência, não confirmada por documentação). Integrações opcionais: `-shellcheck` e
  `-pyflakes` (valor vazio as desliga; sem o executável instalado, essas verificações não rodam).
- Supressão inline: não existe. Só há `-ignore <regex>` (repetível) e o arquivo de configuração. Não há o que desligar.
  Ponto de atenção: `-ignore` e o arquivo de configuração do repositório alteram o resultado; a invocação do
  repo-guard deve evitar herdar `.github/actionlint.yaml` quando a política exigir (opção `-config-file` com
  arquivo vazio; não confirmada nesta verificação).

### OSV-Scanner

- Versão verificada: v2.7.1 (2026-11-09). Licença Apache-2.0.
- Assets: `osv-scanner_windows_amd64.exe`, `osv-scanner_linux_amd64`, `osv-scanner_linux_arm64`.
- Checksums: sim, `osv-scanner_SHA256SUMS`; também `multiple.intoto.jsonl` (atestação de proveniência).
- Saída JSON: sim, `--format json`.
- Modo offline: sim, `--offline-vulnerabilities` combinado com `--download-offline-databases` (bancos locais já baixados).
  Uma flag `--offline` curta não foi confirmada na documentação lida.
- Supressão inline: não existe. Ignorar vulnerabilidades é por arquivo de configuração (`osv-scanner.toml`); a
  opção `--config` substitui a configuração global. Nada a desligar além de controlar qual configuração é usada.

### Gitleaks

- Versão verificada: v8.30.1 (2026-03-21). Licença MIT.
- Assets: `gitleaks_8.30.1_windows_x64.zip`, `gitleaks_8.30.1_linux_x64.tar.gz`, `gitleaks_8.30.1_linux_arm64.tar.gz`.
- Checksums: sim, `gitleaks_8.30.1_checksums.txt`.
- Saída JSON: sim, `--report-format json` (também csv, junit, sarif, template).
- Modo offline: o programa não faz acesso à rede ao varrer (não há flag); não há banco a baixar. Comportamento
  inferido do desenho da ferramenta, sem trecho de documentação que o afirme.
- Desligar a supressão inline: sim, `--ignore-gitleaks-allow` (ignora comentários `gitleaks:allow`).
  O arquivo `.gitleaksignore` (impressões digitais) é um mecanismo à parte.

### Trivy

- Versão verificada: v0.77.0 (2026-12-01). Licença Apache-2.0.
- Assets: `trivy_0.77.0_windows-64bit.zip`, `trivy_0.77.0_Linux-64bit.tar.gz`, `trivy_0.77.0_Linux-ARM64.tar.gz`.
- Checksums: sim, `trivy_0.77.0_checksums.txt`, com assinatura Sigstore (`.sigstore.json`) por asset.
- Saída JSON: sim, `--format json` (`-f json`).
- Modo offline: sim. O guia de ambiente isolado documenta `--offline-scan` (evita consultas externas, como o Maven
  Central) e `--skip-version-check`/`--disable-telemetry`. As flags `--skip-db-update` e `--skip-check-update` fazem parte da
  mesma abordagem, mas não foram reconfirmadas nesta rodada.
- Supressão inline: existe só para configuração (IaC): comentários `trivy:ignore:<regra>` em Terraform,
  CloudFormation, Helm e Dockerfile. Não existe para vulnerabilidades nem segredos. Não foi encontrada flag para
  desligá-la: classificada como "não confirmada". Arquivos `.trivyignore` e `.trivyignore.yaml` (`--ignorefile`)
  também influenciam o resultado.

### Safe Anything

- Versão verificada: v1.2.1 (2026-12-02), igual à instalada localmente (`safe-anything 1.2.1`, `--version`).
  Origem: repositório público `erkamyaman/safe-anything` (licença MIT), também publicado no crates.io e no npm.
- Assets: `safe-anything-v1.2.1-x86_64-pc-windows-msvc.zip`, `...-x86_64-unknown-linux-gnu.tar.gz`,
  `...-aarch64-unknown-linux-gnu.tar.gz` (há também macOS, fora do escopo). Binário local do Windows presente.
- Checksums: sim, `SHA256SUMS` na release (a cópia local também o traz).
- Saída JSON: sim, `--json`; também `--sarif` e `--sarif-file`.
- Modo offline: sim, `--offline` (pula apenas a checagem de dependências contra o OSV.dev; as regras de código rodam).
- Desligar a supressão inline: não há flag (a ajuda de `--help` não traz nenhuma). Os mecanismos são o comentário
  `safe-anything:ignore` (com ou sem ids de regra), o arquivo `.safe-anything-ignore` e `--baseline`.
  Classificação: sem opção para desligar.
- Outros: `--fail-on` (códigos de saída 0, 1 e 2; 2 = varredura incompleta), `--severity`, `--include-tests`,
  e respeita `.gitignore` dentro da pasta varrida.

Fontes (páginas de release e documentação):

- https://github.com/opengrep/opengrep/releases e https://github.com/opengrep/opengrep (README, `src/osemgrep/cli_scan/Scan_CLI.ml`)
- https://github.com/zizmorcore/zizmor/releases e https://docs.zizmor.sh/usage/
- https://github.com/rhysd/actionlint/releases e https://github.com/rhysd/actionlint/blob/main/docs/usage.md
- https://github.com/google/osv-scanner/releases e https://google.github.io/osv-scanner/usage/
- https://github.com/gitleaks/gitleaks/releases e https://github.com/gitleaks/gitleaks (README)
- https://github.com/aquasecurity/trivy/releases, https://trivy.dev/docs/latest/guide/configuration/filtering/ e
  `docs/guide/advanced/air-gap.md` e `docs/guide/scanner/misconfiguration/config/config.md` do repositório
- https://github.com/erkamyaman/safe-anything/releases, `README.md` e `--help` da versão 1.2.1

## Tabela ferramenta × plataforma

Legenda: S = asset oficial nativo; Ck = checksums publicados (S, ou assinatura/digest no lugar); JSON = saída
JSON; Off = modo offline; Sup = dá para desligar a supressão inline.

| Ferramenta (versão) | windows-x64 | linux-x64 | linux-arm64 | Ck | JSON | Off | Sup |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Opengrep 2.1.0 | S | S | S | Cosign (sem arquivo de somas) | `--json` | regras locais + `--disable-version-check` | `--disable-nosem` |
| zizmor 1.33.1 | S | S | S | só digest do GitHub | `--format=json` | `--offline` | `--no-ignores` |
| actionlint 1.7.12 | S | S | S | S | `-format '{{json .}}'` | não documentado | n/a (não existe inline) |
| OSV-Scanner 2.7.1 | S | S | S | S (+ atestação) | `--format json` | `--offline-vulnerabilities` | n/a (só arquivo de config) |
| Gitleaks 8.30.1 | S | S | S | S | `--report-format json` | sem rede por desenho (inferido) | `--ignore-gitleaks-allow` |
| Trivy 0.77.0 | S | S | S | S (+ Sigstore) | `--format json` | `--offline-scan` e afins | não confirmado |
| Safe Anything 1.2.1 | S | S | S | S | `--json` | `--offline` | sem opção |

## Lacunas e limitações

Não há lacuna de plataforma: nenhum scanner precisa de substituto para `windows-x64`, `linux-x64` ou `linux-arm64`.

| Lacuna | Substituta ou limitação documentada |
| --- | --- |
| Opengrep e zizmor sem arquivo de checksums | Opengrep: verificar a assinatura Cosign (`.sig` e `.cert`) do asset. zizmor: fixar no manifesto do Plano 2 o SHA-256 conferido manualmente na adoção da versão (o digest exibido pelo GitHub serve de conferência cruzada). Limitação: a verificação depende de o manifesto do repo-guard guardar a soma. |
| Safe Anything sem opção para desligar `safe-anything:ignore` | Limitação documentada: o relatório pode omitir achados suprimidos por comentário. Mitigação: sem a opção, o repo-guard não pode afirmar "cobertura sem supressões" para essa ferramenta; os achados dela devem ser marcados como "sujeitos a supressão inline". Também não há equivalente a `--no-ignores`. |
| Trivy sem opção confirmada para desligar `trivy:ignore` | Limitação documentada, de alcance restrito: a supressão inline só vale para achados de configuração (IaC). Mitigação: restringir o uso do Trivy a vulnerabilidades e segredos (`--scanners vuln,secret`), onde não há supressão inline, e deixar `--ignorefile` apontando para um arquivo vazio para neutralizar `.trivyignore`. A neutralização do `.trivyignore.yaml` e a ausência de uma flag para o inline devem ser reconfirmadas no Plano 2. |
| actionlint e OSV-Scanner sem supressão inline | Sem lacuna: não existe mecanismo inline. Para OSV-Scanner, controlar o arquivo de configuração (`--config`); para actionlint, não herdar `-ignore` nem configuração do repositório auditado. |
| Modo offline de actionlint e Gitleaks não documentado | Sem rede por desenho; confirmar com teste em ambiente sem rede no Plano 2 (critério de aceite do manifesto). |
| Arquitetura do asset Windows do Opengrep (`windows_x86`) | Tratado como x86-64 pelo nome e pelo workflow; confirmar com `--version` e `file`/`dumpbin` na adoção. |

## Bibliotecas Rust

### gix (gitoxide)

- Versão verificada: `gix` 0.91.0 (crates.io, atualizada em 2026-11-22). `rust-version` declarada: 1.95
  (a toolchain local é 1.98.1, portanto compatível).
- Fonte: https://docs.rs/gix/0.91.0/gix/ e o código em https://github.com/GitoxideLabs/gitoxide (diretório `gix/src`).

| Capacidade exigida | API confirmada |
| --- | --- |
| Listar arquivos rastreados | `Repository::index_or_empty()` (ou `index()`, `try_index()`, `open_index()`), recurso `index`; as entradas do índice são os arquivos rastreados. Para repositório sem índice, `index_or_load_from_head()`. |
| Listar não rastreados respeitando `.gitignore` (dirwalk) | `Repository::dirwalk(index, patterns, should_interrupt, options, delegate)` e a versão por iterador `Repository::dirwalk_iter(...)`, recurso `dirwalk` (que traz `excludes` e `attributes`). Opções: `dirwalk::Options::emit_untracked(EmissionMode)`, `emit_ignored(Option<EmissionMode>)`, `emit_tracked`, `emit_pruned`. Com `emit_ignored(None)` os ignorados não são emitidos. |
| Detectar repositório raso | `Repository::is_shallow() -> Result<bool>`; também `shallow_commits()` e `shallow_file()`. |
| Percorrer todas as refs, inclusive tags anotadas | `Repository::references()?.all()?` (iterador sobre todas as refs, devolve também as quebradas ou ilegíveis, que o chamador trata); `.tags()`, `.prefixed(...)`, `.local_branches()`. Tag anotada: `Reference::peel_to_id()`, `peel_to_commit()`, `peel_to_tag()`, `into_fully_peeled_id()`. |
| Ler `refs/notes/*` | Duas vias. Refs cruas: `references()?.prefixed("refs/notes/")`. Notas decodificadas: `Repository::notes()` (recurso `notes`, que está nos recursos padrão do crate) devolvendo `note::Platform` com `get(...)`, `refs()`, `default_ref()`. |
| Ler blobs sem filtros nem textconv | `Repository::find_blob(id)` (e `find_object`, `try_find_object`) lê o dado cru do banco de objetos. Filtros e textconv só se aplicam por pipelines explícitos (checkout, diff de worktree, `gix-filter`), que a leitura direta não usa. |

Veredito: todos os seis itens têm API confirmada em 0.91.0. Nenhuma capacidade ficou "não confirmada".
Observações para o Plano 2/Tarefa 4: (a) `dirwalk` exige o recurso `dirwalk`, e a leitura de notas, o recurso `notes`;
convém declarar os recursos explicitamente no `Cargo.toml` em vez de depender dos padrões; (b) o comportamento
em casos de borda (submódulos, links simbólicos, repositório aninhado: `recurse_repositories`) deve ser coberto
por teste na própria Tarefa 4.

### serde_yaml_ng

- Versão verificada: 0.10.0, publicada em 2024-05-26 (crates.io); último commit no repositório
  `acatton/serde-yaml-ng` em 2025-09-14; repositório não arquivado; cerca de 33 milhões de downloads.
- Estado: mantido em ritmo lento (sem release há mais de 18 meses, mas com atividade de commits em 2025).
  Não está abandonado, portanto permanece a escolha.
- Reserva: `serde_norway` 0.9.42 (2024-12-21; último commit em 2025-08, repositório `cafkafk/serde-norway`, não
  arquivado). Não é mais ativo que o primeiro, logo serve só como plano B.
- `serde_yaml` original está marcado como descontinuado (`0.9.34+deprecated`) e não deve ser usado.
- Fontes: https://crates.io/crates/serde_yaml_ng, https://crates.io/crates/serde_norway, https://crates.io/crates/serde_yaml
  e os repositórios citados.
