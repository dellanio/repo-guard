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
  `build-test-windows-x86.yml`; a arquitetura exata deve ser reconfirmada com `--version` na etapa de instalação dos scanners),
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
- Desligar a supressão inline: sim, `--no-ignores` (desde a v1.25.0; desliga os comentários de ignorar do zizmor, `zizmor: ignore` com a lista de regras entre colchetes, e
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
- Desligar a supressão inline: sim, `--ignore-gitleaks-allow` (ignora os comentários de supressão inline).
  O arquivo `.gitleaksignore` (impressões digitais) é um mecanismo à parte.

### Trivy

> **Descartado em 2026-12-12 (Plano 2b-2).** O `licenses` lê os lockfiles em Rust e não usa o Trivy; ele sai da
> v1. Veja a seção "Plano 2b-2". O texto abaixo fica como registro da verificação de 2026-12-10.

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

- Versão verificada: v1.2.1 (2026-12-02), confirmada por `safe-anything --version`, que informa 1.2.1.
  Origem: repositório público `erkamyaman/safe-anything` (licença MIT), também publicado no crates.io e no npm.
- Assets: `safe-anything-v1.2.1-x86_64-pc-windows-msvc.zip`, `...-x86_64-unknown-linux-gnu.tar.gz`,
  `...-aarch64-unknown-linux-gnu.tar.gz` (há também macOS, fora do escopo).
- Checksums: sim, `SHA256SUMS` na release.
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
| Trivy 0.77.0 (descartado, ver Plano 2b-2) | S | S | S | S (+ Sigstore) | `--format json` | `--offline-scan` e afins | não confirmado |
| Safe Anything 1.2.1 | S | S | S | S | `--json` | `--offline` | sem opção |

## Lacunas e limitações

Não há lacuna de plataforma: nenhum scanner precisa de substituto para `windows-x64`, `linux-x64` ou `linux-arm64`.

| Lacuna | Substituta ou limitação documentada |
| --- | --- |
| Opengrep e zizmor sem arquivo de checksums | Opengrep: verificar a assinatura Cosign (`.sig` e `.cert`) do asset. zizmor: fixar no manifesto de scanners o SHA-256 conferido manualmente na adoção da versão (o digest exibido pelo GitHub serve de conferência cruzada). Limitação: a verificação depende de o manifesto do repo-guard guardar a soma. |
| Safe Anything sem opção para desligar `safe-anything:ignore` | Limitação documentada: o relatório pode omitir achados suprimidos por comentário. Mitigação: sem a opção, o repo-guard não pode afirmar "cobertura sem supressões" para essa ferramenta; os achados dela devem ser marcados como "sujeitos a supressão inline". Também não há equivalente a `--no-ignores`. |
| Trivy sem opção confirmada para desligar `trivy:ignore` | Limitação documentada, de alcance restrito: a supressão inline só vale para achados de configuração (IaC). Mitigação: restringir o uso do Trivy a vulnerabilidades e segredos (`--scanners vuln,secret`), onde não há supressão inline, e deixar `--ignorefile` apontando para um arquivo vazio para neutralizar `.trivyignore`. A neutralização do `.trivyignore.yaml` e a ausência de uma flag para o inline devem ser reconfirmadas na etapa de instalação dos scanners. |
| actionlint e OSV-Scanner sem supressão inline | Sem lacuna: não existe mecanismo inline. Para OSV-Scanner, controlar o arquivo de configuração (`--config`); para actionlint, não herdar `-ignore` nem configuração do repositório auditado. |
| Modo offline de actionlint e Gitleaks não documentado | Sem rede por desenho; confirmar com teste em ambiente sem rede na etapa de instalação dos scanners (critério de aceite do manifesto). |
| Arquitetura do asset Windows do Opengrep (`windows_x86`) | Tratado como x86-64 pelo nome e pelo workflow; confirmar com `--version` e `file`/`dumpbin` na adoção. |

## Bibliotecas Rust

### gix (gitoxide)

- Versão verificada: `gix` 0.91.0 (crates.io, atualizada em 2026-11-22). `rust-version` declarada: 1.95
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
Observações para a implementação do escopo: (a) `dirwalk` exige o recurso `dirwalk`, e a leitura de notas, o recurso `notes`;
convém declarar os recursos explicitamente no `Cargo.toml` em vez de depender dos padrões; (b) o comportamento
em casos de borda (submódulos, links simbólicos, repositório aninhado: `recurse_repositories`) deve ser coberto
por teste na própria implementação do escopo.

### serde_yaml_ng

- Versão verificada: 0.10.0, publicada em 2024-05-26 (crates.io); último commit no repositório
  `acatton/serde-yaml-ng` em 2025-09-14; repositório não arquivado.
- Estado: mantido em ritmo lento (sem release há mais de 18 meses, mas com atividade de commits em 2025).
  Não está abandonado, portanto permanece a escolha.
- Reserva: `serde_norway` 0.9.42 (2024-12-21; último commit em 2025-08, repositório `cafkafk/serde-norway`, não
  arquivado). Não é mais ativo que o primeiro, logo serve só como plano B.
- `serde_yaml` original está marcado como descontinuado (`0.9.34+deprecated`) e não deve ser usado.
- Fontes: https://crates.io/crates/serde_yaml_ng, https://crates.io/crates/serde_norway, https://crates.io/crates/serde_yaml
  e os repositórios citados.

## Plano 2a

Data da verificação: 2026-12-10. Esta seção é a fonte de verdade das tarefas do Plano 2a (Gitleaks, regras de
padrão seguro, `doctor --install`). Onde um valor do plano divergia da fonte, vale o que está aqui.

### 1. Gitleaks 8.30.1

- Versão estável mais recente: v8.30.1 (2026-03-21, não é pré-release; API de releases do GitHub). Licença MIT.
- Arquivo de checksums: `gitleaks_8.30.1_checksums.txt`. Os SHA-256 abaixo vieram do arquivo baixado da release e
  conferem com o `digest` que o GitHub exibe para cada asset.

| Plataforma | Asset | SHA-256 |
| --- | --- | --- |
| windows-x64 | `gitleaks_8.30.1_windows_x64.zip` | `d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e` |
| linux-x64 | `gitleaks_8.30.1_linux_x64.tar.gz` | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` |
| linux-arm64 | `gitleaks_8.30.1_linux_arm64.tar.gz` | `e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080` |

- URL base dos assets: `https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/<asset>`.
- Subcomando `dir` existe ("scan directories or files for secrets"). Forma: `gitleaks dir [caminho]`; sem caminho,
  usa `.`. Os dados abaixo vêm de `README.md`, `cmd/root.go`, `cmd/directory.go`, `report/finding.go` e
  `detect/detect.go` da tag v8.30.1.

| Flag | Confirmada | Observação |
| --- | --- | --- |
| `--report-format json` (`-f`) | sim | também csv, junit, sarif, template |
| `--report-path <arquivo>` (`-r`) | sim | `-` escreve no stdout; o arquivo precisa ser gravável, senão o programa aborta |
| `--redact` | sim | **Cuidado:** o valor padrão vem de `NoOptDefVal` (100). Escreva `--redact` ou `--redact=100`; `--redact 100` não passa o valor à flag. Com 100, `Secret` e `Match` do achado saem como `REDACTED` (código `Finding.Redact`) |
| `--no-banner` | sim | |
| `--exit-code <n>` | sim | padrão 1. Erro de execução também sai com 1, então use um valor diferente (por exemplo `--exit-code 2`) para distinguir "achados" de "falha" |
| `--max-target-megabytes <n>` | sim | arquivos maiores são pulados com aviso; 0 = sem limite |
| `--gitleaks-ignore-path <caminho>` (`-i`) | sim | padrão `.`; aceita arquivo ou pasta que contenha `.gitleaksignore` |
| `--ignore-gitleaks-allow` | sim | desliga os comentários de supressão inline |
| `--config <arquivo>` (`-c`) | sim | |

- Precedência da configuração (comentário do código e do README): 1. `--config`/`-c`; 2. variável `GITLEAKS_CONFIG`
  (caminho); 3. variável `GITLEAKS_CONFIG_TOML` (conteúdo; o README lista esta etapa, o texto do plano não);
  4. `(caminho varrido)/.gitleaks.toml`; 5. configuração padrão embutida.
- O `dir` procura `.gitleaks.toml` **somente na raiz do caminho varrido** (`os.Stat(source/.gitleaks.toml)`,
  `viper.AddConfigPath(source)`); não há busca em subpastas. Se o alvo for um arquivo, usa o padrão embutido.
  Consequência: para não herdar a configuração do repositório auditado, passe sempre `--config` com a
  configuração do repo-guard (ou o padrão extraído).
- Armadilha do `.gitleaksignore`: além de `--gitleaks-ignore-path`, o código sempre carrega
  `<caminho varrido>/.gitleaksignore` (e `./.gitleaksignore`, pelo padrão `.`). Não há flag para desligar isso.
  Achados cujo fingerprint esteja no arquivo do repositório auditado somem do relatório. Limitação a documentar,
  como a do Trivy e do Safe Anything (seção "Lacunas e limitações").
- O `dir` **não respeita `.gitignore`** e percorre a árvore inteira com `filepath.WalkDir`, inclusive `.git/`
  (só filtra pela lista de permissões da configuração; o padrão embutido ignora imagens, binários comuns, `go.sum`
  etc.). Links simbólicos são pulados, salvo `--follow-symlinks`. Para varrer só os arquivos rastreados, a
  implementação precisa copiar ou apontar para um conjunto controlado de arquivos, ou aceitar a varredura ampla.
- Relatório JSON: um array de objetos (`json.Encoder`, indentação de um espaço). Sem achados, escreve `[]`
  (o detector inicia a lista com `make([]report.Finding, 0)`). Campos de `report.Finding`: `RuleID`, `Description`,
  `StartLine`, `EndLine`, `StartColumn`, `EndColumn`, `Match`, `Secret`, `File`, `SymlinkFile`, `Commit`, `Link`
  (omitido se vazio), `Entropy`, `Author`, `Email`, `Date`, `Message`, `Tags`, `Fingerprint`, `Fragment` (omitido se
  nulo). `Line` não entra no JSON (`json:"-"`). No `dir`, `Fingerprint` = `<File>:<RuleID>:<StartLine>`; no `git`,
  `<Commit>:<File>:<RuleID>:<StartLine>`.
- Não verificado (não se executou o binário): o conteúdo real de `Fragment` em achados do `dir` e o formato de
  `File` no Windows (barras). Cobrir com teste na tarefa de integração.

Fontes: https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1,
https://github.com/gitleaks/gitleaks/blob/v8.30.1/README.md,
https://github.com/gitleaks/gitleaks/blob/v8.30.1/cmd/root.go,
https://github.com/gitleaks/gitleaks/blob/v8.30.1/cmd/directory.go,
https://github.com/gitleaks/gitleaks/blob/v8.30.1/report/finding.go,
https://github.com/gitleaks/gitleaks/blob/v8.30.1/detect/detect.go,
https://github.com/gitleaks/gitleaks/blob/v8.30.1/sources/files.go.

### 2. Go GODEBUG: chaves que enfraquecem TLS e X.509

Fonte: https://go.dev/doc/godebug (lida em 2026-12-10, com seções até o Go 1.28) e a tabela
https://github.com/golang/go/blob/master/src/internal/godebugs/table.go (campo `Old` = valor do comportamento antigo).

**A lista candidata do plano estava desatualizada.** Cinco das seis chaves foram removidas:

| Chave | Valor que enfraquece | Situação em 2026-12 | Registro |
| --- | --- | --- | --- |
| `tlsmlkem` | `0` | vigente (Go 1.24+) | desliga o híbrido `X25519MLKEM768`. O código usa `tlsmlkem.Value() == "0"` |
| `tlssecpmlkem` | `0` | vigente (Go 1.26+) | desliga `SecP256r1MLKEM768` e `SecP384r1MLKEM1024` |
| `tlssha1` | `1` | vigente (Go 1.25+) | religa assinaturas SHA-1 no TLS 1.2 |
| `x509negativeserial` | `1` | vigente (Go 1.23+) | aceita número de série negativo; o valor `1` vem da tabela (`Old: "1"`), a página só diz "pode ser revertido" |
| `tlsmaxrsasize` | maior que `8192` | vigente (Go 1.22+) | o padrão `8192` limita o tamanho da chave RSA; subir o limite enfraquece (só vale como alerta se o valor passar de 8192) |
| `x509sha256skid` | `0` | vigente (Go 1.25+) | volta a SHA-1 para o SubjectKeyId gerado; fraqueza leve, geração de certificados |
| `tlsdemote256ecc` | `0` | vigente (Go 1.28) | só restaura a ordem antiga de grupos; não enfraquece de fato, não incluir como "enfraquece" |
| `tlskex`, `tlsauth` | `all` | vigente (Go 1.28) | só restringem (`no256ecc`, `pq`); `all` é o padrão. Não enfraquecem |
| `tlsrsakex` | `1` | **removida no Go 1.27** | religava suítes de troca de chave RSA |
| `tls3des` | `1` | **removida no Go 1.27** | religava 3DES |
| `tls10server` | `1` | **removida no Go 1.27** | religava TLS 1.0 e 1.1 no servidor |
| `tlsunsafeekm` | `1` | **removida no Go 1.27** | religava `ExportKeyingMaterial` inseguro |
| `x509sha1` | `1` | **removida no Go 1.24** | religava certificados com assinatura SHA-1 |
| `x509keypairleaf` | `0` | **removida no Go 1.27** | comportamento antigo de `X509KeyPair` |

Decisão para a regra `padrao-seguro.godebug-enfraquece`:

- Lista final de pares chave=valor que a regra deve acusar: `tlsmlkem=0`, `tlssecpmlkem=0`, `tlssha1=1`,
  `x509negativeserial=1`, `x509sha256skid=0`, `tlsrsakex=1`, `tls3des=1`, `tls10server=1`, `tlsunsafeekm=1`,
  `x509sha1=1`. As cinco últimas são chaves removidas (1.24 e 1.27): num `go.mod` ou `//go:debug` com toolchain
  nova, a diretiva é erro de build ("unrecognized setting"); com toolchain antiga ela religa o algoritmo fraco.
  Acuse as duas situações, com a mensagem "chave removida; remova a linha". `tlsmaxrsasize` só acusa se o valor
  numérico passar de 8192.
- Fora da lista: `tlsdemote256ecc`, `tlskex` e `tlsauth`.
- Sintaxe no `go.mod` (https://go.dev/ref/mod#go-mod-file-godebug; gramática em `go.dev/ref/mod`): disponível
  desde o Go 1.23; aceita as formas
  `godebug chave=valor` e bloco `godebug ( chave=valor ... )`, com a chave especial `default=goX.Y`. Caracteres
  proibidos no valor: vírgula e aspas. Só o `go.mod` do módulo principal vale (e o `go.work`, quando há workspace).
- Sintaxe no código (Go 1.21+): linhas `//go:debug chave=valor` antes de `package`, só em pacote `main` (e em
  `*_test.go`, que valem para o main do teste). Em outro contexto são ignoradas e o `go vet` reclama.
- Variável de ambiente `GODEBUG=chave=valor,chave=valor`: configuração de execução, fora do repositório. A regra
  só olha arquivos versionados.
- Efeito indireto (não vira achado desta regra): declarar `go 1.xx` antigo no `go.mod` faz a toolchain ajustar os
  padrões do GODEBUG para o comportamento daquela versão, o que inclui, por exemplo, `tlsmlkem=0` implícito em
  `go 1.23`. A regra de padrão seguro não deve tentar inferir isso.

### 3. rustls

- Versão verificada: `rustls` 0.23.48 (2026-12-03). Features (tag `v/0.23.48`, `rustls/Cargo.toml`): padrão =
  `aws_lc_rs`, `logging`, `prefer-post-quantum`, `std`, `tls12`; opcionais `ring`, `fips`, `custom-provider`,
  `brotli`, `zlib`, `read_buf`, `hashbrown`.
- Nome da feature do provider com o híbrido: **`aws_lc_rs`**; `aws-lc-rs` é um alias declarado de propósito
  (`aws-lc-rs = ["aws_lc_rs"]`, "Alias because Cargo features commonly use `-`"). Os dois nomes valem; uma regra
  que lê `Cargo.toml` deve aceitar os dois (e `fips`, que liga `aws_lc_rs`).
- `prefer-post-quantum` é obsoleta: "no longer has any effect beyond enabling aws_lc_rs".
- O provider `ring` **não** oferece `X25519MLKEM768`: `crypto::ring::kx_group` só exporta `SECP256R1`, `SECP384R1`
  e `X25519`; `ALL_KX_GROUPS` do `ring` = `[SECP384R1, X25519, SECP256R1]`. No provider `aws_lc_rs`, `ALL_KX_GROUPS`
  inclui `X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1`, `X25519`, `SECP256R1`, `MLKEM768`, `MLKEM1024`, e
  `DEFAULT_KX_GROUPS` começa por `X25519MLKEM768`. Desde a 0.23.48, `ring::default_provider()` está
  marcada como `#[deprecated]` com a nota "no support for post-quantum algorithms".
- Critério para `padrao-seguro.rustls-sem-pos-quantica`: dependência `rustls` com `default-features = false` e
  feature `ring`, sem `aws_lc_rs`/`aws-lc-rs`/`fips`/`prefer-post-quantum` (e sem outro provider que ofereça
  o híbrido). Dependências transitivas (como `ureq`, `reqwest`, `tokio-rustls`) escolhem o provider por suas
  próprias features; olhar o `Cargo.lock` mostra se `ring` ou `aws-lc-rs` entrou, mas o `Cargo.toml` sozinho não
  basta para esses casos.

Fontes: https://docs.rs/rustls/0.23.48/rustls/ (seção de features e providers),
https://docs.rs/rustls/0.23.48/rustls/crypto/ring/kx_group/index.html,
https://docs.rs/rustls/0.23.48/rustls/crypto/aws_lc_rs/kx_group/index.html,
https://docs.rs/rustls/0.23.48/rustls/crypto/ring/fn.default_provider.html,
https://github.com/rustls/rustls/blob/v/0.23.48/rustls/Cargo.toml,
https://github.com/rustls/rustls/blob/v/0.23.48/rustls/src/crypto/ring/mod.rs,
https://github.com/rustls/rustls/blob/v/0.23.48/rustls/src/crypto/aws_lc_rs/mod.rs.

### 4. Servidores: diretivas de TLS e regra correspondente

Nomes dos híbridos: nginx, Apache e HAProxy repassam a lista ao OpenSSL, cujo nome IANA é `X25519MLKEM768`
(OpenSSL 3.5 ou mais novo; a partir da 3.5 os nomes não diferenciam maiúsculas); a documentação desses três servidores
não cita os nomes dos híbridos. Caddy escreve `x25519mlkem768`. Traefik usa os nomes do Go: `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. Normalize para comparação sem diferenciar maiúsculas e minúsculas.

| Servidor | Diretiva (escopo) | Padrão | Regra |
| --- | --- | --- | --- |
| nginx | `ssl_ecdh_curve <lista:separada:por:dois-pontos>` (http, server) | `auto` | `lista-fixa-de-grupos` se a lista fixa não tiver `X25519MLKEM768` |
| nginx | `ssl_conf_command Groups ...` (http, server) | sem valor | `lista-fixa-de-grupos` (mesmo critério; comando do OpenSSL, `Curves` é sinônimo) |
| nginx | `ssl_protocols` (http, server) | `TLSv1.2 TLSv1.3` | `protocolo-tls-antigo` se listar `SSLv2`, `SSLv3`, `TLSv1` ou `TLSv1.1` |
| nginx | `proxy_ssl_protocols`, `grpc_ssl_protocols`, `uwsgi_ssl_protocols` (http, server, location) | `TLSv1.2 TLSv1.3` | `protocolo-tls-antigo` (conexão com o upstream) |
| nginx | `proxy_ssl_verify`, `grpc_ssl_verify`, `uwsgi_ssl_verify` `on \| off` | **`off`** | `verificacao-tls-desligada` com `off` explícito. Atenção: a ausência da diretiva em `proxy_pass https://...` também significa sem verificação (padrão `off`); decidir se a regra acusa só o `off` explícito ou também o upstream https sem `proxy_ssl_verify on` |
| Apache httpd | `SSLOpenSSLConfCmd Groups <lista>` ou `Curves` (server, vhost) | sem valor | `lista-fixa-de-grupos` (mesmo critério) |
| Apache httpd | `SSLProtocol [+\|-]protocolo ...` (server, vhost) | `all -SSLv3` | `protocolo-tls-antigo` se resultar em `TLSv1`/`TLSv1.1` habilitados (`all` inclui TLSv1 e TLSv1.1 conforme o OpenSSL; `+TLSv1`, `+TLSv1.1`, `+SSLv3`) |
| Apache httpd | `SSLProxyProtocol [+\|-]protocolo ...` (server, vhost, proxy) | `all -SSLv3` | `protocolo-tls-antigo` (upstream) |
| Apache httpd | `SSLProxyVerify none\|optional\|require\|optional_no_ca` | **`none`** | `verificacao-tls-desligada` com `none` ou `optional_no_ca`; `optional` é fraco e a doc o desaconselha |
| Apache httpd | `SSLProxyCheckPeerName on\|off`, `SSLProxyCheckPeerCN on\|off`, `SSLProxyCheckPeerExpire` | `on` | `verificacao-tls-desligada` com `off` |
| HAProxy | `curves <lista>` (bind e server), `ssl-default-bind-curves`, `ssl-default-server-curves` (global) | sem valor | `lista-fixa-de-grupos` (exemplo da doc: `X25519:P-256`) |
| HAProxy | `ssl-min-ver SSLv3\|TLSv1.0\|TLSv1.1\|TLSv1.2\|TLSv1.3` (bind e server; também em `ssl-default-bind-options` e `ssl-default-server-options`) | `TLSv1.2` (bind) | `protocolo-tls-antigo` se abaixo de TLSv1.2 |
| HAProxy | `force-sslv3`, `force-tlsv10`, `force-tlsv11`; ausência de `no-sslv3`, `no-tlsv10`, `no-tlsv11` (bind e server) | | `protocolo-tls-antigo` para `force-*` antigos (`no-tlsv1x` é o oposto) |
| HAProxy | `verify none\|required` na linha `server` (e `default-server`); `ssl-server-verify none` no global | `required`, salvo `ssl-server-verify` no global | `verificacao-tls-desligada` com `verify none` |
| Caddy | `tls { curves <grupos...> }` (Caddyfile) | padrão moderno, "recomendado não mudar" | `lista-fixa-de-grupos` se a lista não tiver `x25519mlkem768`. Valores aceitos: `x25519mlkem768`, `x25519`, `secp256r1`, `secp384r1`, `secp521r1` |
| Caddy | `tls { protocols <min> [<max>] }` | `tls1.2` a `tls1.3` | `protocolo-tls-antigo` se `<min>` for `tls1.0` ou `tls1.1` |
| Caddy | em `reverse_proxy`, `transport http { tls_insecure_skip_verify }` | desligado | `verificacao-tls-desligada` |
| Caddy | em `reverse_proxy`, `transport http { tls_curves <grupos...> }` | padrão moderno | `lista-fixa-de-grupos` (mesmo critério) |
| Traefik | TLS options: `curvePreferences: [...]` | padrão do Go, com híbridos | `lista-fixa-de-grupos` se a lista tiver só curvas clássicas (`CurveP256`, `CurveP384`, `CurveP521`, `X25519`, ou `secp256r1` etc.); o próprio Traefik avisa em log |
| Traefik | TLS options: `minVersion: VersionTLS10\|VersionTLS11` | | `protocolo-tls-antigo` |
| Traefik | `serversTransport`: `insecureSkipVerify: true` | `false` | `verificacao-tls-desligada` |
| Traefik | `serversTransport`: `minVersion: VersionTLS10\|VersionTLS11` | | `protocolo-tls-antigo` |

Observações:

- A tabela do Apache para `SSLProtocol` merece um teste: o texto confirma `all -SSLv3` como padrão, e `all` cobre
  tudo o que o OpenSSL suportar. A regra deve tratar `SSLProtocol all` (sem `-TLSv1 -TLSv1.1`) como achado só se a
  política decidir assim, porque o Apache 2.4 sobre OpenSSL 3 moderno já bloqueia TLS 1.0/1.1 por nível de
  segurança. Isso não foi confirmado em documentação; deixar `all` como "não acusar", e acusar só o `+TLSv1`,
  `+TLSv1.1`, `+SSLv3` e `TLSv1`/`TLSv1.1` explícitos.
- Para a regra de grupos, só acuse lista **fixa explícita** sem nenhum híbrido. Ausência da diretiva usa o padrão
  do servidor (que inclui o híbrido nas versões novas) e não é achado.
- Apache e nginx dependem da versão do OpenSSL (3.5+) para aceitar o nome do híbrido; uma lista que cita
  `X25519MLKEM768` num OpenSSL antigo causa erro de configuração, não é algo que o repo-guard deva tentar prever.

Fontes: https://nginx.org/en/docs/http/ngx_http_ssl_module.html,
https://nginx.org/en/docs/http/ngx_http_proxy_module.html,
https://nginx.org/en/docs/http/ngx_http_grpc_module.html,
https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html,
https://httpd.apache.org/docs/2.4/mod/mod_ssl.html,
https://docs.haproxy.org/3.2/configuration.html,
https://caddyserver.com/docs/caddyfile/directives/tls,
https://caddyserver.com/docs/caddyfile/directives/reverse_proxy,
https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-options/,
https://doc.traefik.io/traefik/reference/routing-configuration/http/load-balancing/serverstransport/,
https://doc.traefik.io/traefik/security/tls-algorithms/,
https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/ e https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/.

### 5. Cliente HTTP, extração e `toml`

Escolhas, com a versão estável de cada crate em 2026-12-10 (crates.io):

| Uso | Crate | Versão | Configuração |
| --- | --- | --- | --- |
| Cliente HTTP do `doctor --install` | `ureq` | 3.6.0 | recursos padrão (`rustls`, `gzip`) |
| TLS | `rustls` (via `ureq`) | 0.23.48 | provider `aws-lc-rs` (híbrido pós-quântico), raízes `webpki-roots` |
| `.tar.gz` | `flate2` + `tar` | 1.1.11 + 0.4.46 | `flate2` com o backend padrão (`miniz_oxide`, Rust puro) |
| `.zip` | `zip` | 9.9.0 | `default-features = false, features = ["deflate"]` |
| TOML | `toml` | 1.2.3 | recursos padrão, com `serde` |

- Motivo do `ureq` em vez do `reqwest` 0.13.5: bloqueante e pequeno, sem runtime assíncrono; o `doctor --install`
  só baixa alguns arquivos em sequência.
- Compatível com a regra do próprio repo-guard: o `ureq` 3.6.0 usa por padrão o provider `aws-lc-rs`, então o
  binário não cairia na regra `rustls-sem-pos-quantica`. (O recurso `rustls-no-provider` permitiria trocar para
  `ring`, mas isso não é necessário.)
- Verificação por compilação (crate de teste fora do repositório, em `scratchpad/probe`, com `ureq 3.6.0`,
  `flate2`, `tar`, `zip`, `toml`, `sha2`): `cargo build` no host `x86_64-pc-windows-msvc` terminou com sucesso em
  1 min 13 s, **sem cmake, nasm, clang nem gcc no PATH** (só a toolchain MSVC que o `cargo` já usa). O binário
  de teste fez um GET HTTPS real (`200 OK`) ao arquivo de checksums do Gitleaks, leu um trecho e fez o parse de
  `toml`. `cargo tree` mostrou `aws-lc-sys 0.47.0` via `aws-lc-rs 1.19.0`. Consulta ao OSV
  (`api.osv.dev`) para as versões acima de `tar`, `zip`, `flate2`, `ureq`, `rustls`, `toml` e `aws-lc-sys`:
  nenhuma vulnerabilidade conhecida.
- Por que não precisou de cmake e nasm no Windows: a feature `aws_lc_rs` do `rustls` já liga
  `aws-lc-rs/prebuilt-nasm`, que usa objetos NASM prontos no Windows x86-64 quando o NASM não está instalado.
  Se um dia o NASM estiver no ambiente, o build o usa. CMake nunca é exigido em build não FIPS. O guia do
  aws-lc-rs resume: build não FIPS exige só compilador C/C++; CMake, bindgen e Go "never required".
- Linux x64 e Linux ARM64: o CI atual (`.github/workflows/ci.yml`) **não faz compilação cruzada**; compila em
  `ubuntu-latest` (x64) e no runner nativo `ubuntu-24.04-arm` (job `testes-arm64`, só com repositório público).
  Em build nativo o aws-lc-sys só precisa do compilador C (`gcc`/`cc`) que os runners já trazem. O alvo
  `aarch64-unknown-linux-gnu` consta como suportado no guia de plataformas do aws-lc-rs (bindings pré-gerados
  universais, sem bindgen). **Não foi compilado aqui** (sem toolchain ARM64 na máquina); a confirmação fica para o
  CI do ARM64 na primeira execução.
- Se um dia houver compilação cruzada x64 para ARM64 (por exemplo num workflow de release): além do alvo do
  rustup (`rustup target add aarch64-unknown-linux-gnu`), instalar `gcc-aarch64-linux-gnu` e apontar o linker
  e o `CC_aarch64_unknown_linux_gnu` para ele. Isso é o requisito geral de C cruzado do aws-lc-sys; não foi
  testado nem encontrado em trecho específico da documentação do aws-lc-rs e não se aplica ao CI atual.
- Cuidado na extração (tarefa de instalação): `tar` e `zip` devem extrair só para dentro da pasta de destino
  (`Entry::unpack_in` do `tar`; `ZipFile::enclosed_name` do `zip`), rejeitando `..` e caminhos absolutos, e o
  SHA-256 do arquivo baixado deve ser conferido antes de extrair.
- O `Cargo.toml` do repositório não foi alterado nesta tarefa.

Fontes: https://crates.io/crates/ureq, https://github.com/algesten/ureq/blob/3.6.0/Cargo.toml e `README.md`,
https://crates.io/crates/rustls, https://crates.io/crates/flate2, https://crates.io/crates/tar,
https://crates.io/crates/zip, https://crates.io/crates/toml,
https://github.com/aws/aws-lc-rs/blob/main/aws-lc-rs/README.md,
https://aws.github.io/aws-lc-rs/requirements/index.html, https://aws.github.io/aws-lc-rs/platform_support.html.

### 6. Fontes primárias por regra de segurança

Todas as URLs abaixo foram abertas em 2026-12-10 (HTTP 200) e o trecho citado foi conferido na página.

| Regra | URLs | O que a fonte diz |
| --- | --- | --- |
| `segredos.segredo-no-codigo` | https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html; https://cwe.mitre.org/data/definitions/798.html; https://developer.android.com/privacy-and-security/security-tips | OWASP: segredos embutidos no código e em arquivos de configuração são o problema que a gestão de segredos resolve; CWE-798 (credenciais embutidas); Android: "Never commit API keys to your source code repository" |
| `segredos.segredo-no-historico` | https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository; https://github.com/newren/git-filter-repo; https://git-scm.com/docs/git-notes | GitHub: remover dado sensível do histórico (com `git-filter-repo`) e a orientação de primeiro revogar ou girar o segredo antes de reescrever o histórico; `git-notes`: notas ficam em `refs/notes/*` (padrão `refs/notes/commits`), fora do commit, e por isso exigem tratamento próprio |
| `arquivos-proibidos.chave-de-assinatura` | https://developer.android.com/studio/publish/app-signing; https://developer.android.com/build/build-variants | "The app signing key is private and must be kept secret"; ao carregar o keystore de um arquivo local, "don't add this file to source control"; "Keep your keystore and private key in a safe and secure place" |
| `arquivos-proibidos.env-versionado` | https://12factor.net/config; https://docs.github.com/en/get-started/git-basics/ignoring-files; https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html | 12-Factor: credenciais de serviços externos pertencem à configuração do ambiente, não ao código; GitHub: para ignorar arquivo já versionado é preciso desfazer o rastreio (`git rm --cached`) antes de ignorá-lo |
| `arquivos-proibidos.google-services-chave-servidor` | https://firebase.google.com/docs/projects/api-keys; https://firebase.google.com/docs/admin/setup; https://docs.cloud.google.com/docs/authentication/api-keys | **Nuance:** o Firebase diz que chaves de API de serviços Firebase (as do `google-services.json`) "are OK to include in code or checked-in config files", se restritas. O que não pode ir ao repositório é chave de servidor/conta de serviço: o guia do Admin SDK manda guardar o JSON da chave privada com segurança. A regra deve mirar chave de conta de serviço ou chave sem restrição, não o `google-services.json` comum |
| `arquivos-proibidos.local-properties` | https://developer.android.com/build; https://developer.android.com/build/build-variants; https://developer.android.com/privacy-and-security/security-tips | Android: `local.properties` guarda propriedades locais do ambiente de build (`sdk.dir`, `ndk.dir`...) e "is reserved for properties specific to the Android Gradle plugin"; ao usá-lo para segredos de assinatura, "don't add this file to source control". Não há frase que mande ignorá-lo em geral: o fundamento é ser arquivo por máquina |
| `arquivos-proibidos.artefato-de-build` | https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases; https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github | GitHub: Releases servem para empacotar software e links para binários; arquivos acima de 100 MiB são bloqueados e a orientação é usar Git LFS ou Releases. Não há doc oficial dizendo que APK/AAB no Git "escondem código de debug": esse argumento é do catálogo, o que a fonte sustenta é o tamanho e o uso de Releases |
| `padrao-seguro.verificacao-tls-desligada` | https://cwe.mitre.org/data/definitions/295.html; https://pkg.go.dev/crypto/tls#Config; as páginas de cada servidor (seção 4) | CWE-295 (validação de certificado imprópria); Go: com `InsecureSkipVerify` o `crypto/tls` aceita qualquer certificado e nome, "susceptible to machine-in-the-middle attacks"; Caddy: `tls_insecure_skip_verify` "insecure and vulnerable to man-in-the-middle attacks"; HAProxy: "critically important to verify server certificates"; nginx `proxy_ssl_verify` padrão `off`; Apache `SSLProxyVerify` padrão `none` |
| `padrao-seguro.protocolo-tls-antigo` | https://www.rfc-editor.org/rfc/rfc8996.html; https://www.rfc-editor.org/rfc/rfc9325.html; as páginas de cada servidor (seção 4) | RFC 8996: "TLS 1.0 MUST NOT be used" e "TLS 1.1 MUST NOT be used"; RFC 9325 (BCP 195): implementações "MUST NOT negotiate SSL version 2" nem 3 |
| `padrao-seguro.lista-fixa-de-grupos` | https://www.rfc-editor.org/rfc/rfc10024.html; https://csrc.nist.gov/pubs/fips/203/final; https://doc.traefik.io/traefik/security/tls-algorithms/; https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-options/; https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/; https://caddyserver.com/docs/caddyfile/directives/tls | RFC 10024 (Standards Track): define `X25519MLKEM768`, `SecP256r1MLKEM768` e `SecP384r1MLKEM1024` para TLS 1.3 (o rascunho `draft-ietf-tls-ecdhe-mlkem` virou o RFC 10024); FIPS 203 (ML-KEM); Traefik: ao definir `curvePreferences` só com curvas clássicas a conexão fica exposta a "harvest now, decrypt later"; Caddy: "recommended to not change the defaults"; OpenSSL 3.5: a lista padrão tem `X25519MLKEM768` primeiro |
| `padrao-seguro.godebug-enfraquece` | https://go.dev/doc/godebug; https://go.dev/ref/mod#go-mod-file-godebug; https://github.com/golang/go/blob/master/src/internal/godebugs/table.go | Documentação oficial das chaves, versões e sintaxe (seção 2) |
| `padrao-seguro.rustls-sem-pos-quantica` | https://docs.rs/rustls/0.23.48/rustls/; https://docs.rs/rustls/0.23.48/rustls/crypto/ring/fn.default_provider.html; https://docs.rs/rustls/0.23.48/rustls/crypto/aws_lc_rs/kx_group/index.html; https://www.rfc-editor.org/rfc/rfc10024.html | Providers e features do rustls; `ring::default_provider` "Deprecated since 0.23.48: no support for post-quantum algorithms"; o provider `aws_lc_rs` expõe `X25519MLKEM768` |

Limites desta tabela: o catálogo (`src/catalogo.rs`) não tem ainda as cinco regras `padrao-seguro.*`; os ids vêm do
plano. Para `arquivos-proibidos.google-services-chave-servidor` e `arquivos-proibidos.artefato-de-build`, a
fonte oficial sustenta parte da justificativa do catálogo, não toda (ver as notas na própria linha); a tarefa que
escrever o texto da regra deve ajustar o `por_que` ao que a fonte diz.

## Plano 2b-1

Data da verificação: 2026-12-11, no Windows 11 x64. Esta seção é a fonte de verdade das Tarefas 1 a 9 do Plano 2b-1
(Opengrep, Safe Anything, zizmor e actionlint). Onde um valor do plano divergia do que as ferramentas fizeram, vale o que está aqui.

Método: os 12 assets da tabela "Fatos fixados" foram baixados das URLs exatas, e o SHA-256 de todos bateu antes de extrair.
Os quatro assets do Windows foram extraídos e executados numa árvore de teste fora do repositório, com ambiente limpo
(só `PATH`, `SystemRoot`, `TEMP` e `TMP`) e `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA` e `XDG_*` apontando para uma pasta vazia.
Nenhuma ferramenta tinha `GH_TOKEN` ou `GITHUB_TOKEN`. Depois de todas as execuções a pasta pessoal continuou vazia.
As saídas gravadas estão em `tests/dados/ferramentas/` (ver o `README.md` de lá; caminhos trocados por `<PASTA>`).
Nos itens abaixo, "confirmado no Windows" vale para as execuções acima; o Linux só teve soma e tipo de arquivo conferidos,
então todo fato de execução fica "não conferido no Linux".

### Assets: soma e conteúdo

Os 12 SHA-256 batem com a tabela. Conteúdo real:

| Asset | Conteúdo |
|---|---|
| `opengrep_windows_x86.zip` | na raiz, sem pasta: `opengrep.exe` (204.674.378 bytes) + as 6 DLLs previstas (`libgcc_s_seh-1.dll`, `libgmp-10.dll`, `libpcre2-8-0.dll`, `libstdc++-6.dll`, `libwinpthread-1.dll`, `libzstd-1.dll`) |
| `opengrep_linux_x86` | ELF 64-bit x86-64, estático, strip (não é arquivo compactado) |
| `opengrep_linux_aarch64` | ELF 64-bit aarch64, estático, strip |
| `zizmor-x86_64-pc-windows-msvc.zip` | só `zizmor.exe` na raiz |
| `zizmor-*-unknown-linux-gnu.tar.gz` (x64 e arm64) | só `zizmor` na raiz |
| `actionlint_1.7.12_windows_amd64.zip` | `actionlint.exe` na raiz, mais `README.md`, `LICENSE.txt`, `docs/*`, `man/actionlint.1` |
| `actionlint_1.7.12_linux_{amd64,arm64}.tar.gz` | `actionlint` na raiz, mais os mesmos arquivos extras |
| `safe-anything-v1.2.1-x86_64-pc-windows-msvc.zip` | pasta de topo `safe-anything-v1.2.1-x86_64-pc-windows-msvc/` com `safe-anything.exe`, `README.md`, `LICENSE`, `CHANGELOG.md` |
| `safe-anything-v1.2.1-{x86_64,aarch64}-unknown-linux-gnu.tar.gz` | pasta de topo com o nome do asset sem extensão, com `safe-anything`, `README.md`, `LICENSE`, `CHANGELOG.md` |

Todos os membros e caminhos do manifesto do plano estão certos. O `tar` lista a pasta de topo do Safe Anything como entrada própria
(`.../`), e o `zip` também; o extrator precisa aceitar entradas de pasta.

### Q1. Opengrep: SARIF em arquivo, `ruleId` e código de saída

Comando (regras locais em `<regras>`):

```
opengrep scan --config <regras> --no-rewrite-rule-ids --disable-nosem --quiet --no-progress-bar --sarif --output <arq> <alvo>
```

- `--sarif-output <arq>` existe ("Save a copy of the SARIF output to a file"), mas **a saída de texto dos achados continua indo para o stdout**,
  mesmo com `--quiet` (o texto de 3 achados saiu: `java\Hash.java` / `error  sast.ecb-mode` / `7: Cipher c = ...`). Com `--sarif --output <arq>`
  o stdout e o stderr ficam vazios e o SARIF vai inteiro para o arquivo. **Para o repo-guard, a forma certa é `--sarif --output <arq>`.**
- `ruleId` com `--no-rewrite-rule-ids`: o id do YAML, sem prefixo (`"ruleId":"sast.weak-hash"`; sem a flag, o prefixo seria o caminho da pasta de regras).
  O nível da regra vem em `runs[0].tool.driver.rules[].defaultConfiguration.level` (`error` para `ERROR`, `warning` para `WARNING`).
- Código de saída: **0 com achados e 0 sem achados** (e 0 com arquivo não analisado). Sem `--error`, o código nunca indica achado.
- Sem achados o SARIF traz `"results":[]`, `"executionSuccessful":true` e `toolExecutionNotifications:[]`. As regras seguem listadas em `tool.driver.rules`.

Conclusão: usar `--sarif --output`, ler `results[]`; exit 0 é o único código de "rodou" (os demais são erro).

### Q2. Opengrep: `.gitignore` e `.semgrepignore`

Pasta de teste sem `.git`, com `.gitignore` listando `py/ignored.py` e `.semgrepignore` com `*`:

- Com `.semgrepignore` com `*`: `results: []`, `paths.scanned: []`, exit 0. **O arquivo esconde tudo**, em silêncio.
- Sem `.semgrepignore` e com o `.gitignore`: `py/ignored.py` **foi analisado e gerou achado**. Logo o 2.1.0 **não lê `.gitignore`** em pasta sem `.git`
  (o mesmo com `--no-git-ignore`; a nota do CHANGELOG, "`.gitignore` files are no longer read", se confirma para esse caso).
- Com `.semgrepignore` presente, `--semgrepignore-filename .nonexistent-ignore` e `--x-ignore-semgrepignore-files` trazem os arquivos de volta (a segunda imprime aviso de flag `--x-`).
  Como o repo-guard retém `.semgrepignore` na materialização, nenhuma das duas é necessária; a retenção é o controle.
- Com `--disable-nosem` o comentário de supressão inline é ignorado: sem a flag, a linha com o marcador não gerou achado; com a flag, gerou.

Conclusão: a retenção de `.semgrepignore` é obrigatória e suficiente; `.gitignore` não afeta o Opengrep numa cópia sem `.git`.

### Q3. Opengrep: arquivo não analisado e trecho no SARIF

Arquivo `py/broken.py` com `def broken(:`. O SARIF registra em `runs[0].invocations[0]`:

```json
"toolExecutionNotifications":[{"descriptor":{"id":"Syntax error"},"level":"warning","message":{"text":"Syntax error at line <PASTA>\\py\\broken.py:1:\n `:` was unexpected"}}]
```

- **Só há texto**: o caminho vem dentro de `message.text`, sem campo estruturado, e `executionSuccessful` continua `true`.
  O JSON (`--json`) traz o mesmo erro estruturado em `errors[]` (`{"code":3,"level":"warn","type":"Syntax error","path":"...","message":"..."}`).
- O arquivo com erro de sintaxe **continua em `paths.scanned`** no JSON. Esse campo não prova análise bem-sucedida.
- Erro só aparece para arquivo cuja linguagem tem alguma regra carregada (um `go/broken.go` com erro não gerou aviso porque as regras de teste eram Python e Java).
- Trecho: `runs[0].results[].locations[0].physicalLocation.region.snippet.text` existe, com a linha inteira (por exemplo `"    return hashlib.md5(data).hexdigest()"`),
  além de `startLine`, `endLine`, `startColumn` e `endColumn`. **O repo-guard não deve copiar esse trecho para o relatório** (a evidência é a mensagem da regra).
- Formato do caminho: `artifactLocation.uri` é o caminho do sistema, **não é URI `file://`**: com alvo absoluto vem absoluto com `\` (`C:\...\py\hash.py`),
  com alvo `.` vem relativo sem `./` (`py\hash.py`). `uriBaseId` é `"%SRCROOT%"` nos dois casos.

Conclusão: para saber que um arquivo não foi analisado, ler `toolExecutionNotifications[].message.text` (e extrair o caminho do texto), ou usar o JSON `errors[].path`.
O validador declarativo, que só aceita SARIF, precisa tratar qualquer notificação de nível `warning` ou `error` como cobertura incompleta (`manual_review` ou `not_verified`).

### Q4. Opengrep: pasta pessoal e processos filhos

- Depois de todas as execuções (incluindo uma sobre 4.000 arquivos Python, 70 s, SARIF de 57 MB) a pasta pessoal isolada ficou **vazia**. Nenhuma variável além das de isolamento foi necessária.
- Processos filhos: uma sonda por instantâneo de processos a cada 0,2 s, durante os 70 s, **não viu nenhum descendente** do `opengrep.exe`
  (o paralelismo é interno ao processo). Isso é amostragem, não garantia; a árvore ainda deve ser morta no timeout, como o plano já prevê.
- `opengrep --version` imprime `2.1.0` e sai com 0. Não executei em máquina sem rede: a afirmação "não toca a rede" continua inferida do código (`--config` local).

### Q5. zizmor: caminhos, `dangerous-triggers`, `excessive-permissions`, códigos

Comando: `zizmor --offline --no-config --no-ignores --format=json --no-progress <alvo>`. Funcionam juntas.

- `verbatim_path` no Windows: com alvo `.` é `.\\.github\\workflows\\inj.yml` (JSON; o caminho real é `.\.github\workflows\inj.yml`);
  com alvo absoluto é **misto**: `C:/Users/.../pasta\\.github\\workflows\\inj.yml` (barras `/` no prefixo do alvo e `\` depois).
  O normalizador precisa aceitar `.\`, `./`, `\` e `/` misturados.
- Local principal: o achado tem um local com `symbolic.kind == "Primary"`; a linha é `concrete.location.start_point.row + 1` (0-based confirmado: `template-injection` em `row: 8` é a linha 9 do arquivo).
- `dangerous-triggers`, `determinations`: `{"confidence":"Medium","severity":"High","persona":"Regular"}`, `desc` = `use of fundamentally insecure workflow trigger`. A diferença entre os gatilhos está só na anotação do local `Primary`:
  `pull_request_target is almost always used insecurely` e `workflow_run is almost always used insecurely`. **Não há campo próprio com o gatilho**; o repo-guard lê o gatilho do workflow (como o plano já diz) ou casa a anotação.
- `excessive-permissions` sem bloco `permissions:`: `severity: Medium`, `confidence: Medium`, `desc` = `overly broad permissions`, anotação do `Primary` = `default permissions used due to no permissions: block`, localizado na chave do job (`row: 4`).
- `template-injection`: `severity: High`, `confidence: High`, `desc` = `code injection via template expansion`, anotação `may expand into attacker-controllable code`, linha do `run:`.
- Outros achados dessa árvore: `artipacked` (Medium), `unpinned-uses` (High, `action is not pinned to a hash (required by blanket policy)`). O `self-hosted-runner` **não saiu** no perfil `regular` para `runs-on: self-hosted` (é auditoria de persona mais alta).
- Códigos de saída: **14** com o achado mais grave `High`; **0** com `[]` (arquivo `json-sem-achados.json`); **3** numa pasta sem workflow (`error: no inputs collected` no stderr, stdout vazio).
- Configuração do repositório: com um `zizmor.yml` que desliga `template-injection`, **sem `--no-config` o achado some**; com `--no-config` ele volta. Confirma que `--no-config` é necessário.
- `--no-ignores` **não esconde nada, só marca**: um `template-injection` com comentário de ignore inline saiu com `"ignored": true` (sem a flag, não saiu). **O repo-guard deve contar o achado mesmo com `ignored: true`.**
- stdout é só o JSON. O stderr traz logs (`INFO`, e `WARN` do `github-env` com um bloco de depuração enorme); `-qq` deixa o stderr vazio, `-q` ainda deixa o `WARN`.
  Acrescentar `-qq` aos argumentos evita que o limite de saída capturada seja consumido por log.
- A pasta pessoal ficou vazia.

### Q6. actionlint: `-config-file`, expressão não confiável, saída

- `-config-file` com `{}` é aceito. **Um arquivo de zero byte também é aceito** (mesmo resultado). Manter `{}` por segurança.
- Expressão não confiável (`${{ github.event.issue.title }}` em `run:`), `kind: "expression"`:

  ```json
  {"message":"\"github.event.issue.title\" is potentially untrusted. avoid using it directly in inline scripts. instead, pass it through an environment variable. see https://docs.github.com/en/actions/reference/security/secure-use#good-practices-for-mitigating-script-injection-attacks for more details","filepath":".github/workflows/inj.yml","line":9,"column":24,"kind":"expression","snippet":"      - run: echo \"${{ ... }}\"\n    ^~~~","end_column":47}
  ```

  O texto contém `is potentially untrusted` (em minúsculas), como o plano supõe.
- YAML inválido: `{"message":"could not parse as YAML: did not find expected '-' indicator","filepath":".github/workflows/bad.yml","line":6,"column":6,"kind":"syntax-check",...}`.
- Códigos de saída: 0 sem problema (`[]`), 1 com problema (inclusive `syntax-check`), 2 para opção inexistente (`flag provided but not defined`).
- `filepath`: igual ao argumento quando relativo (`.github/workflows/inj.yml`, com `/`); com argumento absoluto e a pasta de trabalho dentro dele, vem relativo à pasta de trabalho e com `\` (`.github\workflows\inj.yml`).
  Normalizar `\` e `/`.
- `-shellcheck= -pyflakes=` aceitos; nada foi gravado na pasta pessoal.

### Q7. Safe Anything: saída, caminhos e regras de pular arquivo

Comando: `safe-anything --offline --include-tests --fail-on never --json .`.

- Código de saída: **0 com achados** (com `--fail-on never`); **1** sem `--fail-on never` e com achado `high` (padrão `--fail-on high`).
- **`--fail-on never` também faz o código ser 0 quando a varredura ficou incompleta.** Com um arquivo que não pôde ser lido (aberto sem compartilhamento por outro processo)
  o JSON trouxe `"unreadable":["src/locked.js"]`, o stderr trouxe `warning: the scan did not finish: 1 file or folder could not be read and was not scanned: src/locked.js.` e o exit foi **0**;
  sem `--fail-on never` o mesmo cenário saiu com **2** (`error: the scan did not finish: ...`). No código (`main.rs`) o exit 2 só existe quando `fail_on` está definido.
  Logo o repo-guard deve ler `unreadable`, `lockfiles_too_large`, `lockfiles_binary` e `tracked_files_unlisted` do JSON, não o código de saída.
- Caminhos em `findings[].path`: relativos à pasta varrida, **sempre com `/`** no Windows (`.github/workflows/inj.yml`, `go/tls.go`), sem `./`.
- Ids vistos: `config.gha-pull-request-target` (medium), `config.gha-script-injection` (high), `code.tls-verify-off` (medium), `code.weak-hash` (low), `code.eval` (high), `secret.aws-access-key` (critical).
  `snippet` vem com o segredo mascarado (`AWS_KEY = "AKIA****"`), mas o plano já manda usar só `message`.
  `config.gha-unpinned-action` não saiu para `actions/checkout@v4`.
- Sem achados: `{"findings":[],"files_scanned":1,...,"dependency_check":{"status":"skipped"}}`. Com `--offline`, `dependency_check.status` é `skipped`.
- `.safe-anything-ignore` com `*` esconde tudo (`files_scanned: 0`, exit 0). `.gitignore` é lido **mesmo sem `.git`** (`require_git(false)`): um arquivo listado nele não foi varrido.
  A retenção desses dois arquivos na materialização é, portanto, necessária.
- Supressão inline: o comentário de supressão do próprio Safe Anything, com o id `code.eval`, suprimiu o achado (sem flag para desligar), como o plano já documenta como limitação.
- Regras de pular arquivo (código-fonte na tag v1.2.1, `src/engine.rs`; todas conferidas por execução):
  - Pastas, em qualquer nível: `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `.next`, `.venv`, `venv`, `__pycache__`, `Pods`, `.gradle`, e `worktrees` quando o pai é `.claude`. (`build/` e `node_modules/` confirmados.)
  - Tamanho: `MAX_BYTES = 2 * 1024 * 1024` = **2.097.152 bytes**; arquivo com esse tamanho entra, com 1 byte a mais é **pulado em silêncio** (não entra em `files_scanned` nem em `unreadable`). Lockfile tem limite de 64 MiB (`MAX_LOCK_BYTES`) e vai para `lockfiles_too_large`.
  - Nome: `*.min.js` e as extensões `map`, `jsonl`, `log`.
  - Extensões de binário (por extensão, sem abrir): `png jpg jpeg gif webp ico icns bmp tif tiff avif heic psd woff woff2 ttf otf ttc zip jar gz tgz bz2 xz zst 7z rar mp3 mp4 m4a mov wav flac exe dll class wasm pyc`.
  - Detecção de binário: se os primeiros 8.192 bytes têm um byte zero, o arquivo é binário e é pulado (exceto UTF-16 com marca de ordem de bytes, que é decodificado). Binário que não é lockfile some sem registro. Um `bin.js` com bytes zero foi pulado.
  - Links simbólicos e outros não-arquivos: ignorados (`is_file()`).
  - Lista: `.gitignore` e `.safe-anything-ignore` (em qualquer nível, ancestrais incluídos).
- Pasta pessoal: ficou **vazia**. Atenção: o Safe Anything executa o binário `git` (`git ls-files -z -c -i --exclude-standard`, `current_dir(raiz)`) a partir do `PATH`,
  em toda varredura que não é de um único arquivo. Numa pasta sem `.git` isso devolve "not a git repository" e é aceito; se o `git` faltar também é aceito.
  Se a cópia ficasse dentro de um repositório Git, ou se o `git` reclamasse de dono da pasta, o campo `tracked_files_unlisted` apareceria (e o exit 2 sem `--fail-on never`). Não testei esses dois casos.

### Q8. Argumentos finais para as Tarefas 5 a 8

Todos testados juntos com ambiente limpo; `<pasta>` é a cópia materializada, `<saida>` o arquivo de saída, `<cfg>` um arquivo com `{}`.

| Ferramenta | Argumentos |
|---|---|
| Opengrep | `scan --config <regras> --no-rewrite-rule-ids --disable-nosem --quiet --no-progress-bar --sarif --output <saida> <pasta>` |
| zizmor | `--offline --no-config --no-ignores --format=json --no-progress -qq <pasta>`; saída no stdout (JSON); exit 0, 11 a 14 e 3 como descrito |
| actionlint | `-config-file <cfg> -shellcheck= -pyflakes= -no-color -format {{json .}} <arquivos dos workflows>`; saída no stdout |
| Safe Anything | `--offline --include-tests --fail-on never --json <pasta>`; saída no stdout |

Observações para as tarefas:

- Opengrep: o plano previa `--sarif-output {saida}`; isso deixa o texto dos achados no stdout. Usar `--sarif --output {saida}`. `--quiet` e `--no-progress-bar` não são
  estritamente necessários com `--output`, mas não prejudicam. Exit 0 é o único código de "rodou".
- zizmor: passar a pasta; `.` não é necessário (com a pasta de trabalho na cópia e `.`, os caminhos saem `.\...`). Aceitar `ignored: true` como achado.
- actionlint: passar os arquivos de workflow explicitamente (caminho relativo à pasta de trabalho), pois sem argumento ele procura o repositório a partir do cwd.
- Safe Anything: `--fail-on never` esconde a varredura incompleta do código de saída; usar os campos do JSON.

### Limites desta conferência

- Linux: só soma e tipo de arquivo. Nada foi executado no Linux x64 nem no ARM64.
- Opengrep: não executado sem rede.
- Safe Anything: não testado dentro de um repositório Git nem com `git` ausente do `PATH`.
- A árvore de teste era pequena; os tempos do Opengrep (70 s para 4.000 arquivos Python) vêm de uma máquina e não valem como limite.

## Plano 2b-2

Data da verificação: 2026-12-12, no Windows 11 x64. Esta seção resume os fatos do OSV-Scanner 2.7.1 e do Trivy 0.77.0
que decidiram o desenho dos conectores `dependencies` e `licenses`. O detalhe, com as saídas gravadas, está em
`docs/superpowers/plans/2026-12-12-plano-2b2-fatos-ferramentas.md`.

### Decisão: o Trivy sai da v1 (Dellanio, 2026-12-12)

Rodando offline numa cópia, o Trivy só acha licença de dependência em `package-lock.json` v2/v3 e `composer.lock`. Nos
demais ecossistemas (Go, Maven, Gradle, pip, NuGet) ele lê caches da máquina (`GOPATH`, `~/.m2`, `~/.gradle`,
site-packages, `~/.nuget`), então o resultado depende do computador e não do repositório. Ele também lê `trivy.yaml` e
`.trivyignore` do diretório de trabalho (que pode reclassificar licenças) e, sem flags, manda telemetria anônima. O
repo-guard lê os dois lockfiles direto em Rust e embute os textos SPDX. Resultado: o `licenses` não tem ferramenta
externa, e a lacuna "Trivy sem opção confirmada para desligar `trivy:ignore`" deixa de existir. Os scanners da v1 passam a
ser seis (Opengrep, zizmor, actionlint, OSV-Scanner, Gitleaks e Safe Anything). Trivy para contêineres e IaC continua
no roadmap posterior à v1.

### OSV-Scanner 2.7.1

- **Versão:** v2.7.1 (2026-11-09), a mais recente estável. Checksums em `osv-scanner_SHA256SUMS`. Binário solto de cerca
  de 59 MB (Windows x64).
- **Offline:** existe `--offline` (liga `--offline-vulnerabilities` e `--no-resolve`). Só `--offline-vulnerabilities`
  não basta: a resolução transitiva de `pom.xml` e `requirements.txt` vai ao deps.dev. `--no-call-analysis=all` é
  obrigatório, senão ele roda `go`/govulncheck. Com a rede bloqueada por proxy falso, nenhuma conexão foi vista.
- **Base local:** `<pasta>/osv-scalibr/<Ecossistema>/all.zip`, com o nome do ecossistema sensível a maiúsculas. Os 8
  ecossistemas do repo-guard somam cerca de 312 MB (o npm é o maior, ~224 MB, porque traz os `MAL-*`).
  URL: `https://osv-vulnerabilities.storage.googleapis.com/<Ecossistema>/all.zip`.
- **Integridade:** o servidor não assina os zips. Offline, o OSV-Scanner só exige um zip válido, e ignora em silêncio o
  JSON de dentro que não faz parse. A conferência do repo-guard (abrir o zip e ler todas as entradas, com o CRC32)
  pega download corrompido, não adulteração.
- **Base ausente não interrompe:** o ecossistema é pulado, o erro sai só no stderr e o JSON não marca a falta. O código
  de saída é 1 se houve achado em outro ecossistema, senão 127. O repo-guard confere antes que há zip para cada
  ecossistema presente e lê o stderr (`could not load db for <Eco> ecosystem`).
- **Pacotes maliciosos:** `MAL-*` não tem `severity`, e `max_severity` sai `""`. O repo-guard trata todo `MAL-*` como
  crítico, e não como baixo.
- **Avisos informativos:** advisories como o "unmaintained" do RustSec também saem, sem nota, e viram `dependencies.cve`
  de nível baixo (a auto-varredura do repo-guard mostra um: chrono 0.4.45, RUSTSEC-2026-0543).
- **Gradle:** `gradle.lockfile` e `buildscript-gradle.lockfile` são lidos. Os lockfiles por configuração de
  `gradle/dependency-locks/` não são, e o módulo sai como "formato não suportado". `pom.xml` só dá as dependências
  diretas com versão literal.
- **Configuração do alvo:** `osv-scanner.toml` do repositório é retido (`coverage.tool_config_withheld`), e o repo-guard
  passa uma configuração vazia, para a árvore avaliada não esconder CVE com `[[IgnoredVulns]]`.

### Licenças sem ferramenta

- **Textos SPDX:** 21 textos de `spdx/license-list-data` v3.29.0, embutidos no binário. O repositório não declara licença
  explícita; o crédito vai no `NOTICE` do projeto, como cortesia.
- **Licença do projeto:** reconhecida por coeficiente de Dice sobre bigramas de palavras, com limiar 0,90.
- **Licenças das dependências:** só `package-lock.json` / `npm-shrinkwrap.json` (v2/v3) e `composer.lock` trazem o campo.
  Os demais ecossistemas ficam `not_verified` parcial (só em modo público).
