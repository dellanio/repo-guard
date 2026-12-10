<div align="center">

<img src="assets/logo.png" alt="logo do repo-guard" width="128" />

# repo-guard (repoguard)

**Uma verificação de segurança local, antes de publicar, para repositórios Git: segredos vazados, arquivos proibidos, padrões inseguros de TLS e higiene do repositório, em um só veredito**

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-instalação)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-instalação)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-modelo-de-segurança-e-privacidade)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)

*Rode antes de dar push, antes de abrir o repositório ao público ou no CI. O repo-guard lê o repositório, nunca executa nada que venha dele e diz se é seguro publicar.*

[English](README.md) · **Português** · [Español](README.es.md) · [Français](README.fr.md) · [简体中文](README.zh-CN.md)

</div>

---

## ⚡ O Problema

Um repositório vaza de formas que uma olhada rápida no último commit não mostra:

- Um token apagado no último commit **continua no histórico** e nas Git Notes, e qualquer pessoa que clonar o repositório consegue lê-lo;
- Arquivos `.env`, chaves de assinatura, `local.properties` e artefatos de build vão parar no commit por causa de um `git add .` descuidado;
- Um arquivo de configuração desliga em silêncio a verificação do certificado TLS, reativa o TLS 1.0 ou fixa uma lista de troca de chaves que elimina a proteção pós-quântica;
- Comentários de supressão do Semgrep, do Bandit e de outros scanners silenciam achados sem registro de quem decidiu isso, nem por quê;
- Pastas e transcrições de agentes de IA, `README`/`SECURITY.md` ausentes e um `.gitignore` sem bloco de segredos acabam públicos junto com o código.

Cada um desses casos pede uma ferramenta diferente, uma configuração diferente e um jeito diferente de ler o resultado.

---

## 💡 A Solução: repo-guard

O **repo-guard** (`repoguard`) é um único binário de linha de comando que roda um conjunto de verificações em um repositório e responde a uma pergunta: **isto pode ser publicado?**

1. **Ele inspeciona tudo o que o Git guarda:** a árvore atual, todos os commits do histórico e as Git Notes.
2. **Ele roda verificações nativas e scanners externos com versão fixa** (hoje, o Gitleaks), cada um isolado, offline e com limite de tempo.
3. **Ele aplica uma política:** um perfil (`poc`, `padrao`, `producao`), a visibilidade do repositório (público ou privado) e exceções com prazo (waivers).
4. **Ele entrega um veredito e um código de saída** que o CI pode usar, além de um relatório em texto, JSON ou Markdown.

> **Falha fechada:** uma verificação que não conseguiu rodar nunca aparece como `ok`. Uma ferramenta ausente, uma queda ou um estouro de tempo viram `nao_verificado` (não verificado), e o veredito diz isso.

---

## 🚀 Principais Recursos

- 📦 **Um só binário, escrito em Rust:** sem runtime, sem instalador, sem direitos de administrador. Roda em Windows x64, Linux x64 e Linux ARM64.
- 🛡️ **Nunca executa o repositório analisado:** sem scripts de build, sem hooks, sem o binário `git`. O Git é lido dentro do próprio processo com o [gix](https://github.com/GitoxideLabs/gitoxide).
- 🔌 **Varredura 100% offline:** o `scan` nunca usa a rede. Só o `doctor --install` baixa alguma coisa.
- 🔐 **Ferramentas externas verificadas:** um manifesto embutido fixa a versão, a URL e o SHA-256 de cada ferramenta por plataforma. O hash é conferido antes de o pacote ser aberto; se não bater, nada é instalado.
- 🙈 **Segredos nunca saem do scanner:** o Gitleaks roda com `--redact`, e o relatório mostra `[MASCARADO:gitleaks:<rule>]` no lugar do valor.
- 🚫 **O repositório analisado não consegue desligar verificações:** o `.gitleaks.toml`, o `.gitleaksignore` e as supressões do Gitleaks dentro do código são ignorados. Só valem waivers com autor, motivo e data de validade (90 dias no máximo).
- 🧭 **Sabe se o repositório é público ou privado:** algumas verificações só importam quando o repositório é, ou está para ficar, público.
- 🧩 **Uma pasta por verificação:** cada conector fica em `src/conectores/<id>/` com suas regras em YAML; o catálogo é gerado na compilação. Veja o [guia de conectores](docs/conectores.md).
- 🧾 **Saída legível por máquina:** JSON com `schema_version`, ids de regra estáveis e códigos de saída feitos para o CI.

---

## 🔍 O que o repo-guard verifica

Cada achado tem um id de regra, uma gravidade, uma explicação (`por_que`), uma correção (`como_corrigir`), um jeito de confirmar (`como_verificar`) e fontes primárias. O comando `repoguard explain <regra>` mostra tudo isso.

**Gravidade:** 🔴 Crítica · 🟠 Alta · 🟡 Média · 🔵 Baixa · ⚪ Info · 🌐 = avaliada só para repositórios públicos (`--publico`).

### Disponíveis agora

#### `segredos`: segredos (Gitleaks 8.30.1)

Roda o Gitleaks do manifesto em uma cópia temporária do escopo (árvore, histórico e notas), sem nenhuma configuração vinda do repositório analisado.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `segredos.segredo-no-codigo` | 🔴 | Achar credenciais no código atual: qualquer pessoa com acesso ao repositório pode usá-las. |
| `segredos.segredo-no-historico` | 🔴 | Achar credenciais em commits antigos e nas Git Notes: apagar um segredo no último commit não o tira do histórico. |

#### `arquivos-proibidos`: arquivos que não devem ser versionados

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `arquivos-proibidos.chave-de-assinatura` | 🔴 | Chaves de assinatura e keystores: quem tiver uma pode assinar versões falsas em seu nome. |
| `arquivos-proibidos.env-versionado` | 🟠 | Arquivos `.env` no commit, que costumam guardar credenciais e endereços de infraestrutura. |
| `arquivos-proibidos.google-services-chave-servidor` | 🟠 | Uma chave de servidor do Firebase dentro de um arquivo de configuração de cliente, que permite a outras pessoas abusar do projeto. |
| `arquivos-proibidos.rastro-de-agente` | 🟠 | Pastas e arquivos de agentes de IA (`.claude/`, `AGENTS.md`, `docs/superpowers/`…) que expõem conversas e trabalho interno. |
| `dados-pessoais.termo-privado` | 🟠 | Qualquer termo da sua lista privada de bloqueio (guardada fora de todo repositório) aparecendo no repositório. |
| `arquivos-proibidos.local-properties` | 🟡 | `local.properties`, que traz caminhos da sua máquina e, às vezes, chaves de API. |
| `arquivos-proibidos.artefato-de-build` | 🟡 | Arquivos APK, AAB e JAR no commit, que podem esconder código antigo ou de depuração e incham o repositório. |
| `arquivos-proibidos.config-cliente-cloud` | 🟡 🌐 | `google-services.json`, `GoogleService-Info.plist` e arquivos parecidos que expõem identificadores de projetos na nuvem. |
| `arquivos-proibidos.binario-grande` | 🔵 | Binários grandes que incham o repositório para sempre, mesmo depois de apagados. |

#### `padrao-seguro`: retrocessos em relação aos padrões seguros

Lê a configuração de nginx, Apache, HAProxy, Caddy e Traefik, `go.mod`, `go.work` e `//go:debug`, e `Cargo.toml`. Sem configuração, vale o padrão do runtime e nada é reportado.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `padrao-seguro.verificacao-tls-desligada` | 🟠 | Verificação do certificado TLS desligada: qualquer parte na rede pode se passar pelo servidor e ler ou alterar o tráfego. |
| `padrao-seguro.protocolo-tls-antigo` | 🟡 | SSLv3, TLS 1.0 ou TLS 1.1 ativados (proibidos pela RFC 8996 e pela RFC 9325), ou TLS 1.3 excluído. |
| `padrao-seguro.lista-fixa-de-grupos` | 🟡 | Uma lista fixa de grupos de troca de chaves só com curvas clássicas, que desativa o `X25519MLKEM768` e deixa o tráfego exposto a "capturar agora, decifrar depois". |
| `padrao-seguro.godebug-enfraquece` | 🟡 | Uma configuração `godebug` do Go que desliga a troca de chaves híbrida pós-quântica ou traz de volta um algoritmo fraco. |
| `padrao-seguro.rustls-sem-pos-quantica` | 🔵 | `rustls` compilado só com o provedor `ring`, que negocia apenas grupos clássicos. |

#### `higiene`: higiene do repositório

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `higiene.agente-sem-gitignore` | 🟡 | Uma pasta local de agente que não está ignorada e vai entrar no próximo `git add .`. |
| `higiene.sem-readme` | 🟡 | Sem README: ninguém sabe o que o projeto faz nem como usá-lo. |
| `higiene.gitignore-sem-segredos` | 🟡 | Um `.gitignore` que não ignora arquivos `.env` e chaves. |
| `higiene.readme-incompleto` | 🟡 🌐 | Um README sem as seções de instalação, de compilar e testar ou de limitações. |
| `higiene.env-example-incoerente` | 🟡 🌐 | Variáveis lidas pelo código que não estão no `.env.example`. |
| `higiene.security-md-sem-pvr` | 🟡 🌐 | Um `SECURITY.md` que não aponta para o Private Vulnerability Reporting do GitHub, ou que expõe um e-mail pessoal. |
| `higiene.caminho-fixo-no-build` | 🟡 🌐 | Caminhos absolutos da sua máquina em scripts de build, que impedem outras pessoas de compilar o projeto. |
| `higiene.gitignore-incompleto` | 🔵 | Um `.gitignore` sem blocos para a stack (saída de build, IDE, sistema operacional, capturas). |
| `higiene.sem-security-md` | 🔵 | Sem `SECURITY.md`: quem achar uma falha não sabe como reportar. |
| `higiene.sem-dependabot` | 🔵 | Sem Dependabot ou Renovate para manter dependências e actions em dia. |
| `higiene.sem-ci-em-pr` | 🔵 | Sem CI rodando build e testes nos pull requests. |
| `higiene.sem-contributing` | 🔵 🌐 | Sem `CONTRIBUTING.md` em um projeto público. |
| `higiene.sem-gitattributes` | 🔵 🌐 | Sem `.gitattributes`, então as quebras de linha LF e CRLF causam diffs poluídos entre sistemas. |

#### `ignores-soltos` e `waivers`: exceções sob controle

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `ignores-soltos.comentario-de-supressao` | 🟡 | Comentários que silenciam o Semgrep, o Bandit, o Gitleaks e scanners parecidos sem um waiver que registre o motivo. |
| `waivers.vencido` | 🟡 | Um waiver depois da data de validade: a exceção acabou e a verificação volta a valer. |
| `waivers.invalido` | 🟡 | Um waiver incompleto ou que não corresponde a nenhum achado. |

### No roteiro

Estes conectores já estão no catálogo (então o `repoguard explain` conhece as regras deles), mas ainda não rodam. Até lá, aparecem no relatório como `nao_verificado` ("ainda não disponível"), nunca como `ok`.

<details>
<summary><b>GitHub Actions</b> (<code>actions</code>, 8 regras)</summary>

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `actions.runner-self-hosted` | 🔴 🌐 | Runners self-hosted em um repositório público, onde um PR de fora pode rodar código na máquina do runner. |
| `actions.injecao-de-script` | 🟠 | Expressões `${{ }}` com dados de terceiros dentro de `run:`, que permitem comandos arbitrários. |
| `actions.pull-request-target` | 🟠 | `pull_request_target` fazendo checkout de código não confiável de um PR enquanto tem segredos e acesso de escrita. |
| `actions.workflow-run-inseguro` | 🟠 | Workflows `workflow_run` que confiam em artefatos ou código de um PR não confiável. |
| `actions.permissoes-amplas` | 🟡 | Tokens de workflow com mais permissões do que o necessário. |
| `actions.action-sem-hash` | 🟡 | Actions referenciadas por tag ou branch em vez de hash de commit. |
| `actions.checkout-persiste-credenciais` | 🟡 | `actions/checkout` sem `persist-credentials: false`, deixando o token em `.git`. |
| `actions.sem-permissions-no-topo` | 🔵 | Workflows sem um bloco `permissions:` no nível mais alto. |

</details>

<details>
<summary><b>Configurações do repositório no GitHub</b> (<code>github</code>, 18 regras)</summary>

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `github.runner-self-hosted` | 🔴 🌐 | Runners self-hosted registrados em um repositório público. |
| `github.sem-protecao-da-branch` | 🟠 | Branch padrão sem proteção. |
| `github.force-push-permitido` | 🟠 | Force push permitido na branch protegida. |
| `github.secret-scanning-desligado` | 🟠 | Secret scanning desligado. |
| `github.push-protection-desligado` | 🟠 | Push protection desligado, então pushes com segredos conhecidos não são bloqueados. |
| `github.historico-fora-do-git` | 🟠 🌐 | Issues, PRs, comentários e logs do Actions que ficariam públicos junto com o repositório. |
| `github.exclusao-da-branch-permitida` | 🟡 | A branch protegida pode ser apagada. |
| `github.sem-status-checks` | 🟡 | Sem verificações de status obrigatórias antes do merge. |
| `github.dependabot-desligado` | 🟡 | Alertas e atualizações de segurança do Dependabot desligados. |
| `github.actions-token-com-escrita` | 🟡 | `GITHUB_TOKEN` com acesso de escrita por padrão. |
| `github.fork-pr-sem-aprovacao` | 🟡 🌐 | Workflows de PRs vindos de forks rodando sem aprovação. |
| `github.pvr-desligado` | 🟡 🌐 | Private Vulnerability Reporting desligado. |
| `github.tag-de-release-sem-protecao` | 🟡 🌐 | Tags de release que podem ser movidas para outro código. |
| `github.plano-sem-protecao` | 🟡 | Um repositório privado em plano gratuito, onde a proteção de branch não é aplicada. |
| `github.secret-scanning-sem-extras` | 🔵 🌐 | Secret scanning sem padrões personalizados nem verificação de validade. |
| `github.releases-mutaveis` | 🔵 🌐 | Releases cujos binários podem ser trocados depois de publicados. |
| `github.revisao-humana` | ⚪ | Revisão humana não exigida antes do merge. |
| `github.inventario.*` | ⚪ 🌐 | Inventário antes da publicação de execuções do Actions, issues, PRs, wiki e Pages. |

</details>

<details>
<summary><b>Android</b> (<code>android-manifesto</code>, <code>android-build</code>, <code>android-webview</code>, <code>android-pipeline</code>, <code>android-artefato</code>, 22 regras)</summary>

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `android-manifesto.debuggable` | 🔴 | Um app depurável em produção, aberto a depuradores e à extração de dados. |
| `android-manifesto.cleartext` | 🟠 | `usesCleartextTraffic` permitindo HTTP sem criptografia. |
| `android-manifesto.exported-sem-permissao` | 🟠 | Componentes exportados que qualquer app instalado pode acionar. |
| `android-manifesto.allow-backup` | 🟡 | `allowBackup` copiando os dados do app para fora do aparelho. |
| `android-manifesto.sem-network-security-config` | 🔵 | Sem `networkSecurityConfig` explícito. |
| `android-manifesto.permissao-perigosa` | ⚪ | Permissões perigosas (SMS, notificações, localização) que exigem justificativa e uma política de privacidade. |
| `android-build.senha-de-assinatura-no-git` | 🔴 | Senha e caminho da keystore no `build.gradle`. |
| `android-build.sem-minify` | 🟡 | Builds de release sem `isMinifyEnabled`. |
| `android-build.target-sdk-antigo` | 🟡 | Um `targetSdk` antigo, que perde proteções da plataforma. |
| `android-build.lint-abort-desligado` | 🔵 | Lint configurado para não parar o build diante de problemas graves. |
| `android-webview.allow-file-access` | 🟠 | WebView com `allowFileAccess`. |
| `android-webview.debug-fora-de-debug` | 🟠 | `setWebContentsDebuggingEnabled(true)` em builds de release. |
| `android-webview.ponte-js` | 🟡 | Métodos `@JavascriptInterface` expostos ao JavaScript da página. |
| `android-webview.file-scheme` | 🟡 | WebView carregando URLs `file://`. |
| `android-webview.csp-fraca` | 🟡 | HTML embutido sem uma Content-Security-Policy restritiva. |
| `android-pipeline.release-com-debug` | 🔴 | Um release gerado com uma tarefa `assemble*Debug`. |
| `android-pipeline.fallback-para-debug` | 🔴 | Um pipeline que publica um build de debug quando falta o segredo de assinatura. |
| `android-artefato.certificado-debug` | 🔴 | Um artefato publicado assinado com o certificado de debug. |
| `android-artefato.debuggable` | 🔴 | Um artefato publicado que é depurável. |
| `android-artefato.sem-assinatura-v2-v3` | 🟠 | Um APK assinado só com o esquema v1. |
| `android-artefato.release-antigo-inseguro` | 🟠 🌐 | Releases públicos antigos que continuam inseguros e ainda podem ser baixados. |
| `android-artefato.allow-backup` | 🟡 | Um APK ou AAB publicado com `allowBackup`. |
| `android-artefato.defasado` | 🔵 | Um artefato publicado que difere do código atual. |

</details>

<details>
<summary><b>Dados pessoais, metadados, autores e privacidade</b> (<code>dados-pessoais</code>, <code>metadados</code>, <code>autores</code>, <code>privacidade</code>, 11 regras)</summary>

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `dados-pessoais.documento` | 🟠 | Números de CPF ou CNPJ. |
| `dados-pessoais.dado-real-em-fixture` | 🟠 | Dados pessoais reais dentro de fixtures de teste. |
| `dados-pessoais.chave-pix` | 🟠 | Chaves Pix, que identificam uma pessoa e podem receber pagamentos. |
| `dados-pessoais.email` | 🟡 | Endereços de e-mail pessoais. |
| `dados-pessoais.telefone` | 🟡 | Números de telefone. |
| `dados-pessoais.ip-privado` | 🔵 | Endereços IP privados ou do Tailscale, que revelam o desenho da sua rede. |
| `dados-pessoais.caminho-de-usuario` | 🔵 | Caminhos de usuário como `C:\Users\nome`. |
| `metadados.gps` | 🟠 | Coordenadas de GPS nos metadados de fotos e arquivos. |
| `metadados.autor-serial-ou-caminho` | 🟡 | Nomes de autor, números de série ou caminhos locais nos metadados de arquivos. |
| `autores.email-pessoal` | 🟡 🌐 | Endereços de e-mail pessoais em commits públicos. |
| `privacidade.sem-politica` | 🟡 | Sem política de privacidade onde ela é necessária. |

</details>

<details>
<summary><b>Rastros de IA</b> (<code>rastro-ia</code>, 9 regras)</summary>

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `rastro-ia.transcricao` | 🟠 | Transcrições e dumps de sessões de IA. |
| `rastro-ia.envelope-de-prompt` | 🟠 | Envelopes de prompt ou de sistema (por exemplo `<system-reminder>`) colados em arquivos. |
| `rastro-ia.dialogo` | 🟠 | Diálogos `User:` / `Assistant:` colados no repositório. |
| `rastro-ia.link-de-conversa` | 🟠 | Links públicos de compartilhamento de conversas com IA. |
| `rastro-ia.git-notes` | 🟠 | Conversas guardadas em `refs/notes/*`. |
| `rastro-ia.frase-de-chat` | 🟡 | Frases típicas de resposta de chat (confiança menor). |
| `rastro-ia.mensagem-de-commit` | 🟡 | Mensagens de commit com trechos de conversa. |
| `rastro-ia.trailer-de-agente` | 🟡 🌐 | Trailers `Co-Authored-By` e `Generated with ...` de IA em commits públicos. |
| `rastro-ia.nota-de-conversa` | 🟡 🌐 | Notas internas como "decidido na conversa". |

</details>

<details>
<summary><b>Licenças, dependências e análise estática</b> (<code>licencas</code>, <code>dependencias</code>, <code>sast</code>, <code>padroes</code>)</summary>

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `licencas.sem-licenca` | 🟠 | Sem licença, então ninguém pode usar o código nem contribuir legalmente. |
| `licencas.dependencia-incompativel` | 🟠 | Dependências com copyleft forte (GPL, AGPL) em um projeto permissivo. |
| `licencas.cc-by-sa-sem-atribuicao` | 🟡 🌐 | Trechos CC-BY-SA sem atribuição. |
| `licencas.assets-sem-notice` | 🟡 🌐 | Fontes, ícones, áudio ou modelos de terceiros sem um `NOTICE`. |
| `licencas.nao-spdx` | 🟡 | Uma licença que não é um identificador SPDX reconhecido. |
| `licencas.asset-sem-origem` | 🔵 | Assets sem origem declarada. |
| `dependencias.cve` | conforme a fonte | Dependências com vulnerabilidade conhecida na base OSV. |
| `dependencias.base-desatualizada` | 🔵 | Uma base de vulnerabilidades offline desatualizada. |
| `sast.*` | conforme a fonte | Achados de análise estática do Opengrep. |
| `padroes.*` | conforme a fonte | Padrões de risco em código, configuração ou segredos. |

</details>

---

## 🏗️ Arquitetura e fluxo de dados

```mermaid
flowchart TD
    subgraph Repo ["Repositório analisado (somente leitura)"]
        Tree["Árvore atual"]
        History["Histórico de commits"]
        Notes["Git Notes"]
    end

    subgraph Core ["repo-guard"]
        Scope["Leitor de escopo (gix, no mesmo processo)"]
        Detect["Detecção de stack"]
        Native["Conectores nativos (Rust)"]
        Mat["Cópia temporária do escopo"]
        Tools["Ferramentas externas (versão fixa + SHA-256)"]
        Policy["Política: perfil, visibilidade, waivers"]
    end

    subgraph Out ["Saída"]
        Report["Relatório: texto / JSON / Markdown"]
        Exit["Veredito + código de saída"]
    end

    Tree & History & Notes --> Scope
    Scope --> Detect
    Detect --> Native
    Detect --> Mat
    Mat -->|"isolado, offline, limite de tempo"| Tools
    Native --> Policy
    Tools --> Policy
    Policy --> Report
    Policy --> Exit
```

- **Linguagem:** Rust (edição 2024, MSRV 1.95)
- **Acesso ao Git:** [gix](https://github.com/GitoxideLabs/gitoxide); o binário `git` nunca é chamado
- **Catálogo de regras:** um `conector.yml` por conector, compilado dentro do binário pelo `build.rs`
- **Ferramentas externas:** cada uma roda com ambiente limpo, limite de tempo e saída limitada, a partir de uma pasta de trabalho vazia fora do repositório analisado

---

## 📦 Instalação

Por enquanto, o repo-guard é compilado a partir do código-fonte. Você precisa do Rust estável 1.95 ou mais novo.

```powershell
git clone https://github.com/dellanio/repo-guard.git
cd repo-guard
cargo build --release
```

O binário é `target/release/repoguard` (`repoguard.exe` no Windows). Coloque-o no seu `PATH` e confira a versão:

```powershell
repoguard --version
```

### Ferramentas externas

Alguns conectores precisam de uma ferramenta externa. Hoje, é o Gitleaks, usado pelo `segredos`. Instale o que faltar para a sua plataforma:

```powershell
repoguard doctor --install
```

O `doctor --install` baixa por HTTPS só as ferramentas que faltam, confere o SHA-256 do manifesto embutido antes de abrir o pacote e não instala nada se o hash não bater. Não precisa de direitos de administrador.

| Configuração | Valor |
|---|---|
| Pasta das ferramentas no Windows | `%LOCALAPPDATA%\repoguard\tools` |
| Pasta das ferramentas no Linux | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | Muda a pasta das ferramentas. Só caminhos absolutos: um caminho relativo seria resolvido a partir da pasta atual, que pode ser o repositório analisado. |
| Ferramenta encontrada no `PATH` | Ignorada. Só vale a cópia do manifesto; qualquer outra versão conta como ausente. |

Se uma ferramenta estiver ausente, o `scan` avisa no stderr e continua. Os conectores afetados saem como `nao_verificado`, nunca como `ok`:

```
Falta 1 ferramenta: gitleaks (segredos)
→ rode: repoguard doctor --install
```

---

## ⌨️ Principais comandos

```powershell
# Analisa a pasta atual e imprime um relatório em texto
repoguard scan

# Avalia como um repositório que é (ou está para ficar) público
repoguard scan --publico

# JSON para ferramentas, Markdown para o resumo de um passo do CI
repoguard scan --format json --out report.json
repoguard scan --format markdown

# Perfil mais rigoroso, falhando o build com achados médios ou piores
repoguard scan --profile producao --fail-on medio

# Mostra as stacks detectadas e quais conectores rodariam
repoguard detect

# Explica uma regra: por que importa, como corrigir, como verificar, fontes
repoguard explain segredos.segredo-no-historico

# Cria um .repoguard.yml com o perfil, a visibilidade e o repositório do GitHub
repoguard init --profile padrao --privado

# Registra uma exceção com prazo (90 dias no máximo)
repoguard waiver add --regra higiene.sem-security-md --escopo-repositorio --motivo "Internal tool" --autor "your-name" --expira-em 2027-03-01

# Mostra as ferramentas instaladas e ausentes, a lista de bloqueio, e o perfil e a visibilidade em vigor
repoguard doctor
```

### Opções do `scan`

| Opção | Descrição |
|---|---|
| `[PATH]` | Repositório a analisar (padrão: `.`) |
| `--publico` / `--public` · `--privado` | Visibilidade usada na avaliação. As regras só para repositórios públicos (🌐) rodam com `--publico`. |
| `--profile <poc\|padrao\|producao>` | Perfil de política (padrão: `padrao`, ou o que estiver no `.repoguard.yml`) |
| `--format <text\|json\|markdown>` | Formato do relatório (padrão: `text`) |
| `--out <file>` | Grava o relatório completo em um arquivo e imprime só o resumo |
| `--fail-on <critico\|alto\|medio\|baixo\|never>` | Muda só o limite do código de saída |

### Perfis

| Perfil | Bloqueia a partir de | Conectores obrigatórios |
|---|---|---|
| `poc` | 🔴 Crítica | `segredos` e `arquivos-proibidos` |
| `padrao` *(padrão)* | 🟠 Alta | todo conector que se aplica às stacks detectadas |
| `producao` | 🟡 Média | todos os conectores |

### Códigos de saída

| Código | Significado |
|:---:|---|
| `0` | `seguro` ou `com_ressalvas` (seguro, com ressalvas) |
| `1` | `inseguro`, `pode_publicar = nao`, ou um erro administrativo |
| `2` | `nao_verificado` (não verificado), sem motivo para `1` |
| `3` | Erro de uso ou erro interno do repo-guard |

O `1` vale mais que o `2`.

### Formatos de relatório

`text` é para pessoas, `markdown` serve para um pull request ou para o resumo de um passo do CI, e `json` é para ferramentas. O JSON traz `"schema_version": 2`: `conferir_a_mao` (itens para conferir manualmente) é uma lista de objetos com `validador`, `o_que`, `motivo`, `arquivo` e `linha`, e `ferramentas_ausentes` lista as ferramentas que faltam com `ferramenta`, `versao` e `conectores`.

### Idioma do relatório

Hoje, o relatório, os textos das regras e as mensagens da CLI estão em **português do Brasil**. No roteiro está ter o inglês como idioma padrão, com português, espanhol, francês e chinês simplificado como opções.

---

## 🔒 Modelo de segurança e privacidade

- **Somente leitura:** o repo-guard nunca executa código, scripts, hooks ou arquivos de build do repositório analisado, e nunca chama o binário `git`.
- **Varredura offline:** o `scan` não faz conexões de rede. O `doctor --install` é o único comando que usa a rede, e só busca as URLs do manifesto embutido.
- **Downloads verificados:** só HTTPS, limite de 200 MiB, SHA-256 conferido antes da extração e instalação atômica.
- **Ferramentas isoladas:** as ferramentas externas rodam com o ambiente limpo, limite de tempo de 100 segundos, saída limitada a 64 MiB e uma pasta de trabalho fora do repositório analisado.
- **Segredos mascarados:** os valores dos segredos são mascarados pelo Gitleaks antes de o repo-guard ler o resultado. Nenhum formato de relatório mostra caminhos absolutos.
- **Sem telemetria:** nada é enviado para lugar nenhum. A lista privada de bloqueio fica na sua máquina (`%LOCALAPPDATA%\repoguard\owner-denylist.yml` no Windows, `~/.config/repoguard/owner-denylist.yml` no Linux, ou `REPOGUARD_DENYLIST`).

---

## 🛠️ Compilar e testar

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Os testes que rodam o Gitleaks de verdade só rodam com `REPOGUARD_TESTES_FERRAMENTAS=1`, depois de `repoguard doctor --install`. O CI roda os mesmos passos no Windows e no Linux, depois analisa este repositório com o próprio repo-guard e publica o relatório no resumo da execução. Veja [CONTRIBUTING](CONTRIBUTING.md).

---

## ⚠️ Limitações

- Hoje só rodam `segredos`, `arquivos-proibidos`, `padrao-seguro`, `higiene`, `ignores-soltos` e `waivers`. Os outros conectores aparecem como `nao_verificado` ("ainda não disponível").
- O `padrao-seguro` ainda não lê código-fonte; as regras de código chegam em uma versão futura.
- O `padrao-seguro` não segue um `include` relativo de um arquivo que não seja, ele mesmo, um candidato (por exemplo `include snippets/tls.inc;` no nginx). Um `include` de um arquivo fora do repositório também não é seguido: ele aparece em `cobertura.fora` (fora da cobertura) e não muda o veredito.
- O `segredos` analisa uma cópia temporária achatada do escopo, então as exclusões de pasta padrão do Gitleaks (como `node_modules/` e `vendor/`) não valem. Isso pode acrescentar achados, nunca escondê-los. Arquivos com mais de 5.000.000 de bytes são pulados e listados na cobertura com o motivo.
- Stacks detectadas sem conector próprio resultam em uma avaliação parcial.
- Conteúdo que existe só no histórico (binários grandes, configuração de cliente na nuvem) ainda não é avaliado e aparece em `conferir_a_mao`.
- Por enquanto, relatórios e mensagens existem só em português do Brasil (veja [Idioma do relatório](#idioma-do-relatório)).

---

## 🤝 Como adicionar uma verificação

Todo conector é uma pasta com um `conector.yml` (regras, gravidade, explicações e fontes) e, quando tem código nativo, um `mod.rs`. Comece por `src/conectores/_modelo/` e siga o [guia de conectores](docs/conectores.md).

---

## 📄 Licença

Este projeto é licenciado sob a **Apache License 2.0** (provisória). Veja o arquivo [LICENSE](LICENSE) para os detalhes.
