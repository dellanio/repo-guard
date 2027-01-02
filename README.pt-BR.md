<div align="center">

<img src="assets/logo.png" alt="logo do repo-guard" width="128" />

# repo-guard (repoguard)

**Um portão local de segurança e privacidade antes de publicar repositórios Git: segredos e histórico, arquivos proibidos, padrões seguros, padrões de código de risco, GitHub Actions, dependências e licenças, origem e hash dos pacotes, dados pessoais, autores e rastros de IA, caracteres invisíveis, metadados ocultos, política de privacidade, código Android e APK/AAB publicados, e configurações do repositório no GitHub, em um só veredito**

[![Release](https://img.shields.io/github/v/release/dellanio/repo-guard?style=flat)](https://github.com/dellanio/repo-guard/releases)
[![CI](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-download-e-primeiros-passos)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-download-e-primeiros-passos)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-modelo-de-segurança-e-privacidade)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)
[![Checks](https://img.shields.io/badge/Checks-131%20rules%20%C2%B7%2025%20connectors-6f42c1.svg?style=flat)](#visão-geral)

*Rode antes de dar push, antes de abrir o repositório ao público ou no CI. O repo-guard lê o repositório, nunca executa nada que venha dele e diz se é seguro publicar.*

[English](README.md) · **Português** · [Español](README.es.md) · [Français](README.fr.md) · [简体中文](README.zh-CN.md)

</div>

---

## ⚡ O Problema

Um repositório vaza de formas que uma olhada rápida no último commit não mostra:

- Um token apagado no último commit **continua no histórico** e nas Git Notes, e qualquer pessoa que clonar o repositório consegue lê-lo;
- Arquivos `.env`, chaves de assinatura, `local.properties` e artefatos de build vão parar no commit por causa de um `git add .` descuidado;
- Um APK assinado com a chave de debug acaba anexado a um Release público porque um workflow, em silêncio, volta para o build debug quando falta o segredo de assinatura;
- Um arquivo de configuração desliga em silêncio a verificação do certificado TLS, reativa o TLS 1.0 ou fixa uma lista de troca de chaves que elimina a proteção pós-quântica;
- Um projeto Gradle ou npm sem lockfile é analisado como "limpo" por uma ferramenta que nunca leu as suas dependências;
- E-mails pessoais, caminhos de usuário e CPFs ficam no histórico, coordenadas de GPS se escondem em capturas de tela, e pastas e transcrições de agentes de IA vão no commit junto com o código;
- GitHub Actions fixadas por tag ou abertas a injeção de script, branch principal sem proteção e secret scanning desligado;
- Comentários de supressão do Semgrep, do Bandit e de outros scanners silenciam achados sem registro de quem decidiu isso, nem por quê.

Cada um desses casos pede uma ferramenta diferente, uma configuração diferente e um jeito diferente de ler o resultado. E uma ferramenta que não consegue verificar algo costuma não dizer nada.

---

## 💡 A Solução: repo-guard

O **repo-guard** (`repoguard`) é um único binário de linha de comando que roda um conjunto de verificações em um repositório e responde a uma pergunta: **isto pode ser publicado?**

O repo-guard traz **25 conectores e 131 regras** em quatro comandos: `repoguard scan` (o repositório, offline), `repoguard github check` (as configurações do repositório no GitHub), `repoguard github content` (o que ele publica fora do Git) e `repoguard artifact check` (arquivos APK e AAB publicados).

1. **Ele inspeciona tudo o que o Git guarda:** a árvore atual, todos os commits do histórico e as Git Notes.
2. **Ele roda verificações nativas e scanners externos com versão fixa** (Gitleaks, Opengrep, Safe Anything, zizmor, actionlint e OSV-Scanner), cada um isolado, offline e com limite de tempo.
3. **Ele aplica uma política:** um perfil (`poc`, `standard`, `production`), a visibilidade do repositório (público ou privado) e exceções com prazo (waivers).
4. **Ele entrega um veredito e um código de saída** que o CI pode usar, além de um relatório em texto, JSON ou Markdown.

> **Falha fechada:** uma verificação que não conseguiu rodar nunca aparece como `ok`. Uma ferramenta ausente, uma queda ou um estouro de tempo viram `not_verified` (não verificado), e o veredito diz isso.

---

## 📸 Exemplo de relatório

Um trecho real de `repoguard scan --format text`, executado em um pequeno repositório de demonstração com um `.env` commitado (valor inventado), um arquivo nginx que habilita TLS 1.0, um workflow com uma action sem hash fixo e sem `SECURITY.md` nem licença. O trecho foi reduzido para leitura (`[...]` marca linhas omitidas). As ferramentas externas não estavam instaladas nessa execução, então o relatório também mostra a falha fechada: `secrets` fica `not_verified`, nunca `ok`. O veredito é `unsafe` (código de saída `1`).

```text
repoguard 1.0.0 — perfil standard, visibilidade: privada
Stacks: github_actions

Segurança: inseguro
Publicação: não se aplica (repositório privado)
Administrativo: ok

== Críticas — Segurança (5) ==
[high] error — forbidden-files.committed-env — .env
    Arquivo `.env` versionado
    evidência: .env
    como corrigir: Remova o arquivo do Git, ponha `.env` no `.gitignore` e mantenha só um `.env.example` com placeholders.
[medium] warning — actions.unpinned-action — .github/workflows/ci.yml:7
    Action não fixada por hash
    evidência: actions/checkout@v4
    como corrigir: Fixe cada action pelo hash SHA de 40 caracteres do commit, deixando a versão em comentário.
[medium] warning — secure-defaults.legacy-tls-protocol — deploy/nginx.conf:3
    Protocolo TLS antigo habilitado ou TLS 1.3 excluído
    evidência: ssl_protocols TLSv1
    como corrigir: Remova a configuração explícita e use o padrão do servidor, ou liste só `TLSv1.2` e `TLSv1.3` (mínimo TLS 1.2, com TLS 1.3 permitido).
[...]

== Críticas — Publicação (1) ==
[high] warning — licenses.missing-license — tracked
    Repositório sem licença
    evidência: nenhum arquivo de licença (LICENSE, LICENCE, COPYING ou UNLICENSE) na raiz do repositório
    como corrigir: Adicione um arquivo `LICENSE` com uma licença SPDX escolhida por você.

== Críticas — Administrativa (5) ==
[low] warning — hygiene.missing-security-md — tracked
    Sem `SECURITY.md`
    evidência: nenhum SECURITY.md na raiz ou em .github/
    como corrigir: Crie o `SECURITY.md` com o canal de reporte e o que esperar.
[...]

== Não verificado ==
- [secrets] validador inteiro: gitleaks 8.30.1 não está instalado na pasta de ferramentas do repo-guard; rode `repoguard doctor --install`
[...]
```

Use `--lang pt-BR|es|fr|zh-CN` para outro idioma, e `--format json` ou `--format markdown` para ferramentas e resumos de CI (veja [Formatos de relatório](#formatos-de-relatório)). Quando uma verificação obrigatória não é feita, o resumo começa com uma linha `Cobertura:` que cita os conectores, qualquer que seja o veredito.

---

## 🚀 Principais Recursos

- 📦 **Um só binário, escrito em Rust:** sem runtime, sem instalador, sem direitos de administrador. Roda em Windows x64, Linux x64 e Linux ARM64.
- 🛡️ **Nunca executa o repositório analisado:** sem scripts de build, sem hooks, sem o binário `git`. O Git é lido dentro do próprio processo com o [gix](https://github.com/GitoxideLabs/gitoxide).
- 🔌 **Varredura offline por padrão:** o `scan` nunca usa a rede, a não ser com `--github DONO/REPO`; o `github.repo` do `.repoguard.yml` sozinho nunca o deixa online. Fora isso, só o `github check` (que lê `api.github.com`) e o `doctor` (`--install` e `--update-db`) usam a rede.
- 🔐 **Ferramentas externas verificadas:** um manifesto embutido fixa a versão, a URL e o SHA-256 de cada ferramenta por plataforma. O hash é conferido antes de o pacote ser aberto; se não bater, nada é instalado.
- 🙈 **Segredos nunca saem do scanner:** o Gitleaks grava só a regra, o arquivo, a linha e a coluna de cada achado, nunca o valor, e o relatório mostra `[REDACTED:gitleaks:<rule>]` no lugar dele.
- 🚫 **O repositório analisado não consegue desligar verificações em silêncio:** o `.gitleaks.toml`, o `.gitleaksignore` e as supressões do Gitleaks dentro do código são ignorados. `disabled:` e `ignored:` no `.repoguard.yml` existem, mas o que eles tiram da varredura sai como `not_verified` (código `2`), nunca como `safe`. Para aceitar, use um waiver com autor, motivo e data de validade (90 dias no máximo).
- 🧭 **Sabe se o repositório é público ou privado:** algumas verificações só importam quando o repositório é, ou está para ficar, público.
- 🧩 **Uma pasta por verificação:** cada conector fica em `src/conectores/<id>/` com suas regras em YAML; o catálogo é gerado na compilação. Veja o [guia de conectores](docs/connectors.md).
- 🧾 **Saída legível por máquina:** JSON com `schema_version`, ids de regra estáveis e códigos de saída feitos para o CI.
- 🏷️ **Releases verificáveis:** cada [Release](https://github.com/dellanio/repo-guard/releases) traz `SHA256SUMS`, um SBOM CycloneDX e uma atestação de proveniência do build, que você confere com `gh attestation verify`.
- 🐙 **`github check`:** lê as configurações do repositório pela REST API do GitHub: proteção de branch e rulesets, secret scanning e push protection, Dependabot, token do Actions, runners, tags de release, code scanning, chaves de deploy, webhooks, exigência de SHA e colaboradores externos.
- 📱 **`artifact check`:** inspeciona o APK e o AAB que de fato foram publicados (certificado de debug, flag debuggable, esquemas de assinatura), e não só o código-fonte.
- 🌍 **Relatórios em 5 idiomas:** English, Português (pt-BR), Español, Français e 简体中文, com `--lang`.

---

## 🧰 Ferramentas que o repo-guard instala e executa

Além das verificações próprias, escritas em Rust dentro do binário, o repo-guard instala e executa os programas de terceiros abaixo. A lista é completa: nada mais é baixado ou executado, o binário `git` nunca é chamado e nenhum código do repositório varrido é executado.

| Ferramenta | Versão | Usada por | O que faz ali | Tamanho instalado (Windows x64) | Licença | Instalada por |
|---|:---:|---|---|---|---|---|
| [Gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | `secrets` | Segredos na árvore, em todo o histórico e nas Git Notes | 22 MB | MIT | `doctor --install` |
| [Opengrep](https://github.com/opengrep/opengrep) | 2.1.0 | `sast`, `secure-defaults` (código da aplicação) | Criptografia fraca e retrocessos de TLS em Go, Python, JS/TS, Java/Kotlin e C#, com regras escritas para o repo-guard | 200 MB | LGPL-2.1 | `doctor --install` |
| [Safe Anything](https://github.com/erkamyaman/safe-anything) | 1.2.1 | `patterns` | Padrões de risco em código e configuração | 5 MB | MIT | `doctor --install` |
| [zizmor](https://github.com/zizmorcore/zizmor) | 1.33.1 | `actions` | Auditorias de segurança dos workflows do GitHub Actions e da configuração do Dependabot | 36 MB | MIT | `doctor --install` |
| [actionlint](https://github.com/rhysd/actionlint) | 1.7.12 | `actions` | Erros de sintaxe e de tipo nos workflows | 6 MB | MIT | `doctor --install` |
| [OSV-Scanner](https://github.com/google/osv-scanner) | 2.7.1 | `dependencies` | Vulnerabilidades conhecidas e pacotes maliciosos nos lockfiles, contra a base OSV local | 57 MB | Apache-2.0 | `doctor --install` |
| apksigner | do seu Android SDK | `android-artifact` | Esquemas de assinatura e certificado dos `.apk` publicados | — | Apache-2.0 | **não é instalado**: usado só se estiver no `PATH` ou no `build-tools` do SDK (`ANDROID_HOME`, `ANDROID_SDK_ROOT`); sem ele, essa parte fica `not_verified` |
| Base OSV (dados, não é programa) | atualizada por você | `dependencies` | Um zip por ecossistema (npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io, NuGet) | ~312 MB | por fonte dos dados ([osv.dev](https://osv.dev)) | `doctor --install`, `doctor --update-db` |

**Como são instaladas:** `repoguard doctor --install` baixa só o que falta, por HTTPS, do Release no GitHub de cada projeto. Um manifesto compilado no binário fixa a versão, a URL e o SHA-256 de cada pacote por plataforma; o hash é conferido antes de abrir o arquivo, e se não bater nada é instalado. Não precisa de administrador. Uma cópia da mesma ferramenta no `PATH` é ignorada.

**Como são executadas:** cada ferramenta roda como processo separado, com ambiente limpo, limite de tempo, saída limitada e a árvore de processos filhos encerrada no fim, a partir de uma pasta temporária fora do repositório varrido (vazia, ou só com essa cópia), sobre uma cópia dos arquivos do escopo. A configuração de ferramentas do próprio repositório varrido (`.gitleaks.toml`, `.gitleaksignore`, regras de Semgrep/Opengrep e afins) nunca é passada às ferramentas, e cada ferramenta roda no modo offline quando tem um (zizmor, OSV-Scanner, Safe Anything) e só com regras locais (Opengrep, Gitleaks).

**Quando falta uma ferramenta:** os conectores que dependem dela saem como `not_verified`, nunca `ok`, e o veredito diz isso. Pastas, tamanhos e variáveis de ambiente estão em [Ferramentas externas](#ferramentas-externas) e [Base de vulnerabilidades](#base-de-vulnerabilidades).

---

## 🔍 O que o repo-guard verifica

Cada achado tem um id de regra, uma gravidade, uma explicação (`why`), uma correção (`how_to_fix`), um jeito de confirmar (`how_to_verify`) e fontes primárias. O comando `repoguard explain <regra>` mostra tudo isso.

**Gravidade:** 🔴 Crítica · 🟠 Alta · 🟡 Média · 🔵 Baixa · ⚪ Info · 🌐 = avaliada só para repositórios públicos (`--public`).

### Visão geral

| Conector | O que cobre | Motor | Quando roda | Regras |
|---|---|---|---|:---:|
| [`secrets`](#secrets-segredos-gitleaks-8301) | Credenciais no código atual, no histórico e nas Git Notes | Gitleaks 8.30.1 | sempre | 2 |
| [`forbidden-files`](#forbidden-files-arquivos-que-não-devem-ser-versionados) | Chaves, `.env`, artefatos de build, pastas de agentes e outros arquivos que não devem ser versionados | nativo | sempre | 9 |
| [`secure-defaults`](#secure-defaults-retrocessos-em-relação-aos-padrões-seguros) | Verificação TLS desligada, TLS antigo, listas fixas de troca de chaves, padrões enfraquecidos | nativo + Opengrep 2.1.0 | sempre | 5 |
| [`hygiene`](#hygiene-higiene-do-repositório) | README, `SECURITY.md`, `.gitignore`, Dependabot, CI em pull requests e outras bases do repositório | nativo | sempre | 13 |
| [`loose-suppressions`](#loose-suppressions-e-waivers-exceções-sob-controle) | Comentários que silenciam scanners sem registro do motivo | nativo | sempre | 1 |
| [`waivers`](#loose-suppressions-e-waivers-exceções-sob-controle) | Exceções com prazo vencidas ou inválidas | nativo | sempre | 2 |
| [`sast`](#sast-criptografia-fraca-opengrep-210) | Hashes e cifras fracos, modo ECB (regras escritas para o repo-guard) | Opengrep 2.1.0 | sempre | 3 |
| [`patterns`](#patterns-padrões-de-risco-safe-anything-121) | Padrões de risco em código e configuração | Safe Anything 1.2.1 | sempre | 1 |
| [`actions`](#actions-workflows-do-github-actions-zizmor-1331-e-actionlint-1712) | Actions sem hash fixo, injeção de script, gatilhos de risco, permissões amplas | nativo + zizmor 1.33.1, actionlint 1.7.12 | workflows do GitHub Actions detectados | 9 |
| [`dependencies`](#dependencies-vulnerabilidades-conhecidas-osv-scanner-271) | Vulnerabilidades conhecidas e pacotes maliciosos nos lockfiles (base OSV offline) | OSV-Scanner 2.7.1 | sempre | 2 |
| [`supply-chain`](#supply-chain-de-onde-vêm-as-dependências-sem-ferramenta-externa) | Origem de pacotes insegura ou desconhecida, dependência Git sem commit fixo, hash ausente, Gradle Wrapper sem verificação e scripts de instalação | nativo | sempre | 6 |
| [`licenses`](#licenses-licenças-sem-ferramenta-externa) | Licença do projeto ausente, licenças de dependências incompatíveis, assets sem aviso | nativo | sempre | 6 |
| [`personal-data`](#personal-data-dados-pessoais-e-pegada-de-infraestrutura-sem-ferramenta-externa) | CPF/CNPJ, e-mails, telefones, IPs privados, caminhos de usuário e termos da denylist privada | nativo | sempre | 8 |
| [`authors`](#authors-autores-dos-commits-sem-ferramenta-externa) | E-mails pessoais de autores, committers e taggers dos commits | nativo | só repositórios públicos (`--public`) | 1 |
| [`ai-traces`](#ai-traces-conversas-com-ia-e-rastros-de-sessão-de-agente-sem-ferramenta-externa) | Transcrições de IA, envelopes de prompt, links de conversa, trailers de agente | nativo | sempre | 9 |
| [`hidden-text`](#hidden-text-caracteres-invisíveis-e-bidirecionais-sem-ferramenta-externa) | Controles bidirecionais, texto escondido em caracteres invisíveis e caracteres de largura zero | nativo | sempre | 3 |
| [`metadata`](#metadata-metadados-ocultos-em-imagens-vídeos-e-documentos-sem-ferramenta-externa) | GPS, nomes de autor e caminhos locais escondidos em imagens, vídeos e documentos | nativo | sempre | 2 |
| [`privacy`](#privacy-política-de-privacidade-sem-ferramenta-externa) | Política de privacidade ausente | nativo | sempre | 1 |
| [`android-manifest`](#android-manifest-android-build-android-webview-e-android-pipeline-código-fonte-android-sem-ferramenta-externa) | `debuggable`, tráfego em texto claro, componentes exportados, backup, permissões perigosas | nativo | stack Android detectada | 6 |
| [`android-build`](#android-manifest-android-build-android-webview-e-android-pipeline-código-fonte-android-sem-ferramenta-externa) | Senhas de assinatura no Gradle, sem minificação, `targetSdk` antigo | nativo | stack Android detectada | 4 |
| [`android-webview`](#android-manifest-android-build-android-webview-e-android-pipeline-código-fonte-android-sem-ferramenta-externa) | Acesso a arquivos, pontes JavaScript, depuração, CSP fraca | nativo | stack Android detectada | 5 |
| [`android-pipeline`](#android-manifest-android-build-android-webview-e-android-pipeline-código-fonte-android-sem-ferramenta-externa) | Releases construídos com tarefas debug ou com fallback para debug | nativo | stack Android detectada | 2 |
| [`github`](#github-configurações-do-repositório-no-github-rest-api-do-github) | Proteção de branch, secret scanning, Dependabot, token do Actions, rulesets, code scanning, chaves de deploy, webhooks, inventário | nativo (REST API do GitHub) | `github check`, `scan --github` | 23 |
| [`github-content`](#github-content-o-que-é-publicado-fora-do-git) | O que é publicado fora do Git: issues, pull requests, comentários, revisões, Releases e logs do Actions | nativo (REST API do GitHub) + Gitleaks 8.30.1 | `github content` | 2 |
| [`android-artifact`](#android-artifact-apk-e-aab-publicados-sem-ferramenta-externa-apksigner-opcional) | Certificado de debug, flag debuggable e assinatura fraca em APK e AAB publicados | nativo (`apksigner` opcional) | `artifact check`, `scan --github` | 6 |

**Total: 25 conectores, 131 regras.**

`actions.zizmor.*`, `patterns.*` e `dependencies.cve` são famílias: os ids concretos das regras vêm da ferramenta externa (zizmor, Safe Anything, OSV-Scanner), então a contagem acima lista cada família uma vez. `github.inventory.*` também é uma família.

### Disponíveis agora

#### `secrets`: segredos (Gitleaks 8.30.1)

Roda o Gitleaks do manifesto em uma cópia temporária do escopo (árvore, histórico e notas), sem nenhuma configuração vinda do repositório analisado.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `secrets.secret-in-code` | 🔴 | Achar credenciais no código atual: qualquer pessoa com acesso ao repositório pode usá-las. |
| `secrets.secret-in-history` | 🔴 | Achar credenciais em commits antigos e nas Git Notes: apagar um segredo no último commit não o tira do histórico. |

#### `forbidden-files`: arquivos que não devem ser versionados

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `forbidden-files.signing-key` | 🔴 | Chaves de assinatura e keystores: quem tiver uma pode assinar versões falsas em seu nome. |
| `forbidden-files.committed-env` | 🟠 | Arquivos `.env` no commit, que costumam guardar credenciais e endereços de infraestrutura. |
| `forbidden-files.google-services-server-key` | 🟠 | Uma chave de servidor do Firebase dentro de um arquivo de configuração de cliente, que permite a outras pessoas abusar do projeto. |
| `forbidden-files.agent-trace` | 🟠 | Pastas e arquivos de agentes de IA (`.claude/`, `AGENTS.md`, `docs/superpowers/`…) que expõem conversas e trabalho interno. |
| `forbidden-files.owner-denylist` | 🟠 | Um arquivo de denylist commitado no repositório, o que publicaria de uma vez todos os termos privados do dono. |
| `forbidden-files.local-properties` | 🟡 | `local.properties`, que traz caminhos da sua máquina e, às vezes, chaves de API. |
| `forbidden-files.build-artifact` | 🟡 | Arquivos APK, AAB e JAR no commit, que podem esconder código antigo ou de depuração e incham o repositório. |
| `forbidden-files.cloud-client-config` | 🟡 🌐 | `google-services.json`, `GoogleService-Info.plist` e arquivos parecidos que expõem identificadores de projetos na nuvem. |
| `forbidden-files.large-binary` | 🔵 | Binários grandes que incham o repositório para sempre, mesmo depois de apagados. |

#### `secure-defaults`: retrocessos em relação aos padrões seguros

Lê a configuração de nginx, Apache, HAProxy, Caddy e Traefik, `go.mod`, `go.work` e `//go:debug`, e `Cargo.toml`. Com o Opengrep, lê também o código da aplicação em Go, Python, JavaScript/TypeScript, Java/Kotlin e C# (verificação de certificado desligada, versões antigas de TLS, listas fixas de grupos de troca de chaves); sem o Opengrep, essa conferência do código aparece como não verificada. No código da aplicação, a evidência de um achado é a mensagem da própria regra, nunca a linha de código. Sem configuração, vale o padrão do runtime e nada é reportado.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `secure-defaults.tls-verification-disabled` | 🟠 | Verificação do certificado TLS desligada: qualquer parte na rede pode se passar pelo servidor e ler ou alterar o tráfego. |
| `secure-defaults.legacy-tls-protocol` | 🟡 | SSLv3, TLS 1.0 ou TLS 1.1 ativados (proibidos pela RFC 8996 e pela RFC 9325), ou TLS 1.3 excluído. |
| `secure-defaults.fixed-key-exchange-groups` | 🟡 | Uma lista fixa de grupos de troca de chaves só com curvas clássicas, que desativa o `X25519MLKEM768` e deixa o tráfego exposto a "capturar agora, decifrar depois". |
| `secure-defaults.weakening-godebug` | 🟡 | Uma configuração `godebug` do Go que desliga a troca de chaves híbrida pós-quântica ou traz de volta um algoritmo fraco. |
| `secure-defaults.rustls-without-post-quantum` | 🔵 | `rustls` compilado só com o provedor `ring`, que negocia apenas grupos clássicos. |

#### `hygiene`: higiene do repositório

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `hygiene.agent-folder-not-ignored` | 🟡 | Uma pasta local de agente que não está ignorada e vai entrar no próximo `git add .`. |
| `hygiene.missing-readme` | 🟡 | Sem README: ninguém sabe o que o projeto faz nem como usá-lo. |
| `hygiene.gitignore-without-secrets` | 🟡 | Um `.gitignore` que não ignora arquivos `.env` e chaves. |
| `hygiene.incomplete-readme` | 🟡 🌐 | Um README sem as seções de instalação, de compilar e testar ou de limitações. |
| `hygiene.env-example-mismatch` | 🟡 🌐 | Variáveis lidas pelo código que não estão no `.env.example`. |
| `hygiene.security-md-without-pvr` | 🟡 🌐 | Um `SECURITY.md` que não aponta para o Private Vulnerability Reporting do GitHub, ou que expõe um e-mail pessoal. |
| `hygiene.hardcoded-path-in-build` | 🟡 🌐 | Caminhos absolutos da sua máquina em scripts de build, que impedem outras pessoas de compilar o projeto. |
| `hygiene.incomplete-gitignore` | 🔵 | Um `.gitignore` sem blocos para a stack (saída de build, IDE, sistema operacional, capturas). |
| `hygiene.missing-security-md` | 🔵 | Sem `SECURITY.md`: quem achar uma falha não sabe como reportar. |
| `hygiene.missing-dependabot` | 🔵 | Sem Dependabot ou Renovate para manter dependências e actions em dia. |
| `hygiene.missing-pr-ci` | 🔵 | Sem CI rodando build e testes nos pull requests. |
| `hygiene.missing-contributing` | 🔵 🌐 | Sem `CONTRIBUTING.md` em um projeto público. |
| `hygiene.missing-gitattributes` | 🔵 🌐 | Sem `.gitattributes`, então as quebras de linha LF e CRLF causam diffs poluídos entre sistemas. |

#### `loose-suppressions` e `waivers`: exceções sob controle

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `loose-suppressions.suppression-comment` | 🟡 | Comentários que silenciam o Semgrep, o Bandit, o Gitleaks e scanners parecidos sem um waiver que registre o motivo. |
| `waivers.expired` | 🟡 | Um waiver depois da data de validade: a exceção acabou e a verificação volta a valer. |
| `waivers.invalid` | 🟡 | Um waiver incompleto ou que não corresponde a nenhum achado. |

`disabled:` e `ignored:` no `.repoguard.yml` existem, mas o que eles tiram da varredura sai como `not_verified` (código de saída `2`) em qualquer perfil, nunca como `safe`. Para aceitar, escreva um waiver com autor, motivo e data de validade (90 dias no máximo):

- **Checagem desligada:** `id: <conector>` e `scope: repository`.
- **Arquivos ignorados:** `id: scope` e `folder`, `file` ou `scope: repository`. Cada caminho escondido precisa estar coberto.
- **Dependência vulnerável:** o `dependencies.cve` mostra cada pacote vulnerável como um achado. O waiver exige `package` e `vulnerability` e vale só para eles. Na linha de comando, use `--package` e `--vulnerability` no `waiver add`.
- **Origem de uma dependência:** os waivers de `supply-chain.insecure-source`, `.unknown-source`, `.unpinned-git` e `.wrapper-unverified` exigem `host`, exatamente como aparece na evidência (só o host: sem esquema, caminho, porta ou `*`), e cobrem só esse host. Na linha de comando, use `--host` com `waiver add`. O waiver aceita todos os pacotes desse host nesse alcance. Achado sem host, ou de endereço de outro pacote no registro oficial, não aceita waiver: corrija o arquivo.

```yaml
waivers:
  - id: secrets              # disabled check
    scope: repository
    reason: Another scanner covers this in CI
    author: your-name
    expires_on: 2027-03-01
  - id: scope                # ignored files
    folder: docs/generated
    reason: Generated output, reviewed elsewhere
    author: your-name
    expires_on: 2027-03-01
  - id: dependencies.cve     # one package, one vulnerability
    file: package-lock.json
    package: example-package
    vulnerability: GHSA-xxxx-xxxx-xxxx
    reason: No fixed version yet
    author: your-name
    expires_on: 2027-03-01
  - id: supply-chain.unknown-source   # um host
    file: package-lock.json
    host: npm.example.com
    reason: Espelho da empresa
    author: seu-nome
    expires_on: 2027-03-01
```

Limite: quem propõe um pull request também pode incluir um waiver nele. Ele aparece no topo do relatório, e mudanças no `.repoguard.yml` precisam de revisão. Em repositório privado, as checagens de publicação nunca mudam o código de saída, então desligar uma delas também não muda.

**Exceções confiáveis: `--policy`.** Quem escreve a mudança também pode escrever o `.repoguard.yml`. `repoguard scan --policy ARQUIVO` tira toda a configuração desse arquivo: perfil, visibilidade, waivers, `disabled`, `ignored`, agentes permitidos e releases.

- O arquivo tem o mesmo formato do `.repoguard.yml`. Ele precisa estar fora do repositório avaliado, e o caminho não pode passar por dentro dele.
- Os waivers do repositório não têm efeito. O relatório só os conta e os lista em `proposed_waivers` (JSON).
- As flags da linha de comando continuam vencendo. Um `.repoguard.yml` quebrado continua sendo erro (código `3`), e o `language:` dele continua valendo para os textos.
- Se você coordena um agente, rode o scan você mesmo com `--policy`.

Dois campos opcionais do waiver apertam uma aprovação. `finding` é o id do achado mostrado no relatório (12 caracteres hexadecimais): o waiver aceita só aquele achado, e nunca um item `not_verified` nem `scope`. `approved_on` é a data da aprovação; não pode estar no futuro e não muda o limite de 90 dias. O `waiver add` aceita `--finding` e `--approved-on`.

#### `sast`: criptografia fraca (Opengrep 2.1.0)

Roda o Opengrep do manifesto numa cópia da árvore de trabalho, com regras escritas para o repo-guard e embutidas no binário (Python, JavaScript/TypeScript, Java, Kotlin, Go, C#, PHP e Ruby). Não tem código próprio: é um conector declarativo (veja o [guia de conectores](docs/connectors.md#the-declarative-flavor), em inglês). Pastas como `tests/` e `vendor/` também são analisadas. A evidência de um achado é a mensagem da própria regra, nunca a linha de código, então o relatório não leva valores do arquivo.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `sast.weak-hash` | 🟡 | MD5 ou SHA-1 por uma API de hash padrão (Opengrep com regras próprias). |
| `sast.weak-cipher` | 🟠 | DES, Triple DES ou RC4 por uma API de cifra padrão. |
| `sast.ecb-mode` | 🟠 | Cifra de bloco no modo ECB, inclusive `Cipher.getInstance("AES")` em Java. |

#### `patterns`: padrões de risco (Safe Anything 1.2.1)

Roda o Safe Anything do manifesto numa cópia da árvore de trabalho. Cada achado vira `patterns.<regra do Safe Anything>` (por exemplo `patterns.code.eval`), e a evidência é a mensagem do próprio Safe Anything, não um trecho do arquivo. Um achado cujo problema tem outro conector como dono (segredos, criptografia fraca, TLS, GitHub Actions) só é descartado quando esse conector também examina o arquivo, para nada ser reportado duas vezes e nada sumir de um arquivo que o dono nunca examina: TLS sem verificação em PHP ou Rust, ou uma versão antiga de TLS num `site.conf`, continua saindo como `patterns.*`.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `patterns.*` | conforme a fonte | Padrões de risco em código ou configuração. |

#### `actions`: workflows do GitHub Actions (zizmor 1.33.1 e actionlint 1.7.12)

Aplica regras próprias e roda o zizmor e o actionlint, sem rede, nos workflows da árvore de trabalho. Um workflow que põe uma expressão no lugar do valor (como `runs-on: ${{ matrix.os }}`) vai para `manual_review`, nunca para `ok`. Se uma das duas ferramentas falhar, o conector fica `not_verified` parcial e os achados do restante continuam saindo.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `actions.self-hosted-runner` | 🔴 🌐 | Runners self-hosted em um repositório público, onde um PR de fora pode rodar código na máquina do runner. |
| `actions.script-injection` | 🟠 | Expressões `${{ }}` com dados de terceiros dentro de `run:`, que permitem comandos arbitrários. |
| `actions.unsafe-pull-request-target` | 🟠 | `pull_request_target` fazendo checkout de código não confiável de um PR enquanto tem segredos e acesso de escrita. |
| `actions.unsafe-workflow-run` | 🟠 | Workflows `workflow_run` que confiam em artefatos ou código de um PR não confiável. |
| `actions.broad-permissions` | 🟡 | Tokens de workflow com mais permissões do que o necessário. |
| `actions.unpinned-action` | 🟡 | Actions referenciadas por tag ou branch em vez de hash de commit. |
| `actions.checkout-persists-credentials` | 🟡 | `actions/checkout` sem `persist-credentials: false`, deixando o token em `.git`. |
| `actions.missing-top-level-permissions` | 🔵 | Workflows sem um bloco `permissions:` no nível mais alto. |
| `actions.zizmor.*` | conforme a fonte | Demais auditorias do zizmor em workflows, actions e na configuração do Dependabot (por exemplo, envenenamento de cache). |

#### `dependencies`: vulnerabilidades conhecidas (OSV-Scanner 2.7.1)

Roda o OSV-Scanner do manifesto com `--offline` numa cópia que contém só os lockfiles, contra uma cópia local da base de vulnerabilidades do OSV (8 ecossistemas: npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io e NuGet; cerca de 312 MB, veja [Base de vulnerabilidades](#base-de-vulnerabilidades)). Nada vai pela rede durante a varredura. O nível de um achado vem da nota OSV do grupo de vulnerabilidades (9,0 ou mais é crítico, 7,0 a 8,9 alto, 4,0 a 6,9 médio, abaixo de 4,0 ou sem nota baixo), e um pacote malicioso (qualquer aviso `MAL-*`) é sempre crítico. Um manifesto sem lockfile, um lockfile ilegível ou que o OSV-Scanner não leu, e um ecossistema sem base saem como `not_verified` com a correção, nunca como `ok`. A idade da base é a do ecossistema mais velho entre os que o repositório usa: mais de 7 dias gera um achado baixo, e com o perfil `production` mais de 30 dias deixa o conector `not_verified`. Cada pacote vulnerável é um achado próprio, e o waiver dele exige `package` e `vulnerability`.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `dependencies.cve` | conforme a fonte | Dependência com vulnerabilidade conhecida na base OSV. |
| `dependencies.outdated-database` | 🔵 | Uma base de vulnerabilidades offline com mais de 7 dias. |

#### `supply-chain`: de onde vêm as dependências (sem ferramenta externa)

Lê, sem rede e sem executar nada, os lockfiles do npm (`package-lock.json` e `npm-shrinkwrap.json` v2 e v3, `pnpm-lock.yaml` 5, 6 e 9), do Cargo (`Cargo.lock`), do Composer (`composer.lock`) e do pip (`requirements*.txt`), os endereços de repositórios e de `apply from` em todo arquivo `*.gradle` e `*.gradle.kts`, o Gradle Wrapper e os `package.json` do projeto. Só a árvore de trabalho é lida. A evidência é o host, a contagem e nomes de pacotes, nunca a URL. Os achados são agrupados: um por arquivo e host nas origens inseguras e desconhecidas (no Gradle, um por declaração), um por arquivo nos hashes ausentes e nos scripts de instalação. O que esta checagem não entende como o gerenciador de pacotes lê (outro formato de lockfile, uma linha ou opção desconhecida no `requirements*.txt`, uma seção de topo desconhecida no `pnpm-lock.yaml`, uma tabela desconhecida no `Cargo.lock`, um campo desconhecido dentro de um `resolution` do pnpm, âncoras ou chaves de junção do YAML, origem sem host legível, endereço do Gradle que não é literal, um retorno de carro sozinho num arquivo do Gradle, uma pasta do projeto listada num lockfile do npm ou do pnpm sem `package.json` (uma pasta do pnpm pode ter `package.yaml` ou `package.json5`), arquivo acima do limite de tamanho, que é de 8 MiB no `Cargo.lock`) sai como `not_verified`, então um repositório que o usa termina com código 2. Os demais campos desconhecidos são ignorados: nos lockfiles JSON (npm, Composer), nas entradas de pacotes, snapshots e importadores do `pnpm-lock.yaml`, nas entradas `[[package]]` do `Cargo.lock`, como chaves de topo de valor único nesses dois arquivos e como chaves das propriedades do Wrapper.

Limites: as versões não são comparadas com o manifesto; um apelido para outro pacote do registro oficial é aceito quando a raiz, um workspace ou uma substituição (override) o declara, e o declarado só dentro do lockfile (dependência de dependência) vai para conferir à mão, sem virar achado (menos os nomes `-cjs` de `string-width`, `strip-ansi` e `wrap-ansi`); commits de um fork alcançados pelo endereço do repositório original não são distinguidos (npm, pnpm, Cargo, Composer); num endereço de espelho sem `/-/`, o caminho não é comparado com o nome do pacote; nos lockfiles v2 do npm a seção antiga `dependencies` não é lida; no pnpm, um `link:` para uma pasta fora do repositório é aceito; no Composer, um `dist` e um `source` em hosts de Git diferentes, num pacote do Packagist, vão para conferir à mão, mas quando os dois são trocados pelo mesmo outro repositório nada é relatado, o caminho do endereço de download não é comparado com o nome do pacote e a seção `extra`, lida por plugins, não é conferida; no Gradle, `sourceControl` não é lido, um bloco `publishing` que envolve `project.repositories` o esconde, uma função auxiliar que recebe o endereço como argumento (`addRepo("…")`) não é seguida, um endereço guardado numa variável e atribuído a um repositório fora de `repositories` (`r.url = endereco`) não é visto, e num bloco `x.apply { }`, ou num dentro de `publishing`, só um `from` com endereço literal é conferido.

Um espelho da empresa ou um repositório extra como o JitPack é legítimo: aceite esse host com um waiver (`--host`).

| Regra | Severidade | Objetivo |
|---|:---:|---|
| `supply-chain.insecure-source` | 🟠 | Um pacote ou repositório baixado por `http`, `ftp`, `svn` ou `git` sem TLS, ou um repositório do Gradle com `allowInsecureProtocol`. |
| `supply-chain.unknown-source` | 🟡 | Uma origem que não é o registro oficial do ecossistema. |
| `supply-chain.unpinned-git` | 🟡 | Uma dependência Git que não aponta para um commit. |
| `supply-chain.missing-integrity` | 🟡 | Uma dependência registrada sem hash (no pip, `==` sem `--hash`). |
| `supply-chain.wrapper-unverified` | 🟡 | Um Gradle Wrapper sem `distributionSha256Sum`, ou com distribuição de outro host. |
| `supply-chain.install-script` | 🔵 | Um pacote, ou o próprio projeto, que roda script na instalação (`preinstall`, `install`, `postinstall`). |

#### `licenses`: licenças (sem ferramenta externa)

Lê o repositório em Rust, sem ferramenta externa e sem rede. Reconhece a licença do projeto comparando o arquivo de licença com textos SPDX embutidos no binário. Em varreduras públicas, também confere as licenças das dependências (npm, Composer, Gradle, Maven e Cargo), os trechos CC-BY-SA sem atribuição e os assets de terceiros.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `licenses.missing-license` | 🟠 | Sem licença, então ninguém pode usar o código nem contribuir legalmente. |
| `licenses.incompatible-dependency` | 🟠 🌐 | Dependências com copyleft forte (GPL, AGPL) em um projeto permissivo. |
| `licenses.cc-by-sa-without-attribution` | 🟡 🌐 | Trechos CC-BY-SA sem atribuição. |
| `licenses.assets-without-notice` | 🟡 🌐 | Fontes, ícones, áudio ou modelos de terceiros sem um `NOTICE`. |
| `licenses.non-spdx` | 🟡 | Uma licença que não é um identificador SPDX reconhecido. |
| `licenses.asset-without-origin` | 🔵 | Assets sem origem declarada. |

#### `personal-data`: dados pessoais e pegada de infraestrutura (sem ferramenta externa)

Lê em Rust a árvore (arquivos rastreados e não rastreados), o histórico, as mensagens de commits e tags e as Git Notes, sem ferramenta externa e sem rede. Os valores encontrados nunca são impressos: o relatório mostra só a regra, o lugar e um tipo mascarado.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `personal-data.tax-id` | 🟠 | Números de CPF ou CNPJ. |
| `personal-data.real-data-in-fixture` | 🟠 | Dados pessoais reais dentro de fixtures de teste. |
| `personal-data.pix-key` | 🟠 | Chaves Pix, que identificam uma pessoa e podem receber pagamentos. |
| `personal-data.private-term` | 🟠 | Qualquer termo da sua lista privada de bloqueio (guardada fora de todo repositório) aparecendo no repositório. |
| `personal-data.email` | 🟡 | Endereços de e-mail pessoais. |
| `personal-data.phone` | 🟡 | Números de telefone. |
| `personal-data.private-ip` | 🔵 | Endereços IP privados ou do Tailscale, que revelam o desenho da sua rede. |
| `personal-data.user-path` | 🔵 | Caminhos de usuário como `C:\Users\name`. |

#### `authors`: autores dos commits (sem ferramenta externa)

Só em repositórios públicos (`--public`). Lê os e-mails de autor, committer e tagger do histórico e acusa os que não são permitidos por `allowed_git_emails`, uma vez por e-mail.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `authors.personal-email` | 🟡 🌐 | Endereços de e-mail pessoais em commits públicos. |

#### A denylist privada

A regra `personal-data.private-term` e o validador `authors` precisam da sua **denylist privada**, um arquivo YAML que é seu e **nunca vai para um repositório** (uma cópia commitada por engano é acusada por `forbidden-files.owner-denylist`). O repo-guard a lê só em memória e nunca a grava em disco nem em relatório.

- **Onde fica:** `%LOCALAPPDATA%\repoguard\owner-denylist.yml` no Windows, `~/.config/repoguard/owner-denylist.yml` no Linux, ou o caminho da variável de ambiente `REPOGUARD_DENYLIST`.
- **E-mails que você publica de propósito:** liste-os em `allowed_git_emails`. A regra `personal-data.email` também respeita essa lista, então um endereço publicado não é acusado em arquivos, mensagens de commit nem notas. E-mails dentro de lockfiles (`Cargo.lock`, `package-lock.json`, `yarn.lock`, `composer.lock` e parecidos) não são verificados, porque são de terceiros.
- **Campos:** `literals` (termos exatos, sem diferenciar maiúsculas), `regex` (expressões regulares) e `allowed_git_emails` (padrões de e-mail de commit que podem ser publicados).
- **Regex inválida:** uma expressão regular que não compila é erro de configuração (código de saída 3), e o padrão não é repetido na saída.
- **Sem denylist:** uma varredura pública não consegue provar que o repositório está livre dos seus termos privados nem de e-mails pessoais nos commits, então `personal-data` e `authors` aparecem como `not_verified` e o repositório nunca recebe um "sim" para publicar.

```yaml
literals:
  - example-private-term
regex:
  - 'ACME-[0-9]{4}'
allowed_git_emails:
  - "*@users.noreply.github.com"
```

#### `ai-traces`: conversas com IA e rastros de sessão de agente (sem ferramenta externa)

Lê em Rust a árvore (arquivos rastreados e não rastreados), o histórico, as mensagens de commit e de tag e as Git Notes, sem ferramenta externa e sem rede. A evidência é só o marcador, com a parte variável mascarada (por exemplo `claude.ai/share/[REDACTED]`): a conversa nunca chega ao relatório. Uma tag de prompt, frase de chat ou nota de conversa citada entre crases ou aspas, como faz a documentação, não é rastro; um link de conversa com ID é acusado mesmo citado, porque o link continua abrindo. Um rastro dentro de uma Git Note vira `ai-traces.git-notes`, e um dentro de mensagem de commit ou de tag vira `ai-traces.commit-message`.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `ai-traces.transcript` | 🟠 | Transcrições e dumps de sessões de IA. |
| `ai-traces.prompt-envelope` | 🟠 | Envelopes de prompt ou de sistema (por exemplo `<system-reminder>`) colados em arquivos. |
| `ai-traces.dialogue` | 🟠 | Diálogos `User:` / `Assistant:` colados no repositório. |
| `ai-traces.conversation-link` | 🟠 | Links públicos de compartilhamento de conversas com IA. |
| `ai-traces.git-notes` | 🟠 | Conversas guardadas em `refs/notes/*`. |
| `ai-traces.chat-phrase` | 🟡 | Frases típicas de resposta de chat (confiança menor). |
| `ai-traces.commit-message` | 🟡 | Mensagens de commit com trechos de conversa. |
| `ai-traces.agent-trailer` | 🟡 🌐 | Trailers `Co-Authored-By` e `Generated with ...` de IA em commits públicos. |
| `ai-traces.conversation-note` | 🟡 🌐 | Notas internas como "decidido na conversa". |

#### `hidden-text`: caracteres invisíveis e bidirecionais (sem ferramenta externa)

Lê em Rust a árvore (arquivos rastreados e não rastreados), o conteúdo preparado com `git add` que difere do arquivo no disco e as mensagens de commit e de tag anotada, sem ferramenta externa e sem rede. Não lê os arquivos de commits antigos nem as Git Notes. A evidência é só o nome do caractere e quantas vezes ele aparece, nunca o texto da linha. O BOM no início do arquivo, emojis unidos com U+200D, bandeiras de subdivisões formadas por tags e U+200C ou U+200D fora de letras latinas não são achados. Uma tradução legítima da direita para a esquerda pode usar controles de direção: aceite-a com um waiver para esse arquivo.

| Regra | Severidade | Objetivo |
|---|:---:|---|
| `hidden-text.bidi-control` | 🟠 | Controles bidirecionais (U+202A a U+202E, U+2066 a U+2069), que fazem o código na tela diferir do código que roda. |
| `hidden-text.invisible-payload` | 🟠 | Texto escondido em caracteres de tag ou em 8 ou mais seletores de variação seguidos. |
| `hidden-text.zero-width` | 🟡 | U+200B, U+2060 ou U+FEFF no meio de um texto, e U+200C ou U+200D entre letras latinas. |

#### `metadata`: metadados ocultos em imagens, vídeos e documentos (sem ferramenta externa)

Lê só os metadados dos arquivos abaixo, na árvore e no histórico, nunca os pixels, o som ou o texto dos documentos. Os valores nunca são impressos: a evidência é um tipo mascarado, como `[REDACTED:gps]`. Um arquivo que não segue o formato, que está cifrado, ou que tem uma parte que o leitor não abre ou passa de um limite de leitura entra na cobertura e deixa o conector `not_verified` parcial. Em varreduras públicas, imagens em `docs/` ou ligadas pelo README vão para `manual_review`, como lembrete para olhar os próprios prints.

| Arquivos | O que é lido |
|---|---|
| `.png`, `.jpg`, `.jpeg`, `.webp` | EXIF, XMP, chunks de texto do PNG e caminhos locais nos outros blocos de metadados |
| `.heic`, `.heif`, `.avif` | EXIF, XMP e o vídeo de uma foto em movimento guardado no arquivo |
| `.mp4`, `.m4v`, `.mov` | Localização, autor, fabricante, modelo e número de série do aparelho, XMP |
| `.m4a` | Só localização e caminhos locais: o artista é da música |
| `.pdf` | Dicionário Info, XMP sem compressão e streams de metadados e de objetos comprimidos com Flate |
| Office (`.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.ppsx`, `.ppsm`, `.dotx`, `.dotm`, `.xltx`, `.xltm`, `.potx`, `.potm`) | Autores, empresa, gerente, autores de comentários e de alterações controladas, caminhos em vínculos e as imagens dentro |
| OpenDocument (`.odt`, `.ods`, `.odp`, `.odg`, `.ott`, `.ots`, `.otp`) | Autores, autores de comentários e de alterações controladas, caminhos em vínculos e as imagens dentro |
| `.ipynb` (nbformat 4 ou mais novo) | Imagens e PDFs em Base64 nas saídas e nos anexos das células, `metadata.authors` e o nome de usuário que o Colab grava em `executionInfo` |

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `metadata.gps` | 🟠 | Coordenadas de GPS nos metadados de fotos e arquivos. |
| `metadata.author-serial-or-path` | 🟡 | Nomes de autor, números de série ou caminhos locais nos metadados de arquivos. |

#### `privacy`: política de privacidade (sem ferramenta externa)

Em qualquer visibilidade, um app Android com permissão sensível (SMS, notificações, localização) ou um projeto que usa Firebase precisa de um `PRIVACY.md`, de uma seção de privacidade no README ou de um link para a política de privacidade. Em varreduras públicas, todo projeto precisa de um deles. A seção do README é reconhecida por um título com a palavra privacidade em qualquer um dos cinco idiomas do README, seguido de algum texto; um título dentro de bloco de código não conta. O link conta quando aponta para um arquivo de privacidade do repositório, ou quando o texto dele é exatamente "Política de Privacidade" (ou o mesmo em outro idioma do README) e nada em volta diz que a política é de outra pessoa ou empresa.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `privacy.missing-policy` | 🟡 | Sem política de privacidade onde ela é necessária. |

#### `android-manifest`, `android-build`, `android-webview` e `android-pipeline`: código-fonte Android (sem ferramenta externa)

Rodam só quando a stack Android é detectada (um `AndroidManifest.xml`, ou um `build.gradle(.kts)` que aplica `com.android.application`). Leem apenas arquivos-fonte: o Gradle nunca roda e nada do repositório é executado. Os conjuntos de fontes de debug e de teste (`src/debug/`, `src/<sabor>Debug/`, `src/test*/`, `src/androidTest*/`) são lidos, mas nunca geram crítica, porque não vão para o release. Pastas de saída gerada (`build/`, `.gradle/`) ficam de fora. Um valor que só o build resolve (variável, entrada do catálogo de versões, placeholder do manifesto, recurso `@bool/`) vira `not_verified` parcial com o motivo, nunca `ok` e nunca palpite.

- **`android-manifest`** lê cada `AndroidManifest.xml` com um leitor XML próprio e pequeno. Um módulo é de app quando o `build.gradle(.kts)` dele aplica o plugin de aplicativo Android (ver `android-build`) ou, sem arquivo de build ou com tipo indefinido, quando o manifesto tem a atividade de entrada. As verificações de atributo ausente (`allowBackup`, `networkSecurityConfig`) rodam só no manifesto `main` de um módulo de app: os outros conjuntos são mesclados sobre ele, e o manifesto de uma biblioteca é mesclado no do app. `allowBackup` não definido conta como ligado só quando o `targetSdk` é menor que 31: a partir do Android 12 o `adb backup` não copia mais os dados do app, embora o backup na nuvem e a transferência entre aparelhos continuem ligados por padrão. O `targetSdk` vem do `build.gradle(.kts)` do módulo (o menor valor literal, para contar os sabores; `lint {}` e `testOptions {}` não contam), ou do `<uses-sdk>` quando o Gradle não o declara; quando nenhum dos dois o resolve num módulo de app, o `not_verified` diz se ele falta ou se não é literal. Texto claro conta com `usesCleartextTraffic="true"` ou com `cleartextTrafficPermitted="true"` no `<base-config>` da configuração de segurança de rede referenciada; uma exceção em `<domain-config>` não é crítica. Um componente é exportado quando diz isso, quando tem `<intent-filter>` com `targetSdk` menor que 31, ou quando é um `<provider>` sem `android:exported` com `targetSdk` menor que 17. Ficam de fora os componentes que precisam ser exportados: a atividade de entrada, as atividades cujos filtros são todos de entrada ou de deep link real (`VIEW` + `BROWSABLE` + um `<data>` com esquema) e os receivers cujos filtros só têm broadcasts que só o sistema envia (`BOOT_COMPLETED`, `LOCKED_BOOT_COMPLETED`, `MY_PACKAGE_REPLACED`, `PACKAGE_REPLACED`, `TIMEZONE_CHANGED`, `TIME_SET`, `LOCALE_CHANGED`, `USER_PRESENT`); também os componentes com `android:permission` (ou com `readPermission` e `writePermission`). Esse receiver ainda aceita intents explícitos de qualquer app, então o `onReceive` dele precisa conferir a ação. A evidência é o atributo ou o nome do componente, nunca o conteúdo do arquivo.
- **`android-build`** lê `build.gradle` e `build.gradle.kts` pelos blocos `{}`, depois de tirar os comentários, em tempo linear no tamanho do arquivo. Um módulo é de app quando aplica `com.android.application`, ou um alias ou id de plugin com `application` no nome (`libs.plugins.android.application`, `androidApplication`, um convention plugin como `nowinandroid.android.application`); uma declaração com `apply false` (o build da raiz) não conta. Minificação e `targetSdk` só são julgados em módulos de app; um módulo de app sem bloco `release` ou sem `targetSdk` naquele arquivo vira `not_verified` parcial (pode vir de um convention plugin). Um módulo com bloco `android {`, ou com manifesto `main` que tem `<application>`, cujo tipo (app ou biblioteca) não se decide vira `not_verified` parcial que nomeia o módulo, nunca `ok` calado. Um bloco `release` sem `isMinifyEnabled` é crítica, porque o padrão do Android Gradle Plugin é desligado. Uma senha de assinatura é acusada quando um literal entre aspas sem `$` é o valor dela: sozinho, como reserva (`?: "…"`, `|| "…"`, `.orElse("…")`, `getOrElse { "…" }`, `getProperty(chave, "…")`), num ramo de `if/else`, `when` ou do ternário, ou concatenado (`+`); a cadeia vazia sozinha não; a evidência é mascarada (`[REDACTED:storePassword]`). O piso do `targetSdk` é 35, a exigência atual do Google Play. O mesmo `not_verified` (arquivo e configuração) sai uma vez só.
- **`android-webview`** lê Kotlin e Java com padrões simples, fora de comentários e cadeias, em tempo linear no tamanho do arquivo. Para cada ponte JavaScript, lista os métodos `@JavascriptInterface` da classe passada, quando ela está no mesmo arquivo ou num arquivo da mesma pasta; senão a crítica diz que a classe não foi resolvida e um item vai para `manual_review`. A depuração conta como protegida quando um bloco que a envolve, a mesma linha ou um `if` na linha anterior testa `BuildConfig.DEBUG` (sem `!`) ou `FLAG_DEBUGGABLE` (sem comparar `== 0`). A verificação de CSP lê o HTML de `src/<conjunto>/assets/` e de `res/raw/`, fora de comentários HTML, e acusa um meta Content-Security-Policy com `'unsafe-inline'`, `'unsafe-eval'` ou a fonte `*` em `default-src`, `script-src`, `connect-src` ou `frame-src`.
- **`android-pipeline`** lê os workflows do GitHub Actions. Um job publica quando usa `softprops/action-gh-release`, `actions/create-release`, `actions/upload-release-asset`, `ncipollo/release-action`, `r0adkll/upload-google-play`, `svenstaro/upload-release-action`, `marvinpinto/action-automatic-releases` ou `wzieba/Firebase-Distribution-Github-Action`, ou roda `gh release create|upload` ou `firebase appdistribution:distribute`. Um job que publica e gera ou sobe uma variante debug (`assemble*Debug`, `bundle*Debug`, `*-debug.apk`) é `release-with-debug`; também o job que publica e baixa o artefato de um job de que depende e que gerou uma variante debug e a subiu. Quando o job gera debug, mas todo passo que publica nomeia arquivos literais que não são de debug, o caso vai para `manual_review`. Uma tarefa debug rodada quando um segredo ou variável de assinatura (nome com `KEYSTORE`, `SIGN`, `STORE_PASS`, `KEY_PASS` ou `KEY_ALIAS`) está vazio ou ausente (`if: secrets.X == ''`, `!env.X`, ou um teste `-z`/`-n` do shell), no job que publica ou num job de que ele depende, é `debug-fallback`; condições como `!env.ACT` não contam. Nos mesmos jobs, uma linha do shell `<build ou assinatura de release> || <tarefa Gradle *Debug>` (`assemble*Release`, `bundle*Release`, `apksigner`, `jarsigner`) também é `debug-fallback`, sem condição de segredo. Num workflow que publica, um job que chama workflow reutilizável, ou roda uma tarefa Gradle cujo nome vem de uma expressão do workflow (`assemble${{ matrix.variant }}`), vira `not_verified` parcial que nomeia o job. Sem nenhum workflow, o conector fica pulado.

| Regra | Nível | Objetivo |
|---|:---:|---|
| `android-manifest.debuggable` | 🔴 | `android:debuggable="true"` fora de um conjunto de debug. |
| `android-manifest.cleartext` | 🟠 | HTTP em texto claro permitido pelo manifesto ou pela configuração de rede base. |
| `android-manifest.exported-without-permission` | 🟠 | Componentes exportados que qualquer app instalado pode acionar. |
| `android-manifest.allow-backup` | 🟡 | `allowBackup` ligado, explicitamente ou por padrão com `targetSdk` menor que 31. |
| `android-manifest.missing-network-security-config` | 🔵 | Sem `networkSecurityConfig` explícito. |
| `android-manifest.dangerous-permission` | ⚪ | Permissões perigosas (SMS, localização, contatos, câmera, microfone, registro de chamadas, armazenamento, notificações). |
| `android-build.signing-password-in-git` | 🔴 | Senha de assinatura escrita como literal no `build.gradle(.kts)`. |
| `android-build.no-minify` | 🟡 | Build type release sem minificação. |
| `android-build.old-target-sdk` | 🟡 | `targetSdk` abaixo do piso do Google Play (35). |
| `android-build.lint-abort-disabled` | 🔵 | `abortOnError` ou `checkReleaseBuilds` desligado. |
| `android-webview.allow-file-access` | 🟠 | Acesso a arquivos da WebView ligado (três variantes). |
| `android-webview.debugging-outside-debug` | 🟠 | Depuração da WebView ligada sem proteção de debug. |
| `android-webview.javascript-bridge` | 🟡 | Ponte JavaScript, com os métodos `@JavascriptInterface` que ela expõe. |
| `android-webview.file-scheme` | 🟡 | WebView carregando URLs `file://`. |
| `android-webview.weak-csp` | 🟡 | HTML embarcado com Content-Security-Policy fraca. |
| `android-pipeline.release-with-debug` | 🔴 | Workflow que publica um Release gerado por tarefa debug. |
| `android-pipeline.debug-fallback` | 🔴 | Workflow que gera debug quando falta o segredo de assinatura, em vez de falhar. |

Esses conectores são donos dos achados Android do Safe Anything (`mobile.android-debuggable`, `-allow-backup`, `-cleartext`, `-exported-provider`, `mobile.webview-js-bridge` e `-file-access`): o `patterns` os descarta nos arquivos que esses conectores leem, para que um problema saia uma vez só.

#### `github`: configurações do repositório no GitHub (REST API do GitHub)

Roda só quando você nomeia o repositório: `repoguard github check DONO/REPO` ou `repoguard scan --github DONO/REPO` (o `github.repo` do `.repoguard.yml` é o alvo padrão só do `github check` e do `github content`). Lê a proteção clássica da branch padrão junto com os rulesets efetivos, o `security_and_analysis` (incluindo padrões que não são de provedor e a verificação de validade), os alertas do Dependabot, a permissão padrão do token das Actions, a política de aprovação de pull requests de fork, os runners self-hosted, os rulesets das tags de release `v*`, o Immutable Releases, as chaves de deploy, os webhooks do repositório, a exigência de SHA nas actions e os colaboradores externos com escrita. Num relatório público, também confere o code scanning na branch padrão. Com `--public`, também lista um inventário pré-publicação e, quando o GitHub ainda diz que o repositório é privado, procura issues, pull requests fechados, comentários e execuções antigas das Actions que ficariam públicos junto com ele. Num relatório público, quando há execuções do Actions, issues, pull requests ou comentários, ele também lembra em `manual_review` de rodar `repoguard github content`; o lembrete não muda o veredito.

- **Token:** `GH_TOKEN`, depois `GITHUB_TOKEN`, depois a saída de `gh auth token` (o binário `gh` roda com limite de tempo e sem shell). A maioria das verificações (proteção clássica, alertas do Dependabot, permissões das Actions e exigência de SHA, aprovação de fork, runners, Immutable Releases, `security_and_analysis`, configuração padrão do code scanning e chaves de deploy) pede `Administration: read` (token fine-grained), o escopo `repo` (token clássico) ou admin. As análises de code scanning pedem `Code scanning alerts: read`, os webhooks pedem `Webhooks: read` (token clássico: `repo`) e a lista de colaboradores pede acesso de escrita ao repositório (token fine-grained: `Metadata: read`; token clássico: `repo` e `read:org`); em repositório de organização, o usuário do token precisa ser membro da organização. Rulesets, linguagens do repositório, issues, pull requests e execuções das Actions funcionam com leitura. O token nunca aparece em log, erro ou relatório.
- **Sem token ou sem permissão:** cada configuração que não pôde ser lida vira `not_verified` parcial com a permissão que falta, nunca `ok`. Pesa no veredito com `production` e no `can_publish` com `--public`; com `standard`, só um repositório que não pôde ser lido de jeito nenhum deixa o veredito `not_verified`.
- **Repositório não informado ou inexistente:** sem alvo, o relatório fecha com `GitHub not validated: not provided` (no idioma do relatório) e o veredito não muda. Um 404 só quer dizer "não existe" quando o login do token (`GET /user`) é o próprio dono e o token é clássico com o escopo `repo` (cabeçalho `X-OAuth-Scopes`): o relatório fecha com `GitHub not validated: repository does not exist`, e o veredito não muda. Nos outros casos (sem token, outro login, dono organização, token fine-grained ou token só com `public_repo`) o token pode só não enxergar o repositório: o relatório fecha com `GitHub not validated: repository does not exist or the token cannot see it`, e o `github` inteiro fica `not_verified`. O `github check` sai com pelo menos `2` sempre que nada foi validado.
- **Limites de plano e de visibilidade:** um recurso que o GitHub não oferece a este repositório privado (a resposta "Upgrade to GitHub Pro", o Private Vulnerability Reporting e a aprovação de fork, que só existem em repositório público, ou o `security_and_analysis` ausente para admin) sai com o recurso e o limite, nunca como falta de permissão: com `--public` é um `not_verified` parcial, então o `can_publish` nunca sai `yes` sem essa verificação; num relatório privado vai para `manual_review`. As outras recusas guardam a mensagem do GitHub (uma linha, até 200 caracteres) e o endpoint no motivo do `not_verified`; em chaves de deploy, webhooks e colaboradores, a mensagem do GitHub não é repetida. Uma recusa que cita SAML ou SSO recebe uma mensagem fixa pedindo para autorizar o token para a organização.
- **Contagens:** listas paginadas por cursor (como issues) são lidas página a página; passando do teto de 10 páginas, a contagem sai como `≥N`.
- **Visibilidade:** sem `--public`/`--private` e sem `visibility:` no `.repoguard.yml`, vale a visibilidade que o GitHub mostra.
- **Plano gratuito:** num repositório privado de conta gratuita, a proteção da branch e os rulesets não são aplicados; isso sai uma vez como `github.plan-without-protection`, no lugar das regras da branch.
- **Code scanning (só em relatório público):** basta a configuração padrão ativada, ou uma análise sem erro, de qualquer ferramenta, na branch padrão nos últimos 90 dias. O achado exige a configuração padrão lida como não ativada, nenhuma análise dessas e uma linguagem que o CodeQL analise. Num repositório privado conferido com `--public` sem o Code Security, isso é um limite, não um achado.
- **Chaves de deploy, webhooks, SHA, colaboradores:** um webhook é apontado quando não está inativo e usa `http://`, não verifica o TLS ou não tem segredo. O relatório traz o id da chave ou do webhook, ou o número de colaboradores, nunca a URL, o título da chave ou um login. A exigência de SHA não é apontada quando as Actions estão desligadas ou só permitem actions do próprio dono. Em repositório pessoal conta todo colaborador que não seja o dono; convites pendentes não são contados. Webhooks e secrets da organização não são lidos.
- **O seu e-mail de commit:** todo relatório público que lê o GitHub pede em `manual_review` que você ligue o "Keep my email addresses private", que o repo-guard não consegue ler. Esse lembrete não muda o veredito.
- **Waivers:** `target: github` cobre estas críticas, e um waiver com `id: github` e `target: github` cobre os `not_verified` dele.

| Regra | Gravidade | Objetivo |
|---|:---:|---|
| `github.self-hosted-runner` | 🔴 🌐 | Runners self-hosted registrados em um repositório público. |
| `github.unprotected-branch` | 🟠 | Branch padrão sem proteção. |
| `github.force-push-allowed` | 🟠 | Force push permitido na branch protegida. |
| `github.secret-scanning-disabled` | 🟠 | Secret scanning desligado. |
| `github.push-protection-disabled` | 🟠 | Push protection desligado, então pushes com segredos conhecidos não são bloqueados. |
| `github.history-outside-git` | 🟠 🌐 | Issues, PRs, comentários e logs do Actions que ficariam públicos junto com o repositório. |
| `github.branch-deletion-allowed` | 🟡 | A branch protegida pode ser apagada. |
| `github.missing-status-checks` | 🟡 | Sem verificações de status obrigatórias antes do merge. |
| `github.dependabot-disabled` | 🟡 | Alertas e atualizações de segurança do Dependabot desligados. |
| `github.actions-token-write` | 🟡 | `GITHUB_TOKEN` com acesso de escrita por padrão. |
| `github.fork-pr-without-approval` | 🟡 🌐 | Workflows de PRs vindos de forks rodando sem aprovação. |
| `github.pvr-disabled` | 🟡 🌐 | Private Vulnerability Reporting desligado. |
| `github.unprotected-release-tags` | 🟡 🌐 | Tags de release que podem ser movidas para outro código. |
| `github.plan-without-protection` | 🟡 | Um repositório privado em plano gratuito, onde a proteção de branch não é aplicada. |
| `github.code-scanning-disabled` | 🟡 🌐 | Nenhum code scanning ativo na branch padrão. |
| `github.deploy-key-write` | 🟡 | Chave de deploy com acesso de escrita. |
| `github.insecure-webhook` | 🟡 | Webhook por `http://`, sem verificar TLS ou sem segredo. |
| `github.secret-scanning-without-extras` | 🔵 🌐 | Secret scanning sem padrões personalizados nem verificação de validade. |
| `github.mutable-releases` | 🔵 🌐 | Releases cujos binários podem ser trocados depois de publicados. |
| `github.sha-pinning-not-required` | 🔵 | As actions não precisam ser fixadas por SHA de commit. |
| `github.human-review` | ⚪ | Revisão humana não exigida antes do merge. |
| `github.outside-collaborators` | ⚪ | Quantos colaboradores externos podem escrever. |
| `github.inventory.*` | ⚪ 🌐 | Inventário pré-publicação: `actions-runs`, `issues`, `pull-requests`, `comments`, `wiki` e `pages` (só o que existe). |

#### `github-content`: o que é publicado fora do Git

Roda com `repoguard github content DONO/REPO` (o `github.repo` do `.repoguard.yml` é o alvo padrão). Baixa para uma pasta temporária o que o repositório publica fora do Git, procura segredos com o Gitleaks e os termos da lista privada, e apaga a pasta. Um achado informa o tipo do item, o link, o tipo do segredo e o número de linhas, nunca o valor, o termo ou o texto.

- **O que lê:** issues e pull requests (título e texto), os comentários deles, comentários de revisão, revisões e comentários de commit, Releases (nome, texto, tag, nomes e rótulos dos arquivos, e o conteúdo dos arquivos de texto) e os logs dos jobs das execuções mais novas do Actions.
- **O que não lê:** Discussions, a wiki, Projects, artefatos de workflow, resumos e anotações de job, histórico de edições, itens apagados, labels, milestones, títulos de execução, nomes de jobs, nomes de branches, o interior de arquivos compactados e imagens. Os arquivos de Release compactados e binários são contados em um item de `manual_review` que cita até 20 deles (nome ou id, e tamanho); como não foram lidos, o resumo de segurança fica então no máximo em `safe_with_remarks`, e isso sozinho mantém o código de saída em `0`.
- **Token:** as mesmas origens do `github check`, enviado só para `api.github.com`; o download de um log é redirecionado para um host de logs do GitHub, sem o token. Um token fine-grained precisa de `Metadata: read`, `Issues: read`, `Pull requests: read`, `Contents: read` e `Actions: read`; um token clássico não precisa de escopo em repositório público e precisa de `repo` em repositório privado. Releases em rascunho só aparecem para um token que pode escrever no repositório. Sem token, o GitHub permite 60 requisições por hora e nenhum log.
- **Requisições e tempo:** uma para o repositório, uma a cada 100 itens de cada lista, uma por pull request (revisões), uma por execução do Actions (jobs), uma por job (log) e uma por arquivo de Release. Os downloads param aos 8 minutos e a verificação toda aos 10.
- **Limites:** até 100 páginas por lista, `--runs` execuções (padrão 50), `public_releases` Releases (padrão 20, no máximo 100), 100 MB por log ou arquivo de Release e 1 GiB por execução do comando. O que não foi lido sai como `not_verified`, nunca `ok`, e pesa em todos os perfis. O que um limite deixou de fora é contado por tipo em um item (`actions-run` para execuções não olhadas, `actions-log` para logs), e uma lista cortada no teto de páginas tem o próprio item. Um waiver com `id: github-content` e `scope: repository` aceita só esses dois. Ele não aceita o que o tempo, o limite de taxa da API ou um erro deixaram de fora, uma lista que não pôde ser lida ou foi recusada, um texto que não pôde ser pesquisado, nem a falta do Gitleaks ou da lista privada. Por isso, um repositório com mais execuções que `--runs` sai com `2` até você aumentar o número ou dar o waiver.
- **Busca em lotes:** o Gitleaks roda sobre o texto baixado em lotes. Um lote que falha (por exemplo, com achados demais) é informado como itens não pesquisados por segredos, e os outros lotes continuam valendo. A busca dos termos privados roda antes do Gitleaks, por no máximo 3 minutos e no máximo metade do tempo que resta; o que qualquer das buscas não alcançou a tempo sai como `not_verified`.
- **Ferramenta ou lista ausente:** sem o Gitleaks, a busca de segredos é `not_verified`. Sem a lista privada, um repositório público fica `not_verified` no lado da publicação, e um privado ganha um item em `manual_review`.
- **Waivers:** `file:` recebe o local mostrado no achado, como `issues/12#issuecomment-34`, e cobre só aquele item.

| Regra | Severidade | Objetivo |
|---|:---:|---|
| `github-content.secret` | 🔴 | Um segredo em issue, pull request, comentário, revisão, Release ou log do Actions. |
| `github-content.private-term` | 🟠 | Um termo da lista privada nesse conteúdo. |

#### `android-artifact`: APK e AAB publicados (sem ferramenta externa; `apksigner` opcional)

Lê o que o usuário instala de fato, não o código: o APK ou AAB publicado. Roda com `repoguard artifact check ARQUIVO.apk|ARQUIVO.aab` (vários arquivos de uma vez) e com `scan --github DONO/REPO` ou `artifact check --github DONO/REPO` num projeto Android, que leem os assets APK e AAB do último Release do GitHub. Um `scan` offline comum nunca procura artefatos, e nunca em `build/`: ali ele fica `skipped` (`poc`, `standard`) ou `not_verified` (`production`) com "nenhum artefato avaliado".

- **O que lê:** o manifesto binário (APK) ou o manifesto em protobuf (AAB), o APK Signing Block (esquemas v2 e v3), os arquivos da assinatura v1 em `META-INF/` e o certificado de assinatura. Toda a leitura é feita dentro do repo-guard, com tetos de tamanho, entradas, profundidade e taxa de compressão; um artefato que não pôde ser lido é `not_verified` parcial, nunca `ok`.
- **Assinatura:** o certificado é lido e comparado com o certificado de debug do Android (`CN=Android Debug`). A assinatura em si é verificada com `apksigner verify` quando o build-tools do Android SDK está instalado (`PATH`, `ANDROID_HOME` ou `ANDROID_SDK_ROOT`; no Windows roda `java -jar lib/apksigner.jar`, então precisa também do Java). Sem ele, e sempre para AAB, o relatório diz "certificado lido, assinatura não verificada criptograficamente" como `not_verified` parcial. O `doctor` mostra se o `apksigner` foi encontrado; o repo-guard nunca o baixa.
- **Releases do GitHub:** os assets são baixados para uma pasta temporária apagada no fim, até 300 MiB por asset e 1 GiB por execução, com o token enviado só para `api.github.com` (o redirecionamento do download vai só para os hosts de download do próprio GitHub, sem o token). Em varredura pública lê também os Releases mais recentes (`public_releases` no `.repoguard.yml`, padrão 20, no máximo 100) para a `insecure-old-release`.
- **Defasagem:** a `outdated` compara `versionCode` e `versionName` do artefato com os literais do `defaultConfig` do módulo do app. Quando um dos lados é desconhecido, diz isso na cobertura em vez de adivinhar.

| Regra | Severidade | Objetivo |
|---|:---:|---|
| `android-artifact.debug-certificate` | 🔴 | Um artefato publicado assinado com o certificado de debug. |
| `android-artifact.debuggable` | 🔴 | Um artefato publicado que é depurável. |
| `android-artifact.missing-v2-v3-signature` | 🟠 | Um APK assinado só com o esquema v1. |
| `android-artifact.insecure-old-release` | 🟠 🌐 | Releases públicos antigos que continuam inseguros e ainda podem ser baixados. |
| `android-artifact.allow-backup` | 🟡 | Um APK ou AAB publicado com `allowBackup`. |
| `android-artifact.outdated` | 🔵 | Um artefato publicado que difere do código atual. |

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
- **Desenho:** a justificativa, os princípios e as escolhas estão em [docs/design.md](docs/design.md) (em inglês)

---

## 📦 Download e primeiros passos

### Instalar a partir do Release

Cada [Release do GitHub](https://github.com/dellanio/repo-guard/releases) traz um binário pronto para Windows x64 (`.zip`), Linux x64 e Linux ARM64 (`.tar.gz`), além do `SHA256SUMS`, de um SBOM CycloneDX (`.cdx.json`) e de uma atestação de proveniência do build. O arquivo contém uma pasta com o binário `repoguard` (`repoguard.exe` no Windows), `LICENSE` e `NOTICE`.

Windows x64 (PowerShell): baixe, confira o SHA-256 com o `SHA256SUMS` e descompacte.

```powershell
# A versão mais recente; ajuste o alvo para a sua plataforma.
$v = (Invoke-RestMethod "https://api.github.com/repos/dellanio/repo-guard/releases/latest").tag_name.TrimStart("v")
$t = "x86_64-pc-windows-msvc"
$base = "https://github.com/dellanio/repo-guard/releases/download/v$v"
Invoke-WebRequest "$base/repoguard-$v-$t.zip" -OutFile "repoguard-$v-$t.zip"
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
# Compara com a linha correspondente do SHA256SUMS
$expected = ((Select-String -Path SHA256SUMS -Pattern "repoguard-$v-$t.zip").Line -split "\s+")[0]
$actual = (Get-FileHash "repoguard-$v-$t.zip" -Algorithm SHA256).Hash
if ($expected -ne $actual) { throw "o SHA-256 não confere" }
Expand-Archive "repoguard-$v-$t.zip" -DestinationPath .
.\repoguard-$v-$t\repoguard.exe --version
```

Linux x64 ou ARM64 (bash): baixe, confira e instale.

```bash
# A versão mais recente; ajuste o alvo para a sua plataforma.
v=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/dellanio/repo-guard/releases/latest); v=${v##*/v}
t=x86_64-unknown-linux-gnu   # aarch64-unknown-linux-gnu
base="https://github.com/dellanio/repo-guard/releases/download/v$v"
curl -fsSLO "$base/repoguard-$v-$t.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf "repoguard-$v-$t.tar.gz"
mkdir -p ~/.local/bin
install -m 755 "repoguard-$v-$t/repoguard" ~/.local/bin/repoguard
repoguard --version
```

As URLs apontam para o Release da versão em `$v` / `v`, e o nome dos arquivos carrega essa versão. Os comandos acima pegam o Release mais recente; para instalar outro, coloque o número dele em `$v` / `v`, como `1.1.0` (veja a [página de Releases](https://github.com/dellanio/repo-guard/releases)).

Confira onde e como o arquivo foi construído, com o [GitHub CLI](https://cli.github.com/) (o nome do arquivo deve ser o do que você baixou):

```bash
gh attestation verify "repoguard-$v-$t.tar.gz" --repo dellanio/repo-guard
```

Depois coloque o binário `repoguard` no seu `PATH` e rode `repoguard --version`.

### Compilar a partir do código-fonte

Para compilar, você precisa do Rust estável 1.95 ou mais novo.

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

Alguns conectores precisam de ferramentas externas. Hoje são o Gitleaks (`secrets`), o Opengrep (`sast` e a parte de código do `secure-defaults`), o Safe Anything (`patterns`), o zizmor e o actionlint (`actions`) e o OSV-Scanner (`dependencies`, um binário único de cerca de 59 MB). Instale o que faltar para a sua plataforma (o `doctor --install` baixa as seis):

```powershell
repoguard doctor --install
```

O `doctor --install` baixa por HTTPS só as ferramentas que faltam, confere o SHA-256 do manifesto embutido antes de abrir o pacote e não instala nada se o hash não bater. Não precisa de direitos de administrador. O Opengrep é o maior: cerca de 160 MB para baixar no Linux e cerca de 200 MB depois de descompactado no Windows (a partir de um zip de 44 MB). Ele também busca as bases de vulnerabilidades do OSV que faltarem (veja abaixo).

| Configuração | Valor |
|---|---|
| Pasta das ferramentas no Windows | `%LOCALAPPDATA%\repoguard\tools` |
| Pasta das ferramentas no Linux | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | Muda a pasta das ferramentas. Só caminhos absolutos: um caminho relativo seria resolvido a partir da pasta atual, que pode ser o repositório analisado. |
| Ferramenta encontrada no `PATH` | Ignorada. Só vale a cópia do manifesto; qualquer outra versão conta como ausente. |

Se uma ferramenta estiver ausente, o `scan` avisa no stderr e continua. Os conectores afetados saem como `not_verified`, nunca como `ok`:

```
Falta 1 ferramenta: gitleaks (secrets)
→ rode: repoguard doctor --install
```

### Base de vulnerabilidades

O `dependencies` lê uma cópia local da base do OSV: um zip por ecossistema (npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io e NuGet), cerca de 312 MB no total. O `doctor --install` baixa os zips que faltarem e o `repoguard doctor --update-db` atualiza todos. O `doctor` mostra a idade da base. O `scan` avisa quando ela tem mais de 7 dias, e com `--profile production` o conector fica `not_verified` quando ela tem mais de 30 dias.

| Configuração | Valor |
|---|---|
| Pasta da base no Windows | `%LOCALAPPDATA%\repoguard\osv-db` |
| Pasta da base no Linux | `~/.local/share/repoguard/osv-db` |
| `REPOGUARD_OSV_DB_DIR` | Muda a pasta da base. Só caminhos absolutos, pelo mesmo motivo do `REPOGUARD_TOOLS_DIR`. |

Um ecossistema que o repositório usa e que não tem base sai como `not_verified`, com `repoguard doctor --update-db` como correção, nunca como `ok`.

Antes de rodar os conectores, o `scan` avisa no stderr quando o repositório tem lockfile de um ecossistema sem base. Ele nunca baixa nada.

---

## ⌨️ Principais comandos

```powershell
# Analisa a pasta atual e imprime um relatório em texto
repoguard scan

# Avalia como um repositório que é (ou está para ficar) público
repoguard scan --public

# JSON para ferramentas, Markdown para o resumo de um passo do CI
repoguard scan --format json --out report.json
repoguard scan --format markdown

# Perfil mais rigoroso, falhando o build com achados médios ou piores
repoguard scan --profile production --fail-on medium

# Mostra as stacks detectadas e quais conectores rodariam
repoguard detect

# Explica uma regra: por que importa, como corrigir, como verificar, fontes
repoguard explain secrets.secret-in-history

# Confere as configurações do repositório no GitHub (precisa de GH_TOKEN, GITHUB_TOKEN ou gh auth login)
repoguard github check DONO/REPO
repoguard github check DONO/REPO --public

# Procurar segredos e termos privados em issues, pull requests, comentários, revisões, Releases e logs do Actions
repoguard github content DONO/REPO
repoguard github content DONO/REPO --runs 200

# Varre e valida o GitHub no mesmo relatório (o único jeito de o scan ficar online)
repoguard scan --public --github DONO/REPO

# Conferir artefatos Android publicados, locais ou do último Release do GitHub
repoguard artifact check app-release.apk app-release.aab
repoguard artifact check --github DONO/REPO --public

# Cria um .repoguard.yml com o perfil, a visibilidade e o repositório do GitHub
repoguard init --profile standard --private

# Registra uma exceção com prazo (90 dias no máximo)
repoguard waiver add --rule hygiene.missing-security-md --repository-scope --reason "Internal tool" --author "your-name" --expires-on 2027-03-01

# Exceção para uma dependência vulnerável (package e vulnerability são obrigatórios)
repoguard waiver add --rule dependencies.cve --file package-lock.json --package example-package --vulnerability GHSA-xxxx-xxxx-xxxx --reason "No fixed version yet" --author "your-name" --expires-on 2027-03-01
# Exceção para um host de origem de dependência (--host é obrigatório)
repoguard waiver add --rule supply-chain.unknown-source --file package-lock.json --host npm.example.com --reason "Espelho da empresa" --author "seu-nome" --expires-on 2027-03-01

# Mostra as ferramentas instaladas e ausentes, a lista de bloqueio, e o perfil e a visibilidade em vigor
repoguard doctor

# Diz o que um scan deixaria sem verificar, sem rodá-lo e sem usar a rede
repoguard doctor --check

# Baixa ou atualiza a base de vulnerabilidades do OSV (8 ecossistemas, cerca de 312 MB)
repoguard doctor --update-db
```

### Opções do `scan`

| Opção | Descrição |
|---|---|
| `[PATH]` | Repositório a analisar (padrão: `.`) |
| `--public` · `--private` | Visibilidade usada na avaliação. As regras só para repositórios públicos (🌐) rodam com `--public`. |
| `--profile <poc\|standard\|production>` | Perfil de política (padrão: `standard`, ou o que estiver no `.repoguard.yml`) |
| `--format <text\|json\|markdown>` | Formato do relatório (padrão: `text`) |
| `--out <file>` | Grava o relatório completo em um arquivo e imprime só o resumo |
| `--fail-on <critical\|high\|medium\|low\|never>` | Muda só o limite do código de saída |
| `--github <OWNER/REPO>` | Valida também as configurações do repositório no GitHub (veja o conector `github` acima). Sem ela, o `scan` continua offline |
| `--lang <en\|pt-BR\|es\|fr\|zh-CN>` | Idioma do relatório e das mensagens (opção global, vale em qualquer comando; padrão `en`). Veja [Idioma do relatório](#idioma-do-relatório) |

### Opções do `doctor --check`

`repoguard doctor [PATH] --check` mostra, para cada conector, se ele roda, não roda (e por quê) ou não se aplica, com as mesmas regras do `scan`. Confere as ferramentas e a permissão de execução delas, a base OSV de cada ecossistema que o repositório usa, a denylist e a pasta temporária. Não roda conector nem usa a rede. Aceita `--profile`, `--public` · `--private` e `--format <text|json>`. Sai com `0` se a cobertura seria completa, `2` se seria parcial e `3` em erro de configuração. O que depende do conteúdo dos arquivos (ilegíveis ou grandes demais, ferramenta que falha) só aparece no `scan`. Sem `--check`, o `doctor` funciona como antes.

### Opções do `github check`

`repoguard github check [OWNER/REPO]` aceita `--path <pasta>` (de onde o `.repoguard.yml` é lido, padrão `.`), `--public` · `--private`, `--profile`, `--format`, `--out` e `--fail-on`, como o `scan`. O relatório tem o mesmo formato, com a cobertura local vazia (`"history": "not_scanned"`).

### Opções do `github content`

`repoguard github content [OWNER/REPO]` aceita as opções do `github check` e mais `--runs <N>`: de quantas das execuções mais novas do Actions os logs são lidos (padrão 50, de 0 a 1000).

### Opções do `artifact check`

O `repoguard artifact check [ARQUIVO...]` recebe arquivos APK e AAB e `--github <DONO/REPO>` (ao menos um dos dois), mais `--path <pasta>` (de onde vêm o `.repoguard.yml` e o código usado pela `outdated`, padrão `.`), `--public` · `--private`, `--profile`, `--format`, `--out` e `--fail-on`, como o `scan`. O relatório tem o mesmo formato, só com o `android-artifact` e a cobertura local vazia (`"history": "artifact_only"`). Quando um artefato não pôde ser lido ou foi verificado só em parte (por exemplo, sem `apksigner`), o resumo de segurança é `not_verified`, nunca `safe`, e o código de saída é pelo menos `2` (`0` com `--fail-on never`).

### Perfis

| Perfil | Bloqueia a partir de | Conectores obrigatórios |
|---|---|---|
| `poc` | 🔴 Crítica | `secrets` e `forbidden-files` |
| `standard` *(padrão)* | 🟠 Alta | todo conector que se aplica às stacks detectadas |
| `production` | 🟡 Média | todos os conectores |

### Códigos de saída

| Código | Significado |
|:---:|---|
| `0` | `safe` ou `safe_with_remarks` (seguro, com ressalvas) |
| `1` | `unsafe`, `can_publish = no`, ou um erro administrativo |
| `2` | `not_verified` (não verificado), sem motivo para `1` |
| `3` | Erro de uso ou erro interno do repo-guard |

O `1` vale mais que o `2`. Uma checagem desligada com `disabled:` ou arquivos escondidos com `ignored:` também dão `2`, a não ser que um waiver os cubra.

### Formatos de relatório

`text` é para pessoas, `markdown` serve para um pull request ou para o resumo de um passo do CI, e `json` é para ferramentas. O JSON traz `"schema_version": 3`: `manual_review` (itens para conferir manualmente) é uma lista de objetos com `validator`, `what`, `reason`, `file` e `line`, e `missing_tools` lista as ferramentas que faltam com `tool`, `version` e `connectors`. Traz também `"language"` e campos `code` estáveis (veja [Idioma do relatório](#idioma-do-relatório)). `coverage_status` (`complete` ou `partial`) diz se ficou sem fazer alguma verificação obrigatória do perfil (ou, em público, uma de que o `can_publish` depende); `coverage_gaps` lista cada lacuna com `validator`, `code`, `required`, `how_to_resolve` e `accepted` (por waiver); `missing_databases` lista os ecossistemas sem base OSV; cada validador tem `partial` (rodou, mas deixou algo sem verificar) e `findings_omitted` (achados cortados da lista).

Todos os campos, as tabelas de `outcome` e `exit_code` e o JSON de erro estão em [docs/json-schema.md](docs/json-schema.md) (em inglês). Um agente decide pelo `outcome`.

### Idioma do relatório

O relatório, os textos das regras e as mensagens da CLI saem em **inglês** por padrão. Você pode pedir português do Brasil (`pt-BR`), espanhol (`es`), francês (`fr`) ou chinês simplificado (`zh-CN`). Vale a primeira opção que existir:

1. `--lang <código>`, opção global que funciona em qualquer comando;
2. a variável de ambiente `REPOGUARD_LANG` (vazia conta como não definida);
3. `language:` no `.repoguard.yml` do repositório;
4. `en`.

```bash
repoguard scan . --lang es                 # 1. opção, em qualquer comando
REPOGUARD_LANG=fr repoguard scan .         # 2. variável de ambiente
repoguard scan .                           # 3. "language: pt-BR" no ./.repoguard.yml
```

```yaml
# .repoguard.yml
profile: standard
visibility: public
language: pt-BR   # en (padrão), pt-BR, es, fr ou zh-CN
```

Os códigos ignoram maiúsculas e aceitam `_` no lugar de `-` (`pt_br` funciona). Um valor desconhecido, na opção, na variável ou no arquivo, é erro de uso: código de saída 3, com a lista dos códigos aceitos. O repo-guard não olha o idioma do sistema operacional. `doctor` e `explain` também leem `language:` do `.repoguard.yml` do repositório, o mesmo arquivo que o `scan` usa.

O idioma muda só o texto escrito para pessoas. Chaves do JSON, IDs de regra, valores de enum, veredito, `id` das críticas e códigos de saída são iguais em qualquer idioma. O JSON traz `"language"` logo depois de `"schema_version"`, e cada item com texto dinâmico traz um `code` estável (`not_verified[].code`, `manual_review[].code`, `coverage.excluded[].code`, `validators[].reason_code`, `findings[].evidence_code` e `remarks`, uma lista de `{code, text}`), então as ferramentas nunca precisam comparar palavras traduzidas:

```json
{
  "schema_version": 3,
  "language": "pt-BR",
  "remarks": [
    { "code": "report.visibility_assumed_private", "text": "visibilidade não informada: assumida privada" }
  ],
  "validators": [
    { "id": "secrets", "status": "not_verified", "reason": "…", "reason_code": "secrets.gitleaks_missing" }
  ]
}
```

O `--help` continua em inglês, assim como o `how_to_verify` (é um comando para rodar). As traduções foram feitas com ajuda de IA e aceitam correções por pull request: edite `src/i18n/<código>.yml` ou `src/conectores/<id>/texts.<código>.yml` (veja [Translating](docs/connectors.md#translating), em inglês). Um texto que falta em um idioma sai em inglês.

---

## 🔒 Modelo de segurança e privacidade

- **Somente leitura:** o repo-guard nunca executa código, scripts, hooks ou arquivos de build do repositório analisado, e nunca chama o binário `git` (só o Safe Anything chama, e o Opengrep pode chamar, ambos confinados à cópia; veja as Limitações).
- **Varredura offline:** o `scan` não faz conexões de rede. O `doctor` é o único comando que usa a rede (`--install` e `--update-db`), e só busca as URLs do manifesto embutido e os zips da base do OSV em `osv-vulnerabilities.storage.googleapis.com`.
- **Downloads verificados:** só HTTPS, limite de 200 MiB para as ferramentas, SHA-256 conferido antes da extração e instalação atômica. Os zips da base do OSV não têm checksum publicado (veja Limitações).
- **Ferramentas isoladas:** as ferramentas externas rodam com o ambiente limpo, limite de tempo de 100 segundos, saída limitada a 64 MiB e uma pasta de trabalho fora do repositório analisado.
- **Segredos mascarados:** o resultado do Gitleaks que o repo-guard lê nunca contém os valores dos segredos. Nenhum formato de relatório mostra caminhos absolutos.
- **Sem telemetria:** nada é enviado para lugar nenhum. A lista privada de bloqueio fica na sua máquina (`%LOCALAPPDATA%\repoguard\owner-denylist.yml` no Windows, `~/.config/repoguard/owner-denylist.yml` no Linux, ou `REPOGUARD_DENYLIST`).

---

## 🛠️ Compilar e testar

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Os testes que rodam as ferramentas de verdade (Gitleaks, Opengrep, Safe Anything, zizmor, actionlint e OSV-Scanner) só rodam com `REPOGUARD_TEST_TOOLS=1`, depois de `repoguard doctor --install` (que também baixa a base do OSV). O CI roda os mesmos passos no Windows e no Linux, depois analisa este repositório com o próprio repo-guard e publica o relatório no resumo da execução. Veja [CONTRIBUTING](CONTRIBUTING.md). As mudanças de cada versão estão no [CHANGELOG](CHANGELOG.md) (em inglês).

---

## ⚠️ Limitações

- Hoje todos os conectores rodam. `github` só roda com `github check` ou `scan --github`, `github-content` só com `github content`, e `android-artifact` só com `artifact check` ou `scan --github`.
- Os conectores de código-fonte Android são heurísticos. O `android-webview` não vê uma proteção escrita como retorno antecipado (`if (!BuildConfig.DEBUG) return`) ou como o `else` de um teste negado, e por isso as acusa como sem proteção; acha a classe da ponte só no mesmo arquivo ou pasta; HTML sem nenhuma CSP não é crítica. O `android-build` não segue valores por variáveis, blocos `ext` ou convention plugins (eles saem como `not_verified`), não vê uma configuração de uma linha como `android.buildTypes.release.minifyEnabled = false` e não lê o `gradle.properties`. O `android-manifest` lê os manifestos-fonte, não o mesclado: manifestos de bibliotecas mesclados no build não são vistos, e um manifesto `release` que sobrescreve um atributo do `main` com `tools:replace` não apaga a crítica do `main`. Um receiver isento por escutar só broadcasts do sistema ainda recebe `Intent` explícita de outros apps, então o `onReceive` dele precisa conferir a ação; o conector não lê o código para confirmar. O `android-pipeline` lê só GitHub Actions e não segue workflows reutilizáveis nem scripts.
- No código da aplicação, o `secure-defaults` só vê a configuração de TLS escrita no próprio código. Um valor lido quando o programa roda (variável de ambiente, arquivo de configuração) não é conferido. Isso inclui uma lista de grupos de troca de chaves lida de uma variável de ambiente.
- O `secure-defaults` não segue um `include` relativo de um arquivo que não seja, ele mesmo, um candidato (por exemplo `include snippets/tls.inc;` no nginx). Um `include` de um arquivo fora do repositório também não é seguido: ele aparece em `coverage.excluded` (fora da cobertura) e não muda o veredito.
- O `secrets` analisa uma cópia temporária achatada do escopo, então as exclusões de pasta padrão do Gitleaks (como `node_modules/` e `vendor/`) não valem. Isso só pode acrescentar achados. O Gitleaks também pula arquivos pelo nome e pelos primeiros bytes (`package-lock.json`, `*.svg`, `*.pdf`, `gradlew`, `*.gz` e outros): o texto é entregue a ele com um nome neutro ou depois de uma primeira linha neutra, e assim é varrido; de um PDF ou de um arquivo comprimido, isso são os bytes crus, não o que está comprimido dentro. Esse conteúdo, e o texto em UTF-32, também sai na cobertura como possivelmente não varrido. Duas coisas não são, e saem na cobertura: `go.sum`, `go.work.sum` e `verification-metadata.xml`, cujas somas de verificação o Gitleaks acusa como segredo, e conteúdo binário (um byte NUL nos primeiros 8 KiB), que o Gitleaks pode não varrer. Arquivos com mais de 5.000.000 de bytes são pulados e listados na cobertura com o motivo. Conteúdo com mais de 100.000 bytes vai ao Gitleaks em partes que se sobrepõem em 16 KiB, para um segredo não se perder entre os blocos de leitura dele; conteúdo binário (um byte NUL nos primeiros 8 KiB) vai inteiro, e um segredo entre dois blocos dele pode não ser achado. Também pode não ser achado um segredo maior que 16 KiB (codificado ou não) que caia entre duas partes; uma chave privada fica inteira quando começa no máximo 64 KiB antes do corte e cabe numa parte. Quando um corte cai no meio de uma linha, o conteúdo inteiro também é entregue uma vez, então partir não perde o que o Gitleaks acha no conteúdo sem partir.
- Conteúdo montado para fazer o Gitleaks usar mais de 3 GB de memória é informado como não buscado.
- Stacks detectadas sem conector próprio resultam em uma avaliação parcial.
- O `github` fala só com `api.github.com` (o GitHub Enterprise Server não é suportado) e não segue redirecionamento, então um repositório renomeado precisa do nome novo. Um 404 dos endpoints de alertas do Dependabot e de Immutable Releases só conta como "desligado" quando o token é admin do repositório; senão vira `not_verified` ou item de `manual_review`. Runners compartilhados por uma organização não aparecem no endpoint do repositório e vão para `manual_review`. Listas são lidas até 10 páginas e 20 rulesets de tag. Webhooks e secrets da organização não são lidos. A análise que o CodeQL faz dos arquivos de workflow não conta como linguagem. Sem a configuração padrão, um repositório sem pushes precisa de uma análise agendada para ficar dentro dos 90 dias, e um repositório arquivado não é exceção. Convites pendentes não contam como colaboradores e, no code scanning, vale a análise de qualquer ferramenta, cubra ela o que cobrir. O `github check` não varre o conteúdo de issues, comentários nem logs do Actions: isso é do `github content`.
- O `github content` não lê Discussions, a wiki, Projects, artefatos de workflow, resumos e anotações de job, histórico de edições, itens apagados, labels, milestones, títulos de execução, nomes de jobs, nomes de branches, o interior de arquivos compactados nem imagens, e sem token fica limitado a 60 requisições por hora e não lê logs. O texto é entregue ao Gitleaks em partes, cortadas como no `secrets`: um segredo com mais de 16 KiB (codificado ou não) que caia entre duas partes pode não ser achado; uma chave privada é mantida inteira quando começa no máximo 64 KiB antes do corte e cabe numa parte. Quando um corte cai no meio de uma linha, o conteúdo inteiro também é entregue uma vez, de modo que partir não perde o que o Gitleaks acha no conteúdo não partido; só para conteúdo de até 5.000.000 de bytes, porque o Gitleaks pula arquivos maiores. Um texto cheio de segredos pode gastar o tempo da busca; o resto é então relatado como não buscado. Um segredo ou termo privado colado a uma sequência de escape de terminal quebrada pode perder a primeira letra e passar despercebido.
- O `android-artifact` lê só `.apk` e `.aab` (não `.apks`, `.xapk` nem o arquivo da assinatura v4), não roda o MobSF e ainda não tem regra para componentes exportados. A assinatura de um AAB nunca é verificada criptograficamente. Quando o manifesto traz `debuggable` ou `allowBackup` como referência a recurso, o valor não é resolvido e o item vira `not_verified` parcial; `allowBackup` ausente conta como ligado, como na plataforma.
- Conteúdo que existe só no histórico (binários grandes, configuração de cliente na nuvem) ainda não é avaliado e aparece em `manual_review`.
- `sast`, `patterns`, `actions` e a parte de código do `secure-defaults` olham só a árvore de trabalho (arquivos rastreados e arquivos não rastreados que o Git não ignora), não o histórico. O `secrets`, o `forbidden-files`, o `personal-data`, o `authors`, o `ai-traces` e o `metadata` olham o histórico.
- O `metadata` não lê tudo o que pode carregar metadados:
  - Arquivos acima de 5 MiB (PNG, JPEG, WebP, PDF), 100 MiB (vídeo, áudio, HEIC, AVIF, documentos) ou 32 MiB (notebooks) não são verificados, nem os ponteiros do Git LFS sem o conteúdo.
  - Trilhas de telemetria GoPro e `camm` e caixas de fabricante da Canon saem como não verificadas. Outras trilhas de metadados temporizados (alguns vídeos de iPhone) não são lidas nem avisadas. Um vídeo colado depois do fim de um JPEG (foto em movimento) não é lido.
  - Arquivos antigos e binários do Office (`.doc`, `.xls`, `.ppt`), `.xlsb`, documentos embutidos em documentos, SVG, GIF e TIFF não são lidos.
  - Nos notebooks, `metadata.widgets` e endereços `data:` em Markdown ou HTML não são lidos. Um notebook anterior ao nbformat 4 não é verificado.
  - No PDF, um valor guardado como objeto separado é seguido até 16 vezes; o que não dá para seguir deixa o arquivo como não verificado.
  - Em documentos e notebooks, os nomes de autor que os próprios programas gravam são ignorados: `python-docx`, `openpyxl`, `Apache POI`, `Microsoft Office User` e `Unknown Author`.
  - O `personal-data`, o `ai-traces` e o `hidden-text` continuam sem ler arquivos acima de 5 MiB, então um arquivo assim deixa a varredura `not_verified` mesmo quando o `metadata` o leu.
  - O `metadata` para depois de 100 segundos, guarda o que achou e relata o resto como não verificado.
- O `hidden-text` lê só a árvore de trabalho, o conteúdo preparado no índice e as mensagens de commit e de tag anotada: não lê os arquivos de commits antigos nem as Git Notes, então um caractere removido num commit posterior não é acusado. Um arquivo binário (byte nulo nos primeiros 8 KB, ou em qualquer posição de um arquivo que não é UTF-8 válido; UTF-16 com BOM é lido) não é conferido, e arquivos acima de 5 MiB saem como não verificados. Sequências curtas de seletores de variação (até 7) e juntores fora de letras latinas não são acusados, então ainda dá para esconder dados assim.
- `supply-chain` lê só a árvore de trabalho, não o histórico. Lockfiles sem leitor aqui (`yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `go.mod`, `pom.xml`, `gradle.lockfile`, `Gemfile.lock`, `packages.lock.json`, `conan.lock`, `pubspec.lock`, `mix.lock` e `package-lock.json` v1) saem como não verificados. Catálogos de versões, os scripts que o `apply from` baixa (só o endereço é conferido) e `gradle/verification-metadata.xml` não são lidos, e um repositório declarado por um plugin ou por uma função auxiliar não é visto. O pnpm 9 não registra no lockfile quais pacotes rodam scripts, então isso vai para `manual_review`; o pnpm também não grava o endereço do registro nos pacotes do registro, então um espelho só aparece quando o endereço do tarball está escrito. `.npmrc`, `pip.conf`, variáveis de ambiente e `.cargo/config.toml`, que podem redirecionar um registro, não são lidos.
- O `ai-traces` só acusa transcrição em JSON em arquivos de dados (`.json`, `.jsonl`, `.log`, `.txt`, `.md` e arquivos sem extensão) que tenham os dois lados da conversa, para não acusar código que chama uma API de IA. O `privacy` reconhece a seção do README só pelo título, não pelo que ela diz.
- Os arquivos que configuram as ferramentas nunca chegam a elas: `.gitignore`, `.semgrepignore`, `.safe-anything-ignore`, `osv-scanner.toml`, `zizmor.yml`/`zizmor.yaml` e `actionlint.yml`/`actionlint.yaml`, em qualquer pasta. Um workflow em `.github/workflows/` é a exceção: nunca é retido, mesmo chamado `zizmor.yml` ou `actionlint.yml`, porque o zizmor e o actionlint rodam com a configuração própria desligada e continuam auditando esse arquivo. Cada arquivo retido aparece na cobertura (`coverage.tool_config_withheld`), então um repositório não esconde achados trazendo um deles.
- O Opengrep roda com a lista de ignorados padrão desligada, então `tests/`, `vendor/` e pastas parecidas são analisadas. O Opengrep sempre pula os arquivos `*.min.js`; eles aparecem na cobertura (`coverage.tool_skipped`).
- O Safe Anything não tem opção para desligar o comentário de supressão inline, então um achado silenciado assim não é reportado. O `loose-suppressions` aponta esses comentários.
- O Safe Anything executa o `git ls-files` por conta própria, com o `git` encontrado no seu `PATH`. O repo-guard o confina à cópia da árvore de trabalho, então ele nunca vê outro repositório nem a configuração do Git do sistema. O Opengrep roda com o mesmo confinamento, caso chame o `git`. Os arquivos que o Safe Anything pula aparecem na cobertura. Pastas puladas (como as de dependências) e arquivos pulados por extensão (imagens, fontes, áudio e vídeo, arquivos compactados, executáveis e bibliotecas, `.map`, `.jsonl`, `.log`) são agrupados com uma contagem. Os arquivos que poderiam esconder código (`*.min.js`, arquivos acima do limite de tamanho e arquivos com um byte NUL nos primeiros 8 KB) são listados um a um. Arquivos vazios não são listados.
- O zizmor roda só sem rede, então as auditorias online dele ficam de fora.
- O Opengrep e o zizmor não publicam arquivo de somas: a integridade deles vem do digest SHA-256 fixado, que o GitHub mostra para cada arquivo da release. As assinaturas Cosign não são verificadas.
- A parte de código do `secure-defaults` precisa do Opengrep. Sem ele, as verificações de configuração continuam rodando e o relatório diz que a parte de código não foi verificada.
- No Windows, cada ferramenta roda num Job Object que encerra toda a árvore de processos dela. Um processo neto que a ferramenta crie nos microssegundos antes de ser associada ao Job pode escapar dele.
- No Unix, cada ferramenta roda no próprio grupo de processos, então o Ctrl+C no repo-guard não chega aos processos da ferramenta: eles continuam rodando até terminarem sozinhos.
- O servidor do OSV não publica assinatura nem checksum dos zips da base. O `doctor` só confere que cada zip abre e que todas as entradas passam no CRC32: isso pega um download corrompido, não uma adulteração.
- Só os lockfiles dos 8 ecossistemas da base são varridos. Lockfiles de outros ecossistemas (Conan, Pub, Hex e outros) aparecem na cobertura como não varridos.
- Um manifesto sem lockfile na própria pasta ou numa pasta acima (`package.json`, `pyproject.toml`, `Cargo.toml`, `Gemfile`, `composer.json`, `build.gradle`, `*.csproj`, `*.fsproj`, `*.vbproj`, ou só `gradle/libs.versions.toml`) sai como `not_verified` com uma instrução. Nunca é `ok`, e nunca um palpite com a menor versão de um intervalo. Um `build.gradle` ou `build.gradle.kts` que declara só plugins (sem bloco `dependencies` fora de `buildscript { }` e `subprojects { }`) conta como travado por um `buildscript-gradle.lockfile` na mesma pasta.
- Um arquivo de requirements só é varrido se todo requisito estiver fixado com `==`. Com inclusões `-r` ou `-c`, ele só conta como fixado se todo arquivo incluído do repositório também estiver (as cadeias de inclusão são limitadas a profundidade 32 e 1000 arquivos). Senão, o arquivo não é enviado ao OSV-Scanner e sai como não verificado. O OSV-Scanner só lê um arquivo de requirements quando `requirements` e `.txt` estão em minúsculas no nome, então um arquivo como `Requirements.txt` também não é enviado e sai como não verificado.
- Um lockfile que o repo-guard não consegue entregar ao OSV-Scanner (acima de 5.000.000 bytes, link simbólico, ilegível ou com nome que não é portável) e um lockfile que o OSV-Scanner recebe mas não lê saem como não verificados, nunca como `ok`. Um lockfile que o OSV-Scanner lê sem achar nenhum pacote é listado na cobertura. Quando o OSV-Scanner sai com código 1 e escreve uma linha de erro que o repo-guard não reconhece, o conector também fica parcialmente não verificado.
- Do `pom.xml`, só são lidas as dependências diretas com versão literal, e o arquivo aparece na cobertura.
- Os lockfiles do Gradle em `gradle/dependency-locks/` não são lidos pelo OSV-Scanner: o módulo sai como "formato não suportado". O `gradle.lockfile` e o `buildscript-gradle.lockfile` são enviados.
- O OSV-Scanner também reporta avisos informativos, como os de "unmaintained" do RustSec, como `dependencies.cve`, com nível baixo quando não trazem nota. A varredura deste repositório mostra um (chrono 0.4.45, RUSTSEC-2026-0543). Um pacote malicioso (qualquer aviso `MAL-*`) sai como crítico.
- A licença do projeto é reconhecida comparando o arquivo de licença com 21 textos SPDX embutidos no binário (coeficiente de Dice sobre bigramas de palavras de pelo menos 0,90), ou quando o arquivo só tem linhas `SPDX-License-Identifier` cujos ids estão todos na lista de licenças do SPDX (embutida, 740 ids) ou são ids `LicenseRef-*`; qualquer outro id gera `licenses.non-spdx`. Um id SPDX válido fora desses 21, ou um id `LicenseRef-*`, é reconhecido, mas tratado como não permissivo. Uma expressão com mais de 64 níveis de parênteses não é reconhecida. Os textos e a lista de ids vêm do `spdx/license-list-data` v3.29.0.
- As licenças das dependências são lidas do `package-lock.json` e do `npm-shrinkwrap.json` (lockfileVersion 2 ou 3; o shrinkwrap vale na sua pasta), do `composer.lock` e, no caso de Gradle, Maven e Cargo, como descrito no próximo item. Todo outro ecossistema, incluindo requirements fixados, e todo manifesto de dependência sem lockfile do seu gerenciador na própria pasta ou acima (por exemplo `package.json` sem `package-lock.json`, ou `Cargo.toml` sem `Cargo.lock`) somam um único item não verificado "licenças das dependências indisponíveis", só em varreduras públicas. A checagem só roda quando a licença do projeto é reconhecida e permissiva. Dependências de desenvolvimento ficam fora, e a LGPL não é apontada. As grafias comuns da GPL fora do SPDX (`GPLv2`, `GPLv3`, `GPL-2`, `GPL-3`, `GPL2`, `GPL3` e `AGPLv3`, também com `+` ou `-or-later`) contam como copyleft forte. "GPLv3 or later" escrito por extenso conta como `GPLv3+`. A licença de dependência ausente, com mais de 64 níveis de parênteses ou que depende de uma palavra que não é id SPDX (por exemplo "GPLv3 or any later version") não é lida, e o lockfile dela sai como não verificado.
- As licenças das dependências de projetos Gradle, Maven e Cargo são lidas dos caches locais dos gerenciadores, offline e sem executar nada: o Gradle pelo `gradle.lockfile` e pelos `gradle/dependency-locks/*.lockfile` (locks por configuração; só valem as configurações de produção, ou seja, nomes que contêm `classpath` e não contêm `test`; o classpath do build, `buildscript-gradle.lockfile`, conta como lido, sem pacotes), o Maven pelo `pom.xml` (só as dependências diretas; os escopos `test`, `provided` e `system` ficam fora, e um item não verificado `licenses.pom_direct_only` avisa que as transitivas não foram checadas) e o Cargo pelo `Cargo.lock` (sem as dependências de desenvolvimento e de build). O POM ou o `Cargo.toml` de cada pacote é procurado em `GRADLE_USER_HOME` (padrão `~/.gradle`), `REPOGUARD_MAVEN_REPO` (padrão `~/.m2/repository`) e `CARGO_HOME` (padrão `~/.cargo`); uma coordenada Java é procurada nos caches do Gradle e do Maven. O resultado, portanto, depende do que está em cache na máquina que roda a varredura: pacotes que faltam no cache somam um item não verificado `licenses.dependency_not_in_cache` por lockfile, com a dica de compilar o projeto antes nessa máquina (`gradle build`, `mvn dependency:resolve` ou `cargo fetch`). O nome de licença de um POM que não corresponde a um id SPDX conta como não lido, nunca como compatível.
- A checagem de atribuição do CC-BY-SA e a dos assets de terceiros são heurísticas. A varredura de CC-BY-SA lista na cobertura os arquivos de texto com mais de 1 MiB e os que não consegue ler.
- As traduções além do inglês foram feitas com ajuda de IA e podem ter erros; um texto que falta sai em inglês (veja [Idioma do relatório](#idioma-do-relatório)).

---

## 🤝 Como adicionar uma verificação

Todo conector é uma pasta com um `conector.yml` (regras, gravidade, explicações e fontes) e, quando tem código nativo, um `mod.rs`. Comece por `src/conectores/_template/` e siga o [guia de conectores](docs/connectors.md).

---

## 📄 Licença

Este projeto é licenciado sob a **Apache License 2.0** (provisória). Veja o arquivo [LICENSE](LICENSE) para os detalhes. O arquivo [NOTICE](NOTICE) dá o crédito dos textos da SPDX License List embutidos no binário (`spdx/license-list-data` v3.29.0); esse repositório não declara uma licença explícita, então o crédito é uma cortesia.
