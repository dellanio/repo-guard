<div align="center">

<img src="assets/logo.png" alt="logo de repo-guard" width="128" />

# repo-guard (repoguard)

**Une vérification de sécurité locale avant publication pour les dépôts Git : secrets exposés, fichiers interdits, valeurs TLS par défaut peu sûres et hygiène du dépôt, en un seul verdict**

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-installation)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-installation)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-modèle-de-sécurité-et-de-confidentialité)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)

*Lancez-le avant de pousser, avant d'ouvrir le dépôt au public, ou en CI. repo-guard lit le dépôt, n'exécute jamais rien qui en provienne, et vous dit s'il peut être publié sans danger.*

[English](README.md) · [Português](README.pt-BR.md) · [Español](README.es.md) · **Français** · [简体中文](README.zh-CN.md)

</div>

---

## ⚡ Le problème

Un dépôt fuit de manières qu'un simple coup d'œil au dernier commit ne montre pas :

- Un jeton supprimé dans le dernier commit est **toujours dans l'historique** et dans les Git Notes, lisible par toute personne qui clone le dépôt ;
- Les fichiers `.env`, les clés de signature, `local.properties` et les artefacts de build sont commités par un `git add .` distrait ;
- Un fichier de configuration désactive discrètement la vérification des certificats TLS, réactive TLS 1.0, ou fige une liste d'échange de clés qui supprime la protection post-quantique ;
- Les commentaires de suppression de Semgrep, Bandit et d'autres scanners font taire des constats sans laisser de trace de qui l'a décidé, ni pourquoi ;
- Des dossiers et des transcriptions d'agents d'IA, l'absence de `README`/`SECURITY.md` et un `.gitignore` sans bloc pour les secrets finissent publics avec le code.

Chacun de ces cas demande un outil différent, une configuration différente et une façon différente de lire le résultat.

---

## 💡 La solution : repo-guard

**repo-guard** (`repoguard`) est un binaire unique en ligne de commande qui exécute un ensemble de vérifications sur un dépôt et répond à une seule question : **peut-on le publier ?**

1. **Il inspecte tout ce que Git conserve :** l'arborescence actuelle, chaque commit de l'historique et les Git Notes.
2. **Il exécute des vérifications natives et des scanners externes figés** (Gitleaks aujourd'hui), chacun isolé, hors ligne et avec une limite de temps.
3. **Il applique une politique :** un profil (`poc`, `padrao`, `producao`), la visibilité du dépôt (public ou privé) et des exceptions limitées dans le temps (waivers).
4. **Il rend un verdict et un code de sortie** exploitables par la CI, ainsi qu'un rapport en texte, JSON ou Markdown.

> **Fail closed :** une vérification qui n'a pas pu s'exécuter n'apparaît jamais comme `ok`. Un outil manquant, un plantage ou un dépassement de délai devient `nao_verificado` (non vérifié), et le verdict le dit.

---

## 🚀 Fonctionnalités principales

- 📦 **Binaire unique, écrit en Rust :** sans runtime, sans installateur, sans droits d'administrateur. Fonctionne sur Windows x64, Linux x64 et Linux ARM64.
- 🛡️ **N'exécute jamais le dépôt analysé :** pas de scripts de build, pas de hooks, pas de binaire `git`. Git est lu dans le processus avec [gix](https://github.com/GitoxideLabs/gitoxide).
- 🔌 **Analyse 100 % hors ligne :** `scan` ne touche jamais au réseau. Seul `doctor --install` télécharge quelque chose.
- 🔐 **Outils externes vérifiés :** un manifeste intégré fige la version, l'URL et le SHA-256 de chaque outil par plateforme. Le hash est vérifié avant l'ouverture du paquet ; en cas de différence, rien n'est installé.
- 🙈 **Les secrets ne quittent jamais le scanner :** Gitleaks s'exécute avec `--redact`, et le rapport affiche `[MASCARADO:gitleaks:<rule>]` à la place de la valeur.
- 🚫 **Le dépôt analysé ne peut pas désactiver les vérifications :** ses fichiers `.gitleaks.toml` et `.gitleaksignore` et ses suppressions Gitleaks en ligne sont ignorés. Seuls comptent les waivers avec un auteur, un motif et une date d'expiration (90 jours au maximum).
- 🧭 **Sensible à la visibilité publique ou privée :** certaines vérifications n'ont d'intérêt que si le dépôt est, ou va devenir, public.
- 🧩 **Un dossier par vérification :** chaque connecteur vit dans `src/conectores/<id>/` avec ses règles en YAML ; le catalogue est généré à la compilation. Voir le [guide des connecteurs](docs/conectores.md).
- 🧾 **Sortie lisible par machine :** JSON avec `schema_version`, identifiants de règles stables et codes de sortie pensés pour la CI.

---

## 🔍 Ce que repo-guard vérifie

Chaque constat a un identifiant de règle, une gravité, une explication (`por_que`), une correction (`como_corrigir`), un moyen de la confirmer (`como_verificar`) et des sources primaires. `repoguard explain <rule>` affiche tout cela.

**Gravité :** 🔴 Critique · 🟠 Haute · 🟡 Moyenne · 🔵 Basse · ⚪ Info · 🌐 = évaluée uniquement pour les dépôts publics (`--publico`).

### Disponible maintenant

#### `segredos` : secrets (Gitleaks 8.30.1)

Exécute le Gitleaks du manifeste sur une copie temporaire du périmètre (arborescence, historique et notes), sans aucune configuration issue du dépôt analysé.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `segredos.segredo-no-codigo` | 🔴 | Trouver les identifiants dans le code actuel : toute personne ayant accès au dépôt peut les utiliser. |
| `segredos.segredo-no-historico` | 🔴 | Trouver les identifiants dans les commits passés et les Git Notes : supprimer un secret dans le dernier commit ne l'efface pas de l'historique. |

#### `arquivos-proibidos` : fichiers qui ne devraient pas être versionnés

| Règle | Gravité | Objectif |
|---|:---:|---|
| `arquivos-proibidos.chave-de-assinatura` | 🔴 | Clés de signature et keystores : qui en détient une peut signer de fausses versions en votre nom. |
| `arquivos-proibidos.env-versionado` | 🟠 | Fichiers `.env` commités, qui contiennent généralement des identifiants et des adresses d'infrastructure. |
| `arquivos-proibidos.google-services-chave-servidor` | 🟠 | Une clé serveur Firebase dans un fichier de configuration client, qui permet à des tiers d'abuser du projet. |
| `arquivos-proibidos.rastro-de-agente` | 🟠 | Dossiers et fichiers d'agents d'IA (`.claude/`, `AGENTS.md`, `docs/superpowers/`…) qui exposent des conversations et du travail interne. |
| `dados-pessoais.termo-privado` | 🟠 | Tout terme de votre liste de refus privée (conservée hors de tout dépôt) qui apparaît dans le dépôt. |
| `arquivos-proibidos.local-properties` | 🟡 | `local.properties`, qui contient des chemins de la machine locale et parfois des clés d'API. |
| `arquivos-proibidos.artefato-de-build` | 🟡 | Fichiers APK, AAB et JAR commités, qui peuvent cacher du code obsolète ou de débogage et alourdir le dépôt. |
| `arquivos-proibidos.config-cliente-cloud` | 🟡 🌐 | `google-services.json`, `GoogleService-Info.plist` et fichiers similaires qui exposent des identifiants de projets cloud. |
| `arquivos-proibidos.binario-grande` | 🔵 | Gros binaires qui alourdissent le dépôt pour toujours, même après suppression. |

#### `padrao-seguro` : régressions par rapport aux valeurs sûres par défaut

Lit la configuration de nginx, Apache, HAProxy, Caddy et Traefik, `go.mod`, `go.work` et `//go:debug`, ainsi que `Cargo.toml`. Sans configuration, la valeur par défaut du runtime s'applique et rien n'est signalé.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `padrao-seguro.verificacao-tls-desligada` | 🟠 | Vérification du certificat TLS désactivée : n'importe qui sur le réseau peut usurper le serveur et lire ou modifier le trafic. |
| `padrao-seguro.protocolo-tls-antigo` | 🟡 | SSLv3, TLS 1.0 ou TLS 1.1 activé (interdits par la RFC 8996 et la RFC 9325), ou TLS 1.3 exclu. |
| `padrao-seguro.lista-fixa-de-grupos` | 🟡 | Une liste fixe de groupes d'échange de clés avec uniquement des courbes classiques, ce qui désactive `X25519MLKEM768` et expose le trafic à « capturer maintenant, déchiffrer plus tard ». |
| `padrao-seguro.godebug-enfraquece` | 🟡 | Un réglage `godebug` de Go qui désactive l'échange de clés hybride post-quantique ou ramène un algorithme faible. |
| `padrao-seguro.rustls-sem-pos-quantica` | 🔵 | `rustls` compilé avec le seul fournisseur `ring`, qui ne négocie que des groupes classiques. |

#### `higiene` : hygiène du dépôt

| Règle | Gravité | Objectif |
|---|:---:|---|
| `higiene.agente-sem-gitignore` | 🟡 | Un dossier d'agent local qui n'est pas ignoré et sera commité par le prochain `git add .`. |
| `higiene.sem-readme` | 🟡 | Pas de README : personne ne sait ce que fait le projet ni comment l'utiliser. |
| `higiene.gitignore-sem-segredos` | 🟡 | Un `.gitignore` qui n'ignore pas les fichiers `.env` ni les clés. |
| `higiene.readme-incompleto` | 🟡 🌐 | Un README sans sections d'installation, de build et de test, ou de limitations. |
| `higiene.env-example-incoerente` | 🟡 🌐 | Des variables lues par le code qui manquent dans `.env.example`. |
| `higiene.security-md-sem-pvr` | 🟡 🌐 | Un `SECURITY.md` qui ne renvoie pas vers le Private Vulnerability Reporting de GitHub, ou qui expose une adresse e-mail personnelle. |
| `higiene.caminho-fixo-no-build` | 🟡 🌐 | Chemins absolus de la machine dans les scripts de build, qui empêchent d'autres personnes de compiler le projet. |
| `higiene.gitignore-incompleto` | 🔵 | Un `.gitignore` auquel il manque des blocs pour la stack (sortie de build, IDE, OS, captures). |
| `higiene.sem-security-md` | 🔵 | Pas de `SECURITY.md` : qui trouve une faille ne sait pas comment la signaler. |
| `higiene.sem-dependabot` | 🔵 | Ni Dependabot ni Renovate pour garder les dépendances et les actions à jour. |
| `higiene.sem-ci-em-pr` | 🔵 | Pas de CI qui lance le build et les tests sur les pull requests. |
| `higiene.sem-contributing` | 🔵 🌐 | Pas de `CONTRIBUTING.md` dans un projet public. |
| `higiene.sem-gitattributes` | 🔵 🌐 | Pas de `.gitattributes` : les fins de ligne LF et CRLF provoquent des diffs bruyants d'un système à l'autre. |

#### `ignores-soltos` et `waivers` : des exceptions sous contrôle

| Règle | Gravité | Objectif |
|---|:---:|---|
| `ignores-soltos.comentario-de-supressao` | 🟡 | Commentaires qui font taire Semgrep, Bandit, Gitleaks et des scanners similaires sans waiver qui en consigne le motif. |
| `waivers.vencido` | 🟡 | Un waiver dont la date d'expiration est passée : l'exception est terminée et la vérification s'applique de nouveau. |
| `waivers.invalido` | 🟡 | Un waiver incomplet ou qui ne correspond à aucun constat. |

### Sur la feuille de route

Ces connecteurs sont déjà dans le catalogue (donc `repoguard explain` connaît leurs règles) mais ne s'exécutent pas encore. D'ici là, ils apparaissent dans le rapport comme `nao_verificado` (« pas encore disponible »), jamais comme `ok`.

<details>
<summary><b>GitHub Actions</b> (<code>actions</code>, 8 règles)</summary>

| Règle | Gravité | Objectif |
|---|:---:|---|
| `actions.runner-self-hosted` | 🔴 🌐 | Runners auto-hébergés dans un dépôt public, où une PR externe peut exécuter du code sur la machine du runner. |
| `actions.injecao-de-script` | 🟠 | Expressions `${{ }}` avec des données de tiers dans `run:`, qui permettent d'exécuter des commandes arbitraires. |
| `actions.pull-request-target` | 🟠 | `pull_request_target` qui récupère du code non fiable d'une PR tout en détenant des secrets et un accès en écriture. |
| `actions.workflow-run-inseguro` | 🟠 | Workflows `workflow_run` qui font confiance à des artefacts ou du code d'une PR non fiable. |
| `actions.permissoes-amplas` | 🟡 | Jetons de workflow avec plus de permissions que nécessaire. |
| `actions.action-sem-hash` | 🟡 | Actions référencées par tag ou branche au lieu d'un hash de commit. |
| `actions.checkout-persiste-credenciais` | 🟡 | `actions/checkout` sans `persist-credentials: false`, ce qui laisse le jeton dans `.git`. |
| `actions.sem-permissions-no-topo` | 🔵 | Workflows sans bloc `permissions:` au niveau supérieur. |

</details>

<details>
<summary><b>Paramètres du dépôt GitHub</b> (<code>github</code>, 18 règles)</summary>

| Règle | Gravité | Objectif |
|---|:---:|---|
| `github.runner-self-hosted` | 🔴 🌐 | Runners auto-hébergés enregistrés sur un dépôt public. |
| `github.sem-protecao-da-branch` | 🟠 | Branche par défaut sans protection. |
| `github.force-push-permitido` | 🟠 | Force push autorisé sur la branche protégée. |
| `github.secret-scanning-desligado` | 🟠 | Secret scanning désactivé. |
| `github.push-protection-desligado` | 🟠 | Push protection désactivée : les pushs contenant des secrets connus ne sont pas bloqués. |
| `github.historico-fora-do-git` | 🟠 🌐 | Issues, PR, commentaires et journaux d'Actions qui deviendraient publics avec le dépôt. |
| `github.exclusao-da-branch-permitida` | 🟡 | La branche protégée peut être supprimée. |
| `github.sem-status-checks` | 🟡 | Aucun status check obligatoire avant la fusion. |
| `github.dependabot-desligado` | 🟡 | Alertes et mises à jour de sécurité de Dependabot désactivées. |
| `github.actions-token-com-escrita` | 🟡 | `GITHUB_TOKEN` avec accès en écriture par défaut. |
| `github.fork-pr-sem-aprovacao` | 🟡 🌐 | Workflows de PR de forks exécutés sans approbation. |
| `github.pvr-desligado` | 🟡 🌐 | Private Vulnerability Reporting désactivé. |
| `github.tag-de-release-sem-protecao` | 🟡 🌐 | Tags de release qui peuvent être déplacés vers un autre code. |
| `github.plano-sem-protecao` | 🟡 | Un dépôt privé sur un plan gratuit, où la protection des branches n'est pas appliquée. |
| `github.secret-scanning-sem-extras` | 🔵 🌐 | Secret scanning sans motifs personnalisés ni vérification de validité. |
| `github.releases-mutaveis` | 🔵 🌐 | Releases dont les binaires peuvent être remplacés après publication. |
| `github.revisao-humana` | ⚪ | Revue humaine non exigée avant la fusion. |
| `github.inventario.*` | ⚪ 🌐 | Inventaire avant publication des exécutions d'Actions, issues, PR, wiki et Pages. |

</details>

<details>
<summary><b>Android</b> (<code>android-manifesto</code>, <code>android-build</code>, <code>android-webview</code>, <code>android-pipeline</code>, <code>android-artefato</code>, 22 règles)</summary>

| Règle | Gravité | Objectif |
|---|:---:|---|
| `android-manifesto.debuggable` | 🔴 | Une application débogable en production, ouverte aux débogueurs et à l'extraction de données. |
| `android-manifesto.cleartext` | 🟠 | `usesCleartextTraffic` qui autorise le HTTP non chiffré. |
| `android-manifesto.exported-sem-permissao` | 🟠 | Composants exportés que n'importe quelle application installée peut déclencher. |
| `android-manifesto.allow-backup` | 🟡 | `allowBackup` qui copie les données de l'application hors de l'appareil. |
| `android-manifesto.sem-network-security-config` | 🔵 | Pas de `networkSecurityConfig` explicite. |
| `android-manifesto.permissao-perigosa` | ⚪ | Permissions dangereuses (SMS, notifications, localisation) qui exigent une justification et une politique de confidentialité. |
| `android-build.senha-de-assinatura-no-git` | 🔴 | Mot de passe et chemin du keystore dans `build.gradle`. |
| `android-build.sem-minify` | 🟡 | Builds de release sans `isMinifyEnabled`. |
| `android-build.target-sdk-antigo` | 🟡 | Un `targetSdk` ancien qui perd des protections de la plateforme. |
| `android-build.lint-abort-desligado` | 🔵 | Lint configuré pour ne pas arrêter le build en cas de problèmes graves. |
| `android-webview.allow-file-access` | 🟠 | WebView avec `allowFileAccess`. |
| `android-webview.debug-fora-de-debug` | 🟠 | `setWebContentsDebuggingEnabled(true)` dans les builds de release. |
| `android-webview.ponte-js` | 🟡 | Méthodes `@JavascriptInterface` exposées au JavaScript de la page. |
| `android-webview.file-scheme` | 🟡 | WebView qui charge des URL `file://`. |
| `android-webview.csp-fraca` | 🟡 | HTML embarqué sans Content-Security-Policy restrictive. |
| `android-pipeline.release-com-debug` | 🔴 | Une release construite avec une tâche `assemble*Debug`. |
| `android-pipeline.fallback-para-debug` | 🔴 | Un pipeline qui publie un build de débogage quand le secret de signature est absent. |
| `android-artefato.certificado-debug` | 🔴 | Un artefact publié signé avec le certificat de débogage. |
| `android-artefato.debuggable` | 🔴 | Un artefact publié qui est débogable. |
| `android-artefato.sem-assinatura-v2-v3` | 🟠 | Un APK signé uniquement avec le schéma v1. |
| `android-artefato.release-antigo-inseguro` | 🟠 🌐 | Anciennes releases publiques encore peu sûres et toujours téléchargeables. |
| `android-artefato.allow-backup` | 🟡 | Un APK ou AAB publié avec `allowBackup`. |
| `android-artefato.defasado` | 🔵 | Un artefact publié qui diffère du code actuel. |

</details>

<details>
<summary><b>Données personnelles, métadonnées, auteurs et confidentialité</b> (<code>dados-pessoais</code>, <code>metadados</code>, <code>autores</code>, <code>privacidade</code>, 11 règles)</summary>

| Règle | Gravité | Objectif |
|---|:---:|---|
| `dados-pessoais.documento` | 🟠 | Numéros de CPF ou de CNPJ brésiliens. |
| `dados-pessoais.dado-real-em-fixture` | 🟠 | Données personnelles réelles dans des fixtures de test. |
| `dados-pessoais.chave-pix` | 🟠 | Clés Pix, qui identifient une personne et peuvent recevoir des paiements. |
| `dados-pessoais.email` | 🟡 | Adresses e-mail personnelles. |
| `dados-pessoais.telefone` | 🟡 | Numéros de téléphone. |
| `dados-pessoais.ip-privado` | 🔵 | Adresses IP privées ou Tailscale qui révèlent la structure de votre réseau. |
| `dados-pessoais.caminho-de-usuario` | 🔵 | Chemins d'utilisateur comme `C:\Users\name`. |
| `metadados.gps` | 🟠 | Coordonnées GPS dans les métadonnées de photos et de fichiers. |
| `metadados.autor-serial-ou-caminho` | 🟡 | Noms d'auteurs, numéros de série ou chemins locaux dans les métadonnées de fichiers. |
| `autores.email-pessoal` | 🟡 🌐 | Adresses e-mail personnelles dans des commits publics. |
| `privacidade.sem-politica` | 🟡 | Pas de politique de confidentialité là où il en faut une. |

</details>

<details>
<summary><b>Traces d'IA</b> (<code>rastro-ia</code>, 9 règles)</summary>

| Règle | Gravité | Objectif |
|---|:---:|---|
| `rastro-ia.transcricao` | 🟠 | Transcriptions et exports de sessions d'IA. |
| `rastro-ia.envelope-de-prompt` | 🟠 | Enveloppes de prompt ou de système (par exemple `<system-reminder>`) collées dans des fichiers. |
| `rastro-ia.dialogo` | 🟠 | Dialogues `User:` / `Assistant:` collés dans le dépôt. |
| `rastro-ia.link-de-conversa` | 🟠 | Liens de partage publics vers des conversations avec une IA. |
| `rastro-ia.git-notes` | 🟠 | Conversations stockées dans `refs/notes/*`. |
| `rastro-ia.frase-de-chat` | 🟡 | Phrases typiques de réponses de chat (confiance plus faible). |
| `rastro-ia.mensagem-de-commit` | 🟡 | Messages de commit qui contiennent des extraits de conversation. |
| `rastro-ia.trailer-de-agente` | 🟡 🌐 | Trailers `Co-Authored-By` et `Generated with ...` d'IA dans des commits publics. |
| `rastro-ia.nota-de-conversa` | 🟡 🌐 | Notes internes comme « décidé dans la conversation ». |

</details>

<details>
<summary><b>Licences, dépendances et analyse statique</b> (<code>licencas</code>, <code>dependencias</code>, <code>sast</code>, <code>padroes</code>)</summary>

| Règle | Gravité | Objectif |
|---|:---:|---|
| `licencas.sem-licenca` | 🟠 | Pas de licence : personne ne peut légalement utiliser le code ni y contribuer. |
| `licencas.dependencia-incompativel` | 🟠 | Dépendances à copyleft fort (GPL, AGPL) dans un projet permissif. |
| `licencas.cc-by-sa-sem-atribuicao` | 🟡 🌐 | Extraits sous CC-BY-SA sans attribution. |
| `licencas.assets-sem-notice` | 🟡 🌐 | Polices, icônes, audio ou modèles de tiers sans `NOTICE`. |
| `licencas.nao-spdx` | 🟡 | Une licence qui n'est pas un identifiant SPDX reconnu. |
| `licencas.asset-sem-origem` | 🔵 | Assets sans origine déclarée. |
| `dependencias.cve` | selon la source | Dépendances avec une vulnérabilité connue dans la base OSV. |
| `dependencias.base-desatualizada` | 🔵 | Une base de vulnérabilités hors ligne obsolète. |
| `sast.*` | selon la source | Constats d'analyse statique d'Opengrep. |
| `padroes.*` | selon la source | Motifs à risque dans le code, la configuration ou les secrets. |

</details>

---

## 🏗️ Architecture et flux de données

```mermaid
flowchart TD
    subgraph Repo ["Dépôt analysé (lecture seule)"]
        Tree["Arborescence actuelle"]
        History["Historique des commits"]
        Notes["Git Notes"]
    end

    subgraph Core ["repo-guard"]
        Scope["Lecteur de périmètre (gix, in-process)"]
        Detect["Détection des stacks"]
        Native["Connecteurs natifs (Rust)"]
        Mat["Copie temporaire du périmètre"]
        Tools["Outils externes (version figée + SHA-256)"]
        Policy["Politique : profil, visibilité, waivers"]
    end

    subgraph Out ["Sortie"]
        Report["Rapport : texte / JSON / Markdown"]
        Exit["Verdict + code de sortie"]
    end

    Tree & History & Notes --> Scope
    Scope --> Detect
    Detect --> Native
    Detect --> Mat
    Mat -->|"isolé, hors ligne, limite de temps"| Tools
    Native --> Policy
    Tools --> Policy
    Policy --> Report
    Policy --> Exit
```

- **Langage :** Rust (édition 2024, MSRV 1.95)
- **Accès à Git :** [gix](https://github.com/GitoxideLabs/gitoxide) ; le binaire `git` n'est jamais appelé
- **Catalogue de règles :** un `conector.yml` par connecteur, compilé dans le binaire par `build.rs`
- **Outils externes :** chacun s'exécute avec un environnement propre, une limite de temps et une sortie plafonnée, depuis un dossier de travail vide situé hors du dépôt analysé

---

## 📦 Installation

Pour l'instant, repo-guard se compile depuis les sources. Il faut Rust stable 1.95 ou plus récent.

```powershell
git clone https://github.com/dellanio/repo-guard.git
cd repo-guard
cargo build --release
```

Le binaire est `target/release/repoguard` (`repoguard.exe` sous Windows). Placez-le dans votre `PATH` et vérifiez la version :

```powershell
repoguard --version
```

### Outils externes

Certains connecteurs ont besoin d'un outil externe. Aujourd'hui, c'est Gitleaks, utilisé par `segredos`. Installez ce qui manque pour votre plateforme :

```powershell
repoguard doctor --install
```

`doctor --install` ne télécharge que les outils manquants, en HTTPS, vérifie le SHA-256 du manifeste intégré avant d'ouvrir le paquet, et n'installe rien si le hash ne correspond pas. Il ne demande aucun droit d'administrateur.

| Paramètre | Valeur |
|---|---|
| Dossier des outils sous Windows | `%LOCALAPPDATA%\repoguard\tools` |
| Dossier des outils sous Linux | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | Change le dossier des outils. Chemins absolus uniquement : un chemin relatif serait résolu par rapport au dossier courant, qui peut être le dépôt analysé. |
| Outil trouvé dans le `PATH` | Ignoré. Seule la copie du manifeste compte ; toute autre version est considérée comme manquante. |

Si un outil manque, `scan` avertit sur stderr et continue. Les connecteurs concernés ressortent comme `nao_verificado`, jamais `ok` :

```
Falta 1 ferramenta: gitleaks (segredos)
→ rode: repoguard doctor --install
```

---

## ⌨️ Commandes principales

```powershell
# Analyser le dossier courant et afficher un rapport texte
repoguard scan

# L'évaluer comme un dépôt qui est (ou va devenir) public
repoguard scan --publico

# JSON pour les outils, Markdown pour le résumé d'une étape de CI
repoguard scan --format json --out report.json
repoguard scan --format markdown

# Profil plus strict, qui fait échouer le build dès les constats de gravité moyenne
repoguard scan --profile producao --fail-on medio

# Afficher les stacks détectées et les connecteurs qui s'exécuteraient
repoguard detect

# Expliquer une règle : pourquoi elle compte, comment la corriger, comment vérifier, sources
repoguard explain segredos.segredo-no-historico

# Créer un .repoguard.yml avec le profil, la visibilité et le dépôt GitHub
repoguard init --profile padrao --privado

# Enregistrer une exception limitée dans le temps (90 jours au maximum)
repoguard waiver add --regra higiene.sem-security-md --escopo-repositorio --motivo "Internal tool" --autor "your-name" --expira-em 2027-03-01

# Afficher les outils installés et manquants, la liste de refus, ainsi que le profil et la visibilité effectifs
repoguard doctor
```

### Options de `scan`

| Option | Description |
|---|---|
| `[PATH]` | Dépôt à analyser (par défaut : `.`) |
| `--publico` / `--public` · `--privado` | Visibilité sur laquelle fonder l'évaluation. Les règles réservées aux dépôts publics (🌐) s'exécutent avec `--publico`. |
| `--profile <poc\|padrao\|producao>` | Profil de politique (par défaut : `padrao`, ou celui du `.repoguard.yml`) |
| `--format <text\|json\|markdown>` | Format du rapport (par défaut : `text`) |
| `--out <file>` | Écrit le rapport complet dans un fichier et n'affiche que le résumé |
| `--fail-on <critico\|alto\|medio\|baixo\|never>` | Ne change que le seuil du code de sortie |

### Profils

| Profil | Bloque à partir de | Connecteurs obligatoires |
|---|---|---|
| `poc` | 🔴 Critique | `segredos` et `arquivos-proibidos` |
| `padrao` *(par défaut)* | 🟠 Haute | tous les connecteurs qui s'appliquent aux stacks détectées |
| `producao` | 🟡 Moyenne | tous les connecteurs |

### Codes de sortie

| Code | Signification |
|:---:|---|
| `0` | `seguro` (sûr) ou `com_ressalvas` (sûr avec réserves) |
| `1` | `inseguro` (non sûr), `pode_publicar = nao`, ou une erreur administrative |
| `2` | `nao_verificado` (non vérifié), sans motif pour `1` |
| `3` | Erreur d'usage ou erreur interne de repo-guard |

`1` l'emporte sur `2`.

### Formats de rapport

`text` est pour les humains, `markdown` convient à une pull request ou au résumé d'une étape de CI, et `json` est destiné aux outils. Le JSON porte `"schema_version": 2` : `conferir_a_mao` (éléments à vérifier à la main) est une liste d'objets avec `validador`, `o_que`, `motivo`, `arquivo` et `linha`, et `ferramentas_ausentes` liste les outils manquants avec `ferramenta`, `versao` et `conectores`.

### Langue du rapport

Le rapport, les textes des règles et les messages de la CLI sont aujourd'hui en **portugais brésilien**. L'anglais comme langue par défaut, avec le portugais, l'espagnol, le français et le chinois simplifié en option, figure sur la feuille de route.

---

## 🔒 Modèle de sécurité et de confidentialité

- **Lecture seule :** repo-guard n'exécute jamais de code, de scripts, de hooks ni de fichiers de build du dépôt analysé, et n'appelle jamais le binaire `git`.
- **Analyse hors ligne :** `scan` n'établit aucune connexion réseau. `doctor --install` est la seule commande qui utilise le réseau, et elle ne récupère que les URL du manifeste intégré.
- **Téléchargements vérifiés :** HTTPS uniquement, plafond de 200 MiB, SHA-256 vérifié avant l'extraction, et installation atomique.
- **Outils isolés :** les outils externes s'exécutent avec un environnement vidé, une limite de temps de 100 secondes, des sorties plafonnées à 64 MiB et un dossier de travail situé hors du dépôt analysé.
- **Secrets masqués :** les valeurs des secrets sont masquées par Gitleaks avant que repo-guard ne lise le résultat. Aucun format de rapport n'affiche de chemins absolus.
- **Aucune télémétrie :** rien n'est envoyé nulle part. La liste de refus privée reste sur votre machine (`%LOCALAPPDATA%\repoguard\owner-denylist.yml` sous Windows, `~/.config/repoguard/owner-denylist.yml` sous Linux, ou `REPOGUARD_DENYLIST`).

---

## 🛠️ Compilation et tests

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Les tests qui exécutent le vrai Gitleaks ne s'exécutent qu'avec `REPOGUARD_TESTES_FERRAMENTAS=1`, après `repoguard doctor --install`. La CI exécute les mêmes étapes sous Windows et Linux, puis analyse ce dépôt avec repo-guard lui-même et publie le rapport dans le résumé de l'exécution. Voir [CONTRIBUTING](CONTRIBUTING.md).

---

## ⚠️ Limitations

- Seuls `segredos`, `arquivos-proibidos`, `padrao-seguro`, `higiene`, `ignores-soltos` et `waivers` s'exécutent aujourd'hui. Les autres connecteurs apparaissent comme `nao_verificado` (« pas encore disponible »).
- `padrao-seguro` ne lit pas encore le code source ; les règles sur le code arriveront dans une version ultérieure.
- `padrao-seguro` ne suit pas un `include` relatif vers un fichier qui n'est pas lui-même un candidat (par exemple `include snippets/tls.inc;` dans nginx). Un `include` vers un fichier situé hors du dépôt n'est pas suivi non plus : il est listé sous `cobertura.fora` (hors couverture) et ne change pas le verdict.
- `segredos` analyse une copie temporaire aplatie du périmètre, donc les exclusions de dossiers par défaut de Gitleaks (comme `node_modules/` et `vendor/`) ne s'appliquent pas. Cela peut ajouter des constats, jamais en masquer. Les fichiers de plus de 5 000 000 d'octets sont ignorés et listés dans la couverture avec le motif.
- Les stacks détectées sans connecteur propre donnent une évaluation partielle.
- Le contenu qui n'existe que dans l'historique (gros binaires, configuration de client cloud) n'est pas encore évalué et apparaît dans `conferir_a_mao`.
- Les rapports et les messages sont pour l'instant uniquement en portugais brésilien (voir [Langue du rapport](#langue-du-rapport)).

---

## 🤝 Ajouter une vérification

Chaque connecteur est un dossier avec un `conector.yml` (règles, gravité, explications et sources) et, s'il a du code natif, un `mod.rs`. Partez de `src/conectores/_modelo/` et suivez le [guide des connecteurs](docs/conectores.md).

---

## 📄 Licence

Ce projet est sous licence **Apache License 2.0** (provisoire). Voir le fichier [LICENSE](LICENSE) pour les détails.
