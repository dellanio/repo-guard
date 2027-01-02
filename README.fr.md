<div align="center">

<img src="assets/logo.png" alt="logo de repo-guard" width="128" />

# repo-guard (repoguard)

**Un garde-fou local de sécurité et de confidentialité avant publication pour les dépôts Git : secrets et historique, fichiers interdits, valeurs sûres par défaut, motifs de code à risque, GitHub Actions, dépendances et licences, sources et empreintes des paquets, données personnelles, auteurs et traces d'IA, caractères invisibles, métadonnées cachées, politique de confidentialité, code Android et APK/AAB publiés, et paramètres du dépôt GitHub, en un seul verdict**

[![Release](https://img.shields.io/github/v/release/dellanio/repo-guard?style=flat)](https://github.com/dellanio/repo-guard/releases)
[![CI](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-téléchargement-et-premiers-pas)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-téléchargement-et-premiers-pas)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-modèle-de-sécurité-et-de-confidentialité)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)
[![Checks](https://img.shields.io/badge/Checks-131%20rules%20%C2%B7%2025%20connectors-6f42c1.svg?style=flat)](#vue-densemble)

*Lancez-le avant de pousser, avant d'ouvrir le dépôt au public, ou en CI. repo-guard lit le dépôt, n'exécute jamais rien qui en provienne, et vous dit s'il peut être publié sans danger.*

[English](README.md) · [Português](README.pt-BR.md) · [Español](README.es.md) · **Français** · [简体中文](README.zh-CN.md)

</div>

---

## ⚡ Le problème

Un dépôt fuit de manières qu'un simple coup d'œil au dernier commit ne montre pas :

- Un jeton supprimé dans le dernier commit est **toujours dans l'historique** et dans les Git Notes, lisible par toute personne qui clone le dépôt ;
- Les fichiers `.env`, les clés de signature, `local.properties` et les artefacts de build sont commités par un `git add .` distrait ;
- Un APK signé avec la clé de debug se retrouve joint à une Release publique parce qu'un workflow revient discrètement au build debug quand le secret de signature manque ;
- Un fichier de configuration désactive discrètement la vérification des certificats TLS, réactive TLS 1.0, ou fige une liste d'échange de clés qui supprime la protection post-quantique ;
- Un projet Gradle ou npm sans lockfile est analysé comme « propre » par un outil qui n'a jamais lu ses dépendances ;
- Des e-mails personnels, des chemins d'utilisateur et des identifiants fiscaux restent dans l'historique, des coordonnées GPS se cachent dans des captures d'écran, et des dossiers et transcriptions d'agents d'IA sont commités avec le code ;
- Des GitHub Actions figées par étiquette ou ouvertes à l'injection de script, une branche principale sans protection et le secret scanning désactivé ;
- Les commentaires de suppression de Semgrep, Bandit et d'autres scanners font taire des constats sans laisser de trace de qui l'a décidé, ni pourquoi.

Chacun de ces cas demande un outil différent, une configuration différente et une façon différente de lire le résultat. Et un outil qui ne peut pas vérifier quelque chose ne dit souvent rien du tout.

---

## 💡 La solution : repo-guard

**repo-guard** (`repoguard`) est un binaire unique en ligne de commande qui exécute un ensemble de vérifications sur un dépôt et répond à une seule question : **peut-on le publier ?**

repo-guard fournit **25 connecteurs et 131 règles** derrière quatre commandes : `repoguard scan` (le dépôt, hors ligne), `repoguard github check` (les paramètres du dépôt sur GitHub), `repoguard github content` (ce qu'il publie hors de Git) et `repoguard artifact check` (fichiers APK et AAB publiés).

1. **Il inspecte tout ce que Git conserve :** l'arborescence actuelle, chaque commit de l'historique et les Git Notes.
2. **Il exécute des vérifications natives et des scanners externes figés** (Gitleaks, Opengrep, Safe Anything, zizmor, actionlint et OSV-Scanner), chacun isolé, hors ligne et avec une limite de temps.
3. **Il applique une politique :** un profil (`poc`, `standard`, `production`), la visibilité du dépôt (public ou privé) et des exceptions limitées dans le temps (waivers).
4. **Il rend un verdict et un code de sortie** exploitables par la CI, ainsi qu'un rapport en texte, JSON ou Markdown.

> **Fail closed :** une vérification qui n'a pas pu s'exécuter n'apparaît jamais comme `ok`. Un outil manquant, un plantage ou un dépassement de délai devient `not_verified` (non vérifié), et le verdict le dit.

---

## 📸 Exemple de rapport

Un extrait réel de `repoguard scan --format text`, exécuté sur un petit dépôt de démonstration avec un `.env` commité (valeur inventée), un fichier nginx qui active TLS 1.0, un workflow avec une action non figée par hash, et sans `SECURITY.md` ni licence. L'extrait est abrégé pour la lecture (`[...]` marque les lignes omises). Les outils externes n'étaient pas installés lors de cette exécution, donc le rapport montre aussi le comportement fail closed : `secrets` est `not_verified`, jamais `ok`. Le verdict est `unsafe` (code de sortie `1`).

```text
repoguard 1.0.0 — profil standard, visibilité : privé
Stacks : github_actions

Sécurité : non sûr
Publication : non applicable (dépôt privé)
Administratif : ok

== Constats — Sécurité (5) ==
[high] error — forbidden-files.committed-env — .env
    Fichier `.env` commité
    preuve : .env
    comment corriger : Retirez le fichier de Git, ajoutez `.env` à `.gitignore` et ne gardez qu'un `.env.example` avec des valeurs fictives.
[medium] warning — actions.unpinned-action — .github/workflows/ci.yml:7
    Action non épinglée par hash
    preuve : actions/checkout@v4
    comment corriger : Épinglez chaque action sur le hash SHA de 40 caractères du commit et gardez la version dans un commentaire.
[medium] warning — secure-defaults.legacy-tls-protocol — deploy/nginx.conf:3
    Ancien protocole TLS activé ou TLS 1.3 exclu
    preuve : ssl_protocols TLSv1
    comment corriger : Retirez la configuration explicite et utilisez la valeur par défaut du serveur, ou ne listez que `TLSv1.2` et `TLSv1.3` (TLS 1.2 minimum, avec TLS 1.3 autorisé).
[...]

== Constats — Publication (1) ==
[high] warning — licenses.missing-license — tracked
    Dépôt sans licence
    preuve : aucun fichier de licence (LICENSE, LICENCE, COPYING ou UNLICENSE) à la racine du dépôt
    comment corriger : Ajoutez un fichier `LICENSE` avec une licence SPDX de votre choix.

== Constats — Administratif (5) ==
[low] warning — hygiene.missing-security-md — tracked
    Pas de `SECURITY.md`
    preuve : pas de SECURITY.md à la racine ni dans .github/
    comment corriger : Créez le `SECURITY.md` avec le canal de signalement et à quoi s'attendre.
[...]

== Non vérifié ==
- [secrets] validateur entier: gitleaks 8.30.1 n'est pas installé dans le dossier des outils de repo-guard ; exécutez `repoguard doctor --install`
[...]
```

Ajoutez `--lang pt-BR|es|fr|zh-CN` pour une autre langue, et `--format json` ou `--format markdown` pour les outils et les résumés de CI (voir [Formats de rapport](#formats-de-rapport)). Quand une vérification obligatoire n'est pas faite, le résumé commence par une ligne `Couverture :` qui nomme les connecteurs, quel que soit le verdict.

---

## 🚀 Fonctionnalités principales

- 📦 **Binaire unique, écrit en Rust :** sans runtime, sans installateur, sans droits d'administrateur. Fonctionne sur Windows x64, Linux x64 et Linux ARM64.
- 🛡️ **N'exécute jamais le dépôt analysé :** pas de scripts de build, pas de hooks, pas de binaire `git`. Git est lu dans le processus avec [gix](https://github.com/GitoxideLabs/gitoxide).
- 🔌 **Analyse hors ligne par défaut :** `scan` ne touche jamais au réseau, sauf avec `--github PROPRIÉTAIRE/DÉPÔT` ; `github.repo` dans `.repoguard.yml` seul ne le met jamais en ligne. En dehors de cela, seuls `github check` (qui lit `api.github.com`) et `doctor` (`--install` et `--update-db`) utilisent le réseau.
- 🔐 **Outils externes vérifiés :** un manifeste intégré fige la version, l'URL et le SHA-256 de chaque outil par plateforme. Le hash est vérifié avant l'ouverture du paquet ; en cas de différence, rien n'est installé.
- 🙈 **Les secrets ne quittent jamais le scanner :** Gitleaks n'écrit que la règle, le fichier, la ligne et la colonne de chaque résultat, jamais la valeur, et le rapport affiche `[REDACTED:gitleaks:<rule>]` à sa place.
- 🚫 **Le dépôt analysé ne peut pas désactiver les vérifications en silence :** ses fichiers `.gitleaks.toml` et `.gitleaksignore` et ses suppressions Gitleaks en ligne sont ignorés. `disabled:` et `ignored:` dans `.repoguard.yml` existent, mais ce qu'ils retirent de l'analyse ressort comme `not_verified` (code `2`), jamais comme `safe`. Pour l'accepter, utilisez un waiver avec un auteur, un motif et une date d'expiration (90 jours au maximum).
- 🧭 **Sensible à la visibilité publique ou privée :** certaines vérifications n'ont d'intérêt que si le dépôt est, ou va devenir, public.
- 🧩 **Un dossier par vérification :** chaque connecteur vit dans `src/conectores/<id>/` avec ses règles en YAML ; le catalogue est généré à la compilation. Voir le [guide des connecteurs](docs/connectors.md).
- 🧾 **Sortie lisible par machine :** JSON avec `schema_version`, identifiants de règles stables et codes de sortie pensés pour la CI.
- 🏷️ **Releases vérifiables :** chaque [Release](https://github.com/dellanio/repo-guard/releases) fournit `SHA256SUMS`, un SBOM CycloneDX et une attestation de provenance du build, que vous pouvez vérifier avec `gh attestation verify`.
- 🐙 **`github check` :** lit les paramètres du dépôt via l'API REST de GitHub : protection de branche et rulesets, secret scanning et push protection, Dependabot, le jeton Actions, les runners, les tags de release, le code scanning, les clés de déploiement, les webhooks, l'épinglage par SHA et les collaborateurs externes.
- 📱 **`artifact check` :** inspecte l'APK et l'AAB réellement publiés (certificat de debug, indicateur debuggable, schémas de signature), pas seulement le code source.
- 🌍 **Rapports en 5 langues :** English, Português (pt-BR), Español, Français et 简体中文, avec `--lang`.

---

## 🧰 Outils que repo-guard installe et exécute

En plus de ses propres vérifications, écrites en Rust dans le binaire, repo-guard installe et exécute les programmes tiers ci-dessous. La liste est complète : rien d'autre n'est téléchargé ni exécuté, le binaire `git` n'est jamais appelé et aucun code du dépôt analysé n'est exécuté.

| Outil | Version | Utilisé par | Ce qu'il y fait | Taille installée (Windows x64) | Licence | Installé par |
|---|:---:|---|---|---|---|---|
| [Gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | `secrets` | Secrets dans l'arborescence, tout l'historique et les Git Notes | 22 Mo | MIT | `doctor --install` |
| [Opengrep](https://github.com/opengrep/opengrep) | 2.1.0 | `sast`, `secure-defaults` (code de l'application) | Cryptographie faible et régressions TLS en Go, Python, JS/TS, Java/Kotlin et C#, avec des règles écrites pour repo-guard | 200 Mo | LGPL-2.1 | `doctor --install` |
| [Safe Anything](https://github.com/erkamyaman/safe-anything) | 1.2.1 | `patterns` | Motifs à risque dans le code et la configuration | 5 Mo | MIT | `doctor --install` |
| [zizmor](https://github.com/zizmorcore/zizmor) | 1.33.1 | `actions` | Audits de sécurité des workflows GitHub Actions et de la configuration Dependabot | 36 Mo | MIT | `doctor --install` |
| [actionlint](https://github.com/rhysd/actionlint) | 1.7.12 | `actions` | Erreurs de syntaxe et de type dans les workflows | 6 Mo | MIT | `doctor --install` |
| [OSV-Scanner](https://github.com/google/osv-scanner) | 2.7.1 | `dependencies` | Vulnérabilités connues et paquets malveillants dans les lockfiles, contre la base OSV locale | 57 Mo | Apache-2.0 | `doctor --install` |
| apksigner | de votre Android SDK | `android-artifact` | Schémas de signature et certificat des `.apk` publiés | — | Apache-2.0 | **non installé** : utilisé seulement s'il est dans le `PATH` ou dans le `build-tools` du SDK (`ANDROID_HOME`, `ANDROID_SDK_ROOT`) ; sans lui, cette partie est `not_verified` |
| Base OSV (données, pas un programme) | mise à jour par vous | `dependencies` | Un zip par écosystème (npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io, NuGet) | ~312 Mo | selon la source des données ([osv.dev](https://osv.dev)) | `doctor --install`, `doctor --update-db` |

**Comment ils sont installés :** `repoguard doctor --install` télécharge seulement ce qui manque, en HTTPS, depuis la Release GitHub de chaque projet. Un manifeste compilé dans le binaire fixe la version, l'URL et le SHA-256 de chaque paquet par plateforme ; le hash est vérifié avant l'ouverture de l'archive et, s'il ne correspond pas, rien n'est installé. Aucun droit administrateur n'est nécessaire. Une copie du même outil trouvée dans le `PATH` est ignorée.

**Comment ils sont exécutés :** chaque outil tourne dans un processus séparé, avec un environnement propre, une limite de temps, une sortie plafonnée et son arbre de processus enfants arrêté à la fin, depuis un dossier temporaire hors du dépôt analysé (vide, ou ne contenant que cette copie), sur une copie des fichiers du périmètre. La configuration d'outils du dépôt analysé (`.gitleaks.toml`, `.gitleaksignore`, règles Semgrep/Opengrep, etc.) n'est jamais transmise aux outils, et chaque outil tourne dans son mode hors ligne quand il en a un (zizmor, OSV-Scanner, Safe Anything) et avec des règles locales uniquement (Opengrep, Gitleaks).

**Quand un outil manque :** les connecteurs qui en dépendent sortent en `not_verified`, jamais `ok`, et le verdict le dit. Dossiers, tailles et variables d'environnement sont dans [Outils externes](#outils-externes) et [Base de vulnérabilités](#base-de-vulnérabilités).

---

## 🔍 Ce que repo-guard vérifie

Chaque constat a un identifiant de règle, une gravité, une explication (`why`), une correction (`how_to_fix`), un moyen de la confirmer (`how_to_verify`) et des sources primaires. `repoguard explain <rule>` affiche tout cela.

**Gravité :** 🔴 Critique · 🟠 Haute · 🟡 Moyenne · 🔵 Basse · ⚪ Info · 🌐 = évaluée uniquement pour les dépôts publics (`--public`).

### Vue d'ensemble

| Connecteur | Ce qu'il couvre | Moteur | Quand il s'exécute | Règles |
|---|---|---|---|:---:|
| [`secrets`](#secrets--secrets-gitleaks-8301) | Identifiants dans le code actuel, dans l'historique et dans les Git Notes | Gitleaks 8.30.1 | toujours | 2 |
| [`forbidden-files`](#forbidden-files--fichiers-qui-ne-devraient-pas-être-versionnés) | Clés, `.env`, artefacts de build, dossiers d'agents et autres fichiers qui ne devraient pas être versionnés | natif | toujours | 9 |
| [`secure-defaults`](#secure-defaults--régressions-par-rapport-aux-valeurs-sûres-par-défaut) | Vérification TLS désactivée, TLS ancien, listes figées d'échange de clés, valeurs par défaut affaiblies | natif + Opengrep 2.1.0 | toujours | 5 |
| [`hygiene`](#hygiene--hygiène-du-dépôt) | README, `SECURITY.md`, `.gitignore`, Dependabot, CI sur les pull requests et autres bases du dépôt | natif | toujours | 13 |
| [`loose-suppressions`](#loose-suppressions-et-waivers--des-exceptions-sous-contrôle) | Commentaires qui font taire des scanners sans trace du motif | natif | toujours | 1 |
| [`waivers`](#loose-suppressions-et-waivers--des-exceptions-sous-contrôle) | Exceptions limitées dans le temps, expirées ou invalides | natif | toujours | 2 |
| [`sast`](#sast--cryptographie-faible-opengrep-210) | Hachages et chiffrements faibles, mode ECB (règles écrites pour repo-guard) | Opengrep 2.1.0 | toujours | 3 |
| [`patterns`](#patterns--motifs-à-risque-safe-anything-121) | Motifs à risque dans le code et la configuration | Safe Anything 1.2.1 | toujours | 1 |
| [`actions`](#actions--workflows-github-actions-zizmor-1331-et-actionlint-1712) | Actions non figées par hash, injection de script, déclencheurs à risque, permissions larges | natif + zizmor 1.33.1, actionlint 1.7.12 | workflows GitHub Actions détectés | 9 |
| [`dependencies`](#dependencies--vulnérabilités-connues-osv-scanner-271) | Vulnérabilités connues et paquets malveillants dans les lockfiles (base OSV hors ligne) | OSV-Scanner 2.7.1 | toujours | 2 |
| [`supply-chain`](#supply-chain--doù-viennent-les-dépendances-sans-outil-externe) | Source de paquets non sûre ou inconnue, dépendances Git sans commit fixe, empreintes absentes, Gradle Wrapper non vérifié et scripts d'installation | natif | toujours | 6 |
| [`licenses`](#licenses--licences-sans-outil-externe) | Licence du projet absente, licences de dépendances incompatibles, ressources sans mention | natif | toujours | 6 |
| [`personal-data`](#personal-data--données-personnelles-et-empreinte-dinfrastructure-sans-outil-externe) | Identifiants fiscaux, e-mails, téléphones, IP privées, chemins d'utilisateur et termes de la denylist privée | natif | toujours | 8 |
| [`authors`](#authors--auteurs-des-commits-sans-outil-externe) | E-mails personnels des auteurs, committers et taggers des commits | natif | dépôts publics uniquement (`--public`) | 1 |
| [`ai-traces`](#ai-traces--conversations-avec-une-ia-et-traces-de-session-dagent-sans-outil-externe) | Transcriptions d'IA, enveloppes de prompt, liens de conversation, trailers d'agent | natif | toujours | 9 |
| [`hidden-text`](#hidden-text--caractères-invisibles-et-bidirectionnels-sans-outil-externe) | Contrôles bidirectionnels, texte caché dans des caractères invisibles et caractères de largeur nulle | natif | toujours | 3 |
| [`metadata`](#metadata--métadonnées-cachées-dans-les-images-les-vidéos-et-les-documents-sans-outil-externe) | GPS, noms d'auteur et chemins locaux cachés dans les images, les vidéos et les documents | natif | toujours | 2 |
| [`privacy`](#privacy--politique-de-confidentialité-sans-outil-externe) | Politique de confidentialité absente | natif | toujours | 1 |
| [`android-manifest`](#android-manifest-android-build-android-webview-et-android-pipeline--code-source-android-sans-outil-externe) | `debuggable`, trafic en clair, composants exportés, sauvegarde, permissions dangereuses | natif | pile Android détectée | 6 |
| [`android-build`](#android-manifest-android-build-android-webview-et-android-pipeline--code-source-android-sans-outil-externe) | Mots de passe de signature dans Gradle, sans minification, `targetSdk` ancien | natif | pile Android détectée | 4 |
| [`android-webview`](#android-manifest-android-build-android-webview-et-android-pipeline--code-source-android-sans-outil-externe) | Accès aux fichiers, ponts JavaScript, débogage, CSP faible | natif | pile Android détectée | 5 |
| [`android-pipeline`](#android-manifest-android-build-android-webview-et-android-pipeline--code-source-android-sans-outil-externe) | Releases construites avec des tâches debug ou avec un repli sur debug | natif | pile Android détectée | 2 |
| [`github`](#github--paramètres-du-dépôt-github-api-rest-de-github) | Protection de branche, secret scanning, Dependabot, jeton Actions, rulesets, code scanning, clés de déploiement, webhooks, inventaire | natif (API REST de GitHub) | `github check`, `scan --github` | 23 |
| [`github-content`](#github-content--ce-qui-est-publié-hors-de-git) | Ce qui est publié hors de Git : issues, pull requests, commentaires, revues, Releases et journaux d'Actions | natif (API REST de GitHub) + Gitleaks 8.30.1 | `github content` | 2 |
| [`android-artifact`](#android-artifact--apk-et-aab-publiés-sans-outil-externe--apksigner-facultatif) | Certificat de debug, indicateur debuggable et signature faible dans les APK et AAB publiés | natif (`apksigner` facultatif) | `artifact check`, `scan --github` | 6 |

**Total : 25 connecteurs, 131 règles.**

`actions.zizmor.*`, `patterns.*` et `dependencies.cve` sont des familles : les identifiants concrets des règles viennent de l'outil externe (zizmor, Safe Anything, OSV-Scanner), donc le décompte ci-dessus compte chaque famille une fois. `github.inventory.*` est aussi une famille.

### Disponible maintenant

#### `secrets` : secrets (Gitleaks 8.30.1)

Exécute le Gitleaks du manifeste sur une copie temporaire du périmètre (arborescence, historique et notes), sans aucune configuration issue du dépôt analysé.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `secrets.secret-in-code` | 🔴 | Trouver les identifiants dans le code actuel : toute personne ayant accès au dépôt peut les utiliser. |
| `secrets.secret-in-history` | 🔴 | Trouver les identifiants dans les commits passés et les Git Notes : supprimer un secret dans le dernier commit ne l'efface pas de l'historique. |

#### `forbidden-files` : fichiers qui ne devraient pas être versionnés

| Règle | Gravité | Objectif |
|---|:---:|---|
| `forbidden-files.signing-key` | 🔴 | Clés de signature et keystores : qui en détient une peut signer de fausses versions en votre nom. |
| `forbidden-files.committed-env` | 🟠 | Fichiers `.env` commités, qui contiennent généralement des identifiants et des adresses d'infrastructure. |
| `forbidden-files.google-services-server-key` | 🟠 | Une clé serveur Firebase dans un fichier de configuration client, qui permet à des tiers d'abuser du projet. |
| `forbidden-files.agent-trace` | 🟠 | Dossiers et fichiers d'agents d'IA (`.claude/`, `AGENTS.md`, `docs/superpowers/`…) qui exposent des conversations et du travail interne. |
| `forbidden-files.owner-denylist` | 🟠 | Un fichier de denylist commité dans le dépôt, ce qui publierait d'un coup tous les termes privés de son propriétaire. |
| `forbidden-files.local-properties` | 🟡 | `local.properties`, qui contient des chemins de la machine locale et parfois des clés d'API. |
| `forbidden-files.build-artifact` | 🟡 | Fichiers APK, AAB et JAR commités, qui peuvent cacher du code obsolète ou de débogage et alourdir le dépôt. |
| `forbidden-files.cloud-client-config` | 🟡 🌐 | `google-services.json`, `GoogleService-Info.plist` et fichiers similaires qui exposent des identifiants de projets cloud. |
| `forbidden-files.large-binary` | 🔵 | Gros binaires qui alourdissent le dépôt pour toujours, même après suppression. |

#### `secure-defaults` : régressions par rapport aux valeurs sûres par défaut

Lit la configuration de nginx, Apache, HAProxy, Caddy et Traefik, `go.mod`, `go.work` et `//go:debug`, ainsi que `Cargo.toml`. Avec Opengrep, il lit aussi le code de l'application en Go, Python, JavaScript/TypeScript, Java/Kotlin et C# (vérification du certificat désactivée, anciennes versions de TLS, listes fixes de groupes d'échange de clés) ; sans Opengrep, cette vérification du code apparaît comme non vérifiée. Dans le code de l'application, la preuve d'un constat est le message de la règle elle-même, jamais la ligne de code. Sans configuration, la valeur par défaut du runtime s'applique et rien n'est signalé.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `secure-defaults.tls-verification-disabled` | 🟠 | Vérification du certificat TLS désactivée : n'importe qui sur le réseau peut usurper le serveur et lire ou modifier le trafic. |
| `secure-defaults.legacy-tls-protocol` | 🟡 | SSLv3, TLS 1.0 ou TLS 1.1 activé (interdits par la RFC 8996 et la RFC 9325), ou TLS 1.3 exclu. |
| `secure-defaults.fixed-key-exchange-groups` | 🟡 | Une liste fixe de groupes d'échange de clés avec uniquement des courbes classiques, ce qui désactive `X25519MLKEM768` et expose le trafic à « capturer maintenant, déchiffrer plus tard ». |
| `secure-defaults.weakening-godebug` | 🟡 | Un réglage `godebug` de Go qui désactive l'échange de clés hybride post-quantique ou ramène un algorithme faible. |
| `secure-defaults.rustls-without-post-quantum` | 🔵 | `rustls` compilé avec le seul fournisseur `ring`, qui ne négocie que des groupes classiques. |

#### `hygiene` : hygiène du dépôt

| Règle | Gravité | Objectif |
|---|:---:|---|
| `hygiene.agent-folder-not-ignored` | 🟡 | Un dossier d'agent local qui n'est pas ignoré et sera commité par le prochain `git add .`. |
| `hygiene.missing-readme` | 🟡 | Pas de README : personne ne sait ce que fait le projet ni comment l'utiliser. |
| `hygiene.gitignore-without-secrets` | 🟡 | Un `.gitignore` qui n'ignore pas les fichiers `.env` ni les clés. |
| `hygiene.incomplete-readme` | 🟡 🌐 | Un README sans sections d'installation, de build et de test, ou de limitations. |
| `hygiene.env-example-mismatch` | 🟡 🌐 | Des variables lues par le code qui manquent dans `.env.example`. |
| `hygiene.security-md-without-pvr` | 🟡 🌐 | Un `SECURITY.md` qui ne renvoie pas vers le Private Vulnerability Reporting de GitHub, ou qui expose une adresse e-mail personnelle. |
| `hygiene.hardcoded-path-in-build` | 🟡 🌐 | Chemins absolus de la machine dans les scripts de build, qui empêchent d'autres personnes de compiler le projet. |
| `hygiene.incomplete-gitignore` | 🔵 | Un `.gitignore` auquel il manque des blocs pour la stack (sortie de build, IDE, OS, captures). |
| `hygiene.missing-security-md` | 🔵 | Pas de `SECURITY.md` : qui trouve une faille ne sait pas comment la signaler. |
| `hygiene.missing-dependabot` | 🔵 | Ni Dependabot ni Renovate pour garder les dépendances et les actions à jour. |
| `hygiene.missing-pr-ci` | 🔵 | Pas de CI qui lance le build et les tests sur les pull requests. |
| `hygiene.missing-contributing` | 🔵 🌐 | Pas de `CONTRIBUTING.md` dans un projet public. |
| `hygiene.missing-gitattributes` | 🔵 🌐 | Pas de `.gitattributes` : les fins de ligne LF et CRLF provoquent des diffs bruyants d'un système à l'autre. |

#### `loose-suppressions` et `waivers` : des exceptions sous contrôle

| Règle | Gravité | Objectif |
|---|:---:|---|
| `loose-suppressions.suppression-comment` | 🟡 | Commentaires qui font taire Semgrep, Bandit, Gitleaks et des scanners similaires sans waiver qui en consigne le motif. |
| `waivers.expired` | 🟡 | Un waiver dont la date d'expiration est passée : l'exception est terminée et la vérification s'applique de nouveau. |
| `waivers.invalid` | 🟡 | Un waiver incomplet ou qui ne correspond à aucun constat. |

`disabled:` et `ignored:` dans `.repoguard.yml` existent, mais ce qu'ils retirent de l'analyse ressort comme `not_verified` (code de sortie `2`) dans tous les profils, jamais comme `safe`. Pour l'accepter, écrivez un waiver avec un auteur, un motif et une date d'expiration (90 jours au maximum) :

- **Vérification désactivée :** `id: <connecteur>` et `scope: repository`.
- **Fichiers ignorés :** `id: scope` et `folder`, `file` ou `scope: repository`. Chaque chemin masqué doit être couvert.
- **Dépendance vulnérable :** `dependencies.cve` présente chaque paquet vulnérable comme un constat. Le waiver exige `package` et `vulnerability` et ne vaut que pour eux. En ligne de commande, utilisez `--package` et `--vulnerability` avec `waiver add`.
- **Origine d'une dépendance :** les waivers de `supply-chain.insecure-source`, `.unknown-source`, `.unpinned-git` et `.wrapper-unverified` exigent `host`, exactement comme dans la preuve (seulement l'hôte : sans schéma, chemin, port ni `*`), et ne couvrent que cet hôte. En ligne de commande, utilisez `--host` avec `waiver add`. Le waiver accepte tous les paquets de cet hôte dans cette portée. Un résultat sans hôte, ou pour l'adresse d'un autre paquet sur le registre officiel, n'admet pas de waiver : corrigez le fichier.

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
  - id: supply-chain.unknown-source   # un hôte
    file: package-lock.json
    host: npm.example.com
    reason: Miroir de l'entreprise
    author: votre-nom
    expires_on: 2027-03-01
```

Limite : qui propose une pull request peut aussi y inclure un waiver. Il apparaît en haut du rapport, et les changements dans `.repoguard.yml` demandent une relecture. Dans un dépôt privé, les vérifications de publication ne changent jamais le code de sortie ; en désactiver une ne le change donc pas non plus.

**Des exceptions fiables : `--policy`.** Qui écrit le changement peut aussi écrire `.repoguard.yml`. `repoguard scan --policy FICHIER` prend toute la configuration dans ce fichier : profil, visibilité, waivers, `disabled`, `ignored`, agents autorisés et releases.

- Le fichier a le même format que `.repoguard.yml`. Il doit être hors du dépôt analysé, et son chemin ne doit pas le traverser.
- Les waivers du dépôt n'ont aucun effet. Le rapport les compte et les liste seulement dans `proposed_waivers` (JSON).
- Les options de la ligne de commande l'emportent toujours. Un `.repoguard.yml` cassé reste une erreur (code `3`), et son `language:` vaut toujours pour les textes.
- Si vous coordonnez un agent, lancez vous-même l'analyse avec `--policy`.

Deux champs facultatifs du waiver resserrent une approbation. `finding` est l'id du constat affiché dans le rapport (12 caractères hexadécimaux) : le waiver n'accepte que ce constat, jamais un élément `not_verified` ni `scope`. `approved_on` est la date d'approbation ; elle ne peut pas être dans le futur et ne change pas la limite de 90 jours. `waiver add` accepte `--finding` et `--approved-on`.

#### `sast` : cryptographie faible (Opengrep 2.1.0)

Exécute l'Opengrep du manifeste sur une copie de l'arbre de travail, avec des règles écrites pour repo-guard et intégrées au binaire (Python, JavaScript/TypeScript, Java, Kotlin, Go, C#, PHP et Ruby). Il n'a pas de code propre : c'est un connecteur déclaratif (voir le [guide des connecteurs](docs/connectors.md#the-declarative-flavor), en anglais). Des dossiers comme `tests/` et `vendor/` sont analysés aussi. La preuve d'un constat est le message de la règle elle-même, jamais la ligne de code, donc le rapport ne transporte pas de valeurs du fichier.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `sast.weak-hash` | 🟡 | MD5 ou SHA-1 via une API de hachage standard (Opengrep avec nos propres règles). |
| `sast.weak-cipher` | 🟠 | DES, Triple DES ou RC4 via une API de chiffrement standard. |
| `sast.ecb-mode` | 🟠 | Chiffrement par bloc en mode ECB, y compris `Cipher.getInstance("AES")` en Java. |

#### `patterns` : motifs à risque (Safe Anything 1.2.1)

Exécute le Safe Anything du manifeste sur une copie de l'arbre de travail. Chaque constat devient `patterns.<règle de Safe Anything>` (par exemple `patterns.code.eval`), et la preuve est le message de Safe Anything lui-même plutôt qu'un extrait du fichier. Un constat dont le problème appartient à un autre connecteur (secrets, cryptographie faible, TLS, GitHub Actions) n'est écarté que si ce connecteur examine aussi le fichier, pour que rien ne soit signalé deux fois et que rien ne soit écarté d'un fichier que le propriétaire n'examine jamais : une vérification TLS désactivée en PHP ou en Rust, ou une ancienne version de TLS dans un `site.conf`, sort toujours en `patterns.*`.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `patterns.*` | selon la source | Motifs à risque dans le code ou la configuration. |

#### `actions` : workflows GitHub Actions (zizmor 1.33.1 et actionlint 1.7.12)

Applique des règles propres et exécute zizmor et actionlint, hors ligne, sur les workflows de l'arbre de travail. Un workflow qui met une expression à la place d'une valeur (comme `runs-on: ${{ matrix.os }}`) passe en `manual_review`, jamais en `ok`. Si l'un des deux outils échoue, le connecteur est `not_verified` partiel et les constats du reste sortent quand même.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `actions.self-hosted-runner` | 🔴 🌐 | Runners auto-hébergés dans un dépôt public, où une PR externe peut exécuter du code sur la machine du runner. |
| `actions.script-injection` | 🟠 | Expressions `${{ }}` avec des données de tiers dans `run:`, qui permettent d'exécuter des commandes arbitraires. |
| `actions.unsafe-pull-request-target` | 🟠 | `pull_request_target` qui récupère du code non fiable d'une PR tout en détenant des secrets et un accès en écriture. |
| `actions.unsafe-workflow-run` | 🟠 | Workflows `workflow_run` qui font confiance à des artefacts ou du code d'une PR non fiable. |
| `actions.broad-permissions` | 🟡 | Jetons de workflow avec plus de permissions que nécessaire. |
| `actions.unpinned-action` | 🟡 | Actions référencées par tag ou branche au lieu d'un hash de commit. |
| `actions.checkout-persists-credentials` | 🟡 | `actions/checkout` sans `persist-credentials: false`, ce qui laisse le jeton dans `.git`. |
| `actions.missing-top-level-permissions` | 🔵 | Workflows sans bloc `permissions:` au niveau supérieur. |
| `actions.zizmor.*` | selon la source | Autres audits de zizmor sur les workflows, les actions et la configuration de Dependabot (par exemple l'empoisonnement du cache). |

#### `dependencies` : vulnérabilités connues (OSV-Scanner 2.7.1)

Exécute l'OSV-Scanner du manifeste avec `--offline` sur une copie qui ne contient que les lockfiles, contre une copie locale de la base de vulnérabilités d'OSV (8 écosystèmes : npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io et NuGet ; environ 312 Mo, voir [Base de vulnérabilités](#base-de-vulnérabilités)). Rien ne passe par le réseau pendant l'analyse. Le niveau d'un constat vient du score OSV de son groupe de vulnérabilités (9,0 ou plus est critique, de 7,0 à 8,9 élevé, de 4,0 à 6,9 moyen, moins de 4,0 ou sans score faible), et un paquet malveillant (tout avis `MAL-*`) est toujours critique. Un manifeste sans lockfile, un lockfile illisible ou qu'OSV-Scanner n'a pas lu, et un écosystème sans base ressortent comme `not_verified` avec la correction, jamais comme `ok`. L'âge de la base est celui de l'écosystème le plus ancien parmi ceux que le dépôt utilise : plus de 7 jours ajoute un constat faible, et avec le profil `production` plus de 30 jours met le connecteur en `not_verified`. Chaque paquet vulnérable est un constat à part, et son waiver exige `package` et `vulnerability`.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `dependencies.cve` | selon la source | Une dépendance avec une vulnérabilité connue dans la base OSV. |
| `dependencies.outdated-database` | 🔵 | Une base de vulnérabilités hors ligne de plus de 7 jours. |

#### `supply-chain` : d'où viennent les dépendances (sans outil externe)

Lit, sans réseau et sans rien exécuter, les lockfiles de npm (`package-lock.json` et `npm-shrinkwrap.json` v2 et v3, `pnpm-lock.yaml` 5, 6 et 9), Cargo (`Cargo.lock`), Composer (`composer.lock`) et pip (`requirements*.txt`), les adresses de dépôts et d'`apply from` de tous les fichiers `*.gradle` et `*.gradle.kts`, le Gradle Wrapper et les `package.json` du projet. Seul l'arbre de travail est lu. La preuve est l'hôte, un nombre et des noms de paquets, jamais l'URL. Les résultats sont groupés : un par fichier et par hôte pour les sources non sûres et inconnues (avec Gradle, un par déclaration), un par fichier pour les empreintes absentes et les scripts d'installation. Ce que cette vérification ne comprend pas comme le gestionnaire de paquets le lit (un autre format de lockfile, une ligne ou une option inconnue dans `requirements*.txt`, une section de premier niveau inconnue dans `pnpm-lock.yaml`, une table inconnue dans `Cargo.lock`, un champ inconnu dans un `resolution` de pnpm, des ancres ou des clés de fusion YAML, une source sans hôte lisible, une adresse Gradle qui n'est pas un littéral, un retour chariot isolé dans un fichier Gradle, un dossier du projet listé dans un lockfile npm ou pnpm sans `package.json` (un dossier pnpm peut avoir `package.yaml` ou `package.json5`), un fichier au-delà de la limite de taille, qui est de 8 Mio pour `Cargo.lock`) sort en `not_verified` : un dépôt qui en utilise finit avec le code 2. Les autres champs inconnus sont ignorés : dans les lockfiles JSON (npm, Composer), dans les entrées de paquets, de snapshots et d'importateurs de `pnpm-lock.yaml`, dans les entrées `[[package]]` de `Cargo.lock`, comme clés de premier niveau à valeur unique dans ces deux fichiers et comme clés des propriétés du Wrapper.

Limites : les versions ne sont pas comparées au manifeste ; un alias vers un autre paquet du registre officiel est accepté quand la racine, un workspace ou une substitution (override) le déclare, et celui qui n'est déclaré que dans le lockfile (dépendance d'une dépendance) est listé pour vérification manuelle, sans être un résultat (sauf les noms `-cjs` de `string-width`, `strip-ansi` et `wrap-ansi`) ; les commits d'un fork atteints par l'adresse du dépôt d'origine ne sont pas distingués (npm, pnpm, Cargo, Composer) ; dans une adresse de miroir sans `/-/`, le chemin n'est pas comparé au nom du paquet ; dans les lockfiles v2 de npm, l'ancienne section `dependencies` n'est pas lue ; avec pnpm, un `link:` vers un dossier hors du dépôt est accepté ; avec Composer, un `dist` et une `source` sur des hôtes Git différents, pour un paquet de Packagist, sont listés pour vérification manuelle, mais quand les deux sont remplacés par le même autre dépôt rien n'est signalé, le chemin de l'adresse de téléchargement n'est pas comparé au nom du paquet et la section `extra`, lue par les plugins, n'est pas vérifiée ; avec Gradle, `sourceControl` n'est pas lu, un bloc `publishing` qui entoure `project.repositories` le masque, une fonction auxiliaire qui reçoit l'adresse en argument (`addRepo("…")`) n'est pas suivie, une adresse gardée dans une variable et affectée à un dépôt hors de `repositories` (`r.url = adresse`) n'est pas vue, et dans un bloc `x.apply { }`, ou un bloc dans `publishing`, seul un `from` avec une adresse littérale est vérifié.

Un miroir de l'entreprise ou un dépôt supplémentaire comme JitPack est légitime : acceptez cet hôte avec un waiver (`--host`).

| Règle | Sévérité | Objectif |
|---|:---:|---|
| `supply-chain.insecure-source` | 🟠 | Un paquet ou un dépôt téléchargé par `http`, `ftp`, `svn` ou `git` sans TLS, ou un dépôt Gradle avec `allowInsecureProtocol`. |
| `supply-chain.unknown-source` | 🟡 | Une source qui n'est pas le registre officiel de l'écosystème. |
| `supply-chain.unpinned-git` | 🟡 | Une dépendance Git qui ne pointe pas sur un commit. |
| `supply-chain.missing-integrity` | 🟡 | Une dépendance enregistrée sans empreinte (avec pip, `==` sans `--hash`). |
| `supply-chain.wrapper-unverified` | 🟡 | Un Gradle Wrapper sans `distributionSha256Sum`, ou avec une distribution d'un autre hôte. |
| `supply-chain.install-script` | 🔵 | Un paquet, ou le projet lui-même, qui exécute un script à l'installation (`preinstall`, `install`, `postinstall`). |

#### `licenses` : licences (sans outil externe)

Lit le dépôt en Rust, sans outil externe et sans réseau. Il reconnaît la licence du projet en comparant le fichier de licence à des textes SPDX intégrés au binaire. Dans les analyses publiques, il vérifie aussi les licences des dépendances (npm, Composer, Gradle, Maven et Cargo), les extraits CC-BY-SA sans attribution et les assets de tiers.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `licenses.missing-license` | 🟠 | Pas de licence : personne ne peut légalement utiliser le code ni y contribuer. |
| `licenses.incompatible-dependency` | 🟠 🌐 | Dépendances à copyleft fort (GPL, AGPL) dans un projet permissif. |
| `licenses.cc-by-sa-without-attribution` | 🟡 🌐 | Extraits sous CC-BY-SA sans attribution. |
| `licenses.assets-without-notice` | 🟡 🌐 | Polices, icônes, audio ou modèles de tiers sans `NOTICE`. |
| `licenses.non-spdx` | 🟡 | Une licence qui n'est pas un identifiant SPDX reconnu. |
| `licenses.asset-without-origin` | 🔵 | Assets sans origine déclarée. |

#### `personal-data` : données personnelles et empreinte d'infrastructure (sans outil externe)

Lit en Rust l'arborescence (fichiers suivis et non suivis), l'historique, les messages de commits et de tags et les Git Notes, sans outil externe et sans réseau. Les valeurs trouvées ne sont jamais affichées : le rapport montre seulement la règle, l'endroit et un type masqué.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `personal-data.tax-id` | 🟠 | Numéros de CPF ou de CNPJ brésiliens. |
| `personal-data.real-data-in-fixture` | 🟠 | Données personnelles réelles dans des fixtures de test. |
| `personal-data.pix-key` | 🟠 | Clés Pix, qui identifient une personne et peuvent recevoir des paiements. |
| `personal-data.private-term` | 🟠 | Tout terme de votre liste de refus privée (conservée hors de tout dépôt) qui apparaît dans le dépôt. |
| `personal-data.email` | 🟡 | Adresses e-mail personnelles. |
| `personal-data.phone` | 🟡 | Numéros de téléphone. |
| `personal-data.private-ip` | 🔵 | Adresses IP privées ou Tailscale qui révèlent la structure de votre réseau. |
| `personal-data.user-path` | 🔵 | Chemins d'utilisateur comme `C:\Users\name`. |

#### `authors` : auteurs des commits (sans outil externe)

Dépôts publics uniquement (`--public`). Lit les e-mails d'auteur, de committer et de tagger de l'historique et signale ceux que `allowed_git_emails` n'autorise pas, une fois par e-mail.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `authors.personal-email` | 🟡 🌐 | Adresses e-mail personnelles dans des commits publics. |

#### La liste de refus privée (denylist)

La règle `personal-data.private-term` et le validateur `authors` ont besoin de votre **denylist privée**, un fichier YAML qui vous appartient et qui **ne va jamais dans un dépôt** (une copie versionnée par erreur est signalée par `forbidden-files.owner-denylist`). repo-guard ne la lit qu'en mémoire et ne l'écrit jamais sur disque ni dans un rapport.

- **Où elle se trouve :** `%LOCALAPPDATA%\repoguard\owner-denylist.yml` sous Windows, `~/.config/repoguard/owner-denylist.yml` sous Linux, ou le chemin de la variable d'environnement `REPOGUARD_DENYLIST`.
- **E-mails que vous publiez volontairement :** listez-les dans `allowed_git_emails`. La règle `personal-data.email` respecte aussi cette liste, donc une adresse publiée n'est pas signalée dans les fichiers, les messages de commit ni les notes. Les e-mails dans les lockfiles (`Cargo.lock`, `package-lock.json`, `yarn.lock`, `composer.lock` et similaires) ne sont pas vérifiés, car ils appartiennent à des tiers.
- **Champs :** `literals` (termes exacts, insensibles à la casse), `regex` (expressions régulières) et `allowed_git_emails` (motifs d'e-mails de commit qui peuvent être publiés).
- **Regex invalide :** une expression régulière qui ne compile pas est une erreur de configuration (code de sortie 3), et le motif n'est pas répété dans la sortie.
- **Sans denylist :** une analyse publique ne peut pas prouver que le dépôt est exempt de vos termes privés ni d'e-mails personnels dans les commits ; `personal-data` et `authors` apparaissent donc comme `not_verified` et le dépôt n'obtient jamais un « oui » pour publier.

```yaml
literals:
  - example-private-term
regex:
  - 'ACME-[0-9]{4}'
allowed_git_emails:
  - "*@users.noreply.github.com"
```

#### `ai-traces` : conversations avec une IA et traces de session d'agent (sans outil externe)

Lit en Rust l'arbre (fichiers suivis et non suivis), l'historique, les messages de commit et de tag et les Git Notes, sans outil externe et sans réseau. La preuve n'est que le marqueur, avec la partie variable masquée (par exemple `claude.ai/share/[REDACTED]`) : la conversation n'arrive jamais dans le rapport. Une balise de prompt, une phrase de chat ou une note de conversation citée entre accents graves ou entre guillemets, comme le fait la documentation, n'est pas une trace ; un lien de conversation avec un identifiant est signalé même cité, car le lien s'ouvre toujours. Une trace dans une Git Note devient `ai-traces.git-notes`, et une trace dans un message de commit ou de tag devient `ai-traces.commit-message`.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `ai-traces.transcript` | 🟠 | Transcriptions et exports de sessions d'IA. |
| `ai-traces.prompt-envelope` | 🟠 | Enveloppes de prompt ou de système (par exemple `<system-reminder>`) collées dans des fichiers. |
| `ai-traces.dialogue` | 🟠 | Dialogues `User:` / `Assistant:` collés dans le dépôt. |
| `ai-traces.conversation-link` | 🟠 | Liens de partage publics vers des conversations avec une IA. |
| `ai-traces.git-notes` | 🟠 | Conversations stockées dans `refs/notes/*`. |
| `ai-traces.chat-phrase` | 🟡 | Phrases typiques de réponses de chat (confiance plus faible). |
| `ai-traces.commit-message` | 🟡 | Messages de commit qui contiennent des extraits de conversation. |
| `ai-traces.agent-trailer` | 🟡 🌐 | Trailers `Co-Authored-By` et `Generated with ...` d'IA dans des commits publics. |
| `ai-traces.conversation-note` | 🟡 🌐 | Notes internes comme « décidé dans la conversation ». |

#### `hidden-text` : caractères invisibles et bidirectionnels (sans outil externe)

Lit en Rust l'arbre (fichiers suivis et non suivis), le contenu préparé avec `git add` qui diffère du fichier sur le disque et les messages de commit et de tag annoté, sans outil externe et sans réseau. Il ne lit ni les fichiers des anciens commits ni les Git Notes. La preuve n'est que le nom du caractère et son nombre d'occurrences, jamais le texte de la ligne. Le BOM au début d'un fichier, les emojis joints par U+200D, les drapeaux de subdivisions formés d'étiquettes et les U+200C ou U+200D hors des lettres latines ne sont pas des constats. Une traduction légitime de droite à gauche peut utiliser des contrôles de direction : acceptez-la avec une dérogation pour ce fichier.

| Règle | Sévérité | Objectif |
|---|:---:|---|
| `hidden-text.bidi-control` | 🟠 | Contrôles bidirectionnels (U+202A à U+202E, U+2066 à U+2069) qui font différer le code affiché du code exécuté. |
| `hidden-text.invisible-payload` | 🟠 | Texte caché dans des caractères d'étiquette ou dans 8 sélecteurs de variante ou plus à la suite. |
| `hidden-text.zero-width` | 🟡 | U+200B, U+2060 ou U+FEFF au milieu d'un texte, et U+200C ou U+200D entre des lettres latines. |

#### `metadata` : métadonnées cachées dans les images, les vidéos et les documents (sans outil externe)

Lit uniquement les métadonnées des fichiers ci-dessous, dans l'arbre et dans l'historique, jamais les pixels, le son ni le texte des documents. Les valeurs ne sont jamais affichées : la preuve est un type masqué, comme `[REDACTED:gps]`. Un fichier qui ne suit pas son format, qui est chiffré, ou dont une partie ne peut pas être ouverte par le lecteur ou dépasse une limite de lecture est listé dans la couverture et rend le connecteur partiellement `not_verified`. Dans les analyses publiques, les images sous `docs/` ou liées depuis le README vont dans `manual_review`, pour rappeler de regarder les captures elles-mêmes.

| Fichiers | Ce qui est lu |
|---|---|
| `.png`, `.jpg`, `.jpeg`, `.webp` | EXIF, XMP, chunks de texte PNG et chemins locaux dans les autres blocs de métadonnées |
| `.heic`, `.heif`, `.avif` | EXIF, XMP et la vidéo d'une photo animée stockée dans le fichier |
| `.mp4`, `.m4v`, `.mov` | Position, auteur, fabricant, modèle et numéro de série de l'appareil, XMP |
| `.m4a` | Position et chemins locaux seulement : l'artiste est celui de la musique |
| `.pdf` | Dictionnaire Info, XMP non compressé et streams de métadonnées et d'objets compressés en Flate |
| Office (`.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.ppsx`, `.ppsm`, `.dotx`, `.dotm`, `.xltx`, `.xltm`, `.potx`, `.potm`) | Auteurs, société, responsable, auteurs de commentaires et de modifications suivies, chemins dans les liens et les images contenues |
| OpenDocument (`.odt`, `.ods`, `.odp`, `.odg`, `.ott`, `.ots`, `.otp`) | Auteurs, auteurs de commentaires et de modifications suivies, chemins dans les liens et les images contenues |
| `.ipynb` (nbformat 4 ou plus récent) | Images et PDF en Base64 dans les sorties et les pièces jointes des cellules, `metadata.authors` et le nom d'utilisateur que Colab enregistre dans `executionInfo` |

| Règle | Gravité | Objectif |
|---|:---:|---|
| `metadata.gps` | 🟠 | Coordonnées GPS dans les métadonnées de photos et de fichiers. |
| `metadata.author-serial-or-path` | 🟡 | Noms d'auteurs, numéros de série ou chemins locaux dans les métadonnées de fichiers. |

#### `privacy` : politique de confidentialité (sans outil externe)

Quelle que soit la visibilité, une app Android avec une permission sensible (SMS, notifications, localisation) ou un projet qui utilise Firebase a besoin d'un `PRIVACY.md`, d'une section de confidentialité dans le README ou d'un lien vers une politique de confidentialité. Dans les analyses publiques, tout projet en a besoin. La section du README est reconnue par un titre contenant le mot confidentialité dans l'une des cinq langues du README, suivi d'un texte ; un titre dans un bloc de code ne compte pas. Le lien compte quand il pointe vers un fichier de confidentialité du dépôt, ou quand son texte est exactement « Politique de confidentialité » (ou la même chose dans une autre langue du README) et que rien autour ne dit que la politique appartient à quelqu'un d'autre.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `privacy.missing-policy` | 🟡 | Pas de politique de confidentialité là où il en faut une. |

#### `android-manifest`, `android-build`, `android-webview` et `android-pipeline` : code source Android (sans outil externe)

Ils ne s'exécutent que lorsque la stack Android est détectée (un `AndroidManifest.xml`, ou un `build.gradle(.kts)` qui applique `com.android.application`). Ils lisent uniquement des fichiers source : Gradle n'est jamais lancé et rien du dépôt n'est exécuté. Les ensembles de sources de debug et de test (`src/debug/`, `src/<saveur>Debug/`, `src/test*/`, `src/androidTest*/`) sont lus mais ne produisent jamais de constat, car ils ne partent pas dans la release. Les dossiers de sortie générée (`build/`, `.gradle/`) sont exclus. Une valeur que seul le build résout (variable, entrée du catalogue de versions, placeholder du manifeste, ressource `@bool/`) donne un `not_verified` partiel avec le motif, jamais `ok` ni une supposition.

- **`android-manifest`** lit chaque `AndroidManifest.xml` avec un petit lecteur XML intégré. Un module est un module d'application quand son `build.gradle(.kts)` applique le plugin d'application Android (voir `android-build`) ou, sans fichier de build ou avec un type indéterminé, quand son manifeste a l'activité de lancement. Les vérifications d'attribut absent (`allowBackup`, `networkSecurityConfig`) ne portent que sur le manifeste `main` d'un module d'application : les autres ensembles sont fusionnés par-dessus, et le manifeste d'une bibliothèque est fusionné dans celui de l'application. Un `allowBackup` non défini compte comme activé seulement si `targetSdk` est inférieur à 31 : depuis Android 12, `adb backup` ne copie plus les données de l'application, même si la sauvegarde dans le cloud et le transfert entre appareils restent activés par défaut. `targetSdk` vient du `build.gradle(.kts)` du module (la plus petite valeur littérale, pour compter les saveurs ; `lint {}` et `testOptions {}` ne comptent pas), ou de `<uses-sdk>` quand Gradle ne le déclare pas ; quand aucun des deux ne le résout dans un module d'application, le `not_verified` dit s'il manque ou s'il n'est pas littéral. Le texte clair compte avec `usesCleartextTraffic="true"` ou avec `cleartextTrafficPermitted="true"` dans le `<base-config>` de la configuration de sécurité réseau référencée ; une exception `<domain-config>` n'est pas un constat. Un composant est exporté quand il le dit, quand il a un `<intent-filter>` avec `targetSdk` inférieur à 31, ou quand c'est un `<provider>` sans `android:exported` avec `targetSdk` inférieur à 17. Les composants qui doivent être exportés sont exclus : l'activité de lancement, les activités dont tous les filtres sont de lancement ou de vrai lien profond (`VIEW` + `BROWSABLE` + un `<data>` avec un schéma) et les receivers dont les filtres ne contiennent que des broadcasts que seul le système envoie (`BOOT_COMPLETED`, `LOCKED_BOOT_COMPLETED`, `MY_PACKAGE_REPLACED`, `PACKAGE_REPLACED`, `TIMEZONE_CHANGED`, `TIME_SET`, `LOCALE_CHANGED`, `USER_PRESENT`) ; de même les composants avec `android:permission` (ou avec `readPermission` et `writePermission`). Un tel receiver accepte quand même les intents explicites de n'importe quelle app : son `onReceive` doit vérifier l'action. La preuve est l'attribut ou le nom du composant, jamais le contenu du fichier.
- **`android-build`** lit `build.gradle` et `build.gradle.kts` par leurs blocs `{}`, après retrait des commentaires, en temps linéaire dans la taille du fichier. Un module est un module d'application quand il applique `com.android.application`, ou un alias ou un id de plugin dont le nom contient `application` (`libs.plugins.android.application`, `androidApplication`, un convention plugin comme `nowinandroid.android.application`) ; une déclaration avec `apply false` (le build racine) ne compte pas. La minification et `targetSdk` ne sont jugés que dans les modules d'application ; un module d'application sans bloc `release` ou sans `targetSdk` dans ce fichier donne un `not_verified` partiel (il peut venir d'un convention plugin). Un module avec un bloc `android {`, ou avec un manifeste `main` qui a `<application>`, dont le type (application ou bibliothèque) ne peut pas être déterminé donne un `not_verified` partiel qui nomme le module, jamais un `ok` silencieux. Un bloc `release` sans `isMinifyEnabled` est un constat, car la valeur par défaut de l'Android Gradle Plugin est désactivée. Un mot de passe de signature est signalé quand un littéral entre guillemets sans `$` en est la valeur : seul, en valeur de repli (`?: "…"`, `|| "…"`, `.orElse("…")`, `getOrElse { "…" }`, `getProperty(clé, "…")`), dans une branche de `if/else`, de `when` ou du ternaire, ou concaténé (`+`) ; la chaîne vide seule ne l'est pas ; la preuve est masquée (`[REDACTED:storePassword]`). Le plancher de `targetSdk` est 35, l'exigence actuelle de Google Play. Le même `not_verified` (fichier et réglage) ne sort qu'une fois.
- **`android-webview`** lit Kotlin et Java avec des motifs simples, hors commentaires et chaînes, en temps linéaire dans la taille du fichier. Pour chaque pont JavaScript, il liste les méthodes `@JavascriptInterface` de la classe passée, quand elle se trouve dans le même fichier ou dans un fichier du même dossier ; sinon le constat indique que la classe n'a pas été résolue et un élément part dans `manual_review`. Le débogage compte comme protégé quand un bloc englobant, la même ligne ou un `if` sur la ligne précédente teste `BuildConfig.DEBUG` (sans `!`) ou `FLAG_DEBUGGABLE` (sans comparaison `== 0`). La vérification CSP lit le HTML de `src/<ensemble>/assets/` et de `res/raw/`, hors commentaires HTML, et signale un meta Content-Security-Policy avec `'unsafe-inline'`, `'unsafe-eval'` ou la source `*` dans `default-src`, `script-src`, `connect-src` ou `frame-src`.
- **`android-pipeline`** lit les workflows GitHub Actions. Un job publie quand il utilise `softprops/action-gh-release`, `actions/create-release`, `actions/upload-release-asset`, `ncipollo/release-action`, `r0adkll/upload-google-play`, `svenstaro/upload-release-action`, `marvinpinto/action-automatic-releases` ou `wzieba/Firebase-Distribution-Github-Action`, ou lance `gh release create|upload` ou `firebase appdistribution:distribute`. Un job qui publie et construit ou envoie une variante debug (`assemble*Debug`, `bundle*Debug`, `*-debug.apk`) est `release-with-debug` ; de même pour un job qui publie en téléchargeant l'artefact d'un job dont il dépend, qui a construit et envoyé une variante debug. Quand le job construit en debug mais que chaque étape qui publie nomme des fichiers littéraux qui ne sont pas de debug, le cas part dans `manual_review`. Une tâche debug lancée quand un secret ou une variable de signature (nom contenant `KEYSTORE`, `SIGN`, `STORE_PASS`, `KEY_PASS` ou `KEY_ALIAS`) est vide ou absent (`if: secrets.X == ''`, `!env.X`, ou un test `-z`/`-n` du shell), dans le job qui publie ou dans un job dont il dépend, est `debug-fallback` ; des conditions comme `!env.ACT` ne comptent pas. Dans les mêmes jobs, une ligne du shell `<build ou signature de release> || <tâche Gradle *Debug>` (`assemble*Release`, `bundle*Release`, `apksigner`, `jarsigner`) est aussi `debug-fallback`, sans condition de secret. Dans un workflow qui publie, un job qui appelle un workflow réutilisable, ou qui lance une tâche Gradle dont le nom vient d'une expression du workflow (`assemble${{ matrix.variant }}`), donne un `not_verified` partiel qui nomme le job. Sans aucun workflow, le connecteur est ignoré.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `android-manifest.debuggable` | 🔴 | `android:debuggable="true"` hors d'un ensemble de debug. |
| `android-manifest.cleartext` | 🟠 | HTTP en clair autorisé par le manifeste ou par la configuration réseau de base. |
| `android-manifest.exported-without-permission` | 🟠 | Composants exportés que n'importe quelle application installée peut déclencher. |
| `android-manifest.allow-backup` | 🟡 | `allowBackup` activé, explicitement ou par défaut avec `targetSdk` inférieur à 31. |
| `android-manifest.missing-network-security-config` | 🔵 | Pas de `networkSecurityConfig` explicite. |
| `android-manifest.dangerous-permission` | ⚪ | Permissions dangereuses (SMS, localisation, contacts, caméra, micro, journal d'appels, stockage, notifications). |
| `android-build.signing-password-in-git` | 🔴 | Mot de passe de signature écrit en littéral dans `build.gradle(.kts)`. |
| `android-build.no-minify` | 🟡 | Build type release sans minification. |
| `android-build.old-target-sdk` | 🟡 | `targetSdk` sous le plancher de Google Play (35). |
| `android-build.lint-abort-disabled` | 🔵 | `abortOnError` ou `checkReleaseBuilds` désactivé. |
| `android-webview.allow-file-access` | 🟠 | Accès aux fichiers de la WebView activé (trois variantes). |
| `android-webview.debugging-outside-debug` | 🟠 | Débogage de la WebView activé sans garde de debug. |
| `android-webview.javascript-bridge` | 🟡 | Pont JavaScript, avec les méthodes `@JavascriptInterface` qu'il expose. |
| `android-webview.file-scheme` | 🟡 | WebView chargeant des URL `file://`. |
| `android-webview.weak-csp` | 🟡 | HTML embarqué avec une Content-Security-Policy faible. |
| `android-pipeline.release-with-debug` | 🔴 | Workflow qui publie une Release construite avec une tâche debug. |
| `android-pipeline.debug-fallback` | 🔴 | Workflow qui construit en debug quand le secret de signature manque, au lieu d'échouer. |

Ces connecteurs possèdent les constats Android de Safe Anything (`mobile.android-debuggable`, `-allow-backup`, `-cleartext`, `-exported-provider`, `mobile.webview-js-bridge` et `-file-access`) : `patterns` les écarte dans les fichiers que ces connecteurs lisent, pour qu'un problème ne sorte qu'une fois.

#### `github` : paramètres du dépôt GitHub (API REST de GitHub)

Ne s'exécute que lorsque vous nommez le dépôt : `repoguard github check PROPRIÉTAIRE/DÉPÔT` ou `repoguard scan --github PROPRIÉTAIRE/DÉPÔT` (`github.repo` dans `.repoguard.yml` n'est la cible par défaut que de `github check` et `github content`). Il lit la protection classique de la branche par défaut avec ses rulesets effectifs, `security_and_analysis` (y compris les motifs hors fournisseurs et la vérification de validité), les alertes Dependabot, la permission par défaut du jeton des Actions, la politique d'approbation des pull requests de fork, les runners self-hosted, les rulesets des tags de release `v*`, Immutable Releases, les clés de déploiement, les webhooks du dépôt, l'obligation d'épingler les actions par SHA et les collaborateurs externes avec accès en écriture. Dans un rapport public, il vérifie aussi le code scanning sur la branche par défaut. Avec `--public`, il dresse aussi un inventaire avant publication et, quand GitHub indique encore que le dépôt est privé, cherche les issues, pull requests fermées, commentaires et anciennes exécutions d'Actions qui deviendraient publics avec lui. Dans un rapport public, quand il y a des exécutions Actions, des issues, des pull requests ou des commentaires, il rappelle aussi dans `manual_review` de lancer `repoguard github content` ; le rappel ne change pas le verdict.

- **Jeton :** `GH_TOKEN`, puis `GITHUB_TOKEN`, puis la sortie de `gh auth token` (le binaire `gh` s'exécute avec une limite de temps et sans shell). La plupart des contrôles (protection classique, alertes Dependabot, permissions des Actions et épinglage par SHA, approbation des forks, runners, Immutable Releases, `security_and_analysis`, configuration par défaut de code scanning et clés de déploiement) demandent `Administration: read` (jeton fine-grained), la portée `repo` (jeton classique) ou un admin. Les analyses code scanning demandent `Code scanning alerts: read`, les webhooks `Webhooks: read` (jeton classique : `repo`), et la liste des collaborateurs demande un accès en écriture au dépôt (jeton fine-grained : `Metadata: read` ; jeton classique : `repo` et `read:org`) ; sur le dépôt d'une organisation, l'utilisateur du jeton doit être membre de l'organisation. Les rulesets, les langages du dépôt, les issues, les pull requests et les exécutions d'Actions fonctionnent en lecture. Le jeton n'apparaît jamais dans un journal, une erreur ou un rapport.
- **Sans jeton ou sans permission :** chaque paramètre illisible devient un `not_verified` partiel qui nomme la permission manquante, jamais `ok`. Il pèse sur le verdict avec `production` et sur `can_publish` avec `--public` ; avec `standard`, seul un dépôt qui n'a pas pu être lu du tout met le verdict à `not_verified`.
- **Dépôt non fourni ou inexistant :** sans cible, le rapport se termine par `GitHub not validated: not provided` (dans la langue du rapport) et le verdict ne change pas. Un 404 ne veut dire « n'existe pas » que si le login du jeton (`GET /user`) est le propriétaire lui-même et que le jeton est classique avec la portée `repo` (en-tête `X-OAuth-Scopes`) : le rapport se termine par `GitHub not validated: repository does not exist` et le verdict ne change pas. Dans les autres cas (sans jeton, autre login, propriétaire organisation, jeton fine-grained ou jeton limité à `public_repo`), le jeton peut simplement ne pas voir le dépôt : le rapport se termine par `GitHub not validated: repository does not exist or the token cannot see it` et tout `github` est `not_verified`. `github check` sort avec au moins `2` dès que rien n'a été validé.
- **Limites d'offre et de visibilité :** une fonctionnalité que GitHub ne propose pas à ce dépôt privé (la réponse « Upgrade to GitHub Pro », Private Vulnerability Reporting et l'approbation des forks, qui n'existent que sur les dépôts publics, ou `security_and_analysis` absent pour un admin) est signalée avec la fonctionnalité et la limite, jamais comme permission manquante : avec `--public` c'est un `not_verified` partiel, donc `can_publish` ne vaut jamais `yes` sans ce contrôle ; dans un rapport privé, elle va dans `manual_review`. Les autres refus gardent le message de GitHub (une ligne, 200 caractères au plus) et l'endpoint dans le motif du `not_verified` ; pour les clés de déploiement, les webhooks et les collaborateurs, le message de GitHub n'est pas repris. Un refus qui mentionne SAML ou SSO reçoit un message fixe demandant d'autoriser le jeton pour l'organisation.
- **Décomptes :** les listes paginées par curseur (comme les issues) sont lues page par page ; au-delà du plafond de 10 pages, le décompte s'affiche `≥N`.
- **Visibilité :** sans `--public`/`--private` et sans `visibility:` dans `.repoguard.yml`, la visibilité indiquée par GitHub est utilisée.
- **Offre gratuite :** sur un dépôt privé d'un compte gratuit, la protection de branche et les rulesets ne sont pas appliqués ; c'est signalé une fois par `github.plan-without-protection` au lieu des règles de branche.
- **Code scanning (rapports publics seulement) :** la configuration par défaut activée suffit, de même qu'une analyse sans erreur, de n'importe quel outil, sur la branche par défaut au cours des 90 derniers jours. Le constat exige que la configuration par défaut soit lue comme non activée, qu'aucune analyse de ce genre n'existe et qu'un langage analysé par CodeQL soit présent. Sur un dépôt privé vérifié avec `--public` sans Code Security, c'est une limite, pas un constat.
- **Clés de déploiement, webhooks, SHA, collaborateurs :** un webhook est signalé quand il n'est pas inactif et utilise `http://`, ne vérifie pas TLS ou n'a pas de secret. Le rapport donne l'identifiant de la clé ou du webhook, ou le nombre de collaborateurs, jamais l'URL, le titre de la clé ou un login. L'épinglage par SHA n'est pas signalé quand Actions est désactivé ou n'autorise que les actions du propriétaire. Sur un dépôt personnel, tout collaborateur autre que le propriétaire compte ; les invitations en attente ne sont pas comptées. Les webhooks et les secrets de l'organisation ne sont pas lus.
- **Votre e-mail de commit :** tout rapport public qui lit GitHub demande dans `manual_review` d'activer « Keep my email addresses private », que repo-guard ne peut pas lire. Ce rappel ne change pas le verdict.
- **Waivers :** `target: github` couvre ces constats, et un waiver avec `id: github` et `target: github` couvre ses `not_verified`.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `github.self-hosted-runner` | 🔴 🌐 | Runners auto-hébergés enregistrés sur un dépôt public. |
| `github.unprotected-branch` | 🟠 | Branche par défaut sans protection. |
| `github.force-push-allowed` | 🟠 | Force push autorisé sur la branche protégée. |
| `github.secret-scanning-disabled` | 🟠 | Secret scanning désactivé. |
| `github.push-protection-disabled` | 🟠 | Push protection désactivée : les pushs contenant des secrets connus ne sont pas bloqués. |
| `github.history-outside-git` | 🟠 🌐 | Issues, PR, commentaires et journaux d'Actions qui deviendraient publics avec le dépôt. |
| `github.branch-deletion-allowed` | 🟡 | La branche protégée peut être supprimée. |
| `github.missing-status-checks` | 🟡 | Aucun status check obligatoire avant la fusion. |
| `github.dependabot-disabled` | 🟡 | Alertes et mises à jour de sécurité de Dependabot désactivées. |
| `github.actions-token-write` | 🟡 | `GITHUB_TOKEN` avec accès en écriture par défaut. |
| `github.fork-pr-without-approval` | 🟡 🌐 | Workflows de PR de forks exécutés sans approbation. |
| `github.pvr-disabled` | 🟡 🌐 | Private Vulnerability Reporting désactivé. |
| `github.unprotected-release-tags` | 🟡 🌐 | Tags de release qui peuvent être déplacés vers un autre code. |
| `github.plan-without-protection` | 🟡 | Un dépôt privé sur un plan gratuit, où la protection des branches n'est pas appliquée. |
| `github.code-scanning-disabled` | 🟡 🌐 | Aucun code scanning actif sur la branche par défaut. |
| `github.deploy-key-write` | 🟡 | Une clé de déploiement avec accès en écriture. |
| `github.insecure-webhook` | 🟡 | Un webhook en `http://`, sans vérification TLS ou sans secret. |
| `github.secret-scanning-without-extras` | 🔵 🌐 | Secret scanning sans motifs personnalisés ni vérification de validité. |
| `github.mutable-releases` | 🔵 🌐 | Releases dont les binaires peuvent être remplacés après publication. |
| `github.sha-pinning-not-required` | 🔵 | Les actions n'ont pas à être épinglées à un SHA de commit. |
| `github.human-review` | ⚪ | Revue humaine non exigée avant la fusion. |
| `github.outside-collaborators` | ⚪ | Combien de collaborateurs externes peuvent écrire. |
| `github.inventory.*` | ⚪ 🌐 | Inventaire avant publication : `actions-runs`, `issues`, `pull-requests`, `comments`, `wiki` et `pages` (seulement ce qui existe). |

#### `github-content` : ce qui est publié hors de Git

S'exécute avec `repoguard github content PROPRIÉTAIRE/DÉPÔT` (`github.repo` dans `.repoguard.yml` est la cible par défaut). Télécharge dans un dossier temporaire ce que le dépôt publie hors de Git, y cherche des secrets avec Gitleaks et les termes de la liste privée, puis supprime le dossier. Un résultat indique le type d'élément, son lien, le type de secret et le nombre de lignes, jamais la valeur, le terme ni le texte.

- **Ce qu'elle lit :** les issues et pull requests (titre et texte), leurs commentaires, les commentaires de revue, les revues et les commentaires de commit, les Releases (nom, texte, tag, noms et libellés des fichiers, et le contenu des fichiers texte) et les journaux des jobs des exécutions Actions les plus récentes.
- **Ce qu'elle ne lit pas :** les Discussions, le wiki, Projects, les artefacts de workflow, les résumés et annotations de job, l'historique de modifications, les éléments supprimés, les labels, les milestones, les titres d'exécution, les noms de jobs, les noms de branches, l'intérieur des fichiers compressés et les images. Les fichiers de Release compressés et binaires sont comptés dans un élément `manual_review` qui en cite jusqu'à 20 (nom ou id, et taille) ; comme ils n'ont pas été lus, le résumé de sécurité est alors au mieux `safe_with_remarks`, et cela seul laisse le code de sortie à `0`.
- **Jeton :** les mêmes sources que `github check`, envoyé seulement à `api.github.com` ; le téléchargement d'un journal est redirigé vers un hôte de journaux de GitHub, sans le jeton. Un jeton fine-grained a besoin de `Metadata: read`, `Issues: read`, `Pull requests: read`, `Contents: read` et `Actions: read` ; un jeton classique n'a besoin d'aucune portée pour un dépôt public et de `repo` pour un dépôt privé. Les Releases en brouillon ne sont visibles qu'avec un jeton qui peut écrire dans le dépôt. Sans jeton, GitHub permet 60 requêtes par heure et aucun journal.
- **Requêtes et temps :** une pour le dépôt, une pour 100 éléments de chaque liste, une par pull request (revues), une par exécution Actions (jobs), une par job (journal) et une par fichier de Release. Les téléchargements s'arrêtent au bout de 8 minutes et toute la vérification au bout de 10.
- **Limites :** jusqu'à 100 pages par liste, `--runs` exécutions (50 par défaut), `public_releases` Releases (20 par défaut, 100 au plus), 100 Mo par journal ou fichier de Release et 1 Gio par lancement. Ce qui n'a pas été lu est `not_verified`, jamais `ok`, et pèse dans tous les profils. Ce qu'une limite a laissé de côté est compté par type dans un élément (`actions-run` pour les exécutions non examinées, `actions-log` pour les journaux), et une liste coupée au plafond de pages a son propre élément. Un waiver avec `id: github-content` et `scope: repository` n'accepte que ces deux-là. Il n'accepte pas ce que le temps, la limite de requêtes de l'API ou une erreur ont laissé de côté, une liste qui n'a pas pu être lue ou a été refusée, un texte qui n'a pas pu être fouillé, ni l'absence de Gitleaks ou de la liste privée. Ainsi, un dépôt qui a plus d'exécutions que `--runs` sort avec `2` tant que vous n'augmentez pas le nombre ou n'accordez pas le waiver.
- **Recherche par lots :** Gitleaks parcourt le texte téléchargé par lots. Un lot qui échoue (par exemple, avec trop de résultats) est signalé comme éléments où les secrets n'ont pas été cherchés, et les autres lots comptent toujours. La recherche des termes privés passe avant Gitleaks, pendant 3 minutes au plus et au plus la moitié du temps restant ; ce que l'une ou l'autre recherche n'a pas atteint à temps est `not_verified`.
- **Outil ou liste manquant :** sans Gitleaks, la recherche de secrets est `not_verified`. Sans la liste privée, un dépôt public est `not_verified` du côté de la publication, et un dépôt privé reçoit un élément dans `manual_review`.
- **Waivers :** `file:` prend l'emplacement affiché dans le résultat, comme `issues/12#issuecomment-34`, et ne couvre que cet élément.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `github-content.secret` | 🔴 | Un secret dans une issue, une pull request, un commentaire, une revue, une Release ou un journal d'Actions. |
| `github-content.private-term` | 🟠 | Un terme de la liste privée dans ce contenu. |

#### `android-artifact` : APK et AAB publiés (sans outil externe ; `apksigner` facultatif)

Lit ce que les utilisateurs installent vraiment, pas le code : l'APK ou l'AAB publié. Il s'exécute avec `repoguard artifact check FICHIER.apk|FICHIER.aab` (plusieurs fichiers à la fois) et avec `scan --github PROPRIÉTAIRE/DÉPÔT` ou `artifact check --github PROPRIÉTAIRE/DÉPÔT` sur un projet Android, qui lisent les assets APK et AAB de la dernière Release GitHub. Un `scan` hors ligne ordinaire ne cherche jamais d'artefacts, et jamais dans `build/` : il y est `skipped` (`poc`, `standard`) ou `not_verified` (`production`) avec « aucun artefact évalué ».

- **Ce qu'il lit :** le manifeste binaire (APK) ou le manifeste protobuf (AAB), l'APK Signing Block (schémas v2 et v3), les fichiers de la signature v1 sous `META-INF/` et le certificat de signature. Toute la lecture se fait dans repo-guard, avec des plafonds de taille, d'entrées, de profondeur et de taux de compression ; un artefact illisible est un `not_verified` partiel, jamais `ok`.
- **Signature :** le certificat est lu et comparé au certificat de débogage Android (`CN=Android Debug`). La signature elle-même est vérifiée avec `apksigner verify` quand les build-tools du SDK Android sont installés (`PATH`, `ANDROID_HOME` ou `ANDROID_SDK_ROOT` ; sous Windows il lance `java -jar lib/apksigner.jar`, donc il faut aussi Java). Sans eux, et toujours pour un AAB, le rapport indique « certificat lu, signature non vérifiée cryptographiquement » comme `not_verified` partiel. `doctor` indique si `apksigner` a été trouvé ; repo-guard ne le télécharge jamais.
- **Releases GitHub :** les assets sont téléchargés dans un dossier temporaire supprimé à la fin, jusqu'à 300 Mio par asset et 1 Gio par exécution, et le jeton n'est envoyé qu'à `api.github.com` (la redirection du téléchargement ne va qu'aux hôtes de téléchargement de GitHub, sans le jeton). En analyse publique, il lit aussi les Releases les plus récentes (`public_releases` dans `.repoguard.yml`, 20 par défaut, 100 au plus) pour `insecure-old-release`.
- **Décalage :** `outdated` compare `versionCode` et `versionName` de l'artefact aux littéraux du `defaultConfig` du module de l'app. Quand l'un des deux côtés est inconnu, il le dit dans la couverture au lieu de deviner.

| Règle | Gravité | Objectif |
|---|:---:|---|
| `android-artifact.debug-certificate` | 🔴 | Un artefact publié signé avec le certificat de débogage. |
| `android-artifact.debuggable` | 🔴 | Un artefact publié qui est débogable. |
| `android-artifact.missing-v2-v3-signature` | 🟠 | Un APK signé uniquement avec le schéma v1. |
| `android-artifact.insecure-old-release` | 🟠 🌐 | Anciennes releases publiques encore peu sûres et toujours téléchargeables. |
| `android-artifact.allow-backup` | 🟡 | Un APK ou AAB publié avec `allowBackup`. |
| `android-artifact.outdated` | 🔵 | Un artefact publié qui diffère du code actuel. |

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
- **Conception :** la justification, les principes et les choix sont dans [docs/design.md](docs/design.md) (en anglais)

---

## 📦 Téléchargement et premiers pas

### Installer depuis une Release

Chaque [Release GitHub](https://github.com/dellanio/repo-guard/releases) fournit un binaire précompilé pour Windows x64 (`.zip`), Linux x64 et Linux ARM64 (`.tar.gz`), ainsi que `SHA256SUMS`, un SBOM CycloneDX (`.cdx.json`) et une attestation de provenance du build. L'archive contient un dossier avec le binaire `repoguard` (`repoguard.exe` sous Windows), `LICENSE` et `NOTICE`.

Windows x64 (PowerShell) : téléchargez, vérifiez le SHA-256 avec `SHA256SUMS` et décompressez.

```powershell
# La dernière version ; adaptez la cible à votre plateforme.
$v = (Invoke-RestMethod "https://api.github.com/repos/dellanio/repo-guard/releases/latest").tag_name.TrimStart("v")
$t = "x86_64-pc-windows-msvc"
$base = "https://github.com/dellanio/repo-guard/releases/download/v$v"
Invoke-WebRequest "$base/repoguard-$v-$t.zip" -OutFile "repoguard-$v-$t.zip"
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
# Compare avec la ligne correspondante de SHA256SUMS
$expected = ((Select-String -Path SHA256SUMS -Pattern "repoguard-$v-$t.zip").Line -split "\s+")[0]
$actual = (Get-FileHash "repoguard-$v-$t.zip" -Algorithm SHA256).Hash
if ($expected -ne $actual) { throw "le SHA-256 ne correspond pas" }
Expand-Archive "repoguard-$v-$t.zip" -DestinationPath .
.\repoguard-$v-$t\repoguard.exe --version
```

Linux x64 ou ARM64 (bash) : téléchargez, vérifiez et installez.

```bash
# La dernière version ; adaptez la cible à votre plateforme.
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

Les URL pointent vers la Release de la version indiquée dans `$v` / `v`, et le nom des fichiers contient cette version. Les commandes ci-dessus prennent la dernière Release ; pour en installer une autre, mettez son numéro dans `$v` / `v`, par exemple `1.1.0` (voir la [page des Releases](https://github.com/dellanio/repo-guard/releases)).

Vérifiez où et comment le fichier a été construit, avec le [GitHub CLI](https://cli.github.com/) (le nom du fichier doit être celui que vous avez téléchargé) :

```bash
gh attestation verify "repoguard-$v-$t.tar.gz" --repo dellanio/repo-guard
```

Placez ensuite le binaire `repoguard` dans votre `PATH` et lancez `repoguard --version`.

### Compiler depuis les sources

Pour compiler, il faut Rust stable 1.95 ou plus récent.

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

Certains connecteurs ont besoin d'outils externes. Aujourd'hui ce sont Gitleaks (`secrets`), Opengrep (`sast`, et la partie code de `secure-defaults`), Safe Anything (`patterns`), zizmor et actionlint (`actions`), et OSV-Scanner (`dependencies`, un binaire unique d'environ 59 Mo). Installez ce qui manque pour votre plateforme (`doctor --install` télécharge les six) :

```powershell
repoguard doctor --install
```

`doctor --install` ne télécharge que les outils manquants, en HTTPS, vérifie le SHA-256 du manifeste intégré avant d'ouvrir le paquet, et n'installe rien si le hash ne correspond pas. Il ne demande aucun droit d'administrateur. Opengrep est le plus lourd : environ 160 Mo à télécharger sous Linux, et environ 200 Mo une fois décompressé sous Windows (à partir d'un zip de 44 Mo). Il récupère aussi les bases de vulnérabilités OSV qui manquent (voir ci-dessous).

| Paramètre | Valeur |
|---|---|
| Dossier des outils sous Windows | `%LOCALAPPDATA%\repoguard\tools` |
| Dossier des outils sous Linux | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | Change le dossier des outils. Chemins absolus uniquement : un chemin relatif serait résolu par rapport au dossier courant, qui peut être le dépôt analysé. |
| Outil trouvé dans le `PATH` | Ignoré. Seule la copie du manifeste compte ; toute autre version est considérée comme manquante. |

Si un outil manque, `scan` avertit sur stderr et continue. Les connecteurs concernés ressortent comme `not_verified`, jamais `ok` :

```
Missing 1 tool: gitleaks (secrets)
→ run: repoguard doctor --install
```

### Base de vulnérabilités

`dependencies` lit une copie locale de la base OSV : un zip par écosystème (npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io et NuGet), environ 312 Mo au total. `doctor --install` récupère les zips qui manquent et `repoguard doctor --update-db` les actualise tous. `doctor` affiche l'âge de la base. `scan` avertit quand elle a plus de 7 jours, et avec `--profile production` le connecteur passe en `not_verified` quand elle a plus de 30 jours.

| Paramètre | Valeur |
|---|---|
| Dossier de la base sous Windows | `%LOCALAPPDATA%\repoguard\osv-db` |
| Dossier de la base sous Linux | `~/.local/share/repoguard/osv-db` |
| `REPOGUARD_OSV_DB_DIR` | Change le dossier de la base. Chemins absolus uniquement, pour la même raison que `REPOGUARD_TOOLS_DIR`. |

Un écosystème que le dépôt utilise et qui n'a pas de base ressort comme `not_verified`, avec `repoguard doctor --update-db` comme correction, jamais comme `ok`.

Avant de lancer les connecteurs, `scan` avertit sur stderr quand le dépôt a un lockfile d'un écosystème sans base. Il ne télécharge jamais rien.

---

## ⌨️ Commandes principales

```powershell
# Analyser le dossier courant et afficher un rapport texte
repoguard scan

# L'évaluer comme un dépôt qui est (ou va devenir) public
repoguard scan --public

# JSON pour les outils, Markdown pour le résumé d'une étape de CI
repoguard scan --format json --out report.json
repoguard scan --format markdown

# Profil plus strict, qui fait échouer le build dès les constats de gravité moyenne
repoguard scan --profile production --fail-on medium

# Afficher les stacks détectées et les connecteurs qui s'exécuteraient
repoguard detect

# Expliquer une règle : pourquoi elle compte, comment la corriger, comment vérifier, sources
repoguard explain secrets.secret-in-history

# Vérifier les paramètres du dépôt sur GitHub (nécessite GH_TOKEN, GITHUB_TOKEN ou gh auth login)
repoguard github check PROPRIÉTAIRE/DÉPÔT
repoguard github check PROPRIÉTAIRE/DÉPÔT --public

# Chercher des secrets et des termes privés dans les issues, pull requests, commentaires, revues, Releases et journaux d'Actions
repoguard github content PROPRIÉTAIRE/DÉPÔT
repoguard github content PROPRIÉTAIRE/DÉPÔT --runs 200

# Analyser et valider GitHub dans le même rapport (seul moyen de mettre scan en ligne)
repoguard scan --public --github PROPRIÉTAIRE/DÉPÔT

# Vérifier les artefacts Android publiés, locaux ou de la dernière Release GitHub
repoguard artifact check app-release.apk app-release.aab
repoguard artifact check --github PROPRIÉTAIRE/DÉPÔT --public

# Créer un .repoguard.yml avec le profil, la visibilité et le dépôt GitHub
repoguard init --profile standard --private

# Enregistrer une exception limitée dans le temps (90 jours au maximum)
repoguard waiver add --rule hygiene.missing-security-md --repository-scope --reason "Internal tool" --author "your-name" --expires-on 2027-03-01

# Exception pour une dépendance vulnérable (package et vulnerability sont obligatoires)
repoguard waiver add --rule dependencies.cve --file package-lock.json --package example-package --vulnerability GHSA-xxxx-xxxx-xxxx --reason "No fixed version yet" --author "your-name" --expires-on 2027-03-01
# Exception pour un hôte d'origine de dépendance (--host est obligatoire)
repoguard waiver add --rule supply-chain.unknown-source --file package-lock.json --host npm.example.com --reason "Miroir de l'entreprise" --author "votre-nom" --expires-on 2027-03-01

# Afficher les outils installés et manquants, la liste de refus, ainsi que le profil et la visibilité effectifs
repoguard doctor

# Dit ce qu'un scan laisserait sans vérification, sans le lancer ni utiliser le réseau
repoguard doctor --check

# Télécharge ou actualise la base de vulnérabilités OSV (8 écosystèmes, environ 312 Mo)
repoguard doctor --update-db
```

### Options de `scan`

| Option | Description |
|---|---|
| `[PATH]` | Dépôt à analyser (par défaut : `.`) |
| `--public` · `--private` | Visibilité sur laquelle fonder l'évaluation. Les règles réservées aux dépôts publics (🌐) s'exécutent avec `--public`. |
| `--profile <poc\|standard\|production>` | Profil de politique (par défaut : `standard`, ou celui du `.repoguard.yml`) |
| `--format <text\|json\|markdown>` | Format du rapport (par défaut : `text`) |
| `--out <file>` | Écrit le rapport complet dans un fichier et n'affiche que le résumé |
| `--fail-on <critical\|high\|medium\|low\|never>` | Ne change que le seuil du code de sortie |
| `--github <OWNER/REPO>` | Valide aussi les paramètres du dépôt sur GitHub (voir le connecteur `github` plus haut). Sans elle, `scan` reste hors ligne |
| `--lang <en\|pt-BR\|es\|fr\|zh-CN>` | Langue du rapport et des messages (option globale, valable sur toute commande ; `en` par défaut). Voir [Langue du rapport](#langue-du-rapport) |

### Options de `doctor --check`

`repoguard doctor [PATH] --check` indique, pour chaque connecteur, s'il tournerait, ne tournerait pas (et pourquoi) ou ne s'applique pas, avec les mêmes règles que `scan`. Il vérifie les outils et leur droit d'exécution, la base OSV de chaque écosystème utilisé par le dépôt, la denylist et le dossier temporaire. Il ne lance aucun connecteur et n'utilise pas le réseau. Il accepte `--profile`, `--public` · `--private` et `--format <text|json>`. Il sort avec `0` si la couverture serait complète, `2` si elle serait partielle et `3` en cas d'erreur de configuration. Ce qui dépend du contenu des fichiers (illisibles ou trop grands, outil en échec) n'apparaît que dans `scan`. Sans `--check`, `doctor` fonctionne comme avant.

### Options de `github check`

`repoguard github check [OWNER/REPO]` accepte `--path <dossier>` (d'où `.repoguard.yml` est lu, par défaut `.`), `--public` · `--private`, `--profile`, `--format`, `--out` et `--fail-on`, comme `scan`. Son rapport a le même format, avec une couverture locale vide (`"history": "not_scanned"`).

### Options de `github content`

`repoguard github content [OWNER/REPO]` accepte les options de `github check`, plus `--runs <N>` : de combien des exécutions Actions les plus récentes les journaux sont lus (50 par défaut, de 0 à 1000).

### Options de `artifact check`

`repoguard artifact check [FICHIER...]` prend des fichiers APK et AAB et `--github <PROPRIÉTAIRE/DÉPÔT>` (au moins l'un des deux), plus `--path <dossier>` (d'où sont lus `.repoguard.yml` et le code utilisé par `outdated`, `.` par défaut), `--public` · `--private`, `--profile`, `--format`, `--out` et `--fail-on`, comme `scan`. Son rapport a le même format, avec seulement `android-artifact` et la couverture locale vide (`"history": "artifact_only"`). Quand un artefact n'a pas pu être lu ou n'a été vérifié qu'en partie (par exemple sans `apksigner`), le résumé de sécurité est `not_verified`, jamais `safe`, et le code de sortie est au moins `2` (`0` avec `--fail-on never`).

### Profils

| Profil | Bloque à partir de | Connecteurs obligatoires |
|---|---|---|
| `poc` | 🔴 Critique | `secrets` et `forbidden-files` |
| `standard` *(par défaut)* | 🟠 Haute | tous les connecteurs qui s'appliquent aux stacks détectées |
| `production` | 🟡 Moyenne | tous les connecteurs |

### Codes de sortie

| Code | Signification |
|:---:|---|
| `0` | `safe` (sûr) ou `safe_with_remarks` (sûr avec réserves) |
| `1` | `unsafe` (non sûr), `can_publish = no`, ou une erreur administrative |
| `2` | `not_verified` (non vérifié), sans motif pour `1` |
| `3` | Erreur d'usage ou erreur interne de repo-guard |

`1` l'emporte sur `2`. Une vérification désactivée avec `disabled:` ou des fichiers masqués avec `ignored:` donnent aussi `2`, sauf si un waiver les couvre.

### Formats de rapport

`text` est pour les humains, `markdown` convient à une pull request ou au résumé d'une étape de CI, et `json` est destiné aux outils. Le JSON porte `"schema_version": 3` : `manual_review` (éléments à vérifier à la main) est une liste d'objets avec `validator`, `what`, `reason`, `file` et `line`, et `missing_tools` liste les outils manquants avec `tool`, `version` et `connectors`. Il porte aussi `"language"` et des champs `code` stables (voir [Langue du rapport](#langue-du-rapport)). `coverage_status` (`complete` ou `partial`) indique si une vérification obligatoire du profil (ou, en public, une dont dépend `can_publish`) n'a pas été faite ; `coverage_gaps` liste chaque lacune avec `validator`, `code`, `required`, `how_to_resolve` et `accepted` (par un waiver) ; `missing_databases` liste les écosystèmes sans base OSV ; chaque validateur a `partial` (il a tourné mais a laissé quelque chose sans vérification) et `findings_omitted` (constats retirés de la liste).

Tous les champs, les tableaux `outcome` et `exit_code` et le JSON d’erreur sont dans [docs/json-schema.md](docs/json-schema.md) (en anglais). Un agent décide avec `outcome`.

### Langue du rapport

Le rapport, les textes des règles et les messages de la CLI sortent en **anglais** par défaut. Vous pouvez demander le portugais brésilien (`pt-BR`), l'espagnol (`es`), le français (`fr`) ou le chinois simplifié (`zh-CN`). La première option qui existe l'emporte :

1. `--lang <code>`, option globale qui fonctionne sur n'importe quelle commande ;
2. la variable d'environnement `REPOGUARD_LANG` (vide, elle compte comme non définie) ;
3. `language:` dans le `.repoguard.yml` du dépôt ;
4. `en`.

```bash
repoguard scan . --lang es                 # 1. option, sur n'importe quelle commande
REPOGUARD_LANG=fr repoguard scan .         # 2. variable d'environnement
repoguard scan .                           # 3. "language: pt-BR" dans ./.repoguard.yml
```

```yaml
# .repoguard.yml
profile: standard
visibility: public
language: pt-BR   # en (par défaut), pt-BR, es, fr ou zh-CN
```

Les codes ignorent la casse et acceptent `_` à la place de `-` (`pt_br` fonctionne). Une valeur inconnue, dans l'option, la variable ou le fichier, est une erreur d'utilisation : code de sortie 3, avec la liste des codes acceptés. repo-guard ne regarde pas la langue du système d'exploitation. `doctor` et `explain` lisent aussi `language:` dans le `.repoguard.yml` du dépôt, le même fichier que `scan`.

La langue ne change que le texte écrit pour les humains. Les clés du JSON, les ids de règle, les valeurs d'énumération, le verdict, l'`id` des constats et les codes de sortie sont identiques dans toutes les langues. Le JSON ajoute `"language"` juste après `"schema_version"`, et chaque élément à texte dynamique porte un `code` stable (`not_verified[].code`, `manual_review[].code`, `coverage.excluded[].code`, `validators[].reason_code`, `findings[].evidence_code`, et `remarks`, une liste de `{code, text}`), si bien que les outils n'ont jamais à comparer des mots traduits :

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

`--help` reste en anglais, tout comme `how_to_verify` (c'est une commande à exécuter). Les traductions ont été faites avec l'aide d'une IA et acceptent des corrections par pull request : modifiez `src/i18n/<code>.yml` ou `src/conectores/<id>/texts.<code>.yml` (voir [Translating](docs/connectors.md#translating), en anglais). Un texte absent dans une langue sort en anglais.

---

## 🔒 Modèle de sécurité et de confidentialité

- **Lecture seule :** repo-guard n'exécute jamais de code, de scripts, de hooks ni de fichiers de build du dépôt analysé, et n'appelle jamais le binaire `git` (seul Safe Anything l'appelle, et Opengrep peut l'appeler, tous deux confinés à la copie ; voir les Limitations).
- **Analyse hors ligne :** `scan` n'établit aucune connexion réseau. `doctor` est la seule commande qui utilise le réseau (`--install` et `--update-db`), et elle ne récupère que les URL du manifeste intégré et les zips de la base OSV sur `osv-vulnerabilities.storage.googleapis.com`.
- **Téléchargements vérifiés :** HTTPS uniquement, plafond de 200 MiB pour les outils, SHA-256 vérifié avant l'extraction, et installation atomique. Les zips de la base OSV n'ont pas de somme de contrôle publiée (voir Limitations).
- **Outils isolés :** les outils externes s'exécutent avec un environnement vidé, une limite de temps de 100 secondes, des sorties plafonnées à 64 MiB et un dossier de travail situé hors du dépôt analysé.
- **Secrets masqués :** le résultat de Gitleaks que lit repo-guard ne contient jamais les valeurs des secrets. Aucun format de rapport n'affiche de chemins absolus.
- **Aucune télémétrie :** rien n'est envoyé nulle part. La liste de refus privée reste sur votre machine (`%LOCALAPPDATA%\repoguard\owner-denylist.yml` sous Windows, `~/.config/repoguard/owner-denylist.yml` sous Linux, ou `REPOGUARD_DENYLIST`).

---

## 🛠️ Compilation et tests

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Les tests qui exécutent les vrais outils (Gitleaks, Opengrep, Safe Anything, zizmor, actionlint et OSV-Scanner) ne s'exécutent qu'avec `REPOGUARD_TEST_TOOLS=1`, après `repoguard doctor --install` (qui récupère aussi la base OSV). La CI exécute les mêmes étapes sous Windows et Linux, puis analyse ce dépôt avec repo-guard lui-même et publie le rapport dans le résumé de l'exécution. Voir [CONTRIBUTING](CONTRIBUTING.md). Les changements de chaque version figurent dans le [CHANGELOG](CHANGELOG.md) (en anglais).

---

## ⚠️ Limitations

- Tous les connecteurs s'exécutent aujourd'hui. `github` ne s'exécute qu'avec `github check` ou `scan --github`, `github-content` qu'avec `github content`, et `android-artifact` qu'avec `artifact check` ou `scan --github`.
- Les connecteurs de code source Android sont heuristiques. `android-webview` ne voit pas une garde écrite comme retour anticipé (`if (!BuildConfig.DEBUG) return`) ou comme le `else` d'un test nié, et les signale donc comme non protégés ; il ne trouve la classe du pont que dans le même fichier ou dossier ; un HTML sans aucune CSP n'est pas un constat. `android-build` ne suit pas les valeurs à travers des variables, des blocs `ext` ou des convention plugins (elles sortent en `not_verified`), ne voit pas un réglage sur une ligne comme `android.buildTypes.release.minifyEnabled = false` et ne lit pas `gradle.properties`. `android-manifest` lit les manifestes source, pas le manifeste fusionné : les manifestes de bibliothèques fusionnés au build ne sont pas vus, et un manifeste `release` qui remplace un attribut de `main` avec `tools:replace` n'efface pas le constat sur `main`. Un receiver exempté parce qu'il n'écoute que des broadcasts du système reçoit quand même des `Intent` explicites d'autres applications : son `onReceive` doit vérifier l'action ; le connecteur ne lit pas le code pour le confirmer. `android-pipeline` ne lit que GitHub Actions et ne suit ni les workflows réutilisables ni les scripts.
- Dans le code de l'application, `secure-defaults` ne voit que la configuration TLS écrite dans le code lui-même. Une valeur lue à l'exécution du programme (une variable d'environnement, un fichier de configuration) n'est pas vérifiée. Cela inclut une liste de groupes d'échange de clés lue depuis une variable d'environnement.
- `secure-defaults` ne suit pas un `include` relatif vers un fichier qui n'est pas lui-même un candidat (par exemple `include snippets/tls.inc;` dans nginx). Un `include` vers un fichier situé hors du dépôt n'est pas suivi non plus : il est listé sous `coverage.excluded` (hors couverture) et ne change pas le verdict.
- `secrets` analyse une copie temporaire aplatie du périmètre, donc les exclusions de dossiers par défaut de Gitleaks (comme `node_modules/` et `vendor/`) ne s'appliquent pas. Cela ne peut qu'ajouter des constats. Gitleaks ignore aussi des fichiers d'après leur nom et leurs premiers octets (`package-lock.json`, `*.svg`, `*.pdf`, `gradlew`, `*.gz` et d'autres) : le texte lui est remis sous un nom neutre ou après une première ligne neutre, il est donc analysé ; pour un PDF ou un fichier compressé, il s'agit des octets bruts, pas de ce qui est compressé à l'intérieur. Ce contenu, et le texte en UTF-32, figure aussi dans la couverture comme peut-être non analysé. Deux choses ne le sont pas et figurent dans la couverture : `go.sum`, `go.work.sum` et `verification-metadata.xml`, dont les sommes de contrôle sont signalées par Gitleaks comme des secrets, et le contenu binaire (un octet NUL dans ses 8 premiers Kio), que Gitleaks peut ne pas analyser. Les fichiers de plus de 5 000 000 d'octets sont ignorés et listés dans la couverture avec le motif. Un contenu de plus de 100 000 octets est remis à Gitleaks en parties qui se chevauchent sur 16 Kio, pour qu'un secret ne se perde pas entre ses blocs de lecture ; un contenu binaire (un octet NUL dans ses 8 premiers Kio) reste entier, et un secret situé entre deux de ses blocs peut échapper. De même un secret de plus de 16 Kio (encodé ou non) à cheval sur deux parties ; une clé privée reste entière quand elle commence au plus 64 Kio avant la coupure et tient dans une partie. Quand une coupure tombe au milieu d'une ligne, le contenu entier est aussi remis une fois : le découpage ne fait donc rien perdre de ce que Gitleaks trouve dans le contenu non découpé.
- Un contenu construit pour que Gitleaks utilise plus de 3 Go de mémoire est signalé comme non fouillé.
- Les stacks détectées sans connecteur propre donnent une évaluation partielle.
- `github` ne parle qu'à `api.github.com` (GitHub Enterprise Server n'est pas pris en charge) et ne suit pas les redirections : un dépôt renommé a besoin de son nouveau nom. Un 404 des endpoints des alertes Dependabot et d'Immutable Releases ne compte comme « désactivé » que si le jeton est admin du dépôt ; sinon c'est `not_verified` ou un élément de `manual_review`. Les runners partagés par une organisation n'apparaissent pas dans l'endpoint du dépôt et vont dans `manual_review`. Les listes sont lues jusqu'à 10 pages et 20 rulesets de tags. Les webhooks et les secrets de l'organisation ne sont pas lus. L'analyse des fichiers de workflow par CodeQL ne compte pas comme un langage. Sans la configuration par défaut, un dépôt sans pushes a besoin d'une analyse planifiée pour rester dans les 90 jours, et un dépôt archivé ne fait pas exception. Les invitations en attente ne comptent pas comme collaborateurs et, pour le code scanning, l'analyse de n'importe quel outil compte, quoi qu'elle couvre. `github check` n'analyse pas le contenu des issues, des commentaires ni des journaux d'Actions : c'est le rôle de `github content`.
- `github content` ne lit pas les Discussions, le wiki, Projects, les artefacts de workflow, les résumés et annotations de job, l'historique de modifications, les éléments supprimés, les labels, les milestones, les titres d'exécution, les noms de jobs, les noms de branches, l'intérieur des fichiers compressés ni les images, et sans jeton se limite à 60 requêtes par heure et ne lit aucun journal. Le texte est remis à Gitleaks en parties, coupées comme pour `secrets` : un secret de plus de 16 Kio (encodé ou non) situé entre deux parties peut être manqué ; une clé privée reste entière lorsqu'elle commence au plus 64 Kio avant la coupure et tient dans une partie. Quand une coupure tombe au milieu d'une ligne, le contenu entier est aussi remis une fois, si bien que le découpage ne perd pas ce que Gitleaks trouve dans le contenu non découpé ; seulement pour un contenu d'au plus 5 000 000 octets, car Gitleaks ignore les fichiers plus grands. Un texte rempli de secrets peut épuiser le temps de recherche ; le reste est alors signalé comme non cherché. Un secret ou un terme privé collé à une séquence d'échappement de terminal cassée peut perdre sa première lettre et passer inaperçu.
- `android-artifact` ne lit que `.apk` et `.aab` (ni `.apks`, ni `.xapk`, ni le fichier de signature v4), n'exécute pas MobSF et n'a pas encore de règle pour les composants exportés. La signature d'un AAB n'est jamais vérifiée cryptographiquement. Quand le manifeste donne `debuggable` ou `allowBackup` comme référence à une ressource, la valeur n'est pas résolue et l'élément est un `not_verified` partiel ; un `allowBackup` absent compte comme activé, comme sur la plateforme.
- Le contenu qui n'existe que dans l'historique (gros binaires, configuration de client cloud) n'est pas encore évalué et apparaît dans `manual_review`.
- `sast`, `patterns`, `actions` et la partie code de `secure-defaults` ne regardent que l'arbre de travail (fichiers suivis, et fichiers non suivis que Git n'ignore pas), pas l'historique. `secrets`, `forbidden-files`, `personal-data`, `authors`, `ai-traces` et `metadata` regardent bien l'historique.
- `metadata` ne lit pas tout ce qui peut porter des métadonnées :
  - Les fichiers de plus de 5 Mio (PNG, JPEG, WebP, PDF), 100 Mio (vidéo, audio, HEIC, AVIF, documents) ou 32 Mio (notebooks) ne sont pas vérifiés, pas plus que les pointeurs Git LFS sans leur contenu.
  - Les pistes de télémétrie GoPro et `camm` et les boîtes propres à Canon sortent comme non vérifiées. Les autres pistes de métadonnées temporelles (certaines vidéos d'iPhone) ne sont ni lues ni signalées. Une vidéo ajoutée après la fin d'un JPEG (photo animée) n'est pas lue.
  - Les anciens fichiers binaires d'Office (`.doc`, `.xls`, `.ppt`), `.xlsb`, les documents incorporés dans des documents, SVG, GIF et TIFF ne sont pas lus.
  - Dans les notebooks, `metadata.widgets` et les adresses `data:` en Markdown ou HTML ne sont pas lus. Un notebook antérieur à nbformat 4 n'est pas vérifié.
  - Dans un PDF, une valeur stockée comme objet séparé est suivie jusqu'à 16 fois ; une valeur impossible à suivre laisse le fichier non vérifié.
  - Dans les documents et les notebooks, les noms d'auteur que les programmes écrivent d'eux-mêmes sont ignorés : `python-docx`, `openpyxl`, `Apache POI`, `Microsoft Office User` et `Unknown Author`.
  - `personal-data`, `ai-traces` et `hidden-text` ne lisent toujours pas les fichiers de plus de 5 Mio : un tel fichier laisse donc l'analyse `not_verified`, même quand `metadata` l'a lu.
  - `metadata` s'arrête après 100 secondes, garde ce qu'il a trouvé et signale le reste comme non vérifié.
- `hidden-text` ne lit que l'arbre de travail, le contenu préparé dans l'index et les messages de commit et de tag annoté : il ne lit ni les fichiers des anciens commits ni les Git Notes, donc un caractère retiré par un commit ultérieur n'est pas signalé. Un fichier binaire (un octet nul dans les 8 premiers Ko, ou n'importe où dans un fichier qui n'est pas en UTF-8 valide ; l'UTF-16 avec BOM est lu) n'est pas vérifié, et les fichiers de plus de 5 Mio sortent comme non vérifiés. Les courtes suites de sélecteurs de variante (jusqu'à 7) et les liants hors des lettres latines ne sont pas signalés : on peut donc encore cacher des données de cette façon.
- `supply-chain` ne lit que l'arbre de travail, pas l'historique. Les lockfiles sans lecteur ici (`yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `go.mod`, `pom.xml`, `gradle.lockfile`, `Gemfile.lock`, `packages.lock.json`, `conan.lock`, `pubspec.lock`, `mix.lock` et `package-lock.json` v1) sortent comme non vérifiés. Les catalogues de versions, les scripts que télécharge `apply from` (seule leur adresse est vérifiée) et `gradle/verification-metadata.xml` ne sont pas lus, et un dépôt déclaré par un plugin ou une fonction auxiliaire n'est pas vu. pnpm 9 n'indique pas dans le lockfile quels paquets exécutent des scripts : cela va dans `manual_review` ; pnpm n'écrit pas non plus l'adresse du registre pour les paquets du registre, donc un miroir n'apparaît que lorsque l'adresse du tarball est écrite. `.npmrc`, `pip.conf`, les variables d'environnement et `.cargo/config.toml`, qui peuvent rediriger un registre, ne sont pas lus.
- `ai-traces` ne signale une transcription JSON que dans les fichiers de données (`.json`, `.jsonl`, `.log`, `.txt`, `.md` et fichiers sans extension) qui contiennent les deux côtés de la conversation, pour ne pas signaler du code qui appelle une API d'IA. `privacy` reconnaît la section du README à son titre seulement, pas à son contenu.
- Les fichiers qui configurent les outils ne leur parviennent jamais : `.gitignore`, `.semgrepignore`, `.safe-anything-ignore`, `osv-scanner.toml`, `zizmor.yml`/`zizmor.yaml` et `actionlint.yml`/`actionlint.yaml`, dans n'importe quel dossier. Un workflow sous `.github/workflows/` fait exception : il n'est jamais retenu, même nommé `zizmor.yml` ou `actionlint.yml`, car zizmor et actionlint tournent avec leur propre configuration désactivée et auditent quand même ce fichier. Chaque fichier retenu est listé dans la couverture (`coverage.tool_config_withheld`), donc un dépôt ne peut pas masquer des constats en embarquant l'un d'eux.
- Opengrep s'exécute avec sa liste d'exclusions par défaut désactivée, donc `tests/`, `vendor/` et les dossiers semblables sont analysés. Opengrep ignore toujours les fichiers `*.min.js` ; ils sont listés dans la couverture (`coverage.tool_skipped`).
- Safe Anything n'a pas d'option pour désactiver son commentaire de suppression en ligne, donc un constat réduit au silence ainsi n'est pas signalé. `loose-suppressions` signale ces commentaires.
- Safe Anything exécute `git ls-files` lui-même, avec le `git` trouvé dans votre `PATH`. repo-guard le confine à la copie de l'arbre de travail, donc il ne voit jamais un autre dépôt ni la configuration Git du système. Opengrep tourne avec le même confinement, au cas où il appellerait `git`. Les fichiers que Safe Anything ignore sont listés dans la couverture. Les dossiers ignorés (comme ceux des dépendances) et les fichiers ignorés par extension (images, polices, audio et vidéo, archives, exécutables et bibliothèques, `.map`, `.jsonl`, `.log`) sont regroupés avec un compte. Les fichiers qui pourraient cacher du code (`*.min.js`, fichiers au-dessus de la limite de taille et fichiers contenant un octet NUL dans leurs 8 premiers Ko) sont listés un par un. Les fichiers vides ne sont pas listés.
- zizmor ne s'exécute que hors ligne, donc ses audits en ligne sont écartés.
- Opengrep et zizmor ne publient pas de fichier de sommes : leur intégrité repose sur le digest SHA-256 épinglé, que GitHub affiche pour chaque fichier de la release. Les signatures Cosign ne sont pas vérifiées.
- La partie code de `secure-defaults` a besoin d'Opengrep. Sans lui, les vérifications de configuration s'exécutent quand même et le rapport indique que la partie code n'a pas été vérifiée.
- Sous Windows, chaque outil tourne dans un Job Object qui termine tout son arbre de processus. Un processus petit-enfant que l'outil crée dans les microsecondes qui précèdent son association au Job peut lui échapper.
- Sous Unix, chaque outil tourne dans son propre groupe de processus, donc Ctrl+C sur repo-guard n'atteint pas les processus de l'outil : ils continuent jusqu'à se terminer d'eux-mêmes.
- Le serveur OSV ne publie ni signature ni somme de contrôle pour les zips de sa base. `doctor` vérifie seulement que chaque zip s'ouvre et que chaque entrée passe le CRC32 : cela détecte un téléchargement endommagé, pas une altération.
- Seuls les lockfiles des 8 écosystèmes de la base sont analysés. Les lockfiles d'autres écosystèmes (Conan, Pub, Hex et autres) sont listés dans la couverture comme non analysés.
- Un manifeste sans lockfile dans son dossier ou dans un dossier parent (`package.json`, `pyproject.toml`, `Cargo.toml`, `Gemfile`, `composer.json`, `build.gradle`, `*.csproj`, `*.fsproj`, `*.vbproj`, ou seulement `gradle/libs.versions.toml`) ressort comme `not_verified` avec une instruction. Ce n'est jamais `ok`, ni une supposition fondée sur la plus basse version d'une plage. Un `build.gradle` ou `build.gradle.kts` qui ne déclare que des plugins (sans bloc `dependencies` en dehors de `buildscript { }` et `subprojects { }`) compte comme verrouillé par un `buildscript-gradle.lockfile` dans le même dossier.
- Un fichier requirements n'est analysé que si chaque exigence est figée avec `==`. Avec des inclusions `-r` ou `-c`, il ne compte comme figé que si chaque fichier inclus du dépôt l'est aussi (les chaînes d'inclusion sont plafonnées à une profondeur de 32 et à 1000 fichiers). Sinon, le fichier n'est pas envoyé à OSV-Scanner et ressort comme non vérifié. OSV-Scanner ne lit un fichier requirements que si `requirements` et `.txt` sont en minuscules dans son nom, donc un fichier comme `Requirements.txt` n'est pas envoyé non plus et ressort comme non vérifié.
- Un lockfile que repo-guard ne peut pas remettre à OSV-Scanner (plus de 5 000 000 octets, un lien symbolique, illisible ou avec un nom non portable) et un lockfile qu'OSV-Scanner reçoit mais ne lit pas ressortent comme non vérifiés, jamais comme `ok`. Un lockfile qu'OSV-Scanner lit sans y trouver de paquet est listé dans la couverture. Quand OSV-Scanner sort avec le code 1 et écrit une ligne d'erreur que repo-guard ne reconnaît pas, le connecteur est aussi partiellement non vérifié.
- De `pom.xml`, seules les dépendances directes avec une version littérale sont lues, et le fichier est listé dans la couverture.
- Les lockfiles Gradle de `gradle/dependency-locks/` ne sont pas lus par OSV-Scanner : le module ressort comme « format non pris en charge ». `gradle.lockfile` et `buildscript-gradle.lockfile` sont envoyés.
- OSV-Scanner signale aussi des avis informatifs, comme les « unmaintained » de RustSec, en tant que `dependencies.cve`, au niveau faible quand ils n'ont pas de score. L'analyse de ce dépôt en montre un (chrono 0.4.45, RUSTSEC-2026-0543). Un paquet malveillant (tout avis `MAL-*`) ressort comme critique.
- La licence du projet est reconnue en comparant le fichier de licence à 21 textes SPDX intégrés au binaire (coefficient de Dice sur des bigrammes de mots d'au moins 0,90), ou quand le fichier ne contient que des lignes `SPDX-License-Identifier` dont tous les identifiants sont dans la liste des licences SPDX (intégrée, 740 identifiants) ou sont des identifiants `LicenseRef-*` ; tout autre identifiant donne `licenses.non-spdx`. Un identifiant SPDX valide hors de ces 21, ou un identifiant `LicenseRef-*`, est reconnu mais traité comme non permissif. Une expression imbriquée sur plus de 64 niveaux de parenthèses n'est pas reconnue. Les textes et la liste des identifiants viennent de `spdx/license-list-data` v3.29.0.
- Les licences des dépendances sont lues dans `package-lock.json` et `npm-shrinkwrap.json` (lockfileVersion 2 ou 3 ; le shrinkwrap l'emporte dans son dossier), dans `composer.lock` et, pour Gradle, Maven et Cargo, comme décrit à l'élément suivant. Tout autre écosystème, y compris les requirements figés, et tout manifeste de dépendances sans lockfile de son gestionnaire dans son dossier ou au-dessus (par exemple `package.json` sans `package-lock.json`, ou `Cargo.toml` sans `Cargo.lock`) donnent ensemble un seul élément non vérifié « licences des dépendances indisponibles », dans les analyses publiques uniquement. La vérification ne s'exécute que si la licence du projet est reconnue et permissive. Les dépendances de développement sont exclues, et la LGPL n'est pas signalée. Les graphies courantes de la GPL hors SPDX (`GPLv2`, `GPLv3`, `GPL-2`, `GPL-3`, `GPL2`, `GPL3` et `AGPLv3`, aussi avec `+` ou `-or-later`) comptent comme copyleft fort. « GPLv3 or later » écrit en toutes lettres compte comme `GPLv3+`. Une licence de dépendance absente, imbriquée sur plus de 64 niveaux de parenthèses ou qui dépend d'un mot qui n'est pas un id SPDX (par exemple « GPLv3 or any later version ») n'est pas lue, et son lockfile est signalé comme non vérifié.
- Les licences des dépendances des projets Gradle, Maven et Cargo sont lues dans les caches locaux des gestionnaires, hors ligne et sans rien exécuter : Gradle depuis `gradle.lockfile` et `gradle/dependency-locks/*.lockfile` (verrous par configuration ; seules comptent les configurations de production, c'est-à-dire les noms qui contiennent `classpath` et pas `test` ; le classpath du build, `buildscript-gradle.lockfile`, compte comme lu, sans paquets), Maven depuis `pom.xml` (dépendances directes uniquement ; les scopes `test`, `provided` et `system` sont exclus, et un élément non vérifié `licenses.pom_direct_only` signale que les transitives n'ont pas été vérifiées) et Cargo depuis `Cargo.lock` (sans les dépendances de développement et de build). Le POM ou le `Cargo.toml` de chaque paquet est cherché dans `GRADLE_USER_HOME` (par défaut `~/.gradle`), `REPOGUARD_MAVEN_REPO` (par défaut `~/.m2/repository`) et `CARGO_HOME` (par défaut `~/.cargo`) ; une coordonnée Java est cherchée dans les caches Gradle et Maven. Le résultat dépend donc de ce qui est en cache sur la machine qui lance l'analyse : les paquets absents du cache ajoutent un élément non vérifié `licenses.dependency_not_in_cache` par lockfile, avec le conseil de compiler d'abord le projet sur cette machine (`gradle build`, `mvn dependency:resolve` ou `cargo fetch`). Un nom de licence de POM qui ne correspond pas à un id SPDX compte comme non lu, jamais comme compatible.
- La vérification d'attribution de CC-BY-SA et celle des assets de tiers sont heuristiques. L'analyse CC-BY-SA liste dans la couverture les fichiers texte de plus de 1 MiB et ceux qu'elle ne peut pas lire.
- Les traductions autres que l'anglais ont été faites avec l'aide d'une IA et peuvent contenir des erreurs ; un texte absent sort en anglais (voir [Langue du rapport](#langue-du-rapport)).

---

## 🤝 Ajouter une vérification

Chaque connecteur est un dossier avec un `conector.yml` (règles, gravité, explications et sources) et, s'il a du code natif, un `mod.rs`. Partez de `src/conectores/_template/` et suivez le [guide des connecteurs](docs/connectors.md).

---

## 📄 Licence

Ce projet est sous licence **Apache License 2.0** (provisoire). Voir le fichier [LICENSE](LICENSE) pour les détails. Le fichier [NOTICE](NOTICE) crédite les textes de la SPDX License List intégrés au binaire (`spdx/license-list-data` v3.29.0) ; ce dépôt ne déclare pas de licence explicite, le crédit est donc une courtoisie.
