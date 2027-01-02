<div align="center">

<img src="assets/logo.png" alt="logotipo de repo-guard" width="128" />

# repo-guard (repoguard)

**Una barrera local de seguridad y privacidad previa a la publicación de repositorios Git: secretos e historial, archivos prohibidos, valores seguros por defecto, patrones de código de riesgo, GitHub Actions, dependencias y licencias, origen y hashes de los paquetes, datos personales, autores y rastros de IA, caracteres invisibles, metadatos ocultos, política de privacidad, código Android y APK/AAB publicados, y configuración del repositorio en GitHub, en un solo veredicto**

[![Release](https://img.shields.io/github/v/release/dellanio/repo-guard?style=flat)](https://github.com/dellanio/repo-guard/releases)
[![CI](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/dellanio/repo-guard/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-descarga-y-primeros-pasos)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-descarga-y-primeros-pasos)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-seguridad-y-modelo-de-privacidad)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)
[![Checks](https://img.shields.io/badge/Checks-131%20rules%20%C2%B7%2025%20connectors-6f42c1.svg?style=flat)](#visión-general)

*Ejecútalo antes de hacer push, antes de abrir el repositorio al público o en CI. repo-guard lee el repositorio, nunca ejecuta nada de él y te dice si es seguro publicarlo.*

[English](README.md) · [Português](README.pt-BR.md) · **Español** · [Français](README.fr.md) · [简体中文](README.zh-CN.md)

</div>

---

## ⚡ El problema

Un repositorio se filtra de maneras que una mirada rápida al último commit no revela:

- Un token borrado en el último commit **sigue en el historial** y en las Git Notes, y lo puede leer cualquiera que clone el repositorio;
- Los archivos `.env`, las claves de firma, `local.properties` y los artefactos de compilación terminan en un commit por un `git add .` descuidado;
- Un APK firmado con la clave de debug acaba adjunto a un Release público porque un workflow vuelve en silencio a la compilación debug cuando falta el secreto de firma;
- Un archivo de configuración desactiva sin avisar la verificación del certificado TLS, reactiva TLS 1.0 o fija una lista de intercambio de claves que elimina la protección poscuántica;
- Un proyecto Gradle o npm sin lockfile se analiza como "limpio" con una herramienta que nunca leyó sus dependencias;
- Correos personales, rutas de usuario e identificadores fiscales quedan en el historial, las coordenadas GPS se esconden en capturas de pantalla, y carpetas y transcripciones de agentes de IA se suben junto con el código;
- GitHub Actions fijadas por etiqueta o abiertas a la inyección de scripts, rama principal sin protección y secret scanning desactivado;
- Los comentarios de supresión de Semgrep, Bandit y otros escáneres silencian hallazgos sin dejar registro de quién lo decidió ni por qué.

Cada uno de estos casos requiere una herramienta distinta, una configuración distinta y una forma distinta de leer el resultado. Y una herramienta que no puede verificar algo suele no decir nada.

---

## 💡 La solución: repo-guard

**repo-guard** (`repoguard`) es un único binario de línea de comandos que ejecuta un conjunto de verificaciones sobre un repositorio y responde una sola pregunta: **¿se puede publicar?**

repo-guard incluye **25 conectores y 131 reglas** en cuatro comandos: `repoguard scan` (el repositorio, sin conexión), `repoguard github check` (la configuración del repositorio en GitHub), `repoguard github content` (lo que publica fuera de Git) y `repoguard artifact check` (archivos APK y AAB publicados).

1. **Inspecciona todo lo que Git guarda:** el árbol actual, cada commit del historial y las Git Notes.
2. **Ejecuta verificaciones nativas y escáneres externos con versión fija** (Gitleaks, Opengrep, Safe Anything, zizmor, actionlint y OSV-Scanner), cada uno aislado, sin conexión y con límite de tiempo.
3. **Aplica una política:** un perfil (`poc`, `standard`, `production`), la visibilidad del repositorio (público o privado) y excepciones con plazo (waivers).
4. **Entrega un veredicto y un código de salida** que CI puede usar, además de un informe en texto, JSON o Markdown.

> **Fallar de forma cerrada:** una verificación que no pudo ejecutarse nunca aparece como `ok`. Una herramienta ausente, una caída o un tiempo agotado se convierten en `not_verified` (no verificado), y el veredicto lo indica.

---

## 📸 Informe de ejemplo

Un extracto real de `repoguard scan --format text`, ejecutado sobre un pequeño repositorio de demostración con un `.env` commiteado (valor inventado), un archivo nginx que habilita TLS 1.0, un workflow con una action sin hash fijo y sin `SECURITY.md` ni licencia. El extracto está recortado para leerlo (`[...]` marca líneas omitidas). Las herramientas externas no estaban instaladas en esa ejecución, así que el informe también muestra el fallo cerrado: `secrets` queda `not_verified`, nunca `ok`. El veredicto es `unsafe` (código de salida `1`).

```text
repoguard 1.0.0 — perfil standard, visibilidad: privado
Stacks: github_actions

Seguridad: inseguro
Publicación: no aplicable (repositorio privado)
Administrativo: ok

== Hallazgos — Seguridad (5) ==
[high] error — forbidden-files.committed-env — .env
    Archivo `.env` incluido en un commit
    evidencia: .env
    cómo corregir: Quite el archivo de Git, agregue `.env` a `.gitignore` y conserve solo un `.env.example` con marcadores de posición.
[medium] warning — actions.unpinned-action — .github/workflows/ci.yml:7
    Action sin fijar por hash
    evidencia: actions/checkout@v4
    cómo corregir: Fije cada action al hash SHA de 40 caracteres del commit y mantenga la versión en un comentario.
[medium] warning — secure-defaults.legacy-tls-protocol — deploy/nginx.conf:3
    Protocolo TLS antiguo activado o TLS 1.3 excluido
    evidencia: ssl_protocols TLSv1
    cómo corregir: Quite la configuración explícita y use el valor predeterminado del servidor, o liste solo `TLSv1.2` y `TLSv1.3` (mínimo TLS 1.2, con TLS 1.3 permitido).
[...]

== Hallazgos — Publicación (1) ==
[high] warning — licenses.missing-license — tracked
    Repositorio sin licencia
    evidencia: ningún archivo de licencia (LICENSE, LICENCE, COPYING o UNLICENSE) en la raíz del repositorio
    cómo corregir: Agregue un archivo `LICENSE` con una licencia SPDX de su elección.

== Hallazgos — Administrativo (5) ==
[low] warning — hygiene.missing-security-md — tracked
    Sin `SECURITY.md`
    evidencia: sin SECURITY.md en la raíz ni en .github/
    cómo corregir: Cree el `SECURITY.md` con el canal de reporte y qué esperar.
[...]

== No verificado ==
- [secrets] validador completo: gitleaks 8.30.1 no está instalado en la carpeta de herramientas de repo-guard; ejecute `repoguard doctor --install`
[...]
```

Usa `--lang pt-BR|es|fr|zh-CN` para otro idioma, y `--format json` o `--format markdown` para herramientas y resúmenes de CI (consulta [Formatos de informe](#formatos-de-informe)). Cuando no se hace una verificación obligatoria, el resumen empieza con una línea `Cobertura:` que nombra los conectores, sea cual sea el veredicto.

---

## 🚀 Características principales

- 📦 **Binario único, escrito en Rust:** sin runtime, sin instalador, sin permisos de administrador. Funciona en Windows x64, Linux x64 y Linux ARM64.
- 🛡️ **Nunca ejecuta el repositorio analizado:** sin scripts de compilación, sin hooks, sin el binario `git`. Git se lee dentro del proceso con [gix](https://github.com/GitoxideLabs/gitoxide).
- 🔌 **Análisis sin conexión por defecto:** `scan` nunca toca la red, salvo con `--github DUEÑO/REPO`; `github.repo` en `.repoguard.yml` por sí solo nunca lo conecta. Aparte de eso, solo `github check` (que lee `api.github.com`) y `doctor` (`--install` y `--update-db`) usan la red.
- 🔐 **Herramientas externas verificadas:** un manifiesto integrado fija la versión, la URL y el SHA-256 de cada herramienta por plataforma. El hash se comprueba antes de abrir el paquete; si no coincide, no se instala nada.
- 🙈 **Los secretos nunca salen del escáner:** Gitleaks escribe solo la regla, el archivo, la línea y la columna de cada hallazgo, nunca el valor, y el informe muestra `[REDACTED:gitleaks:<rule>]` en su lugar.
- 🚫 **El repositorio analizado no puede desactivar verificaciones en silencio:** se ignoran su `.gitleaks.toml`, su `.gitleaksignore` y las supresiones de Gitleaks en línea. `disabled:` e `ignored:` en `.repoguard.yml` existen, pero lo que quitan del análisis sale como `not_verified` (código `2`), nunca como `safe`. Para aceptarlo, usa un waiver con autor, motivo y fecha de vencimiento (90 días como máximo).
- 🧭 **Distingue entre público y privado:** algunas verificaciones solo importan cuando el repositorio es público, o está a punto de serlo.
- 🧩 **Una carpeta por verificación:** cada conector vive en `src/conectores/<id>/` con sus reglas en YAML; el catálogo se genera en tiempo de compilación. Consulta la [guía de conectores](docs/connectors.md).
- 🧾 **Salida legible por máquinas:** JSON con `schema_version`, ids de regla estables y códigos de salida pensados para CI.
- 🏷️ **Releases verificables:** cada [Release](https://github.com/dellanio/repo-guard/releases) incluye `SHA256SUMS`, un SBOM CycloneDX y una atestación de procedencia de la compilación, que puedes comprobar con `gh attestation verify`.
- 🐙 **`github check`:** lee la configuración del repositorio mediante la REST API de GitHub: protección de ramas y rulesets, secret scanning y push protection, Dependabot, el token de Actions, runners, etiquetas de release, code scanning, claves de despliegue, webhooks, exigencia de SHA y colaboradores externos.
- 📱 **`artifact check`:** inspecciona el APK y el AAB que realmente se publicaron (certificado de debug, indicador debuggable, esquemas de firma), no solo el código fuente.
- 🌍 **Informes en 5 idiomas:** English, Português (pt-BR), Español, Français y 简体中文, con `--lang`.

---

## 🧰 Herramientas que repo-guard instala y ejecuta

Además de sus propias comprobaciones, escritas en Rust dentro del binario, repo-guard instala y ejecuta los programas de terceros de abajo. La lista es completa: no se descarga ni se ejecuta nada más, nunca se llama al binario `git` y nunca se ejecuta código del repositorio analizado.

| Herramienta | Versión | Usada por | Qué hace ahí | Tamaño instalado (Windows x64) | Licencia | Instalada por |
|---|:---:|---|---|---|---|---|
| [Gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | `secrets` | Secretos en el árbol, en todo el historial y en las Git Notes | 22 MB | MIT | `doctor --install` |
| [Opengrep](https://github.com/opengrep/opengrep) | 2.1.0 | `sast`, `secure-defaults` (código de la aplicación) | Criptografía débil y retrocesos de TLS en Go, Python, JS/TS, Java/Kotlin y C#, con reglas escritas para repo-guard | 200 MB | LGPL-2.1 | `doctor --install` |
| [Safe Anything](https://github.com/erkamyaman/safe-anything) | 1.2.1 | `patterns` | Patrones de riesgo en código y configuración | 5 MB | MIT | `doctor --install` |
| [zizmor](https://github.com/zizmorcore/zizmor) | 1.33.1 | `actions` | Auditorías de seguridad de los workflows de GitHub Actions y de la configuración de Dependabot | 36 MB | MIT | `doctor --install` |
| [actionlint](https://github.com/rhysd/actionlint) | 1.7.12 | `actions` | Errores de sintaxis y de tipos en los workflows | 6 MB | MIT | `doctor --install` |
| [OSV-Scanner](https://github.com/google/osv-scanner) | 2.7.1 | `dependencies` | Vulnerabilidades conocidas y paquetes maliciosos en los lockfiles, contra la base OSV local | 57 MB | Apache-2.0 | `doctor --install` |
| apksigner | de tu Android SDK | `android-artifact` | Esquemas de firma y certificado de los `.apk` publicados | — | Apache-2.0 | **no se instala**: solo se usa si está en el `PATH` o en el `build-tools` del SDK (`ANDROID_HOME`, `ANDROID_SDK_ROOT`); sin él, esa parte queda `not_verified` |
| Base OSV (datos, no es un programa) | la actualizas tú | `dependencies` | Un zip por ecosistema (npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io, NuGet) | ~312 MB | según la fuente de los datos ([osv.dev](https://osv.dev)) | `doctor --install`, `doctor --update-db` |

**Cómo se instalan:** `repoguard doctor --install` descarga solo lo que falta, por HTTPS, del Release en GitHub de cada proyecto. Un manifiesto compilado en el binario fija la versión, la URL y el SHA-256 de cada paquete por plataforma; el hash se comprueba antes de abrir el archivo y, si no coincide, no se instala nada. No necesita permisos de administrador. Una copia de la misma herramienta en el `PATH` se ignora.

**Cómo se ejecutan:** cada herramienta corre como proceso aparte, con un entorno limpio, límite de tiempo, salida acotada y su árbol de procesos hijos terminado al final, desde una carpeta temporal fuera del repositorio analizado (vacía, o solo con esa copia), sobre una copia de los archivos del alcance. La configuración de herramientas del propio repositorio analizado (`.gitleaks.toml`, `.gitleaksignore`, reglas de Semgrep/Opengrep y similares) nunca se entrega a las herramientas, y cada herramienta corre en su modo sin conexión cuando lo tiene (zizmor, OSV-Scanner, Safe Anything) y solo con reglas locales (Opengrep, Gitleaks).

**Cuando falta una herramienta:** los conectores que la necesitan salen como `not_verified`, nunca `ok`, y el veredicto lo indica. Carpetas, tamaños y variables de entorno están en [Herramientas externas](#herramientas-externas) y [Base de datos de vulnerabilidades](#base-de-datos-de-vulnerabilidades).

---

## 🔍 Qué revisa repo-guard

Cada hallazgo tiene un id de regla, una severidad, una explicación (`why`), una corrección (`how_to_fix`), una forma de confirmarlo (`how_to_verify`) y fuentes primarias. `repoguard explain <rule>` los muestra todos.

**Severidad:** 🔴 Crítica · 🟠 Alta · 🟡 Media · 🔵 Baja · ⚪ Informativa · 🌐 = solo se evalúa en repositorios públicos (`--public`).

### Visión general

| Conector | Qué cubre | Motor | Cuándo se ejecuta | Reglas |
|---|---|---|---|:---:|
| [`secrets`](#secrets-secretos-gitleaks-8301) | Credenciales en el código actual, en el historial y en las Git Notes | Gitleaks 8.30.1 | siempre | 2 |
| [`forbidden-files`](#forbidden-files-archivos-que-no-deberían-versionarse) | Claves, `.env`, artefactos de compilación, carpetas de agentes y otros archivos que no deberían versionarse | nativo | siempre | 9 |
| [`secure-defaults`](#secure-defaults-regresiones-respecto-a-los-valores-seguros-por-defecto) | Verificación TLS desactivada, TLS antiguo, listas fijas de intercambio de claves, valores por defecto debilitados | nativo + Opengrep 2.1.0 | siempre | 5 |
| [`hygiene`](#hygiene-higiene-del-repositorio) | README, `SECURITY.md`, `.gitignore`, Dependabot, CI en pull requests y otras bases del repositorio | nativo | siempre | 13 |
| [`loose-suppressions`](#loose-suppressions-y-waivers-excepciones-bajo-control) | Comentarios que silencian escáneres sin registro del motivo | nativo | siempre | 1 |
| [`waivers`](#loose-suppressions-y-waivers-excepciones-bajo-control) | Excepciones con plazo vencidas o inválidas | nativo | siempre | 2 |
| [`sast`](#sast-criptografía-débil-opengrep-210) | Hashes y cifrados débiles, modo ECB (reglas escritas para repo-guard) | Opengrep 2.1.0 | siempre | 3 |
| [`patterns`](#patterns-patrones-de-riesgo-safe-anything-121) | Patrones de riesgo en código y configuración | Safe Anything 1.2.1 | siempre | 1 |
| [`actions`](#actions-workflows-de-github-actions-zizmor-1331-y-actionlint-1712) | Actions sin hash fijo, inyección de scripts, disparadores de riesgo, permisos amplios | nativo + zizmor 1.33.1, actionlint 1.7.12 | workflows de GitHub Actions detectados | 9 |
| [`dependencies`](#dependencies-vulnerabilidades-conocidas-osv-scanner-271) | Vulnerabilidades conocidas y paquetes maliciosos en los lockfiles (base OSV sin conexión) | OSV-Scanner 2.7.1 | siempre | 2 |
| [`supply-chain`](#supply-chain-de-dónde-vienen-las-dependencias-sin-herramienta-externa) | Origen de paquetes inseguro o desconocido, dependencias Git sin commit fijo, hashes ausentes, Gradle Wrapper sin verificar y scripts de instalación | nativo | siempre | 6 |
| [`licenses`](#licenses-licencias-sin-herramienta-externa) | Falta de licencia del proyecto, licencias de dependencias incompatibles, recursos sin aviso | nativo | siempre | 6 |
| [`personal-data`](#personal-data-datos-personales-y-huella-de-infraestructura-sin-herramienta-externa) | Identificadores fiscales, correos, teléfonos, IP privadas, rutas de usuario y términos de la denylist privada | nativo | siempre | 8 |
| [`authors`](#authors-autores-de-los-commits-sin-herramienta-externa) | Correos personales de autores, committers y taggers de los commits | nativo | solo repositorios públicos (`--public`) | 1 |
| [`ai-traces`](#ai-traces-conversaciones-con-ia-y-rastros-de-sesión-de-agente-sin-herramienta-externa) | Transcripciones de IA, envoltorios de prompt, enlaces de conversación, trailers de agente | nativo | siempre | 9 |
| [`hidden-text`](#hidden-text-caracteres-invisibles-y-bidireccionales-sin-herramienta-externa) | Controles bidireccionales, texto oculto en caracteres invisibles y caracteres de ancho cero | nativo | siempre | 3 |
| [`metadata`](#metadata-metadatos-ocultos-en-imágenes-videos-y-documentos-sin-herramienta-externa) | GPS, nombres de autor y rutas locales ocultos en imágenes, videos y documentos | nativo | siempre | 2 |
| [`privacy`](#privacy-política-de-privacidad-sin-herramienta-externa) | Falta de política de privacidad | nativo | siempre | 1 |
| [`android-manifest`](#android-manifest-android-build-android-webview-y-android-pipeline-código-fuente-android-sin-herramienta-externa) | `debuggable`, tráfico en texto claro, componentes exportados, copia de seguridad, permisos peligrosos | nativo | stack Android detectado | 6 |
| [`android-build`](#android-manifest-android-build-android-webview-y-android-pipeline-código-fuente-android-sin-herramienta-externa) | Contraseñas de firma en Gradle, sin minificación, `targetSdk` antiguo | nativo | stack Android detectado | 4 |
| [`android-webview`](#android-manifest-android-build-android-webview-y-android-pipeline-código-fuente-android-sin-herramienta-externa) | Acceso a archivos, puentes JavaScript, depuración, CSP débil | nativo | stack Android detectado | 5 |
| [`android-pipeline`](#android-manifest-android-build-android-webview-y-android-pipeline-código-fuente-android-sin-herramienta-externa) | Releases construidos con tareas debug o con un respaldo a debug | nativo | stack Android detectado | 2 |
| [`github`](#github-configuración-del-repositorio-en-github-rest-api-de-github) | Protección de rama, secret scanning, Dependabot, token de Actions, rulesets, code scanning, claves de despliegue, webhooks, inventario | nativo (REST API de GitHub) | `github check`, `scan --github` | 23 |
| [`github-content`](#github-content-lo-que-se-publica-fuera-de-git) | Lo que se publica fuera de Git: issues, pull requests, comentarios, revisiones, Releases y logs de Actions | nativo (REST API de GitHub) + Gitleaks 8.30.1 | `github content` | 2 |
| [`android-artifact`](#android-artifact-apk-y-aab-publicados-sin-herramienta-externa-apksigner-opcional) | Certificado de debug, indicador debuggable y firma débil en APK y AAB publicados | nativo (`apksigner` opcional) | `artifact check`, `scan --github` | 6 |

**Total: 25 conectores, 131 reglas.**

`actions.zizmor.*`, `patterns.*` y `dependencies.cve` son familias: los ids concretos de las reglas vienen de la herramienta externa (zizmor, Safe Anything, OSV-Scanner), así que la cuenta de arriba lista cada familia una vez. `github.inventory.*` también es una familia.

### Disponible ahora

#### `secrets`: secretos (Gitleaks 8.30.1)

Ejecuta el Gitleaks del manifiesto sobre una copia temporal del alcance (árbol, historial y notas), sin ninguna configuración del repositorio analizado.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `secrets.secret-in-code` | 🔴 | Encontrar credenciales en el código actual: cualquiera con acceso al repositorio puede usarlas. |
| `secrets.secret-in-history` | 🔴 | Encontrar credenciales en commits anteriores y en las Git Notes: borrar un secreto en el último commit no lo elimina del historial. |

#### `forbidden-files`: archivos que no deberían versionarse

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `forbidden-files.signing-key` | 🔴 | Claves de firma y keystores: quien tenga una puede firmar versiones falsas en tu nombre. |
| `forbidden-files.committed-env` | 🟠 | Archivos `.env` en un commit, que suelen contener credenciales y direcciones de infraestructura. |
| `forbidden-files.google-services-server-key` | 🟠 | Una clave de servidor de Firebase dentro de un archivo de configuración de cliente, que permite a terceros abusar del proyecto. |
| `forbidden-files.agent-trace` | 🟠 | Carpetas y archivos de agentes de IA (`.claude/`, `AGENTS.md`, `docs/superpowers/`…) que exponen conversaciones y trabajo interno. |
| `forbidden-files.owner-denylist` | 🟠 | Un archivo de denylist subido al repositorio, lo que publicaría de una vez todos los términos privados de su propietario. |
| `forbidden-files.local-properties` | 🟡 | `local.properties`, que contiene rutas de la máquina local y a veces claves de API. |
| `forbidden-files.build-artifact` | 🟡 | Archivos APK, AAB y JAR en un commit, que pueden esconder código desactualizado o de depuración e inflar el repositorio. |
| `forbidden-files.cloud-client-config` | 🟡 🌐 | `google-services.json`, `GoogleService-Info.plist` y archivos similares que exponen identificadores de proyectos en la nube. |
| `forbidden-files.large-binary` | 🔵 | Binarios grandes que inflan el repositorio para siempre, incluso después de borrarlos. |

#### `secure-defaults`: regresiones respecto a los valores seguros por defecto

Lee la configuración de nginx, Apache, HAProxy, Caddy y Traefik, `go.mod`, `go.work` y `//go:debug`, y `Cargo.toml`. Con Opengrep, también lee el código de la aplicación en Go, Python, JavaScript/TypeScript, Java/Kotlin y C# (verificación de certificado desactivada, versiones antiguas de TLS, listas fijas de grupos de intercambio de claves); sin Opengrep, esa revisión del código aparece como no verificada. En el código de la aplicación, la evidencia de un hallazgo es el mensaje de la propia regla, nunca la línea de código. Sin configuración se aplica el valor por defecto del runtime y no se reporta nada.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `secure-defaults.tls-verification-disabled` | 🟠 | Verificación del certificado TLS desactivada: cualquier parte en la red puede hacerse pasar por el servidor y leer o modificar el tráfico. |
| `secure-defaults.legacy-tls-protocol` | 🟡 | SSLv3, TLS 1.0 o TLS 1.1 habilitados (prohibidos por la RFC 8996 y la RFC 9325), o TLS 1.3 excluido. |
| `secure-defaults.fixed-key-exchange-groups` | 🟡 | Una lista fija de grupos de intercambio de claves solo con curvas clásicas, que desactiva `X25519MLKEM768` y deja el tráfico expuesto a "capturar ahora, descifrar después". |
| `secure-defaults.weakening-godebug` | 🟡 | Un ajuste `godebug` de Go que desactiva el intercambio de claves híbrido poscuántico o recupera un algoritmo débil. |
| `secure-defaults.rustls-without-post-quantum` | 🔵 | `rustls` compilado solo con el proveedor `ring`, que negocia únicamente grupos clásicos. |

#### `hygiene`: higiene del repositorio

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `hygiene.agent-folder-not-ignored` | 🟡 | Una carpeta local de agente que no está ignorada y que irá a un commit con el próximo `git add .`. |
| `hygiene.missing-readme` | 🟡 | Sin README: nadie sabe qué hace el proyecto ni cómo usarlo. |
| `hygiene.gitignore-without-secrets` | 🟡 | Un `.gitignore` que no ignora los archivos `.env` ni las claves. |
| `hygiene.incomplete-readme` | 🟡 🌐 | Un README sin secciones de instalación, compilación y pruebas, o limitaciones. |
| `hygiene.env-example-mismatch` | 🟡 🌐 | Variables que lee el código y que faltan en `.env.example`. |
| `hygiene.security-md-without-pvr` | 🟡 🌐 | Un `SECURITY.md` que no apunta al Private Vulnerability Reporting de GitHub, o que expone un correo personal. |
| `hygiene.hardcoded-path-in-build` | 🟡 🌐 | Rutas absolutas de la máquina en los scripts de compilación, que impiden que otras personas compilen el proyecto. |
| `hygiene.incomplete-gitignore` | 🔵 | Un `.gitignore` al que le faltan bloques para el stack (salida de compilación, IDE, sistema operativo, capturas). |
| `hygiene.missing-security-md` | 🔵 | Sin `SECURITY.md`: quien encuentre una falla no sabe cómo reportarla. |
| `hygiene.missing-dependabot` | 🔵 | Sin Dependabot ni Renovate para mantener al día las dependencias y las actions. |
| `hygiene.missing-pr-ci` | 🔵 | Sin CI que ejecute compilación y pruebas en los pull requests. |
| `hygiene.missing-contributing` | 🔵 🌐 | Sin `CONTRIBUTING.md` en un proyecto público. |
| `hygiene.missing-gitattributes` | 🔵 🌐 | Sin `.gitattributes`, de modo que los finales de línea LF y CRLF generan diffs con ruido entre sistemas. |

#### `loose-suppressions` y `waivers`: excepciones bajo control

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `loose-suppressions.suppression-comment` | 🟡 | Comentarios que silencian Semgrep, Bandit, Gitleaks y escáneres similares sin un waiver que registre el motivo. |
| `waivers.expired` | 🟡 | Un waiver con la fecha de vencimiento superada: la excepción terminó y la verificación vuelve a aplicarse. |
| `waivers.invalid` | 🟡 | Un waiver incompleto o que no corresponde a ningún hallazgo. |

`disabled:` e `ignored:` en `.repoguard.yml` existen, pero lo que quitan del análisis sale como `not_verified` (código de salida `2`) en cualquier perfil, nunca como `safe`. Para aceptarlo, escribe un waiver con autor, motivo y fecha de vencimiento (90 días como máximo):

- **Verificación desactivada:** `id: <conector>` y `scope: repository`.
- **Archivos ignorados:** `id: scope` y `folder`, `file` o `scope: repository`. Cada ruta oculta debe estar cubierta.
- **Dependencia vulnerable:** `dependencies.cve` muestra cada paquete vulnerable como un hallazgo. El waiver exige `package` y `vulnerability` y vale solo para ellos. En la línea de comandos, usa `--package` y `--vulnerability` con `waiver add`.
- **Origen de una dependencia:** los waivers de `supply-chain.insecure-source`, `.unknown-source`, `.unpinned-git` y `.wrapper-unverified` exigen `host`, exactamente como aparece en la evidencia (solo el host: sin esquema, ruta, puerto ni `*`), y cubren solo ese host. En la línea de comandos, use `--host` con `waiver add`. El waiver acepta todos los paquetes de ese host en ese alcance. Un hallazgo sin host, o de la dirección de otro paquete en el registro oficial, no admite waiver: corrija el archivo.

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
  - id: supply-chain.unknown-source   # un host
    file: package-lock.json
    host: npm.example.com
    reason: Espejo de la empresa
    author: su-nombre
    expires_on: 2027-03-01
```

Límite: quien propone un pull request también puede incluir un waiver en él. Aparece al inicio del informe, y los cambios en `.repoguard.yml` necesitan revisión. En un repositorio privado, las verificaciones de publicación nunca cambian el código de salida, así que desactivar una tampoco lo cambia.

**Excepciones fiables: `--policy`.** Quien escribe el cambio también puede escribir `.repoguard.yml`. `repoguard scan --policy ARCHIVO` toma toda la configuración de ese archivo: perfil, visibilidad, waivers, `disabled`, `ignored`, agentes permitidos y releases.

- El archivo tiene el mismo formato que `.repoguard.yml`. Debe estar fuera del repositorio evaluado, y su ruta no puede pasar por él.
- Los waivers del repositorio no tienen efecto. El informe solo los cuenta y los lista en `proposed_waivers` (JSON).
- Las opciones de la línea de comandos siguen ganando. Un `.repoguard.yml` roto sigue siendo un error (código `3`), y su `language:` sigue valiendo para los textos.
- Si usted coordina un agente, ejecute el análisis usted mismo con `--policy`.

Dos campos opcionales del waiver acotan una aprobación. `finding` es el id del hallazgo que muestra el informe (12 caracteres hexadecimales): el waiver acepta solo ese hallazgo, y nunca un elemento `not_verified` ni `scope`. `approved_on` es la fecha de aprobación; no puede estar en el futuro y no cambia el límite de 90 días. `waiver add` acepta `--finding` y `--approved-on`.

#### `sast`: criptografía débil (Opengrep 2.1.0)

Ejecuta el Opengrep del manifiesto sobre una copia del árbol de trabajo, con reglas escritas para repo-guard e integradas en el binario (Python, JavaScript/TypeScript, Java, Kotlin, Go, C#, PHP y Ruby). No tiene código propio: es un conector declarativo (consulta la [guía de conectores](docs/connectors.md#the-declarative-flavor), en inglés). Carpetas como `tests/` y `vendor/` también se analizan. La evidencia de un hallazgo es el mensaje de la propia regla, nunca la línea de código, así que el informe no lleva valores del archivo.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `sast.weak-hash` | 🟡 | MD5 o SHA-1 mediante una API de hash estándar (Opengrep con reglas propias). |
| `sast.weak-cipher` | 🟠 | DES, Triple DES o RC4 mediante una API de cifrado estándar. |
| `sast.ecb-mode` | 🟠 | Cifrado de bloque en modo ECB, incluido `Cipher.getInstance("AES")` en Java. |

#### `patterns`: patrones de riesgo (Safe Anything 1.2.1)

Ejecuta el Safe Anything del manifiesto sobre una copia del árbol de trabajo. Cada hallazgo se convierte en `patterns.<regla de Safe Anything>` (por ejemplo `patterns.code.eval`), y la evidencia es el mensaje del propio Safe Anything en lugar de un fragmento del archivo. Un hallazgo cuyo problema pertenece a otro conector (secretos, criptografía débil, TLS, GitHub Actions) solo se descarta cuando ese conector también examina el archivo, para que nada se informe dos veces y nada se descarte en un archivo que el dueño nunca examina: TLS sin verificación en PHP o Rust, o una versión antigua de TLS en un `site.conf`, sigue saliendo como `patterns.*`.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `patterns.*` | según la fuente | Patrones de riesgo en el código o la configuración. |

#### `actions`: workflows de GitHub Actions (zizmor 1.33.1 y actionlint 1.7.12)

Aplica reglas propias y ejecuta zizmor y actionlint, sin red, sobre los workflows del árbol de trabajo. Un workflow que pone una expresión donde se espera un valor (como `runs-on: ${{ matrix.os }}`) pasa a `manual_review`, nunca a `ok`. Si una de las dos herramientas falla, el conector queda `not_verified` parcial y los hallazgos del resto siguen saliendo.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `actions.self-hosted-runner` | 🔴 🌐 | Runners autoalojados en un repositorio público, donde un PR externo puede ejecutar código en la máquina del runner. |
| `actions.script-injection` | 🟠 | Expresiones `${{ }}` con datos de terceros dentro de `run:`, que permiten ejecutar comandos arbitrarios. |
| `actions.unsafe-pull-request-target` | 🟠 | `pull_request_target` que descarga código no confiable de un PR teniendo secretos y acceso de escritura. |
| `actions.unsafe-workflow-run` | 🟠 | Workflows `workflow_run` que confían en artefactos o código de un PR no confiable. |
| `actions.broad-permissions` | 🟡 | Tokens de workflow con más permisos de los necesarios. |
| `actions.unpinned-action` | 🟡 | Actions referenciadas por etiqueta o rama en lugar de un hash de commit. |
| `actions.checkout-persists-credentials` | 🟡 | `actions/checkout` sin `persist-credentials: false`, lo que deja el token en `.git`. |
| `actions.missing-top-level-permissions` | 🔵 | Workflows sin un bloque `permissions:` en el nivel superior. |
| `actions.zizmor.*` | según la fuente | Otras auditorías de zizmor en workflows, actions y la configuración de Dependabot (por ejemplo, envenenamiento de caché). |

#### `dependencies`: vulnerabilidades conocidas (OSV-Scanner 2.7.1)

Ejecuta el OSV-Scanner del manifiesto con `--offline` sobre una copia que contiene solo los lockfiles, contra una copia local de la base de datos de vulnerabilidades de OSV (8 ecosistemas: npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io y NuGet; unos 312 MB, consulta [Base de datos de vulnerabilidades](#base-de-datos-de-vulnerabilidades)). Nada sale por la red durante el análisis. El nivel de un hallazgo sale de la puntuación OSV de su grupo de vulnerabilidades (9,0 o más es crítico, de 7,0 a 8,9 alto, de 4,0 a 6,9 medio, menos de 4,0 o sin puntuación bajo), y un paquete malicioso (cualquier aviso `MAL-*`) es siempre crítico. Un manifiesto sin lockfile, un lockfile ilegible o que OSV-Scanner no leyó, y un ecosistema sin base de datos salen como `not_verified` con la corrección, nunca como `ok`. La antigüedad de la base de datos es la del ecosistema más antiguo entre los que usa el repositorio: más de 7 días añade un hallazgo bajo, y con el perfil `production` más de 30 días deja el conector en `not_verified`. Cada paquete vulnerable es un hallazgo propio, y su waiver exige `package` y `vulnerability`.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `dependencies.cve` | según la fuente | Una dependencia con una vulnerabilidad conocida en la base de datos de OSV. |
| `dependencies.outdated-database` | 🔵 | Una base de datos de vulnerabilidades sin conexión con más de 7 días. |

#### `supply-chain`: de dónde vienen las dependencias (sin herramienta externa)

Lee, sin red y sin ejecutar nada, los lockfiles de npm (`package-lock.json` y `npm-shrinkwrap.json` v2 y v3, `pnpm-lock.yaml` 5, 6 y 9), Cargo (`Cargo.lock`), Composer (`composer.lock`) y pip (`requirements*.txt`), las direcciones de repositorios y de `apply from` en todos los archivos `*.gradle` y `*.gradle.kts`, el Gradle Wrapper y los `package.json` del proyecto. Solo se lee el árbol de trabajo. La evidencia es el host, un recuento y nombres de paquetes, nunca la URL. Los hallazgos se agrupan: uno por archivo y host en los orígenes inseguros y desconocidos (en Gradle, uno por declaración), uno por archivo en los hashes ausentes y los scripts de instalación. Lo que esta comprobación no entiende como lo lee el gestor de paquetes (otro formato de lockfile, una línea u opción desconocida en `requirements*.txt`, una sección de nivel superior desconocida en `pnpm-lock.yaml`, una tabla desconocida en `Cargo.lock`, un campo desconocido dentro de un `resolution` de pnpm, anclas o claves de fusión de YAML, un origen sin host legible, una dirección de Gradle que no es un literal, un retorno de carro suelto en un archivo de Gradle, una carpeta del proyecto listada en un lockfile de npm o pnpm sin `package.json` (una carpeta de pnpm puede tener `package.yaml` o `package.json5`), un archivo por encima del límite de tamaño, que es de 8 MiB en `Cargo.lock`) sale como `not_verified`, así que un repositorio que lo use termina con código 2. Los demás campos desconocidos se ignoran: en los lockfiles JSON (npm, Composer), en las entradas de paquetes, snapshots e importadores de `pnpm-lock.yaml`, en las entradas `[[package]]` de `Cargo.lock`, como claves de nivel superior con un solo valor en esos dos archivos y como claves de las propiedades del Wrapper.

Límites: las versiones no se comparan con el manifiesto; un alias a otro paquete del registro oficial se acepta cuando lo declara la raíz, un workspace o una sustitución (override), y el declarado solo dentro del lockfile (dependencia de una dependencia) queda para revisión manual, sin ser un hallazgo (salvo los nombres `-cjs` de `string-width`, `strip-ansi` y `wrap-ansi`); los commits de un fork alcanzados por la dirección del repositorio original no se distinguen (npm, pnpm, Cargo, Composer); en una dirección de espejo sin `/-/` la ruta no se compara con el nombre del paquete; en los lockfiles v2 de npm la sección antigua `dependencies` no se lee; en pnpm, un `link:` a una carpeta fuera del repositorio se acepta; en Composer, un `dist` y un `source` en hosts de Git distintos, en un paquete de Packagist, quedan para revisión manual, pero cuando ambos se cambian por el mismo otro repositorio no se informa nada, la ruta de la dirección de descarga no se compara con el nombre del paquete y la sección `extra`, que leen los plugins, no se comprueba; en Gradle, `sourceControl` no se lee, un bloque `publishing` que envuelve `project.repositories` lo oculta, una función auxiliar que recibe la dirección como argumento (`addRepo("…")`) no se sigue, una dirección guardada en una variable y asignada a un repositorio fuera de `repositories` (`r.url = direccion`) no se ve, y en un bloque `x.apply { }`, o en uno dentro de `publishing`, solo se comprueba un `from` con una dirección literal.

Un espejo de la empresa o un repositorio adicional como JitPack es legítimo: acepte ese host con un waiver (`--host`).

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `supply-chain.insecure-source` | 🟠 | Un paquete o repositorio descargado por `http`, `ftp`, `svn` o `git` sin TLS, o un repositorio de Gradle con `allowInsecureProtocol`. |
| `supply-chain.unknown-source` | 🟡 | Un origen que no es el registro oficial del ecosistema. |
| `supply-chain.unpinned-git` | 🟡 | Una dependencia Git que no apunta a un commit. |
| `supply-chain.missing-integrity` | 🟡 | Una dependencia registrada sin hash (en pip, `==` sin `--hash`). |
| `supply-chain.wrapper-unverified` | 🟡 | Un Gradle Wrapper sin `distributionSha256Sum`, o con una distribución de otro host. |
| `supply-chain.install-script` | 🔵 | Un paquete, o el propio proyecto, que ejecuta un script al instalar (`preinstall`, `install`, `postinstall`). |

#### `licenses`: licencias (sin herramienta externa)

Lee el repositorio en Rust, sin herramienta externa y sin red. Reconoce la licencia del proyecto comparando el archivo de licencia con textos SPDX integrados en el binario. En análisis públicos también revisa las licencias de las dependencias (npm, Composer, Gradle, Maven y Cargo), los fragmentos CC-BY-SA sin autor ni fuente y los assets de terceros.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `licenses.missing-license` | 🟠 | Sin licencia, de modo que nadie puede usar el código ni contribuir a él legalmente. |
| `licenses.incompatible-dependency` | 🟠 🌐 | Dependencias con copyleft fuerte (GPL, AGPL) en un proyecto permisivo. |
| `licenses.cc-by-sa-without-attribution` | 🟡 🌐 | Fragmentos CC-BY-SA sin atribución. |
| `licenses.assets-without-notice` | 🟡 🌐 | Fuentes, íconos, audio o modelos de terceros sin un `NOTICE`. |
| `licenses.non-spdx` | 🟡 | Una licencia que no es un identificador SPDX reconocido. |
| `licenses.asset-without-origin` | 🔵 | Assets sin origen declarado. |

#### `personal-data`: datos personales y huella de infraestructura (sin herramienta externa)

Lee en Rust el árbol (archivos rastreados y no rastreados), el historial, los mensajes de commits y tags y las Git Notes, sin herramienta externa y sin red. Los valores encontrados nunca se imprimen: el informe solo muestra la regla, el lugar y un tipo enmascarado.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `personal-data.tax-id` | 🟠 | Números de CPF o CNPJ brasileños. |
| `personal-data.real-data-in-fixture` | 🟠 | Datos personales reales dentro de fixtures de pruebas. |
| `personal-data.pix-key` | 🟠 | Claves Pix, que identifican a una persona y pueden recibir pagos. |
| `personal-data.private-term` | 🟠 | Cualquier término de tu lista de bloqueo privada (guardada fuera de todo repositorio) que aparezca en el repositorio. |
| `personal-data.email` | 🟡 | Direcciones de correo personales. |
| `personal-data.phone` | 🟡 | Números de teléfono. |
| `personal-data.private-ip` | 🔵 | Direcciones IP privadas o de Tailscale que revelan la estructura de tu red. |
| `personal-data.user-path` | 🔵 | Rutas de usuario como `C:\Users\name`. |

#### `authors`: autores de los commits (sin herramienta externa)

Solo en repositorios públicos (`--public`). Lee los correos de autor, committer y tagger del historial y señala los que `allowed_git_emails` no permite, una vez por correo.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `authors.personal-email` | 🟡 🌐 | Direcciones de correo personales en commits públicos. |

#### La lista de bloqueo privada (denylist)

La regla `personal-data.private-term` y el validador `authors` necesitan tu **denylist privada**, un archivo YAML que es tuyo y **nunca va en un repositorio** (una copia incluida por error la señala `forbidden-files.owner-denylist`). repo-guard la lee solo en memoria y nunca la escribe en disco ni en un informe.

- **Dónde está:** `%LOCALAPPDATA%\repoguard\owner-denylist.yml` en Windows, `~/.config/repoguard/owner-denylist.yml` en Linux, o la ruta de la variable de entorno `REPOGUARD_DENYLIST`.
- **Correos que publica a propósito:** inclúyalos en `allowed_git_emails`. La regla `personal-data.email` también respeta esa lista, así que una dirección publicada no se señala en archivos, mensajes de commit ni notas. Los correos dentro de lockfiles (`Cargo.lock`, `package-lock.json`, `yarn.lock`, `composer.lock` y similares) no se revisan, porque son de terceros.
- **Campos:** `literals` (términos exactos, sin distinguir mayúsculas), `regex` (expresiones regulares) y `allowed_git_emails` (patrones de correos de commit que se pueden publicar).
- **Regex inválida:** una expresión regular que no compila es un error de configuración (código de salida 3), y el patrón no se repite en la salida.
- **Sin denylist:** un análisis público no puede demostrar que el repositorio esté libre de tus términos privados ni de correos personales en los commits, así que `personal-data` y `authors` aparecen como `not_verified` y el repositorio nunca recibe un "sí" para publicar.

```yaml
literals:
  - example-private-term
regex:
  - 'ACME-[0-9]{4}'
allowed_git_emails:
  - "*@users.noreply.github.com"
```

#### `ai-traces`: conversaciones con IA y rastros de sesión de agente (sin herramienta externa)

Lee en Rust el árbol (archivos rastreados y no rastreados), el historial, los mensajes de commit y de tag y las Git Notes, sin herramienta externa y sin red. La evidencia es solo el marcador, con la parte variable enmascarada (por ejemplo `claude.ai/share/[REDACTED]`): la conversación nunca llega al informe. Una etiqueta de prompt, frase de chat o nota de conversación citada entre comillas invertidas o comillas, como hace la documentación, no es un rastro; un enlace de conversación con ID se señala aunque esté citado, porque el enlace sigue abriendo. Un rastro dentro de una Git Note pasa a `ai-traces.git-notes`, y uno dentro de un mensaje de commit o de tag pasa a `ai-traces.commit-message`.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `ai-traces.transcript` | 🟠 | Transcripciones y volcados de sesiones de IA. |
| `ai-traces.prompt-envelope` | 🟠 | Envoltorios de prompt o de sistema (por ejemplo `<system-reminder>`) pegados en archivos. |
| `ai-traces.dialogue` | 🟠 | Diálogos `User:` / `Assistant:` pegados en el repositorio. |
| `ai-traces.conversation-link` | 🟠 | Enlaces públicos para compartir conversaciones con IA. |
| `ai-traces.git-notes` | 🟠 | Conversaciones guardadas en `refs/notes/*`. |
| `ai-traces.chat-phrase` | 🟡 | Frases típicas de respuestas de chat (menor confianza). |
| `ai-traces.commit-message` | 🟡 | Mensajes de commit con fragmentos de conversación. |
| `ai-traces.agent-trailer` | 🟡 🌐 | Trailers `Co-Authored-By` y `Generated with ...` de IA en commits públicos. |
| `ai-traces.conversation-note` | 🟡 🌐 | Notas internas como "decidido en la conversación". |

#### `hidden-text`: caracteres invisibles y bidireccionales (sin herramienta externa)

Lee en Rust el árbol (archivos rastreados y no rastreados), el contenido preparado con `git add` que difiere del archivo en disco y los mensajes de commit y de tag anotado, sin herramienta externa y sin red. No lee los archivos de commits anteriores ni las Git Notes. La evidencia es solo el nombre del carácter y cuántas veces aparece, nunca el texto de la línea. El BOM al inicio del archivo, los emojis unidos con U+200D, las banderas de subdivisiones formadas con etiquetas y los U+200C o U+200D fuera de letras latinas no son hallazgos. Una traducción legítima de derecha a izquierda puede usar controles de dirección: acéptela con una excepción para ese archivo.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `hidden-text.bidi-control` | 🟠 | Controles bidireccionales (U+202A a U+202E, U+2066 a U+2069) que hacen que el código en pantalla difiera del que se ejecuta. |
| `hidden-text.invisible-payload` | 🟠 | Texto oculto en caracteres de etiqueta o en 8 o más selectores de variación seguidos. |
| `hidden-text.zero-width` | 🟡 | U+200B, U+2060 o U+FEFF en medio de un texto, y U+200C o U+200D entre letras latinas. |

#### `metadata`: metadatos ocultos en imágenes, videos y documentos (sin herramienta externa)

Lee solo los metadatos de los archivos de abajo, en el árbol y en el historial, nunca los píxeles, el sonido ni el texto de los documentos. Los valores nunca se imprimen: la evidencia es un tipo enmascarado, como `[REDACTED:gps]`. Un archivo que no sigue su formato, que está cifrado, o que tiene una parte que el lector no puede abrir o supera un límite de lectura se lista en la cobertura y deja el conector `not_verified` parcial. En análisis públicos, las imágenes en `docs/` o enlazadas desde el README van a `manual_review`, como recordatorio para mirar las capturas.

| Archivos | Qué se lee |
|---|---|
| `.png`, `.jpg`, `.jpeg`, `.webp` | EXIF, XMP, chunks de texto de PNG y rutas locales en los demás bloques de metadatos |
| `.heic`, `.heif`, `.avif` | EXIF, XMP y el video de una foto en movimiento guardado en el archivo |
| `.mp4`, `.m4v`, `.mov` | Ubicación, autor, fabricante, modelo y número de serie del aparato, XMP |
| `.m4a` | Solo ubicación y rutas locales: el artista es de la música |
| `.pdf` | Diccionario Info, XMP sin comprimir y streams de metadatos y de objetos comprimidos con Flate |
| Office (`.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.ppsx`, `.ppsm`, `.dotx`, `.dotm`, `.xltx`, `.xltm`, `.potx`, `.potm`) | Autores, empresa, gerente, autores de comentarios y de cambios controlados, rutas en vínculos y las imágenes de dentro |
| OpenDocument (`.odt`, `.ods`, `.odp`, `.odg`, `.ott`, `.ots`, `.otp`) | Autores, autores de comentarios y de cambios controlados, rutas en vínculos y las imágenes de dentro |
| `.ipynb` (nbformat 4 o posterior) | Imágenes y PDF en Base64 en las salidas y los adjuntos de las celdas, `metadata.authors` y el nombre de usuario que Colab guarda en `executionInfo` |

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `metadata.gps` | 🟠 | Coordenadas GPS en los metadatos de fotos y archivos. |
| `metadata.author-serial-or-path` | 🟡 | Nombres de autor, números de serie o rutas locales en los metadatos de archivos. |

#### `privacy`: política de privacidad (sin herramienta externa)

En cualquier visibilidad, una app Android con un permiso sensible (SMS, notificaciones, ubicación) o un proyecto que usa Firebase necesita un `PRIVACY.md`, una sección de privacidad en el README o un enlace a una política de privacidad. En análisis públicos, todo proyecto necesita uno de ellos. La sección del README se reconoce por un título con la palabra privacidad en cualquiera de los cinco idiomas del README, seguido de algún texto; un título dentro de un bloque de código no cuenta. El enlace cuenta cuando apunta a un archivo de privacidad del repositorio, o cuando su texto es exactamente "Política de privacidad" (o lo mismo en otro idioma del README) y nada alrededor dice que la política es de otra persona o empresa.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `privacy.missing-policy` | 🟡 | Sin política de privacidad donde hace falta una. |

#### `android-manifest`, `android-build`, `android-webview` y `android-pipeline`: código fuente Android (sin herramienta externa)

Se ejecutan solo cuando se detecta la stack Android (un `AndroidManifest.xml`, o un `build.gradle(.kts)` que aplica `com.android.application`). Solo leen archivos fuente: Gradle nunca se ejecuta y nada del repositorio se ejecuta. Los conjuntos de fuentes de debug y de prueba (`src/debug/`, `src/<sabor>Debug/`, `src/test*/`, `src/androidTest*/`) se leen, pero nunca generan hallazgos, porque no van al release. Las carpetas de salida generada (`build/`, `.gradle/`) quedan fuera. Un valor que solo el build resuelve (variable, entrada del catálogo de versiones, placeholder del manifiesto, recurso `@bool/`) es un `not_verified` parcial con el motivo, nunca `ok` y nunca una suposición.

- **`android-manifest`** lee cada `AndroidManifest.xml` con un lector XML propio y pequeño. Un módulo es de app cuando su `build.gradle(.kts)` aplica el plugin de aplicación Android (ver `android-build`) o, sin archivo de build o con tipo indefinido, cuando su manifiesto tiene la actividad de inicio. Las comprobaciones de atributo ausente (`allowBackup`, `networkSecurityConfig`) solo se ejecutan en el manifiesto `main` de un módulo de app: los demás conjuntos se fusionan sobre él, y el manifiesto de una biblioteca se fusiona en el de la app. `allowBackup` sin definir cuenta como activado solo cuando `targetSdk` es menor que 31: desde Android 12, `adb backup` ya no copia los datos de la app, aunque la copia en la nube y la transferencia entre dispositivos siguen activadas por defecto. `targetSdk` viene del `build.gradle(.kts)` del módulo (el menor valor literal, para contar los sabores; `lint {}` y `testOptions {}` no cuentan), o de `<uses-sdk>` cuando Gradle no lo declara; cuando ninguno lo resuelve en un módulo de app, el `not_verified` dice si falta o si no es literal. El texto plano cuenta con `usesCleartextTraffic="true"` o con `cleartextTrafficPermitted="true"` en el `<base-config>` de la configuración de seguridad de red referenciada; una excepción en `<domain-config>` no es un hallazgo. Un componente está exportado cuando lo dice, cuando tiene un `<intent-filter>` con `targetSdk` menor que 31, o cuando es un `<provider>` sin `android:exported` con `targetSdk` menor que 17. Quedan fuera los componentes que deben estar exportados: la actividad de inicio, las actividades cuyos filtros son todos de inicio o de deep link real (`VIEW` + `BROWSABLE` + un `<data>` con esquema) y los receivers cuyos filtros solo tienen broadcasts que solo envía el sistema (`BOOT_COMPLETED`, `LOCKED_BOOT_COMPLETED`, `MY_PACKAGE_REPLACED`, `PACKAGE_REPLACED`, `TIMEZONE_CHANGED`, `TIME_SET`, `LOCALE_CHANGED`, `USER_PRESENT`); también los componentes con `android:permission` (o con `readPermission` y `writePermission`). Ese receiver sigue aceptando intents explícitos de cualquier app, así que su `onReceive` debe comprobar la acción. La evidencia es el atributo o el nombre del componente, nunca el contenido del archivo.
- **`android-build`** lee `build.gradle` y `build.gradle.kts` por sus bloques `{}`, tras quitar los comentarios, en tiempo lineal en el tamaño del archivo. Un módulo es de app cuando aplica `com.android.application`, o un alias o id de plugin con `application` en el nombre (`libs.plugins.android.application`, `androidApplication`, un convention plugin como `nowinandroid.android.application`); una declaración con `apply false` (el build de la raíz) no cuenta. La minificación y `targetSdk` solo se juzgan en módulos de app; un módulo de app sin bloque `release` o sin `targetSdk` en ese archivo es un `not_verified` parcial (puede venir de un convention plugin). Un módulo con bloque `android {`, o con manifiesto `main` que tiene `<application>`, cuyo tipo (app o biblioteca) no se puede decidir es un `not_verified` parcial que nombra el módulo, nunca un `ok` silencioso. Un bloque `release` sin `isMinifyEnabled` es un hallazgo, porque el valor por defecto del Android Gradle Plugin es desactivado. Una contraseña de firma se señala cuando un literal entre comillas sin `$` es su valor: solo, como reserva (`?: "…"`, `|| "…"`, `.orElse("…")`, `getOrElse { "…" }`, `getProperty(clave, "…")`), en una rama de `if/else`, `when` o del ternario, o concatenado (`+`); la cadena vacía sola no; la evidencia va enmascarada (`[REDACTED:storePassword]`). El mínimo de `targetSdk` es 35, la exigencia actual de Google Play. El mismo `not_verified` (archivo y ajuste) sale una sola vez.
- **`android-webview`** lee Kotlin y Java con patrones simples, fuera de comentarios y cadenas, en tiempo lineal en el tamaño del archivo. Para cada puente JavaScript lista los métodos `@JavascriptInterface` de la clase pasada, cuando está en el mismo archivo o en un archivo de la misma carpeta; si no, el hallazgo dice que la clase no se resolvió y un elemento va a `manual_review`. La depuración cuenta como protegida cuando un bloque que la rodea, la misma línea o un `if` en la línea anterior comprueba `BuildConfig.DEBUG` (sin `!`) o `FLAG_DEBUGGABLE` (sin comparar `== 0`). La comprobación de CSP lee el HTML de `src/<conjunto>/assets/` y de `res/raw/`, fuera de comentarios HTML, y señala un meta Content-Security-Policy con `'unsafe-inline'`, `'unsafe-eval'` o la fuente `*` en `default-src`, `script-src`, `connect-src` o `frame-src`.
- **`android-pipeline`** lee los workflows de GitHub Actions. Un job publica cuando usa `softprops/action-gh-release`, `actions/create-release`, `actions/upload-release-asset`, `ncipollo/release-action`, `r0adkll/upload-google-play`, `svenstaro/upload-release-action`, `marvinpinto/action-automatic-releases` o `wzieba/Firebase-Distribution-Github-Action`, o ejecuta `gh release create|upload` o `firebase appdistribution:distribute`. Un job que publica y genera o sube una variante debug (`assemble*Debug`, `bundle*Debug`, `*-debug.apk`) es `release-with-debug`; también el job que publica y descarga el artefacto de un job del que depende y que generó y subió una variante debug. Cuando el job genera debug, pero cada paso que publica nombra archivos literales que no son de debug, el caso va a `manual_review`. Una tarea debug ejecutada cuando un secreto o variable de firma (nombre con `KEYSTORE`, `SIGN`, `STORE_PASS`, `KEY_PASS` o `KEY_ALIAS`) está vacío o ausente (`if: secrets.X == ''`, `!env.X`, o una comprobación `-z`/`-n` del shell), en el job que publica o en un job del que depende, es `debug-fallback`; condiciones como `!env.ACT` no cuentan. En los mismos jobs, una línea del shell `<build o firma de release> || <tarea Gradle *Debug>` (`assemble*Release`, `bundle*Release`, `apksigner`, `jarsigner`) también es `debug-fallback`, sin condición de secreto. En un workflow que publica, un job que llama a un workflow reutilizable, o que ejecuta una tarea Gradle cuyo nombre sale de una expresión del workflow (`assemble${{ matrix.variant }}`), es un `not_verified` parcial que nombra el job. Sin ningún workflow, el conector queda omitido.

| Regla | Nivel | Objetivo |
|---|:---:|---|
| `android-manifest.debuggable` | 🔴 | `android:debuggable="true"` fuera de un conjunto de debug. |
| `android-manifest.cleartext` | 🟠 | HTTP en texto plano permitido por el manifiesto o por la configuración de red base. |
| `android-manifest.exported-without-permission` | 🟠 | Componentes exportados que cualquier app instalada puede activar. |
| `android-manifest.allow-backup` | 🟡 | `allowBackup` activado, de forma explícita o por defecto con `targetSdk` menor que 31. |
| `android-manifest.missing-network-security-config` | 🔵 | Sin `networkSecurityConfig` explícito. |
| `android-manifest.dangerous-permission` | ⚪ | Permisos peligrosos (SMS, ubicación, contactos, cámara, micrófono, registro de llamadas, almacenamiento, notificaciones). |
| `android-build.signing-password-in-git` | 🔴 | Contraseña de firma escrita como literal en `build.gradle(.kts)`. |
| `android-build.no-minify` | 🟡 | Build type release sin minificación. |
| `android-build.old-target-sdk` | 🟡 | `targetSdk` por debajo del mínimo de Google Play (35). |
| `android-build.lint-abort-disabled` | 🔵 | `abortOnError` o `checkReleaseBuilds` desactivado. |
| `android-webview.allow-file-access` | 🟠 | Acceso a archivos de la WebView activado (tres variantes). |
| `android-webview.debugging-outside-debug` | 🟠 | Depuración de la WebView activada sin protección de debug. |
| `android-webview.javascript-bridge` | 🟡 | Puente JavaScript, con los métodos `@JavascriptInterface` que expone. |
| `android-webview.file-scheme` | 🟡 | WebView que carga URLs `file://`. |
| `android-webview.weak-csp` | 🟡 | HTML embebido con una Content-Security-Policy débil. |
| `android-pipeline.release-with-debug` | 🔴 | Workflow que publica un Release generado con una tarea debug. |
| `android-pipeline.debug-fallback` | 🔴 | Workflow que genera debug cuando falta el secreto de firma, en lugar de fallar. |

Estos conectores son dueños de los hallazgos Android de Safe Anything (`mobile.android-debuggable`, `-allow-backup`, `-cleartext`, `-exported-provider`, `mobile.webview-js-bridge` y `-file-access`): `patterns` los descarta en los archivos que estos conectores leen, para que un problema salga una sola vez.

#### `github`: configuración del repositorio en GitHub (REST API de GitHub)

Se ejecuta solo cuando nombras el repositorio: `repoguard github check DUEÑO/REPO` o `repoguard scan --github DUEÑO/REPO` (`github.repo` en `.repoguard.yml` es el destino predeterminado solo de `github check` y `github content`). Lee la protección clásica de la rama predeterminada junto con sus rulesets efectivos, `security_and_analysis` (incluidos los patrones que no son de proveedor y la verificación de validez), las alertas de Dependabot, el permiso predeterminado del token de Actions, la política de aprobación de pull requests de forks, los runners self-hosted, los rulesets de las etiquetas de release `v*`, Immutable Releases, las claves de despliegue, los webhooks del repositorio, la exigencia de SHA en las actions y los colaboradores externos con escritura. En un informe público también comprueba code scanning en la rama predeterminada. Con `--public` también lista un inventario previo a la publicación y, cuando GitHub todavía dice que el repositorio es privado, busca issues, pull requests cerrados, comentarios y ejecuciones antiguas de Actions que se harían públicos con él. En un informe público, cuando hay ejecuciones de Actions, issues, pull requests o comentarios, también recuerda en `manual_review` que ejecutes `repoguard github content`; el recordatorio no cambia el veredicto.

- **Token:** `GH_TOKEN`, luego `GITHUB_TOKEN`, luego la salida de `gh auth token` (el binario `gh` se ejecuta con límite de tiempo y sin shell). La mayoría de las comprobaciones (protección clásica, alertas de Dependabot, permisos de Actions y exigencia de SHA, aprobación de forks, runners, Immutable Releases, `security_and_analysis`, configuración predeterminada de code scanning y claves de despliegue) necesitan `Administration: read` (token fine-grained), el alcance `repo` (token clásico) o un administrador. Los análisis de code scanning necesitan `Code scanning alerts: read`, los webhooks `Webhooks: read` (token clásico: `repo`) y la lista de colaboradores necesita acceso de escritura al repositorio (token fine-grained: `Metadata: read`; token clásico: `repo` y `read:org`); en un repositorio de organización, el usuario del token debe ser miembro de la organización. Los rulesets, los lenguajes del repositorio, issues, pull requests y ejecuciones de Actions funcionan con lectura. El token nunca aparece en un log, un error ni un informe.
- **Sin token o sin permiso:** cada ajuste que no se puede leer es un `not_verified` parcial que nombra el permiso que falta, nunca `ok`. Pesa en el veredicto con `production` y en `can_publish` con `--public`; con `standard`, solo un repositorio que no se pudo leer en absoluto deja el veredicto en `not_verified`.
- **Repositorio no indicado o inexistente:** sin destino, el informe termina con `GitHub not validated: not provided` (en el idioma del informe) y el veredicto no cambia. Un 404 significa "no existe" solo cuando el login del token (`GET /user`) es el propio dueño y el token es clásico con el alcance `repo` (cabecera `X-OAuth-Scopes`): el informe termina con `GitHub not validated: repository does not exist` y el veredicto no cambia. En los demás casos (sin token, otro login, dueño organización, token fine-grained o token solo con `public_repo`) puede que el token simplemente no vea el repositorio: el informe termina con `GitHub not validated: repository does not exist or the token cannot see it` y todo `github` queda `not_verified`. `github check` sale con al menos `2` siempre que no se validó nada.
- **Límites de plan y de visibilidad:** una función que GitHub no ofrece a este repositorio privado (la respuesta "Upgrade to GitHub Pro", Private Vulnerability Reporting y la aprobación de forks, que solo existen en repositorios públicos, o `security_and_analysis` ausente para un administrador) se informa con la función y el límite, nunca como permiso faltante: con `--public` es un `not_verified` parcial, así que `can_publish` nunca sale `yes` sin esa comprobación; en un informe privado va a `manual_review`. Los demás rechazos guardan el mensaje de GitHub (una línea, hasta 200 caracteres) y el endpoint en el motivo del `not_verified`; en claves de despliegue, webhooks y colaboradores, el mensaje de GitHub no se repite. Un rechazo que menciona SAML o SSO recibe un mensaje fijo que pide autorizar el token para la organización.
- **Recuentos:** las listas paginadas por cursor (como issues) se leen página a página; pasado el tope de 10 páginas, el recuento sale como `≥N`.
- **Visibilidad:** sin `--public`/`--private` y sin `visibility:` en `.repoguard.yml`, se usa la visibilidad que informa GitHub.
- **Plan gratuito:** en un repositorio privado de una cuenta gratuita, la protección de ramas y los rulesets no se aplican; eso se informa una vez como `github.plan-without-protection` en lugar de las reglas de rama.
- **Code scanning (solo en informes públicos):** basta la configuración predeterminada activada, o un análisis sin error, de cualquier herramienta, en la rama predeterminada en los últimos 90 días. El hallazgo exige leer la configuración predeterminada como no activada, que no haya un análisis así y un lenguaje que CodeQL analice. En un repositorio privado comprobado con `--public` sin Code Security, es un límite, no un hallazgo.
- **Claves de despliegue, webhooks, SHA, colaboradores:** un webhook se señala cuando no está inactivo y usa `http://`, no verifica TLS o no tiene secreto. El informe da el id de la clave o del webhook, o el número de colaboradores, nunca la URL, el título de la clave ni un login. La exigencia de SHA no se señala cuando Actions está desactivado o solo permite actions del propio dueño. En un repositorio personal cuenta todo colaborador distinto del dueño; las invitaciones pendientes no se cuentan. No se leen los webhooks ni los secrets de la organización.
- **Su correo de commit:** todo informe público que lee GitHub pide en `manual_review` activar "Keep my email addresses private", que repo-guard no puede leer. Este recordatorio no cambia el veredicto.
- **Waivers:** `target: github` cubre estos hallazgos, y un waiver con `id: github` y `target: github` cubre sus `not_verified`.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `github.self-hosted-runner` | 🔴 🌐 | Runners autoalojados registrados en un repositorio público. |
| `github.unprotected-branch` | 🟠 | Rama predeterminada sin protección. |
| `github.force-push-allowed` | 🟠 | Force push permitido en la rama protegida. |
| `github.secret-scanning-disabled` | 🟠 | Secret scanning desactivado. |
| `github.push-protection-disabled` | 🟠 | Push protection desactivado, de modo que no se bloquean los pushes con secretos conocidos. |
| `github.history-outside-git` | 🟠 🌐 | Issues, PRs, comentarios y logs de Actions que se harían públicos junto con el repositorio. |
| `github.branch-deletion-allowed` | 🟡 | La rama protegida se puede eliminar. |
| `github.missing-status-checks` | 🟡 | Sin status checks obligatorios antes de hacer merge. |
| `github.dependabot-disabled` | 🟡 | Alertas y actualizaciones de seguridad de Dependabot desactivadas. |
| `github.actions-token-write` | 🟡 | `GITHUB_TOKEN` con acceso de escritura por defecto. |
| `github.fork-pr-without-approval` | 🟡 🌐 | Workflows de PRs desde forks que se ejecutan sin aprobación. |
| `github.pvr-disabled` | 🟡 🌐 | Private Vulnerability Reporting desactivado. |
| `github.unprotected-release-tags` | 🟡 🌐 | Etiquetas de release que se pueden mover a otro código. |
| `github.plan-without-protection` | 🟡 | Un repositorio privado en un plan gratuito, donde no se aplica la protección de ramas. |
| `github.code-scanning-disabled` | 🟡 🌐 | Ningún code scanning activo en la rama predeterminada. |
| `github.deploy-key-write` | 🟡 | Una clave de despliegue con acceso de escritura. |
| `github.insecure-webhook` | 🟡 | Un webhook por `http://`, sin verificación TLS o sin secreto. |
| `github.secret-scanning-without-extras` | 🔵 🌐 | Secret scanning sin patrones personalizados ni comprobaciones de validez. |
| `github.mutable-releases` | 🔵 🌐 | Releases cuyos binarios se pueden reemplazar después de publicarse. |
| `github.sha-pinning-not-required` | 🔵 | No se exige fijar las actions a un SHA de commit. |
| `github.human-review` | ⚪ | No se exige revisión humana antes de hacer merge. |
| `github.outside-collaborators` | ⚪ | Cuántos colaboradores externos pueden escribir. |
| `github.inventory.*` | ⚪ 🌐 | Inventario previo a la publicación: `actions-runs`, `issues`, `pull-requests`, `comments`, `wiki` y `pages` (solo lo que existe). |

#### `github-content`: lo que se publica fuera de Git

Se ejecuta con `repoguard github content DUEÑO/REPO` (`github.repo` de `.repoguard.yml` es el destino por defecto). Descarga en una carpeta temporal lo que el repositorio publica fuera de Git, busca secretos con Gitleaks y los términos de la lista privada, y borra la carpeta. Un hallazgo indica el tipo de elemento, su enlace, el tipo de secreto y el número de líneas, nunca el valor, el término ni el texto.

- **Qué lee:** issues y pull requests (título y texto), sus comentarios, comentarios de revisión, revisiones y comentarios de commit, Releases (nombre, texto, etiqueta, nombres y rótulos de los archivos, y el contenido de los archivos de texto) y los logs de los jobs de las ejecuciones más nuevas de Actions.
- **Qué no lee:** Discussions, la wiki, Projects, artefactos de workflow, resúmenes y anotaciones de job, historial de ediciones, elementos borrados, labels, milestones, títulos de ejecución, nombres de jobs, nombres de ramas, el interior de archivos comprimidos e imágenes. Los archivos de Release comprimidos y binarios se cuentan en un elemento de `manual_review` que cita hasta 20 (nombre o id, y tamaño); como no se leyeron, el resumen de seguridad queda entonces como mucho en `safe_with_remarks`, y eso por sí solo deja el código de salida en `0`.
- **Token:** los mismos orígenes que `github check`, enviado solo a `api.github.com`; la descarga de un log se redirige a un host de logs de GitHub, sin el token. Un token fine-grained necesita `Metadata: read`, `Issues: read`, `Pull requests: read`, `Contents: read` y `Actions: read`; un token clásico no necesita ningún alcance en un repositorio público y necesita `repo` en uno privado. Las Releases en borrador solo las ve un token que puede escribir en el repositorio. Sin token, GitHub permite 60 peticiones por hora y ningún log.
- **Peticiones y tiempo:** una para el repositorio, una por cada 100 elementos de cada lista, una por pull request (revisiones), una por ejecución de Actions (jobs), una por job (log) y una por archivo de Release. Las descargas se detienen a los 8 minutos y la comprobación entera a los 10.
- **Límites:** hasta 100 páginas por lista, `--runs` ejecuciones (por defecto 50), `public_releases` Releases (por defecto 20, como máximo 100), 100 MB por log o archivo de Release y 1 GiB por ejecución del comando. Lo que no se leyó sale como `not_verified`, nunca `ok`, y pesa en todos los perfiles. Lo que un límite dejó fuera se cuenta por tipo en un elemento (`actions-run` para ejecuciones no revisadas, `actions-log` para logs), y una lista cortada en el tope de páginas tiene su propio elemento. Un waiver con `id: github-content` y `scope: repository` acepta solo esos dos. No acepta lo que dejaron fuera el tiempo, el límite de peticiones de la API o un error, una lista que no se pudo leer o fue rechazada, un texto en el que no se pudo buscar, ni la falta de Gitleaks o de la lista privada. Por eso un repositorio con más ejecuciones que `--runs` sale con `2` hasta que subas el número o des el waiver.
- **Búsqueda por lotes:** Gitleaks se ejecuta sobre el texto descargado por lotes. Un lote que falla (por ejemplo, con demasiados hallazgos) se informa como elementos en los que no se buscaron secretos, y los demás lotes siguen valiendo. La búsqueda de términos privados se ejecuta antes que Gitleaks, durante 3 minutos como máximo y como máximo la mitad del tiempo que queda; lo que cualquiera de las dos búsquedas no alcanzó a tiempo sale como `not_verified`.
- **Falta la herramienta o la lista:** sin Gitleaks, la búsqueda de secretos es `not_verified`. Sin la lista privada, un repositorio público queda `not_verified` en el lado de la publicación, y uno privado recibe un elemento en `manual_review`.
- **Waivers:** `file:` recibe la ubicación que muestra el hallazgo, como `issues/12#issuecomment-34`, y cubre solo ese elemento.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `github-content.secret` | 🔴 | Un secreto en un issue, pull request, comentario, revisión, Release o log de Actions. |
| `github-content.private-term` | 🟠 | Un término de la lista privada en ese contenido. |

#### `android-artifact`: APK y AAB publicados (sin herramienta externa; `apksigner` opcional)

Lee lo que los usuarios instalan de verdad, no el código: el APK o AAB publicado. Se ejecuta con `repoguard artifact check ARCHIVO.apk|ARCHIVO.aab` (varios archivos a la vez) y con `scan --github DUEÑO/REPO` o `artifact check --github DUEÑO/REPO` en un proyecto Android, que leen los assets APK y AAB del último Release de GitHub. Un `scan` sin conexión normal nunca busca artefactos, y nunca en `build/`: ahí queda `skipped` (`poc`, `standard`) o `not_verified` (`production`) con "ningún artefacto evaluado".

- **Qué lee:** el manifiesto binario (APK) o el manifiesto en protobuf (AAB), el APK Signing Block (esquemas v2 y v3), los archivos de la firma v1 en `META-INF/` y el certificado de firma. Todo el análisis se hace dentro de repo-guard, con límites de tamaño, entradas, profundidad y tasa de compresión; un artefacto que no se pudo leer es un `not_verified` parcial, nunca `ok`.
- **Firma:** el certificado se lee y se compara con el certificado de depuración de Android (`CN=Android Debug`). La firma en sí se verifica con `apksigner verify` cuando las build-tools del Android SDK están instaladas (`PATH`, `ANDROID_HOME` o `ANDROID_SDK_ROOT`; en Windows ejecuta `java -jar lib/apksigner.jar`, así que también necesita Java). Sin ellas, y siempre para un AAB, el informe dice "certificado leído, firma no verificada criptográficamente" como `not_verified` parcial. `doctor` muestra si se encontró `apksigner`; repo-guard nunca lo descarga.
- **Releases de GitHub:** los assets se descargan en una carpeta temporal que se borra al final, hasta 300 MiB por asset y 1 GiB por ejecución, y el token solo se envía a `api.github.com` (la redirección de la descarga solo va a los hosts de descarga de GitHub, sin el token). En análisis públicos también lee los Releases más recientes (`public_releases` en `.repoguard.yml`, 20 por defecto, 100 como máximo) para `insecure-old-release`.
- **Desfase:** `outdated` compara `versionCode` y `versionName` del artefacto con los literales del `defaultConfig` del módulo de la app. Cuando uno de los dos lados es desconocido, lo dice en la cobertura en lugar de adivinar.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `android-artifact.debug-certificate` | 🔴 | Un artefacto publicado y firmado con el certificado de depuración. |
| `android-artifact.debuggable` | 🔴 | Un artefacto publicado que es depurable. |
| `android-artifact.missing-v2-v3-signature` | 🟠 | Un APK firmado solo con el esquema v1. |
| `android-artifact.insecure-old-release` | 🟠 🌐 | Releases públicos antiguos que siguen siendo inseguros y que todavía se pueden descargar. |
| `android-artifact.allow-backup` | 🟡 | Un APK o AAB publicado con `allowBackup`. |
| `android-artifact.outdated` | 🔵 | Un artefacto publicado que difiere del código actual. |

---

## 🏗️ Arquitectura y flujo de datos

```mermaid
flowchart TD
    subgraph Repo ["Repositorio analizado (solo lectura)"]
        Tree["Árbol actual"]
        History["Historial de commits"]
        Notes["Git Notes"]
    end

    subgraph Core ["repo-guard"]
        Scope["Lector de alcance (gix, en proceso)"]
        Detect["Detección de stack"]
        Native["Conectores nativos (Rust)"]
        Mat["Copia temporal del alcance"]
        Tools["Herramientas externas (versión fija + SHA-256)"]
        Policy["Política: perfil, visibilidad, waivers"]
    end

    subgraph Out ["Salida"]
        Report["Informe: texto / JSON / Markdown"]
        Exit["Veredicto + código de salida"]
    end

    Tree & History & Notes --> Scope
    Scope --> Detect
    Detect --> Native
    Detect --> Mat
    Mat -->|"aislado, sin conexión, con límite de tiempo"| Tools
    Native --> Policy
    Tools --> Policy
    Policy --> Report
    Policy --> Exit
```

- **Lenguaje:** Rust (edición 2024, MSRV 1.95)
- **Acceso a Git:** [gix](https://github.com/GitoxideLabs/gitoxide); el binario `git` nunca se invoca
- **Catálogo de reglas:** un `conector.yml` por conector, compilado dentro del binario por `build.rs`
- **Herramientas externas:** cada una se ejecuta con un entorno limpio, un límite de tiempo y una salida acotada, desde una carpeta de trabajo vacía fuera del repositorio analizado
- **Diseño:** la justificación, los principios y las decisiones están en [docs/design.md](docs/design.md) (en inglés)

---

## 📦 Descarga y primeros pasos

### Instalar desde un Release

Cada [Release de GitHub](https://github.com/dellanio/repo-guard/releases) incluye un binario ya compilado para Windows x64 (`.zip`), Linux x64 y Linux ARM64 (`.tar.gz`), además de `SHA256SUMS`, un SBOM CycloneDX (`.cdx.json`) y una atestación de procedencia de la compilación. El archivo contiene una carpeta con el binario `repoguard` (`repoguard.exe` en Windows), `LICENSE` y `NOTICE`.

Windows x64 (PowerShell): descarga, comprueba el SHA-256 con `SHA256SUMS` y descomprime.

```powershell
# La versión más reciente; ajusta el destino a tu plataforma.
$v = (Invoke-RestMethod "https://api.github.com/repos/dellanio/repo-guard/releases/latest").tag_name.TrimStart("v")
$t = "x86_64-pc-windows-msvc"
$base = "https://github.com/dellanio/repo-guard/releases/download/v$v"
Invoke-WebRequest "$base/repoguard-$v-$t.zip" -OutFile "repoguard-$v-$t.zip"
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
# Compara con la línea correspondiente de SHA256SUMS
$expected = ((Select-String -Path SHA256SUMS -Pattern "repoguard-$v-$t.zip").Line -split "\s+")[0]
$actual = (Get-FileHash "repoguard-$v-$t.zip" -Algorithm SHA256).Hash
if ($expected -ne $actual) { throw "el SHA-256 no coincide" }
Expand-Archive "repoguard-$v-$t.zip" -DestinationPath .
.\repoguard-$v-$t\repoguard.exe --version
```

Linux x64 o ARM64 (bash): descarga, comprueba e instala.

```bash
# La versión más reciente; ajusta el destino a tu plataforma.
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

Las URL apuntan al Release de la versión en `$v` / `v`, y el nombre de los archivos lleva esa versión. Los comandos anteriores toman el Release más reciente; para instalar otro, pon su número en `$v` / `v`, por ejemplo `1.1.0` (consulta la [página de Releases](https://github.com/dellanio/repo-guard/releases)).

Comprueba dónde y cómo se compiló el archivo, con el [GitHub CLI](https://cli.github.com/) (el nombre del archivo debe ser el del que descargaste):

```bash
gh attestation verify "repoguard-$v-$t.tar.gz" --repo dellanio/repo-guard
```

Después pon el binario `repoguard` en tu `PATH` y ejecuta `repoguard --version`.

### Compilar desde el código fuente

Para compilar necesitas Rust estable 1.95 o posterior.

```powershell
git clone https://github.com/dellanio/repo-guard.git
cd repo-guard
cargo build --release
```

El binario es `target/release/repoguard` (`repoguard.exe` en Windows). Ponlo en tu `PATH` y comprueba la versión:

```powershell
repoguard --version
```

### Herramientas externas

Algunos conectores necesitan herramientas externas. Hoy son Gitleaks (`secrets`), Opengrep (`sast` y la parte de código de `secure-defaults`), Safe Anything (`patterns`), zizmor y actionlint (`actions`), y OSV-Scanner (`dependencies`, un único binario de unos 59 MB). Instala lo que falte para tu plataforma (`doctor --install` descarga las seis):

```powershell
repoguard doctor --install
```

`doctor --install` descarga por HTTPS solo las herramientas que faltan, comprueba el SHA-256 del manifiesto integrado antes de abrir el paquete y no instala nada si el hash no coincide. No necesita permisos de administrador. Opengrep es la más pesada: unos 160 MB de descarga en Linux y unos 200 MB descomprimida en Windows (a partir de un zip de 44 MB). También obtiene las bases de datos de vulnerabilidades de OSV que falten (consulta más abajo).

| Ajuste | Valor |
|---|---|
| Carpeta de herramientas en Windows | `%LOCALAPPDATA%\repoguard\tools` |
| Carpeta de herramientas en Linux | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | Cambia la carpeta de herramientas. Solo rutas absolutas: una ruta relativa se resolvería respecto a la carpeta actual, que podría ser el repositorio analizado. |
| Herramienta encontrada en el `PATH` | Se ignora. Solo cuenta la copia del manifiesto; cualquier otra versión se considera ausente. |

Si falta una herramienta, `scan` avisa por stderr y continúa. Los conectores afectados quedan como `not_verified`, nunca como `ok`:

```
Missing 1 tool: gitleaks (secrets)
→ run: repoguard doctor --install
```

### Base de datos de vulnerabilidades

`dependencies` lee una copia local de la base de datos de OSV: un zip por ecosistema (npm, PyPI, Go, Packagist, Maven, RubyGems, crates.io y NuGet), unos 312 MB en total. `doctor --install` descarga los zips que falten y `repoguard doctor --update-db` actualiza todos. `doctor` muestra la antigüedad de la base de datos. `scan` avisa cuando tiene más de 7 días, y con `--profile production` el conector queda en `not_verified` cuando tiene más de 30 días.

| Ajuste | Valor |
|---|---|
| Carpeta de la base de datos en Windows | `%LOCALAPPDATA%\repoguard\osv-db` |
| Carpeta de la base de datos en Linux | `~/.local/share/repoguard/osv-db` |
| `REPOGUARD_OSV_DB_DIR` | Cambia la carpeta de la base de datos. Solo rutas absolutas, por la misma razón que `REPOGUARD_TOOLS_DIR`. |

Un ecosistema que el repositorio usa y que no tiene base de datos sale como `not_verified`, con `repoguard doctor --update-db` como corrección, nunca como `ok`.

Antes de ejecutar los conectores, `scan` avisa en stderr cuando el repositorio tiene un lockfile de un ecosistema sin base de datos. Nunca descarga nada.

---

## ⌨️ Comandos principales

```powershell
# Analiza la carpeta actual e imprime un informe en texto
repoguard scan

# Evalúa el repositorio como público (o a punto de serlo)
repoguard scan --public

# JSON para herramientas, Markdown para el resumen de un paso de CI
repoguard scan --format json --out report.json
repoguard scan --format markdown

# Perfil más estricto, que hace fallar la compilación con hallazgos medios o peores
repoguard scan --profile production --fail-on medium

# Muestra los stacks detectados y qué conectores se ejecutarían
repoguard detect

# Explica una regla: por qué importa, cómo corregirla, cómo verificarla, fuentes
repoguard explain secrets.secret-in-history

# Revisa la configuración del repositorio en GitHub (necesita GH_TOKEN, GITHUB_TOKEN o gh auth login)
repoguard github check DUEÑO/REPO
repoguard github check DUEÑO/REPO --public

# Buscar secretos y términos privados en issues, pull requests, comentarios, revisiones, Releases y logs de Actions
repoguard github content DUEÑO/REPO
repoguard github content DUEÑO/REPO --runs 200

# Analiza y valida GitHub en el mismo informe (la única forma de que scan use la red)
repoguard scan --public --github DUEÑO/REPO

# Revisar artefactos Android publicados, locales o del último Release de GitHub
repoguard artifact check app-release.apk app-release.aab
repoguard artifact check --github DUEÑO/REPO --public

# Crea un .repoguard.yml con el perfil, la visibilidad y el repositorio de GitHub
repoguard init --profile standard --private

# Registra una excepción con plazo (90 días como máximo)
repoguard waiver add --rule hygiene.missing-security-md --repository-scope --reason "Internal tool" --author "your-name" --expires-on 2027-03-01

# Excepción para una dependencia vulnerable (package y vulnerability son obligatorios)
repoguard waiver add --rule dependencies.cve --file package-lock.json --package example-package --vulnerability GHSA-xxxx-xxxx-xxxx --reason "No fixed version yet" --author "your-name" --expires-on 2027-03-01
# Excepción para un host de origen de dependencia (--host es obligatorio)
repoguard waiver add --rule supply-chain.unknown-source --file package-lock.json --host npm.example.com --reason "Espejo de la empresa" --author "su-nombre" --expires-on 2027-03-01

# Muestra las herramientas instaladas y ausentes, la lista de bloqueo, y el perfil y la visibilidad efectivos
repoguard doctor

# Dice qué dejaría sin verificar un scan, sin ejecutarlo ni usar la red
repoguard doctor --check

# Descarga o actualiza la base de datos de vulnerabilidades de OSV (8 ecosistemas, unos 312 MB)
repoguard doctor --update-db
```

### Opciones de `scan`

| Opción | Descripción |
|---|---|
| `[PATH]` | Repositorio que se va a analizar (por defecto: `.`) |
| `--public` · `--private` | Visibilidad con la que se evalúa. Las reglas solo para repositorios públicos (🌐) se ejecutan con `--public`. |
| `--profile <poc\|standard\|production>` | Perfil de política (por defecto: `standard`, o el de `.repoguard.yml`) |
| `--format <text\|json\|markdown>` | Formato del informe (por defecto: `text`) |
| `--out <file>` | Escribe el informe completo en un archivo e imprime solo el resumen |
| `--fail-on <critical\|high\|medium\|low\|never>` | Cambia solo el umbral del código de salida |
| `--github <OWNER/REPO>` | Valida también la configuración del repositorio en GitHub (consulta el conector `github` más arriba). Sin ella, `scan` sigue sin conexión |
| `--lang <en\|pt-BR\|es\|fr\|zh-CN>` | Idioma del informe y de los mensajes (opción global, vale en cualquier comando; por defecto `en`). Consulta [Idioma del informe](#idioma-del-informe) |

### Opciones de `doctor --check`

`repoguard doctor [PATH] --check` muestra, para cada conector, si se ejecutaría, no se ejecutaría (y por qué) o no se aplica, con las mismas reglas que `scan`. Comprueba las herramientas y su permiso de ejecución, la base OSV de cada ecosistema que usa el repositorio, la denylist y la carpeta temporal. No ejecuta conectores ni usa la red. Acepta `--profile`, `--public` · `--private` y `--format <text|json>`. Sale con `0` si la cobertura sería completa, `2` si sería parcial y `3` ante un error de configuración. Lo que depende del contenido de los archivos (ilegibles o demasiado grandes, una herramienta que falla) solo aparece en `scan`. Sin `--check`, `doctor` funciona como antes.

### Opciones de `github check`

`repoguard github check [OWNER/REPO]` acepta `--path <carpeta>` (de donde se lee `.repoguard.yml`, por defecto `.`), `--public` · `--private`, `--profile`, `--format`, `--out` y `--fail-on`, como `scan`. Su informe tiene el mismo formato, con la cobertura local vacía (`"history": "not_scanned"`).

### Opciones de `github content`

`repoguard github content [OWNER/REPO]` acepta las opciones de `github check` y además `--runs <N>`: de cuántas de las ejecuciones más nuevas de Actions se leen los logs (por defecto 50, de 0 a 1000).

### Opciones de `artifact check`

`repoguard artifact check [ARCHIVO...]` recibe archivos APK y AAB y `--github <DUEÑO/REPO>` (al menos uno de los dos), además de `--path <carpeta>` (de donde se leen `.repoguard.yml` y el código que usa `outdated`, por defecto `.`), `--public` · `--private`, `--profile`, `--format`, `--out` y `--fail-on`, como `scan`. Su informe tiene el mismo formato, solo con `android-artifact` y la cobertura local vacía (`"history": "artifact_only"`). Cuando un artefacto no se pudo leer o solo se verificó en parte (por ejemplo, sin `apksigner`), el resumen de seguridad es `not_verified`, nunca `safe`, y el código de salida es al menos `2` (`0` con `--fail-on never`).

### Perfiles

| Perfil | Bloquea desde | Conectores obligatorios |
|---|---|---|
| `poc` | 🔴 Crítica | `secrets` y `forbidden-files` |
| `standard` *(por defecto)* | 🟠 Alta | todos los conectores que aplican a los stacks detectados |
| `production` | 🟡 Media | todos los conectores |

### Códigos de salida

| Código | Significado |
|:---:|---|
| `0` | `safe` (seguro) o `safe_with_remarks` (seguro con observaciones) |
| `1` | `unsafe` (inseguro), `can_publish = no`, o un error administrativo |
| `2` | `not_verified` (no verificado), sin motivo para `1` |
| `3` | Error de uso o un error interno de repo-guard |

`1` prevalece sobre `2`. Una verificación desactivada con `disabled:` o archivos ocultos con `ignored:` también dan `2`, salvo que un waiver los cubra.

### Formatos de informe

`text` es para personas, `markdown` encaja en un pull request o en el resumen de un paso de CI, y `json` es para herramientas. El JSON incluye `"schema_version": 3`: `manual_review` (elementos que revisar a mano) es una lista de objetos con `validator`, `what`, `reason`, `file` y `line`, y `missing_tools` enumera las herramientas ausentes con `tool`, `version` y `connectors`. También incluye `"language"` y campos `code` estables (consulta [Idioma del informe](#idioma-del-informe)). `coverage_status` (`complete` o `partial`) dice si quedó sin hacer alguna verificación obligatoria del perfil (o, en público, una de la que depende `can_publish`); `coverage_gaps` enumera cada laguna con `validator`, `code`, `required`, `how_to_resolve` y `accepted` (por un waiver); `missing_databases` enumera los ecosistemas sin base OSV; cada validador tiene `partial` (se ejecutó, pero dejó algo sin verificar) y `findings_omitted` (hallazgos recortados de la lista).

Todos los campos, las tablas de `outcome` y `exit_code` y el JSON de error están en [docs/json-schema.md](docs/json-schema.md) (en inglés). Un agente decide con `outcome`.

### Idioma del informe

El informe, los textos de las reglas y los mensajes de la CLI salen en **inglés** por defecto. Puedes pedir portugués de Brasil (`pt-BR`), español (`es`), francés (`fr`) o chino simplificado (`zh-CN`). Gana la primera opción que exista:

1. `--lang <código>`, opción global que funciona en cualquier comando;
2. la variable de entorno `REPOGUARD_LANG` (vacía cuenta como no definida);
3. `language:` en el `.repoguard.yml` del repositorio;
4. `en`.

```bash
repoguard scan . --lang es                 # 1. opción, en cualquier comando
REPOGUARD_LANG=fr repoguard scan .         # 2. variable de entorno
repoguard scan .                           # 3. "language: pt-BR" en ./.repoguard.yml
```

```yaml
# .repoguard.yml
profile: standard
visibility: public
language: pt-BR   # en (por defecto), pt-BR, es, fr o zh-CN
```

Los códigos ignoran mayúsculas y aceptan `_` en lugar de `-` (`pt_br` funciona). Un valor desconocido, en la opción, la variable o el archivo, es un error de uso: código de salida 3, con la lista de códigos aceptados. repo-guard no mira el idioma del sistema operativo. `doctor` y `explain` también leen `language:` del `.repoguard.yml` del repositorio, el mismo archivo que usa `scan`.

El idioma cambia solo el texto escrito para personas. Las claves del JSON, los ids de regla, los valores de enum, el veredicto, el `id` de los hallazgos y los códigos de salida son iguales en cualquier idioma. El JSON incluye `"language"` justo después de `"schema_version"`, y cada elemento con texto dinámico lleva un `code` estable (`not_verified[].code`, `manual_review[].code`, `coverage.excluded[].code`, `validators[].reason_code`, `findings[].evidence_code` y `remarks`, una lista de `{code, text}`), de modo que las herramientas nunca tienen que comparar palabras traducidas:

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

`--help` sigue en inglés, igual que `how_to_verify` (es un comando que ejecutar). Las traducciones se hicieron con ayuda de IA y aceptan correcciones por pull request: edita `src/i18n/<código>.yml` o `src/conectores/<id>/texts.<código>.yml` (consulta [Translating](docs/connectors.md#translating), en inglés). Un texto que falta en un idioma sale en inglés.

---

## 🔒 Seguridad y modelo de privacidad

- **Solo lectura:** repo-guard nunca ejecuta código, scripts, hooks ni archivos de compilación del repositorio analizado, y nunca invoca el binario `git` (solo Safe Anything lo invoca, y Opengrep puede invocarlo, ambos confinados a la copia; consulta las Limitaciones).
- **Análisis sin conexión:** `scan` no abre conexiones de red. `doctor` es el único comando que usa la red (`--install` y `--update-db`), y solo obtiene las URLs del manifiesto integrado y los zips de la base de datos de OSV desde `osv-vulnerabilities.storage.googleapis.com`.
- **Descargas verificadas:** solo HTTPS, un tope de 200 MiB para las herramientas, el SHA-256 comprobado antes de extraer y una instalación atómica. Los zips de la base de datos de OSV no tienen checksum publicado (consulta Limitaciones).
- **Herramientas aisladas:** las herramientas externas se ejecutan con el entorno vacío, un límite de tiempo de 100 segundos, topes de salida de 64 MiB y una carpeta de trabajo fuera del repositorio analizado.
- **Secretos ocultos:** el resultado de Gitleaks que lee repo-guard nunca contiene los valores de los secretos. Ningún formato de informe muestra rutas absolutas.
- **Sin telemetría:** no se envía nada a ninguna parte. La lista de bloqueo privada se queda en tu máquina (`%LOCALAPPDATA%\repoguard\owner-denylist.yml` en Windows, `~/.config/repoguard/owner-denylist.yml` en Linux, o `REPOGUARD_DENYLIST`).

---

## 🛠️ Compilación y pruebas

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Las pruebas que ejecutan las herramientas reales (Gitleaks, Opengrep, Safe Anything, zizmor, actionlint y OSV-Scanner) solo corren con `REPOGUARD_TEST_TOOLS=1`, después de `repoguard doctor --install` (que también descarga la base de datos de OSV). CI ejecuta los mismos pasos en Windows y Linux, luego analiza este repositorio con el propio repo-guard y publica el informe en el resumen de la ejecución. Consulta [CONTRIBUTING](CONTRIBUTING.md). Los cambios de cada versión están en el [CHANGELOG](CHANGELOG.md) (en inglés).

---

## ⚠️ Limitaciones

- Hoy se ejecutan todos los conectores. `github` solo se ejecuta con `github check` o `scan --github`, `github-content` solo con `github content`, y `android-artifact` solo con `artifact check` o `scan --github`.
- Los conectores de código fuente Android son heurísticos. `android-webview` no ve una protección escrita como retorno anticipado (`if (!BuildConfig.DEBUG) return`) o como el `else` de una comprobación negada, así que la señala como sin protección; encuentra la clase del puente solo en el mismo archivo o carpeta; un HTML sin ninguna CSP no es un hallazgo. `android-build` no sigue valores a través de variables, bloques `ext` o convention plugins (salen como `not_verified`), no ve un ajuste de una línea como `android.buildTypes.release.minifyEnabled = false` y no lee `gradle.properties`. `android-manifest` lee los manifiestos fuente, no el fusionado: no ve los manifiestos de bibliotecas fusionados en el build, y un manifiesto `release` que sobrescribe un atributo de `main` con `tools:replace` no borra el hallazgo de `main`. Un receiver exento por escuchar solo broadcasts del sistema sigue recibiendo `Intent` explícitos de otras apps, así que su `onReceive` debe comprobar la acción; el conector no lee el código para confirmarlo. `android-pipeline` solo lee GitHub Actions y no sigue workflows reutilizables ni scripts.
- En el código de la aplicación, `secure-defaults` solo ve la configuración de TLS escrita en el propio código. Un valor leído cuando el programa se ejecuta (una variable de entorno, un archivo de configuración) no se revisa. Esto incluye una lista de grupos de intercambio de claves leída de una variable de entorno.
- `secure-defaults` no sigue un `include` relativo a un archivo que no sea a su vez un candidato (por ejemplo `include snippets/tls.inc;` en nginx). Tampoco se sigue un `include` de un archivo fuera del repositorio: se lista en `coverage.excluded` (fuera de la cobertura) y no cambia el veredicto.
- `secrets` analiza una copia temporal aplanada del alcance, por lo que no se aplican las exclusiones de carpetas por defecto de Gitleaks (como `node_modules/` y `vendor/`). Eso solo puede añadir hallazgos. Gitleaks también omite archivos por el nombre y por los primeros bytes (`package-lock.json`, `*.svg`, `*.pdf`, `gradlew`, `*.gz` y otros): el texto se le entrega con un nombre neutro o después de una primera línea neutra, y así se analiza; de un PDF o de un archivo comprimido, eso son los bytes en bruto, no lo que va comprimido dentro. Ese contenido, y el texto en UTF-32, también aparece en la cobertura como posiblemente no analizado. Hay dos cosas que no, y aparecen en la cobertura: `go.sum`, `go.work.sum` y `verification-metadata.xml`, cuyas sumas de verificación Gitleaks señala como secretos, y el contenido binario (un byte NUL en sus primeros 8 KiB), que Gitleaks puede no analizar. Los archivos de más de 5.000.000 de bytes se omiten y se listan en la cobertura con el motivo. El contenido de más de 100.000 bytes se entrega a Gitleaks en partes que se solapan 16 KiB, para que un secreto no se pierda entre sus bloques de lectura; el contenido binario (un byte NUL en sus primeros 8 KiB) va entero, y un secreto situado entre dos de sus bloques puede no encontrarse. Tampoco un secreto de más de 16 KiB (codificado o no) que caiga entre dos partes; una clave privada se mantiene entera cuando empieza como máximo 64 KiB antes del corte y cabe en una parte. Cuando un corte cae en medio de una línea, el contenido entero también se entrega una vez, así que partirlo no pierde lo que Gitleaks encuentra en el contenido sin partir.
- El contenido construido para que Gitleaks use más de 3 GB de memoria se informa como no buscado.
- Los stacks detectados que no tienen un conector propio dan como resultado una evaluación parcial.
- `github` solo habla con `api.github.com` (GitHub Enterprise Server no está soportado) y no sigue redirecciones, así que un repositorio renombrado necesita su nombre nuevo. Un 404 de los endpoints de alertas de Dependabot y de Immutable Releases cuenta como "desactivado" solo cuando el token es administrador del repositorio; si no, es `not_verified` o un elemento de `manual_review`. Los runners compartidos por una organización no aparecen en el endpoint del repositorio y van a `manual_review`. Las listas se leen hasta 10 páginas y 20 rulesets de etiquetas. No se leen los webhooks ni los secrets de la organización. El análisis que CodeQL hace de los archivos de workflow no cuenta como lenguaje. Sin la configuración predeterminada, un repositorio sin pushes necesita un análisis programado para mantenerse dentro de los 90 días, y un repositorio archivado no es una excepción. Las invitaciones pendientes no cuentan como colaboradores y, en code scanning, vale el análisis de cualquier herramienta, cubra lo que cubra. `github check` no analiza el contenido de issues, comentarios ni logs de Actions: eso es de `github content`.
- `github content` no lee Discussions, la wiki, Projects, artefactos de workflow, resúmenes y anotaciones de job, historial de ediciones, elementos borrados, labels, milestones, títulos de ejecución, nombres de jobs, nombres de ramas, el interior de archivos comprimidos ni imágenes, y sin token queda limitado a 60 peticiones por hora y no lee logs. El texto se entrega a Gitleaks en partes, cortadas como en `secrets`: un secreto de más de 16 KiB (codificado o no) que caiga entre dos partes puede no encontrarse; una clave privada se mantiene entera cuando empieza como máximo 64 KiB antes del corte y cabe en una parte. Cuando un corte cae en medio de una línea, el contenido entero también se entrega una vez, así que partirlo no pierde lo que Gitleaks encuentra en el contenido sin partir; solo para contenido de hasta 5.000.000 de bytes, porque Gitleaks omite los archivos más grandes. Un texto lleno de secretos puede agotar el tiempo de la búsqueda; el resto se informa entonces como no buscado. Un secreto o término privado pegado a una secuencia de escape de terminal rota puede perder la primera letra y pasar inadvertido.
- `android-artifact` solo lee `.apk` y `.aab` (no `.apks`, `.xapk` ni el archivo de firma v4), no ejecuta MobSF y todavía no tiene regla para los componentes exportados. La firma de un AAB nunca se verifica criptográficamente. Cuando el manifiesto da `debuggable` o `allowBackup` como referencia a un recurso, el valor no se resuelve y el elemento es un `not_verified` parcial; un `allowBackup` ausente cuenta como activado, como en la plataforma.
- El contenido que existe solo en el historial (binarios grandes, configuración de clientes de la nube) todavía no se evalúa y aparece en `manual_review`.
- `sast`, `patterns`, `actions` y la parte de código de `secure-defaults` miran solo el árbol de trabajo (archivos rastreados y archivos no rastreados que Git no ignora), no el historial. `secrets`, `forbidden-files`, `personal-data`, `authors`, `ai-traces` y `metadata` sí miran el historial.
- `metadata` no lee todo lo que puede llevar metadatos:
  - Los archivos de más de 5 MiB (PNG, JPEG, WebP, PDF), 100 MiB (video, audio, HEIC, AVIF, documentos) o 32 MiB (notebooks) no se verifican, ni los punteros de Git LFS sin su contenido.
  - Las pistas de telemetría GoPro y `camm` y las cajas de fabricante de Canon salen como no verificadas. Otras pistas de metadatos temporizados (algunos videos de iPhone) no se leen ni se avisan. Un video pegado después del final de un JPEG (foto en movimiento) no se lee.
  - Los archivos binarios antiguos de Office (`.doc`, `.xls`, `.ppt`), `.xlsb`, los documentos incrustados en documentos, SVG, GIF y TIFF no se leen.
  - En los notebooks, `metadata.widgets` y las direcciones `data:` en Markdown o HTML no se leen. Un notebook anterior a nbformat 4 no se verifica.
  - En un PDF, un valor guardado como objeto aparte se sigue hasta 16 veces; el que no se puede seguir deja el archivo como no verificado.
  - En documentos y notebooks, los nombres de autor que escriben los propios programas se ignoran: `python-docx`, `openpyxl`, `Apache POI`, `Microsoft Office User` y `Unknown Author`.
  - `personal-data`, `ai-traces` y `hidden-text` siguen sin leer archivos de más de 5 MiB, así que un archivo así deja el análisis `not_verified` aunque `metadata` lo haya leído.
  - `metadata` se detiene a los 100 segundos, conserva lo que encontró e informa el resto como no verificado.
- `hidden-text` lee solo el árbol de trabajo, el contenido preparado en el índice y los mensajes de commit y de tag anotado: no lee los archivos de commits anteriores ni las Git Notes, así que un carácter eliminado en un commit posterior no se señala. Un archivo binario (un byte nulo en los primeros 8 KB, o en cualquier posición de un archivo que no es UTF-8 válido; UTF-16 con BOM sí se lee) no se revisa, y los archivos de más de 5 MiB salen como no verificados. Las secuencias cortas de selectores de variación (hasta 7) y los unificadores fuera de letras latinas no se señalan, así que todavía se pueden ocultar datos de ese modo.
- `supply-chain` lee solo el árbol de trabajo, no el historial. Los lockfiles sin lector aquí (`yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `go.mod`, `pom.xml`, `gradle.lockfile`, `Gemfile.lock`, `packages.lock.json`, `conan.lock`, `pubspec.lock`, `mix.lock` y `package-lock.json` v1) salen como no verificados. Los catálogos de versiones, los scripts que descarga `apply from` (solo se comprueba su dirección) y `gradle/verification-metadata.xml` no se leen, y un repositorio declarado por un plugin o una función auxiliar no se ve. pnpm 9 no registra en el lockfile qué paquetes ejecutan scripts, así que eso va a `manual_review`; pnpm tampoco graba la dirección del registro en los paquetes del registro, así que un espejo solo aparece cuando la dirección del tarball está escrita. No se leen `.npmrc`, `pip.conf`, las variables de entorno ni `.cargo/config.toml`, que pueden redirigir un registro.
- `ai-traces` solo señala una transcripción en JSON en archivos de datos (`.json`, `.jsonl`, `.log`, `.txt`, `.md` y archivos sin extensión) que tengan los dos lados de la conversación, para no señalar código que llama a una API de IA. `privacy` reconoce la sección del README solo por el título, no por lo que dice.
- Los archivos que configuran las herramientas nunca les llegan: `.gitignore`, `.semgrepignore`, `.safe-anything-ignore`, `osv-scanner.toml`, `zizmor.yml`/`zizmor.yaml` y `actionlint.yml`/`actionlint.yaml`, en cualquier carpeta. Un workflow en `.github/workflows/` es la excepción: nunca se retiene, aunque se llame `zizmor.yml` o `actionlint.yml`, porque zizmor y actionlint se ejecutan con su propia configuración desactivada y siguen auditando ese archivo. Cada archivo retenido aparece en la cobertura (`coverage.tool_config_withheld`), de modo que un repositorio no puede ocultar hallazgos incluyendo uno de ellos.
- Opengrep se ejecuta con su lista de ignorados por defecto desactivada, así que `tests/`, `vendor/` y carpetas parecidas se analizan. Opengrep siempre omite los archivos `*.min.js`; aparecen en la cobertura (`coverage.tool_skipped`).
- Safe Anything no tiene opción para desactivar su comentario de supresión en línea, así que un hallazgo silenciado de ese modo no se informa. `loose-suppressions` señala esos comentarios.
- Safe Anything ejecuta `git ls-files` por su cuenta, con el `git` que haya en tu `PATH`. repo-guard lo confina a la copia del árbol de trabajo, así que nunca ve otro repositorio ni la configuración de Git del sistema. Opengrep se ejecuta con el mismo confinamiento, por si invoca `git`. Los archivos que Safe Anything omite aparecen en la cobertura. Las carpetas omitidas (como las de dependencias) y los archivos omitidos por extensión (imágenes, fuentes, audio y vídeo, archivos comprimidos, ejecutables y bibliotecas, `.map`, `.jsonl`, `.log`) se agrupan con un recuento. Los archivos que podrían ocultar código (`*.min.js`, archivos por encima del límite de tamaño y archivos con un byte NUL en los primeros 8 KB) se listan uno por uno. Los archivos vacíos no se listan.
- zizmor se ejecuta solo sin red, así que sus auditorías en línea quedan fuera.
- Opengrep y zizmor no publican un archivo de sumas: su integridad proviene del digest SHA-256 fijado, que GitHub muestra para cada archivo de la release. Las firmas Cosign no se verifican.
- La parte de código de `secure-defaults` necesita Opengrep. Sin él, las comprobaciones de configuración siguen ejecutándose y el informe dice que la parte de código no se verificó.
- En Windows, cada herramienta se ejecuta en un Job Object que termina todo su árbol de procesos. Un proceso nieto que la herramienta cree en los microsegundos antes de quedar asociada al Job puede escapar de él.
- En Unix, cada herramienta se ejecuta en su propio grupo de procesos, así que Ctrl+C en repo-guard no llega a los procesos de la herramienta: siguen ejecutándose hasta terminar por sí solos.
- El servidor de OSV no publica firma ni checksum de los zips de su base de datos. `doctor` solo comprueba que cada zip se abre y que todas las entradas pasan el CRC32: eso detecta una descarga dañada, no una manipulación.
- Solo se analizan los lockfiles de los 8 ecosistemas de la base de datos. Los lockfiles de otros ecosistemas (Conan, Pub, Hex y otros) aparecen en la cobertura como no analizados.
- Un manifiesto sin lockfile en su carpeta o en una carpeta superior (`package.json`, `pyproject.toml`, `Cargo.toml`, `Gemfile`, `composer.json`, `build.gradle`, `*.csproj`, `*.fsproj`, `*.vbproj`, o solo `gradle/libs.versions.toml`) sale como `not_verified` con una instrucción. Nunca es `ok`, ni una suposición con la versión más baja de un rango. Un `build.gradle` o `build.gradle.kts` que declara solo plugins (sin bloque `dependencies` fuera de `buildscript { }` y `subprojects { }`) cuenta como bloqueado por un `buildscript-gradle.lockfile` en la misma carpeta.
- Un archivo de requirements solo se analiza si todos los requisitos están fijados con `==`. Con inclusiones `-r` o `-c`, solo cuenta como fijado si todos los archivos incluidos del repositorio también lo están (las cadenas de inclusión se limitan a profundidad 32 y 1000 archivos). Si no, el archivo no se envía a OSV-Scanner y sale como no verificado. OSV-Scanner solo lee un archivo de requirements cuando `requirements` y `.txt` están en minúsculas en el nombre, así que un archivo como `Requirements.txt` tampoco se envía y sale como no verificado.
- Un lockfile que repo-guard no puede entregar a OSV-Scanner (más de 5.000.000 bytes, un enlace simbólico, ilegible o con un nombre que no es portable) y un lockfile que OSV-Scanner recibe pero no lee salen como no verificados, nunca como `ok`. Un lockfile que OSV-Scanner lee sin encontrar ningún paquete se lista en la cobertura. Cuando OSV-Scanner termina con el código 1 y escribe una línea de error que repo-guard no reconoce, el conector también queda parcialmente sin verificar.
- De `pom.xml` solo se leen las dependencias directas con versión literal, y el archivo aparece en la cobertura.
- Los lockfiles de Gradle en `gradle/dependency-locks/` no los lee OSV-Scanner: el módulo sale como "formato no soportado". `gradle.lockfile` y `buildscript-gradle.lockfile` sí se envían.
- OSV-Scanner también informa avisos informativos, como los "unmaintained" de RustSec, como `dependencies.cve`, con nivel bajo cuando no traen puntuación. El análisis de este repositorio muestra uno (chrono 0.4.45, RUSTSEC-2026-0543). Un paquete malicioso (cualquier aviso `MAL-*`) sale como crítico.
- La licencia del proyecto se reconoce comparando el archivo de licencia con 21 textos SPDX integrados en el binario (coeficiente de Dice sobre bigramas de palabras de al menos 0,90), o cuando el archivo solo tiene líneas `SPDX-License-Identifier` cuyos ids están todos en la lista de licencias SPDX (integrada, 740 ids) o son ids `LicenseRef-*`; cualquier otro id da `licenses.non-spdx`. Un id SPDX válido fuera de esos 21, o un id `LicenseRef-*`, se reconoce, pero se trata como no permisivo. Una expresión con más de 64 niveles de paréntesis no se reconoce. Los textos y la lista de ids vienen de `spdx/license-list-data` v3.29.0.
- Las licencias de las dependencias se leen de `package-lock.json` y `npm-shrinkwrap.json` (lockfileVersion 2 o 3; el shrinkwrap manda en su carpeta), de `composer.lock` y, en el caso de Gradle, Maven y Cargo, como se describe en el siguiente elemento. Cualquier otro ecosistema, incluidos los requirements fijados, y cualquier manifiesto de dependencias sin lockfile de su gestor en su carpeta o en una superior (por ejemplo `package.json` sin `package-lock.json`, o `Cargo.toml` sin `Cargo.lock`) suman un único elemento no verificado "licencias de las dependencias no disponibles", solo en análisis públicos. La comprobación solo corre cuando la licencia del proyecto se reconoce y es permisiva. Las dependencias de desarrollo quedan fuera, y la LGPL no se señala. Las grafías comunes de la GPL fuera de SPDX (`GPLv2`, `GPLv3`, `GPL-2`, `GPL-3`, `GPL2`, `GPL3` y `AGPLv3`, también con `+` o `-or-later`) cuentan como copyleft fuerte. "GPLv3 or later" escrito en palabras cuenta como `GPLv3+`. Una licencia de dependencia ausente, con más de 64 niveles de paréntesis o que depende de una palabra que no es un id SPDX (por ejemplo "GPLv3 or any later version") no se lee, y su lockfile sale como no verificado.
- Las licencias de las dependencias de proyectos Gradle, Maven y Cargo se leen de las cachés locales de los gestores, sin conexión y sin ejecutar nada: Gradle desde `gradle.lockfile` y `gradle/dependency-locks/*.lockfile` (locks por configuración; solo cuentan las configuraciones de producción, es decir, nombres que contienen `classpath` y no contienen `test`; el classpath del build, `buildscript-gradle.lockfile`, cuenta como leído, sin paquetes), Maven desde `pom.xml` (solo las dependencias directas; los scopes `test`, `provided` y `system` quedan fuera, y un elemento no verificado `licenses.pom_direct_only` avisa de que las transitivas no se comprobaron) y Cargo desde `Cargo.lock` (sin las dependencias de desarrollo y de build). El POM o el `Cargo.toml` de cada paquete se busca en `GRADLE_USER_HOME` (por defecto `~/.gradle`), `REPOGUARD_MAVEN_REPO` (por defecto `~/.m2/repository`) y `CARGO_HOME` (por defecto `~/.cargo`); una coordenada Java se busca en las cachés de Gradle y de Maven. El resultado depende, por tanto, de lo que haya en caché en la máquina que ejecuta el análisis: los paquetes que faltan en la caché suman un elemento no verificado `licenses.dependency_not_in_cache` por lockfile, con la indicación de compilar antes el proyecto en esa máquina (`gradle build`, `mvn dependency:resolve` o `cargo fetch`). El nombre de licencia de un POM que no corresponde a un id SPDX cuenta como no leído, nunca como compatible.
- La comprobación de atribución de CC-BY-SA (autor y fuente) y la de assets de terceros son heurísticas. El análisis de CC-BY-SA lista en la cobertura los archivos de texto de más de 1 MiB y los que no puede leer.
- Las traducciones distintas del inglés se hicieron con ayuda de IA y pueden tener errores; un texto que falta sale en inglés (consulta [Idioma del informe](#idioma-del-informe)).

---

## 🤝 Cómo añadir una verificación

Cada conector es una carpeta con un `conector.yml` (reglas, severidad, explicaciones y fuentes) y, cuando tiene código nativo, un `mod.rs`. Empieza desde `src/conectores/_template/` y sigue la [guía de conectores](docs/connectors.md).

---

## 📄 Licencia

Este proyecto está licenciado bajo la **Apache License 2.0** (provisional). Consulta el archivo [LICENSE](LICENSE) para más detalles. El archivo [NOTICE](NOTICE) da crédito a los textos de la SPDX License List integrados en el binario (`spdx/license-list-data` v3.29.0); ese repositorio no declara una licencia explícita, así que el crédito es una cortesía.
