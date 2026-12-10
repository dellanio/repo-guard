<div align="center">

<img src="assets/logo.png" alt="logotipo de repo-guard" width="128" />

# repo-guard (repoguard)

**Una revisión de seguridad local previa a la publicación de repositorios Git: secretos filtrados, archivos prohibidos, valores TLS inseguros por defecto e higiene del repositorio, en un solo veredicto**

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20Linux%20ARM64-0078D6.svg?style=flat)](#-instalación)
[![Language](https://img.shields.io/badge/Language-Rust%202024-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg?style=flat)](Cargo.toml)
[![Binary](https://img.shields.io/badge/Binary-Single%20executable-success.svg?style=flat)](#-instalación)
[![Scan](https://img.shields.io/badge/Scan-100%25%20offline-blue.svg?style=flat)](#-seguridad-y-modelo-de-privacidad)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg?style=flat)](LICENSE)

*Ejecútalo antes de hacer push, antes de abrir el repositorio al público o en CI. repo-guard lee el repositorio, nunca ejecuta nada de él y te dice si es seguro publicarlo.*

[English](README.md) · [Português](README.pt-BR.md) · **Español** · [Français](README.fr.md) · [简体中文](README.zh-CN.md)

</div>

---

## ⚡ El problema

Un repositorio se filtra de maneras que una mirada rápida al último commit no revela:

- Un token borrado en el último commit **sigue en el historial** y en las Git Notes, y lo puede leer cualquiera que clone el repositorio;
- Los archivos `.env`, las claves de firma, `local.properties` y los artefactos de compilación terminan en un commit por un `git add .` descuidado;
- Un archivo de configuración desactiva sin avisar la verificación del certificado TLS, reactiva TLS 1.0 o fija una lista de intercambio de claves que elimina la protección poscuántica;
- Los comentarios de supresión de Semgrep, Bandit y otros escáneres silencian hallazgos sin dejar registro de quién lo decidió ni por qué;
- Carpetas y transcripciones de agentes de IA, la falta de `README`/`SECURITY.md` y un `.gitignore` sin bloque de secretos acaban públicos junto con el código.

Cada uno de estos casos requiere una herramienta distinta, una configuración distinta y una forma distinta de leer el resultado.

---

## 💡 La solución: repo-guard

**repo-guard** (`repoguard`) es un único binario de línea de comandos que ejecuta un conjunto de verificaciones sobre un repositorio y responde una sola pregunta: **¿se puede publicar?**

1. **Inspecciona todo lo que Git guarda:** el árbol actual, cada commit del historial y las Git Notes.
2. **Ejecuta verificaciones nativas y escáneres externos con versión fija** (hoy, Gitleaks), cada uno aislado, sin conexión y con límite de tiempo.
3. **Aplica una política:** un perfil (`poc`, `padrao`, `producao`), la visibilidad del repositorio (público o privado) y excepciones con plazo (waivers).
4. **Entrega un veredicto y un código de salida** que CI puede usar, además de un informe en texto, JSON o Markdown.

> **Fallar de forma cerrada:** una verificación que no pudo ejecutarse nunca aparece como `ok`. Una herramienta ausente, una caída o un tiempo agotado se convierten en `nao_verificado` (no verificado), y el veredicto lo indica.

---

## 🚀 Características principales

- 📦 **Binario único, escrito en Rust:** sin runtime, sin instalador, sin permisos de administrador. Funciona en Windows x64, Linux x64 y Linux ARM64.
- 🛡️ **Nunca ejecuta el repositorio analizado:** sin scripts de compilación, sin hooks, sin el binario `git`. Git se lee dentro del proceso con [gix](https://github.com/GitoxideLabs/gitoxide).
- 🔌 **Análisis 100% sin conexión:** `scan` nunca toca la red. Solo `doctor --install` descarga algo.
- 🔐 **Herramientas externas verificadas:** un manifiesto integrado fija la versión, la URL y el SHA-256 de cada herramienta por plataforma. El hash se comprueba antes de abrir el paquete; si no coincide, no se instala nada.
- 🙈 **Los secretos nunca salen del escáner:** Gitleaks se ejecuta con `--redact` y el informe muestra `[MASCARADO:gitleaks:<rule>]` en lugar del valor.
- 🚫 **El repositorio analizado no puede desactivar verificaciones:** se ignoran su `.gitleaks.toml`, su `.gitleaksignore` y las supresiones de Gitleaks en línea. Solo cuentan los waivers con autor, motivo y fecha de vencimiento (90 días como máximo).
- 🧭 **Distingue entre público y privado:** algunas verificaciones solo importan cuando el repositorio es público, o está a punto de serlo.
- 🧩 **Una carpeta por verificación:** cada conector vive en `src/conectores/<id>/` con sus reglas en YAML; el catálogo se genera en tiempo de compilación. Consulta la [guía de conectores](docs/conectores.md).
- 🧾 **Salida legible por máquinas:** JSON con `schema_version`, ids de regla estables y códigos de salida pensados para CI.

---

## 🔍 Qué revisa repo-guard

Cada hallazgo tiene un id de regla, una severidad, una explicación (`por_que`), una corrección (`como_corrigir`), una forma de confirmarlo (`como_verificar`) y fuentes primarias. `repoguard explain <rule>` los muestra todos.

**Severidad:** 🔴 Crítica · 🟠 Alta · 🟡 Media · 🔵 Baja · ⚪ Informativa · 🌐 = solo se evalúa en repositorios públicos (`--publico`).

### Disponible ahora

#### `segredos`: secretos (Gitleaks 8.30.1)

Ejecuta el Gitleaks del manifiesto sobre una copia temporal del alcance (árbol, historial y notas), sin ninguna configuración del repositorio analizado.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `segredos.segredo-no-codigo` | 🔴 | Encontrar credenciales en el código actual: cualquiera con acceso al repositorio puede usarlas. |
| `segredos.segredo-no-historico` | 🔴 | Encontrar credenciales en commits anteriores y en las Git Notes: borrar un secreto en el último commit no lo elimina del historial. |

#### `arquivos-proibidos`: archivos que no deberían versionarse

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `arquivos-proibidos.chave-de-assinatura` | 🔴 | Claves de firma y keystores: quien tenga una puede firmar versiones falsas en tu nombre. |
| `arquivos-proibidos.env-versionado` | 🟠 | Archivos `.env` en un commit, que suelen contener credenciales y direcciones de infraestructura. |
| `arquivos-proibidos.google-services-chave-servidor` | 🟠 | Una clave de servidor de Firebase dentro de un archivo de configuración de cliente, que permite a terceros abusar del proyecto. |
| `arquivos-proibidos.rastro-de-agente` | 🟠 | Carpetas y archivos de agentes de IA (`.claude/`, `AGENTS.md`, `docs/superpowers/`…) que exponen conversaciones y trabajo interno. |
| `dados-pessoais.termo-privado` | 🟠 | Cualquier término de tu lista de bloqueo privada (guardada fuera de todo repositorio) que aparezca en el repositorio. |
| `arquivos-proibidos.local-properties` | 🟡 | `local.properties`, que contiene rutas de la máquina local y a veces claves de API. |
| `arquivos-proibidos.artefato-de-build` | 🟡 | Archivos APK, AAB y JAR en un commit, que pueden esconder código desactualizado o de depuración e inflar el repositorio. |
| `arquivos-proibidos.config-cliente-cloud` | 🟡 🌐 | `google-services.json`, `GoogleService-Info.plist` y archivos similares que exponen identificadores de proyectos en la nube. |
| `arquivos-proibidos.binario-grande` | 🔵 | Binarios grandes que inflan el repositorio para siempre, incluso después de borrarlos. |

#### `padrao-seguro`: regresiones respecto a los valores seguros por defecto

Lee la configuración de nginx, Apache, HAProxy, Caddy y Traefik, `go.mod`, `go.work` y `//go:debug`, y `Cargo.toml`. Sin configuración se aplica el valor por defecto del runtime y no se reporta nada.

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `padrao-seguro.verificacao-tls-desligada` | 🟠 | Verificación del certificado TLS desactivada: cualquier parte en la red puede hacerse pasar por el servidor y leer o modificar el tráfico. |
| `padrao-seguro.protocolo-tls-antigo` | 🟡 | SSLv3, TLS 1.0 o TLS 1.1 habilitados (prohibidos por la RFC 8996 y la RFC 9325), o TLS 1.3 excluido. |
| `padrao-seguro.lista-fixa-de-grupos` | 🟡 | Una lista fija de grupos de intercambio de claves solo con curvas clásicas, que desactiva `X25519MLKEM768` y deja el tráfico expuesto a "capturar ahora, descifrar después". |
| `padrao-seguro.godebug-enfraquece` | 🟡 | Un ajuste `godebug` de Go que desactiva el intercambio de claves híbrido poscuántico o recupera un algoritmo débil. |
| `padrao-seguro.rustls-sem-pos-quantica` | 🔵 | `rustls` compilado solo con el proveedor `ring`, que negocia únicamente grupos clásicos. |

#### `higiene`: higiene del repositorio

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `higiene.agente-sem-gitignore` | 🟡 | Una carpeta local de agente que no está ignorada y que irá a un commit con el próximo `git add .`. |
| `higiene.sem-readme` | 🟡 | Sin README: nadie sabe qué hace el proyecto ni cómo usarlo. |
| `higiene.gitignore-sem-segredos` | 🟡 | Un `.gitignore` que no ignora los archivos `.env` ni las claves. |
| `higiene.readme-incompleto` | 🟡 🌐 | Un README sin secciones de instalación, compilación y pruebas, o limitaciones. |
| `higiene.env-example-incoerente` | 🟡 🌐 | Variables que lee el código y que faltan en `.env.example`. |
| `higiene.security-md-sem-pvr` | 🟡 🌐 | Un `SECURITY.md` que no apunta al Private Vulnerability Reporting de GitHub, o que expone un correo personal. |
| `higiene.caminho-fixo-no-build` | 🟡 🌐 | Rutas absolutas de la máquina en los scripts de compilación, que impiden que otras personas compilen el proyecto. |
| `higiene.gitignore-incompleto` | 🔵 | Un `.gitignore` al que le faltan bloques para el stack (salida de compilación, IDE, sistema operativo, capturas). |
| `higiene.sem-security-md` | 🔵 | Sin `SECURITY.md`: quien encuentre una falla no sabe cómo reportarla. |
| `higiene.sem-dependabot` | 🔵 | Sin Dependabot ni Renovate para mantener al día las dependencias y las actions. |
| `higiene.sem-ci-em-pr` | 🔵 | Sin CI que ejecute compilación y pruebas en los pull requests. |
| `higiene.sem-contributing` | 🔵 🌐 | Sin `CONTRIBUTING.md` en un proyecto público. |
| `higiene.sem-gitattributes` | 🔵 🌐 | Sin `.gitattributes`, de modo que los finales de línea LF y CRLF generan diffs con ruido entre sistemas. |

#### `ignores-soltos` y `waivers`: excepciones bajo control

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `ignores-soltos.comentario-de-supressao` | 🟡 | Comentarios que silencian Semgrep, Bandit, Gitleaks y escáneres similares sin un waiver que registre el motivo. |
| `waivers.vencido` | 🟡 | Un waiver con la fecha de vencimiento superada: la excepción terminó y la verificación vuelve a aplicarse. |
| `waivers.invalido` | 🟡 | Un waiver incompleto o que no corresponde a ningún hallazgo. |

### En la hoja de ruta

Estos conectores ya están en el catálogo (por eso `repoguard explain` conoce sus reglas), pero todavía no se ejecutan. Mientras tanto, aparecen en el informe como `nao_verificado` ("todavía no disponible"), nunca como `ok`.

<details>
<summary><b>GitHub Actions</b> (<code>actions</code>, 8 reglas)</summary>

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `actions.runner-self-hosted` | 🔴 🌐 | Runners autoalojados en un repositorio público, donde un PR externo puede ejecutar código en la máquina del runner. |
| `actions.injecao-de-script` | 🟠 | Expresiones `${{ }}` con datos de terceros dentro de `run:`, que permiten ejecutar comandos arbitrarios. |
| `actions.pull-request-target` | 🟠 | `pull_request_target` que descarga código no confiable de un PR teniendo secretos y acceso de escritura. |
| `actions.workflow-run-inseguro` | 🟠 | Workflows `workflow_run` que confían en artefactos o código de un PR no confiable. |
| `actions.permissoes-amplas` | 🟡 | Tokens de workflow con más permisos de los necesarios. |
| `actions.action-sem-hash` | 🟡 | Actions referenciadas por etiqueta o rama en lugar de un hash de commit. |
| `actions.checkout-persiste-credenciais` | 🟡 | `actions/checkout` sin `persist-credentials: false`, lo que deja el token en `.git`. |
| `actions.sem-permissions-no-topo` | 🔵 | Workflows sin un bloque `permissions:` en el nivel superior. |

</details>

<details>
<summary><b>Configuración del repositorio en GitHub</b> (<code>github</code>, 18 reglas)</summary>

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `github.runner-self-hosted` | 🔴 🌐 | Runners autoalojados registrados en un repositorio público. |
| `github.sem-protecao-da-branch` | 🟠 | Rama predeterminada sin protección. |
| `github.force-push-permitido` | 🟠 | Force push permitido en la rama protegida. |
| `github.secret-scanning-desligado` | 🟠 | Secret scanning desactivado. |
| `github.push-protection-desligado` | 🟠 | Push protection desactivado, de modo que no se bloquean los pushes con secretos conocidos. |
| `github.historico-fora-do-git` | 🟠 🌐 | Issues, PRs, comentarios y logs de Actions que se harían públicos junto con el repositorio. |
| `github.exclusao-da-branch-permitida` | 🟡 | La rama protegida se puede eliminar. |
| `github.sem-status-checks` | 🟡 | Sin status checks obligatorios antes de hacer merge. |
| `github.dependabot-desligado` | 🟡 | Alertas y actualizaciones de seguridad de Dependabot desactivadas. |
| `github.actions-token-com-escrita` | 🟡 | `GITHUB_TOKEN` con acceso de escritura por defecto. |
| `github.fork-pr-sem-aprovacao` | 🟡 🌐 | Workflows de PRs desde forks que se ejecutan sin aprobación. |
| `github.pvr-desligado` | 🟡 🌐 | Private Vulnerability Reporting desactivado. |
| `github.tag-de-release-sem-protecao` | 🟡 🌐 | Etiquetas de release que se pueden mover a otro código. |
| `github.plano-sem-protecao` | 🟡 | Un repositorio privado en un plan gratuito, donde no se aplica la protección de ramas. |
| `github.secret-scanning-sem-extras` | 🔵 🌐 | Secret scanning sin patrones personalizados ni comprobaciones de validez. |
| `github.releases-mutaveis` | 🔵 🌐 | Releases cuyos binarios se pueden reemplazar después de publicarse. |
| `github.revisao-humana` | ⚪ | No se exige revisión humana antes de hacer merge. |
| `github.inventario.*` | ⚪ 🌐 | Inventario previo a la publicación de ejecuciones de Actions, issues, PRs, wiki y Pages. |

</details>

<details>
<summary><b>Android</b> (<code>android-manifesto</code>, <code>android-build</code>, <code>android-webview</code>, <code>android-pipeline</code>, <code>android-artefato</code>, 22 reglas)</summary>

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `android-manifesto.debuggable` | 🔴 | Una app depurable en producción, abierta a depuradores y a la extracción de datos. |
| `android-manifesto.cleartext` | 🟠 | `usesCleartextTraffic` que permite HTTP sin cifrar. |
| `android-manifesto.exported-sem-permissao` | 🟠 | Componentes exportados que cualquier app instalada puede activar. |
| `android-manifesto.allow-backup` | 🟡 | `allowBackup` copiando los datos de la app fuera del dispositivo. |
| `android-manifesto.sem-network-security-config` | 🔵 | Sin un `networkSecurityConfig` explícito. |
| `android-manifesto.permissao-perigosa` | ⚪ | Permisos peligrosos (SMS, notificaciones, ubicación) que necesitan una justificación y una política de privacidad. |
| `android-build.senha-de-assinatura-no-git` | 🔴 | Contraseña y ruta del keystore en `build.gradle`. |
| `android-build.sem-minify` | 🟡 | Builds de release sin `isMinifyEnabled`. |
| `android-build.target-sdk-antigo` | 🟡 | Un `targetSdk` antiguo que pierde protecciones de la plataforma. |
| `android-build.lint-abort-desligado` | 🔵 | Lint configurado para no detener la compilación ante problemas graves. |
| `android-webview.allow-file-access` | 🟠 | WebView con `allowFileAccess`. |
| `android-webview.debug-fora-de-debug` | 🟠 | `setWebContentsDebuggingEnabled(true)` en builds de release. |
| `android-webview.ponte-js` | 🟡 | Métodos `@JavascriptInterface` expuestos al JavaScript de la página. |
| `android-webview.file-scheme` | 🟡 | WebView que carga URLs `file://`. |
| `android-webview.csp-fraca` | 🟡 | HTML incrustado sin una Content-Security-Policy restrictiva. |
| `android-pipeline.release-com-debug` | 🔴 | Un release compilado con una tarea `assemble*Debug`. |
| `android-pipeline.fallback-para-debug` | 🔴 | Un pipeline que publica un build de depuración cuando falta el secreto de firma. |
| `android-artefato.certificado-debug` | 🔴 | Un artefacto publicado y firmado con el certificado de depuración. |
| `android-artefato.debuggable` | 🔴 | Un artefacto publicado que es depurable. |
| `android-artefato.sem-assinatura-v2-v3` | 🟠 | Un APK firmado solo con el esquema v1. |
| `android-artefato.release-antigo-inseguro` | 🟠 🌐 | Releases públicos antiguos que siguen siendo inseguros y que todavía se pueden descargar. |
| `android-artefato.allow-backup` | 🟡 | Un APK o AAB publicado con `allowBackup`. |
| `android-artefato.defasado` | 🔵 | Un artefacto publicado que difiere del código actual. |

</details>

<details>
<summary><b>Datos personales, metadatos, autores y privacidad</b> (<code>dados-pessoais</code>, <code>metadados</code>, <code>autores</code>, <code>privacidade</code>, 11 reglas)</summary>

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `dados-pessoais.documento` | 🟠 | Números de CPF o CNPJ brasileños. |
| `dados-pessoais.dado-real-em-fixture` | 🟠 | Datos personales reales dentro de fixtures de pruebas. |
| `dados-pessoais.chave-pix` | 🟠 | Claves Pix, que identifican a una persona y pueden recibir pagos. |
| `dados-pessoais.email` | 🟡 | Direcciones de correo personales. |
| `dados-pessoais.telefone` | 🟡 | Números de teléfono. |
| `dados-pessoais.ip-privado` | 🔵 | Direcciones IP privadas o de Tailscale que revelan la estructura de tu red. |
| `dados-pessoais.caminho-de-usuario` | 🔵 | Rutas de usuario como `C:\Users\name`. |
| `metadados.gps` | 🟠 | Coordenadas GPS en los metadatos de fotos y archivos. |
| `metadados.autor-serial-ou-caminho` | 🟡 | Nombres de autor, números de serie o rutas locales en los metadatos de archivos. |
| `autores.email-pessoal` | 🟡 🌐 | Direcciones de correo personales en commits públicos. |
| `privacidade.sem-politica` | 🟡 | Sin política de privacidad donde hace falta una. |

</details>

<details>
<summary><b>Rastros de IA</b> (<code>rastro-ia</code>, 9 reglas)</summary>

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `rastro-ia.transcricao` | 🟠 | Transcripciones y volcados de sesiones de IA. |
| `rastro-ia.envelope-de-prompt` | 🟠 | Envoltorios de prompt o de sistema (por ejemplo `<system-reminder>`) pegados en archivos. |
| `rastro-ia.dialogo` | 🟠 | Diálogos `User:` / `Assistant:` pegados en el repositorio. |
| `rastro-ia.link-de-conversa` | 🟠 | Enlaces públicos para compartir conversaciones con IA. |
| `rastro-ia.git-notes` | 🟠 | Conversaciones guardadas en `refs/notes/*`. |
| `rastro-ia.frase-de-chat` | 🟡 | Frases típicas de respuestas de chat (menor confianza). |
| `rastro-ia.mensagem-de-commit` | 🟡 | Mensajes de commit con fragmentos de conversación. |
| `rastro-ia.trailer-de-agente` | 🟡 🌐 | Trailers `Co-Authored-By` y `Generated with ...` de IA en commits públicos. |
| `rastro-ia.nota-de-conversa` | 🟡 🌐 | Notas internas como "decidido en la conversación". |

</details>

<details>
<summary><b>Licencias, dependencias y análisis estático</b> (<code>licencas</code>, <code>dependencias</code>, <code>sast</code>, <code>padroes</code>)</summary>

| Regla | Severidad | Objetivo |
|---|:---:|---|
| `licencas.sem-licenca` | 🟠 | Sin licencia, de modo que nadie puede usar el código ni contribuir a él legalmente. |
| `licencas.dependencia-incompativel` | 🟠 | Dependencias con copyleft fuerte (GPL, AGPL) en un proyecto permisivo. |
| `licencas.cc-by-sa-sem-atribuicao` | 🟡 🌐 | Fragmentos CC-BY-SA sin atribución. |
| `licencas.assets-sem-notice` | 🟡 🌐 | Fuentes, íconos, audio o modelos de terceros sin un `NOTICE`. |
| `licencas.nao-spdx` | 🟡 | Una licencia que no es un identificador SPDX reconocido. |
| `licencas.asset-sem-origem` | 🔵 | Assets sin origen declarado. |
| `dependencias.cve` | según la fuente | Dependencias con una vulnerabilidad conocida en la base de datos de OSV. |
| `dependencias.base-desatualizada` | 🔵 | Una base de datos de vulnerabilidades sin conexión desactualizada. |
| `sast.*` | según la fuente | Hallazgos del análisis estático de Opengrep. |
| `padroes.*` | según la fuente | Patrones de riesgo en el código, la configuración o los secretos. |

</details>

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

---

## 📦 Instalación

Por ahora, repo-guard se compila desde el código fuente. Necesitas Rust estable 1.95 o posterior.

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

Algunos conectores necesitan una herramienta externa. Hoy es Gitleaks, que usa `segredos`. Instala lo que falte para tu plataforma:

```powershell
repoguard doctor --install
```

`doctor --install` descarga por HTTPS solo las herramientas que faltan, comprueba el SHA-256 del manifiesto integrado antes de abrir el paquete y no instala nada si el hash no coincide. No necesita permisos de administrador.

| Ajuste | Valor |
|---|---|
| Carpeta de herramientas en Windows | `%LOCALAPPDATA%\repoguard\tools` |
| Carpeta de herramientas en Linux | `~/.local/share/repoguard/tools` |
| `REPOGUARD_TOOLS_DIR` | Cambia la carpeta de herramientas. Solo rutas absolutas: una ruta relativa se resolvería respecto a la carpeta actual, que podría ser el repositorio analizado. |
| Herramienta encontrada en el `PATH` | Se ignora. Solo cuenta la copia del manifiesto; cualquier otra versión se considera ausente. |

Si falta una herramienta, `scan` avisa por stderr y continúa. Los conectores afectados quedan como `nao_verificado`, nunca como `ok`:

```
Falta 1 ferramenta: gitleaks (segredos)
→ rode: repoguard doctor --install
```

---

## ⌨️ Comandos principales

```powershell
# Analiza la carpeta actual e imprime un informe en texto
repoguard scan

# Evalúa el repositorio como público (o a punto de serlo)
repoguard scan --publico

# JSON para herramientas, Markdown para el resumen de un paso de CI
repoguard scan --format json --out report.json
repoguard scan --format markdown

# Perfil más estricto, que hace fallar la compilación con hallazgos medios o peores
repoguard scan --profile producao --fail-on medio

# Muestra los stacks detectados y qué conectores se ejecutarían
repoguard detect

# Explica una regla: por qué importa, cómo corregirla, cómo verificarla, fuentes
repoguard explain segredos.segredo-no-historico

# Crea un .repoguard.yml con el perfil, la visibilidad y el repositorio de GitHub
repoguard init --profile padrao --privado

# Registra una excepción con plazo (90 días como máximo)
repoguard waiver add --regra higiene.sem-security-md --escopo-repositorio --motivo "Internal tool" --autor "your-name" --expira-em 2027-03-01

# Muestra las herramientas instaladas y ausentes, la lista de bloqueo, y el perfil y la visibilidad efectivos
repoguard doctor
```

### Opciones de `scan`

| Opción | Descripción |
|---|---|
| `[PATH]` | Repositorio que se va a analizar (por defecto: `.`) |
| `--publico` / `--public` · `--privado` | Visibilidad con la que se evalúa. Las reglas solo para repositorios públicos (🌐) se ejecutan con `--publico`. |
| `--profile <poc\|padrao\|producao>` | Perfil de política (por defecto: `padrao`, o el de `.repoguard.yml`) |
| `--format <text\|json\|markdown>` | Formato del informe (por defecto: `text`) |
| `--out <file>` | Escribe el informe completo en un archivo e imprime solo el resumen |
| `--fail-on <critico\|alto\|medio\|baixo\|never>` | Cambia solo el umbral del código de salida |

### Perfiles

| Perfil | Bloquea desde | Conectores obligatorios |
|---|---|---|
| `poc` | 🔴 Crítica | `segredos` y `arquivos-proibidos` |
| `padrao` *(por defecto)* | 🟠 Alta | todos los conectores que aplican a los stacks detectados |
| `producao` | 🟡 Media | todos los conectores |

### Códigos de salida

| Código | Significado |
|:---:|---|
| `0` | `seguro` (seguro) o `com_ressalvas` (seguro con observaciones) |
| `1` | `inseguro` (inseguro), `pode_publicar = nao`, o un error administrativo |
| `2` | `nao_verificado` (no verificado), sin motivo para `1` |
| `3` | Error de uso o un error interno de repo-guard |

`1` prevalece sobre `2`.

### Formatos de informe

`text` es para personas, `markdown` encaja en un pull request o en el resumen de un paso de CI, y `json` es para herramientas. El JSON incluye `"schema_version": 2`: `conferir_a_mao` (elementos que revisar a mano) es una lista de objetos con `validador`, `o_que`, `motivo`, `arquivo` y `linha`, y `ferramentas_ausentes` enumera las herramientas ausentes con `ferramenta`, `versao` y `conectores`.

### Idioma del informe

Hoy el informe, los textos de las reglas y los mensajes de la CLI están en **portugués de Brasil**. En la hoja de ruta está el inglés como idioma por defecto, con portugués, español, francés y chino simplificado como opciones.

---

## 🔒 Seguridad y modelo de privacidad

- **Solo lectura:** repo-guard nunca ejecuta código, scripts, hooks ni archivos de compilación del repositorio analizado, y nunca invoca el binario `git`.
- **Análisis sin conexión:** `scan` no abre conexiones de red. `doctor --install` es el único comando que usa la red, y solo obtiene las URLs del manifiesto integrado.
- **Descargas verificadas:** solo HTTPS, un tope de 200 MiB, el SHA-256 comprobado antes de extraer y una instalación atómica.
- **Herramientas aisladas:** las herramientas externas se ejecutan con el entorno vacío, un límite de tiempo de 100 segundos, topes de salida de 64 MiB y una carpeta de trabajo fuera del repositorio analizado.
- **Secretos ocultos:** Gitleaks oculta los valores de los secretos antes de que repo-guard lea el resultado. Ningún formato de informe muestra rutas absolutas.
- **Sin telemetría:** no se envía nada a ninguna parte. La lista de bloqueo privada se queda en tu máquina (`%LOCALAPPDATA%\repoguard\owner-denylist.yml` en Windows, `~/.config/repoguard/owner-denylist.yml` en Linux, o `REPOGUARD_DENYLIST`).

---

## 🛠️ Compilación y pruebas

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Las pruebas que ejecutan el Gitleaks real solo corren con `REPOGUARD_TESTES_FERRAMENTAS=1`, después de `repoguard doctor --install`. CI ejecuta los mismos pasos en Windows y Linux, luego analiza este repositorio con el propio repo-guard y publica el informe en el resumen de la ejecución. Consulta [CONTRIBUTING](CONTRIBUTING.md).

---

## ⚠️ Limitaciones

- Hoy solo se ejecutan `segredos`, `arquivos-proibidos`, `padrao-seguro`, `higiene`, `ignores-soltos` y `waivers`. Los demás conectores aparecen como `nao_verificado` ("todavía no disponible").
- `padrao-seguro` todavía no lee código fuente; las reglas de código llegarán en una versión posterior.
- `padrao-seguro` no sigue un `include` relativo a un archivo que no sea a su vez un candidato (por ejemplo `include snippets/tls.inc;` en nginx). Tampoco se sigue un `include` de un archivo fuera del repositorio: se lista en `cobertura.fora` (fuera de la cobertura) y no cambia el veredicto.
- `segredos` analiza una copia temporal aplanada del alcance, por lo que no se aplican las exclusiones de carpetas por defecto de Gitleaks (como `node_modules/` y `vendor/`). Esto puede añadir hallazgos, nunca ocultarlos. Los archivos de más de 5.000.000 de bytes se omiten y se listan en la cobertura con el motivo.
- Los stacks detectados que no tienen un conector propio dan como resultado una evaluación parcial.
- El contenido que existe solo en el historial (binarios grandes, configuración de clientes de la nube) todavía no se evalúa y aparece en `conferir_a_mao`.
- Por ahora, los informes y los mensajes están solo en portugués de Brasil (consulta [Idioma del informe](#idioma-del-informe)).

---

## 🤝 Cómo añadir una verificación

Cada conector es una carpeta con un `conector.yml` (reglas, severidad, explicaciones y fuentes) y, cuando tiene código nativo, un `mod.rs`. Empieza desde `src/conectores/_modelo/` y sigue la [guía de conectores](docs/conectores.md).

---

## 📄 Licencia

Este proyecto está licenciado bajo la **Apache License 2.0** (provisional). Consulta el archivo [LICENSE](LICENSE) para más detalles.
