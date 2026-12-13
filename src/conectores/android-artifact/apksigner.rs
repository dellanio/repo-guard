//! `apksigner` opcional (só `.apk`): procurado no `PATH` (entradas absolutas) e no `build-tools` do
//! Android SDK (`ANDROID_HOME`, `ANDROID_SDK_ROOT`), e rodado sem shell pelo executor do 2a, com
//! timeout. Não está no manifesto de download (§4.13).
//!
//! No Windows o `apksigner` é um `.bat`, que só roda pelo `cmd.exe`: em vez dele, roda-se
//! `java -jar <build-tools>/lib/apksigner.jar`, com o `java` de `JAVA_HOME` ou de uma entrada absoluta
//! do `PATH`. Sem Java, o `apksigner` conta como ausente.

use crate::ferramentas::executar::rodar;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Tempo máximo do `apksigner verify`.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// Como rodar o `apksigner`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Comando {
    /// O executável (Unix: o script do SDK, com shebang, rodado direto).
    Direto(PathBuf),
    /// `java -jar apksigner.jar`.
    Jar { java: PathBuf, jar: PathBuf },
}

impl Comando {
    /// O caminho mostrado pelo `doctor`.
    pub fn caminho(&self) -> &Path {
        match self {
            Comando::Direto(p) => p,
            Comando::Jar { jar, .. } => jar,
        }
    }
}

/// O que o `apksigner` disse de um APK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResultadoApksigner {
    /// `verify` saiu com 0.
    Verificado,
    /// `verify` saiu com outro código (ou por sinal, `None`).
    Recusado(Option<i32>),
    /// Não rodou (timeout, saída grande, falha ao iniciar), com o texto do erro.
    Falhou(String),
    /// Não foi encontrado.
    Ausente,
}

fn arquivo(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
}

/// As pastas `build-tools/<versão>` de um SDK, da maior versão para a menor.
fn build_tools(sdk: &Path) -> Vec<PathBuf> {
    let mut v: Vec<(Vec<u64>, PathBuf)> = std::fs::read_dir(sdk.join("build-tools"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let nome = e.file_name().into_string().ok()?;
            let chave: Vec<u64> = nome
                .split(|c: char| !c.is_ascii_digit())
                .filter_map(|p| p.parse().ok())
                .collect();
            Some((chave, e.path()))
        })
        .collect();
    v.sort();
    v.into_iter().rev().map(|(_, p)| p).collect()
}

/// Procura o `apksigner` com as variáveis dadas (`PATH`, `ANDROID_HOME`, `ANDROID_SDK_ROOT`,
/// `JAVA_HOME`). Só caminhos absolutos contam: nada vem da pasta atual, que pode ser o repositório.
pub fn procurar(var: &dyn Fn(&str) -> Option<OsString>, windows: bool) -> Option<Comando> {
    let path: Vec<PathBuf> = var("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .filter(|d| d.is_absolute())
                .collect()
        })
        .unwrap_or_default();
    let mut pastas: Vec<PathBuf> = path.clone();
    for v in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(s) = var(v).map(PathBuf::from).filter(|p| p.is_absolute()) {
            pastas.extend(build_tools(&s));
        }
    }
    if !windows {
        return pastas
            .iter()
            .map(|d| d.join("apksigner"))
            .find(|c| arquivo(c))
            .map(Comando::Direto);
    }
    let jar = pastas
        .iter()
        .filter(|d| arquivo(&d.join("apksigner.bat")))
        .map(|d| d.join("lib").join("apksigner.jar"))
        .find(|j| arquivo(j))?;
    let java = var("JAVA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|h| h.join("bin").join("java.exe"))
        .filter(|j| arquivo(j))
        .or_else(|| path.iter().map(|d| d.join("java.exe")).find(|j| arquivo(j)))?;
    Some(Comando::Jar { java, jar })
}

/// O `apksigner` desta máquina.
pub fn localizar() -> Option<Comando> {
    procurar(&|n| std::env::var_os(n), cfg!(windows))
}

/// `apksigner verify <apk>` sem shell, na pasta do APK, com [`TIMEOUT`].
pub fn verificar(c: &Comando, apk: &Path) -> ResultadoApksigner {
    let (bin, mut args): (&Path, Vec<OsString>) = match c {
        Comando::Direto(p) => (p, vec![]),
        Comando::Jar { java, jar } => (java, vec!["-jar".into(), jar.into()]),
    };
    args.push("verify".into());
    args.push(apk.into());
    let pasta = apk.parent().unwrap_or(Path::new("."));
    match rodar(bin, &args, pasta, TIMEOUT) {
        Ok(s) if s.codigo == Some(0) => ResultadoApksigner::Verificado,
        Ok(s) => ResultadoApksigner::Recusado(s.codigo),
        Err(e) => ResultadoApksigner::Falhou(e.to_string()),
    }
}
