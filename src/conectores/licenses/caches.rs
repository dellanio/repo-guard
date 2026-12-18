//! Localização dos caches locais do Gradle, do Maven e do Cargo e leitura segura do `.pom` ou do
//! `Cargo.toml` de uma coordenada. Sem rede e sem executar processos. As coordenadas vêm de arquivos do
//! repositório analisado (não confiáveis): são validadas antes de montar qualquer caminho, nada fora da
//! raiz do cache é lido e cada arquivo tem limite de tamanho. Nenhum caminho da máquina sai daqui.

use flate2::read::GzDecoder;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Limite de leitura de um `.pom` ou `Cargo.toml`.
const LIMITE_ARQUIVO: u64 = 4 * 1024 * 1024;
/// Limite do `.crate` inteiro (tar.gz).
const LIMITE_CRATE: u64 = 50 * 1024 * 1024;
/// Tamanho máximo de cada parte de uma coordenada.
const LIMITE_PARTE: usize = 200;

/// Raízes dos caches locais; `None` quando a raiz não pôde ser determinada.
#[derive(Debug, Clone, Default)]
pub struct Caches {
    pub gradle: Option<PathBuf>,
    pub maven: Option<PathBuf>,
    pub cargo: Option<PathBuf>,
}

fn variavel(nome: &str) -> Option<PathBuf> {
    match std::env::var_os(nome) {
        Some(v) if !v.is_empty() => Some(PathBuf::from(v)),
        _ => None,
    }
}

impl Caches {
    /// `$GRADLE_USER_HOME` ou `~/.gradle`; `$REPOGUARD_MAVEN_REPO` ou `~/.m2/repository`; `$CARGO_HOME`
    /// ou `~/.cargo`. Variável vazia conta como ausente.
    pub fn do_ambiente() -> Caches {
        let home = dirs::home_dir();
        Caches {
            gradle: variavel("GRADLE_USER_HOME")
                .or_else(|| home.as_ref().map(|h| h.join(".gradle"))),
            maven: variavel("REPOGUARD_MAVEN_REPO")
                .or_else(|| home.as_ref().map(|h| h.join(".m2").join("repository"))),
            cargo: variavel("CARGO_HOME").or_else(|| home.as_ref().map(|h| h.join(".cargo"))),
        }
    }
}

fn parte_valida(s: &str, permitido: impl Fn(char) -> bool) -> bool {
    !s.is_empty()
        && s.len() <= LIMITE_PARTE
        && !s.starts_with('.')
        && !s.contains("..")
        && s.chars().all(permitido)
}

fn caractere_java(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-')
}

/// Grupo, artefato e versão só com `[A-Za-z0-9._+-]`, sem começar por `.`, sem `..`, até 200 caracteres.
pub fn coordenada_java_valida(grupo: &str, artefato: &str, versao: &str) -> bool {
    [grupo, artefato, versao]
        .iter()
        .all(|p| parte_valida(p, caractere_java))
}

fn crate_valido(nome: &str, versao: &str) -> bool {
    parte_valida(nome, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
    }) && parte_valida(versao, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-')
    })
}

/// Lê no máximo `limite` bytes de um arquivo comum (não segue link simbólico); `None` se maior.
fn ler_limitado(caminho: &Path, limite: u64) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(caminho).ok()?;
    if !meta.is_file() || meta.len() > limite {
        return None;
    }
    let mut buf = Vec::new();
    fs::File::open(caminho)
        .ok()?
        .take(limite + 1)
        .read_to_end(&mut buf)
        .ok()?;
    (buf.len() as u64 <= limite).then_some(buf)
}

/// Subpastas reais (sem link simbólico) de `pasta`, em ordem estável.
fn subpastas(pasta: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(pasta) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

fn pom_gradle(raiz: &Path, grupo: &str, artefato: &str, versao: &str) -> Option<Vec<u8>> {
    let base = raiz
        .join("caches")
        .join("modules-2")
        .join("files-2.1")
        .join(grupo)
        .join(artefato)
        .join(versao);
    let nome = format!("{artefato}-{versao}.pom");
    // Entre a versão e o arquivo há uma pasta de hash arbitrária.
    subpastas(&base)
        .iter()
        .find_map(|h| ler_limitado(&h.join(&nome), LIMITE_ARQUIVO))
}

fn pom_maven(raiz: &Path, grupo: &str, artefato: &str, versao: &str) -> Option<Vec<u8>> {
    let mut caminho = raiz.to_path_buf();
    for p in grupo.split('.') {
        caminho.push(p);
    }
    caminho.push(artefato);
    caminho.push(versao);
    caminho.push(format!("{artefato}-{versao}.pom"));
    ler_limitado(&caminho, LIMITE_ARQUIVO)
}

/// O `.pom` da coordenada nos caches locais. Para lockfiles do Gradle (`gradle_primeiro`) tenta o cache
/// do Gradle e depois o Maven local; para `pom.xml`, o contrário. Coordenada inválida: `None`.
pub fn pom_no_cache(
    c: &Caches,
    grupo: &str,
    artefato: &str,
    versao: &str,
    gradle_primeiro: bool,
) -> Option<Vec<u8>> {
    if !coordenada_java_valida(grupo, artefato, versao) {
        return None;
    }
    let do_gradle = || {
        c.gradle
            .as_deref()
            .and_then(|r| pom_gradle(r, grupo, artefato, versao))
    };
    let do_maven = || {
        c.maven
            .as_deref()
            .and_then(|r| pom_maven(r, grupo, artefato, versao))
    };
    if gradle_primeiro {
        do_gradle().or_else(do_maven)
    } else {
        do_maven().or_else(do_gradle)
    }
}

fn crate_extraido(raiz: &Path, nome: &str, versao: &str) -> Option<Vec<u8>> {
    let dir = format!("{nome}-{versao}");
    subpastas(&raiz.join("registry").join("src"))
        .iter()
        .find_map(|r| ler_limitado(&r.join(&dir).join("Cargo.toml"), LIMITE_ARQUIVO))
}

fn crate_empacotado(raiz: &Path, nome: &str, versao: &str) -> Option<Vec<u8>> {
    let dir = format!("{nome}-{versao}");
    let arquivo = format!("{dir}.crate");
    let esperado = format!("{dir}/Cargo.toml");
    let bytes = subpastas(&raiz.join("registry").join("cache"))
        .iter()
        .find_map(|r| ler_limitado(&r.join(&arquivo), LIMITE_CRATE))?;
    let mut tar = tar::Archive::new(GzDecoder::new(bytes.as_slice()));
    for entrada in tar.entries().ok()? {
        let entrada = entrada.ok()?;
        let caminho = entrada.path().ok()?.to_string_lossy().replace('\\', "/");
        if caminho != esperado || !entrada.header().entry_type().is_file() {
            continue;
        }
        let mut buf = Vec::new();
        entrada
            .take(LIMITE_ARQUIVO + 1)
            .read_to_end(&mut buf)
            .ok()?;
        return (buf.len() as u64 <= LIMITE_ARQUIVO).then_some(buf);
    }
    None
}

/// O `Cargo.toml` do crate no cache do Cargo: o código extraído em `registry/src` ou, na falta dele, a
/// entrada dentro do `.crate` em `registry/cache`. Nome ou versão inválidos: `None`.
pub fn cargo_toml_no_cache(c: &Caches, nome: &str, versao: &str) -> Option<Vec<u8>> {
    if !crate_valido(nome, versao) {
        return None;
    }
    let raiz = c.cargo.as_deref()?;
    crate_extraido(raiz, nome, versao).or_else(|| crate_empacotado(raiz, nome, versao))
}
