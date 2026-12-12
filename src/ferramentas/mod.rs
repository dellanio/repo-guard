//! Ferramentas externas (§4.13 e §4.14 do desenho): o manifesto embutido, a instalação verificada por
//! SHA-256 (`instalar`) e a execução com ambiente limpo, timeout e saída limitada (`executar`).
//!
//! A ferramenta usada é só a do manifesto: `<pasta>/<nome>/<versao>/<nome-base do membro>`, dentro da pasta do
//! repo-guard. Outra versão instalada e cópias no `PATH` não contam.

pub mod base_osv;
pub mod checagem;
pub mod executar;
pub mod instalar;
pub mod manifesto;

use std::fmt;
use std::path::{Path, PathBuf};

pub use instalar::instalar;

/// Plataformas com pacote no manifesto (§5 do desenho).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Plataforma {
    WindowsX64,
    LinuxX64,
    LinuxArm64,
}

impl Plataforma {
    /// O nome usado no `manifesto.yml`.
    pub fn nome(self) -> &'static str {
        match self {
            Plataforma::WindowsX64 => "windows-x64",
            Plataforma::LinuxX64 => "linux-x64",
            Plataforma::LinuxArm64 => "linux-arm64",
        }
    }
}

impl fmt::Display for Plataforma {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.nome())
    }
}

/// Formato do pacote publicado. Nome distinto de `relatorio::Formato`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatoPacote {
    TarGz,
    Zip,
    /// O asset é o próprio executável (sem arquivo compactado).
    Binario,
}

/// Pacote de uma ferramenta para uma plataforma.
#[derive(Debug)]
pub struct Pacote {
    pub plataforma: Plataforma,
    /// Sempre `https://` (o `build.rs` recusa outro esquema).
    pub url: &'static str,
    /// SHA-256 do pacote, em hexadecimal minúsculo; conferido antes de abrir o arquivo.
    pub sha256: &'static str,
    pub formato: FormatoPacote,
    /// O executável: nome na raiz do pacote ou `pasta/arquivo` (uma pasta). No formato `Binario` é o nome
    /// com que o download é gravado. Fica instalado pelo nome-base (`nome_instalado`).
    pub membro: &'static str,
    /// Arquivos da mesma pasta do membro, extraídos junto e exigidos por `localizar_em`.
    pub companheiros: &'static [&'static str],
}

impl Pacote {
    /// O nome do executável instalado: o nome-base do membro.
    pub fn nome_instalado(&self) -> &'static str {
        self.membro.rsplit('/').next().unwrap_or(self.membro)
    }
}

/// Uma ferramenta do manifesto.
#[derive(Debug)]
pub struct Ferramenta {
    pub nome: &'static str,
    pub versao: &'static str,
    pub pacotes: &'static [Pacote],
}

impl Ferramenta {
    pub fn pacote(&self, p: Plataforma) -> Option<&Pacote> {
        self.pacotes.iter().find(|x| x.plataforma == p)
    }
}

// Gera `pub static FERRAMENTAS: &[Ferramenta]` a partir de `src/ferramentas/manifesto.yml`.
include!(concat!(env!("OUT_DIR"), "/ferramentas_gerado.rs"));

/// A ferramenta do manifesto com esse nome.
pub fn buscar(nome: &str) -> Option<&'static Ferramenta> {
    FERRAMENTAS.iter().find(|f| f.nome == nome)
}

/// A plataforma em que o repo-guard está rodando, se o manifesto a suporta.
pub fn plataforma_atual() -> Option<Plataforma> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some(Plataforma::WindowsX64)
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some(Plataforma::LinuxX64)
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some(Plataforma::LinuxArm64)
    } else {
        None
    }
}

/// Pasta das ferramentas: `REPOGUARD_TOOLS_DIR` se definida (e não vazia); senão
/// `%LOCALAPPDATA%\repoguard\tools` (Windows) ou `~/.local/share/repoguard/tools`.
///
/// Sem pasta pessoal conhecida, devolve um caminho vazio: `localizar` e `instalar` recusam caminho que
/// não seja absoluto, porque um caminho relativo resolveria contra a pasta atual, que pode ser o
/// repositório avaliado.
pub fn pasta_ferramentas() -> PathBuf {
    if let Some(v) = std::env::var_os("REPOGUARD_TOOLS_DIR")
        && !v.is_empty()
    {
        return PathBuf::from(v);
    }
    let base = if cfg!(windows) {
        dirs::data_local_dir()
    } else {
        dirs::home_dir().map(|h| h.join(".local").join("share"))
    };
    base.map(|b| b.join("repoguard").join("tools"))
        .unwrap_or_default()
}

/// Onde o binário da versão do manifesto fica: `<pasta>/<nome>/<versao>/<nome-base do membro>`.
pub fn caminho_instalado(f: &Ferramenta, p: Plataforma, pasta: &Path) -> Option<PathBuf> {
    let pacote = f.pacote(p)?;
    Some(
        pasta
            .join(f.nome)
            .join(f.versao)
            .join(pacote.nome_instalado()),
    )
}

/// O binário da ferramenta na versão do manifesto, na pasta do repo-guard e para esta plataforma.
pub fn localizar(f: &Ferramenta) -> Option<PathBuf> {
    localizar_em(f, plataforma_atual()?, &pasta_ferramentas())
}

/// Como `localizar`, com plataforma e pasta explícitas. Só conta um arquivo comum (não link) em
/// `<pasta>/<nome>/<versao>/<nome-base do membro>` com os companheiros ao lado, e só se a pasta for absoluta.
pub fn localizar_em(f: &Ferramenta, p: Plataforma, pasta: &Path) -> Option<PathBuf> {
    if !pasta.is_absolute() {
        return None;
    }
    let caminho = caminho_instalado(f, p, pasta)?;
    let pacote = f.pacote(p)?;
    (e_arquivo_comum(&caminho) && companheiros_presentes(&caminho, pacote)).then_some(caminho)
}

/// Todos os companheiros do pacote estão, como arquivos comuns, ao lado do executável.
fn companheiros_presentes(executavel: &Path, pacote: &Pacote) -> bool {
    let Some(dir) = executavel.parent() else {
        return false;
    };
    pacote
        .companheiros
        .iter()
        .all(|c| e_arquivo_comum(&dir.join(c)))
}

/// `true` se `caminho` é um arquivo comum, sem seguir link simbólico.
fn e_arquivo_comum(caminho: &Path) -> bool {
    std::fs::symlink_metadata(caminho).is_ok_and(|m| m.file_type().is_file())
}

/// Estado de uma ferramenta na pasta do repo-guard, para o `doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EstadoFerramenta {
    /// A versão do manifesto está instalada neste caminho.
    Instalada(PathBuf),
    /// Só outras versões estão instaladas (ordenadas); conta como ausente.
    OutraVersao(Vec<String>),
    Ausente,
    /// O manifesto não tem pacote para esta plataforma.
    SemPacote,
}

pub fn estado_em(f: &Ferramenta, p: Plataforma, pasta: &Path) -> EstadoFerramenta {
    let Some(pacote) = f.pacote(p) else {
        return EstadoFerramenta::SemPacote;
    };
    if let Some(c) = localizar_em(f, p, pasta) {
        return EstadoFerramenta::Instalada(c);
    }
    if !pasta.is_absolute() {
        return EstadoFerramenta::Ausente;
    }
    let mut outras: Vec<String> = std::fs::read_dir(pasta.join(f.nome))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let versao = e.file_name().into_string().ok()?;
            (versao != f.versao
                && e_arquivo_comum(&e.path().join(pacote.nome_instalado()))
                && companheiros_presentes(&e.path().join(pacote.nome_instalado()), pacote))
            .then_some(versao)
        })
        .collect();
    outras.sort();
    if outras.is_empty() {
        EstadoFerramenta::Ausente
    } else {
        EstadoFerramenta::OutraVersao(outras)
    }
}
