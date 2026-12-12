//! A base offline do OSV: um zip por ecossistema, baixado pelo próprio repo-guard (`doctor --update-db` e
//! `doctor --install`) e lido depois pelo OSV-Scanner em modo `--offline`.
//!
//! Layout dentro da pasta da base:
//! - `osv-scalibr/<Ecossistema>/all.zip`, com o nome do ecossistema como o do OSV (maiúsculas contam);
//! - `repoguard-osv-db.json`, o registro com a data de cada download.
//!
//! **Integridade.** O servidor do OSV não assina os zips. A conferência abaixo (abrir o zip e ler todas as
//! entradas, o que faz o crate `zip` conferir o CRC32 de cada uma) só pega download corrompido ou truncado,
//! não adulteração. Isso é uma limitação conhecida e documentada.
//!
//! A rede só aparece em `instalar::baixar_https_para_arquivo`, passado a `atualizar` como `baixar`. Os testes
//! passam um `baixar` falso.

use crate::i18n::{Idioma, Msg, msg, t};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use super::pasta_ferramentas;

/// Os ecossistemas da base, com a grafia do OSV.
pub const ECOSSISTEMAS_OSV: [&str; 8] = [
    "npm",
    "PyPI",
    "Go",
    "Packagist",
    "Maven",
    "RubyGems",
    "crates.io",
    "NuGet",
];

/// Limite de cada zip baixado: 1 GiB.
pub const LIMITE_ZIP_BYTES: u64 = 1 << 30;

/// O host dos zips.
const URL_BASE: &str = "https://osv-vulnerabilities.storage.googleapis.com";

const ARQUIVO_REGISTRO: &str = "repoguard-osv-db.json";
const VERSAO_REGISTRO: u32 = 1;

/// O que o registro guarda de um ecossistema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaBase {
    #[serde(rename = "downloaded_at")]
    pub baixado_em: DateTime<Utc>,
    /// Tamanho do zip.
    pub bytes: u64,
    /// Quantas entradas o zip tem.
    #[serde(rename = "entries")]
    pub entradas: u64,
}

/// O registro de downloads. Ausente ou ilegível, é vazio.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistroBase {
    pub ecossistemas: BTreeMap<String, EntradaBase>,
}

#[derive(Serialize, Deserialize)]
struct RegistroEmDisco {
    schema: u32,
    ecosystems: BTreeMap<String, EntradaBase>,
}

/// Por que um ecossistema não foi atualizado. O zip antigo, se havia, fica.
#[derive(Debug, PartialEq, Eq)]
pub enum ErroBase {
    /// O texto do erro de rede (em inglês, de `baixar_https_para_arquivo`).
    Download(String),
    AcimaDoLimite {
        limite: u64,
    },
    /// O zip não abre ou uma entrada não confere (CRC32 errado, truncada).
    ZipInvalido(String),
    SemEntradas,
    Gravacao(String),
}

impl ErroBase {
    /// O erro como a pessoa o lê, no idioma pedido.
    pub fn texto(&self, idioma: Idioma) -> String {
        t(idioma, &self.mensagem())
    }

    fn mensagem(&self) -> Msg {
        match self {
            ErroBase::Download(e) => msg::tools_download_failed(e),
            ErroBase::AcimaDoLimite { limite } => msg::osv_db_zip_over_limit(limite / (1 << 20)),
            ErroBase::ZipInvalido(e) => msg::osv_db_zip_refused(e),
            ErroBase::SemEntradas => msg::osv_db_zip_empty(),
            ErroBase::Gravacao(e) => msg::osv_db_write_failed(e),
        }
    }
}

impl fmt::Display for ErroBase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.texto(Idioma::En))
    }
}

impl std::error::Error for ErroBase {}

/// A pasta da base: `REPOGUARD_OSV_DB_DIR` se definida e não vazia; senão `osv-db` ao lado da pasta das
/// ferramentas (`%LOCALAPPDATA%\repoguard\osv-db` no Windows, `~/.local/share/repoguard/osv-db` no Linux).
/// Caminho que não seja absoluto é erro de configuração: resolveria contra a pasta atual, que pode ser o
/// repositório avaliado.
pub fn pasta_base_osv() -> Result<PathBuf, Msg> {
    let pasta = match std::env::var_os("REPOGUARD_OSV_DB_DIR") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => pasta_ferramentas()
            .parent()
            .map(|p| p.join("osv-db"))
            .unwrap_or_default(),
    };
    if pasta.is_absolute() {
        Ok(pasta)
    } else {
        Err(msg::osv_db_folder_not_absolute(pasta.display()))
    }
}

/// Onde o zip do ecossistema fica.
pub fn caminho_zip(pasta: &Path, eco: &str) -> PathBuf {
    pasta.join("osv-scalibr").join(eco).join("all.zip")
}

fn caminho_registro(pasta: &Path) -> PathBuf {
    pasta.join(ARQUIVO_REGISTRO)
}

/// Lê o registro. Ausente, ilegível, de outro esquema ou com data inválida: registro vazio (os zips
/// passam a contar como ausentes).
pub fn ler_registro(pasta: &Path) -> RegistroBase {
    let Ok(bytes) = std::fs::read(caminho_registro(pasta)) else {
        return RegistroBase::default();
    };
    match serde_json::from_slice::<RegistroEmDisco>(&bytes) {
        Ok(r) if r.schema == VERSAO_REGISTRO => RegistroBase {
            ecossistemas: r.ecosystems,
        },
        _ => RegistroBase::default(),
    }
}

/// O zip do ecossistema existe e há uma linha dele no registro. Zip sem linha conta como ausente.
pub fn zip_disponivel(pasta: &Path, reg: &RegistroBase, eco: &str) -> bool {
    if eco.contains(['/', '\\']) || eco.contains("..") {
        return false;
    }
    reg.ecossistemas.contains_key(eco) && caminho_zip(pasta, eco).is_file()
}

/// Baixa e troca o zip de cada ecossistema de `ecos`, um por vez, regravando o registro depois de cada um.
/// `baixar(url, destino, limite)` grava o zip em `destino` e devolve os bytes (o `doctor` passa
/// `baixar_https_para_arquivo`). O zip só entra se abrir, tiver entradas e todas as entradas lerem com o
/// CRC32 certo; senão o antigo fica. Um ecossistema que falha não impede os seguintes.
pub fn atualizar(
    pasta: &Path,
    ecos: &[&str],
    baixar: &dyn Fn(&str, &Path, u64) -> Result<u64, String>,
    agora: DateTime<Utc>,
) -> Vec<(String, Result<EntradaBase, ErroBase>)> {
    // Sem fração de segundo: o registro fica legível.
    let agora = DateTime::from_timestamp(agora.timestamp(), 0).unwrap_or(agora);
    ecos.iter()
        .map(|eco| ((*eco).to_string(), atualizar_um(pasta, eco, baixar, agora)))
        .collect()
}

fn atualizar_um(
    pasta: &Path,
    eco: &str,
    baixar: &dyn Fn(&str, &Path, u64) -> Result<u64, String>,
    agora: DateTime<Utc>,
) -> Result<EntradaBase, ErroBase> {
    let grav = |e: io::Error| ErroBase::Gravacao(e.to_string());
    let destino = caminho_zip(pasta, eco);
    let dir = destino.parent().expect("o zip fica numa pasta");
    std::fs::create_dir_all(dir).map_err(grav)?;
    // Temporário na mesma pasta (a troca é um rename), apagado se algo falhar.
    let temp = tempfile::Builder::new()
        .prefix("all.zip.")
        .suffix(".part")
        .tempfile_in(dir)
        .map_err(grav)?
        .into_temp_path();

    let url = format!("{URL_BASE}/{eco}/all.zip");
    let baixados = baixar(&url, &temp, LIMITE_ZIP_BYTES).map_err(ErroBase::Download)?;
    let bytes = std::fs::metadata(&temp).map_err(grav)?.len();
    if baixados.max(bytes) > LIMITE_ZIP_BYTES {
        return Err(ErroBase::AcimaDoLimite {
            limite: LIMITE_ZIP_BYTES,
        });
    }
    let entradas = validar_zip(&temp)?;

    temp.persist(&destino)
        .map_err(|e| ErroBase::Gravacao(e.error.to_string()))?;
    let entrada = EntradaBase {
        baixado_em: agora,
        bytes,
        entradas,
    };
    let mut reg = ler_registro(pasta);
    reg.ecossistemas.insert(eco.to_string(), entrada.clone());
    gravar_registro(pasta, &reg).map_err(grav)?;
    Ok(entrada)
}

/// Abre o zip e lê cada entrada até o fim: o crate `zip` confere o CRC32 ao chegar ao fim de cada uma.
/// Devolve o número de entradas.
fn validar_zip(caminho: &Path) -> Result<u64, ErroBase> {
    let invalido = |e: &dyn fmt::Display| ErroBase::ZipInvalido(e.to_string());
    let arquivo = std::fs::File::open(caminho).map_err(|e| invalido(&e))?;
    let mut z = zip::ZipArchive::new(io::BufReader::new(arquivo)).map_err(|e| invalido(&e))?;
    if z.is_empty() {
        return Err(ErroBase::SemEntradas);
    }
    for i in 0..z.len() {
        let mut entrada = z.by_index(i).map_err(|e| invalido(&e))?;
        io::copy(&mut entrada, &mut io::sink()).map_err(|e| invalido(&e))?;
    }
    Ok(z.len() as u64)
}

/// Grava o registro por um temporário na mesma pasta e um rename.
fn gravar_registro(pasta: &Path, reg: &RegistroBase) -> io::Result<()> {
    let json = serde_json::to_vec_pretty(&RegistroEmDisco {
        schema: VERSAO_REGISTRO,
        ecosystems: reg.ecossistemas.clone(),
    })
    .map_err(io::Error::other)?;
    std::fs::create_dir_all(pasta)?;
    let mut temp = tempfile::Builder::new()
        .prefix("repoguard-osv-db.")
        .suffix(".part")
        .tempfile_in(pasta)?;
    io::Write::write_all(&mut temp, &json)?;
    temp.persist(caminho_registro(pasta)).map_err(|e| e.error)?;
    Ok(())
}

/// A hora de agora em UTC, sem depender do relógio do `chrono` (feature desligada, como em `scan::hoje_utc`).
pub fn agora_utc() -> DateTime<Utc> {
    let segundos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    DateTime::from_timestamp(segundos, 0).unwrap_or(DateTime::UNIX_EPOCH)
}
