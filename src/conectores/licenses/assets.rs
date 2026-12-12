//! Assets de terceiros (fontes, áudio, modelos 3D e ícones): `licenses.assets-without-notice` (há asset
//! e falta um arquivo de aviso na raiz) e `licenses.asset-without-origin` (fonte ou ícone sem arquivo de
//! origem na pasta e sem a pasta citada num aviso da raiz). Só olha os nomes dos arquivos, e lê os
//! avisos da raiz.

use crate::escopo::Escopo;
use std::collections::{BTreeMap, BTreeSet};

const FONTES: &[&str] = &["ttf", "otf", "woff", "woff2", "eot"];
const AUDIO: &[&str] = &["mp3", "wav", "ogg", "flac", "m4a", "aac"];
const MODELOS_3D: &[&str] = &["glb", "gltf", "fbx", "obj", "blend", "dae", "stl", "3ds"];
const ICONES: &[&str] = &["ico", "icns"];

/// Nomes-base (em minúsculas, como prefixo) dos arquivos de aviso da raiz.
const AVISOS: &[&str] = &[
    "notice",
    "third_party_notices",
    "third-party-notices",
    "thirdpartynotices",
];

/// Nomes-base (em minúsculas, como prefixo) dos arquivos que declaram a origem de um asset na pasta.
const ORIGENS: &[&str] = &[
    "license",
    "licence",
    "ofl",
    "copying",
    "readme",
    "notice",
    "credits",
    "attribution",
];

/// A pasta de um caminho (`""` para a raiz).
fn pasta(caminho: &str) -> &str {
    caminho.rsplit_once('/').map_or("", |(p, _)| p)
}

fn nome_base(caminho: &str) -> &str {
    caminho.rsplit('/').next().unwrap_or(caminho)
}

fn extensao(nome: &str) -> String {
    nome.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn e_de_origem(nome: &str) -> bool {
    let n = nome.to_ascii_lowercase();
    ORIGENS.iter().any(|p| n.starts_with(p))
}

fn em_pasta_de_icones(caminho: &str) -> bool {
    pasta(caminho)
        .split('/')
        .any(|c| c.eq_ignore_ascii_case("icons") || c.eq_ignore_ascii_case("icon"))
}

/// O tipo de um asset que importa para a origem: fonte ou ícone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tipo {
    ExigeOrigem,
    SoAviso,
}

/// O tipo do asset, ou `None` se o arquivo não é asset. Num arquivo de origem dentro de uma pasta de
/// ícones o próprio `README` não é asset.
fn tipo_de(caminho: &str) -> Option<Tipo> {
    let nome = nome_base(caminho);
    let ext = extensao(nome);
    let ext = ext.as_str();
    if FONTES.contains(&ext) || ICONES.contains(&ext) {
        Some(Tipo::ExigeOrigem)
    } else if AUDIO.contains(&ext) || MODELOS_3D.contains(&ext) {
        Some(Tipo::SoAviso)
    } else if em_pasta_de_icones(caminho) && !e_de_origem(nome) {
        Some(Tipo::ExigeOrigem)
    } else {
        None
    }
}

/// Os arquivos de aviso da raiz (`NOTICE`, `NOTICE.*`, `THIRD_PARTY_NOTICES*`, ...), sem diferenciar
/// maiúsculas.
pub fn avisos_da_raiz(arquivos: &[String]) -> Vec<String> {
    arquivos
        .iter()
        .filter(|a| {
            let n = a.to_ascii_lowercase();
            !a.contains('/') && AVISOS.iter().any(|p| n.starts_with(p))
        })
        .cloned()
        .collect()
}

/// Os assets de uma pasta.
#[derive(Debug, Default)]
pub struct PastaDeAssets {
    /// O primeiro asset da pasta (em ordem), o local de `assets-without-notice`.
    pub primeiro: String,
    /// O primeiro asset que exige origem (fonte ou ícone), o local de `asset-without-origin`.
    pub primeiro_exige: String,
    /// Quantos assets a pasta tem.
    pub total: u64,
    /// Quantos deles são fonte ou ícone, que exigem origem.
    pub exigem_origem: u64,
}

/// O resultado da análise dos assets.
#[derive(Debug, Default)]
pub struct Analise {
    /// Os assets avaliados.
    pub avaliados: u64,
    /// Há um aviso (`NOTICE`, ...) na raiz.
    pub tem_aviso: bool,
    /// As pastas com assets, ordenadas pelo caminho (`""` é a raiz).
    pub pastas: BTreeMap<String, PastaDeAssets>,
    /// As pastas com fonte ou ícone sem origem na pasta e que nenhum aviso da raiz cita.
    pub sem_origem: Vec<String>,
}

/// Analisa os assets de `arquivos` (ordenados). Os avisos da raiz são lidos para ver quais pastas citam.
pub fn analisar(escopo: &Escopo, arquivos: &[String]) -> Analise {
    let avisos = avisos_da_raiz(arquivos);
    let mut a = Analise {
        tem_aviso: !avisos.is_empty(),
        ..Analise::default()
    };
    let mut com_origem: BTreeSet<&str> = BTreeSet::new();
    for arq in arquivos {
        if e_de_origem(nome_base(arq)) {
            com_origem.insert(pasta(arq));
        }
    }
    for arq in arquivos {
        let Some(tipo) = tipo_de(arq) else {
            continue;
        };
        a.avaliados += 1;
        let p = a.pastas.entry(pasta(arq).to_string()).or_default();
        if p.total == 0 {
            p.primeiro = arq.clone();
        }
        p.total += 1;
        if tipo == Tipo::ExigeOrigem {
            if p.exigem_origem == 0 {
                p.primeiro_exige = arq.clone();
            }
            p.exigem_origem += 1;
        }
    }
    let textos: Vec<String> = avisos
        .iter()
        .filter_map(|n| escopo.ler(n))
        .map(|b| String::from_utf8_lossy(&b).replace('\\', "/"))
        .collect();
    for (nome, p) in a.pastas.iter_mut() {
        let tem_origem = com_origem.contains(nome.as_str());
        let citada = !nome.is_empty() && textos.iter().any(|t| t.contains(nome.as_str()));
        if p.exigem_origem > 0 && !tem_origem && !citada {
            a.sem_origem.push(nome.clone());
        }
    }
    a
}
