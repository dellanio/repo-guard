//! Configuração do projeto (`.repoguard.yml`) e denylist privada do dono.

use crate::escopo::{ErroLeitura, LIMITE_BLOB_BYTES, ler_sem_seguir};
use crate::i18n::Idioma;
use crate::modelo::{Perfil, Visibilidade};
use chrono::NaiveDate;
use globset::Glob;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const NOMES_AGENTE_PERMITIVEIS: &[&str] = &[
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "CODEX.md",
    ".cursorrules",
    ".windsurfrules",
];

const NOME_CONFIG: &str = ".repoguard.yml";
const RELEASES_PADRAO: u32 = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentePermitido {
    pub caminho: String,
    pub motivo: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlcanceWaiver {
    Arquivo {
        arquivo: String,
        linha: Option<u32>,
        hash_linha: Option<String>,
    },
    Github,
    Pasta(String),
    Repositorio,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiver {
    pub id: String,
    pub alcance: AlcanceWaiver,
    pub motivo: Option<String>,
    pub autor: Option<String>,
    pub expira_em: Option<NaiveDate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigProjeto {
    pub perfil: Option<Perfil>,
    pub visibilidade: Option<Visibilidade>,
    /// Idioma dos textos para pessoas (`language:`); a flag e a variável de ambiente vencem.
    pub idioma: Option<Idioma>,
    pub releases_publicos: u32,
    pub github_repo: Option<String>,
    pub desligados: Vec<String>,
    pub ignorados: Vec<String>,
    pub agentes_permitidos: Vec<AgentePermitido>,
    pub waivers: Vec<Waiver>,
}

impl Default for ConfigProjeto {
    fn default() -> Self {
        Self {
            perfil: None,
            visibilidade: None,
            idioma: None,
            releases_publicos: RELEASES_PADRAO,
            github_repo: None,
            desligados: vec![],
            ignorados: vec![],
            agentes_permitidos: vec![],
            waivers: vec![],
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Denylist {
    #[serde(rename = "literals")]
    pub literais: Vec<String>,
    pub regex: Vec<String>,
    pub allowed_git_emails: Vec<String>,
}

#[derive(Debug)]
pub enum ErroConfig {
    Yaml {
        arquivo: PathBuf,
        linha: usize,
        mensagem: String,
    },
    Invalida(String),
}

impl fmt::Display for ErroConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErroConfig::Yaml {
                arquivo,
                linha,
                mensagem,
            } => write!(f, "{}:{}: {}", arquivo.display(), linha, mensagem),
            ErroConfig::Invalida(m) => write!(f, "configuração inválida: {m}"),
        }
    }
}

impl std::error::Error for ErroConfig {}

// ---- formato do arquivo ----

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubBruto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgenteBruto {
    #[serde(rename = "path")]
    caminho: String,
    #[serde(default, rename = "reason")]
    motivo: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaiverBruto {
    id: String,
    #[serde(default, rename = "file", skip_serializing_if = "Option::is_none")]
    arquivo: Option<String>,
    #[serde(default, rename = "line", skip_serializing_if = "Option::is_none")]
    linha: Option<u32>,
    #[serde(default, rename = "line_hash", skip_serializing_if = "Option::is_none")]
    hash_linha: Option<String>,
    #[serde(default, rename = "target", skip_serializing_if = "Option::is_none")]
    alvo: Option<String>,
    #[serde(default, rename = "folder", skip_serializing_if = "Option::is_none")]
    pasta: Option<String>,
    #[serde(default, rename = "scope", skip_serializing_if = "Option::is_none")]
    escopo: Option<String>,
    #[serde(default, rename = "reason", skip_serializing_if = "Option::is_none")]
    motivo: Option<String>,
    #[serde(default, rename = "author", skip_serializing_if = "Option::is_none")]
    autor: Option<String>,
    #[serde(
        default,
        rename = "expires_on",
        skip_serializing_if = "Option::is_none"
    )]
    expira_em: Option<NaiveDate>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct ConfigBruta {
    #[serde(rename = "profile", skip_serializing_if = "Option::is_none")]
    perfil: Option<Perfil>,
    #[serde(rename = "visibility", skip_serializing_if = "Option::is_none")]
    visibilidade: Option<Visibilidade>,
    #[serde(rename = "public", skip_serializing_if = "Option::is_none")]
    publico: Option<bool>,
    #[serde(rename = "language", skip_serializing_if = "Option::is_none")]
    idioma: Option<String>,
    #[serde(rename = "public_releases", skip_serializing_if = "Option::is_none")]
    releases_publicos: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    github: Option<GithubBruto>,
    #[serde(rename = "disabled", skip_serializing_if = "Vec::is_empty")]
    desligados: Vec<String>,
    #[serde(rename = "ignored", skip_serializing_if = "Vec::is_empty")]
    ignorados: Vec<String>,
    #[serde(rename = "allowed_agents", skip_serializing_if = "Vec::is_empty")]
    agentes_permitidos: Vec<AgenteBruto>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    waivers: Vec<WaiverBruto>,
}

/// Chaves de topo do `.repoguard.yml` que mudaram de nome: `(antiga, nova)`.
const CHAVES_TOPO_RENOMEADAS: &[(&str, &str)] = &[
    ("perfil", "profile"),
    ("visibilidade", "visibility"),
    ("publico", "public"),
    ("releases_publicos", "public_releases"),
    ("desligados", "disabled"),
    ("ignorados", "ignored"),
    ("agentes_permitidos", "allowed_agents"),
];

/// Chaves de cada item de `agentes_permitidos` que mudaram de nome.
const CHAVES_AGENTE_RENOMEADAS: &[(&str, &str)] = &[("caminho", "path"), ("motivo", "reason")];

/// Chaves de cada item de `waivers` que mudaram de nome (`id` não muda).
const CHAVES_WAIVER_RENOMEADAS: &[(&str, &str)] = &[
    ("arquivo", "file"),
    ("linha", "line"),
    ("hash_linha", "line_hash"),
    ("alvo", "target"),
    ("pasta", "folder"),
    ("escopo", "scope"),
    ("motivo", "reason"),
    ("autor", "author"),
    ("expira_em", "expires_on"),
];

/// Chaves da denylist que mudaram de nome.
const CHAVES_DENYLIST_RENOMEADAS: &[(&str, &str)] = &[("literais", "literals")];

/// Procura no mapa uma chave antiga; devolve só a mensagem com os dois nomes, nunca um valor do arquivo.
fn chave_antiga_em(mapa: &serde_yaml_ng::Mapping, renomeadas: &[(&str, &str)]) -> Option<String> {
    mapa.keys().filter_map(|k| k.as_str()).find_map(|k| {
        renomeadas
            .iter()
            .find(|(antiga, _)| *antiga == k)
            .map(|(antiga, nova)| format!("chave '{antiga}' agora se chama '{nova}'"))
    })
}

/// Confere, antes do parse tipado, se o texto usa um nome de chave antigo (em português) e devolve a
/// explicação. Olha só os nomes das chaves; nenhum valor é lido para a mensagem.
fn explicar_chave_antiga(texto: &str) -> Option<String> {
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(texto).ok()?;
    let topo = doc.as_mapping()?;
    if let Some(m) = chave_antiga_em(topo, CHAVES_TOPO_RENOMEADAS) {
        return Some(m);
    }
    for (lista, renomeadas) in [
        ("agentes_permitidos", CHAVES_AGENTE_RENOMEADAS),
        ("allowed_agents", CHAVES_AGENTE_RENOMEADAS),
        ("waivers", CHAVES_WAIVER_RENOMEADAS),
    ] {
        let Some(itens) = topo.get(lista).and_then(|v| v.as_sequence()) else {
            continue;
        };
        for item in itens {
            if let Some(m) = item
                .as_mapping()
                .and_then(|m| chave_antiga_em(m, renomeadas))
            {
                return Some(m);
            }
        }
    }
    None
}

/// Mensagem do erro de YAML sem nenhum valor lido do arquivo: só o tipo do problema e, quando o serde a
/// dá, a lista do que o esquema aceita (nomes de campos e valores fixos, nunca o conteúdo do arquivo).
fn mensagem_sem_valores(e: &serde_yaml_ng::Error) -> String {
    let m = e.to_string();
    let m = m.split(" at line ").next().unwrap_or("");
    let tipo = if m.contains("unknown field") {
        "chave desconhecida"
    } else if m.contains("unknown variant") {
        "valor não aceito"
    } else if m.contains("invalid type") {
        "tipo de valor inválido"
    } else if m.contains("invalid value") || m.contains("invalid length") {
        "valor inválido"
    } else if m.contains("missing field") {
        "campo obrigatório ausente"
    } else if m.contains("duplicate") {
        "chave repetida"
    } else {
        return "YAML inválido".to_string();
    };
    let lista = matches!(tipo, "chave desconhecida" | "valor não aceito")
        .then(|| m.rsplit_once(", expected ").map(|(_, aceitos)| aceitos))
        .flatten()
        .map(|aceitos| aceitos.strip_prefix("one of ").unwrap_or(aceitos))
        .filter(|aceitos| !aceitos.is_empty());
    match lista {
        Some(aceitos) => format!("{tipo} (aceitos: {})", aceitos.replace(" or ", " ou ")),
        None => tipo.to_string(),
    }
}

fn erro_yaml(arquivo: &Path, e: &serde_yaml_ng::Error) -> ErroConfig {
    ErroConfig::Yaml {
        arquivo: arquivo.to_path_buf(),
        linha: e.location().map(|l| l.line()).unwrap_or(0),
        mensagem: mensagem_sem_valores(e),
    }
}

fn parse_yaml<T: serde::de::DeserializeOwned + Default>(
    arquivo: &Path,
    texto: &str,
) -> Result<T, ErroConfig> {
    if texto.trim().is_empty() {
        return Ok(T::default());
    }
    serde_yaml_ng::from_str(texto).map_err(|e| erro_yaml(arquivo, &e))
}

/// Como `parse_yaml`, mas sem repetir a mensagem do serde, que pode citar o valor lido.
fn parse_yaml_sem_valores<T: serde::de::DeserializeOwned + Default>(
    arquivo: &Path,
    texto: &str,
) -> Result<T, ErroConfig> {
    if let Some(m) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(texto)
        .ok()
        .as_ref()
        .and_then(|v| v.as_mapping())
        .and_then(|m| chave_antiga_em(m, CHAVES_DENYLIST_RENOMEADAS))
    {
        return Err(ErroConfig::Invalida(format!("{}: {m}", arquivo.display())));
    }
    parse_yaml(arquivo, texto).map_err(|e| match e {
        ErroConfig::Yaml { arquivo, linha, .. } => ErroConfig::Yaml {
            arquivo,
            linha,
            mensagem: "estrutura inválida da denylist".to_string(),
        },
        outro => outro,
    })
}

fn recusa_link(rel: &str) -> String {
    format!("{rel} é link simbólico ou não é arquivo comum; não é seguido")
}

/// Lê um arquivo do repositório sem seguir links simbólicos: confere cada componente do caminho com
/// `symlink_metadata` (como `Escopo::ler`) e recusa link, o que não for arquivo comum e o que passar de
/// `LIMITE_BLOB_BYTES`. Ausente devolve `None`. `rel` é relativo à raiz, com `/`.
pub fn ler_arquivo_do_repo(raiz: &Path, rel: &str) -> Result<Option<Vec<u8>>, ErroConfig> {
    ler_sem_seguir(raiz, rel, LIMITE_BLOB_BYTES).map_err(|e| {
        ErroConfig::Invalida(match e {
            ErroLeitura::CaminhoInvalido => format!(
                "caminho inválido: {rel} (use um caminho relativo à raiz, com '/', sem '..')"
            ),
            ErroLeitura::Link => recusa_link(rel),
            ErroLeitura::AcimaDoLimite => {
                format!("{rel} passa do limite de tamanho ({LIMITE_BLOB_BYTES} bytes); não é lido")
            }
            ErroLeitura::Io(e) => format!("não foi possível ler {rel}: {e}"),
        })
    })
}

fn ler(arquivo: &Path) -> Result<Option<String>, ErroConfig> {
    match std::fs::read_to_string(arquivo) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ErroConfig::Invalida(format!(
            "não foi possível ler {}: {e}",
            arquivo.display()
        ))),
    }
}

// ---- validação ----

fn agente_valido(a: &AgenteBruto) -> Result<(), String> {
    let c = &a.caminho;
    if c.contains(['*', '?', '[']) {
        return Err(format!("allowed_agents: '{c}' não pode ter curinga"));
    }
    if c.starts_with('/') || c.contains('\\') || c.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "allowed_agents: '{c}' deve ser um caminho relativo com '/', sem '..'"
        ));
    }
    if c.ends_with('/') {
        return Err(format!("allowed_agents: '{c}' é uma pasta"));
    }
    let nome = c.rsplit('/').next().unwrap_or("");
    if !NOMES_AGENTE_PERMITIVEIS.contains(&nome) {
        return Err(format!(
            "allowed_agents: '{c}' não é um arquivo de agente permitido ({})",
            NOMES_AGENTE_PERMITIVEIS.join(", ")
        ));
    }
    if a.motivo.trim().is_empty() {
        return Err(format!("allowed_agents: '{c}' exige um motivo"));
    }
    Ok(())
}

fn waiver_de(w: WaiverBruto) -> Result<Waiver, String> {
    let id = w.id.clone();
    let tem_arquivo = w.arquivo.is_some();
    if !tem_arquivo && (w.linha.is_some() || w.hash_linha.is_some()) {
        return Err(format!("waiver '{id}': 'line' e 'line_hash' exigem 'file'"));
    }
    let n = [
        tem_arquivo,
        w.alvo.is_some(),
        w.pasta.is_some(),
        w.escopo.is_some(),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if n != 1 {
        return Err(format!(
            "waiver '{id}': informe exatamente um alcance entre file, target, folder e scope (achei {n})"
        ));
    }
    let alcance = if let Some(arquivo) = w.arquivo {
        AlcanceWaiver::Arquivo {
            arquivo,
            linha: w.linha,
            hash_linha: w.hash_linha,
        }
    } else if let Some(alvo) = w.alvo {
        if alvo != "github" {
            return Err(format!("waiver '{id}': 'target' só aceita 'github'"));
        }
        AlcanceWaiver::Github
    } else if let Some(pasta) = w.pasta {
        AlcanceWaiver::Pasta(pasta)
    } else {
        let escopo = w.escopo.unwrap_or_default();
        if escopo != "repository" {
            return Err(format!("waiver '{id}': 'scope' só aceita 'repository'"));
        }
        AlcanceWaiver::Repositorio
    };
    Ok(Waiver {
        id,
        alcance,
        motivo: w.motivo,
        autor: w.autor,
        expira_em: w.expira_em,
    })
}

/// Todo id de conector do catálogo: os validadores esperados (ativos e planejados) e os donos de
/// núcleo (`github`, `waivers`), que aparecem como dono de regra.
pub fn conector_conhecido(id: &str) -> bool {
    crate::validador::esperado(id).is_some()
        || crate::catalogo::todas().iter().any(|r| r.dono == id)
}

fn converter(b: ConfigBruta) -> Result<ConfigProjeto, String> {
    let visibilidade = match (b.visibilidade, b.publico) {
        (Some(_), Some(_)) => {
            return Err("use 'visibility' ou 'public', não os dois".into());
        }
        (Some(v), None) => Some(v),
        (None, Some(true)) => Some(Visibilidade::Publica),
        (None, Some(false)) => Some(Visibilidade::Privada),
        (None, None) => None,
    };
    let idioma = match b.idioma.as_deref() {
        None => None,
        Some(c) => Some(Idioma::de_codigo(c).ok_or_else(|| {
            format!(
                "language: idioma desconhecido '{c}' (aceitos: {})",
                Idioma::aceitos()
            )
        })?),
    };
    for g in &b.ignorados {
        let glob = Glob::new(g).map_err(|e| format!("ignored: glob '{g}' inválido: {e}"))?;
        if glob.compile_matcher().is_match(NOME_CONFIG) {
            return Err(format!(
                "ignored: '{g}' casaria com {NOME_CONFIG}, que não pode ser ignorado"
            ));
        }
    }
    for d in &b.desligados {
        if !conector_conhecido(d) {
            return Err(format!("disabled: conector desconhecido '{d}'"));
        }
    }
    for a in &b.agentes_permitidos {
        agente_valido(a)?;
    }
    let waivers = b
        .waivers
        .into_iter()
        .map(waiver_de)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ConfigProjeto {
        perfil: b.perfil,
        visibilidade,
        idioma,
        releases_publicos: b.releases_publicos.unwrap_or(RELEASES_PADRAO),
        github_repo: b.github.and_then(|g| g.repo),
        desligados: b.desligados,
        ignorados: b.ignorados,
        agentes_permitidos: b
            .agentes_permitidos
            .into_iter()
            .map(|a| AgentePermitido {
                caminho: a.caminho,
                motivo: a.motivo,
            })
            .collect(),
        waivers,
    })
}

/// O valor de `language:` do `.repoguard.yml` da raiz, sem validar. Leitura tolerante: arquivo ausente,
/// ilegível, link, YAML quebrado, sem a chave ou com valor que não é texto → `None`. O erro do arquivo,
/// se houver, é dado depois pela carga normal (`carregar_config`), já no idioma escolhido.
pub fn idioma_do_repo(raiz: &Path) -> Option<String> {
    let bytes = ler_arquivo_do_repo(raiz, NOME_CONFIG).ok()??;
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_slice(&bytes).ok()?;
    doc.as_mapping()?
        .get("language")?
        .as_str()
        .map(str::to_string)
}

/// Lê `.repoguard.yml` na raiz; ausente devolve a configuração padrão.
pub fn carregar_config(raiz: &Path) -> Result<ConfigProjeto, ErroConfig> {
    let arquivo = raiz.join(NOME_CONFIG);
    let Some(bytes) = ler_arquivo_do_repo(raiz, NOME_CONFIG)? else {
        return Ok(ConfigProjeto::default());
    };
    let texto = String::from_utf8(bytes)
        .map_err(|_| ErroConfig::Invalida(format!("{NOME_CONFIG} não é UTF-8 válido")))?;
    if let Some(m) = explicar_chave_antiga(&texto) {
        return Err(ErroConfig::Invalida(format!("{NOME_CONFIG}: {m}")));
    }
    let bruta: ConfigBruta = parse_yaml(&arquivo, &texto)?;
    converter(bruta).map_err(ErroConfig::Invalida)
}

/// Grava `.repoguard.yml` na raiz, no mesmo esquema que `carregar_config` lê.
///
/// Nunca grava através de link simbólico: recusa se o destino existir e não for arquivo comum, e grava
/// num arquivo novo que depois toma o lugar do destino (a troca de nome não segue link).
pub fn salvar_config(raiz: &Path, cfg: &ConfigProjeto) -> io::Result<()> {
    let destino = raiz.join(NOME_CONFIG);
    match fs::symlink_metadata(&destino) {
        Ok(m) if !m.is_file() => return Err(io::Error::other(recusa_link(NOME_CONFIG))),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let texto = texto_config(cfg)?;
    let temporario = raiz.join(format!("{NOME_CONFIG}.tmp-{}", std::process::id()));
    let gravar = || -> io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporario)?;
        f.write_all(texto.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&temporario, &destino)
    };
    gravar().inspect_err(|_| {
        let _ = fs::remove_file(&temporario);
    })
}

fn texto_config(cfg: &ConfigProjeto) -> io::Result<String> {
    let bruta = ConfigBruta {
        perfil: cfg.perfil,
        visibilidade: cfg.visibilidade,
        publico: None,
        idioma: cfg.idioma.map(|i| i.codigo().to_string()),
        releases_publicos: (cfg.releases_publicos != RELEASES_PADRAO)
            .then_some(cfg.releases_publicos),
        github: cfg
            .github_repo
            .clone()
            .map(|r| GithubBruto { repo: Some(r) }),
        desligados: cfg.desligados.clone(),
        ignorados: cfg.ignorados.clone(),
        agentes_permitidos: cfg
            .agentes_permitidos
            .iter()
            .map(|a| AgenteBruto {
                caminho: a.caminho.clone(),
                motivo: a.motivo.clone(),
            })
            .collect(),
        waivers: cfg
            .waivers
            .iter()
            .map(|w| {
                let mut b = WaiverBruto {
                    id: w.id.clone(),
                    arquivo: None,
                    linha: None,
                    hash_linha: None,
                    alvo: None,
                    pasta: None,
                    escopo: None,
                    motivo: w.motivo.clone(),
                    autor: w.autor.clone(),
                    expira_em: w.expira_em,
                };
                match &w.alcance {
                    AlcanceWaiver::Arquivo {
                        arquivo,
                        linha,
                        hash_linha,
                    } => {
                        b.arquivo = Some(arquivo.clone());
                        b.linha = *linha;
                        b.hash_linha = hash_linha.clone();
                    }
                    AlcanceWaiver::Github => b.alvo = Some("github".into()),
                    AlcanceWaiver::Pasta(p) => b.pasta = Some(p.clone()),
                    AlcanceWaiver::Repositorio => b.escopo = Some("repository".into()),
                }
                b
            })
            .collect(),
    };
    serde_yaml_ng::to_string(&bruta).map_err(io::Error::other)
}

/// Caminho da denylist do dono (fora de qualquer repositório).
pub fn caminho_denylist() -> PathBuf {
    if let Some(v) = std::env::var_os("REPOGUARD_DENYLIST")
        && !v.is_empty()
    {
        return PathBuf::from(v);
    }
    let base = if cfg!(windows) {
        dirs::data_local_dir()
    } else {
        dirs::config_dir()
    }
    .unwrap_or_else(|| PathBuf::from("."));
    base.join("repoguard").join("owner-denylist.yml")
}

pub fn carregar_denylist() -> Result<Option<Denylist>, ErroConfig> {
    carregar_denylist_de(&caminho_denylist())
}

pub fn carregar_denylist_de(caminho: &Path) -> Result<Option<Denylist>, ErroConfig> {
    let Some(texto) = ler(caminho)? else {
        return Ok(None);
    };
    parse_yaml_sem_valores(caminho, &texto).map(Some)
}
