//! Configuração do projeto (`.repoguard.yml`) e denylist privada do dono.

use crate::escopo::{ErroLeitura, LIMITE_BLOB_BYTES, ler_sem_seguir};
use crate::i18n::{Idioma, Msg, msg, t};
use crate::modelo::{Perfil, Visibilidade};
use crate::yaml::ErroYaml;
use chrono::NaiveDate;
use globset::Glob;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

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
    /// Só em `dependencies.cve`: o pacote que o waiver cobre.
    pub pacote: Option<String>,
    /// Só em `dependencies.cve`: o id (ou alias) da vulnerabilidade que o waiver cobre.
    pub vulnerabilidade: Option<String>,
    /// Só nas regras de origem do `supply-chain`: o host que o waiver cobre, como escrito.
    pub host: Option<String>,
    /// O `id` (12 hex) do único achado que o waiver aceita, como escrito.
    pub achado: Option<String>,
    /// `approved_on`: informativa; no futuro, o waiver é inválido. Não muda o prazo.
    pub aprovado_em: Option<NaiveDate>,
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
    /// A configuração veio do arquivo de `--policy`, não da árvore avaliada.
    pub de_politica: bool,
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
            de_politica: false,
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
        /// Só o tipo do problema, nunca um valor do arquivo.
        mensagem: Msg,
    },
    Invalida(Msg),
    /// Erro no arquivo de `--policy`.
    Politica(Box<ErroConfig>),
}

impl ErroConfig {
    /// O erro como a pessoa o lê, no idioma pedido. O prefixo `arquivo:linha:` é dado, não texto.
    pub fn texto(&self, idioma: Idioma) -> String {
        match self {
            ErroConfig::Yaml {
                arquivo,
                linha,
                mensagem,
            } => format!("{}:{}: {}", arquivo.display(), linha, t(idioma, mensagem)),
            ErroConfig::Invalida(m) => t(idioma, &msg::config_invalid(t(idioma, m))),
            ErroConfig::Politica(e) => t(idioma, &msg::config_policy_error(e.texto(idioma))),
        }
    }
}

impl ErroConfig {
    /// O código e o texto do erro no JSON, sem caminho nem valor lido.
    pub fn para_json(&self, idioma: Idioma) -> (&'static str, String) {
        match self {
            ErroConfig::Yaml {
                arquivo,
                linha,
                mensagem,
            } => {
                let texto = t(idioma, &mensagem.sem_valores());
                // Só o nome do arquivo do projeto: o da denylist é escolha de quem roda.
                let texto = if arquivo.file_name().is_some_and(|n| n == ".repoguard.yml") {
                    format!(".repoguard.yml:{linha}: {texto}")
                } else {
                    texto
                };
                (mensagem.chave(), texto)
            }
            ErroConfig::Invalida(m) => (
                m.chave(),
                t(idioma, &msg::config_invalid(t(idioma, &m.sem_valores()))),
            ),
            ErroConfig::Politica(e) => {
                let (codigo, texto) = e.para_json(idioma);
                (codigo, t(idioma, &msg::config_policy_error(texto)))
            }
        }
    }
}

/// Só para depuração e para o trait `Error`: o texto em inglês. A CLI imprime `texto(idioma)`.
impl fmt::Display for ErroConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.texto(Idioma::En))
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
    #[serde(default, rename = "package", skip_serializing_if = "Option::is_none")]
    pacote: Option<String>,
    #[serde(
        default,
        rename = "vulnerability",
        skip_serializing_if = "Option::is_none"
    )]
    vulnerabilidade: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(default, rename = "finding", skip_serializing_if = "Option::is_none")]
    achado: Option<String>,
    #[serde(
        default,
        rename = "approved_on",
        skip_serializing_if = "Option::is_none"
    )]
    aprovado_em: Option<NaiveDate>,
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

/// Procura no mapa uma chave antiga; devolve só a mensagem com o arquivo e os dois nomes, nunca um valor
/// do arquivo.
fn chave_antiga_em(
    mapa: &serde_yaml_ng::Mapping,
    renomeadas: &[(&str, &str)],
    arquivo: &str,
) -> Option<Msg> {
    mapa.keys().filter_map(|k| k.as_str()).find_map(|k| {
        renomeadas
            .iter()
            .find(|(antiga, _)| *antiga == k)
            .map(|(antiga, nova)| msg::config_renamed_key(arquivo, nova, antiga))
    })
}

/// Confere, antes do parse tipado, se o texto usa um nome de chave antigo (em português) e devolve a
/// explicação. Olha só os nomes das chaves; nenhum valor é lido para a mensagem.
fn explicar_chave_antiga(texto: &str) -> Option<Msg> {
    let doc: serde_yaml_ng::Value = crate::yaml::ler(texto).ok()?;
    let topo = doc.as_mapping()?;
    if let Some(m) = chave_antiga_em(topo, CHAVES_TOPO_RENOMEADAS, NOME_CONFIG) {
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
                .and_then(|m| chave_antiga_em(m, renomeadas, NOME_CONFIG))
            {
                return Some(m);
            }
        }
    }
    None
}

/// Mensagem do erro de YAML sem nenhum valor lido do arquivo: só o tipo do problema e, quando o serde a
/// dá, a lista do que o esquema aceita (nomes de campos e valores fixos, nunca o conteúdo do arquivo).
fn mensagem_sem_valores(e: &serde_yaml_ng::Error) -> Msg {
    let m = e.to_string();
    let m = m.split(" at line ").next().unwrap_or("");
    // A lista do que o esquema aceita, quando o serde a dá: nomes de campos e valores fixos.
    let aceitos = || {
        m.rsplit_once(", expected ")
            .map(|(_, aceitos)| aceitos.strip_prefix("one of ").unwrap_or(aceitos))
            .filter(|aceitos| !aceitos.is_empty())
            .map(|aceitos| aceitos.replace(" or ", ", "))
    };
    if m.contains("unknown field") {
        match aceitos() {
            Some(a) => msg::config_yaml_unknown_field_accepted(a),
            None => msg::config_yaml_unknown_field(),
        }
    } else if m.contains("unknown variant") {
        match aceitos() {
            Some(a) => msg::config_yaml_unknown_value_accepted(a),
            None => msg::config_yaml_unknown_value(),
        }
    } else if m.contains("invalid type") {
        msg::config_yaml_invalid_type()
    } else if m.contains("invalid value") || m.contains("invalid length") {
        msg::config_yaml_invalid_value()
    } else if m.contains("missing field") {
        msg::config_yaml_missing_field()
    } else if m.contains("duplicate") {
        msg::config_yaml_duplicate_key()
    } else {
        msg::config_invalid_yaml()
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
    crate::yaml::ler(texto).map_err(|e| match e {
        ErroYaml::Yaml(e) => erro_yaml(arquivo, &e),
        ErroYaml::Grande => ErroConfig::Yaml {
            arquivo: arquivo.to_path_buf(),
            linha: 0,
            mensagem: msg::config_yaml_too_large(),
        },
    })
}

/// Como `parse_yaml`, mas sem repetir a mensagem do serde, que pode citar o valor lido.
fn parse_yaml_sem_valores<T: serde::de::DeserializeOwned + Default>(
    arquivo: &Path,
    texto: &str,
) -> Result<T, ErroConfig> {
    if let Some(m) = crate::yaml::ler::<serde_yaml_ng::Value>(texto)
        .ok()
        .as_ref()
        .and_then(|v| v.as_mapping())
        .and_then(|m| {
            chave_antiga_em(
                m,
                CHAVES_DENYLIST_RENOMEADAS,
                &arquivo.display().to_string(),
            )
        })
    {
        return Err(ErroConfig::Invalida(m));
    }
    parse_yaml(arquivo, texto).map_err(|e| match e {
        ErroConfig::Yaml {
            arquivo,
            linha,
            mensagem,
        } if mensagem != msg::config_yaml_too_large() => ErroConfig::Yaml {
            arquivo,
            linha,
            mensagem: msg::config_denylist_structure(),
        },
        outro => outro,
    })
}

fn recusa_link(rel: &str) -> Msg {
    msg::config_link_not_followed(rel)
}

/// Lê um arquivo do repositório sem seguir links simbólicos: confere cada componente do caminho com
/// `symlink_metadata` (como `Escopo::ler`) e recusa link, o que não for arquivo comum e o que passar de
/// `LIMITE_BLOB_BYTES`. Ausente devolve `None`. `rel` é relativo à raiz, com `/`.
pub fn ler_arquivo_do_repo(raiz: &Path, rel: &str) -> Result<Option<Vec<u8>>, ErroConfig> {
    ler_sem_seguir(raiz, rel, LIMITE_BLOB_BYTES).map_err(|e| {
        ErroConfig::Invalida(match e {
            ErroLeitura::CaminhoInvalido => msg::config_path_invalid(rel),
            ErroLeitura::Link => recusa_link(rel),
            ErroLeitura::AcimaDoLimite => msg::config_over_limit(LIMITE_BLOB_BYTES, rel),
            ErroLeitura::Io(e) => msg::config_read_failed(e, rel),
        })
    })
}

fn ler(arquivo: &Path) -> Result<Option<String>, ErroConfig> {
    match std::fs::read_to_string(arquivo) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ErroConfig::Invalida(msg::config_read_failed(
            e,
            arquivo.display(),
        ))),
    }
}

// ---- validação ----

fn agente_valido(a: &AgenteBruto) -> Result<(), Msg> {
    let c = &a.caminho;
    if c.contains(['*', '?', '[']) {
        return Err(msg::config_agent_wildcard(c));
    }
    if c.starts_with('/') || c.contains('\\') || c.split('/').any(|seg| seg == "..") {
        return Err(msg::config_agent_not_relative(c));
    }
    if c.ends_with('/') {
        return Err(msg::config_agent_is_folder(c));
    }
    let nome = c.rsplit('/').next().unwrap_or("");
    if !NOMES_AGENTE_PERMITIVEIS.contains(&nome) {
        return Err(msg::config_agent_not_allowed(
            NOMES_AGENTE_PERMITIVEIS.join(", "),
            c,
        ));
    }
    if a.motivo.trim().is_empty() {
        return Err(msg::config_agent_needs_reason(c));
    }
    Ok(())
}

fn waiver_de(w: WaiverBruto) -> Result<Waiver, Msg> {
    let id = w.id.clone();
    let tem_arquivo = w.arquivo.is_some();
    if !tem_arquivo && (w.linha.is_some() || w.hash_linha.is_some()) {
        return Err(msg::config_waiver_line_needs_file(&id));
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
        return Err(msg::config_waiver_scope_count(n, &id));
    }
    let alcance = if let Some(arquivo) = w.arquivo {
        AlcanceWaiver::Arquivo {
            arquivo,
            linha: w.linha,
            hash_linha: w.hash_linha,
        }
    } else if let Some(alvo) = w.alvo {
        if alvo != "github" {
            return Err(msg::config_waiver_target_github(&id));
        }
        AlcanceWaiver::Github
    } else if let Some(pasta) = w.pasta {
        AlcanceWaiver::Pasta(pasta)
    } else {
        let escopo = w.escopo.unwrap_or_default();
        if escopo != "repository" {
            return Err(msg::config_waiver_scope_repository(&id));
        }
        AlcanceWaiver::Repositorio
    };
    Ok(Waiver {
        id,
        alcance,
        motivo: w.motivo,
        autor: w.autor,
        expira_em: w.expira_em,
        pacote: w.pacote,
        vulnerabilidade: w.vulnerabilidade,
        host: w.host,
        achado: w.achado,
        aprovado_em: w.aprovado_em,
    })
}

/// Todo id de conector do catálogo: os validadores esperados (ativos e planejados) e os donos de
/// núcleo (`github`, `waivers`), que aparecem como dono de regra.
pub fn conector_conhecido(id: &str) -> bool {
    crate::validador::esperado(id).is_some()
        || crate::catalogo::todas().iter().any(|r| r.dono == id)
}

/// Ids que um waiver aceita: regra do catálogo, conector conhecido ou o `scope` do núcleo (arquivos
/// escondidos por `ignored`). O `scope` não vale em `disabled:`.
pub fn id_de_waiver_conhecido(id: &str) -> bool {
    crate::catalogo::buscar(id).is_some()
        || conector_conhecido(id)
        || id == crate::modelo::VALIDADOR_ESCOPO
}

fn converter(b: ConfigBruta) -> Result<ConfigProjeto, Msg> {
    let visibilidade = match (b.visibilidade, b.publico) {
        (Some(_), Some(_)) => {
            return Err(msg::config_visibility_and_public());
        }
        (Some(v), None) => Some(v),
        (None, Some(true)) => Some(Visibilidade::Publica),
        (None, Some(false)) => Some(Visibilidade::Privada),
        (None, None) => None,
    };
    let idioma = match b.idioma.as_deref() {
        None => None,
        Some(c) => Some(
            Idioma::de_codigo(c)
                .ok_or_else(|| msg::config_unknown_language(Idioma::aceitos(), c))?,
        ),
    };
    for g in &b.ignorados {
        let glob = Glob::new(g).map_err(|e| msg::config_glob_invalid(e, g))?;
        if glob.compile_matcher().is_match(NOME_CONFIG) {
            return Err(msg::config_ignored_matches_config(NOME_CONFIG, g));
        }
    }
    for d in &b.desligados {
        if !conector_conhecido(d) {
            return Err(msg::config_unknown_connector(d));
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
        de_politica: false,
    })
}

/// O valor de `language:` do `.repoguard.yml` da raiz, sem validar. Leitura tolerante: arquivo ausente,
/// ilegível, link, YAML quebrado, sem a chave ou com valor que não é texto → `None`. O erro do arquivo,
/// se houver, é dado depois pela carga normal (`carregar_config`), já no idioma escolhido.
pub fn idioma_do_repo(raiz: &Path) -> Option<String> {
    let bytes = ler_arquivo_do_repo(raiz, NOME_CONFIG).ok()??;
    let texto = std::str::from_utf8(&bytes).ok()?;
    let doc: serde_yaml_ng::Value = crate::yaml::ler(texto).ok()?;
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
    interpretar(&arquivo, NOME_CONFIG, bytes)
}

/// O conteúdo de um arquivo no formato do `.repoguard.yml`. `nome` é o que as mensagens citam.
fn interpretar(arquivo: &Path, nome: &str, bytes: Vec<u8>) -> Result<ConfigProjeto, ErroConfig> {
    let texto =
        String::from_utf8(bytes).map_err(|_| ErroConfig::Invalida(msg::config_not_utf8(nome)))?;
    if let Some(m) = explicar_chave_antiga(&texto) {
        return Err(ErroConfig::Invalida(m));
    }
    let bruta: ConfigBruta = parse_yaml(arquivo, &texto)?;
    converter(bruta).map_err(ErroConfig::Invalida)
}

/// Lê o arquivo de `--policy`, com o formato do `.repoguard.yml`. Ele tem de estar fora de `raiz`, a
/// raiz avaliada: quem propõe a mudança não pode escolher o que o arquivo diz. Ausente, dentro, que não
/// seja arquivo comum, ilegível ou inválido é erro, nunca a configuração da árvore.
pub fn carregar_politica(caminho: &Path, raiz: &Path) -> Result<ConfigProjeto, ErroConfig> {
    ler_politica(caminho, raiz)
        .map(|c| ConfigProjeto {
            de_politica: true,
            ..c
        })
        .map_err(|e| ErroConfig::Politica(Box::new(e)))
}

fn ler_politica(caminho: &Path, raiz: &Path) -> Result<ConfigProjeto, ErroConfig> {
    let falha = |e: io::Error| ErroConfig::Invalida(msg::config_read_failed(e, caminho.display()));
    let dentro = || ErroConfig::Invalida(msg::config_policy_inside(caminho.display()));
    let raiz = fs::canonicalize(raiz).map_err(falha)?;
    // O arquivo que o sistema de fato abre.
    let real = fs::canonicalize(caminho).map_err(falha)?;
    if esta_dentro(&real, &raiz) || passa_por_dentro(caminho, &raiz).map_err(falha)? {
        return Err(dentro());
    }
    // Antes de abrir: abrir um FIFO ficaria esperando.
    let nao_comum = || ErroConfig::Invalida(msg::config_policy_not_regular(caminho.display()));
    if !fs::metadata(&real).map_err(falha)?.is_file() {
        return Err(nao_comum());
    }
    let mut bytes = Vec::new();
    fs::File::open(&real)
        .map_err(falha)?
        .take(LIMITE_BLOB_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(falha)?;
    if bytes.len() as u64 > LIMITE_BLOB_BYTES {
        return Err(ErroConfig::Invalida(msg::config_over_limit(
            LIMITE_BLOB_BYTES,
            caminho.display(),
        )));
    }
    interpretar(caminho, &caminho.display().to_string(), bytes)
}

/// `true` se `p` é `raiz` ou está abaixo dela. No Windows, sem diferenciar caixa nem o prefixo `\\?\`.
fn esta_dentro(p: &Path, raiz: &Path) -> bool {
    let normalizar = |x: &Path| -> PathBuf {
        if !cfg!(windows) {
            return x.to_path_buf();
        }
        let s = x.to_string_lossy().to_lowercase().replace('/', "\\");
        PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
    };
    normalizar(p).starts_with(normalizar(raiz))
}

/// `true` se, seguindo o caminho **como foi dado**, algum passo (pasta, link ou arquivo) fica dentro de
/// `raiz`, mesmo que o destino final fique fora: um `..` ou um link que passa pela árvore avaliada
/// deixa o repositório escolher o que é lido. A pasta atual é o ponto de partida do caminho relativo,
/// não um passo dele.
fn passa_por_dentro(caminho: &Path, raiz: &Path) -> io::Result<bool> {
    const MAX_LINKS: u32 = 40;
    let partes = |p: &Path| -> Vec<OsString> {
        p.components()
            .map(|c| c.as_os_str().to_os_string())
            .collect()
    };
    let mut atual = if caminho.is_absolute() {
        PathBuf::new()
    } else {
        fs::canonicalize(std::env::current_dir()?)?
    };
    let mut fila: VecDeque<OsString> = partes(caminho).into();
    let mut links = 0;
    while let Some(parte) = fila.pop_front() {
        match Path::new(&parte).components().next() {
            None | Some(Component::CurDir) => {}
            Some(Component::Prefix(_) | Component::RootDir) => atual.push(&parte),
            Some(Component::ParentDir) => {
                atual.pop();
            }
            Some(Component::Normal(_)) => {
                let seguinte = atual.join(&parte);
                if fs::symlink_metadata(&seguinte)?.file_type().is_symlink() {
                    links += 1;
                    if links > MAX_LINKS || esta_dentro(&seguinte, raiz) {
                        return Ok(true);
                    }
                    let alvo = fs::read_link(&seguinte)?;
                    if alvo.is_absolute() {
                        atual = PathBuf::new();
                    }
                    for p in partes(&alvo).into_iter().rev() {
                        fila.push_front(p);
                    }
                } else {
                    atual = fs::canonicalize(&seguinte)?;
                    if esta_dentro(&atual, raiz) {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}

/// Grava `.repoguard.yml` na raiz, no mesmo esquema que `carregar_config` lê.
///
/// Nunca grava através de link simbólico: recusa se o destino existir e não for arquivo comum, e grava
/// num arquivo novo que depois toma o lugar do destino (a troca de nome não segue link).
pub fn salvar_config(raiz: &Path, cfg: &ConfigProjeto) -> io::Result<()> {
    let destino = raiz.join(NOME_CONFIG);
    match fs::symlink_metadata(&destino) {
        Ok(m) if !m.is_file() => {
            return Err(io::Error::other(t(Idioma::En, &recusa_link(NOME_CONFIG))));
        }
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
                    pacote: w.pacote.clone(),
                    vulnerabilidade: w.vulnerabilidade.clone(),
                    host: w.host.clone(),
                    achado: w.achado.clone(),
                    aprovado_em: w.aprovado_em,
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
    let d: Denylist = parse_yaml_sem_valores(caminho, &texto)?;
    // Entrada inválida (regex, literal ou glob) é erro de configuração (exit 3); a mensagem traz só o número da entrada.
    crate::denylist::compilar(&d).map_err(|e| ErroConfig::Invalida(e.mensagem()))?;
    Ok(Some(d))
}
