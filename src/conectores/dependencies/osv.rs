//! Execução e leitura do OSV-Scanner offline (§4.4 e §4.6 do desenho; Plano 2b-2, Tarefa 4).
//!
//! Fluxo de [`varrer_ate`]:
//! 1. `planejar` (Tarefa 3) escolhe os lockfiles que vão à ferramenta e o que fica de fora;
//! 2. [`conferir_base`] tira os lockfiles dos ecossistemas sem base baixada (`not_verified` parcial) e aplica
//!    a idade da base: mais de 7 dias é a crítica `dependencies.outdated-database`; no perfil `producao`, mais
//!    de 30 dias deixa o validador inteiro `not_verified`;
//! 3. materializa só esses lockfiles, no layout original. Os `osv-scanner.toml` (e os `.gitignore`) ficam
//!    retidos e listados em `coverage.excluded`: o repositório avaliado não esconde CVE com eles. Um lockfile
//!    que não chega à cópia (grande demais, link, ilegível) é `not_verified` parcial, nunca só cobertura;
//! 4. roda o OSV-Scanner com flags fixas (`--offline`, `--no-call-analysis=all`, `--no-ignore`,
//!    `--all-packages` e um `--config` vazio), ambiente limpo, pasta pessoal isolada, o teto do Git e
//!    `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` apontando para a base;
//! 5. [`interpretar`] lê o `--output-file` (o stdout não é usado) e o stderr, e [`montar`] junta tudo.
//!
//! O OSV-Scanner só avisa no stderr de base ausente ou corrompida (`could not load db for <Eco> ecosystem`) e
//! de lockfile que não leu (`Error during extraction: (extracting as <plugin>) <arquivo>: could not
//! extract`); o JSON não marca nenhum dos dois. Por isso o stderr é lido linha a linha. A linha `Scanned
//! <arquivo> file and found N packages` prova que um lockfile foi extraído (mesmo com 0 pacotes): o que foi
//! levado e não tem resultado, essa linha nem erro de extração, a ferramenta nunca leu.

use super::ecossistemas::Plano;
use super::plano_do_escopo;
use crate::escopo::Escopo;
use crate::ferramentas::base_osv::{ler_registro, zip_disponivel};
use crate::ferramentas::executar::{TIMEOUT_FERRAMENTA, ambiente_isolado_com_git, rodar_em};
use crate::ferramentas::{self, Ferramenta};
use crate::i18n::{Msg, msg};
use crate::materializar::{
    LIMITE_MATERIALIZACAO_BYTES, Origem, caminho_da_ferramenta, materializar_arvore,
};
use crate::modelo::{
    Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Nivel, Perfil, Texto,
};
use crate::validador::SaidaValidador;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, Instant};

const ID: &str = "dependencies";
pub const FERRAMENTA: &str = "osv-scanner";
/// Tempo mínimo que precisa sobrar para valer a pena iniciar a ferramenta.
const MINIMO_FERRAMENTA: Duration = Duration::from_secs(1);
/// Tamanho máximo da evidência de um CVE, em caracteres.
const MAX_EVIDENCIA: usize = 300;
/// Quantos ids (ou aliases CVE) entram na evidência.
const MAX_IDS: usize = 5;
/// Base mais velha que isto (em dias) gera `dependencies.outdated-database`.
const DIAS_DESATUALIZADA: u64 = 7;
/// No perfil `producao`, base mais velha que isto deixa o validador inteiro `not_verified`.
const DIAS_LIMITE_PRODUCAO: u64 = 30;
/// Tamanho máximo do JSON de saída lido.
const LIMITE_JSON_BYTES: u64 = 256 << 20;
/// Começos das linhas informativas do stderr (não são erro).
const LINHAS_INFORMATIVAS: &[&str] = &[
    "Scanning dir ",
    "Starting filesystem walk for root:",
    "Scanned ",
    "End status:",
    "Loaded ",
    "Filtered ",
    "Skipping call analysis",
];

pub fn osv_scanner() -> Option<&'static Ferramenta> {
    ferramentas::buscar(FERRAMENTA)
}

/// O `not_verified` do validador inteiro quando o OSV-Scanner não está instalado.
pub fn ferramenta_ausente() -> Msg {
    msg::validator_tool_missing(FERRAMENTA, osv_scanner().map_or("", |f| f.versao))
}

/// O nível de um grupo de vulnerabilidades (§4.6): grupo com algum id `MAL-*` (pacote malicioso, que nunca
/// tem nota) é crítico; senão pela nota `max_severity` (string numérica com uma casa): ≥ 9.0 crítico,
/// 7.0 a 8.9 alto, 4.0 a 6.9 médio, abaixo disso ou vazia baixo. Uma nota que não seja número de 0 a 10 é
/// saída inesperada (`Err`).
pub fn nivel_do_grupo(ids: &[String], max_severity: &str) -> Result<Nivel, Msg> {
    if ids.iter().any(|i| i.starts_with("MAL-")) {
        return Ok(Nivel::Critico);
    }
    if max_severity.is_empty() {
        return Ok(Nivel::Baixo);
    }
    let nota = max_severity
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && (0.0..=10.0).contains(n))
        .ok_or_else(|| msg::dependencies_unexpected_severity(texto_curto(max_severity, 20)))?;
    Ok(if nota >= 9.0 {
        Nivel::Critico
    } else if nota >= 7.0 {
        Nivel::Alto
    } else if nota >= 4.0 {
        Nivel::Medio
    } else {
        Nivel::Baixo
    })
}

/// Até `max` caracteres, sem caracteres de controle.
fn texto_curto(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Um CVE (ou grupo de vulnerabilidades) num pacote de um lockfile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AchadoOsv {
    /// O lockfile, relativo à pasta varrida, com `/`.
    pub arquivo: String,
    pub nivel: Nivel,
    /// `"<nome> <versão> (<Eco>): <CVEs ou ids> — <resumo>"`, com até 300 caracteres.
    pub evidencia: String,
    /// O nome do pacote, como o OSV-Scanner o informa.
    pub pacote: String,
    /// TODOS os ids e aliases do grupo, sem repetição e sem o corte de `MAX_IDS` (que vale só para o
    /// texto): é o que um waiver de dependência confere.
    pub ids: Vec<String>,
}

/// O que o repo-guard tira da execução do OSV-Scanner. Caminhos relativos à pasta varrida, com `/`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelatorioOsv {
    pub achados: Vec<AchadoOsv>,
    /// Os `results[].source.path`: lockfiles que a ferramenta leu.
    pub lidos: BTreeSet<String>,
    /// Ecossistemas cuja base não carregou (`could not load db for <Eco> ecosystem`).
    pub bases_ausentes: BTreeSet<String>,
    /// Lockfiles que a ferramenta não conseguiu ler (`Error during extraction ... could not extract`).
    pub ilegiveis: BTreeSet<String>,
    /// Lockfiles que a ferramenta extraiu (`Scanned <arquivo> file and found N packages`), mesmo com 0
    /// pacotes.
    pub extraidos: BTreeSet<String>,
    /// Com código 1: as linhas do stderr que não são informativas nem erro reconhecido, na ordem.
    pub erros_desconhecidos: Vec<String>,
}

#[derive(Deserialize)]
struct SaidaOsv {
    results: Vec<FonteOsv>,
}

#[derive(Deserialize)]
struct FonteOsv {
    source: CaminhoOsv,
    #[serde(default)]
    packages: Vec<PacoteOsv>,
}

#[derive(Deserialize)]
struct CaminhoOsv {
    path: String,
}

#[derive(Deserialize)]
struct PacoteOsv {
    package: InfoPacote,
    #[serde(default)]
    groups: Vec<GrupoOsv>,
    #[serde(default)]
    vulnerabilities: Vec<VulnOsv>,
}

#[derive(Deserialize)]
struct InfoPacote {
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Deserialize)]
struct GrupoOsv {
    ids: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    max_severity: String,
}

#[derive(Deserialize)]
struct VulnOsv {
    id: String,
    #[serde(default)]
    summary: Option<String>,
}

/// Uma linha do stderr.
enum LinhaStderr {
    Informativa,
    /// `Scanned <arquivo> file and found N packages`: o caminho como a ferramenta o escreveu.
    Extraido(String),
    BaseAusente(String),
    /// O caminho como a ferramenta o escreveu.
    Ilegivel(String),
    Erro,
}

/// O ecossistema de `<Eco> ecosystem...`.
fn ecossistema_da_linha(resto: &str) -> Option<String> {
    let (eco, _) = resto.split_once(" ecosystem")?;
    (!eco.is_empty() && !eco.contains(char::is_whitespace)).then(|| texto_curto(eco, 40))
}

fn classificar(linha: &str) -> LinhaStderr {
    let l = linha.trim();
    if let Some((arquivo, _)) = l
        .strip_prefix("Scanned ")
        .and_then(|r| r.rsplit_once(" file and found "))
        && !arquivo.is_empty()
    {
        return LinhaStderr::Extraido(arquivo.to_string());
    }
    if l.is_empty() || LINHAS_INFORMATIVAS.iter().any(|p| l.starts_with(p)) {
        return LinhaStderr::Informativa;
    }
    let base_ausente = |resto: &str| {
        resto
            .strip_prefix("could not load db for ")
            .and_then(ecossistema_da_linha)
            .map(LinhaStderr::BaseAusente)
    };
    if let Some(b) = base_ausente(l) {
        return b;
    }
    if let Some(resto) = l.strip_prefix("Error during extraction: (extracting as ")
        && let Some((_plugin, resto)) = resto.split_once(") ")
    {
        if let Some(b) = base_ausente(resto) {
            return b;
        }
        if let Some((arquivo, _)) = resto.split_once(": could not extract")
            && !arquivo.is_empty()
        {
            return LinhaStderr::Ilegivel(arquivo.to_string());
        }
    }
    LinhaStderr::Erro
}

fn com_letra_de_unidade(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// O caminho que a ferramenta escreveu, relativo a `pasta`. Absoluto (o `source.path` do JSON) ou relativo
/// à raiz da busca do OSV-Scanner (`C:\` no Windows, `/` no Unix), como na linha de extração.
fn relativo_a_pasta(pasta: &Path, informado: &str) -> Option<String> {
    let t = informado.replace('\\', "/");
    if t.starts_with('/') || com_letra_de_unidade(&t) {
        return caminho_da_ferramenta(pasta, &t);
    }
    let p = pasta.to_string_lossy().replace('\\', "/");
    let p = p.strip_prefix("//?/").unwrap_or(&p);
    let raiz = if com_letra_de_unidade(p) { &p[..2] } else { "" };
    caminho_da_ferramenta(pasta, &format!("{raiz}/{t}"))
}

/// A evidência de um grupo: `"<nome> <versão> (<Eco>): <CVEs, senão os ids, até 5> — <resumo do primeiro
/// id>"`, com caracteres de controle (quebras de linha) trocados por espaço e cortada em 300 caracteres.
fn evidencia(p: &InfoPacote, g: &GrupoOsv, vulns: &[VulnOsv]) -> String {
    let cves: Vec<&str> = g
        .aliases
        .iter()
        .map(String::as_str)
        .filter(|a| a.starts_with("CVE-"))
        .collect();
    let lista: Vec<&str> = if cves.is_empty() {
        g.ids.iter().map(String::as_str).collect()
    } else {
        cves
    };
    let lista = lista
        .into_iter()
        .take(MAX_IDS)
        .collect::<Vec<_>>()
        .join(", ");
    let mut s = format!("{} {} ({}): {lista}", p.name, p.version, p.ecosystem);
    let resumo = g
        .ids
        .first()
        .and_then(|id| vulns.iter().find(|v| &v.id == id))
        .and_then(|v| v.summary.as_deref())
        .map(str::trim)
        .filter(|r| !r.is_empty());
    if let Some(r) = resumo {
        s.push_str(" — ");
        s.push_str(r);
    }
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_EVIDENCIA)
        .collect()
}

/// Os ids e aliases do grupo, na ordem em que aparecem e sem repetição.
fn ids_do_grupo(g: &GrupoOsv) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for i in g.ids.iter().chain(&g.aliases) {
        if !v.contains(i) {
            v.push(i.clone());
        }
    }
    v
}

/// Confere o código de saída, o stderr e o JSON (`--output-file`) de uma execução sobre `pasta`.
///
/// - sinal (`None`): `Err`; `128` (nenhum pacote lido): `Err` (`dependencies.no_lockfile_read`); código fora
///   de 0, 1 e 127: `Err`;
/// - `127` só passa se houver alguma linha de base ausente ou de extração e **toda** linha que não é
///   informativa for uma dessas; senão `Err` (`dependencies.tool_error`);
/// - `1` tem precedência sobre os erros que a ferramenta registra: cada linha que não é informativa nem
///   erro reconhecido vai para `erros_desconhecidos` (e vira `not_verified` parcial em [`montar`]);
/// - as linhas `Scanned <arquivo> file and found N packages` dão `extraidos`;
/// - JSON ausente, vazio ou ilegível, ou nota de grupo inesperada: `Err`;
/// - caminho (do JSON ou do stderr) que não volta para dentro de `pasta`: `Err`.
pub fn interpretar(
    codigo: Option<i32>,
    json: Option<&[u8]>,
    stderr: &[u8],
    pasta: &Path,
) -> Result<RelatorioOsv, Msg> {
    let codigo = codigo.ok_or_else(msg::engine_no_exit_code)?;
    match codigo {
        0 | 1 | 127 => {}
        128 => return Err(msg::dependencies_no_lockfile_read()),
        c => return Err(msg::engine_exit_code_unexpected(c)),
    }
    let mut rel = RelatorioOsv::default();
    let mut sem_origem: u64 = 0;
    let mut reconhecidas = 0;
    let mut outros_erros = 0;
    for linha in String::from_utf8_lossy(stderr).lines() {
        match classificar(linha) {
            LinhaStderr::Informativa => {}
            LinhaStderr::BaseAusente(eco) => {
                reconhecidas += 1;
                rel.bases_ausentes.insert(eco);
            }
            LinhaStderr::Ilegivel(arquivo) => {
                reconhecidas += 1;
                match relativo_a_pasta(pasta, &arquivo) {
                    Some(r) => {
                        rel.ilegiveis.insert(r);
                    }
                    None => sem_origem += 1,
                }
            }
            LinhaStderr::Extraido(arquivo) => {
                // Caminho que não volta à pasta só deixa de provar a extração: falha fechado.
                if let Some(r) = relativo_a_pasta(pasta, &arquivo) {
                    rel.extraidos.insert(r);
                }
            }
            LinhaStderr::Erro => {
                outros_erros += 1;
                if codigo == 1 {
                    rel.erros_desconhecidos.push(texto_curto(linha.trim(), 200));
                }
            }
        }
    }
    if codigo == 127 && (outros_erros > 0 || reconhecidas == 0) {
        return Err(msg::dependencies_tool_error());
    }
    let json = json
        .filter(|j| !j.iter().all(u8::is_ascii_whitespace))
        .ok_or_else(msg::engine_output_not_written)?;
    let saida: SaidaOsv = serde_json::from_slice(json).map_err(|_| msg::engine_output_invalid())?;
    for fonte in &saida.results {
        let Some(arquivo) = relativo_a_pasta(pasta, &fonte.source.path) else {
            sem_origem += 1;
            continue;
        };
        rel.lidos.insert(arquivo.clone());
        for p in &fonte.packages {
            for g in &p.groups {
                rel.achados.push(AchadoOsv {
                    arquivo: arquivo.clone(),
                    nivel: nivel_do_grupo(&g.ids, &g.max_severity)?,
                    evidencia: evidencia(&p.package, g, &p.vulnerabilities),
                    pacote: p.package.name.clone(),
                    ids: ids_do_grupo(g),
                });
            }
        }
    }
    if sem_origem > 0 {
        return Err(msg::engine_path_outside_copy(sem_origem));
    }
    Ok(rel)
}

/// O que a pré-checagem da base decide.
#[derive(Debug, Default)]
pub struct ConferenciaBase {
    /// Os lockfiles de `Plano.levar` cujo ecossistema tem base.
    pub levar: Vec<(String, &'static str)>,
    /// Um `dependencies.database_missing` por ecossistema sem base.
    pub nao_verificados: Vec<NaoVerificado>,
    /// `dependencies.outdated-database`, se a base usada mais velha passou de 7 dias.
    pub criticas: Vec<Critica>,
}

fn base_ausente(eco: &str) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::Msg(msg::dependencies_ecosystem_what(eco)),
        motivo: msg::dependencies_database_missing(),
        como_resolver: msg::dependencies_fix_update_db(),
    }
}

/// Dias inteiros desde o download. Data no futuro é problema de relógio: conta como 0, nunca como velha.
fn idade_em_dias(baixado_em: DateTime<Utc>, agora: DateTime<Utc>) -> u64 {
    (agora - baixado_em).num_days().max(0) as u64
}

/// Os ecossistemas do plano com base baixada em `base` e os sem ela.
pub(crate) fn separar_por_base(
    plano: &Plano,
    base: &Path,
) -> (Vec<&'static str>, Vec<&'static str>) {
    let reg = ler_registro(base);
    plano
        .ecossistemas
        .iter()
        .partition(|eco| zip_disponivel(base, &reg, eco))
}

/// Pré-checagem da base em `base` para os ecossistemas do plano:
/// - ecossistema sem zip registrado: `not_verified` parcial e os lockfiles dele não vão à ferramenta;
///   nenhum com base: `Err` (o validador inteiro);
/// - idade: a do `downloaded_at` mais velho entre os ecossistemas usados que têm base. Mais de 7 dias gera
///   uma `dependencies.outdated-database`; no perfil `producao`, mais de 30 dias é `Err`.
pub fn conferir_base(
    plano: &Plano,
    base: &Path,
    perfil: Perfil,
    agora: DateTime<Utc>,
) -> Result<ConferenciaBase, Msg> {
    let reg = ler_registro(base);
    let (com_base, sem_base) = separar_por_base(plano, base);
    if com_base.is_empty() && !sem_base.is_empty() {
        return Err(msg::dependencies_database_missing_all(sem_base.join(", ")));
    }
    let mut c = ConferenciaBase {
        levar: plano
            .levar
            .iter()
            .filter(|(_, eco)| com_base.contains(eco))
            .cloned()
            .collect(),
        nao_verificados: sem_base.iter().map(|eco| base_ausente(eco)).collect(),
        criticas: Vec::new(),
    };
    let mais_velha = com_base
        .iter()
        .filter_map(|eco| {
            reg.ecossistemas
                .get(*eco)
                .map(|e| (*eco, idade_em_dias(e.baixado_em, agora)))
        })
        .max_by_key(|(_, dias)| *dias);
    if let Some((eco, dias)) = mais_velha {
        if perfil == Perfil::Producao && dias > DIAS_LIMITE_PRODUCAO {
            return Err(msg::dependencies_database_too_old(dias, eco));
        }
        if dias > DIAS_DESATUALIZADA {
            c.criticas.push(Critica {
                regra: "dependencies.outdated-database".to_string(),
                nivel_origem: None,
                local: Local {
                    grupo: Grupo::Rastreado,
                    arquivo: None,
                    linha: None,
                    commit: None,
                },
                evidencia: Evidencia::msg(msg::dependencies_database_age(dias, eco)),
                ferramenta: "repo-guard".to_string(),
                ajuste: Default::default(),
            });
        }
    }
    Ok(c)
}

/// Junta o relatório da ferramenta a `base` (o plano, a pré-checagem e a materialização):
/// - cada achado vira `dependencies.cve` no lockfile (sem linha), com o nível do grupo em `nivel_origem` e a
///   evidência de dependência (pacote e todos os ids), que o waiver de dependência e a deduplicação usam;
/// - base que não carregou na hora vira `dependencies.database_missing`; lockfile ilegível vira
///   `dependencies.lockfile_unreadable`;
/// - `itens_varridos` conta os lockfiles levados que aparecem em `results[].source.path`, fora os de
///   ecossistema cuja base não carregou. Lockfile levado que não aparece nos resultados nem teve erro de
///   extração: com linha `Scanned` (lido, 0 pacotes) vai para `coverage.excluded` com
///   `coverage.tool_skipped`; sem ela a ferramenta nunca o leu (`dependencies.lockfile_not_read`);
/// - linhas de erro desconhecidas com código 1 viram um `dependencies.tool_reported_errors`;
/// - caminho que não volta a uma origem é `Err`.
pub fn montar(
    rel: RelatorioOsv,
    levar: &[(String, &'static str)],
    origens: &[Origem],
    base: SaidaValidador,
) -> Result<SaidaValidador, Msg> {
    let mut saida = base;
    let tabela: HashMap<&str, &Origem> = origens
        .iter()
        .map(|o| (o.relativo_na_pasta.as_str(), o))
        .collect();
    let sem_origem = rel
        .lidos
        .iter()
        .chain(&rel.ilegiveis)
        .chain(rel.achados.iter().map(|a| &a.arquivo))
        .filter(|c| !tabela.contains_key(c.as_str()))
        .count() as u64;
    if sem_origem > 0 {
        return Err(msg::engine_path_outside_copy(sem_origem));
    }
    let arquivo_original = |rel: &str| {
        tabela[rel]
            .local
            .arquivo
            .clone()
            .unwrap_or_else(|| rel.to_string())
    };

    for a in &rel.achados {
        let mut local = tabela[a.arquivo.as_str()].local.clone();
        local.linha = None;
        saida.criticas.push(Critica {
            regra: "dependencies.cve".to_string(),
            nivel_origem: Some(a.nivel),
            local,
            evidencia: Evidencia::dependencia(a.evidencia.clone(), a.pacote.clone(), a.ids.clone()),
            ferramenta: FERRAMENTA.to_string(),
            ajuste: Default::default(),
        });
    }
    for eco in &rel.bases_ausentes {
        let nv = base_ausente(eco);
        if !saida.nao_verificados.contains(&nv) {
            saida.nao_verificados.push(nv);
        }
    }
    for c in &rel.ilegiveis {
        saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::literal(arquivo_original(c)),
            motivo: msg::dependencies_lockfile_unreadable(),
            como_resolver: msg::dependencies_fix_lockfile_unreadable(),
        });
    }
    let ecossistema: HashMap<&str, &str> = levar.iter().map(|(c, e)| (c.as_str(), *e)).collect();
    let mut varridos = 0;
    for o in origens {
        let c = o.relativo_na_pasta.as_str();
        if rel.lidos.contains(c) {
            let falhou = ecossistema
                .get(c)
                .is_some_and(|eco| rel.bases_ausentes.contains(*eco));
            if !falhou {
                varridos += 1;
            }
        } else if rel.ilegiveis.contains(c) {
            // Já saiu acima como `dependencies.lockfile_unreadable`.
        } else if rel.extraidos.contains(c) {
            saida.cobertura.fora.push(ItemFora {
                o_que: Texto::literal(arquivo_original(c)),
                motivo: msg::coverage_tool_skipped(),
            });
        } else {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::literal(arquivo_original(c)),
                motivo: msg::dependencies_lockfile_not_read(),
                como_resolver: msg::dependencies_fix_lockfile_not_read(),
            });
        }
    }
    if let Some(primeira) = rel.erros_desconhecidos.first() {
        saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::literal(primeira),
            motivo: msg::dependencies_tool_reported_errors(rel.erros_desconhecidos.len() as u64),
            como_resolver: msg::dependencies_fix_tool_reported_errors(),
        });
    }
    saida.cobertura.itens_varridos = varridos;
    Ok(saida)
}

/// Os lockfiles levados que a materialização deixou de fora (acima de `LIMITE_ARQUIVO_BYTES`, link
/// simbólico, ilegível, nome não portável, ou depois do limite total ou do prazo) viram `not_verified`
/// parcial: são a entrada inteira da ferramenta, e uma entrada de cobertura deixaria o validador `ok`
/// sem que as dependências deles fossem checadas. Devolve esses `not_verified` e o resto de `fora`
/// (configurações retidas), que fica na cobertura.
fn separar_nao_copiados(
    levar: &[(String, &'static str)],
    origens: &[Origem],
    fora: Vec<ItemFora>,
) -> (Vec<NaoVerificado>, Vec<ItemFora>) {
    let copiados: HashSet<&str> = origens
        .iter()
        .map(|o| o.relativo_na_pasta.as_str())
        .collect();
    let mut motivos: HashMap<String, &'static str> = HashMap::new();
    let mut resto = Vec::new();
    for f in fora {
        match &f.o_que {
            Texto::Literal(c) if levar.iter().any(|(l, _)| l == c) => {
                motivos.insert(c.clone(), f.motivo.chave());
            }
            _ => resto.push(f),
        }
    }
    let nao_copiados = levar
        .iter()
        .filter(|(c, _)| !copiados.contains(c.as_str()))
        .map(|(c, _)| NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::literal(c),
            motivo: if motivos.get(c) == Some(&"coverage.too_large") {
                msg::dependencies_lockfile_too_large()
            } else {
                msg::dependencies_lockfile_not_copied()
            },
            como_resolver: msg::dependencies_fix_lockfile_not_copied(),
        })
        .collect();
    (nao_copiados, resto)
}

/// Lê o `--output-file`. Ausente: `None` (a ferramenta não o escreveu).
fn ler_saida(caminho: &Path) -> Result<Option<Vec<u8>>, Msg> {
    match std::fs::metadata(caminho) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(msg::engine_output_unreadable(e)),
        Ok(m) if m.len() > LIMITE_JSON_BYTES => Err(msg::engine_output_unreadable(format!(
            "{} bytes, over the limit of {LIMITE_JSON_BYTES}",
            m.len()
        ))),
        Ok(_) => std::fs::read(caminho)
            .map(Some)
            .map_err(msg::engine_output_unreadable),
    }
}

/// Roda o OSV-Scanner `bin` sobre `copia` com a base em `base`, a pasta atual `aux/cwd` (vazia), um
/// `--config` vazio em `aux` e a saída em `aux/saida.json`, e lê o resultado.
pub fn executar_osv(
    bin: &Path,
    copia: &Path,
    aux: &Path,
    base: &Path,
    timeout: Duration,
) -> Result<RelatorioOsv, Msg> {
    let cwd = aux.join("cwd");
    std::fs::create_dir_all(&cwd).map_err(msg::engine_temp_folder_failed)?;
    let vazio = aux.join("vazio.toml");
    std::fs::write(&vazio, b"").map_err(msg::engine_temp_folder_failed)?;
    let saida = aux.join("saida.json");
    let mut ambiente =
        ambiente_isolado_com_git(aux, copia).map_err(msg::engine_temp_folder_failed)?;
    let base = std::path::absolute(base).map_err(msg::engine_temp_folder_failed)?;
    ambiente.push((
        "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
        base.into_os_string(),
    ));
    let mut args: Vec<OsString> = [
        "scan",
        "source",
        "--offline",
        "--no-call-analysis=all",
        "--recursive",
        "--no-ignore",
        "--all-packages",
        "--config",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    args.push(vazio.into_os_string());
    args.extend(["--format", "json", "--output-file"].map(OsString::from));
    args.push(saida.clone().into_os_string());
    args.push(copia.as_os_str().to_os_string());
    let s = rodar_em(bin, &args, &cwd, timeout, &ambiente).map_err(msg::engine_run_failed)?;
    let json = ler_saida(&saida)?;
    interpretar(s.codigo, json.as_deref(), &s.stderr, copia)
}

/// Planeja, confere a base, materializa os lockfiles, roda o OSV-Scanner `bin` e mapeia o resultado,
/// dentro de `prazo`. `None` (ferramenta ausente) é `Err` com a instrução do `doctor --install`. `agora` é
/// o relógio da idade da base.
pub fn varrer_ate(
    escopo: &Escopo,
    bin: Option<&Path>,
    base: &Path,
    perfil: Perfil,
    agora: DateTime<Utc>,
    prazo: Instant,
) -> Result<SaidaValidador, Msg> {
    let bin = bin.ok_or_else(ferramenta_ausente)?;
    let plano = plano_do_escopo(escopo);
    let conf = conferir_base(&plano, base, perfil, agora)?;
    let mut saida = SaidaValidador {
        criticas: conf.criticas,
        nao_verificados: plano.nao_verificados,
        ..Default::default()
    };
    saida.nao_verificados.extend(conf.nao_verificados);
    saida.cobertura.fora = plano.fora;
    if conf.levar.is_empty() {
        // Nada a varrer: o núcleo transforma zero itens em `nao_verificado`.
        return Ok(saida);
    }
    let levados: HashSet<&str> = conf.levar.iter().map(|(c, _)| c.as_str()).collect();
    let mut m = materializar_arvore(
        escopo,
        &|r| levados.contains(r),
        LIMITE_MATERIALIZACAO_BYTES,
        Some(prazo),
    )?;
    if m.esgotado {
        return Err(msg::scan_materialization_timeout());
    }
    for nv in &mut m.nao_verificados {
        nv.validador = ID.to_string();
    }
    saida.nao_verificados.append(&mut m.nao_verificados);
    let (nao_copiados, fora) = separar_nao_copiados(&conf.levar, &m.origens, m.cobertura.fora);
    saida.nao_verificados.extend(nao_copiados);
    saida.cobertura.fora.extend(fora);
    if m.origens.is_empty() {
        return Ok(saida);
    }
    let resta = prazo.saturating_duration_since(Instant::now());
    if resta < MINIMO_FERRAMENTA {
        return Err(msg::validator_timeout());
    }
    let aux = tempfile::Builder::new()
        .prefix(".repoguard-run-")
        .tempdir()
        .map_err(msg::engine_temp_folder_failed)?;
    let rel = executar_osv(
        bin,
        m.pasta.path(),
        aux.path(),
        base,
        resta.min(TIMEOUT_FERRAMENTA),
    )?;
    montar(rel, &conf.levar, &m.origens, saida)
}
