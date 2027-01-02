//! Política de avaliação (§4.6, §4.7, §4.8 e §4.10 do desenho): transforma os resultados dos
//! validadores em críticas tipadas, aplica waivers e agentes permitidos, e calcula o resumo e o
//! código de saída. É uma função pura: não lê arquivo, relógio nem rede.

use crate::catalogo::{self, NivelRegra};
use crate::conectores::cadeia::pacote::host_de;
use crate::conectores::conteudo_github;
use crate::config::{AlcanceWaiver, ConfigProjeto, Waiver};
use crate::contexto::{ContextoArquivo, contexto_do_caminho};
use crate::escopo::Ignorado;
use crate::i18n::{Msg, msg};
use crate::linha_waiver::LinhasConferidas;
use crate::modelo::{
    Categoria, Confianca, Critica, Evidencia, Grupo, Local, MotivoAjuste, NaoVerificado, Nivel,
    Perfil, Texto, VALIDADOR_ESCOPO, Visibilidade,
};
use crate::validador::{EstadoValidador, ResultadoValidador, esperado};
use chrono::{Days, NaiveDate};
use serde::Serialize;
use sha2::{Digest, Sha256};

const REGRA_AGENTE: &str = "forbidden-files.agent-trace";
const REGRA_CVE: &str = "dependencies.cve";
pub const PRAZO_MAXIMO_WAIVER_DIAS: u64 = 90;

/// Lista fechada das regras que não bloqueiam em teste e fixture (`*` no fim vale o prefixo). Segredo,
/// dependência e dado pessoal nunca entram.
pub const REGRAS_SEM_BLOQUEIO_EM_TESTE: [&str; 3] = [
    "patterns.code.sql-injection",
    "patterns.code.xss-*",
    "sast.weak-hash",
];

/// Se a regra está em `REGRAS_SEM_BLOQUEIO_EM_TESTE`.
pub fn libera_em_teste(regra: &str) -> bool {
    REGRAS_SEM_BLOQUEIO_EM_TESTE
        .iter()
        .any(|e| match e.strip_suffix('*') {
            Some(prefixo) => regra.starts_with(prefixo),
            None => regra == *e,
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tipo {
    #[serde(rename = "error")]
    Erro,
    #[serde(rename = "warning")]
    Aviso,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EstadoCritica {
    Ativa(Tipo),
    Aceita { waiver: usize, tipo_que_teria: Tipo },
    Permitida { tipo_que_teria: Tipo },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CriticaAvaliada {
    pub critica: Critica,
    /// Primeiros 12 hex de `sha256(regra|arquivo|linha|evidência)`.
    pub id_estavel: String,
    pub categoria: Categoria,
    pub nivel: Nivel,
    pub estado: EstadoCritica,
    pub contexto: ContextoArquivo,
    pub confianca: Confianca,
    pub motivo: Option<MotivoAjuste>,
    /// Seria erro ou aviso, mas a regra está na lista fechada e o arquivo é de teste ou fixture.
    pub liberada_pelo_contexto: bool,
    /// Erro ativo que o contexto não liberou. Segue o perfil, não o `--fail-on`.
    pub bloqueia: bool,
    /// Confiança baixa em nível alto ou crítico.
    pub revisao_humana: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Veredito {
    #[serde(rename = "safe")]
    Seguro,
    #[serde(rename = "safe_with_remarks")]
    ComRessalvas,
    #[serde(rename = "not_verified")]
    NaoVerificado,
    #[serde(rename = "unsafe")]
    Inseguro,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PodePublicar {
    #[serde(rename = "yes")]
    Sim,
    #[serde(rename = "no")]
    Nao,
    #[serde(rename = "not_verified")]
    NaoVerificado,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoAdministrativo {
    Ok,
    #[serde(rename = "has_findings")]
    ComCriticas,
    #[serde(rename = "not_verified")]
    NaoVerificado,
}

/// O resultado único da avaliação (`outcome` no JSON). Não depende do `--fail-on`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Desfecho {
    #[serde(rename = "pass")]
    Passa,
    #[serde(rename = "fail")]
    Reprova,
    #[serde(rename = "review_required")]
    Revisar,
    #[serde(rename = "not_verified")]
    NaoVerificado,
}

/// Limite de `--fail-on`: só mexe no código de saída.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimiteFalha {
    Nivel(Nivel),
    Nunca,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Avaliacao {
    /// Toda crítica exibida: ativas, aceitas e permitidas.
    pub criticas: Vec<CriticaAvaliada>,
    pub veredito: Veredito,
    /// `None` em repositório privado.
    pub pode_publicar: Option<PodePublicar>,
    pub administrativo: EstadoAdministrativo,
    pub administrativo_erros: u32,
    pub administrativo_avisos: u32,
    /// Índices em `cfg.waivers` dos waivers válidos e não vencidos.
    pub waivers_ativos: Vec<usize>,
    /// Índices em `cfg.agentes_permitidos` que casaram com ao menos uma crítica.
    pub permitidos: Vec<usize>,
    pub nao_verificados: Vec<NaoVerificado>,
    pub nao_verificados_aceitos: Vec<NaoVerificado>,
    pub codigo_saida: i32,
    pub desfecho: Desfecho,
}

impl Avaliacao {
    /// O comando não verificou o que era o assunto dele: sai `not_verified`, a não ser que já reprove.
    pub fn sem_verificar_o_assunto(&mut self) {
        if self.desfecho != Desfecho::Reprova {
            self.desfecho = Desfecho::NaoVerificado;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SituacaoWaiver {
    Valido,
    Invalido,
    Vencido,
}

fn preenchido(s: &Option<String>) -> bool {
    s.as_deref().is_some_and(|t| !t.trim().is_empty())
}

/// O que está errado nos campos `package` e `vulnerability` de um waiver, se algo estiver: o
/// `dependencies.cve` exige os dois preenchidos, e nenhuma outra regra os aceita.
fn defeito_de_dependencia(w: &Waiver) -> Option<Msg> {
    if w.id == REGRA_CVE {
        (!(preenchido(&w.pacote) && preenchido(&w.vulnerabilidade)))
            .then(|| msg::waiver_dependency_needs_both(&w.id))
    } else if w.pacote.is_some() || w.vulnerabilidade.is_some() {
        Some(msg::waiver_dependency_fields_only_for_cve(&w.id))
    } else {
        None
    }
}

/// As regras cujo achado é de um host: o waiver delas tem de dizer qual.
pub const REGRAS_COM_HOST: [&str; 4] = [
    "supply-chain.insecure-source",
    "supply-chain.unknown-source",
    "supply-chain.unpinned-git",
    "supply-chain.wrapper-unverified",
];

/// O `host` de um waiver como é comparado: sem espaços nas pontas, em minúsculas e sem um ponto final.
/// `None` se não é só um host (com esquema, caminho, porta, usuário ou `*`).
pub fn host_do_waiver(h: &str) -> Option<String> {
    let h = h.trim().to_ascii_lowercase();
    let h = h.strip_suffix('.').unwrap_or(&h);
    (host_de(&format!("https://{h}/")).as_deref() == Some(h)).then(|| h.to_string())
}

/// O que está errado no `host` de um waiver, se algo estiver. A mensagem nunca repete o valor.
fn defeito_de_host(w: &Waiver) -> Option<Msg> {
    if !REGRAS_COM_HOST.contains(&w.id.as_str()) {
        return w
            .host
            .is_some()
            .then(|| msg::waiver_host_not_allowed(&w.id));
    }
    match w.host.as_deref() {
        Some(h) if !h.trim().is_empty() => host_do_waiver(h)
            .is_none()
            .then(|| msg::waiver_host_malformed(&w.id)),
        _ => Some(msg::waiver_host_required(&w.id)),
    }
}

/// O `finding` de um waiver, se for um `id` de achado: 12 hex minúsculos.
pub fn achado_do_waiver(f: &str) -> Option<&str> {
    (f.len() == 12 && f.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(f)
}

/// O que está errado no `finding` ou no `approved_on` de um waiver, se algo estiver. A mensagem nunca
/// repete o valor. `finding` só vale em regra do catálogo: nunca em validador nem em `scope`.
fn defeito_de_aprovacao(w: &Waiver, hoje: NaiveDate) -> Option<Msg> {
    if let Some(f) = w.achado.as_deref() {
        if achado_do_waiver(f).is_none() {
            return Some(msg::waiver_finding_malformed(&w.id));
        }
        if catalogo::buscar(&w.id).is_none() {
            return Some(msg::waiver_finding_only_for_rules(&w.id));
        }
    }
    w.aprovado_em
        .is_some_and(|d| d > hoje)
        .then(|| msg::waiver_approved_on_future(&w.id))
}

/// Situação de um waiver em `hoje`: válido, vencido ou inválido (campos faltando, prazo > 90 dias ou
/// `id` desconhecido, isto é, que não é regra do catálogo, conector conhecido nem o `scope` do núcleo).
pub fn situacao_waiver(w: &Waiver, hoje: NaiveDate) -> SituacaoWaiver {
    // Waiver de id que não existe (inclusive um id antigo, já renomeado) nunca é aceito nem ignorado calado.
    if !crate::config::id_de_waiver_conhecido(&w.id) {
        return SituacaoWaiver::Invalido;
    }
    if defeito_de_dependencia(w).is_some()
        || defeito_de_host(w).is_some()
        || defeito_de_aprovacao(w, hoje).is_some()
    {
        return SituacaoWaiver::Invalido;
    }
    let Some(expira) = w.expira_em else {
        return SituacaoWaiver::Invalido;
    };
    if !preenchido(&w.motivo) || !preenchido(&w.autor) {
        return SituacaoWaiver::Invalido;
    }
    if expira < hoje {
        return SituacaoWaiver::Vencido;
    }
    match hoje.checked_add_days(Days::new(PRAZO_MAXIMO_WAIVER_DIAS)) {
        Some(limite) if expira > limite => SituacaoWaiver::Invalido,
        _ => SituacaoWaiver::Valido,
    }
}

/// O waiver de dependência vale só para o pacote e a vulnerabilidade que nomeia: o pacote é o da
/// evidência e a vulnerabilidade está entre os ids e aliases do grupo (comparação exata, sem os espaços
/// das pontas). Evidência que não é de dependência não casa.
fn dependencia_casa(w: &Waiver, c: &Critica) -> bool {
    let (Some(pacote), Some(vuln)) = (w.pacote.as_deref(), w.vulnerabilidade.as_deref()) else {
        return false;
    };
    c.evidencia
        .da_dependencia()
        .is_some_and(|(p, ids)| p == pacote.trim() && ids.iter().any(|i| i == vuln.trim()))
}

/// Se o waiver alcança a crítica. O `line_hash` não entra aqui: quem o confere é o `linha_waiver`.
pub(crate) fn waiver_casa(w: &Waiver, c: &Critica) -> bool {
    if w.id != c.regra {
        return false;
    }
    if (w.id == REGRA_CVE || w.pacote.is_some() || w.vulnerabilidade.is_some())
        && !dependencia_casa(w, c)
    {
        return false;
    }
    // Waiver de linha aceita uma ocorrência, nunca o grupo que começa nela.
    if matches!(w.alcance, AlcanceWaiver::Arquivo { linha: Some(_), .. })
        && c.ajuste.ocorrencias > 1
    {
        return false;
    }
    // Só o achado daquele host; o achado sem host não tem waiver nas regras que o exigem.
    if (REGRAS_COM_HOST.contains(&w.id.as_str()) || w.host.is_some())
        && w.host
            .as_deref()
            .and_then(host_do_waiver)
            .is_none_or(|h| c.evidencia.do_host() != Some(h.as_str()))
    {
        return false;
    }
    // Com `finding`, só aquele achado, além de tudo o que vem antes e do alcance.
    if w.achado.as_deref().is_some_and(|f| f != id_estavel(c)) {
        return false;
    }
    match &w.alcance {
        AlcanceWaiver::Arquivo {
            arquivo,
            linha,
            hash_linha,
        } => {
            // Fail closed: com `hash_linha` e sem `linha` não há como casar; não vale o arquivo todo.
            let sem_ancora = hash_linha.is_some() && linha.is_none();
            !sem_ancora
                && c.local.arquivo.as_deref() == Some(arquivo.as_str())
                && linha.is_none_or(|l| c.local.linha == Some(l))
        }
        AlcanceWaiver::Github => c.local.grupo == Grupo::Github,
        AlcanceWaiver::Pasta(p) => {
            let prefixo = format!("{}/", p.trim_end_matches('/'));
            c.local
                .arquivo
                .as_deref()
                .is_some_and(|a| a.starts_with(&prefixo))
        }
        AlcanceWaiver::Repositorio => true,
    }
}

fn waiver_de_validador_casa(w: &Waiver, nv: &NaoVerificado, presentes: &[&str]) -> bool {
    let id_de_validador = esperado(&w.id).is_some() || presentes.contains(&w.id.as_str());
    if !id_de_validador || w.id != nv.validador || w.achado.is_some() {
        return false;
    }
    // No `github content` o waiver aceita só o que um limite deixou de fora e a lista cortada no teto:
    // o que falhou, ou a ferramenta e a lista que faltam, não.
    if nv.validador == conteudo_github::ID
        && ![
            msg::github_content_left_out_reason("").chave(),
            msg::github_list_truncated(0).chave(),
        ]
        .contains(&nv.motivo.chave())
    {
        return false;
    }
    // Só o escopo do repositório cobre um validador inteiro; arquivo e pasta não se aplicam.
    match w.alcance {
        AlcanceWaiver::Repositorio => true,
        AlcanceWaiver::Github => nv.validador == "github",
        _ => false,
    }
}

/// `id` público da crítica: `sha256(regra|arquivo|linha|evidência)`, 12 primeiros hex. Para evidência
/// descritiva entra a chave com os argumentos (`chave(arg=valor,...)`), não o texto montado, para que o
/// mesmo achado tenha o mesmo `id` em qualquer idioma.
pub(crate) fn id_estavel(c: &Critica) -> String {
    let entrada = format!(
        "{}|{}|{}|{}",
        c.regra,
        c.local.arquivo.as_deref().unwrap_or(""),
        c.local.linha.map(|l| l.to_string()).unwrap_or_default(),
        c.evidencia.para_id()
    );
    let hash = Sha256::digest(entrada.as_bytes());
    hex::encode(hash)[..12].to_string()
}

fn limite_do_perfil(p: Perfil) -> Nivel {
    match p {
        Perfil::Poc => Nivel::Critico,
        Perfil::Padrao => Nivel::Alto,
        Perfil::Producao => Nivel::Medio,
    }
}

fn obrigatorio(perfil: Perfil, validador: &str, presentes: &[&str]) -> bool {
    match perfil {
        Perfil::Poc => matches!(validador, "secrets" | "forbidden-files"),
        // O GitHub (§4.5) é obrigatório só em `production`; em `standard` só o não verificado inteiro
        // pesa (ver `nv_pesa`).
        Perfil::Padrao => {
            !matches!(validador, "android-artifact" | "github") && presentes.contains(&validador)
        }
        Perfil::Producao => true,
    }
}

/// Um não verificado pesa no resumo da sua categoria: o validador é obrigatório no perfil, ou é o
/// `github` pedido e não lido de jeito nenhum (não verificado inteiro) fora do `poc`.
fn nv_pesa(perfil: Perfil, nv: &NaoVerificado, presentes: &[&str]) -> bool {
    // Checagem desligada e arquivo escondido por `ignored` pesam em qualquer perfil: quem os traz pode ser
    // um pull request, e o repo-guard não sabe que a checagem seria inofensiva.
    nv.motivo.chave() == msg::validator_disabled().chave()
        || nv.validador == VALIDADOR_ESCOPO
        // Quem roda o `github content` pediu essa leitura: o que ele não leu pesa em qualquer perfil.
        || nv.validador == conteudo_github::ID
        || obrigatorio(perfil, &nv.validador, presentes)
        || (perfil != Perfil::Poc
            && nv.validador == "github"
            && nv.o_que.codigo() == Some(msg::validator_whole().chave()))
}

/// Um não verificado impede o "pode publicar": o do lado da publicação e o do que expõe o repositório.
fn pesa_na_publicacao(nv: &NaoVerificado) -> bool {
    categoria_do_validador(&nv.validador) == Categoria::Publicacao
        || matches!(
            nv.validador.as_str(),
            "secrets" | "forbidden-files" | "ai-traces" | "github" | VALIDADOR_ESCOPO
        )
        || nv.validador == conteudo_github::ID
}

/// Um não verificado, com o que a cobertura precisa saber dele.
#[derive(Clone, Copy, Debug)]
pub struct Lacuna<'a> {
    pub item: &'a NaoVerificado,
    /// Pode deixar um resumo não verificado: pesa no perfil ou, em público, no "pode publicar".
    pub obrigatoria: bool,
    /// Aceita por um waiver válido.
    pub aceita: bool,
}

/// Os não verificados de uma avaliação, os aceitos por waiver por último.
pub fn lacunas<'a>(
    a: &'a Avaliacao,
    perfil: Perfil,
    vis: Visibilidade,
    resultados: &[ResultadoValidador],
) -> Vec<Lacuna<'a>> {
    let presentes: Vec<&str> = resultados.iter().map(|r| r.id.as_str()).collect();
    a.nao_verificados
        .iter()
        .map(|n| (n, false))
        .chain(a.nao_verificados_aceitos.iter().map(|n| (n, true)))
        .map(|(item, aceita)| Lacuna {
            item,
            obrigatoria: nv_pesa(perfil, item, &presentes)
                || (vis == Visibilidade::Publica && pesa_na_publicacao(item)),
            aceita,
        })
        .collect()
}

fn categoria_do_validador(id: &str) -> Categoria {
    // Validador desconhecido: falha fechada, trata como segurança.
    esperado(id).map_or(Categoria::Seguranca, |e| e.categoria)
}

/// A lista privada que falta no `github content`: como no `personal-data`, é do lado da publicação.
fn e_lista_privada_do_conteudo(validador: &str, motivo: &Msg) -> bool {
    validador == conteudo_github::ID
        && motivo.chave() == msg::personal_data_denylist_missing().chave()
}

fn categoria_do_nao_verificado(nv: &NaoVerificado) -> Categoria {
    if e_lista_privada_do_conteudo(&nv.validador, &nv.motivo) {
        Categoria::Publicacao
    } else {
        categoria_do_validador(&nv.validador)
    }
}

fn critica_de_waiver(regra: &str, w: &Waiver, hoje: NaiveDate, de_politica: bool) -> Critica {
    // O waiver inválido por um campo diz o que está errado.
    let defeito = defeito_de_dependencia(w)
        .or_else(|| defeito_de_host(w))
        .or_else(|| defeito_de_aprovacao(w, hoje));
    let evidencia = match (regra, defeito) {
        // Do arquivo de `--policy`: o texto diz de onde vem, e não há arquivo da árvore a apontar.
        ("waivers.expired", _) if de_politica => Evidencia::msg(msg::waiver_policy_expired(&w.id)),
        ("waivers.invalid", _) if de_politica => Evidencia::msg(msg::waiver_policy_invalid(&w.id)),
        ("waivers.invalid", Some(m)) => Evidencia::msg(m),
        _ => Evidencia::texto(w.id.clone()),
    };
    Critica {
        regra: regra.to_string(),
        nivel_origem: None,
        local: Local {
            grupo: Grupo::Rastreado,
            arquivo: (!de_politica).then(|| ".repoguard.yml".to_string()),
            linha: None,
            commit: None,
        },
        evidencia,
        ferramenta: "repo-guard".to_string(),
        ajuste: Default::default(),
    }
}

/// Os caminhos que um glob de `ignored` escondeu de verdade: os casados menos os que continuaram no escopo
/// por serem de segurança ou rastro de agente.
fn caminhos_escondidos(i: &Ignorado) -> Vec<&str> {
    i.caminhos
        .iter()
        .filter(|c| !i.nao_ignoraveis.contains(c))
        .map(String::as_str)
        .collect()
}

/// Um waiver `scope` válido cobre o caminho: `file` sem linha, `folder` ou `scope: repository`.
fn escopo_coberto(cfg: &ConfigProjeto, ativos: &[usize], caminho: &str) -> bool {
    ativos.iter().map(|&i| &cfg.waivers[i]).any(|w| {
        w.id == VALIDADOR_ESCOPO
            && w.achado.is_none()
            && match &w.alcance {
                AlcanceWaiver::Arquivo {
                    arquivo,
                    linha: None,
                    ..
                } => arquivo == caminho,
                AlcanceWaiver::Pasta(p) => {
                    caminho.starts_with(&format!("{}/", p.trim_end_matches('/')))
                }
                AlcanceWaiver::Repositorio => true,
                _ => false,
            }
    })
}

struct Candidata {
    critica: Critica,
    categoria: Categoria,
    nivel: Nivel,
    confianca: Confianca,
    so_publico: bool,
}

fn candidata(c: Critica) -> Candidata {
    let mut cand = match catalogo::buscar(&c.regra) {
        Some(info) => {
            let nivel = match info.nivel {
                NivelRegra::Fixo(n) => n,
                NivelRegra::DaOrigem => c.nivel_origem.unwrap_or(Nivel::Medio),
            };
            Candidata {
                categoria: info.categoria,
                nivel,
                confianca: info.confianca,
                so_publico: info.so_publico,
                critica: c,
            }
        }
        None => {
            debug_assert!(false, "regra fora do catálogo: {}", c.regra);
            Candidata {
                categoria: Categoria::Seguranca,
                nivel: Nivel::Medio,
                confianca: Confianca::Media,
                so_publico: false,
                critica: c,
            }
        }
    };
    let ajuste = &cand.critica.ajuste;
    cand.nivel = ajuste.nivel.unwrap_or(cand.nivel);
    cand.confianca = ajuste.confianca.unwrap_or(cand.confianca);
    cand
}

pub fn avaliar(
    resultados: &[ResultadoValidador],
    perfil: Perfil,
    vis: Visibilidade,
    cfg: &ConfigProjeto,
    fail_on: Option<LimiteFalha>,
    hoje: NaiveDate,
) -> Avaliacao {
    avaliar_com_ignorados(resultados, perfil, vis, cfg, fail_on, hoje, &[])
}

/// Como `avaliar`, sabendo também o que os globs de `ignored` esconderam da varredura. Sem a conferência
/// das linhas, waiver com `line_hash` não aceita nada.
pub fn avaliar_com_ignorados(
    resultados: &[ResultadoValidador],
    perfil: Perfil,
    vis: Visibilidade,
    cfg: &ConfigProjeto,
    fail_on: Option<LimiteFalha>,
    hoje: NaiveDate,
    ignorados: &[Ignorado],
) -> Avaliacao {
    let linhas = LinhasConferidas::default();
    avaliar_com_linhas(
        resultados, perfil, vis, cfg, fail_on, hoje, ignorados, &linhas,
    )
}

/// Como `avaliar_com_ignorados`, com a conferência das linhas dos waivers com `line_hash`.
#[allow(clippy::too_many_arguments)]
pub fn avaliar_com_linhas(
    resultados: &[ResultadoValidador],
    perfil: Perfil,
    vis: Visibilidade,
    cfg: &ConfigProjeto,
    fail_on: Option<LimiteFalha>,
    hoje: NaiveDate,
    ignorados: &[Ignorado],
    linhas: &LinhasConferidas,
) -> Avaliacao {
    let privada = vis == Visibilidade::Privada;
    let limite = limite_do_perfil(perfil);
    let presentes: Vec<&str> = resultados.iter().map(|r| r.id.as_str()).collect();

    // Waivers: situação e críticas de waiver inválido/vencido.
    let situacoes: Vec<SituacaoWaiver> = cfg
        .waivers
        .iter()
        .map(|w| situacao_waiver(w, hoje))
        .collect();
    let mut waivers_ativos: Vec<usize> = situacoes
        .iter()
        .enumerate()
        .filter(|(_, s)| **s == SituacaoWaiver::Valido)
        .map(|(i, _)| i)
        .collect();

    let mut brutas: Vec<Critica> = resultados
        .iter()
        .flat_map(|r| r.criticas.iter().cloned())
        .collect();
    for (w, s) in cfg.waivers.iter().zip(&situacoes) {
        match s {
            SituacaoWaiver::Invalido => brutas.push(critica_de_waiver(
                "waivers.invalid",
                w,
                hoje,
                cfg.de_politica,
            )),
            SituacaoWaiver::Vencido => brutas.push(critica_de_waiver(
                "waivers.expired",
                w,
                hoje,
                cfg.de_politica,
            )),
            SituacaoWaiver::Valido => {}
        }
    }

    // Críticas: nível, tipo e estado.
    let mut avaliadas: Vec<CriticaAvaliada> = Vec::new();
    let mut so_publico_de: Vec<bool> = Vec::new();
    let mut permitidos: Vec<usize> = Vec::new();
    for c in brutas {
        let cand = candidata(c);
        if privada && cand.so_publico {
            continue;
        }
        // D1: só quando a visibilidade privada foi informada (`cfg.visibilidade`); presumida, vale o
        // tratamento de sempre.
        let agente_em_privado = privada
            && cfg.visibilidade == Some(Visibilidade::Privada)
            && cand.critica.regra == REGRA_AGENTE
            && cand.nivel > Nivel::Info;
        let tipo = if cand.nivel == Nivel::Info {
            Tipo::Info
        } else if agente_em_privado || privada && cand.categoria == Categoria::Publicacao {
            Tipo::Aviso
        } else if cand.nivel >= limite {
            Tipo::Erro
        } else {
            Tipo::Aviso
        };
        let aceita = waivers_ativos.iter().copied().find(|&i| {
            let w = &cfg.waivers[i];
            waiver_casa(w, &cand.critica) && linhas.permite(i, w, &cand.critica.local)
        });
        let estado = if let Some(i) = aceita {
            EstadoCritica::Aceita {
                waiver: i,
                tipo_que_teria: tipo,
            }
        } else if let Some(i) = privada
            .then(|| {
                (cand.critica.regra == REGRA_AGENTE)
                    .then(|| {
                        cfg.agentes_permitidos.iter().position(|a| {
                            cand.critica.local.arquivo.as_deref() == Some(a.caminho.as_str())
                        })
                    })
                    .flatten()
            })
            .flatten()
        {
            if !permitidos.contains(&i) {
                permitidos.push(i);
            }
            EstadoCritica::Permitida {
                tipo_que_teria: tipo,
            }
        } else {
            EstadoCritica::Ativa(tipo)
        };
        let contexto = cand
            .critica
            .local
            .arquivo
            .as_deref()
            .map_or(ContextoArquivo::Producao, contexto_do_caminho);
        let liberada_pelo_contexto = contexto.eh_teste_ou_fixture()
            && libera_em_teste(&cand.critica.regra)
            && matches!(estado, EstadoCritica::Ativa(Tipo::Erro | Tipo::Aviso));
        so_publico_de.push(cand.so_publico);
        avaliadas.push(CriticaAvaliada {
            contexto,
            confianca: cand.confianca,
            motivo: cand
                .critica
                .ajuste
                .motivo
                .or(liberada_pelo_contexto.then_some(MotivoAjuste::ContextoDeTeste))
                .or(
                    (agente_em_privado && estado == EstadoCritica::Ativa(Tipo::Aviso))
                        .then_some(MotivoAjuste::RepositorioPrivado),
                ),
            liberada_pelo_contexto,
            bloqueia: estado == EstadoCritica::Ativa(Tipo::Erro) && !liberada_pelo_contexto,
            revisao_humana: cand.confianca == Confianca::Baixa && cand.nivel >= Nivel::Alto
                // Segredo só no histórico: só uma pessoa sabe se ainda vale.
                || matches!(
                    cand.critica.ajuste.motivo,
                    Some(
                        MotivoAjuste::HistoricoArquivoPresente
                            | MotivoAjuste::HistoricoArquivoRemovido
                    )
                ),
            id_estavel: id_estavel(&cand.critica),
            categoria: cand.categoria,
            nivel: cand.nivel,
            estado,
            critica: cand.critica,
        });
    }
    permitidos.sort_unstable();
    // O waiver que perdeu a linha e não aceitou nada não aparece como ativo.
    waivers_ativos.retain(|&i| {
        !linhas.desatualizado(i)
            || avaliadas
                .iter()
                .any(|c| matches!(c.estado, EstadoCritica::Aceita { waiver, .. } if waiver == i))
    });

    // Não verificados (inteiros e parciais), separando os aceitos por waiver de validador.
    let mut todos_nv: Vec<NaoVerificado> = Vec::new();
    for r in resultados {
        if let EstadoValidador::NaoVerificado(nv) = &r.estado {
            todos_nv.push(nv.clone());
        }
        todos_nv.extend(r.nao_verificados.iter().cloned());
    }
    let (mut nao_verificados_aceitos, mut nao_verificados): (Vec<_>, Vec<_>) =
        todos_nv.into_iter().partition(|nv| {
            waivers_ativos
                .iter()
                .any(|&i| waiver_de_validador_casa(&cfg.waivers[i], nv, &presentes))
        });
    // Cada glob de `ignored` que escondeu algo da varredura é um não verificado do núcleo (`scope`); só
    // fica aceito se um waiver `scope` válido cobrir CADA caminho escondido.
    for ig in ignorados {
        let escondidos = caminhos_escondidos(ig);
        if escondidos.is_empty() {
            continue;
        }
        let nv = NaoVerificado {
            validador: VALIDADOR_ESCOPO.to_string(),
            o_que: Texto::Msg(msg::scope_ignored_glob(escondidos.len() as u64, &ig.glob)),
            motivo: msg::scope_ignored_hides_files(),
            como_resolver: msg::scope_fix_ignored(),
        };
        if escondidos
            .iter()
            .all(|c| escopo_coberto(cfg, &waivers_ativos, c))
        {
            nao_verificados_aceitos.push(nv);
        } else {
            nao_verificados.push(nv);
        }
    }

    let nv_obrigatorio = |cat: Categoria| {
        nao_verificados
            .iter()
            .any(|nv| categoria_do_nao_verificado(nv) == cat && nv_pesa(perfil, nv, &presentes))
    };

    // Resumo administrativo.
    let ativa_erro = |c: &CriticaAvaliada, cat| c.categoria == cat && c.bloqueia;
    let administrativo_erros = avaliadas
        .iter()
        .filter(|c| ativa_erro(c, Categoria::Administrativa))
        .count() as u32;
    let administrativo_avisos = avaliadas
        .iter()
        .filter(|c| {
            c.categoria == Categoria::Administrativa
                && c.estado == EstadoCritica::Ativa(Tipo::Aviso)
        })
        .count() as u32;
    let administrativo = if administrativo_erros > 0 {
        EstadoAdministrativo::ComCriticas
    } else if nv_obrigatorio(Categoria::Administrativa) {
        EstadoAdministrativo::NaoVerificado
    } else {
        EstadoAdministrativo::Ok
    };

    // Item de `conferir_a_mao` de validador de segurança impede `seguro`. A linha do núcleo
    // (validador "scope") não entra nessa regra, nem os lembretes que não dizem nada do estado do
    // repositório (o e-mail de commit, o comando `github content`, o histórico de edições), nem a lista
    // privada que falta no `github content`, que é do lado da publicação.
    let lembretes = [
        msg::github_commit_email_public().chave(),
        msg::github_content_command("").chave(),
        msg::github_content_edit_history().chave(),
    ];
    let conferir_de_seguranca = resultados
        .iter()
        .flat_map(|r| r.conferir_a_mao.iter())
        .any(|c| {
            c.validador != VALIDADOR_ESCOPO
                && !lembretes.contains(&c.motivo.chave())
                && !e_lista_privada_do_conteudo(&c.validador, &c.motivo)
                && categoria_do_validador(&c.validador) == Categoria::Seguranca
        });

    // Veredito (só segurança).
    let veredito = if avaliadas
        .iter()
        .any(|c| ativa_erro(c, Categoria::Seguranca))
    {
        Veredito::Inseguro
    } else if nv_obrigatorio(Categoria::Seguranca) {
        Veredito::NaoVerificado
    } else if avaliadas.iter().any(|c| {
        c.categoria == Categoria::Seguranca
            && (c.liberada_pelo_contexto
                || matches!(
                    c.estado,
                    EstadoCritica::Ativa(Tipo::Aviso) | EstadoCritica::Aceita { .. }
                ))
    }) || nao_verificados_aceitos
        .iter()
        .any(|nv| categoria_do_nao_verificado(nv) == Categoria::Seguranca)
        || conferir_de_seguranca
    {
        Veredito::ComRessalvas
    } else {
        Veredito::Seguro
    };

    // Pode publicar (só público; por nível, não por tipo).
    let pode_publicar = if privada {
        None
    } else {
        let impede = avaliadas.iter().zip(&so_publico_de).any(|(c, &sp)| {
            matches!(c.estado, EstadoCritica::Ativa(_))
                && !c.liberada_pelo_contexto
                && match c.categoria {
                    Categoria::Publicacao | Categoria::Administrativa => c.nivel >= Nivel::Medio,
                    Categoria::Seguranca => {
                        c.nivel == Nivel::Critico || (sp && c.nivel >= Nivel::Medio)
                    }
                }
        });
        let nao_verificado = nao_verificados.iter().any(pesa_na_publicacao);
        Some(if impede {
            PodePublicar::Nao
        } else if nao_verificado {
            PodePublicar::NaoVerificado
        } else {
            PodePublicar::Sim
        })
    };

    // O que reprova (código 1 sem `--fail-on`) e o que não foi verificado (código 2): o código de saída e
    // o desfecho partem das mesmas duas condições.
    let reprova = veredito == Veredito::Inseguro
        || pode_publicar == Some(PodePublicar::Nao)
        || administrativo == EstadoAdministrativo::ComCriticas;
    let nao_verificado = veredito == Veredito::NaoVerificado
        || pode_publicar == Some(PodePublicar::NaoVerificado)
        || administrativo == EstadoAdministrativo::NaoVerificado;
    let pede_revisao = conferir_de_seguranca
        || avaliadas
            .iter()
            .any(|c| matches!(c.estado, EstadoCritica::Ativa(_)) && c.revisao_humana);
    let desfecho = if reprova {
        Desfecho::Reprova
    } else if nao_verificado {
        Desfecho::NaoVerificado
    } else if pede_revisao {
        Desfecho::Revisar
    } else {
        Desfecho::Passa
    };

    // Código de saída.
    let problema = match fail_on {
        Some(LimiteFalha::Nivel(n)) => {
            avaliadas.iter().any(|c| {
                matches!(c.estado, EstadoCritica::Ativa(_))
                    && !c.liberada_pelo_contexto
                    && c.motivo != Some(MotivoAjuste::RepositorioPrivado)
                    && match c.categoria {
                        Categoria::Seguranca | Categoria::Administrativa => true,
                        // Em privado a publicação é só aviso; em público conta como as demais.
                        Categoria::Publicacao => !privada,
                    }
                    && c.nivel >= n
            }) || pode_publicar == Some(PodePublicar::Nao)
        }
        _ => reprova,
    };
    let codigo_saida = if fail_on == Some(LimiteFalha::Nunca) {
        0
    } else if problema {
        1
    } else if nao_verificado {
        2
    } else {
        0
    };

    Avaliacao {
        criticas: avaliadas,
        veredito,
        pode_publicar,
        administrativo,
        administrativo_erros,
        administrativo_avisos,
        waivers_ativos,
        permitidos,
        nao_verificados,
        nao_verificados_aceitos,
        codigo_saida,
        desfecho,
    }
}
