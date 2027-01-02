//! Orquestração do `scan`: junta configuração, escopo, stacks, validadores e política num relatório.

use crate::area_temporaria::{DonoDaArea, pasta_no_relatorio};
use crate::conectores;
use crate::conectores::conteudo_github::{self, Conteudo};
use crate::conectores::dependencies;
use crate::conectores::github::alvo::Alvo;
use crate::conectores::github::{self, Acesso, Preparado};
use crate::conectores::segredos;
use crate::config::{
    ConfigProjeto, Denylist, ErroConfig, carregar_config, carregar_denylist, carregar_politica,
};
use crate::escopo::{Escopo, EstadoHistorico, Historico, Ignorado, descobrir_raiz, montar_escopo};
use crate::ferramentas;
use crate::ferramentas::checagem::{FerramentaAusente, checar};
use crate::i18n::{Idioma, Msg, msg, t};
use crate::linha_waiver::{conferir_linhas, observacoes_de_grupo};
use crate::materializar::limpar_pastas_velhas;
use crate::modelo::{ConferirAMao, NaoVerificado, Perfil, Texto, VALIDADOR_ESCOPO, Visibilidade};
use crate::politica::{Avaliacao, LimiteFalha, avaliar_com_linhas};
use crate::relatorio::{CoberturaEscopo, Relatorio};
use crate::stack::{self, Stack};
use crate::validador::{
    Aplicabilidade, Contexto, Esperado, EstadoValidador, ResultadoValidador, VALIDADORES_ESPERADOS,
    Validador, aplicabilidade, esperado, executar_todos,
};
use chrono::NaiveDate;
use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const TEMPO_LIMITE: Duration = Duration::from_secs(120);
/// Tempo-limite do `github content` (os downloads param aos 8 minutos).
pub const TEMPO_LIMITE_CONTEUDO: Duration = Duration::from_secs(600);
/// Idade a partir da qual uma pasta de downloads deixada por uma execução interrompida é apagada.
const IDADE_PASTA_VELHA: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug)]
pub struct OpcoesScan {
    pub caminho: PathBuf,
    pub perfil: Option<Perfil>,
    pub visibilidade: Option<Visibilidade>,
    pub fail_on: Option<LimiteFalha>,
    /// Idioma dos textos para pessoas do relatório (já escolhido por quem chama).
    pub idioma: Idioma,
    /// `--github OWNER/REPO`: só com ele o `scan` fala com a API do GitHub (`github.repo` do
    /// `.repoguard.yml` nunca deixa o `scan` online).
    pub github: Option<String>,
    /// `--policy`: o arquivo de onde vem toda a configuração, fora da raiz avaliada.
    pub politica: Option<PathBuf>,
}

/// Opções do `repoguard github check`.
#[derive(Clone, Debug)]
pub struct OpcoesGithub {
    /// Pasta de onde vem o `.repoguard.yml` (alvo padrão, perfil, visibilidade e waivers).
    pub pasta: PathBuf,
    /// `OWNER/REPO` da linha de comando; sem ele vale `github.repo`.
    pub alvo: Option<String>,
    pub perfil: Option<Perfil>,
    pub visibilidade: Option<Visibilidade>,
    pub fail_on: Option<LimiteFalha>,
    pub idioma: Idioma,
}

#[derive(Debug)]
pub enum ErroScan {
    Config(ErroConfig),
    Escopo(Msg),
    /// Alvo do GitHub inválido.
    Github(Msg),
}

impl ErroScan {
    /// O erro como vai no JSON: o código estável (a chave da mensagem) e o texto sem os valores que vieram
    /// da linha de comando, do repositório ou da máquina.
    pub fn para_json(&self, idioma: Idioma) -> (&'static str, String) {
        match self {
            ErroScan::Config(e) => e.para_json(idioma),
            ErroScan::Escopo(m) | ErroScan::Github(m) => (m.chave(), t(idioma, &m.sem_valores())),
        }
    }

    /// O erro como a pessoa o lê, no idioma pedido.
    pub fn texto(&self, idioma: Idioma) -> String {
        match self {
            ErroScan::Config(e) => e.texto(idioma),
            ErroScan::Escopo(m) | ErroScan::Github(m) => t(idioma, m),
        }
    }
}

/// Só para depuração e para o trait `Error`: o texto em inglês. A CLI imprime `texto(idioma)`.
impl fmt::Display for ErroScan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.texto(Idioma::En))
    }
}

impl std::error::Error for ErroScan {}

impl From<ErroConfig> for ErroScan {
    fn from(e: ErroConfig) -> Self {
        ErroScan::Config(e)
    }
}

/// Data de hoje em UTC, sem depender do relógio do `chrono` (feature desligada).
pub fn hoje_utc() -> NaiveDate {
    let segundos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dias = (segundos / 86_400) as i32;
    // 719_163 = dias entre 0001-01-01 e 1970-01-01 (calendário gregoriano proléptico).
    NaiveDate::from_num_days_from_ce_opt(dias + 719_163).unwrap_or(NaiveDate::MIN)
}

fn posto(p: Perfil) -> u8 {
    match p {
        Perfil::Poc => 0,
        Perfil::Padrao => 1,
        Perfil::Producao => 2,
    }
}

pub fn nome_perfil(p: Perfil) -> &'static str {
    match p {
        Perfil::Poc => "poc",
        Perfil::Padrao => "standard",
        Perfil::Producao => "production",
    }
}

pub fn nome_visibilidade(v: Visibilidade) -> &'static str {
    match v {
        Visibilidade::Publica => "public",
        Visibilidade::Privada => "private",
    }
}

/// Stacks para as quais ainda não existe nenhum validador esperado.
pub fn stacks_sem_validador(stacks: &[Stack]) -> Vec<Stack> {
    stacks
        .iter()
        .copied()
        .filter(|s| !VALIDADORES_ESPERADOS.iter().any(|e| e.stack == Some(*s)))
        .collect()
}

/// O item de `conferir_a_mao` do histórico, emitido pelo próprio núcleo (validador `"scope"`) quando há
/// arquivo que só existe no histórico.
pub fn conferir_historico() -> ConferirAMao {
    ConferirAMao {
        validador: VALIDADOR_ESCOPO.to_string(),
        o_que: Texto::Msg(msg::scope_history_only_content()),
        motivo: msg::scope_history_keeps_removed_files(),
        arquivo: None,
        linha: None,
    }
}

/// `true` se algum caminho do histórico não está mais entre os rastreados. Se a lista do histórico
/// falhar, o validador já registra o não verificado; aqui a dúvida conta como "sim".
fn tem_caminho_so_no_historico(escopo: &Escopo) -> bool {
    let EstadoHistorico::Completo(h) = &escopo.historico else {
        return false;
    };
    match h.caminhos_historicos() {
        Ok(c) => {
            let rastreados: HashSet<&str> = escopo.rastreados.iter().map(String::as_str).collect();
            c.iter().any(|x| !rastreados.contains(x.as_str()))
        }
        Err(_) => true,
    }
}

/// Roda a checagem do histórico numa thread com limite de tempo. Se estourar, falha fechado: a linha de
/// `conferir_a_mao` entra mesmo assim e a observação (`scan.history_check_timeout`) avisa. A thread abandonada não segura nada que
/// bloqueie o relatório (o resultado volta por canal; ela só termina sozinha).
pub fn etapa_historico(
    checa: impl FnOnce() -> bool + Send + 'static,
    limite: Duration,
    conferir_a_mao: &mut Vec<ConferirAMao>,
    observacoes: &mut Vec<Msg>,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    let lancada = std::thread::Builder::new()
        .name("validador:historico".to_string())
        .spawn(move || {
            let _ = tx.send(checa());
        });
    let so_historico = match lancada {
        Ok(_) => match rx.recv_timeout(limite) {
            Ok(b) => b,
            // Pânico na checagem: a dúvida conta como "sim" (falha fechada).
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => true,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                observacoes.push(msg::scan_history_check_timeout());
                true
            }
        },
        Err(_) => {
            observacoes.push(msg::scan_history_check_timeout());
            true
        }
    };
    if so_historico {
        conferir_a_mao.push(conferir_historico());
    }
}

/// Confere as linhas dos waivers com `line_hash`, avalia, e acrescenta às observações os que ficaram
/// desatualizados. `repositorio` é a raiz e, se houver, o histórico.
#[allow(clippy::too_many_arguments)]
pub(crate) fn avaliar_conferindo(
    resultados: &[ResultadoValidador],
    perfil: Perfil,
    vis: Visibilidade,
    cfg: &ConfigProjeto,
    fail_on: Option<LimiteFalha>,
    hoje: NaiveDate,
    ignorados: &[Ignorado],
    repositorio: (&Path, Option<&Historico>),
    observacoes: &mut Vec<Msg>,
) -> Avaliacao {
    let (raiz, historico) = repositorio;
    let linhas = conferir_linhas(resultados, cfg, hoje, raiz, historico);
    observacoes.extend(linhas.observacoes(cfg));
    observacoes.extend(observacoes_de_grupo(resultados, cfg, hoje));
    avaliar_com_linhas(
        resultados, perfil, vis, cfg, fail_on, hoje, ignorados, &linhas,
    )
}

pub fn executar_scan(o: &OpcoesScan, hoje: NaiveDate) -> Result<Relatorio, ErroScan> {
    executar_scan_com_aviso(o, hoje, &|_, _| {})
}

/// Visibilidade efetiva (§4.8): flag, `.repoguard.yml`, a API do GitHub, e por fim privada. Devolve
/// também se foi informada e a observação de quando veio da API.
pub(crate) fn visibilidade_efetiva(
    flag: Option<Visibilidade>,
    cfg: Option<Visibilidade>,
    api: Option<Visibilidade>,
) -> (Visibilidade, bool, Option<Msg>) {
    match flag.or(cfg) {
        Some(v) => (v, true, None),
        None => match api {
            Some(v) => (
                v,
                true,
                Some(msg::github_visibility_from_api(nome_visibilidade(v))),
            ),
            None => (Visibilidade::Privada, false, None),
        },
    }
}

/// A lacuna de um comando do GitHub que não validou nada (sem alvo, ou repositório inexistente): o
/// motivo é a nota da seção GitHub.
fn nada_validado(id: &str, nota: &Msg) -> NaoVerificado {
    let como_resolver = if nota.chave() == github::nota_sem_alvo().chave() {
        msg::report_github_fix_provide()
    } else {
        msg::github_fix_target()
    };
    NaoVerificado {
        validador: id.to_string(),
        o_que: Texto::Msg(msg::validator_whole()),
        motivo: nota.clone(),
        como_resolver,
    }
}

/// O `github check`: só a etapa GitHub, com o mesmo relatório do `scan` (cobertura local vazia,
/// `history = not_scanned`). Sem nada validado (sem alvo ou 404), o código de saída é ao menos 2.
pub fn executar_github_check(
    o: &OpcoesGithub,
    hoje: NaiveDate,
    acesso: &dyn Fn() -> Acesso,
) -> Result<Relatorio, ErroScan> {
    let raiz = descobrir_raiz(&o.pasta).map_err(ErroScan::Escopo)?;
    let cfg = carregar_config(&raiz)?;
    let alvo = o.alvo.clone().or_else(|| cfg.github_repo.clone());
    let Preparado {
        validador,
        nota,
        visibilidade: vis_api,
    } = github::etapa(alvo.as_deref(), acesso).map_err(ErroScan::Github)?;
    let validador = validador.map(|g| g.na_data(hoje));
    let (visibilidade, visibilidade_informada, obs) =
        visibilidade_efetiva(o.visibilidade, cfg.visibilidade, vis_api);
    let perfil = o.perfil.or(cfg.perfil).unwrap_or(Perfil::Padrao);
    let mut observacoes: Vec<Msg> = obs.into_iter().collect();
    if let (Some(flag), Some(configurado)) = (o.perfil, cfg.perfil)
        && posto(flag) < posto(configurado)
    {
        observacoes.push(msg::scan_profile_downgraded(
            nome_perfil(configurado),
            nome_perfil(flag),
        ));
    }
    let raiz_das_linhas = raiz.clone();
    let escopo = Escopo::vazio(raiz);
    let mut cobertura = CoberturaEscopo::de(&escopo);
    cobertura.historico = "not_scanned";
    let validado = validador.is_some();
    let como_github = validador
        .as_ref()
        .filter(|g| g.falhou())
        .map(|g| g.como_resolver().clone());
    let ctx = Arc::new(Contexto {
        escopo,
        stacks: vec![],
        perfil,
        visibilidade,
        config: cfg.clone(),
        denylist: None,
    });
    let lista: Vec<Box<dyn Validador>> = validador
        .map(|g| vec![Box::new(g) as Box<dyn Validador>])
        .unwrap_or_default();
    // O executor acrescenta os validadores esperados que não rodaram; aqui só o GitHub conta.
    let mut resultados: Vec<_> = executar_todos(lista, ctx, TEMPO_LIMITE)
        .into_iter()
        .filter(|r| r.id == github::ID)
        .collect();
    github::ajustar_como_resolver(&mut resultados, como_github);
    let mut avaliacao = avaliar_conferindo(
        &resultados,
        perfil,
        visibilidade,
        &cfg,
        o.fail_on,
        hoje,
        &[],
        (&raiz_das_linhas, None),
        &mut observacoes,
    );
    if !validado {
        avaliacao.sem_verificar_o_assunto();
        if o.fail_on != Some(LimiteFalha::Nunca) {
            avaliacao.codigo_saida = avaliacao.codigo_saida.max(2);
        }
    }
    let lacuna_do_comando = (!validado).then(|| nada_validado(github::ID, &nota));
    let conferir_a_mao = resultados
        .iter()
        .flat_map(|r| r.conferir_a_mao.iter().cloned())
        .collect();
    Ok(Relatorio {
        versao_repoguard: env!("CARGO_PKG_VERSION").to_string(),
        perfil,
        visibilidade,
        visibilidade_informada,
        avaliacao_parcial: vec![],
        stacks: vec![],
        cobertura,
        ignorados: vec![],
        resultados,
        avaliacao,
        nota_github: nota,
        conferir_a_mao,
        observacoes,
        ferramentas_ausentes: vec![],
        bases_ausentes: vec![],
        lacuna_do_comando,
        config: cfg,
        waivers_propostos: None,
        idioma: o.idioma,
    })
}

/// O Gitleaks e a lista privada do `github content`: os da máquina, ou os que um teste injeta.
pub struct RecursosDoConteudo {
    pub gitleaks: Option<PathBuf>,
    pub denylist: Option<Denylist>,
    /// Quanto a busca de termos pode durar.
    pub prazo_termos: Duration,
}

/// O `github content`: o que o repositório publica fora do Git, num relatório como o do `github check`.
pub fn executar_github_content(
    o: &OpcoesGithub,
    runs: u32,
    hoje: NaiveDate,
    acesso: &dyn Fn() -> Acesso,
) -> Result<Relatorio, ErroScan> {
    let recursos = RecursosDoConteudo {
        gitleaks: segredos::gitleaks().and_then(ferramentas::localizar),
        denylist: carregar_denylist()?,
        prazo_termos: conteudo_github::PRAZO_TERMOS,
    };
    executar_github_content_com(o, runs, hoje, acesso, recursos)
}

/// Como `executar_github_content`, com o Gitleaks e a lista privada dados por quem chama.
pub fn executar_github_content_com(
    o: &OpcoesGithub,
    runs: u32,
    hoje: NaiveDate,
    acesso: &dyn Fn() -> Acesso,
    recursos: RecursosDoConteudo,
) -> Result<Relatorio, ErroScan> {
    let raiz = descobrir_raiz(&o.pasta).map_err(ErroScan::Escopo)?;
    let cfg = carregar_config(&raiz)?;
    let alvo = o.alvo.clone().or_else(|| cfg.github_repo.clone());
    let Preparado {
        validador,
        mut nota,
        visibilidade: vis_api,
    } = github::etapa(alvo.as_deref(), acesso).map_err(ErroScan::Github)?;
    let alvo = alvo
        .as_deref()
        .map(Alvo::ler)
        .transpose()
        .map_err(ErroScan::Github)?;
    let (visibilidade, visibilidade_informada, obs) =
        visibilidade_efetiva(o.visibilidade, cfg.visibilidade, vis_api);
    let perfil = o.perfil.or(cfg.perfil).unwrap_or(Perfil::Padrao);
    let mut observacoes: Vec<Msg> = obs.into_iter().collect();
    if let (Some(flag), Some(configurado)) = (o.perfil, cfg.perfil)
        && posto(flag) < posto(configurado)
    {
        observacoes.push(msg::scan_profile_downgraded(
            nome_perfil(configurado),
            nome_perfil(flag),
        ));
    }
    let raiz_das_linhas = raiz.clone();
    let escopo = Escopo::vazio(raiz);
    let mut cobertura = CoberturaEscopo::de(&escopo);
    cobertura.historico = "not_scanned";
    let validado = validador.is_some();
    let como_github = validador
        .as_ref()
        .filter(|g| g.falhou())
        .map(|g| g.como_resolver().clone());

    let mut dono = None;
    let mut lista: Vec<Box<dyn Validador>> = Vec::new();
    let mut nota_de_leitura = None;
    if let (Some(g), Some(alvo)) = (&validador, &alvo) {
        let lido = g.repositorio().map(|r| r.visibilidade.clone());
        let area = match &lido {
            Ok(v) => {
                nota_de_leitura = Some(msg::github_content_read(alvo, v));
                limpar_pastas_velhas(&std::env::temp_dir(), SystemTime::now(), IDADE_PASTA_VELHA);
                match DonoDaArea::criar_com_prefixo(".repoguard-conteudo-") {
                    Ok(d) => Ok(dono.insert(d).area()),
                    Err(e) => Err(msg::github_content_temp_folder_failed(e)),
                }
            }
            Err(m) => Err((*m).clone()),
        };
        let (cliente, token) = g.acesso();
        lista.push(Box::new(Conteudo {
            prazo_termos: recursos.prazo_termos,
            cliente,
            token,
            alvo: lido.map(|_| alvo.clone()).map_err(Clone::clone),
            runs,
            area,
            gitleaks: recursos.gitleaks,
        }));
    }
    let ctx = Arc::new(Contexto {
        escopo,
        stacks: vec![],
        perfil,
        visibilidade,
        config: cfg.clone(),
        denylist: recursos.denylist,
    });
    let mut resultados: Vec<_> = executar_todos(lista, ctx, TEMPO_LIMITE_CONTEUDO)
        .into_iter()
        .filter(|r| r.id == conteudo_github::ID)
        .collect();
    if let Some(p) = dono.and_then(DonoDaArea::encerrar) {
        observacoes.push(msg::github_content_temp_folder_left(pasta_no_relatorio(&p)));
    }
    github::ajustar_como_resolver_de(conteudo_github::ID, &mut resultados, como_github);
    // Sem a consulta inicial, vale a nota dela.
    if let (Some(lido), Some(alvo)) = (nota_de_leitura, &alvo) {
        let rodou = resultados
            .iter()
            .any(|r| matches!(r.estado, EstadoValidador::Ok | EstadoValidador::ComCriticas));
        nota = if rodou {
            lido
        } else {
            msg::github_not_validated_failed(alvo)
        };
    }
    let mut avaliacao = avaliar_conferindo(
        &resultados,
        perfil,
        visibilidade,
        &cfg,
        o.fail_on,
        hoje,
        &[],
        (&raiz_das_linhas, None),
        &mut observacoes,
    );
    if !validado {
        avaliacao.sem_verificar_o_assunto();
        if o.fail_on != Some(LimiteFalha::Nunca) {
            avaliacao.codigo_saida = avaliacao.codigo_saida.max(2);
        }
    }
    let lacuna_do_comando = (!validado).then(|| nada_validado(conteudo_github::ID, &nota));
    let conferir_a_mao = resultados
        .iter()
        .flat_map(|r| r.conferir_a_mao.iter().cloned())
        .collect();
    Ok(Relatorio {
        versao_repoguard: env!("CARGO_PKG_VERSION").to_string(),
        perfil,
        visibilidade,
        visibilidade_informada,
        avaliacao_parcial: vec![],
        stacks: vec![],
        cobertura,
        ignorados: vec![],
        resultados,
        avaliacao,
        nota_github: nota,
        conferir_a_mao,
        observacoes,
        ferramentas_ausentes: vec![],
        bases_ausentes: vec![],
        lacuna_do_comando,
        config: cfg,
        waivers_propostos: None,
        idioma: o.idioma,
    })
}

/// Como `executar_scan`, chamando `ao_faltar` com as ferramentas ausentes e os ecossistemas sem base OSV
/// (ao menos uma das listas não vazia) depois de montar o escopo e detectar as stacks, e antes de rodar os
/// conectores.
pub fn executar_scan_com_aviso(
    o: &OpcoesScan,
    hoje: NaiveDate,
    ao_faltar: &dyn Fn(&[FerramentaAusente], &[&str]),
) -> Result<Relatorio, ErroScan> {
    executar_scan_completo(o, hoje, ao_faltar, &Acesso::real)
}

/// Como `executar_scan_com_aviso`, com o acesso ao GitHub injetado (`acesso` só é chamado com
/// `--github`).
pub fn executar_scan_completo(
    o: &OpcoesScan,
    hoje: NaiveDate,
    ao_faltar: &dyn Fn(&[FerramentaAusente], &[&str]),
    acesso: &dyn Fn() -> Acesso,
) -> Result<Relatorio, ErroScan> {
    let raiz = descobrir_raiz(&o.caminho).map_err(ErroScan::Escopo)?;
    // A config da árvore é sempre lida: quebrada é erro, com ou sem `--policy`.
    let da_arvore = carregar_config(&raiz)?;
    // Com `--policy`, dela só saem os waivers, e só para serem listados como propostos.
    let (cfg, waivers_propostos) = match &o.politica {
        Some(arquivo) => (carregar_politica(arquivo, &raiz)?, Some(da_arvore.waivers)),
        None => (da_arvore, None),
    };
    // Só a flag: `github.repo` sozinho nunca deixa o `scan` online.
    let Preparado {
        validador: github,
        nota: nota_github,
        visibilidade: vis_api,
    } = github::etapa(o.github.as_deref(), acesso).map_err(ErroScan::Github)?;
    let github = github.map(|g| g.na_data(hoje));
    let denylist = carregar_denylist()?;
    let escopo = montar_escopo(&o.caminho, &cfg.ignorados).map_err(ErroScan::Escopo)?;
    let stacks = stack::detectar(&escopo);

    let (visibilidade, visibilidade_informada, obs_visibilidade) =
        visibilidade_efetiva(o.visibilidade, cfg.visibilidade, vis_api);
    let perfil = o.perfil.or(cfg.perfil).unwrap_or(Perfil::Padrao);

    let implementados: Vec<&str> = conectores::todos().iter().map(|v| v.id()).collect();
    let roda = |e: &Esperado| {
        aplicabilidade(
            e,
            &stacks,
            visibilidade,
            &cfg,
            implementados.contains(&e.id),
        ) == Aplicabilidade::Roda
    };
    let ferramentas_ausentes = checar(VALIDADORES_ESPERADOS, &roda);
    let bases_ausentes = if esperado("dependencies").is_some_and(roda) {
        dependencies::bases_ausentes(&escopo)
    } else {
        Vec::new()
    };
    if !ferramentas_ausentes.is_empty() || !bases_ausentes.is_empty() {
        ao_faltar(&ferramentas_ausentes, &bases_ausentes);
    }

    let mut observacoes: Vec<Msg> = obs_visibilidade.into_iter().collect();
    if let Some(propostos) = &waivers_propostos {
        observacoes.push(msg::scan_policy_tree_waivers_ignored(propostos.len() as u64));
    }
    if let (Some(flag), Some(configurado)) = (o.perfil, cfg.perfil)
        && posto(flag) < posto(configurado)
    {
        observacoes.push(msg::scan_profile_downgraded(
            nome_perfil(configurado),
            nome_perfil(flag),
        ));
    }

    let cobertura = CoberturaEscopo::de(&escopo);
    let ignorados = escopo.ignorados.clone();
    let ctx = Arc::new(Contexto {
        escopo,
        stacks: stacks.clone(),
        perfil,
        visibilidade,
        config: cfg.clone(),
        denylist,
    });
    let mut conferir_a_mao = Vec::new();
    let ctx_hist = Arc::clone(&ctx);
    etapa_historico(
        move || tem_caminho_so_no_historico(&ctx_hist.escopo),
        TEMPO_LIMITE,
        &mut conferir_a_mao,
        &mut observacoes,
    );
    let mut validadores = conectores::todos();
    // Com `--github`, o `android-artifact` lê o último Release pelo mesmo cliente (só numa stack Android).
    // A pasta dos downloads é desta função: ela a apaga ao sair, mesmo se o validador estourar o tempo.
    let alvo_artefato = o
        .github
        .as_deref()
        .and_then(|s| github::alvo::Alvo::ler(s).ok());
    let area_de_download = match (&github, &alvo_artefato) {
        (Some(_), Some(_)) => conectores::android_artifact::releases::DonoDaArea::criar().ok(),
        _ => None,
    };
    if let (Some(g), Some(alvo)) = (github.as_ref(), alvo_artefato) {
        let (cliente, token) = g.acesso();
        conectores::android_artifact::usar_github(
            &mut validadores,
            conectores::android_artifact::releases::FonteGithub {
                alvo,
                cliente,
                token,
                area: area_de_download.as_ref().map(|d| d.area()),
            },
        );
    }
    let como_github = github
        .as_ref()
        .filter(|g| g.falhou())
        .map(|g| g.como_resolver().clone());
    if let Some(g) = github {
        validadores.push(Box::new(g));
    }
    let mut resultados = executar_todos(validadores, Arc::clone(&ctx), TEMPO_LIMITE);
    // Os validadores voltaram ou estouraram o tempo: os downloads param e a pasta some.
    if let Some(m) = conectores::android_artifact::releases::encerrar_area(area_de_download) {
        observacoes.push(m);
    }
    github::ajustar_como_resolver(&mut resultados, como_github);
    let historico = match &ctx.escopo.historico {
        EstadoHistorico::Completo(h) => Some(h),
        _ => None,
    };
    // A política recebe a visibilidade efetiva só quando ela foi informada (flag, arquivo ou API).
    let cfg_politica = ConfigProjeto {
        visibilidade: visibilidade_informada.then_some(visibilidade),
        ..cfg.clone()
    };
    let avaliacao = avaliar_conferindo(
        &resultados,
        perfil,
        visibilidade,
        &cfg_politica,
        o.fail_on,
        hoje,
        &ignorados,
        (&ctx.escopo.raiz, historico),
        &mut observacoes,
    );
    conferir_a_mao.extend(
        resultados
            .iter()
            .flat_map(|r| r.conferir_a_mao.iter().cloned()),
    );

    Ok(Relatorio {
        versao_repoguard: env!("CARGO_PKG_VERSION").to_string(),
        perfil,
        visibilidade,
        visibilidade_informada,
        avaliacao_parcial: stacks_sem_validador(&stacks),
        stacks,
        cobertura,
        ignorados,
        resultados,
        avaliacao,
        nota_github,
        conferir_a_mao,
        observacoes,
        ferramentas_ausentes,
        bases_ausentes: bases_ausentes.iter().map(|e| e.to_string()).collect(),
        lacuna_do_comando: None,
        config: cfg,
        waivers_propostos,
        idioma: o.idioma,
    })
}
