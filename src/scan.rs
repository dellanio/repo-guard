//! Orquestração do `scan`: junta configuração, escopo, stacks, validadores e política num relatório.

use crate::config::{ErroConfig, carregar_config, carregar_denylist};
use crate::escopo::{Escopo, EstadoHistorico, descobrir_raiz, montar_escopo};
use crate::modelo::{Perfil, Visibilidade};
use crate::politica::{LimiteFalha, avaliar};
use crate::relatorio::{CoberturaEscopo, Relatorio};
use crate::stack::{self, Stack};
use crate::validador::{Contexto, VALIDADORES_ESPERADOS, executar_todos};
use crate::validadores;
use chrono::NaiveDate;
use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const TEMPO_LIMITE: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub struct OpcoesScan {
    pub caminho: PathBuf,
    pub perfil: Option<Perfil>,
    pub visibilidade: Option<Visibilidade>,
    pub fail_on: Option<LimiteFalha>,
}

#[derive(Debug)]
pub enum ErroScan {
    Config(ErroConfig),
    Escopo(String),
}

impl fmt::Display for ErroScan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErroScan::Config(e) => write!(f, "{e}"),
            ErroScan::Escopo(m) => write!(f, "{m}"),
        }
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
        Perfil::Padrao => "padrao",
        Perfil::Producao => "producao",
    }
}

pub fn nome_visibilidade(v: Visibilidade) -> &'static str {
    match v {
        Visibilidade::Publica => "publica",
        Visibilidade::Privada => "privada",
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

/// Linha fixa de `conferir_a_mao` quando há arquivo que só existe no histórico.
pub const CONFERIR_HISTORICO: &str = "conteúdo de arquivos só no histórico (binários grandes, config de cliente cloud) não é avaliado nesta versão";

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

pub fn executar_scan(o: &OpcoesScan, hoje: NaiveDate) -> Result<Relatorio, ErroScan> {
    let raiz = descobrir_raiz(&o.caminho).map_err(ErroScan::Escopo)?;
    let cfg = carregar_config(&raiz)?;
    let denylist = carregar_denylist()?;
    let escopo = montar_escopo(&o.caminho, &cfg.ignorados).map_err(ErroScan::Escopo)?;
    let stacks = stack::detectar(&escopo);

    let visibilidade_informada = o.visibilidade.is_some() || cfg.visibilidade.is_some();
    let visibilidade = o
        .visibilidade
        .or(cfg.visibilidade)
        .unwrap_or(Visibilidade::Privada);
    let perfil = o.perfil.or(cfg.perfil).unwrap_or(Perfil::Padrao);

    let mut observacoes = Vec::new();
    if let (Some(flag), Some(configurado)) = (o.perfil, cfg.perfil)
        && posto(flag) < posto(configurado)
    {
        observacoes.push(format!(
            "perfil rebaixado de {} para {}",
            nome_perfil(configurado),
            nome_perfil(flag)
        ));
    }

    let mut conferir_a_mao = Vec::new();
    if tem_caminho_so_no_historico(&escopo) {
        conferir_a_mao.push(CONFERIR_HISTORICO.to_string());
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
    let resultados = executar_todos(validadores::todos(), ctx, TEMPO_LIMITE);
    let avaliacao = avaliar(&resultados, perfil, visibilidade, &cfg, o.fail_on, hoje);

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
        nota_github: "GitHub não validado: não informado".to_string(),
        conferir_a_mao,
        observacoes,
        config: cfg,
    })
}
