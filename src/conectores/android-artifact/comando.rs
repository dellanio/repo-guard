//! `repoguard artifact check FILE... [--github OWNER/REPO]` (§4.11): só o `android-artifact`, com o
//! mesmo relatório do `scan` (cobertura local vazia, `history = artifact_only`). Nenhum artefato avaliado
//! leva o código de saída a pelo menos 2, como o `github check` sem nada validado.

use super::releases::{DonoDaArea, FonteGithub};
use super::{AndroidArtifact, Entrada, ID, escopo_do_codigo};
use crate::conectores::github::Acesso;
use crate::conectores::github::alvo::Alvo;
use crate::config::carregar_config;
use crate::escopo::{Escopo, descobrir_raiz};
use crate::i18n::{Idioma, Msg, msg};
use crate::modelo::{NaoVerificado, Texto};
use crate::modelo::{Perfil, Visibilidade};
use crate::politica::{LimiteFalha, Veredito};
use crate::relatorio::{CoberturaEscopo, Relatorio};
use crate::scan::{ErroScan, avaliar_conferindo, nome_perfil};
use crate::stack::Stack;
use crate::validador::{Contexto, EstadoValidador, Validador, executar_todos};
use chrono::NaiveDate;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Tempo máximo do comando: os downloads de Releases públicos podem ser vários.
const TEMPO_LIMITE: Duration = Duration::from_secs(900);

#[derive(Clone, Debug)]
pub struct OpcoesArtefato {
    pub arquivos: Vec<PathBuf>,
    /// `--github OWNER/REPO`.
    pub github: Option<String>,
    /// Pasta do `.repoguard.yml` e do código (para a defasagem).
    pub pasta: PathBuf,
    pub perfil: Option<Perfil>,
    pub visibilidade: Option<Visibilidade>,
    pub fail_on: Option<LimiteFalha>,
    pub idioma: Idioma,
}

fn posto(p: Perfil) -> u8 {
    match p {
        Perfil::Poc => 0,
        Perfil::Padrao => 1,
        Perfil::Producao => 2,
    }
}

/// Confere as entradas antes de qualquer leitura: erro de uso para a pessoa (código 3).
pub fn conferir_entradas(o: &OpcoesArtefato) -> Result<(Vec<Entrada>, Option<Alvo>), Msg> {
    if o.arquivos.is_empty() && o.github.is_none() {
        return Err(msg::android_artifact_cli_no_input());
    }
    let entradas = o
        .arquivos
        .iter()
        .map(|a| Entrada::do_caminho(a))
        .collect::<Result<Vec<_>, _>>()?;
    let alvo = o.github.as_deref().map(Alvo::ler).transpose()?;
    Ok((entradas, alvo))
}

/// Roda o `artifact check`. `acesso` só é chamado com `--github`.
pub fn executar_artifact_check(
    o: &OpcoesArtefato,
    hoje: NaiveDate,
    acesso: &dyn Fn() -> Acesso,
) -> Result<Relatorio, ErroScan> {
    let (entradas, alvo) = conferir_entradas(o).map_err(ErroScan::Github)?;
    let raiz = descobrir_raiz(&o.pasta).map_err(ErroScan::Escopo)?;
    let cfg = carregar_config(&raiz)?;
    let perfil = o.perfil.or(cfg.perfil).unwrap_or(Perfil::Padrao);
    let (visibilidade, visibilidade_informada) = match o.visibilidade.or(cfg.visibilidade) {
        Some(v) => (v, true),
        None => (Visibilidade::Privada, false),
    };
    let mut observacoes: Vec<Msg> = Vec::new();
    if let (Some(flag), Some(configurado)) = (o.perfil, cfg.perfil)
        && posto(flag) < posto(configurado)
    {
        observacoes.push(msg::scan_profile_downgraded(
            nome_perfil(configurado),
            nome_perfil(flag),
        ));
    }
    let mut v = AndroidArtifact::de_arquivos(entradas);
    // A pasta dos downloads é desta função, fora da thread do validador: apagada ao sair.
    let mut area_de_download: Option<DonoDaArea> = None;
    if let Some(alvo) = alvo {
        let Acesso { cliente, token } = acesso();
        area_de_download = DonoDaArea::criar().ok();
        v = v.com_github(FonteGithub {
            alvo,
            cliente,
            token,
            area: area_de_download.as_ref().map(DonoDaArea::area),
        });
    }
    let mut cobertura = CoberturaEscopo::de(&Escopo::vazio(raiz.clone()));
    cobertura.historico = "artifact_only";
    let ctx = Arc::new(Contexto {
        escopo: escopo_do_codigo(&o.pasta),
        stacks: vec![Stack::Android],
        perfil,
        visibilidade,
        config: cfg.clone(),
        denylist: None,
    });
    let resultados: Vec<_> =
        executar_todos(vec![Box::new(v) as Box<dyn Validador>], ctx, TEMPO_LIMITE)
            .into_iter()
            .filter(|r| r.id == ID)
            .collect();
    let avaliado = resultados
        .iter()
        .any(|r| r.cobertura.itens_varridos > 0 && !matches!(r.estado, EstadoValidador::Pulado(_)));
    if let Some(m) = super::releases::encerrar_area(area_de_download) {
        observacoes.push(m);
    }
    let mut avaliacao = avaliar_conferindo(
        &resultados,
        perfil,
        visibilidade,
        &cfg,
        o.fail_on,
        hoje,
        &[],
        (&raiz, None),
        &mut observacoes,
    );
    // Aqui o artefato é o assunto do comando: arquivo ilegível ou só em parte verificado (fora o que um
    // waiver aceitou) nunca deixa o resumo de segurança em "safe".
    let parcial = avaliacao.nao_verificados.iter().any(|n| n.validador == ID);
    if (parcial || !avaliado)
        && matches!(
            avaliacao.veredito,
            Veredito::Seguro | Veredito::ComRessalvas
        )
    {
        avaliacao.veredito = Veredito::NaoVerificado;
    }
    if avaliacao.veredito == Veredito::NaoVerificado {
        avaliacao.sem_verificar_o_assunto();
        if o.fail_on != Some(LimiteFalha::Nunca) {
            avaliacao.codigo_saida = avaliacao.codigo_saida.max(2);
        }
    }
    // Nenhum artefato avaliado e nada dito sobre isso: a cobertura diz.
    let lacuna_do_comando = (!avaliado && !parcial).then(|| NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::Msg(msg::validator_whole()),
        motivo: match resultados.first().map(|r| &r.estado) {
            Some(EstadoValidador::Pulado(m)) => m.clone(),
            _ => msg::validator_nothing_scanned(),
        },
        como_resolver: msg::report_artifact_fix_provide(),
    });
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
        stacks: vec![Stack::Android],
        cobertura,
        ignorados: vec![],
        resultados,
        avaliacao,
        nota_github: crate::conectores::github::nota_sem_alvo(),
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
