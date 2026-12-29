//! Conector `dependencies` (§4.4 do desenho): CVEs nas dependências travadas, com o OSV-Scanner offline
//! sobre uma base local do OSV. A regra do lockfile fica em `ecossistemas`; a execução e a leitura da
//! ferramenta, a pré-checagem e a idade da base ficam em `osv`.
pub mod ecossistemas;
pub mod osv;

use crate::conectores::declarativo::ORCAMENTO;
use crate::escopo::Escopo;
use crate::ferramentas::checagem::pronta;
use crate::ferramentas::{self, base_osv};
use crate::i18n::{Msg, msg};
use crate::validador::{Contexto, SaidaValidador, Validador};
use std::time::Instant;

pub struct Dependencias;

/// O plano da varredura sobre a árvore de trabalho do escopo.
pub(crate) fn plano_do_escopo(escopo: &Escopo) -> ecossistemas::Plano {
    let arquivos: Vec<String> = escopo
        .rastreados
        .iter()
        .chain(&escopo.nao_rastreados)
        .cloned()
        .collect();
    ecossistemas::planejar(&arquivos, &|r| escopo.ler(r))
}

/// Os ecossistemas com lockfile no escopo e sem base OSV baixada. Sem uma pasta de base válida, nenhum:
/// o próprio validador diz o erro.
pub(crate) fn bases_ausentes(escopo: &Escopo) -> Vec<&'static str> {
    let Ok(base) = base_osv::pasta_base_osv() else {
        return Vec::new();
    };
    osv::separar_por_base(&plano_do_escopo(escopo), &base).1
}

impl Validador for Dependencias {
    fn id(&self) -> &'static str {
        "dependencies"
    }

    fn ferramenta(&self) -> &'static str {
        osv::FERRAMENTA
    }

    fn versao(&self) -> Option<String> {
        osv::osv_scanner().map(|f| f.versao.to_string())
    }

    fn aplica(&self, ctx: &Contexto) -> bool {
        let arquivos: Vec<String> = ctx
            .escopo
            .rastreados
            .iter()
            .chain(&ctx.escopo.nao_rastreados)
            .cloned()
            .collect();
        ecossistemas::tem_arquivo_de_dependencia(&arquivos)
    }

    fn motivo_nao_aplica(&self) -> Msg {
        msg::dependencies_no_dependency_files()
    }

    fn como_resolver_falha(&self, motivo: &Msg) -> Msg {
        let da_base = [
            msg::dependencies_database_missing_all("").chave(),
            msg::dependencies_database_too_old(0, "").chave(),
        ];
        if da_base.contains(&motivo.chave()) {
            msg::dependencies_fix_update_db()
        } else {
            msg::validator_fix_cause()
        }
    }

    fn conferir_requisitos(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        pronta(osv::osv_scanner(), osv::ferramenta_ausente)?;
        let base = base_osv::pasta_base_osv()?;
        let plano = plano_do_escopo(&ctx.escopo);
        let conf = osv::conferir_base(&plano, &base, ctx.perfil, base_osv::agora_utc())?;
        let mut saida = SaidaValidador {
            nao_verificados: plano.nao_verificados,
            ..Default::default()
        };
        saida.nao_verificados.extend(conf.nao_verificados);
        // Como na varredura: sem lockfile com base, o conector não verifica nada.
        saida.cobertura.itens_varridos = conf.levar.len() as u64;
        Ok(saida)
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let bin = osv::osv_scanner()
            .and_then(ferramentas::localizar)
            .ok_or_else(osv::ferramenta_ausente)?;
        let base = base_osv::pasta_base_osv()?;
        osv::varrer_ate(
            &ctx.escopo,
            Some(&bin),
            &base,
            ctx.perfil,
            base_osv::agora_utc(),
            Instant::now() + ORCAMENTO,
        )
    }
}
