//! Conector `dependencies` (§4.4 do desenho): CVEs nas dependências travadas, com o OSV-Scanner offline
//! sobre uma base local do OSV. A regra do lockfile fica em `ecossistemas`; a execução e a leitura da
//! ferramenta, a pré-checagem e a idade da base ficam em `osv`.
pub mod ecossistemas;
pub mod osv;

use crate::conectores::declarativo::ORCAMENTO;
use crate::ferramentas::{self, base_osv};
use crate::i18n::{Msg, msg};
use crate::validador::{Contexto, SaidaValidador, Validador};
use std::time::Instant;

pub struct Dependencias;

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
