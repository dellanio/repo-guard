//! Conector `licenses` (§4.4 do desenho), sem ferramenta externa. Esta parte: a licença do projeto,
//! reconhecida por comparação com os textos SPDX embutidos (`spdx`), com `licenses.missing-license`
//! (nenhum arquivo de licença na raiz) e `licenses.non-spdx` (arquivo de licença que não é um texto
//! SPDX). As demais regras do catálogo entram nas próximas tarefas.
pub mod spdx;

pub use spdx::{
    LicencaProjeto, arquivos_de_licenca, licenca_do_projeto, pontuacoes, reconhecer,
    reconhecer_todos, textos_embutidos,
};

use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, Local, NaoVerificado, Texto};
use crate::validador::{Contexto, SaidaValidador, Validador};

const ID: &str = "licenses";

pub struct Licenses;

fn critica(regra: &str, grupo: Grupo, arquivo: Option<&str>, ev: Msg) -> Critica {
    Critica {
        regra: format!("licenses.{regra}"),
        nivel_origem: None,
        local: Local {
            grupo,
            arquivo: arquivo.map(str::to_string),
            linha: None,
            commit: None,
        },
        evidencia: Evidencia::msg(ev),
        ferramenta: "repo-guard".to_string(),
    }
}

impl Validador for Licenses {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let l = licenca_do_projeto(&ctx.escopo);
        let mut saida = SaidaValidador::default();
        if l.lidos.is_empty() && l.ilegiveis.is_empty() {
            saida.criticas.push(critica(
                "missing-license",
                Grupo::Rastreado,
                None,
                msg::licenses_no_license_file(),
            ));
        }
        for arq in &l.nao_reconhecidos {
            let grupo = if ctx.escopo.rastreados.contains(arq) {
                Grupo::Rastreado
            } else {
                Grupo::NaoRastreado
            };
            saida.criticas.push(critica(
                "non-spdx",
                grupo,
                Some(arq),
                msg::licenses_text_not_recognized(),
            ));
        }
        for arq in &l.ilegiveis {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::literal(arq),
                motivo: msg::licenses_license_file_unreadable(),
                como_resolver: msg::licenses_fix_license_file_unreadable(),
            });
        }
        saida.cobertura = Cobertura {
            itens_varridos: l.lidos.len() as u64,
            fora: Vec::new(),
        };
        Ok(saida)
    }
}
