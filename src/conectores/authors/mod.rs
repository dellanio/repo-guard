//! Validador `authors` (§4.4): e-mails de autor, committer e tagger fora de `allowed_git_emails`.
//!
//! Roda só em repositório público (`public_only` no `conector.yml`). Nenhum e-mail sai daqui: a
//! evidência é sempre mascarada.

use crate::denylist::compilar;
use crate::escopo::EstadoHistorico;
use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, Local, NaoVerificado, Texto};
use crate::validador::{Contexto, SaidaValidador, Validador};
use std::collections::HashSet;

const ID: &str = "authors";
const REGRA: &str = "authors.personal-email";

pub struct Autores;

/// E-mails que nunca identificam uma pessoa: `noreply`/`no-reply` e o domínio de noreply do GitHub.
fn eh_noreply(email_minusculo: &str) -> bool {
    let (local, dominio) = email_minusculo
        .rsplit_once('@')
        .unwrap_or((email_minusculo, ""));
    local == "noreply" || local == "no-reply" || dominio == "users.noreply.github.com"
}

impl Validador for Autores {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let denylist = match &ctx.denylist {
            Some(d) => Some(compilar(d).map_err(|i| msg::config_denylist_invalid_regex(i + 1))?),
            None => None,
        };
        let h = match &ctx.escopo.historico {
            EstadoHistorico::Completo(h) => h,
            EstadoHistorico::Raso => return Err(msg::history_shallow()),
            EstadoHistorico::SemGit => return Err(msg::history_no_git()),
        };
        let commits = h.commits()?;
        let tags = h.tags_anotadas()?;

        let mut saida = SaidaValidador::default();
        let mut vistos: HashSet<String> = HashSet::new();
        let mut checar = |email: &str, origem: &str| {
            let email = email.trim().to_lowercase();
            if email.is_empty() || eh_noreply(&email) {
                return;
            }
            if denylist.as_ref().is_some_and(|d| d.email_permitido(&email)) {
                return;
            }
            if !vistos.insert(email) {
                return;
            }
            saida.criticas.push(Critica {
                regra: REGRA.to_string(),
                nivel_origem: None,
                local: Local {
                    grupo: Grupo::Historico,
                    arquivo: None,
                    linha: None,
                    commit: Some(origem.to_string()),
                },
                evidencia: Evidencia::mascarada("email"),
                ferramenta: "repo-guard".to_string(),
            });
        };
        for c in &commits {
            checar(&c.autor_email, &c.id);
            checar(&c.committer_email, &c.id);
        }
        for t in &tags {
            if let Some(e) = &t.tagger_email {
                checar(e, &t.nome);
            }
        }

        if denylist.as_ref().is_none_or(|d| !d.tem_emails_permitidos()) {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::literal("allowed_git_emails"),
                motivo: msg::authors_allowed_emails_missing(),
                como_resolver: msg::authors_fix_allowed_emails(),
            });
        }
        saida.cobertura = Cobertura {
            itens_varridos: (commits.len() + tags.len()) as u64,
            fora: Vec::new(),
        };
        Ok(saida)
    }
}
