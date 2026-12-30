//! Validador `authors` (§4.4): e-mails de autor, committer e tagger fora de `allowed_git_emails`.
//!
//! Roda só em repositório público (`public_only` no `conector.yml`). Nenhum e-mail sai daqui: a
//! evidência é sempre mascarada.

use crate::conectores::dados_pessoais::detectores::{dominio_ignorado, email_de_servico};
use crate::denylist::DenylistCompilada;
use crate::denylist::compilar;
use crate::escopo::EstadoHistorico;
use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, Local, NaoVerificado, Texto};
use crate::validador::{Contexto, SaidaValidador, Validador};
use crate::validador::{lacunas_de_historico, requisitos_com};
use std::collections::HashSet;

const ID: &str = "authors";
const REGRA: &str = "authors.personal-email";

pub struct Autores;

/// E-mails que nunca identificam uma pessoa: `noreply`/`no-reply`, o noreply do GitHub e os domínios de
/// exemplo, teste ou reservados que `personal-data` também ignora.
fn eh_noreply(email_minusculo: &str) -> bool {
    let (local, dominio) = email_minusculo
        .rsplit_once('@')
        .unwrap_or((email_minusculo, ""));
    local == "noreply"
        || local == "no-reply"
        || dominio_ignorado(dominio)
        || email_de_servico(email_minusculo)
}

/// Sem a lista dos e-mails permitidos, um autor fora dela não é reconhecido.
fn faltam_os_emails_permitidos(denylist: Option<&DenylistCompilada>) -> Option<NaoVerificado> {
    denylist
        .is_none_or(|d| !d.tem_emails_permitidos())
        .then(|| NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::literal("allowed_git_emails"),
            motivo: msg::authors_allowed_emails_missing(),
            como_resolver: msg::authors_fix_allowed_emails(),
        })
}

impl Validador for Autores {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn conferir_requisitos(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let denylist = match &ctx.denylist {
            Some(d) => Some(compilar(d).map_err(|e| e.mensagem())?),
            None => None,
        };
        // Sem o histórico, nada é conferido.
        let sem_historico = lacunas_de_historico(ID, &ctx.escopo, false);
        if !sem_historico.is_empty() {
            return Ok(SaidaValidador {
                nao_verificados: sem_historico,
                ..Default::default()
            });
        }
        let lacunas = faltam_os_emails_permitidos(denylist.as_ref());
        Ok(requisitos_com(lacunas.into_iter().collect()))
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let denylist = match &ctx.denylist {
            Some(d) => Some(compilar(d).map_err(|e| e.mensagem())?),
            None => None,
        };
        let sem_historico = |motivo, como_resolver| {
            let mut saida = SaidaValidador::default();
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::Msg(msg::scope_history()),
                motivo,
                como_resolver,
            });
            Ok(saida)
        };
        let h = match &ctx.escopo.historico {
            EstadoHistorico::Completo(h) => h,
            EstadoHistorico::Raso => {
                return sem_historico(msg::history_shallow(), msg::history_fix_shallow());
            }
            EstadoHistorico::SemGit => {
                return sem_historico(msg::history_no_git(), msg::history_fix_no_git());
            }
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
                ajuste: Default::default(),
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

        saida
            .nao_verificados
            .extend(faltam_os_emails_permitidos(denylist.as_ref()));
        let fora = h.fora().to_vec();
        if !fora.is_empty() {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::Msg(msg::personal_data_unread_items(fora.len() as u64)),
                motivo: msg::coverage_unreadable(),
                como_resolver: msg::personal_data_fix_unread_items(),
            });
        }
        saida.cobertura = Cobertura {
            itens_varridos: (commits.len() + tags.len()) as u64,
            fora,
        };
        Ok(saida)
    }
}
