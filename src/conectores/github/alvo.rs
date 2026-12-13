//! O repositório do GitHub a validar: `OWNER/REPO`, nada além disso (nem URL, nem adivinhação pelo
//! `origin`, §4.5).

use crate::i18n::{Msg, msg};
use std::fmt;

/// `OWNER/REPO` já conferido: só caracteres que o GitHub aceita, então o alvo entra no caminho da API sem
/// escape e nunca muda de host ou de rota.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alvo {
    dono: String,
    repo: String,
}

fn dono_valido(s: &str) -> bool {
    (1..=39).contains(&s.len())
        && !s.starts_with('-')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn repo_valido(s: &str) -> bool {
    (1..=100).contains(&s.len())
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl Alvo {
    /// Lê `OWNER/REPO`; qualquer outra forma é recusada com a mensagem para a pessoa.
    pub fn ler(s: &str) -> Result<Alvo, Msg> {
        let invalido = || msg::github_invalid_target(s);
        let (dono, repo) = s.split_once('/').ok_or_else(invalido)?;
        if !dono_valido(dono) || !repo_valido(repo) {
            return Err(invalido());
        }
        Ok(Alvo {
            dono: dono.to_string(),
            repo: repo.to_string(),
        })
    }

    pub fn dono(&self) -> &str {
        &self.dono
    }

    pub fn repo(&self) -> &str {
        &self.repo
    }
}

impl fmt::Display for Alvo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.dono, self.repo)
    }
}
