//! Denylist do dono compilada só em memória: literais e regex para texto, globs para e-mails.
//! Nada aqui é gravado em disco nem aparece em saída.

use crate::config::Denylist;
use regex::bytes::{Regex, RegexBuilder};
use std::ops::Range;

/// Limite de tamanho do programa compilado de cada regex da denylist.
const LIMITE_REGEX: usize = 1 << 20;

pub struct DenylistCompilada {
    termos: Vec<Regex>,
    emails: Vec<Regex>,
}

fn construir(padrao: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(padrao).size_limit(LIMITE_REGEX).build()
}

/// Compila a denylist. `Err(i)` traz o índice (base 0) da primeira regex inválida em `d.regex`.
pub fn compilar(d: &Denylist) -> Result<DenylistCompilada, usize> {
    let mut termos = Vec::new();
    for literal in d.literais.iter().filter(|l| !l.trim().is_empty()) {
        // O escape de um literal é sempre uma regex válida; só o limite de tamanho poderia falhar.
        if let Ok(r) = construir(&format!("(?i){}", regex::escape(literal))) {
            termos.push(r);
        }
    }
    for (i, padrao) in d.regex.iter().enumerate() {
        termos.push(construir(padrao).map_err(|_| i)?);
    }
    let emails = d
        .allowed_git_emails
        .iter()
        .filter_map(|g| {
            let corpo = g
                .split('*')
                .map(regex::escape)
                .collect::<Vec<_>>()
                .join(".*");
            construir(&format!("(?is-u)^(?:{corpo})$")).ok()
        })
        .collect();
    Ok(DenylistCompilada { termos, emails })
}

impl DenylistCompilada {
    /// Intervalos de todos os literais e regexes em `texto`, ordenados e sem repetição.
    pub fn termos(&self, texto: &[u8]) -> Vec<Range<usize>> {
        let mut v: Vec<Range<usize>> = self
            .termos
            .iter()
            .flat_map(|r| r.find_iter(texto).map(|m| m.range()))
            .collect();
        v.sort_by_key(|r| (r.start, r.end));
        v.dedup();
        v
    }

    pub fn tem_termos(&self) -> bool {
        !self.termos.is_empty()
    }

    /// O e-mail inteiro casa com algum glob de `allowed_git_emails` (só `*` é especial), sem diferenciar caixa.
    pub fn email_permitido(&self, email: &str) -> bool {
        self.emails.iter().any(|r| r.is_match(email.as_bytes()))
    }

    pub fn tem_emails_permitidos(&self) -> bool {
        !self.emails.is_empty()
    }
}
