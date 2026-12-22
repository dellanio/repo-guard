//! Denylist do dono compilada só em memória: literais e regex para texto, globs para e-mails.
//! Nada aqui é gravado em disco nem aparece em saída.

use crate::config::Denylist;
use crate::i18n::{Msg, msg};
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

/// Entrada da denylist que não compila. Traz só a posição (base 0), nunca o conteúdo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErroDenylist {
    /// Regex inválida ou acima do limite, em `regex`.
    Regex(usize),
    /// Literal acima do limite de tamanho, em `literals`.
    Literal(usize),
    /// Glob de e-mail acima do limite de tamanho, em `allowed_git_emails`.
    Email(usize),
}

impl ErroDenylist {
    /// Mensagem de erro de configuração: só a lista e a posição (base 1), sem o valor.
    pub fn mensagem(self) -> Msg {
        match self {
            Self::Regex(i) => msg::config_denylist_invalid_regex(i + 1),
            Self::Literal(i) => msg::config_denylist_invalid_entry(i + 1, "literals"),
            Self::Email(i) => msg::config_denylist_invalid_entry(i + 1, "allowed_git_emails"),
        }
    }
}

/// Compila a denylist. Qualquer entrada que não compile é erro (nunca é descartada em silêncio).
pub fn compilar(d: &Denylist) -> Result<DenylistCompilada, ErroDenylist> {
    let mut termos = Vec::new();
    // A posição conta a lista original, inclusive entradas em branco, para bater com o arquivo.
    for (i, literal) in d.literais.iter().enumerate() {
        if literal.trim().is_empty() {
            continue;
        }
        // O escape de um literal é sempre uma regex válida; só o limite de tamanho pode falhar.
        termos.push(
            construir(&format!("(?i){}", regex::escape(literal)))
                .map_err(|_| ErroDenylist::Literal(i))?,
        );
    }
    for (i, padrao) in d.regex.iter().enumerate() {
        termos.push(construir(padrao).map_err(|_| ErroDenylist::Regex(i))?);
    }
    let mut emails = Vec::new();
    for (i, g) in d.allowed_git_emails.iter().enumerate() {
        let corpo = g
            .split('*')
            .map(regex::escape)
            .collect::<Vec<_>>()
            .join(".*");
        emails
            .push(construir(&format!("(?is-u)^(?:{corpo})$")).map_err(|_| ErroDenylist::Email(i))?);
    }
    Ok(DenylistCompilada { termos, emails })
}

/// A linha como a lista a vê: sem o `\r` do fim.
pub(crate) fn sem_cr(linha: &[u8]) -> &[u8] {
    linha.strip_suffix(b"\r").unwrap_or(linha)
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
