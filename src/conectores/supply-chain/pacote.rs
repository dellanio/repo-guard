//! O que os leitores de lockfile devolvem, e o que todos usam: o host de uma URL, os hosts oficiais, a
//! decodificação do arquivo e o nome do pacote que pode ir ao relatório.
//!
//! Nada daqui devolve a URL: só o host, que nunca traz usuário, senha, porta nem caminho.

use crate::i18n::{Msg, msg};
use crate::texto_utf16::para_utf8;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ecossistema {
    Npm,
    Cargo,
    Composer,
    PyPi,
    Maven,
}

/// De onde o pacote vem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Registro,
    /// `fixo`: aponta para um commit, não para um ramo ou uma tag.
    Git {
        fixo: bool,
    },
    /// URL solta (e toda origem que não deu para ler, com `host` vazio).
    Url,
    Local,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pacote {
    pub nome: String,
    pub via: Via,
    pub host: Option<String>,
    pub inseguro: bool,
    pub hash: bool,
    /// Roda script na instalação; `None`: o lockfile não informa.
    pub script: Option<bool>,
}

/// Tamanho máximo do nome de um pacote no npm; os outros ecossistemas ficam bem abaixo.
const MAX_NOME: usize = 214;

/// O nome como vai ao relatório: o que não tem cara de nome de pacote vira `?`, para que o lockfile não
/// escreva o que quiser na evidência.
pub fn nome_seguro(nome: &str) -> String {
    let ok = !nome.is_empty()
        && nome.len() <= MAX_NOME
        && nome
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-@/".contains(&c));
    if ok {
        nome.to_string()
    } else {
        "?".to_string()
    }
}

/// O esquema da URL, em minúsculas.
pub fn esquema(url: &str) -> Option<String> {
    let (e, _) = url.split_once("://")?;
    let ok = !e.is_empty()
        && e.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+.-".contains(&c));
    ok.then(|| e.to_ascii_lowercase())
}

/// `true` se a URL baixa sem criptografia: `http`, `ftp`, `git` ou `svn`, sozinhos ou como transporte
/// (`git+http`, `registry+http`).
pub fn inseguro(url: &str) -> bool {
    esquema(url).is_some_and(|e| {
        matches!(e.as_str(), "git" | "git+git" | "svn" | "svn+svn")
            || e.ends_with("http")
            || e.ends_with("ftp")
    })
}

/// O host da URL, em minúsculas, sem usuário, senha, porta, ponto final nem caminho. Aceita também a
/// forma `usuario@host:caminho` do Git. `None` se não há um host que dê para ler.
///
/// A autoridade acaba no primeiro `/`, `\`, `?` ou `#`, e o usuário no último `@` dela: é o que impede
/// `https://outro\@registry.npmjs.org` de passar pelo registro oficial.
pub fn host_de(url: &str) -> Option<String> {
    let (autoridade, com_porta) = match url.split_once("://") {
        Some((_, resto)) => {
            esquema(url)?;
            let fim = resto.find(['/', '\\', '?', '#']).unwrap_or(resto.len());
            (&resto[..fim], true)
        }
        None => {
            let (antes, _) = url.split_once(':')?;
            if !antes.contains('@') || antes.contains(['/', '\\']) {
                return None;
            }
            (antes, false)
        }
    };
    let h = autoridade.rsplit('@').next().unwrap_or(autoridade);
    let h = if h.starts_with('[') {
        let fim = h.find(']')?;
        let porta = &h[fim + 1..];
        let ipv6 = &h[1..fim];
        if !porta_valida(porta)
            || ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
        {
            return None;
        }
        return Some(h[..=fim].to_ascii_lowercase());
    } else if com_porta {
        let i = h.find(':').unwrap_or(h.len());
        if !porta_valida(&h[i..]) {
            return None;
        }
        &h[..i]
    } else {
        h
    };
    let h = h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-');
    ok.then_some(h)
}

/// Vazio ou `:` seguido só de dígitos.
fn porta_valida(p: &str) -> bool {
    p.is_empty()
        || p.strip_prefix(':')
            .is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))
}

/// `true` se o host é um dos oficiais do ecossistema. Comparação por igualdade, nunca por sufixo.
pub fn oficial(e: Ecossistema, host: &str) -> bool {
    let oficiais: &[&str] = match e {
        Ecossistema::Npm => &["registry.npmjs.org", "registry.yarnpkg.com"],
        // O índice no GitHub depende do caminho: o `ler_cargo` o troca por este host.
        Ecossistema::Cargo => &["index.crates.io"],
        Ecossistema::Composer => &["packagist.org"],
        Ecossistema::PyPi => &["pypi.org", "files.pythonhosted.org"],
        Ecossistema::Maven => &[
            "repo.maven.apache.org",
            "repo1.maven.org",
            "maven.google.com",
            "dl.google.com",
            "plugins.gradle.org",
        ],
    };
    oficiais.contains(&host)
}

/// `true` para um id de commit inteiro (SHA-1 ou SHA-256).
pub fn e_commit(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Os bytes como texto UTF-8: tira o BOM e converte UTF-16 com BOM (o `pip freeze >` do PowerShell).
pub fn decodificar(b: &[u8]) -> Cow<'_, [u8]> {
    match para_utf8(b) {
        Some(t) => Cow::Owned(t),
        None => Cow::Borrowed(b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b)),
    }
}

/// Lê um lockfile JSON decodificado. Um campo conhecido repetido é erro, não é o último que vence.
pub(super) fn json<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, Msg> {
    serde_json::from_slice(&decodificar(b)).map_err(|_| msg::supply_chain_invalid_lockfile())
}

/// Um mapa lido como lista de pares: todas as ocorrências de uma chave repetida são lidas, para que a
/// segunda não esconda a primeira.
pub(super) struct Pares<T>(pub Vec<(String, T)>);

impl<T> Default for Pares<T> {
    fn default() -> Self {
        Pares(Vec::new())
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Pares<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Pares<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
                let mut v = Vec::new();
                while let Some(par) = m.next_entry()? {
                    v.push(par);
                }
                Ok(Pares(v))
            }
        }
        d.deserialize_map(V(PhantomData))
    }
}
