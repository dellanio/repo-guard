//! GET na REST API do GitHub sobre um `ClienteHttp`: classificação do status, JSON, paginação pelo
//! cabeçalho `Link` (com teto e só dentro de `api.github.com`) e contagem por `rel="last"`.

use super::http::{BASE_API, ClienteHttp, ErroHttp, Token};
use serde_json::Value;

/// Teto de páginas lidas numa lista.
pub const MAX_PAGINAS: usize = 10;

/// Teto, em caracteres, do texto do GitHub guardado em [`Lido::detalhe`].
pub const MAX_DETALHE: usize = 200;

/// Uma resposta que a API deu e que quem chama interpreta (2xx, e 400/403/404/409/410/422 sem limite de
/// taxa).
#[derive(Clone, Debug)]
pub struct Lido {
    /// O caminho pedido, sem a consulta (`/repos/o/r/rulesets`): nomeia o endpoint nos motivos.
    pub caminho: String,
    pub status: u16,
    /// O corpo em JSON; `Null` quando vazio (204).
    pub json: Value,
    /// O campo `message` do corpo, ou vazio.
    pub mensagem: String,
    /// `message` e `errors` do corpo numa linha só, sem o token e com no máximo [`MAX_DETALHE`]
    /// caracteres: o que o GitHub disse, para o motivo de um `not_verified`.
    pub detalhe: String,
    pub link: Option<String>,
    /// `X-OAuth-Scopes`, quando veio (token clássico ou OAuth).
    pub escopos: Option<String>,
}

impl Lido {
    pub fn sucesso(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// O que impede ler uma resposta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Falha {
    Rede(ErroHttp),
    /// 401: token inválido ou vencido.
    TokenRecusado,
    /// 429, ou 403 com `x-ratelimit-remaining: 0`.
    Limite,
    /// 3xx: o repositório foi movido (o cliente não segue redirecionamento).
    Movido(u16),
    /// 400 que cita a versão da API.
    VersaoRecusada,
    /// 5xx ou outro status sem leitura própria.
    Status(u16),
    /// 2xx com corpo que não é JSON.
    JsonInvalido,
}

/// Uma lista paginada, ou a primeira resposta que não foi 2xx.
#[derive(Clone, Debug)]
pub enum Lista {
    Itens { itens: Vec<Value>, truncada: bool },
    Recusada(Lido),
}

/// Uma contagem, ou a resposta que não foi 2xx.
#[derive(Clone, Debug)]
pub enum Contagem {
    Total(u64),
    /// A paginação por cursor chegou ao teto: há pelo menos isso.
    PeloMenos(u64),
    Recusada(Lido),
}

impl PartialEq for Contagem {
    fn eq(&self, outro: &Self) -> bool {
        match (self, outro) {
            (Contagem::Total(a), Contagem::Total(b)) => a == b,
            (Contagem::PeloMenos(a), Contagem::PeloMenos(b)) => a == b,
            (Contagem::Recusada(a), Contagem::Recusada(b)) => a.status == b.status,
            _ => false,
        }
    }
}

pub struct Api<'a> {
    cliente: &'a dyn ClienteHttp,
    token: Option<&'a Token>,
}

impl<'a> Api<'a> {
    pub fn new(cliente: &'a dyn ClienteHttp, token: Option<&'a Token>) -> Self {
        Self { cliente, token }
    }

    pub fn tem_token(&self) -> bool {
        self.token.is_some()
    }

    pub fn get(&self, caminho: &str) -> Result<Lido, Falha> {
        let r = self.cliente.get(caminho, self.token).map_err(Falha::Rede)?;
        let json: Option<Value> = if r.corpo.trim().is_empty() {
            Some(Value::Null)
        } else {
            serde_json::from_str(&r.corpo).ok()
        };
        let mensagem = json
            .as_ref()
            .and_then(|j| j.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        match r.status {
            401 => return Err(Falha::TokenRecusado),
            429 => return Err(Falha::Limite),
            403 if r.limite_esgotado || mensagem.to_lowercase().contains("rate limit") => {
                return Err(Falha::Limite);
            }
            300..=399 => return Err(Falha::Movido(r.status)),
            400 if mensagem.to_lowercase().contains("version") => {
                return Err(Falha::VersaoRecusada);
            }
            200..=299 | 400 | 403 | 404 | 409 | 410 | 422 => {}
            s => return Err(Falha::Status(s)),
        }
        let json = match json {
            Some(j) => j,
            None if (200..300).contains(&r.status) => return Err(Falha::JsonInvalido),
            None => Value::Null,
        };
        let detalhe = detalhe_do_corpo(&json, self.token);
        Ok(Lido {
            caminho: caminho.split('?').next().unwrap_or(caminho).to_string(),
            status: r.status,
            json,
            mensagem,
            detalhe,
            link: r.link,
            escopos: r.escopos,
        })
    }

    /// Junta as páginas de uma lista (o próprio array, ou o array em `chave`), seguindo `rel="next"` até
    /// `MAX_PAGINAS`. Um `next` fora de `api.github.com` não é seguido e marca a lista como truncada.
    pub fn paginar(&self, caminho: &str, chave: Option<&str>) -> Result<Lista, Falha> {
        let mut itens = Vec::new();
        let mut proximo = Some(caminho.to_string());
        let mut paginas = 0;
        while let Some(c) = proximo.take() {
            if paginas == MAX_PAGINAS {
                return Ok(Lista::Itens {
                    itens,
                    truncada: true,
                });
            }
            let l = self.get(&c)?;
            if !l.sucesso() {
                return Ok(Lista::Recusada(l));
            }
            paginas += 1;
            let lista = match chave {
                Some(k) => l.json.get(k),
                None => Some(&l.json),
            };
            match lista.and_then(Value::as_array) {
                Some(a) => itens.extend(a.iter().cloned()),
                None => return Err(Falha::JsonInvalido),
            }
            if let Some(url) = link_rel(l.link.as_deref(), "next") {
                match caminho_da_api(&url) {
                    Some(p) => proximo = Some(p),
                    None => {
                        return Ok(Lista::Itens {
                            itens,
                            truncada: true,
                        });
                    }
                }
            }
        }
        Ok(Lista::Itens {
            itens,
            truncada: false,
        })
    }

    /// Conta os itens de uma lista pedida com `per_page=1`: a página de `rel="last"`; sem ela e com
    /// `rel="next"` (paginação por cursor, como em `/issues`), a lista inteira com `per_page=100` até
    /// [`MAX_PAGINAS`] (no teto, [`Contagem::PeloMenos`]); sem nenhum dos dois, o tamanho da única página.
    pub fn contar(&self, caminho: &str) -> Result<Contagem, Falha> {
        let l = self.get(caminho)?;
        if !l.sucesso() {
            return Ok(Contagem::Recusada(l));
        }
        if let Some(n) = link_rel(l.link.as_deref(), "last").and_then(|u| pagina_da_url(&u)) {
            return Ok(Contagem::Total(n));
        }
        let Some(a) = l.json.as_array() else {
            return Err(Falha::JsonInvalido);
        };
        if link_rel(l.link.as_deref(), "next").is_none() {
            return Ok(Contagem::Total(a.len() as u64));
        }
        match self.paginar(&por_pagina_cheia(caminho), None)? {
            Lista::Itens {
                itens,
                truncada: false,
            } => Ok(Contagem::Total(itens.len() as u64)),
            Lista::Itens { itens, .. } => Ok(Contagem::PeloMenos(itens.len() as u64)),
            Lista::Recusada(l) => Ok(Contagem::Recusada(l)),
        }
    }
}

/// O mesmo caminho com `per_page=100` no lugar do `per_page` que tiver (ou acrescentado).
fn por_pagina_cheia(caminho: &str) -> String {
    let (base, consulta) = caminho.split_once('?').unwrap_or((caminho, ""));
    let mut partes: Vec<&str> = consulta
        .split('&')
        .filter(|p| !p.is_empty() && !p.starts_with("per_page="))
        .collect();
    partes.push("per_page=100");
    format!("{base}?{}", partes.join("&"))
}

/// `message` e `errors` (texto, ou lista de textos ou de objetos com `message`) numa linha, sem o token,
/// cortado em [`MAX_DETALHE`] caracteres.
fn detalhe_do_corpo(json: &Value, token: Option<&Token>) -> String {
    let mut partes: Vec<String> = Vec::new();
    if let Some(m) = json.get("message").and_then(Value::as_str) {
        partes.push(m.to_string());
    }
    let um = |e: &Value| match e {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => o
            .get("message")
            .and_then(Value::as_str)
            .or_else(|| o.get("code").and_then(Value::as_str))
            .map(str::to_string),
        _ => None,
    };
    match json.get("errors") {
        Some(Value::Array(a)) => partes.extend(a.iter().filter_map(um)),
        Some(e) => partes.extend(um(e)),
        None => {}
    }
    let mut texto = partes.join("; ");
    if let Some(t) = token {
        texto = texto.replace(t.valor(), "[REDACTED]");
    }
    let uma_linha = texto
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if uma_linha.chars().count() > MAX_DETALHE {
        let mut corte: String = uma_linha.chars().take(MAX_DETALHE - 1).collect();
        corte.push('…');
        corte
    } else {
        uma_linha
    }
}

/// A URL de `rel="<rel>"` num cabeçalho `Link`.
fn link_rel(link: Option<&str>, rel: &str) -> Option<String> {
    let alvo = format!("rel=\"{rel}\"");
    link?.split(',').find_map(|parte| {
        let (url, params) = parte.split_once(';')?;
        params.split(';').any(|p| p.trim() == alvo).then(|| {
            url.trim()
                .trim_start_matches('<')
                .trim_end_matches('>')
                .to_string()
        })
    })
}

/// O caminho de uma URL de `api.github.com`; `None` para outro host.
fn caminho_da_api(url: &str) -> Option<String> {
    url.strip_prefix(BASE_API)
        .filter(|p| p.starts_with('/'))
        .map(str::to_string)
}

fn pagina_da_url(url: &str) -> Option<u64> {
    let (_, consulta) = url.split_once('?')?;
    consulta
        .split('&')
        .find_map(|p| p.strip_prefix("page="))
        .and_then(|n| n.parse().ok())
}
