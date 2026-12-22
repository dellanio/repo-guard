//! `Cargo.lock`, `composer.lock` e os `requirements*.txt` do pip.

use super::pacote::{
    Lido, Pacote, Repositorio, Via, decodificar, e_commit, esquema, hexadecimal, host_de, inseguro,
    json, nome_seguro, repositorio_da_url,
};
pub use super::pip::{inclusoes, ler_requirements};
use crate::i18n::{Msg, msg};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};

// ---- Cargo -----------------------------------------------------------------------------------

#[derive(Deserialize)]
struct LockCargo {
    #[serde(default)]
    package: Vec<CrateLock>,
    /// Onde o formato antigo guarda os checksums.
    #[serde(default)]
    metadata: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct CrateLock {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
}

/// Um lockfile do Cargo maior que isto não é lido: o leitor de TOML gasta muitas vezes o tamanho.
pub(super) const LIMITE_CARGO: u64 = 8 << 20;

/// Os cabeçalhos que o Cargo grava.
const CABECALHOS: &[&str] = &["[[package]]", "[metadata]", "[root]", "[[patch.unused]]"];

/// O resto de uma cadeia `"…"` numa linha.
fn depois_da_cadeia(s: &str) -> Option<&str> {
    let c = s.strip_prefix('"')?;
    let mut escapado = false;
    for (i, x) in c.char_indices() {
        if x == '"' && !escapado {
            return Some(&c[i + 1..]);
        }
        escapado = x == '\\' && !escapado;
    }
    None
}

/// `"a", "b"` (vírgula final permitida).
fn cadeias(mut s: &str) -> bool {
    loop {
        s = s.trim_start();
        if s.is_empty() {
            return true;
        }
        let Some(resto) = depois_da_cadeia(s) else {
            return false;
        };
        let resto = resto.trim_start();
        if resto.is_empty() {
            return true;
        }
        let Some(resto) = resto.strip_prefix(',') else {
            return false;
        };
        s = resto;
    }
}

/// `true` se toda linha tem a forma que o Cargo grava. É a conferência barata antes do leitor de TOML, que
/// com chaves pontilhadas e tabelas aninhadas gasta gigabytes.
fn forma_do_cargo(texto: &str) -> bool {
    texto.lines().all(|linha| {
        let l = linha.trim();
        if l.is_empty() || l.starts_with('#') || l == "]" || CABECALHOS.contains(&l) {
            return true;
        }
        if l.starts_with('"') && cadeias(l) {
            return true;
        }
        let chave_e_valor = if l.starts_with('"') {
            depois_da_cadeia(l).and_then(|r| r.trim_start().strip_prefix('='))
        } else {
            l.split_once('=').and_then(|(c, v)| {
                let c = c.trim_end();
                let simples = !c.is_empty()
                    && c.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                simples.then_some(v)
            })
        };
        chave_e_valor.is_some_and(|v| {
            let v = v.trim();
            v == "["
                || !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())
                || v.starts_with('"') && depois_da_cadeia(v) == Some("")
                || v.strip_prefix('[')
                    .and_then(|v| v.strip_suffix(']'))
                    .is_some_and(cadeias)
        })
    })
}

/// `true` para o índice do crates.io: o do GitHub vale pelo host **e** pelo caminho.
fn indice_oficial(url: &str) -> bool {
    let u = url.trim_end_matches('/');
    let u = u.strip_suffix(".git").unwrap_or(u);
    matches!(
        u,
        "registry+https://github.com/rust-lang/crates.io-index"
            | "registry+https://index.crates.io"
            | "sparse+https://index.crates.io"
    )
}

/// A origem pelo campo `source`: sem ele, é do próprio projeto.
fn origem_cargo(source: Option<&str>) -> (Via, Option<String>, bool) {
    let Some(s) = source else {
        return (Via::Local, None, false);
    };
    if indice_oficial(s) {
        return (Via::Registro, Some("index.crates.io".to_string()), false);
    }
    let Some((tipo, url)) = s.split_once('+') else {
        return (Via::Url, None, false);
    };
    if url.starts_with("file:") {
        return (Via::Local, None, false);
    }
    let host = host_de(url);
    let via = match tipo {
        "git" => Via::Git {
            fixo: url.split_once('#').is_some_and(|(_, r)| e_commit(r)),
        },
        "registry" | "sparse" if host.is_some() => Via::Registro,
        _ => Via::Url,
    };
    (via, host, inseguro(url))
}

pub fn ler_cargo(b: &[u8]) -> Result<Vec<Pacote>, Msg> {
    let invalido = msg::supply_chain_invalid_lockfile;
    let bytes = decodificar(b);
    let texto = std::str::from_utf8(&bytes).map_err(|_| invalido())?;
    if !forma_do_cargo(texto) {
        return Err(invalido());
    }
    let lock: LockCargo = toml::from_str(texto).map_err(|_| invalido())?;
    Ok(lock
        .package
        .iter()
        .map(|p| {
            let (via, host, inseguro) = origem_cargo(p.source.as_deref());
            let hash = p.checksum.as_deref().is_some_and(|c| hexadecimal(c, 64))
                || p.source.as_deref().is_some_and(|s| {
                    lock.metadata
                        .get(&format!("checksum {} {} ({s})", p.name, p.version))
                        .is_some_and(|v| hexadecimal(v, 64))
                });
            Pacote {
                nome: nome_seguro(&p.name),
                via,
                host,
                inseguro,
                hash,
                script: None,
                alheio: false,
            }
        })
        .collect())
}

// ---- Composer --------------------------------------------------------------------------------

#[derive(Deserialize)]
struct LockComposer {
    packages: Vec<PacoteComposer>,
    #[serde(default, rename = "packages-dev")]
    packages_dev: Vec<PacoteComposer>,
}

#[derive(Deserialize)]
struct PacoteComposer {
    name: String,
    r#type: Option<String>,
    dist: Option<Referencia>,
    source: Option<Referencia>,
    #[serde(rename = "notification-url")]
    notificacao: Option<String>,
}

#[derive(Deserialize)]
struct Referencia {
    r#type: Option<String>,
    url: Option<String>,
    shasum: Option<String>,
    reference: Option<String>,
    mirrors: Option<Vec<Espelho>>,
}

#[derive(Deserialize)]
struct Espelho {
    url: Option<String>,
}

/// De onde o Packagist manda baixar o código.
const CASAS_DO_PACKAGIST: &[&str] = &[
    "api.github.com",
    "codeload.github.com",
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
];

fn casa(u: &str) -> bool {
    host_de(u).is_some_and(|h| CASAS_DO_PACKAGIST.contains(&h.as_str()))
}

/// Um endereço a mais (espelho, `source`) que aponta para outro lugar.
fn endereco(nome: &str, url: &str) -> Pacote {
    let host = host_de(url);
    Pacote {
        nome: nome_seguro(nome),
        via: if host.is_some() {
            Via::Registro
        } else {
            Via::Url
        },
        host,
        inseguro: inseguro(url),
        hash: true,
        script: None,
        alheio: false,
    }
}

/// `declarados`: os repositórios que o `composer.json` ao lado pede; `None`: não há como conferir.
fn pacote_composer(
    p: &PacoteComposer,
    declarados: Option<&HashSet<Repositorio>>,
    saida: &mut Vec<Pacote>,
) {
    if p.dist.is_none() && p.source.is_none() && p.r#type.as_deref() == Some("metapackage") {
        return;
    }
    fn url(r: &Option<Referencia>) -> Option<&str> {
        r.as_ref().and_then(|r| r.url.as_deref())
    }
    let (dist, source) = (url(&p.dist), url(&p.source));
    let tipo =
        |r: &Option<Referencia>, t: &str| r.as_ref().and_then(|r| r.r#type.as_deref()) == Some(t);
    let referencia = [&p.dist, &p.source]
        .iter()
        .filter_map(|r| r.as_ref()?.reference.as_deref())
        .any(e_commit);
    let shasum = p
        .dist
        .as_ref()
        .and_then(|d| d.shasum.as_deref())
        .is_some_and(|s| hexadecimal(s, 40));

    let notificacao_oficial = p.notificacao.as_deref().is_some_and(|n| {
        esquema(n).as_deref() == Some("https") && host_de(n).as_deref() == Some("packagist.org")
    });
    // O `dist` é o que se instala; o `source` só decide quando não há `dist`.
    let principal = dist.or(source);
    let de_pasta = |r: &Option<Referencia>| {
        tipo(r, "path") && url(r).is_some_and(|u| !u.contains("://") && host_de(u).is_none())
    };
    let local = if p.dist.is_some() {
        de_pasta(&p.dist)
    } else {
        de_pasta(&p.source)
    };

    let oficial = notificacao_oficial && principal.is_some_and(casa);
    let (via, host) = if local {
        (Via::Local, None)
    } else if oficial {
        (Via::Registro, Some("packagist.org".to_string()))
    } else if p.notificacao.is_none()
        && tipo(&p.source, "git")
        && source.is_some_and(casa)
        && dist.is_none_or(casa)
        && declarados.is_none_or(|d| {
            source
                .and_then(repositorio_da_url)
                .is_some_and(|r| d.contains(&r))
        })
    {
        let fixo = p
            .source
            .as_ref()
            .and_then(|s| s.reference.as_deref())
            .is_some_and(e_commit);
        (Via::Git { fixo }, source.and_then(host_de))
    } else {
        let onde = principal.or(p.notificacao.as_deref());
        (Via::Url, onde.and_then(host_de))
    };
    saida.push(Pacote {
        nome: nome_seguro(&p.name),
        via,
        host: host.clone(),
        inseguro: via != Via::Local && principal.is_some_and(inseguro),
        hash: shasum || referencia,
        script: None,
        alheio: false,
    });

    // O `source` (com `--prefer-source`) e os espelhos também instalam.
    let principal_host = principal.and_then(host_de);
    if let Some(s) = source
        && Some(s) != principal
        && !(via == Via::Local && !s.contains("://"))
        && (inseguro(s) || (!casa(s) && (oficial || host_de(s) != principal_host)))
    {
        saida.push(endereco(&p.name, s));
    }
    let espelhos = [&p.dist, &p.source]
        .into_iter()
        .filter_map(|r| r.as_ref()?.mirrors.as_ref())
        .flatten()
        .filter_map(|e| e.url.as_deref());
    for e in espelhos {
        let outro = if notificacao_oficial {
            !casa(e)
        } else {
            host_de(e) != principal_host
        };
        if !e.starts_with("file:") && (inseguro(e) || outro) {
            saida.push(endereco(&p.name, e));
        }
    }
}

pub fn ler_composer(b: &[u8]) -> Result<Vec<Pacote>, Msg> {
    ler_composer_com(b, None)?.inteiro()
}

pub(super) fn ler_composer_com(
    b: &[u8],
    declarados: Option<&HashSet<Repositorio>>,
) -> Result<Lido, Msg> {
    let lock: LockComposer = json(b)?;
    let mut lido = Lido::default();
    for p in lock.packages.iter().chain(&lock.packages_dev) {
        pacote_composer(p, declarados, &mut lido.pacotes);
    }
    Ok(lido)
}

#[derive(Deserialize)]
struct Manifesto {
    #[serde(default)]
    repositories: serde_json::Value,
}

/// Os repositórios Git que o `composer.json` declara. Vazio se ele não dá para ler.
pub(super) fn repositorios_do_composer(b: &[u8]) -> HashSet<Repositorio> {
    let Ok(m) = json::<Manifesto>(b) else {
        return HashSet::new();
    };
    let itens: Vec<&serde_json::Value> = match &m.repositories {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Object(o) => o.values().collect(),
        _ => Vec::new(),
    };
    itens
        .iter()
        .flat_map(|r| {
            [
                r.pointer("/url"),
                r.pointer("/package/source/url"),
                r.pointer("/package/dist/url"),
            ]
        })
        .filter_map(|u| repositorio_da_url(u?.as_str()?))
        .collect()
}
