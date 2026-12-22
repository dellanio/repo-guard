//! `Cargo.lock`, `composer.lock` e os `requirements*.txt` do pip.

use super::pacote::{
    Pacote, Via, decodificar, e_commit, esquema, host_de, inseguro, json, nome_seguro,
};
use crate::i18n::{Msg, msg};
use serde::Deserialize;
use std::collections::BTreeMap;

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
    let lock: LockCargo = toml::from_str(texto).map_err(|_| invalido())?;
    Ok(lock
        .package
        .iter()
        .map(|p| {
            let (via, host, inseguro) = origem_cargo(p.source.as_deref());
            let hash = p.checksum.is_some()
                || p.source.as_deref().is_some_and(|s| {
                    lock.metadata
                        .get(&format!("checksum {} {} ({s})", p.name, p.version))
                        .is_some_and(|v| v != "<none>")
                });
            Pacote {
                nome: nome_seguro(&p.name),
                via,
                host,
                inseguro,
                hash,
                script: None,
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
}

/// As casas de Git de onde o Composer baixa o código e o zip de um commit.
const CASAS_GIT: &[&str] = &[
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "gitlab.com",
    "bitbucket.org",
];

fn pacote_composer(p: &PacoteComposer) -> Option<Pacote> {
    if p.dist.is_none() && p.source.is_none() && p.r#type.as_deref() == Some("metapackage") {
        return None;
    }
    let url = |r: &Option<Referencia>| r.as_ref().and_then(|r| r.url.clone());
    let (dist, source) = (url(&p.dist), url(&p.source));
    let tipo =
        |r: &Option<Referencia>, t: &str| r.as_ref().and_then(|r| r.r#type.as_deref()) == Some(t);
    let commit = [&p.dist, &p.source]
        .iter()
        .filter_map(|r| r.as_ref()?.reference.as_deref())
        .any(e_commit);
    let shasum = p
        .dist
        .as_ref()
        .and_then(|d| d.shasum.as_deref())
        .is_some_and(|s| !s.is_empty());

    let notificacao_oficial = p.notificacao.as_deref().is_some_and(|n| {
        esquema(n).as_deref() == Some("https") && host_de(n).as_deref() == Some("packagist.org")
    });
    let casa = |u: &String| host_de(u).is_some_and(|h| CASAS_GIT.contains(&h.as_str()));

    let (via, host) = if tipo(&p.dist, "path") || tipo(&p.source, "path") {
        (Via::Local, None)
    } else if notificacao_oficial {
        (Via::Registro, Some("packagist.org".to_string()))
    } else if p.notificacao.is_none()
        && tipo(&p.source, "git")
        && source.as_ref().is_some_and(casa)
        && dist.as_ref().is_none_or(casa)
    {
        let fixo = p
            .source
            .as_ref()
            .and_then(|s| s.reference.as_deref())
            .is_some_and(e_commit);
        (Via::Git { fixo }, source.as_deref().and_then(host_de))
    } else {
        let onde = dist
            .as_deref()
            .or(source.as_deref())
            .or(p.notificacao.as_deref());
        (Via::Url, onde.and_then(host_de))
    };
    Some(Pacote {
        nome: nome_seguro(&p.name),
        via,
        host,
        inseguro: via != Via::Local
            && [&dist, &source]
                .iter()
                .any(|u| u.as_deref().is_some_and(inseguro)),
        hash: shasum || commit,
        script: None,
    })
}

pub fn ler_composer(b: &[u8]) -> Result<Vec<Pacote>, Msg> {
    let lock: LockComposer = json(b)?;
    Ok(lock
        .packages
        .iter()
        .chain(&lock.packages_dev)
        .filter_map(pacote_composer)
        .collect())
}

// ---- pip -------------------------------------------------------------------------------------

/// As linhas lógicas, sem comentários: `\` junta com a seguinte (não em comentário, como o pip).
fn linhas_logicas(b: &[u8]) -> Vec<String> {
    let bytes = decodificar(b);
    let texto = String::from_utf8_lossy(&bytes);
    let mut logicas = Vec::new();
    let mut acumulada = String::new();
    for linha in texto.lines() {
        if linha.trim_start().starts_with('#') && acumulada.is_empty() {
            continue;
        }
        match linha.strip_suffix('\\') {
            Some(resto) => {
                acumulada.push_str(resto);
                acumulada.push(' ');
            }
            None => {
                acumulada.push_str(linha);
                logicas.push(std::mem::take(&mut acumulada));
            }
        }
    }
    logicas.push(acumulada);
    logicas
}

/// Os pedaços da linha até o comentário, sem as aspas em volta.
fn pedacos(linha: &str) -> Vec<&str> {
    linha
        .split_whitespace()
        .take_while(|p| !p.starts_with('#'))
        .map(|p| p.trim_matches(['"', '\'']))
        .filter(|p| !p.is_empty())
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Opcao {
    Indice,
    Confiavel,
    Editavel,
    Inclusao,
    Outra,
}

/// A opção do pip num pedaço que começa com `-`, e o valor colado nele (`--x=v`, `-iv`). O pip aceita a
/// opção longa abreviada.
fn opcao(p: &str) -> (Opcao, Option<&str>) {
    if let Some(longa) = p.strip_prefix("--") {
        let (nome, valor) = match longa.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (longa, None),
        };
        const LONGAS: &[(&str, Opcao)] = &[
            ("index-url", Opcao::Indice),
            ("extra-index-url", Opcao::Indice),
            ("find-links", Opcao::Indice),
            ("trusted-host", Opcao::Confiavel),
            ("editable", Opcao::Editavel),
            ("requirement", Opcao::Inclusao),
            ("constraint", Opcao::Inclusao),
        ];
        let o = LONGAS
            .iter()
            .find(|(l, _)| nome.len() >= 4 && l.starts_with(nome))
            .map_or(Opcao::Outra, |(_, o)| *o);
        return (o, valor);
    }
    let o = match p.get(..2) {
        Some("-i" | "-f") => Opcao::Indice,
        Some("-e") => Opcao::Editavel,
        Some("-r" | "-c") => Opcao::Inclusao,
        _ => Opcao::Outra,
    };
    let colado = p
        .get(2..)
        .map(|v| v.trim_start_matches('='))
        .filter(|v| !v.is_empty());
    (o, colado)
}

/// Uma linha que aponta o pip para um lugar: índice, links ou host em que confiar.
fn fonte(host: Option<String>, inseguro: bool) -> Pacote {
    Pacote {
        nome: "?".to_string(),
        via: if host.is_some() {
            Via::Registro
        } else {
            Via::Url
        },
        host,
        inseguro,
        hash: true,
        script: None,
    }
}

/// `true` se o pedaço é um caminho no disco, não um nome de pacote.
fn caminho_local(p: &str) -> bool {
    p.starts_with('.')
        || p.starts_with('/')
        || p.starts_with("file:")
        || p.contains(['/', '\\'])
        || [".whl", ".tar.gz", ".zip"].iter().any(|s| p.ends_with(s))
}

/// O nome no começo de `nome[extra]==1.0`.
fn nome_do_requisito(p: &str) -> &str {
    let fim = p
        .find(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)))
        .unwrap_or(p.len());
    &p[..fim]
}

/// Uma dependência por URL: repositório (`git+…`) ou arquivo.
fn direta(nome: &str, url: &str, com_hash: bool) -> Pacote {
    let egg = url
        .split_once("#egg=")
        .map(|(_, e)| e.split('&').next().unwrap_or(e));
    let nome = if nome.is_empty() {
        egg.unwrap_or("")
    } else {
        nome
    };
    let esquema = esquema(url).unwrap_or_default();
    let host = host_de(url);
    let via = if url.starts_with("file:") || esquema.ends_with("+file") || !url.contains("://") {
        Via::Local
    } else if ["git", "hg+", "svn", "bzr"]
        .iter()
        .any(|v| esquema.starts_with(v))
    {
        // A revisão vem depois do `@` do caminho (o da autoridade é o usuário).
        let sem_fragmento = url.split('#').next().unwrap_or(url);
        let caminho = sem_fragmento
            .split_once("://")
            .and_then(|(_, r)| r.split_once('/'))
            .map_or("", |(_, c)| c);
        let fixo = caminho.rsplit_once('@').is_some_and(|(_, r)| e_commit(r));
        Via::Git { fixo }
    } else {
        Via::Url
    };
    let digesto = url.split_once('#').is_some_and(|(_, f)| {
        ["sha256=", "sha384=", "sha512="]
            .iter()
            .any(|a| f.split('&').any(|x| x.starts_with(a)))
    });
    Pacote {
        nome: nome_seguro(nome),
        via,
        host,
        inseguro: via != Via::Local && inseguro(url),
        hash: com_hash || digesto,
        script: None,
    }
}

fn e_url(p: &str) -> bool {
    p.contains("://") || p.starts_with("file:")
}

fn linha_de_requisito(linha: &str, saida: &mut Vec<Pacote>) {
    let pedacos = pedacos(linha);
    let com_hash = pedacos.iter().any(|p| p.starts_with("--hash"));
    let mut requisito: Vec<&str> = Vec::new();
    let mut editavel: Option<&str> = None;
    let mut i = 0;
    while i < pedacos.len() {
        let p = pedacos[i];
        i += 1;
        if !p.starts_with('-') {
            requisito.push(p);
            continue;
        }
        let (o, colado) = opcao(p);
        if o == Opcao::Outra {
            continue;
        }
        let Some(valor) = colado.or_else(|| {
            let v = pedacos.get(i).copied();
            i += 1;
            v
        }) else {
            continue;
        };
        match o {
            Opcao::Indice if e_url(valor) && !valor.starts_with("file:") => {
                saida.push(fonte(host_de(valor), inseguro(valor)));
            }
            // Uma variável no lugar da URL inteira: não dá para saber para onde aponta.
            Opcao::Indice if valor.starts_with('$') => saida.push(fonte(None, false)),
            Opcao::Confiavel => saida.push(fonte(host_de(&format!("https://{valor}")), true)),
            Opcao::Editavel => editavel = Some(valor),
            _ => {}
        }
    }
    if let Some(alvo) = editavel {
        saida.push(direta("", alvo, com_hash));
        return;
    }
    // O marcador de ambiente vem depois de um `;` separado (ou colado à versão).
    let fim = requisito
        .iter()
        .position(|p| p.starts_with(';'))
        .unwrap_or(requisito.len());
    let requisito = &requisito[..fim];
    let Some(primeiro) = requisito.first() else {
        return;
    };
    if e_url(primeiro) {
        saida.push(direta("", primeiro, com_hash));
        return;
    }
    let junto = requisito.concat();
    let junto = junto.split(';').next().unwrap_or(&junto);
    if let Some((nome, url)) = junto.split_once('@')
        && e_url(url)
    {
        saida.push(direta(nome_do_requisito(nome), url, com_hash));
    } else if let Some((_, versao)) = junto.split_once("==") {
        if !versao.contains('*') {
            saida.push(Pacote {
                nome: nome_seguro(nome_do_requisito(junto)),
                via: Via::Registro,
                host: None,
                inseguro: false,
                hash: com_hash,
                script: None,
            });
        }
    } else if caminho_local(primeiro) && requisito.len() == 1 {
        saida.push(direta("", primeiro, com_hash));
    }
}

/// Os pacotes fixados com `==`, as dependências por URL e os lugares para onde o arquivo aponta o pip. O
/// que não está fixado fica de fora (o `dependencies` já o acusa); os `-r`/`-c` são lidos como arquivos
/// próprios.
pub fn ler_requirements(b: &[u8]) -> Result<Vec<Pacote>, Msg> {
    let mut saida = Vec::new();
    for linha in linhas_logicas(b) {
        linha_de_requisito(&linha, &mut saida);
    }
    Ok(saida)
}

/// Os alvos dos `-r` e `-c`, como escritos.
pub fn inclusoes(b: &[u8]) -> Vec<String> {
    let mut saida = Vec::new();
    for linha in linhas_logicas(b) {
        let pedacos = pedacos(&linha);
        for (i, p) in pedacos.iter().enumerate() {
            if !p.starts_with('-') {
                continue;
            }
            if let (Opcao::Inclusao, colado) = opcao(p)
                && let Some(v) = colado.or_else(|| pedacos.get(i + 1).copied())
            {
                saida.push(v.to_string());
            }
        }
    }
    saida
}
