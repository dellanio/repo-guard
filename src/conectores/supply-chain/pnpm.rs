//! `pnpm-lock.yaml`, versões 5, 6 e 9.

use super::pacote::{
    Ecossistema, Lido, Pacote, Repositorio, Via, caminho_do_pacote, decodificar, e_commit, host_de,
    inseguro, integridade_sri, nome_seguro, oficial, repositorio_da_spec, repositorio_da_url,
};
use super::yaml_pnpm::{No, documentos};
use crate::i18n::{Msg, msg};
use std::collections::HashSet;

/// Seções de topo que o pnpm grava.
const SECOES: &[&str] = &[
    "lockfileVersion",
    "settings",
    "catalogs",
    "overrides",
    "patchedDependencies",
    "packageExtensionsChecksum",
    "pnpmfileChecksum",
    "ignoredOptionalDependencies",
    "importers",
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "specifiers",
    "dependenciesMeta",
    "publishDirectory",
    "neverBuiltDependencies",
    "onlyBuiltDependencies",
    "time",
    "packages",
    "snapshots",
];
const GRUPOS: &[&str] = &[
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "configDependencies",
    "packageManagerDependencies",
];
/// Campos de `resolution` que se sabe o que querem dizer.
const CAMPOS_DA_RESOLUCAO: &[&str] = &[
    "integrity",
    "tarball",
    "type",
    "repo",
    "commit",
    "directory",
    "gitHosted",
    "registry",
    "path",
];

pub fn ler_pnpm(b: &[u8]) -> Result<Vec<Pacote>, Msg> {
    ler(b)?.inteiro()
}

pub(super) fn ler(b: &[u8]) -> Result<Lido, Msg> {
    let invalido = msg::supply_chain_invalid_lockfile;
    let bytes = decodificar(b);
    let texto = std::str::from_utf8(&bytes).map_err(|_| invalido())?;
    let docs = documentos(texto).map_err(|_| invalido())?;
    if docs.is_empty() {
        return Err(msg::supply_chain_unsupported_version());
    }
    let mut lido = Lido::default();
    // Dois documentos só na forma do pnpm 11: o primeiro é o do próprio gerenciador.
    if docs.len() > 2 || (docs.len() == 2 && !e_do_gerenciador(&docs[0])) {
        lido.duvida(invalido());
    }
    for doc in &docs {
        ler_documento(doc, &mut lido)?;
    }
    Ok(lido)
}

fn e_do_gerenciador(doc: &No) -> bool {
    let importadores = doc.chave("importers").map_or(&[][..], No::pares);
    importadores.iter().all(|(_, i)| {
        i.pares()
            .iter()
            .all(|(g, _)| g == "configDependencies" || g == "packageManagerDependencies")
    })
}

/// Os `dependencies` e afins de um importador (ou do topo, num projeto só).
fn dependencias<'a, 'b>(importador: &'b No<'a>) -> impl Iterator<Item = (&'b str, &'b No<'a>)> {
    GRUPOS
        .iter()
        .filter_map(|g| importador.chave(g))
        .flat_map(|g| g.pares().iter().map(|(n, v)| (n.as_ref(), v)))
}

fn importadores<'a, 'b>(doc: &'b No<'a>) -> impl Iterator<Item = &'b No<'a>> {
    std::iter::once(doc).chain(
        doc.chave("importers")
            .map_or(&[][..], No::pares)
            .iter()
            .map(|(_, v)| v),
    )
}

/// Os repositórios Git que o projeto pede: importadores, catálogos e substituições.
fn declarados(doc: &No) -> HashSet<Repositorio> {
    let mut v = HashSet::new();
    let mut declarar = |spec: Option<&str>| v.extend(spec.and_then(repositorio_da_spec));
    for i in importadores(doc) {
        for (_, d) in dependencias(i) {
            declarar(d.chave("specifier").and_then(No::texto));
        }
        // Na versão 5 as especificações ficam à parte.
        for (_, s) in i.chave("specifiers").map_or(&[][..], No::pares) {
            declarar(s.texto());
        }
    }
    for (_, catalogo) in doc.chave("catalogs").map_or(&[][..], No::pares) {
        for (_, d) in catalogo.pares() {
            declarar(d.chave("specifier").and_then(No::texto));
        }
    }
    for (_, s) in doc.chave("overrides").map_or(&[][..], No::pares) {
        declarar(s.texto());
    }
    v
}

/// O nome por trás de um apelido: `outro@1.0.0` (6: `/outro@1.0.0`; 5: `/outro/1.0.0`). Uma versão
/// comum começa por um número.
fn alvo_do_apelido(versao: &str) -> Option<&str> {
    let v = versao.split('(').next().unwrap_or(versao);
    if let Some(c) = v.strip_prefix('/') {
        return match c.rsplit_once('@') {
            Some((n, _)) if !n.is_empty() && !n.ends_with('/') => Some(n),
            _ => c.rsplit_once('/').map(|(n, _)| n),
        };
    }
    if v.starts_with(|c: char| c.is_ascii_digit()) || v.contains(':') {
        return None;
    }
    v.rfind('@').filter(|&i| i > 0).map(|i| &v[..i])
}

/// Um importador que pede uma versão de `a` e recebe o pacote `b`.
fn apelidos_escondidos(doc: &No, lido: &mut Lido) {
    let substituidos: Vec<&str> = doc
        .chave("overrides")
        .map_or(&[][..], No::pares)
        .iter()
        .map(|(n, _)| n.as_ref())
        .collect();
    for i in importadores(doc) {
        for (nome, d) in dependencias(i) {
            let (spec, versao) = match d {
                No::Texto(v) => (
                    i.chave("specifiers")
                        .and_then(|s| s.chave(nome))
                        .and_then(No::texto),
                    Some(v.as_ref()),
                ),
                _ => (
                    d.chave("specifier").and_then(No::texto),
                    d.chave("version").and_then(No::texto),
                ),
            };
            let (Some(spec), Some(versao)) = (spec, versao) else {
                continue;
            };
            // Só uma faixa de versões: `npm:`, `catalog:`, URL e afins pedem outra coisa de propósito.
            if spec.contains([':', '/']) {
                continue;
            }
            if let Some(alvo) = alvo_do_apelido(versao)
                && alvo != nome
                && !substituidos.iter().any(|s| s.contains(nome))
            {
                lido.pacotes.push(Pacote {
                    nome: nome_seguro(alvo),
                    via: Via::Registro,
                    host: Some("registry.npmjs.org".to_string()),
                    inseguro: false,
                    hash: true,
                    script: Some(false),
                    alheio: true,
                });
            }
        }
    }
}

/// O nome pela chave: `/a/1.0.0` (5), `/a@1.0.0(peer)` (6), `a@1.0.0` (9).
fn nome_da_chave(chave: &str, v5: bool) -> &str {
    let c = chave.strip_prefix('/').unwrap_or(chave);
    if v5 {
        return c.rsplit_once('/').map_or(c, |(n, _)| n);
    }
    let c = c.split('(').next().unwrap_or(c);
    let arroba = c
        .char_indices()
        .skip(1)
        .find(|(_, x)| *x == '@')
        .map_or(c.len(), |(i, _)| i);
    &c[..arroba]
}

/// `true` se a URL é o pacote compactado de um commit numa casa de Git.
fn tarball_de_commit(url: &str) -> bool {
    let Some(resto) = url.strip_prefix("https://") else {
        return false;
    };
    let fim = |p: &str| p.trim_end_matches(".tar.gz").to_string();
    match resto.split_once('/') {
        Some(("codeload.github.com", c)) => {
            c.split_once("/tar.gz/").is_some_and(|(_, r)| e_commit(r))
        }
        Some(("gitlab.com", c)) => {
            c.split_once("/-/archive/")
                .and_then(|(_, r)| r.split('/').next())
                .is_some_and(e_commit)
                || c.split_once("/repository/archive.tar.gz?ref=")
                    .is_some_and(|(_, r)| e_commit(r))
        }
        Some(("bitbucket.org", c)) => c
            .split_once("/get/")
            .is_some_and(|(_, r)| e_commit(&fim(r))),
        _ => false,
    }
}

/// Local só quando é o endereço da própria resolução.
fn endereco_local(u: &str) -> bool {
    ["file:", "link:", "./", "../"]
        .iter()
        .any(|p| u.starts_with(p))
}

fn pacote(chave: &str, e: &No, versao: u32, git: &HashSet<Repositorio>, lido: &mut Lido) {
    let r = e.chave("resolution");
    if r.is_some_and(|r| !matches!(r, No::Mapa(_)))
        || r.map_or(&[][..], No::pares)
            .iter()
            .any(|(c, _)| !CAMPOS_DA_RESOLUCAO.contains(&c.as_ref()))
    {
        lido.duvida(msg::supply_chain_invalid_lockfile());
    }
    let campo = |nome: &str| r.and_then(|r| r.chave(nome)).and_then(No::texto);
    let nome_pela_chave = nome_da_chave(chave, versao == 5);
    let nome = e
        .chave("name")
        .and_then(No::texto)
        .unwrap_or(nome_pela_chave);
    let tarball = campo("tarball").or_else(|| campo("url"));
    // Só o registro, sem o arquivo: dá o host, não o caminho.
    let url = tarball
        .or_else(|| campo("registry"))
        .or_else(|| e.chave("registry").and_then(No::texto));
    let declarado = |u: &str| repositorio_da_url(u).is_some_and(|r| git.contains(&r));
    let git_fixo = |u: &str, fixo: bool| {
        let via = if declarado(u) {
            Via::Git { fixo }
        } else {
            Via::Url
        };
        (via, host_de(u), Some(u.to_string()))
    };
    let mut alheio = false;
    let (via, host, url_lida) = match (campo("type"), url) {
        (Some("directory"), _) => (Via::Local, None, None),
        (Some("git"), _) => match campo("repo") {
            Some(repo) if endereco_local(repo) || repo.starts_with('/') => (Via::Local, None, None),
            Some(repo) => git_fixo(repo, campo("commit").is_some_and(e_commit)),
            None => (Via::Url, None, None),
        },
        (_, Some(u)) if endereco_local(u) => (Via::Local, None, None),
        (_, Some(u)) if tarball_de_commit(u) => git_fixo(u, true),
        (_, Some(u)) => {
            let host = host_de(u);
            let via = if host.is_some() {
                Via::Registro
            } else {
                Via::Url
            };
            alheio = tarball.is_some()
                && host
                    .as_deref()
                    .is_some_and(|h| oficial(Ecossistema::Npm, h))
                && !(nome == nome_pela_chave && caminho_do_pacote(u, nome));
            (via, host, Some(u.to_string()))
        }
        (None, None) => (Via::Registro, None, None),
        // Outro tipo de resolução sem URL: não dá para saber de onde vem.
        (Some(_), None) => (Via::Url, None, None),
    };
    lido.pacotes.push(Pacote {
        nome: nome_seguro(nome),
        via,
        host,
        inseguro: url_lida.as_deref().is_some_and(inseguro),
        hash: campo("integrity").is_some_and(integridade_sri),
        script: (versao < 9).then(|| e.chave("requiresBuild").and_then(No::texto) == Some("true")),
        alheio,
    });
}

fn ler_documento(doc: &No, lido: &mut Lido) -> Result<(), Msg> {
    let invalido = msg::supply_chain_invalid_lockfile;
    let versao = doc
        .chave("lockfileVersion")
        .and_then(No::texto)
        .and_then(|v| match v.split('.').next() {
            Some("5") => Some(5),
            Some("6") => Some(6),
            Some("9") => Some(9),
            _ => None,
        })
        .ok_or_else(msg::supply_chain_unsupported_version)?;
    if doc
        .pares()
        .iter()
        .any(|(c, v)| !SECOES.contains(&c.as_ref()) && !matches!(v, No::Texto(_)))
    {
        lido.duvida(invalido());
    }
    let pacotes = match doc.chave("packages") {
        None => &[][..],
        Some(p @ No::Mapa(_)) => p.pares(),
        Some(_) => return Err(invalido()),
    };
    let git = declarados(doc);
    for (chave, e) in pacotes {
        pacote(chave, e, versao, &git, lido);
    }
    apelidos_escondidos(doc, lido);

    let chaves: HashSet<&str> = pacotes.iter().map(|(c, _)| c.as_ref()).collect();
    for (chave, e) in doc.chave("snapshots").map_or(&[][..], No::pares) {
        let sem_pares = chave.split('(').next().unwrap_or(chave);
        if e.chave("resolution").is_some()
            || !(chaves.contains(chave.as_ref()) || chaves.contains(sem_pares))
        {
            lido.duvida(invalido());
        }
    }
    Ok(())
}
