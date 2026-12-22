//! `pnpm-lock.yaml`, versões 5, 6 e 9.

use super::pacote::{
    Ecossistema, Lido, Pacote, Prazo, Repositorio, Via, arquivo_de_rede, caminho_do_pacote,
    decodificar, e_commit, host_de, inseguro, integridade_sri, nome_de_pacote, nome_seguro,
    oficial, repositorio_da_spec, repositorio_da_url, versao_simples,
};
use super::yaml_pnpm::{No, documentos};
use crate::i18n::{Msg, msg};
use std::collections::{HashMap, HashSet};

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
    ler(b, &|| false)?.inteiro()
}

pub(super) fn ler(b: &[u8], prazo: Prazo) -> Result<Lido, Msg> {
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
        ler_documento(doc, &mut lido, prazo)?;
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

/// O que a `version` de um importador diz que foi instalado.
enum Resolvido<'a> {
    Local,
    /// Do registro; `Some`: com outro nome que o da dependência.
    Registro(Option<&'a str>),
    /// Um pacote que o nome da dependência não diz: o endereço.
    Endereco(&'a str),
    /// Um repositório escrito sem esquema (`github.com/u/r/<commit>`, 5 e 6).
    Repositorio(Repositorio),
}

fn e_local(s: &str) -> bool {
    ["link:", "file:", "workspace:", "portal:"]
        .iter()
        .any(|p| s.starts_with(p))
}

/// `1.0.0`, `1.0.0(par)`, `1.0.0_par` (5), `outro@1.0.0`, `/outro@1.0.0` (6), `/outro/1.0.0` (5),
/// `nome@https://…`, `link:…`, `file:…`.
fn resolvido(versao: &str) -> Option<Resolvido<'_>> {
    if e_local(versao) {
        return Some(Resolvido::Local);
    }
    let v = versao.split('(').next().unwrap_or(versao);
    let e_versao = |x: &str| versao_simples(x.split('_').next().unwrap_or(x));
    if e_versao(v) {
        return Some(Resolvido::Registro(None));
    }
    if let Some(c) = v.strip_prefix('/') {
        let (nome, numero) = match c.rsplit_once('@') {
            Some((n, x)) if !n.is_empty() && !n.ends_with('/') && e_versao(x) => (n, x),
            _ => c.rsplit_once('/')?,
        };
        return (nome_de_pacote(nome) && e_versao(numero))
            .then_some(Resolvido::Registro(Some(nome)));
    }
    if (v.starts_with("http") || v.starts_with("git")) && v.contains("://") {
        return Some(Resolvido::Endereco(v));
    }
    for casa in ["github.com/", "gitlab.com/", "bitbucket.org/"] {
        if let Some(c) = v.strip_prefix(casa) {
            let mut partes = c.split('/');
            let (dono, repo) = (partes.next()?, partes.next()?);
            let url = format!("https://{casa}{dono}/{repo}");
            return repositorio_da_url(&url).map(Resolvido::Repositorio);
        }
    }
    let arroba = v.char_indices().skip(1).find(|(_, x)| *x == '@')?.0;
    let (nome, depois) = (&v[..arroba], &v[arroba + 1..]);
    if e_local(depois) {
        return Some(Resolvido::Local);
    }
    if depois.contains("://") {
        return Some(Resolvido::Endereco(depois));
    }
    (nome_de_pacote(nome) && e_versao(depois)).then_some(Resolvido::Registro(Some(nome)))
}

/// O repositório de uma `version` Git. O pnpm grava também `git+https://git@host:dono/repo`.
fn repositorio_instalado(u: &str) -> Option<Repositorio> {
    repositorio_da_url(u).or_else(|| {
        let (esquema, resto) = u.split_once("://")?;
        let (autoridade, caminho) = resto.split_at(resto.find('/')?);
        let (host, dono) = autoridade.rsplit_once(':')?;
        if !dono.starts_with(|c: char| c.is_ascii_alphabetic()) {
            return None;
        }
        repositorio_da_url(&format!("{esquema}://{host}/{dono}{caminho}"))
    })
}

/// Os catálogos e as substituições de um documento, prontos para consulta direta.
struct Pedidos<'a> {
    /// `(catálogo, dependência)` e a especificação.
    catalogos: HashMap<(&'a str, &'a str), &'a str>,
    /// Apelidos `npm:` das substituições: `(dependência, pacote)`.
    apelidos: HashSet<(&'a str, &'a str)>,
    /// Dependências substituídas por outra coisa que não uma faixa nem um apelido.
    substituidas: HashSet<&'a str>,
}

/// A dependência de uma chave de `overrides`: `a`, `a@1`, `pai>a`, `pai@>=1>a@<2`.
fn alvo_da_substituicao(chave: &str) -> &str {
    let ultimo = chave
        .split('>')
        .rev()
        .find(|p| p.starts_with(|c: char| c == '@' || c.is_ascii_alphabetic()))
        .unwrap_or(chave);
    let fim = ultimo
        .char_indices()
        .skip(1)
        .find(|(_, x)| *x == '@')
        .map_or(ultimo.len(), |(i, _)| i);
    &ultimo[..fim]
}

/// O pacote de um `npm:<alvo>@faixa`; `nome` se só há a faixa.
fn alvo_npm<'a>(resto: &'a str, nome: &'a str) -> &'a str {
    if !resto.starts_with(|c: char| c == '@' || c.is_ascii_alphabetic()) {
        return nome;
    }
    let fim = resto
        .char_indices()
        .skip(1)
        .find(|(_, x)| *x == '@')
        .map_or(resto.len(), |(i, _)| i);
    &resto[..fim]
}

fn pedidos<'a>(doc: &'a No) -> Pedidos<'a> {
    let mut p = Pedidos {
        catalogos: HashMap::new(),
        apelidos: HashSet::new(),
        substituidas: HashSet::new(),
    };
    for (catalogo, itens) in doc.chave("catalogs").map_or(&[][..], No::pares) {
        for (nome, d) in itens.pares() {
            if let Some(s) = d.chave("specifier").and_then(No::texto) {
                p.catalogos.insert((catalogo, nome), s);
            }
        }
    }
    for (chave, v) in doc.chave("overrides").map_or(&[][..], No::pares) {
        let nome = alvo_da_substituicao(chave);
        let Some(v) = v.texto() else {
            continue;
        };
        if let Some(r) = v.strip_prefix("npm:") {
            p.apelidos.insert((nome, alvo_npm(r, nome)));
        } else if v.contains([':', '/']) {
            p.substituidas.insert(nome);
        }
    }
    p
}

enum Conferencia<'a> {
    Certo,
    /// Veio um pacote do registro com outro nome.
    OutroPacote(&'a str),
    /// A especificação ou a versão não têm a forma esperada.
    NaoEntendido,
}

/// O que foi instalado tem de ser o que a especificação pede.
fn conferir<'a>(nome: &str, spec: &str, versao: &'a str, pedidos: &Pedidos) -> Conferencia<'a> {
    use Conferencia::{Certo, NaoEntendido, OutroPacote};
    let spec = match spec.strip_prefix("catalog:") {
        Some(c) => {
            let catalogo = if c.is_empty() { "default" } else { c };
            match pedidos.catalogos.get(&(catalogo, nome)) {
                Some(s) if !s.starts_with("catalog:") => s,
                _ => return NaoEntendido,
            }
        }
        None => spec,
    };
    let Some(r) = resolvido(versao) else {
        return NaoEntendido;
    };
    let instalado = match r {
        Resolvido::Registro(outro) => Some(outro.unwrap_or(nome)),
        _ => None,
    };
    let outro = match r {
        Resolvido::Registro(outro) => outro.filter(|o| *o != nome),
        _ => None,
    };
    let registro = |alvo: &str| {
        let e_o_alvo = instalado == Some(alvo);
        match (e_o_alvo, outro) {
            (true, _) => Certo,
            (false, _) if instalado.is_some_and(|i| pedidos.apelidos.contains(&(nome, i))) => Certo,
            (false, Some(o)) => OutroPacote(o),
            // O alias pedido não foi o instalado: veio o pacote com o próprio nome.
            (false, None) if instalado.is_some() => OutroPacote(""),
            _ => NaoEntendido,
        }
    };
    let substituida = pedidos.substituidas.contains(nome);
    let ou_local = |c: Conferencia<'a>| match r {
        Resolvido::Local => Certo,
        _ => c,
    };
    if let Some(resto) = spec.strip_prefix("npm:") {
        return ou_local(registro(alvo_npm(resto, nome)));
    }
    if let Some(resto) = spec.strip_prefix("jsr:") {
        let pacote = alvo_npm(resto, nome);
        return match pacote.strip_prefix('@').and_then(|p| p.split_once('/')) {
            Some((escopo, p)) => registro(&format!("@jsr/{escopo}__{p}")),
            None => NaoEntendido,
        };
    }
    if e_local(spec) {
        return ou_local(NaoEntendido);
    }
    if let Some(repositorio) = repositorio_da_spec(spec) {
        return match r {
            Resolvido::Endereco(u) if repositorio_instalado(u).as_ref() == Some(&repositorio) => {
                Certo
            }
            Resolvido::Repositorio(v) if v == repositorio => Certo,
            _ => NaoEntendido,
        };
    }
    if spec.contains("://") {
        let sem = |u: &str| u.split('#').next().unwrap_or(u).to_string();
        return match r {
            Resolvido::Endereco(u) if sem(u) == sem(spec) => Certo,
            _ if instalado.is_some_and(|i| caminho_do_pacote(spec, i, false)) => Certo,
            _ => NaoEntendido,
        };
    }
    if spec.contains([':', '/']) {
        return NaoEntendido;
    }
    // Faixa de versões ou etiqueta: o pacote da própria dependência.
    match r {
        Resolvido::Local => Certo,
        Resolvido::Registro(_) => registro(nome),
        _ if substituida => Certo,
        _ => NaoEntendido,
    }
}

/// O que cada importador pede contra o que recebeu.
fn conferir_importadores(doc: &No, lido: &mut Lido, prazo: Prazo) {
    let pedidos = pedidos(doc);
    let mut n = 0;
    for i in importadores(doc) {
        // Na versão 5 as especificações ficam à parte.
        let especificacoes: HashMap<&str, &str> = i
            .chave("specifiers")
            .map_or(&[][..], No::pares)
            .iter()
            .filter_map(|(n, s)| Some((n.as_ref(), s.texto()?)))
            .collect();
        for (nome, d) in dependencias(i) {
            if lido.vencido(n, prazo) {
                return;
            }
            n += 1;
            let (spec, versao) = match d {
                No::Texto(v) => (especificacoes.get(nome).copied(), Some(v.as_ref())),
                _ => (
                    d.chave("specifier").and_then(No::texto),
                    d.chave("version").and_then(No::texto),
                ),
            };
            let Some(versao) = versao else {
                lido.duvida(msg::supply_chain_invalid_lockfile());
                continue;
            };
            // Sem especificação, vale o que uma faixa pediria.
            match conferir(nome, spec.unwrap_or(""), versao, &pedidos) {
                Conferencia::Certo => {}
                Conferencia::NaoEntendido => lido.duvida(msg::supply_chain_unknown_dependency()),
                Conferencia::OutroPacote(alvo) => lido.pacotes.push(Pacote {
                    nome: nome_seguro(if alvo.is_empty() { nome } else { alvo }),
                    via: Via::Registro,
                    host: Some("registry.npmjs.org".to_string()),
                    inseguro: false,
                    hash: true,
                    script: Some(false),
                    alheio: true,
                }),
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

/// Local só quando é o endereço da própria resolução, e não sai da máquina.
fn endereco_local(u: &str) -> bool {
    (u.starts_with("file:") || u.starts_with("link:")) && !arquivo_de_rede(u)
}

/// O nome e a versão que a chave de um pacote do registro traz: `a@1.0.0` (9), `/a@1.0.0` (6) e
/// `/a/1.0.0` (5). `None`: é a chave de outra coisa (URL, Git, arquivo).
fn do_registro(chave: &str, versao: u32) -> Option<(&str, &str)> {
    let c = if versao == 9 {
        chave
    } else {
        chave.strip_prefix('/')?
    };
    let c = c.split('(').next().unwrap_or(c);
    let (nome, v) = if versao == 5 {
        let (n, v) = c.rsplit_once('/')?;
        (n, v.split('_').next().unwrap_or(v))
    } else {
        let arroba = c.char_indices().skip(1).find(|(_, x)| *x == '@')?.0;
        (&c[..arroba], &c[arroba + 1..])
    };
    (nome_de_pacote(nome) && versao_simples(v)).then_some((nome, v))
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
    let registro = do_registro(chave, versao);
    // O pnpm lê `name`, `version` e `id` da entrada: a versão monta o endereço do arquivo.
    let texto = |nome: &str| e.chave(nome).map(|v| v.texto().unwrap_or(""));
    let (name, version) = (texto("name"), texto("version"));
    let discorda = name.is_some_and(|n| !nome_de_pacote(n))
        || version.is_some_and(|v| !versao_simples(v))
        || registro.is_some_and(|(n, v)| {
            name.is_some_and(|x| x != n)
                || version.is_some_and(|x| x != v)
                || e.chave("id").is_some()
        });
    if discorda {
        lido.duvida(msg::supply_chain_invalid_lockfile());
    }
    let nome = name
        .unwrap_or_else(|| registro.map_or_else(|| nome_da_chave(chave, versao == 5), |(n, _)| n));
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
    let perdido = (Via::Url, None, None);
    let mut alheio = false;
    let (via, host, url_lida) = match (campo("type"), url) {
        (Some("directory"), _) => match campo("directory") {
            Some(d) if arquivo_de_rede(d) => perdido,
            _ => (Via::Local, None, None),
        },
        (Some("git"), _) => match campo("repo") {
            Some(repo) if arquivo_de_rede(repo) => perdido,
            Some(repo) if endereco_local(repo) || repo.starts_with(['.', '/']) => {
                (Via::Local, None, None)
            }
            Some(repo) => git_fixo(repo, campo("commit").is_some_and(e_commit)),
            None => perdido,
        },
        (_, Some(u)) if endereco_local(u) => (Via::Local, None, None),
        (_, Some(u)) if tarball_de_commit(u) => git_fixo(u, true),
        // Um arquivo relativo é pedido ao registro, num caminho que o lockfile escolhe.
        (_, Some(u)) if !u.contains("://") => (Via::Url, None, Some(u.to_string())),
        (_, Some(u)) => {
            let host = host_de(u);
            let via = if host.is_some() {
                Via::Registro
            } else {
                Via::Url
            };
            let oficial = host
                .as_deref()
                .is_some_and(|h| oficial(Ecossistema::Npm, h));
            alheio = tarball.is_some()
                && (oficial || u.contains("/-/"))
                && !(registro.is_none_or(|(n, _)| n == nome)
                    && caminho_do_pacote(u, nome, oficial));
            (via, host, Some(u.to_string()))
        }
        (None, None) if registro.is_some() => (Via::Registro, None, None),
        // Sem endereço e sem nome e versão: não dá para saber de onde vem.
        (_, None) => perdido,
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

fn ler_documento(doc: &No, lido: &mut Lido, prazo: Prazo) -> Result<(), Msg> {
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
    for (i, (chave, e)) in pacotes.iter().enumerate() {
        if lido.vencido(i, prazo) {
            break;
        }
        pacote(chave, e, versao, &git, lido);
    }
    conferir_importadores(doc, lido, prazo);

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
