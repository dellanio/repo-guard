//! Lockfiles do npm (`package-lock.json` e `npm-shrinkwrap.json`, versões 2 e 3) e do pnpm (5, 6 e 9).

use super::pacote::{
    Pacote, Pares, Via, decodificar, e_commit, host_de, inseguro, json, nome_seguro,
};
use crate::i18n::{Msg, msg};
use crate::yaml;
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize)]
struct LockNpm {
    #[serde(rename = "lockfileVersion")]
    versao: u64,
    packages: Option<Pares<EntradaNpm>>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct EntradaNpm {
    name: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
    link: bool,
    in_bundle: bool,
    has_install_script: bool,
    dependencies: Pares<serde_json::Value>,
    dev_dependencies: Pares<serde_json::Value>,
    optional_dependencies: Pares<serde_json::Value>,
    peer_dependencies: Pares<serde_json::Value>,
}

/// `true` se a especificação de uma dependência, como escrita no `package.json`, pede um repositório Git:
/// `git+…`, `git://`, `ssh://`, `git@host:…`, `github:`/`gitlab:`/`bitbucket:`/`gist:`, a página de um
/// repositório numa dessas três casas ou o atalho `usuario/repo[#ref]`.
fn spec_git(spec: &str) -> bool {
    const PREFIXOS: &[&str] = &[
        "git+",
        "git://",
        "ssh://",
        "git@",
        "github:",
        "gitlab:",
        "bitbucket:",
        "gist:",
    ];
    if PREFIXOS.iter().any(|p| spec.starts_with(p)) {
        return true;
    }
    let sem_ref = spec.split('#').next().unwrap_or(spec);
    if let Some(caminho) = [
        "https://github.com/",
        "https://gitlab.com/",
        "https://bitbucket.org/",
    ]
    .iter()
    .find_map(|p| sem_ref.strip_prefix(p))
    {
        return caminho.trim_end_matches('/').split('/').count() == 2;
    }
    !sem_ref.contains([':', ' '])
        && !sem_ref.starts_with(['.', '/', '~', '@'])
        && sem_ref.matches('/').count() == 1
}

/// A origem pela URL em `resolved`.
fn origem_npm(url: &str, declarado_git: bool) -> (Via, Option<String>) {
    if url.starts_with("file:") || url.starts_with("git+file:") {
        return (Via::Local, None);
    }
    let host = host_de(url);
    if url.starts_with("git") {
        let via = match url.split_once('#') {
            _ if !declarado_git => Via::Url,
            Some((_, r)) => Via::Git { fixo: e_commit(r) },
            None => Via::Git { fixo: false },
        };
        return (via, host);
    }
    // Sem host que dê para ler, não é "do registro": fica como origem a conferir.
    let via = if host.is_some() {
        Via::Registro
    } else {
        Via::Url
    };
    (via, host)
}

pub fn ler_npm(b: &[u8]) -> Result<Vec<Pacote>, Msg> {
    let lock: LockNpm = json(b)?;
    if !matches!(lock.versao, 2 | 3) {
        return Err(msg::supply_chain_unsupported_version());
    }
    let entradas = lock
        .packages
        .ok_or_else(msg::supply_chain_invalid_lockfile)?
        .0;

    let mut declarados_git: HashSet<&str> = HashSet::new();
    for (_, e) in &entradas {
        for grupo in [
            &e.dependencies,
            &e.dev_dependencies,
            &e.optional_dependencies,
            &e.peer_dependencies,
        ] {
            declarados_git.extend(
                grupo
                    .0
                    .iter()
                    .filter(|(_, v)| v.as_str().is_some_and(spec_git))
                    .map(|(n, _)| n.as_str()),
            );
        }
    }

    let mut saida = Vec::new();
    for (chave, e) in &entradas {
        if chave.is_empty() {
            continue;
        }
        // Fora de `node_modules/`, a chave é uma pasta do projeto (workspace).
        let pasta = chave.rsplit_once("node_modules/").map(|(_, n)| n);
        let nome = e
            .name
            .as_deref()
            .or(pasta)
            .unwrap_or_else(|| chave.rsplit('/').next().unwrap_or(chave));
        // Um pacote que veio dentro de outro não tem origem nem hash próprios.
        let empacotado = e.in_bundle && e.resolved.is_none() && e.integrity.is_none();
        let (via, host) = if pasta.is_none() || e.link || empacotado {
            (Via::Local, None)
        } else {
            match &e.resolved {
                Some(url) => origem_npm(
                    url,
                    declarados_git.contains(nome)
                        || pasta.is_some_and(|p| declarados_git.contains(p)),
                ),
                None => (Via::Registro, None),
            }
        };
        saida.push(Pacote {
            nome: nome_seguro(nome),
            via,
            host,
            inseguro: via != Via::Local && e.resolved.as_deref().is_some_and(inseguro),
            hash: e.integrity.as_deref().is_some_and(|i| !i.is_empty()),
            script: Some(e.has_install_script),
        });
    }
    Ok(saida)
}

// ---- pnpm ------------------------------------------------------------------------------------

/// Aberturas `[` e `{` numa entrada de `packages`: uma entrada real tem poucas, e o custo do leitor de
/// YAML cresce com a profundidade, que elas limitam.
const MAX_ABERTURAS_DA_ENTRADA: usize = 1_000;
/// Aberturas no lockfile inteiro (um real com 20 mil pacotes tem menos de 100 mil).
const MAX_ABERTURAS_DO_LOCK: usize = 500_000;

#[derive(Deserialize)]
struct EntradaPnpm {
    name: Option<String>,
    #[serde(rename = "requiresBuild", default)]
    requires_build: bool,
    resolution: Option<Resolucao>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Resolucao {
    integrity: Option<String>,
    tarball: Option<String>,
    url: Option<String>,
    repo: Option<String>,
    commit: Option<String>,
    r#type: Option<String>,
}

/// O tarball que uma casa de Git gera de um commit: é uma dependência Git presa a ele.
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

fn pacote_pnpm(chave: &str, e: EntradaPnpm, versao: u32) -> Pacote {
    let r = e.resolution.unwrap_or_default();
    let nome = e
        .name
        .as_deref()
        .unwrap_or_else(|| nome_da_chave(chave, versao == 5));
    let url = r.tarball.as_deref().or(r.url.as_deref());
    let local = chave.contains("@file:")
        || chave.contains("@link:")
        || chave.starts_with("file:")
        || chave.starts_with("link:")
        || url.is_some_and(|u| u.starts_with("file:") || u.starts_with("link:"));
    let (via, host, url_lida) = match (r.r#type.as_deref(), url) {
        (Some("directory"), _) => (Via::Local, None, None),
        _ if local => (Via::Local, None, None),
        (Some("git"), _) => match r.repo.as_deref() {
            Some(repo) if !repo.starts_with("file:") && !repo.starts_with(['.', '/']) => (
                Via::Git {
                    fixo: r.commit.as_deref().is_some_and(e_commit),
                },
                host_de(repo),
                Some(repo),
            ),
            Some(_) => (Via::Local, None, None),
            None => (Via::Url, None, None),
        },
        (_, Some(u)) if tarball_de_commit(u) => (Via::Git { fixo: true }, host_de(u), Some(u)),
        (_, Some(u)) => {
            let host = host_de(u);
            let via = if host.is_some() {
                Via::Registro
            } else {
                Via::Url
            };
            (via, host, Some(u))
        }
        (None, None) => (Via::Registro, None, None),
        // Outro tipo de resolução sem URL: não dá para saber de onde vem.
        (Some(_), None) => (Via::Url, None, None),
    };
    Pacote {
        nome: nome_seguro(nome),
        via,
        host,
        inseguro: url_lida.is_some_and(inseguro),
        hash: r.integrity.is_some_and(|i| !i.is_empty()),
        script: (versao < 9).then_some(e.requires_build),
    }
}

/// Lê `packages` uma entrada por vez, sem montar o documento inteiro: cada uma vai ao leitor de YAML com o
/// seu limite de aberturas, e um monorepo grande passa sem afrouxar o limite geral.
///
/// Para que nada escape, o resto do arquivo tem de ter a forma que o pnpm grava: chaves simples sem recuo
/// no topo, um só `packages` por documento e só `\n` (ou `\r\n`) como fim de linha.
pub fn ler_pnpm(b: &[u8]) -> Result<Vec<Pacote>, Msg> {
    let bytes = decodificar(b);
    let texto = std::str::from_utf8(&bytes).map_err(|_| msg::supply_chain_invalid_lockfile())?;
    // Outros fins de linha do YAML esconderiam `packages` da leitura por linhas.
    if texto.contains(['\u{85}', '\u{2028}', '\u{2029}'])
        || texto
            .match_indices('\r')
            .any(|(i, _)| texto.as_bytes().get(i + 1) != Some(&b'\n'))
    {
        return Err(msg::supply_chain_invalid_lockfile());
    }

    let mut leitura = LeituraPnpm::default();
    let mut entrada = String::new();
    for linha in texto.lines() {
        let sem_recuo = linha.trim_start_matches(' ');
        let recuo = linha.len() - sem_recuo.len();
        if sem_recuo.is_empty() || sem_recuo.starts_with('#') {
            continue;
        }
        if recuo > 0 {
            if leitura.em_packages {
                let da_entrada = *leitura.recuo.get_or_insert(recuo);
                if recuo < da_entrada {
                    return Err(msg::supply_chain_invalid_lockfile());
                }
                if recuo == da_entrada {
                    leitura.entrada(&mut entrada)?;
                }
                entrada.push_str(linha);
                entrada.push('\n');
            }
            continue;
        }
        leitura.entrada(&mut entrada)?;
        leitura.topo(linha.trim_end())?;
    }
    leitura.entrada(&mut entrada)?;
    leitura.fim_do_documento()?;
    if leitura.documentos == 0 {
        return Err(msg::supply_chain_unsupported_version());
    }
    Ok(leitura.pacotes)
}

#[derive(Default)]
struct LeituraPnpm {
    pacotes: Vec<Pacote>,
    documentos: usize,
    /// Do documento atual.
    versao: Option<u32>,
    teve_packages: bool,
    teve_algo: bool,
    em_packages: bool,
    recuo: Option<usize>,
    aberturas: usize,
}

impl LeituraPnpm {
    /// Uma linha sem recuo.
    fn topo(&mut self, linha: &str) -> Result<(), Msg> {
        self.em_packages = false;
        self.recuo = None;
        if linha == "---" || linha == "..." {
            return self.fim_do_documento();
        }
        let invalido = msg::supply_chain_invalid_lockfile;
        let (chave, valor) = linha.split_once(':').ok_or_else(invalido)?;
        if chave.is_empty()
            || !chave.bytes().all(|c| c.is_ascii_alphanumeric())
            || !(valor.is_empty() || valor.starts_with(' '))
        {
            return Err(invalido());
        }
        self.teve_algo = true;
        let valor = valor.trim();
        match chave {
            "lockfileVersion" => {
                let v = valor.trim_matches(['\'', '"']);
                let maior = match v.split('.').next() {
                    Some("5") => 5,
                    Some("6") => 6,
                    Some("9") => 9,
                    _ => return Err(msg::supply_chain_unsupported_version()),
                };
                if self.versao.replace(maior).is_some() {
                    return Err(invalido());
                }
            }
            "packages" => {
                if std::mem::replace(&mut self.teve_packages, true) {
                    return Err(invalido());
                }
                match valor {
                    "" => self.em_packages = true,
                    "{}" => {}
                    _ => return Err(invalido()),
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Lê a entrada acumulada, se houver.
    fn entrada(&mut self, texto: &mut String) -> Result<(), Msg> {
        if texto.is_empty() {
            return Ok(());
        }
        let n = texto.bytes().filter(|c| matches!(c, b'[' | b'{')).count();
        self.aberturas += n;
        if n > MAX_ABERTURAS_DA_ENTRADA || self.aberturas > MAX_ABERTURAS_DO_LOCK {
            return Err(msg::supply_chain_invalid_lockfile());
        }
        // A versão vem antes de `packages` no que o pnpm grava.
        let versao = self
            .versao
            .ok_or_else(msg::supply_chain_unsupported_version)?;
        let lida: Pares<EntradaPnpm> =
            yaml::ler(texto).map_err(|_| msg::supply_chain_invalid_lockfile())?;
        self.pacotes.extend(
            lida.0
                .into_iter()
                .map(|(chave, e)| pacote_pnpm(&chave, e, versao)),
        );
        texto.clear();
        Ok(())
    }

    fn fim_do_documento(&mut self) -> Result<(), Msg> {
        if std::mem::take(&mut self.teve_algo) {
            if self.versao.is_none() {
                return Err(msg::supply_chain_unsupported_version());
            }
            self.documentos += 1;
        }
        self.versao = None;
        self.teve_packages = false;
        Ok(())
    }
}
