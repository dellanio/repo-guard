//! Lockfiles do npm (`package-lock.json` e `npm-shrinkwrap.json`, versões 2 e 3). Os do pnpm ficam em
//! [`super::pnpm`].

use super::pacote::{
    Ecossistema, Lido, Pacote, Pares, Pastas, Prazo, Repositorio, Via, arquivo_de_rede,
    caminho_do_pacote, e_commit, host_de, inseguro, integridade_sri, json, nome_seguro, oficial,
    repositorio_da_spec, repositorio_da_url, versao_simples,
};
pub use super::pnpm::ler_pnpm;
use crate::i18n::{Msg, msg};
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::collections::{HashMap, HashSet};
use std::fmt;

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
    version: Especificacao,
    #[serde(alias = "bundledDependencies")]
    bundle_dependencies: serde_json::Value,
    resolved: Option<String>,
    integrity: Option<String>,
    link: bool,
    in_bundle: bool,
    has_install_script: bool,
    dependencies: Pares<Especificacao>,
    dev_dependencies: Pares<Especificacao>,
    optional_dependencies: Pares<Especificacao>,
    peer_dependencies: Pares<Especificacao>,
}

/// O valor de uma dependência: só o texto interessa, e nada mais é guardado.
#[derive(Default)]
struct Especificacao(Option<String>);

impl<'de> Deserialize<'de> for Especificacao {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Especificacao;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }

            fn visit_str<E>(self, v: &str) -> Result<Especificacao, E> {
                Ok(Especificacao(Some(v.to_string())))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Especificacao, E> {
                Ok(Especificacao(None))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Especificacao, E> {
                Ok(Especificacao(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Especificacao, E> {
                Ok(Especificacao(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Especificacao, E> {
                Ok(Especificacao(None))
            }

            fn visit_unit<E>(self) -> Result<Especificacao, E> {
                Ok(Especificacao(None))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Especificacao, A::Error> {
                while a.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Especificacao(None))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Especificacao, A::Error> {
                while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Especificacao(None))
            }
        }
        d.deserialize_any(V)
    }
}

impl EntradaNpm {
    /// Traz outros pacotes dentro do próprio arquivo.
    fn empacota(&self) -> bool {
        match &self.bundle_dependencies {
            serde_json::Value::Bool(b) => *b,
            serde_json::Value::Array(a) => !a.is_empty(),
            _ => false,
        }
    }

    fn dependencias(&self) -> impl Iterator<Item = (&str, &str)> {
        [
            &self.dependencies,
            &self.dev_dependencies,
            &self.optional_dependencies,
            &self.peer_dependencies,
        ]
        .into_iter()
        .flat_map(|g| g.0.iter())
        .filter_map(|(n, v)| Some((n.as_str(), v.0.as_deref()?)))
    }
}

/// A origem pela URL em `resolved`. Git só vale se a raiz ou um workspace pede o mesmo repositório.
fn origem_npm(url: &str, pedido: impl Fn(&Repositorio) -> bool) -> (Via, Option<String>) {
    if arquivo_de_rede(url) {
        return (Via::Url, None);
    }
    if url.starts_with("file:") || url.starts_with("git+file:") {
        return (Via::Local, None);
    }
    let host = host_de(url);
    if url.starts_with("git") {
        let declarado = repositorio_da_url(url).is_some_and(|r| pedido(&r));
        let via = match url.split_once('#') {
            _ if !declarado => Via::Url,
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

/// O nome que um `npm:<alvo>@faixa` pede.
fn alvo_npm(spec: &str) -> Option<&str> {
    let c = spec.strip_prefix("npm:")?;
    let fim = c
        .char_indices()
        .skip(1)
        .find(|(_, x)| *x == '@')
        .map_or(c.len(), |(i, _)| i);
    Some(&c[..fim])
}

pub fn ler_npm(b: &[u8]) -> Result<Vec<Pacote>, Msg> {
    ler(b, &HashSet::new(), &|_| true, &|| false)?.inteiro()
}

/// `(nome da dependência, pacote que ela pede)`.
pub(super) type Apelidos = HashSet<(String, String)>;

/// O nome de uma chave de `overrides`, sem a faixa (`a@^1`).
fn sem_faixa(chave: &str) -> &str {
    let fim = chave
        .char_indices()
        .skip(1)
        .find(|(_, x)| *x == '@')
        .map_or(chave.len(), |(i, _)| i);
    &chave[..fim]
}

/// Os pacotes que os `overrides` de um `package.json` pedem por apelido `npm:`.
pub(super) fn apelidos_dos_overrides(b: &[u8]) -> Apelidos {
    let mut apelidos = Apelidos::new();
    let Ok(v) = json::<serde_json::Value>(b) else {
        return apelidos;
    };
    // `$nome` repete o que a raiz pede para `nome`.
    let da_raiz = |nome: &str| {
        ["dependencies", "devDependencies", "optionalDependencies"]
            .iter()
            .find_map(|g| v.get(g)?.get(nome)?.as_str())
    };
    let mut fila: Vec<(&str, &serde_json::Value)> = v
        .get("overrides")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flatten()
        .map(|(k, v)| (sem_faixa(k), v))
        .collect();
    while let Some((nome, valor)) = fila.pop() {
        match valor {
            serde_json::Value::String(s) => {
                let s = s
                    .strip_prefix('$')
                    .map_or(Some(s.as_str()), &da_raiz)
                    .and_then(alvo_npm);
                apelidos.extend(s.map(|alvo| (nome.to_string(), alvo.to_string())));
            }
            serde_json::Value::Object(o) => fila.extend(o.iter().map(|(k, v)| {
                // `.` é o próprio pacote do nível de cima.
                (if k == "." { nome } else { sem_faixa(k) }, v)
            })),
            _ => {}
        }
    }
    apelidos
}

/// Pastas aninhadas, no máximo, ao procurar quem empacota uma entrada.
const MAX_ANINHAMENTO: usize = 64;

/// `true` se um pacote acima, ou a raiz, diz que traz outros dentro de si.
fn dentro_de_um_pacote(chave: &str, empacotam: &HashSet<&str>) -> bool {
    empacotam.contains("")
        || chave
            .match_indices("/node_modules/")
            .take(MAX_ANINHAMENTO)
            .any(|(i, _)| empacotam.contains(&chave[..i]))
}

pub(super) fn ler(b: &[u8], extras: &Apelidos, existe: Pastas, prazo: Prazo) -> Result<Lido, Msg> {
    let lock: LockNpm = json(b)?;
    if !matches!(lock.versao, 2 | 3) {
        return Err(msg::supply_chain_unsupported_version());
    }
    let entradas = lock
        .packages
        .ok_or_else(msg::supply_chain_invalid_lockfile)?
        .0;

    // Só declaram a raiz, os workspaces (chaves fora de `node_modules/` com um `package.json` na árvore) e
    // os `overrides`. O que outra entrada declara só vale para pôr o apelido numa lista a conferir.
    let mut git: HashMap<&str, HashSet<Repositorio>> = HashMap::new();
    let mut apelidos: HashSet<(&str, &str)> = extras
        .iter()
        .map(|(n, a)| (n.as_str(), a.as_str()))
        .collect();
    let mut das_entradas: HashSet<(&str, &str)> = HashSet::new();
    let mut empacotam: HashSet<&str> = HashSet::new();
    let mut lido = Lido::default();
    for (chave, e) in &entradas {
        // Uma barra invertida numa chave já é não verificada, adiante.
        let instalada = chave.replace('\\', "/").contains("node_modules/");
        let do_projeto = !instalada && (chave.is_empty() || existe(chave));
        if !instalada && !do_projeto {
            lido.duvida(msg::supply_chain_folder_without_manifest());
            continue;
        }
        if e.empacota() {
            empacotam.insert(chave);
        }
        for (nome, spec) in e.dependencias() {
            let par = alvo_npm(spec).map(|alvo| (nome, alvo));
            if do_projeto {
                apelidos.extend(par);
                if let Some(r) = repositorio_da_spec(spec) {
                    git.entry(nome).or_default().insert(r);
                }
            } else {
                das_entradas.extend(par);
            }
        }
    }

    for (i, (chave, e)) in entradas.iter().enumerate() {
        if lido.vencido(i, prazo) {
            break;
        }
        if chave.is_empty() {
            continue;
        }
        // O npm grava `/`; uma barra invertida é outra pasta no Windows.
        if chave.contains('\\') {
            lido.duvida(msg::supply_chain_invalid_lockfile());
        }
        // Fora de `node_modules/`, a chave é uma pasta do projeto (workspace).
        let pasta = chave.rsplit_once("node_modules/").map(|(_, n)| n);
        let nome = e
            .name
            .as_deref()
            .or(pasta)
            .unwrap_or_else(|| chave.rsplit('/').next().unwrap_or(chave));
        // Um pacote que veio dentro de outro não tem origem nem hash próprios.
        let empacotado = e.in_bundle
            && e.resolved.is_none()
            && e.integrity.is_none()
            && dentro_de_um_pacote(chave, &empacotam);
        let resolved_local = e
            .resolved
            .as_deref()
            .is_none_or(|u| !u.contains("://") && !arquivo_de_rede(u));
        let local = empacotado || resolved_local && (pasta.is_none() || e.link);
        let (via, host) = if local {
            (Via::Local, None)
        } else {
            match &e.resolved {
                Some(url) => origem_npm(url, |r| {
                    [Some(nome), pasta]
                        .into_iter()
                        .flatten()
                        .any(|n| git.get(n).is_some_and(|g| g.contains(r)))
                }),
                // Sem `resolved`, o npm baixa `nome@versão`: a versão só pode ser um número.
                None if e.version.0.as_deref().is_none_or(versao_simples) => (Via::Registro, None),
                None => (Via::Url, None),
            }
        };
        // O nome da pasta, o `name` e o do endereço têm de ser o mesmo, ou um apelido que alguém pede.
        let oficial = host
            .as_deref()
            .is_some_and(|h| oficial(Ecossistema::Npm, h));
        let trocado = pasta.filter(|p| via == Via::Registro && *p != nome);
        let par = trocado.map(|p| (p, nome)).filter(|p| !apelidos.contains(p));
        let so_das_entradas = par.is_some_and(|p| das_entradas.contains(&p));
        if let Some((p, n)) = par.filter(|_| so_das_entradas) {
            lido.apelido(p, n);
        }
        let alheio = via == Via::Registro
            && (par.is_some() && !so_das_entradas
                || e.resolved.as_deref().is_some_and(|u| {
                    (oficial || u.contains("/-/")) && !caminho_do_pacote(u, nome, oficial)
                }));
        lido.pacotes.push(Pacote {
            nome: nome_seguro(nome),
            via,
            host,
            inseguro: via != Via::Local && e.resolved.as_deref().is_some_and(inseguro),
            hash: e.integrity.as_deref().is_some_and(integridade_sri),
            script: Some(e.has_install_script),
            alheio,
        });
    }
    Ok(lido)
}
