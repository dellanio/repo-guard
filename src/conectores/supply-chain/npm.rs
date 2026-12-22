//! Lockfiles do npm (`package-lock.json` e `npm-shrinkwrap.json`, versões 2 e 3). Os do pnpm ficam em
//! [`super::pnpm`].

use super::pacote::{
    Ecossistema, Lido, Pacote, Pares, Repositorio, Via, caminho_do_pacote, e_commit, host_de,
    inseguro, integridade_sri, json, nome_seguro, oficial, repositorio_da_spec, repositorio_da_url,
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
fn origem_npm(url: &str, pedidos: &[&Repositorio]) -> (Via, Option<String>) {
    if url.starts_with("file:") || url.starts_with("git+file:") {
        return (Via::Local, None);
    }
    let host = host_de(url);
    if url.starts_with("git") {
        let declarado = repositorio_da_url(url).is_some_and(|r| pedidos.contains(&&r));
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
    ler(b, &HashSet::new())?.inteiro()
}

/// Os pacotes que os `overrides` de um `package.json` pedem por apelido `npm:`.
pub(super) fn apelidos_dos_overrides(b: &[u8]) -> HashSet<String> {
    let mut nomes = HashSet::new();
    let Ok(v) = json::<serde_json::Value>(b) else {
        return nomes;
    };
    let mut fila: Vec<&serde_json::Value> = v.get("overrides").into_iter().collect();
    while let Some(v) = fila.pop() {
        match v {
            serde_json::Value::String(s) => nomes.extend(alvo_npm(s).map(str::to_string)),
            serde_json::Value::Object(o) => fila.extend(o.values()),
            _ => {}
        }
    }
    nomes
}

pub(super) fn ler(b: &[u8], extras: &HashSet<String>) -> Result<Lido, Msg> {
    let lock: LockNpm = json(b)?;
    if !matches!(lock.versao, 2 | 3) {
        return Err(msg::supply_chain_unsupported_version());
    }
    let entradas = lock
        .packages
        .ok_or_else(msg::supply_chain_invalid_lockfile)?
        .0;

    // Git declarado: só o que a raiz e os workspaces (chaves fora de `node_modules/`) pedem.
    let mut git: HashMap<&str, Vec<Repositorio>> = HashMap::new();
    let mut apelidos: HashSet<&str> = extras.iter().map(String::as_str).collect();
    for (chave, e) in &entradas {
        let do_projeto = !chave.contains("node_modules/");
        for (nome, spec) in e.dependencias() {
            apelidos.extend(alvo_npm(spec));
            if do_projeto && let Some(r) = repositorio_da_spec(spec) {
                git.entry(nome).or_default().push(r);
            }
        }
    }

    let mut lido = Lido::default();
    for (chave, e) in &entradas {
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
        let empacotado = e.in_bundle && e.resolved.is_none() && e.integrity.is_none();
        let resolved_local = e.resolved.as_deref().is_none_or(|u| !u.contains("://"));
        let local = empacotado || resolved_local && (pasta.is_none() || e.link);
        let (via, host) = if local {
            (Via::Local, None)
        } else {
            match &e.resolved {
                Some(url) => {
                    let pedidos: Vec<&Repositorio> = [Some(nome), pasta]
                        .into_iter()
                        .flatten()
                        .filter_map(|n| git.get(n))
                        .flatten()
                        .collect();
                    origem_npm(url, &pedidos)
                }
                None => (Via::Registro, None),
            }
        };
        // No registro oficial, o caminho diz qual pacote vem: tem de ser este, ou o alvo de um
        // apelido que alguém pede.
        let alheio = via == Via::Registro
            && host
                .as_deref()
                .is_some_and(|h| oficial(Ecossistema::Npm, h))
            && e.resolved.as_deref().is_some_and(|u| {
                let trocado = pasta.is_some_and(|p| p != nome) && !apelidos.contains(nome);
                trocado || !caminho_do_pacote(u, nome)
            });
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
