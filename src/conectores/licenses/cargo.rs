//! Licenças das dependências Rust: o `Cargo.lock` diz **quais** crates entram (só as de produção, sem
//! `dev-dependencies` nem `build-dependencies` dos membros); a licença de cada uma vem do `Cargo.toml`
//! dela nos caches locais do Cargo (`caches`), sem rede e sem executar nada. Devolve as mesmas tuplas
//! `(nome, versão, expressão)` de `dependencias.rs` e a contagem do que não estava no cache. Fonte que não
//! é de registro (git) e licença que não se lê deixam a expressão vazia: nunca se chuta.

use super::caches::{Caches, cargo_toml_no_cache};
use super::java::LidasDoCache;
use crate::i18n::{Msg, msg};
use std::collections::{BTreeMap, BTreeSet};
use toml::{Table, Value};

/// Um pacote do `Cargo.lock`.
struct Pacote {
    nome: String,
    versao: String,
    fonte: Option<String>,
    /// Arestas como estão no lock: `"nome"`, `"nome versão"` ou `"nome versão (fonte)"`.
    arestas: Vec<String>,
}

fn texto(t: &Table, chave: &str) -> Option<String> {
    t.get(chave)?.as_str().map(str::to_string)
}

fn pacotes_do_lock(lock: &[u8]) -> Result<Vec<Pacote>, Msg> {
    let texto_lock = std::str::from_utf8(lock).map_err(|_| msg::licenses_lockfile_unreadable())?;
    let raiz: Table = texto_lock
        .parse()
        .map_err(|_| msg::licenses_lockfile_unreadable())?;
    let mut pacotes = Vec::new();
    let Some(lista) = raiz.get("package") else {
        return Ok(pacotes);
    };
    let lista = lista
        .as_array()
        .ok_or_else(msg::licenses_lockfile_unreadable)?;
    for p in lista {
        let t = p.as_table().ok_or_else(msg::licenses_lockfile_unreadable)?;
        let (Some(nome), Some(versao)) = (texto(t, "name"), texto(t, "version")) else {
            return Err(msg::licenses_lockfile_unreadable());
        };
        let arestas = t
            .get("dependencies")
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(|d| d.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        pacotes.push(Pacote {
            nome,
            versao,
            fonte: texto(t, "source"),
            arestas,
        });
    }
    Ok(pacotes)
}

/// Nomes das dependências de produção de uma tabela `[dependencies]` (com `package = "..."` quando
/// renomeada).
fn nomes_de(deps: &Table, saida: &mut BTreeSet<String>) {
    for (chave, v) in deps {
        let real = v
            .as_table()
            .and_then(|t| t.get("package"))
            .and_then(Value::as_str)
            .unwrap_or(chave);
        saida.insert(real.to_string());
    }
}

/// Por nome de pacote, as dependências de produção declaradas nos `Cargo.toml` do repositório:
/// `[dependencies]` e `[target.*.dependencies]`.
fn dependencias_de_producao(manifestos: &[Vec<u8>]) -> BTreeMap<String, BTreeSet<String>> {
    let mut mapa: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for bytes in manifestos {
        let Ok(s) = std::str::from_utf8(bytes) else {
            continue;
        };
        let Ok(t) = s.parse::<Table>() else {
            continue;
        };
        let Some(nome) = t
            .get("package")
            .and_then(Value::as_table)
            .and_then(|p| texto(p, "name"))
        else {
            continue;
        };
        let nomes = mapa.entry(nome).or_default();
        if let Some(d) = t.get("dependencies").and_then(Value::as_table) {
            nomes_de(d, nomes);
        }
        if let Some(alvos) = t.get("target").and_then(Value::as_table) {
            for alvo in alvos.values() {
                if let Some(d) = alvo
                    .as_table()
                    .and_then(|a| a.get("dependencies"))
                    .and_then(Value::as_table)
                {
                    nomes_de(d, nomes);
                }
            }
        }
    }
    mapa
}

/// Os pacotes do lock a que uma aresta se refere (`"nome"`, `"nome versão"`, `"nome versão (fonte)"`).
fn alvos_da_aresta(aresta: &str, pacotes: &[Pacote]) -> Vec<usize> {
    let mut partes = aresta.split_whitespace();
    let Some(nome) = partes.next() else {
        return Vec::new();
    };
    let versao = partes.next();
    pacotes
        .iter()
        .enumerate()
        .filter(|(_, p)| p.nome == nome && versao.is_none_or(|v| p.versao == v))
        .map(|(i, _)| i)
        .collect()
}

fn nome_da_aresta(aresta: &str) -> &str {
    aresta.split_whitespace().next().unwrap_or("")
}

fn fonte_de_registro(fonte: &str) -> bool {
    fonte.starts_with("registry+") || fonte.starts_with("sparse+")
}

/// `package.license` do `Cargo.toml` como expressão SPDX (`/` vira ` OR `); vazia quando não há (só
/// `license-file`, ou ilegível).
fn licenca_do_cargo_toml(bytes: &[u8]) -> String {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return String::new();
    };
    let Ok(t) = s.parse::<Table>() else {
        return String::new();
    };
    let Some(l) = t
        .get("package")
        .and_then(Value::as_table)
        .and_then(|p| p.get("license"))
        .and_then(Value::as_str)
    else {
        return String::new();
    };
    l.split('/')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" OR ")
        .trim()
        .to_string()
}

/// As crates de produção de um `Cargo.lock` com a licença de cada uma lida do cache do Cargo.
/// `manifestos`: conteúdo dos `Cargo.toml` do repositório (dizem o que é dev/build de cada membro; membro
/// sem `Cargo.toml` achado segue todas as arestas). `Err` se o lock não é um TOML de lockfile.
pub fn licencas_cargo(
    lock: &[u8],
    manifestos: &[Vec<u8>],
    c: &Caches,
) -> Result<LidasDoCache, Msg> {
    let pacotes = pacotes_do_lock(lock)?;
    let producao = dependencias_de_producao(manifestos);
    let mut visitados = vec![false; pacotes.len()];
    let mut pilha: Vec<usize> = pacotes
        .iter()
        .enumerate()
        .filter(|(_, p)| p.fonte.is_none())
        .map(|(i, _)| i)
        .collect();
    for i in &pilha {
        visitados[*i] = true;
    }
    let mut saida = LidasDoCache::default();
    let mut vistos: BTreeSet<(String, String)> = BTreeSet::new();
    while let Some(i) = pilha.pop() {
        let p = &pacotes[i];
        // Membro: só as dependências de produção do `Cargo.toml` dele, se achado.
        let filtro = if p.fonte.is_none() {
            producao.get(&p.nome)
        } else {
            None
        };
        for aresta in &p.arestas {
            if filtro.is_some_and(|f| !f.contains(nome_da_aresta(aresta))) {
                continue;
            }
            for j in alvos_da_aresta(aresta, &pacotes) {
                if !visitados[j] {
                    visitados[j] = true;
                    pilha.push(j);
                }
            }
        }
        let Some(fonte) = &p.fonte else {
            continue; // membro: não é checado
        };
        if !vistos.insert((p.nome.clone(), p.versao.clone())) {
            continue;
        }
        if !fonte_de_registro(fonte) {
            saida
                .pacotes
                .push((p.nome.clone(), p.versao.clone(), String::new()));
            continue;
        }
        match cargo_toml_no_cache(c, &p.nome, &p.versao) {
            Some(b) => {
                saida
                    .pacotes
                    .push((p.nome.clone(), p.versao.clone(), licenca_do_cargo_toml(&b)))
            }
            None => saida.fora_do_cache += 1,
        }
    }
    saida.pacotes.sort();
    Ok(saida)
}
