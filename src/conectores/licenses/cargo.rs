//! Licenças das dependências Rust: o `Cargo.lock` diz **quais** crates entram (só as de produção, sem
//! `dev-dependencies` nem `build-dependencies` dos membros); a licença de cada uma vem do `Cargo.toml`
//! dela nos caches locais do Cargo (`caches`), sem rede e sem executar nada. Devolve as mesmas tuplas
//! `(nome, versão, expressão)` de `dependencias.rs` e a contagem do que não estava no cache. Fonte que não
//! é de registro (git) e licença que não se lê deixam a expressão vazia: nunca se chuta.

use super::caches::{Caches, cargo_toml_no_cache};
use super::java::LidasDoCache;
use crate::i18n::{Msg, msg};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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

/// Os nomes reais (`package`, senão a chave) que os `[workspace.dependencies]` dão a cada chave.
type DoWorkspace = BTreeMap<String, BTreeSet<String>>;

fn nome_real<'a>(chave: &'a str, v: &'a Value) -> &'a str {
    v.as_table()
        .and_then(|t| t.get("package"))
        .and_then(Value::as_str)
        .unwrap_or(chave)
}

/// Nomes das dependências de produção de uma tabela `[dependencies]` (com `package = "..."` quando
/// renomeada; `workspace = true` toma o nome do `[workspace.dependencies]`). `false` se alguma herdada do
/// workspace não tem nome certo: chave que não está lá, ou manifestos que discordam.
fn nomes_de(deps: &Table, ws: &DoWorkspace, saida: &mut BTreeSet<String>) -> bool {
    for (chave, v) in deps {
        let herdada = v
            .as_table()
            .and_then(|t| t.get("workspace"))
            .and_then(Value::as_bool)
            == Some(true);
        if !herdada {
            saida.insert(nome_real(chave, v).to_string());
            continue;
        }
        match ws.get(chave) {
            Some(nomes) if nomes.len() == 1 => saida.extend(nomes.iter().cloned()),
            _ => return false,
        }
    }
    true
}

/// Por nome de pacote, as dependências de produção declaradas nos `Cargo.toml` do repositório:
/// `[dependencies]` e `[target.*.dependencies]`. Pacote fora do mapa não é filtrado. Um `Cargo.toml` que
/// não se lê deixa o mapa vazio: ele pode ser o do membro, ou o do workspace.
fn dependencias_de_producao(manifestos: &[Vec<u8>]) -> BTreeMap<String, BTreeSet<String>> {
    let mut tabelas: Vec<Table> = Vec::new();
    for bytes in manifestos {
        let Some(t) = std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.parse::<Table>().ok())
        else {
            return BTreeMap::new();
        };
        tabelas.push(t);
    }
    let mut ws = DoWorkspace::new();
    for deps in tabelas.iter().filter_map(|t| {
        t.get("workspace")?
            .as_table()?
            .get("dependencies")?
            .as_table()
    }) {
        for (chave, v) in deps {
            ws.entry(chave.clone())
                .or_default()
                .insert(nome_real(chave, v).to_string());
        }
    }
    let mut mapa: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut sem_filtro: BTreeSet<String> = BTreeSet::new();
    for t in &tabelas {
        let Some(nome) = t
            .get("package")
            .and_then(Value::as_table)
            .and_then(|p| texto(p, "name"))
        else {
            continue;
        };
        let alvos = t
            .get("target")
            .and_then(Value::as_table)
            .into_iter()
            .flat_map(|a| a.values())
            .filter_map(Value::as_table);
        let mut certos = true;
        let nomes = mapa.entry(nome.clone()).or_default();
        for d in std::iter::once(t)
            .chain(alvos)
            .filter_map(|x| x.get("dependencies").and_then(Value::as_table))
        {
            certos &= nomes_de(d, &ws, nomes);
        }
        if !certos {
            sem_filtro.insert(nome);
        }
    }
    mapa.retain(|nome, _| !sem_filtro.contains(nome));
    mapa
}

/// Os pacotes do lock por `(nome, None)` e por `(nome, Some(versão))`, as duas formas de uma aresta
/// (`"nome"`, `"nome versão"`, `"nome versão (fonte)"`) apontar para eles.
type Indice<'a> = HashMap<(&'a str, Option<&'a str>), Vec<usize>>;

fn indice(pacotes: &[Pacote]) -> Indice<'_> {
    let mut m = Indice::new();
    for (i, p) in pacotes.iter().enumerate() {
        m.entry((p.nome.as_str(), None)).or_default().push(i);
        m.entry((p.nome.as_str(), Some(p.versao.as_str())))
            .or_default()
            .push(i);
    }
    m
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
/// sem `Cargo.toml` achado segue todas as arestas, e um `Cargo.toml` inválido faz todos seguirem). `Err` se o lock não é um TOML de lockfile.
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
    let por_alvo = indice(&pacotes);
    // Cada `(nome, versão)` de aresta é seguido uma vez só: um lock hostil não custa o produto das
    // arestas pelos pacotes.
    let mut seguidas: HashSet<(&str, Option<&str>)> = HashSet::new();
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
            let mut partes = aresta.split_whitespace();
            let Some(nome) = partes.next() else {
                continue;
            };
            let alvo = (nome, partes.next());
            if !seguidas.insert(alvo) {
                continue;
            }
            for &j in por_alvo.get(&alvo).into_iter().flatten() {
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
