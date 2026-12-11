//! Leitor de `Cargo.toml`: `rustls` com `default-features = false` e a feature `ring`, sem a feature
//! do provider que traz o grupo híbrido (`aws_lc_rs`/`aws-lc-rs`, `fips` ou `prefer-post-quantum`).
//! Só as tabelas de dependências que vão ao binário (`dependencies`, `workspace.dependencies` e as
//! de `target.*`). Dependência `workspace = true` é julgada na tabela do workspace.

use super::{Achado, RUSTLS};
use crate::i18n::{Msg, msg};
use crate::modelo::Evidencia;
use toml::{Table, Value};

const PROVIDERS_HIBRIDOS: [&str; 4] = ["aws_lc_rs", "aws-lc-rs", "fips", "prefer-post-quantum"];

fn feature_ligada(features: &[&str], nome: &str) -> bool {
    features.iter().any(|f| f.eq_ignore_ascii_case(nome))
}

/// A dependência (valor em `[dependencies]`) é o `rustls` sem o híbrido?
fn sem_pos_quantica(dep: &Table) -> bool {
    let sem_padrao = dep
        .get("default-features")
        .or_else(|| dep.get("default_features"))
        .and_then(Value::as_bool)
        == Some(false);
    let features: Vec<&str> = dep
        .get("features")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    sem_padrao
        && feature_ligada(&features, "ring")
        && !PROVIDERS_HIBRIDOS
            .iter()
            .any(|p| feature_ligada(&features, p))
}

/// É a dependência `rustls` (pelo nome da chave ou por `package = "rustls"`)?
fn e_rustls(chave: &str, dep: &Table) -> bool {
    match dep.get("package").and_then(Value::as_str) {
        Some(p) => p == "rustls",
        None => chave == "rustls",
    }
}

fn varrer(tabela: &Table, achados: &mut Vec<(String, bool)>) {
    for (chave, v) in tabela {
        if let Value::Table(dep) = v
            && e_rustls(chave, dep)
            && dep.get("workspace").and_then(Value::as_bool) != Some(true)
            && sem_pos_quantica(dep)
        {
            achados.push((chave.clone(), true));
        }
    }
}

/// Primeira linha em que a dependência aparece como chave ou como `[dependencies.<nome>]`.
fn linha_da_dependencia(texto: &str, chave: &str) -> u32 {
    for (i, l) in texto.lines().enumerate() {
        let t = l.trim();
        let como_chave = t
            .strip_prefix(chave)
            .is_some_and(|r| r.starts_with(|c: char| c == '=' || c == '.' || c.is_whitespace()));
        let como_tabela = t.starts_with('[')
            && t.trim_end_matches(']')
                .trim_end()
                .ends_with(&format!(".{chave}"));
        if como_chave || como_tabela {
            return i as u32 + 1;
        }
    }
    1
}

pub(super) fn analisar(texto: &str) -> Result<Vec<Achado>, Msg> {
    let raiz: Table = texto
        .parse()
        .map_err(|_| msg::secure_defaults_invalid_toml())?;
    let mut achados: Vec<(String, bool)> = Vec::new();
    if let Some(Value::Table(t)) = raiz.get("dependencies") {
        varrer(t, &mut achados);
    }
    if let Some(Value::Table(w)) = raiz.get("workspace")
        && let Some(Value::Table(t)) = w.get("dependencies")
    {
        varrer(t, &mut achados);
    }
    if let Some(Value::Table(alvos)) = raiz.get("target") {
        for alvo in alvos.values() {
            if let Value::Table(a) = alvo
                && let Some(Value::Table(t)) = a.get("dependencies")
            {
                varrer(t, &mut achados);
            }
        }
    }
    Ok(achados
        .into_iter()
        .map(|(chave, _)| {
            let linha = linha_da_dependencia(texto, &chave);
            Achado::Critica {
                regra: RUSTLS,
                linha,
                evidencia: Evidencia::msg(msg::secure_defaults_rustls_ring_only()),
            }
        })
        .collect())
}
