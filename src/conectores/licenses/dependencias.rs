//! Licenças das dependências lidas dos lockfiles `package-lock.json` (versão 2 ou 3) e `composer.lock`,
//! sem as de desenvolvimento. Cada função devolve as tuplas `(nome, versão, expressão)`; a expressão é
//! vazia quando o lockfile não traz licença para o pacote.

use crate::i18n::{Msg, msg};
use serde_json::Value;

/// A licença de um pacote npm: o texto de `license`, o `type` de um objeto, ou a lista (`licenses`, ou
/// `license` como lista) ligada por `OR`. Vazia se não houver.
fn licenca_npm(pacote: &Value) -> String {
    fn uma(v: &Value) -> Option<String> {
        match v {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Object(o) => o
                .get("type")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string()),
            _ => None,
        }
    }
    let campo = pacote.get("license").or_else(|| pacote.get("licenses"));
    match campo {
        Some(Value::Array(l)) => l
            .iter()
            .filter_map(uma)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" OR "),
        Some(v) => uma(v).unwrap_or_default(),
        None => String::new(),
    }
}

/// As dependências de produção de um `package-lock.json` com `lockfileVersion` 2 ou 3: as entradas de
/// `packages` cuja chave tem um trecho `node_modules/` (na raiz ou dentro de uma pasta de workspace, como
/// `packages/web/node_modules/...`) e `dev` diferente de `true`. O nome é o que vem depois do último
/// `node_modules/`. A versão 1 não traz licença: vira `Err`, como um JSON inválido.
pub fn licencas_npm(json: &[u8]) -> Result<Vec<(String, String, String)>, Msg> {
    let raiz: Value =
        serde_json::from_slice(json).map_err(|_| msg::licenses_lockfile_unreadable())?;
    match raiz.get("lockfileVersion").and_then(Value::as_u64) {
        Some(2 | 3) => {}
        _ => return Err(msg::licenses_lockfile_version_unsupported()),
    }
    let pacotes = raiz
        .get("packages")
        .and_then(Value::as_object)
        .ok_or_else(msg::licenses_lockfile_unreadable)?;
    let mut saida = Vec::new();
    for (chave, p) in pacotes {
        let Some(nome) = chave
            .rsplit_once("/node_modules/")
            .map(|(_, n)| n)
            .or_else(|| chave.strip_prefix("node_modules/"))
        else {
            continue;
        };
        if nome.is_empty()
            || p.get("dev").and_then(Value::as_bool) == Some(true)
            || p.get("link").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
        let versao = p.get("version").and_then(Value::as_str).unwrap_or_default();
        saida.push((nome.to_string(), versao.to_string(), licenca_npm(p)));
    }
    Ok(saida)
}

/// As dependências de produção de um `composer.lock`: o array `packages` (`packages-dev` fica fora). O
/// campo `license` é uma lista de alternativas, ligada por `OR`.
pub fn licencas_composer(json: &[u8]) -> Result<Vec<(String, String, String)>, Msg> {
    let raiz: Value =
        serde_json::from_slice(json).map_err(|_| msg::licenses_lockfile_unreadable())?;
    let pacotes = raiz
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(msg::licenses_lockfile_unreadable)?;
    let mut saida = Vec::new();
    for p in pacotes {
        let Some(nome) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let versao = p.get("version").and_then(Value::as_str).unwrap_or_default();
        let licenca = match p.get("license") {
            Some(Value::Array(l)) => l
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" OR "),
            Some(Value::String(s)) => s.trim().to_string(),
            _ => String::new(),
        };
        saida.push((nome.to_string(), versao.to_string(), licenca));
    }
    Ok(saida)
}
