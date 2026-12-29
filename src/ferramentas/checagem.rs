//! Checagem de ferramentas no início do `scan` (§4.13 do desenho): quais ferramentas os conectores
//! que vão rodar precisam e ainda não estão instaladas. O scan continua; só avisa.

use super::{Ferramenta, buscar, localizar};
use crate::i18n::{Idioma, Msg, msg, t};
use crate::validador::{Esperado, Estado};
use serde::Serialize;
use std::collections::BTreeMap;

/// O executável de `f` pronto para rodar, sem rodá-lo: `Err` com `ausente` se não está na pasta do
/// repo-guard e, no Unix, se está lá sem permissão de execução.
pub(crate) fn pronta(
    f: Option<&'static Ferramenta>,
    ausente: impl FnOnce() -> Msg,
) -> Result<(), Msg> {
    let Some((f, caminho)) = f.and_then(|f| localizar(f).map(|c| (f, c))) else {
        return Err(ausente());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(&caminho).is_ok_and(|m| m.permissions().mode() & 0o111 == 0) {
            return Err(msg::tools_not_executable(f.nome));
        }
    }
    let _ = (f, caminho);
    Ok(())
}

/// Uma ferramenta do manifesto que algum conector aplicável precisa e que não foi encontrada.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FerramentaAusente {
    #[serde(rename = "tool")]
    pub ferramenta: String,
    /// A versão do manifesto.
    #[serde(rename = "version")]
    pub versao: String,
    /// Ids dos conectores que usam a ferramenta, em ordem alfabética.
    #[serde(rename = "connectors")]
    pub conectores: Vec<String>,
}

/// Conectores ativos que `aplicaveis` aceita, agrupados por ferramenta que `presente` não acha.
/// Conector `planejado` nunca entra. Uma entrada por ferramenta, ordenada pelo nome.
pub fn checar_com(
    esperados: &[Esperado],
    aplicaveis: &dyn Fn(&Esperado) -> bool,
    presente: &dyn Fn(&Ferramenta) -> bool,
) -> Vec<FerramentaAusente> {
    let mut por_ferramenta: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for e in esperados {
        if e.estado == Estado::Planejado || !aplicaveis(e) {
            continue;
        }
        for nome in e.ferramentas {
            por_ferramenta.entry(nome).or_default().push(e.id);
        }
    }
    por_ferramenta
        .into_iter()
        .filter_map(|(nome, mut conectores)| {
            let f = buscar(nome)?;
            if presente(f) {
                return None;
            }
            conectores.sort_unstable();
            conectores.dedup();
            Some(FerramentaAusente {
                ferramenta: f.nome.to_string(),
                versao: f.versao.to_string(),
                conectores: conectores.into_iter().map(str::to_string).collect(),
            })
        })
        .collect()
}

/// Como `checar_com`, procurando cada ferramenta na pasta do repo-guard (`localizar`).
pub fn checar(
    esperados: &[Esperado],
    aplicaveis: &dyn Fn(&Esperado) -> bool,
) -> Vec<FerramentaAusente> {
    checar_com(esperados, aplicaveis, &|f| localizar(f).is_some())
}

/// Ferramenta -> conectores que a declaram, para todos os conectores (ativos e planejados).
pub fn conectores_por_ferramenta(
    esperados: &[Esperado],
) -> BTreeMap<&'static str, Vec<&'static str>> {
    let mut m: BTreeMap<&'static str, Vec<&'static str>> = BTreeMap::new();
    for e in esperados {
        for nome in e.ferramentas {
            m.entry(nome).or_default().push(e.id);
        }
    }
    for v in m.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    m
}

/// A linha de resumo, sem a dica de instalação: `gitleaks (secrets), opengrep (sast, secure-defaults)`.
pub fn lista_curta(ausentes: &[FerramentaAusente]) -> String {
    ausentes
        .iter()
        .map(|a| format!("{} ({})", a.ferramenta, a.conectores.join(", ")))
        .collect::<Vec<_>>()
        .join(", ")
}

/// O aviso do stderr (duas linhas, sem quebra no fim), ou `None` se nada falta.
pub fn aviso(idioma: Idioma, ausentes: &[FerramentaAusente]) -> Option<String> {
    if ausentes.is_empty() {
        return None;
    }
    let inicio = msg::scan_missing_tools(ausentes.len() as u64, lista_curta(ausentes));
    Some(format!(
        "{}\n{}",
        t(idioma, &inicio),
        t(idioma, &msg::scan_install_hint())
    ))
}

/// O aviso do stderr das bases OSV que faltam (duas linhas, sem quebra no fim), ou `None`.
pub fn aviso_bases(idioma: Idioma, ecossistemas: &[&str]) -> Option<String> {
    if ecossistemas.is_empty() {
        return None;
    }
    let inicio = msg::scan_missing_databases(ecossistemas.join(", "));
    Some(format!(
        "{}\n{}",
        t(idioma, &inicio),
        t(idioma, &msg::scan_update_db_hint())
    ))
}
