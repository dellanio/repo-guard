//! zizmor 1.33.1: leitura da saída JSON e mapeamento das auditorias para as regras do `actions`.
//!
//! Comando (Tarefa 0, Q5 e Q8): `--offline --no-config --no-ignores --format=json --no-progress -qq <pasta>`.
//! Códigos de saída: 0 sem achados, 11 a 14 com achados (pela severidade mais alta), 3 sem entradas. O
//! repo-guard só roda o zizmor quando há workflow ou action na cópia, então 3 é falha. Com
//! `--no-ignores`, um achado suprimido por comentário no workflow sai com `"ignored": true`; ele conta
//! como achado (a supressão inline não vale aqui).
//!
//! A linha é a do local `Primary` (`concrete.location.start_point.row`, que começa em 0, mais 1) e o
//! caminho é `symbolic.key.Local.verbatim_path`, como a ferramenta o escreveu (no Windows com `\` ou
//! separadores misturados).

use super::workflow::{
    BROAD_PERMISSIONS, Gatilhos, PULL_REQUEST_TARGET, SCRIPT_INJECTION, WORKFLOW_RUN,
};
use crate::i18n::{Msg, msg};
use crate::modelo::Nivel;
use serde::Deserialize;
use serde_json::Value;

/// A anotação do `excessive-permissions` de workflow ou job sem bloco `permissions:` (zizmor 1.33.1,
/// gravada na Tarefa 0). O problema é da regra própria `actions.missing-top-level-permissions`.
pub const PERMISSOES_PADRAO: &str = "default permissions used due to no permissions: block";

/// Tamanho máximo do id da auditoria e da descrição levados ao relatório, em caracteres.
const MAX_IDENT: usize = 80;
const MAX_DESCRICAO: usize = 300;

pub const ARGS: [&str; 6] = [
    "--offline",
    "--no-config",
    "--no-ignores",
    "--format=json",
    "--no-progress",
    "-qq",
];

/// Um achado do zizmor, só com o que o repo-guard usa.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AchadoZizmor {
    /// O id da auditoria (`template-injection`), só com `[a-z0-9-]`.
    pub ident: String,
    pub nivel: Nivel,
    /// Como a ferramenta o escreveu.
    pub caminho: String,
    /// `row + 1` do local `Primary`.
    pub linha: u32,
    /// O gatilho que a anotação do local `Primary` cita (`pull_request_target`, `workflow_run`), se cita.
    /// Só desempata `dangerous-triggers` num workflow que tem os dois gatilhos.
    pub gatilho: Option<String>,
    /// A anotação do local `Primary`, primeira linha e curta. Separa as variantes de
    /// `excessive-permissions`.
    pub anotacao: String,
    /// `desc` da auditoria (evidência), primeira linha e curta.
    pub descricao: String,
}

#[derive(Deserialize)]
struct Bruto {
    ident: String,
    #[serde(default)]
    desc: Option<String>,
    determinations: Determinacoes,
    locations: Vec<LocalBruto>,
}

#[derive(Deserialize)]
struct Determinacoes {
    severity: String,
}

#[derive(Deserialize)]
struct LocalBruto {
    symbolic: Simbolico,
    concrete: Concreto,
}

#[derive(Deserialize)]
struct Simbolico {
    key: Value,
    #[serde(default)]
    annotation: Option<String>,
    kind: String,
}

#[derive(Deserialize)]
struct Concreto {
    location: Posicao,
}

#[derive(Deserialize)]
struct Posicao {
    start_point: Ponto,
}

#[derive(Deserialize)]
struct Ponto {
    row: u32,
}

/// Só `[a-z0-9-]` (maiúsculas viram minúsculas), com até `MAX_IDENT` caracteres.
fn ident_seguro(r: &str) -> String {
    r.chars()
        .take(MAX_IDENT)
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// A primeira linha, sem caracteres de controle e com até `MAX_DESCRICAO` caracteres.
pub(crate) fn texto_seguro(m: &str) -> String {
    m.lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DESCRICAO)
        .collect::<String>()
        .trim()
        .to_string()
}

/// `High` → alto, `Medium` → médio, `Low` e `Informational` → baixo (§4.6).
fn nivel(severidade: &str) -> Option<Nivel> {
    match severidade {
        "High" => Some(Nivel::Alto),
        "Medium" => Some(Nivel::Medio),
        "Low" | "Informational" => Some(Nivel::Baixo),
        _ => None,
    }
}

fn gatilho_da_anotacao(anotacao: &str) -> Option<String> {
    ["pull_request_target", "workflow_run"]
        .into_iter()
        .find(|g| {
            anotacao
                .strip_prefix(g)
                .is_some_and(|r| r.is_empty() || r.starts_with(' '))
        })
        .map(str::to_string)
}

/// Confere o código de saída e lê o JSON do stdout.
///
/// - sinal (`None`) ou código fora de 0 e 11 a 14 (inclusive 3, "sem entradas"): `Err`;
/// - stdout vazio, JSON ilegível, achado sem local `Primary` ou sem caminho local: `Err`;
/// - 11 a 14 sem nenhum achado: `Err` (o código diz que há achado e a saída não traz);
/// - severidade fora de `High`, `Medium`, `Low` e `Informational`: `Err`.
pub fn interpretar(codigo: Option<i32>, stdout: &[u8]) -> Result<Vec<AchadoZizmor>, Msg> {
    let codigo = codigo.ok_or_else(msg::engine_no_exit_code)?;
    if codigo != 0 && !(11..=14).contains(&codigo) {
        return Err(msg::engine_exit_code_unexpected(codigo));
    }
    if stdout.iter().all(u8::is_ascii_whitespace) {
        return Err(msg::engine_output_invalid());
    }
    let brutos: Vec<Bruto> =
        serde_json::from_slice(stdout).map_err(|_| msg::engine_output_invalid())?;
    if codigo != 0 && brutos.is_empty() {
        return Err(msg::actions_exit_code_mismatch(codigo, "zizmor"));
    }
    let mut achados = Vec::with_capacity(brutos.len());
    for b in brutos {
        let ident = ident_seguro(&b.ident);
        if ident.trim_matches('-').is_empty() {
            return Err(msg::engine_output_invalid());
        }
        let nivel = nivel(&b.determinations.severity).ok_or_else(|| {
            msg::actions_zizmor_unexpected_severity(
                &ident,
                ident_seguro(&b.determinations.severity),
            )
        })?;
        let primario = b
            .locations
            .iter()
            .find(|l| l.symbolic.kind == "Primary")
            .ok_or_else(msg::engine_output_invalid)?;
        let caminho = primario
            .symbolic
            .key
            .get("Local")
            .and_then(|l| l.get("verbatim_path"))
            .and_then(Value::as_str)
            .ok_or_else(msg::engine_output_invalid)?
            .to_string();
        let anotacao = texto_seguro(primario.symbolic.annotation.as_deref().unwrap_or(""));
        let gatilho = gatilho_da_anotacao(&anotacao);
        achados.push(AchadoZizmor {
            descricao: texto_seguro(b.desc.as_deref().unwrap_or("")),
            ident,
            nivel,
            caminho,
            linha: primario.concrete.location.start_point.row.saturating_add(1),
            gatilho,
            anotacao,
        });
    }
    Ok(achados)
}

/// O id da regra do `actions` para o achado, ou `None` se ele é descartado (a regra própria é a dona):
///
/// | Auditoria | Regra |
/// |---|---|
/// | `template-injection` | `actions.script-injection` |
/// | `dangerous-triggers` | `actions.unsafe-pull-request-target` ou `actions.unsafe-workflow-run`, pelo gatilho do workflow (`gatilhos`); com os dois, ou nenhum, pela anotação; sem decidir, `actions.zizmor.dangerous-triggers` |
/// | `excessive-permissions` sem bloco `permissions:` (anotação `PERMISSOES_PADRAO`) | descartado (`actions.missing-top-level-permissions` é a dona; Ruling 19) |
/// | demais `excessive-permissions` | `actions.broad-permissions` |
/// | `unpinned-uses`, `artipacked`, `self-hosted-runner` | descartados |
/// | as demais | `actions.zizmor.<ident>` |
pub fn mapear(a: &AchadoZizmor, gatilhos: &Gatilhos) -> Option<String> {
    let regra = match a.ident.as_str() {
        "template-injection" => SCRIPT_INJECTION,
        "excessive-permissions" if a.anotacao == PERMISSOES_PADRAO => return None,
        "excessive-permissions" => BROAD_PERMISSIONS,
        "unpinned-uses" | "artipacked" | "self-hosted-runner" => return None,
        "dangerous-triggers" => {
            let prt = gatilhos.tem("pull_request_target");
            let wr = gatilhos.tem("workflow_run");
            match (prt, wr, a.gatilho.as_deref()) {
                (true, false, _) => PULL_REQUEST_TARGET,
                (false, true, _) => WORKFLOW_RUN,
                (_, _, Some("pull_request_target")) => PULL_REQUEST_TARGET,
                (_, _, Some("workflow_run")) => WORKFLOW_RUN,
                _ => return Some(format!("actions.zizmor.{}", a.ident)),
            }
        }
        outro => return Some(format!("actions.zizmor.{outro}")),
    };
    Some(regra.to_string())
}
