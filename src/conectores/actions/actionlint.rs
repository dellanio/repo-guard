//! actionlint 1.7.12: leitura da saída JSON e mapeamento para o `actions`.
//!
//! Comando (Tarefa 0, Q6 e Q8): `-config-file <arquivo com {}> -shellcheck= -pyflakes= -no-color -format
//! {{json .}} <workflows>`, com a pasta de trabalho na cópia e os workflows relativos a ela. Cada argumento
//! vai direto ao processo, sem shell. Códigos de saída: 0 sem problema (`[]`), 1 com problema; os demais
//! são falha. `filepath` vem relativo à pasta de trabalho, com `/` ou `\`.

use super::workflow::{SCRIPT_INJECTION, coluna_da_chave};
use super::zizmor::texto_seguro;
use crate::i18n::{Msg, msg};
use serde::Deserialize;

/// Os argumentos antes do arquivo de configuração e dos workflows.
pub const ARG_CONFIG: &str = "-config-file";
/// Os argumentos depois do arquivo de configuração e antes dos workflows.
pub const ARGS: [&str; 5] = [
    "-shellcheck=",
    "-pyflakes=",
    "-no-color",
    "-format",
    "{{json .}}",
];
/// O conteúdo do arquivo de configuração: vazio, para a configuração do repositório não valer.
pub const CONFIG: &str = "{}\n";

/// Um problema apontado pelo actionlint, só com o que o repo-guard usa.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AchadoActionlint {
    /// `kind` (`expression`, `syntax-check`…), como a ferramenta o escreveu.
    pub tipo: String,
    /// `message`, primeira linha e curta (evidência).
    pub mensagem: String,
    /// `filepath`, como a ferramenta o escreveu.
    pub caminho: String,
    pub linha: Option<u32>,
}

/// O que o repo-guard faz com um problema do actionlint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destino {
    /// Crítica com este id de regra.
    Regra(&'static str),
    /// Workflow inválido: as verificações podem estar incompletas.
    ConferirAMao,
    /// Lint, não segurança.
    Descartado,
}

#[derive(Deserialize)]
struct Bruto {
    message: String,
    filepath: String,
    #[serde(default)]
    line: Option<u32>,
    kind: String,
}

/// Confere o código de saída e lê o JSON do stdout.
///
/// - sinal (`None`) ou código fora de 0 e 1: `Err`;
/// - stdout vazio ou JSON ilegível: `Err`;
/// - 0 com problemas, ou 1 sem nenhum: `Err` (o código não combina com a saída).
pub fn interpretar(codigo: Option<i32>, stdout: &[u8]) -> Result<Vec<AchadoActionlint>, Msg> {
    let codigo = codigo.ok_or_else(msg::engine_no_exit_code)?;
    if !matches!(codigo, 0 | 1) {
        return Err(msg::engine_exit_code_unexpected(codigo));
    }
    if stdout.iter().all(u8::is_ascii_whitespace) {
        return Err(msg::engine_output_invalid());
    }
    let brutos: Vec<Bruto> =
        serde_json::from_slice(stdout).map_err(|_| msg::engine_output_invalid())?;
    if (codigo == 0) != brutos.is_empty() {
        return Err(msg::actions_exit_code_mismatch(codigo, "actionlint"));
    }
    Ok(brutos
        .into_iter()
        .map(|b| AchadoActionlint {
            tipo: b.kind,
            mensagem: texto_seguro(&b.message),
            caminho: b.filepath,
            linha: b.line.filter(|l| *l > 0),
        })
        .collect())
}

/// - `expression` com "potentially untrusted" → `actions.script-injection` (a deduplicação do núcleo
///   junta com o `template-injection` do zizmor quando os dois apontam a mesma linha);
/// - `syntax-check` → `conferir_a_mao` (workflow inválido);
/// - o resto é descartado (lint, não segurança).
pub fn mapear(a: &AchadoActionlint) -> Destino {
    match a.tipo.as_str() {
        "expression" if a.mensagem.contains("potentially untrusted") => {
            Destino::Regra(SCRIPT_INJECTION)
        }
        "syntax-check" => Destino::ConferirAMao,
        _ => Destino::Descartado,
    }
}

/// A propriedade não confiável que a mensagem cita, entre as primeiras aspas
/// (`"github.event.issue.title" is potentially untrusted...`).
fn propriedade(mensagem: &str) -> Option<&str> {
    let resto = mensagem.split_once('"')?.1;
    let p = resto.split_once('"')?.0;
    (!p.is_empty()).then_some(p)
}

/// A linha da expressão de uma injeção que o actionlint apontou em `linha` (a do `run:`).
///
/// Num bloco `run: |` ou `run: >-`, o actionlint aponta a linha da chave e o zizmor a linha da expressão;
/// para os dois virarem uma crítica só, a linha é a primeira, da chave até o fim do bloco (linhas mais
/// recuadas que a chave), que tem `${{` e a propriedade citada na mensagem. Sem achar, fica `linha`.
pub fn linha_da_expressao(texto: &str, linha: u32, mensagem: &str) -> u32 {
    let Some(prop) = propriedade(mensagem) else {
        return linha;
    };
    let linhas: Vec<&str> = texto.lines().collect();
    let Some(inicio) = (linha as usize)
        .checked_sub(1)
        .filter(|i| *i < linhas.len())
    else {
        return linha;
    };
    let tem = |l: &str| l.contains("${{") && l.contains(prop);
    if tem(linhas[inicio]) {
        return linha;
    }
    let (col, _) = coluna_da_chave(linhas[inicio]);
    for (i, l) in linhas.iter().enumerate().skip(inicio + 1) {
        let l = l.trim_end_matches('\r');
        if l.trim().is_empty() {
            continue;
        }
        let recuo = l.len() - l.trim_start_matches(' ').len();
        if recuo <= col {
            break;
        }
        if tem(l) {
            return i as u32 + 1;
        }
    }
    linha
}
