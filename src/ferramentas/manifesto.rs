//! Esquema do `src/ferramentas/manifesto.yml` (§4.13 do desenho) e a validação dele.
//!
//! Como `src/conectores/esquema.rs`, este arquivo é compilado duas vezes: pelo `build.rs` (via `#[path]`),
//! que gera `FERRAMENTAS` e quebra o build num manifesto inválido, e pela biblioteca, para que a validação
//! seja testável. Por isso só usa `std`, `serde` e `serde_yaml_ng`, nunca `crate::`.
//!
//! Os valores do manifesto viram nomes de pasta (`<pasta>/<nome>/<versao>/<nome-base do membro>`) e URL de download,
//! então a validação é estrita: nada de `..`, barra, caminho absoluto, `http://` ou hash malformado.

use serde::Deserialize;
use std::collections::BTreeSet;

/// Plataformas aceitas em `platform:` e a variante de `Plataforma` que cada uma gera.
pub const PLATAFORMAS: &[(&str, &str)] = &[
    ("windows-x64", "WindowsX64"),
    ("linux-x64", "LinuxX64"),
    ("linux-arm64", "LinuxArm64"),
];

/// Formatos aceitos em `format:`, a variante de `FormatoPacote` e o sufixo que a URL precisa ter
/// (vazio: sem exigência; `binary` é o próprio executável, e a URL não precisa ter sufixo).
pub const FORMATOS: &[(&str, &str, &str)] = &[
    ("tar.gz", "TarGz", ".tar.gz"),
    ("zip", "Zip", ".zip"),
    ("binary", "Binario", ""),
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifesto {
    #[serde(rename = "tools")]
    pub ferramentas: Vec<FerramentaDecl>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FerramentaDecl {
    #[serde(rename = "name")]
    pub nome: String,
    #[serde(rename = "version")]
    pub versao: String,
    #[serde(rename = "packages")]
    pub pacotes: Vec<PacoteDecl>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacoteDecl {
    #[serde(rename = "platform")]
    pub plataforma: String,
    pub url: String,
    pub sha256: String,
    #[serde(rename = "format")]
    pub formato: String,
    #[serde(rename = "member")]
    pub membro: String,
    /// Arquivos da mesma pasta do membro, extraídos junto (as DLLs do Opengrep no Windows).
    #[serde(rename = "companions", default)]
    pub companheiros: Option<Vec<String>>,
}

/// Lê e valida o manifesto. O erro cita o arquivo e o campo, nunca só "inválido".
pub fn ler(arquivo: &str, texto: &str) -> Result<Manifesto, String> {
    let m: Manifesto = serde_yaml_ng::from_str(texto).map_err(|e| format!("{arquivo}: {e}"))?;
    validar(&m).map_err(|e| format!("{arquivo}: {e}"))?;
    Ok(m)
}

pub fn validar(m: &Manifesto) -> Result<(), String> {
    let mut nomes = BTreeSet::new();
    for (i, f) in m.ferramentas.iter().enumerate() {
        let campo = |c: &str| format!("field `tools[{i}].{c}`");
        if !nome_valido(&f.nome) {
            return Err(format!(
                "{}: `{}` is not a valid name (lowercase letters, digits and `-`, starting with a letter)",
                campo("name"),
                f.nome
            ));
        }
        if !nomes.insert(f.nome.as_str()) {
            return Err(format!("{}: `{}` is repeated", campo("name"), f.nome));
        }
        if !versao_valida(&f.versao) {
            return Err(format!(
                "{}: `{}` is not a valid version (letters, digits, `.`, `-` and `+`, no `..`)",
                campo("version"),
                f.versao
            ));
        }
        if f.pacotes.is_empty() {
            return Err(format!("{}: empty list", campo("packages")));
        }
        let mut plataformas = BTreeSet::new();
        for (j, p) in f.pacotes.iter().enumerate() {
            validar_pacote(p).map_err(|e| format!("field `tools[{i}].packages[{j}].{e}"))?;
            if !plataformas.insert(p.plataforma.as_str()) {
                return Err(format!(
                    "field `tools[{i}].packages[{j}].platform`: `{}` is repeated",
                    p.plataforma
                ));
            }
        }
    }
    Ok(())
}

/// Devolve `"<campo>`: <motivo>"` para o chamador completar o prefixo.
fn validar_pacote(p: &PacoteDecl) -> Result<(), String> {
    if !PLATAFORMAS.iter().any(|(n, _)| *n == p.plataforma) {
        let aceitas: Vec<&str> = PLATAFORMAS.iter().map(|(n, _)| *n).collect();
        return Err(format!(
            "platform`: `{}` is unknown; accepted: {}",
            p.plataforma,
            aceitas.join(", ")
        ));
    }
    let Some((_, _, sufixo)) = FORMATOS.iter().find(|(n, _, _)| *n == p.formato) else {
        let aceitos: Vec<&str> = FORMATOS.iter().map(|(n, _, _)| *n).collect();
        return Err(format!(
            "format`: `{}` is unknown; accepted: {}",
            p.formato,
            aceitos.join(", ")
        ));
    };
    if !p.url.starts_with("https://")
        || p.url.len() <= "https://".len()
        || p.url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "url`: `{}` must be `https://` and have no spaces",
            p.url
        ));
    }
    if !sufixo.is_empty() && !p.url.ends_with(sufixo) {
        return Err(format!(
            "format`: `{}` does not match the URL `{}` (expected the suffix `{sufixo}`)",
            p.formato, p.url
        ));
    }
    if p.sha256.len() != 64
        || !p
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(
            "sha256`: must have 64 lowercase hexadecimal digits (SHA-256 of the package)"
                .to_string(),
        );
    }
    let binario = p.formato == "binary";
    let partes: Vec<&str> = p.membro.split('/').collect();
    if partes.len() > 2
        || (binario && partes.len() > 1)
        || !partes.iter().all(|c| nome_arquivo_valido(c))
    {
        let regra = if binario {
            "a file name (no `/`, `\\`, `:` or `..`)"
        } else {
            "a file name at the package root, or `folder/file` (one folder; no `\\`, `:` or `..`)"
        };
        return Err(format!("member`: `{}` must be {regra}", p.membro));
    }
    let nome_base = partes.last().copied().unwrap_or_default();
    // No Windows o binário é executado direto (CreateProcess): só `.exe`. Um `.bat` ou `.cmd` passaria
    // pelo `cmd.exe`, que o repo-guard nunca usa.
    if p.plataforma.starts_with("windows-") && !nome_base.to_ascii_lowercase().ends_with(".exe") {
        return Err(format!(
            "member`: `{}` must end in `.exe` on platform `{}`",
            p.membro, p.plataforma
        ));
    }
    if let Some(companheiros) = &p.companheiros {
        if binario {
            return Err("companions`: not allowed with `format: binary`".to_string());
        }
        let mut vistos = BTreeSet::new();
        for c in companheiros {
            if !nome_arquivo_valido(c) {
                return Err(format!(
                    "companions`: `{c}` must be a file name (no `/`, `\\`, `:` or `..`)"
                ));
            }
            if c == nome_base || !vistos.insert(c.as_str()) {
                return Err(format!("companions`: `{c}` is repeated"));
            }
        }
    }
    Ok(())
}

fn nome_valido(s: &str) -> bool {
    let mut cs = s.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_lowercase())
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn versao_valida(s: &str) -> bool {
    let mut cs = s.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_alphanumeric())
        && cs.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        && !s.contains("..")
}

fn nome_arquivo_valido(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.contains("..")
        && s.chars().all(|c| {
            !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
}
