//! Versão do código: `versionCode` e `versionName` do `defaultConfig` do módulo de app, lidos como texto
//! do `build.gradle(.kts)` (o Gradle nunca roda). Só literais contam; valor vindo de variável fica
//! desconhecido.

use crate::escopo::Escopo;
use regex::Regex;
use std::sync::OnceLock;

/// O que o código declara.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersaoCodigo {
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    /// O `build.gradle(.kts)` lido.
    pub arquivo: String,
}

fn re_codigo() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?m)^\s*versionCode\s*(?:=\s*)?(\d{1,10})\s*(?://.*)?$").expect("regex")
    })
}

fn re_nome() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"(?m)^\s*versionName\s*(?:=\s*)?["']([^"'$\r\n]{1,100})["']\s*(?://.*)?$"#)
            .expect("regex")
    })
}

/// O conteúdo entre as chaves do primeiro `defaultConfig { ... }`.
fn bloco_default_config(texto: &str) -> Option<&str> {
    let ini = texto.find("defaultConfig")?;
    let depois = &texto[ini + "defaultConfig".len()..];
    let abre = depois.find('{')?;
    if !depois[..abre].trim().is_empty() {
        return None;
    }
    let corpo = &depois[abre + 1..];
    let mut nivel = 1usize;
    for (i, c) in corpo.char_indices() {
        match c {
            '{' => nivel += 1,
            '}' => {
                nivel -= 1;
                if nivel == 0 {
                    return Some(&corpo[..i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// `versionCode` e `versionName` literais do `defaultConfig` (Groovy ou Kotlin DSL).
pub fn ler_default_config(texto: &str) -> (Option<i64>, Option<String>) {
    let Some(b) = bloco_default_config(texto) else {
        return (None, None);
    };
    let codigo = re_codigo()
        .captures(b)
        .and_then(|c| c.get(1)?.as_str().parse().ok());
    let nome = re_nome()
        .captures(b)
        .and_then(|c| Some(c.get(1)?.as_str().to_string()));
    (codigo, nome)
}

fn e_gradle(caminho: &str) -> bool {
    let nome = caminho.rsplit('/').next().unwrap_or(caminho);
    nome == "build.gradle" || nome == "build.gradle.kts"
}

/// A versão do módulo de app (o `build.gradle(.kts)` que aplica `com.android.application`). Mais de um
/// módulo de app com versões diferentes, ou nenhuma versão literal, dá `None`.
pub fn versao_do_codigo(escopo: &Escopo) -> Option<VersaoCodigo> {
    let mut achadas: Vec<VersaoCodigo> = Vec::new();
    let arquivos = escopo.rastreados.iter().chain(escopo.nao_rastreados.iter());
    for caminho in arquivos.filter(|c| e_gradle(c)).take(200) {
        let Some(bytes) = escopo.ler(caminho) else {
            continue;
        };
        let texto = String::from_utf8_lossy(&bytes);
        if !texto.contains("com.android.application") {
            continue;
        }
        let (version_code, version_name) = ler_default_config(&texto);
        if version_code.is_none() && version_name.is_none() {
            continue;
        }
        achadas.push(VersaoCodigo {
            version_code,
            version_name,
            arquivo: caminho.clone(),
        });
    }
    let primeira = achadas.first()?.clone();
    achadas
        .iter()
        .all(|v| v.version_code == primeira.version_code && v.version_name == primeira.version_name)
        .then_some(primeira)
}

/// Resultado da comparação entre o artefato e o código.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Defasagem {
    EmDia,
    /// Textos da versão do artefato e do código (`1.0.7 (7)`).
    Defasado {
        artefato: String,
        codigo: String,
    },
    /// Um dos lados não tem versão comparável.
    Desconhecida,
}

fn rotulo(codigo: Option<i64>, nome: Option<&str>) -> String {
    match (nome, codigo) {
        (Some(n), Some(c)) => format!("{n} ({c})"),
        (Some(n), None) => n.to_string(),
        (None, Some(c)) => format!("({c})"),
        (None, None) => "?".to_string(),
    }
}

/// `versionCode` decide quando os dois lados o têm; senão, `versionName` diferente.
pub fn comparar(art_codigo: Option<i64>, art_nome: Option<&str>, cod: &VersaoCodigo) -> Defasagem {
    let defasado = match (art_codigo, cod.version_code) {
        (Some(a), Some(c)) => a < c,
        _ => match (art_nome, cod.version_name.as_deref()) {
            (Some(a), Some(c)) => a != c,
            _ => return Defasagem::Desconhecida,
        },
    };
    if defasado {
        Defasagem::Defasado {
            artefato: rotulo(art_codigo, art_nome),
            codigo: rotulo(cod.version_code, cod.version_name.as_deref()),
        }
    } else {
        Defasagem::EmDia
    }
}
