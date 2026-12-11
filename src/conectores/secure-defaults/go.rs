//! Leitor de `godebug` no `go.mod`/`go.work` e de `//go:debug` em arquivos do pacote `main`.
//!
//! Chaves e valores vêm do registro de viabilidade (go.dev/doc/godebug). As chaves já removidas
//! (`tlsrsakex`, `tls3des`, `tls10server`, `tlsunsafeekm`, `x509sha1`) ainda enfraquecem build com
//! toolchain antiga e quebram o build em toolchain nova: são acusadas com a mensagem
//! `secure-defaults.removed_key` ("chave removida; remova a linha").

use super::{Achado, GODEBUG, evidencia};
use crate::i18n::msg;
use crate::modelo::Evidencia;

/// Pares `chave=valor` que enfraquecem; o `bool` marca chave removida da toolchain.
const FRACOS: [(&str, &str, bool); 10] = [
    ("tlsmlkem", "0", false),
    ("tlssecpmlkem", "0", false),
    ("tlssha1", "1", false),
    ("x509negativeserial", "1", false),
    ("x509sha256skid", "0", false),
    ("tlsrsakex", "1", true),
    ("tls3des", "1", true),
    ("tls10server", "1", true),
    ("tlsunsafeekm", "1", true),
    ("x509sha1", "1", true),
];

/// `Some(removida)` se `chave=valor` enfraquece.
fn enfraquece(chave: &str, valor: &str) -> Option<bool> {
    let c = chave.to_ascii_lowercase();
    if c == "tlsmaxrsasize" {
        return valor
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 8192)
            .map(|_| false);
    }
    FRACOS
        .iter()
        .find(|(k, v, _)| *k == c && *v == valor)
        .map(|(_, _, removida)| *removida)
}

/// Avalia uma entrada `chave=valor` já sem aspas.
fn avaliar(prefixo: &str, entrada: &str, linha: u32, saida: &mut Vec<Achado>) {
    let Some((chave, valor)) = entrada.split_once('=') else {
        return;
    };
    let (chave, valor) = (chave.trim(), valor.trim());
    if let Some(removida) = enfraquece(chave, valor) {
        let par = format!("{chave}={valor}");
        let texto = evidencia(&[prefixo, par.as_str()]);
        let evidencia = if removida {
            Evidencia::msg(msg::secure_defaults_removed_key(texto))
        } else {
            Evidencia::texto(texto)
        };
        saida.push(Achado::Critica {
            regra: GODEBUG,
            linha,
            evidencia,
        });
    }
}

/// Tira `// comentário` fora de aspas.
fn sem_comentario(l: &str) -> &str {
    let mut aspas: Option<char> = None;
    let mut ant_barra = false;
    for (i, c) in l.char_indices() {
        match aspas {
            Some(q) => {
                if c == q {
                    aspas = None;
                }
            }
            None => match c {
                '"' | '`' => aspas = Some(c),
                '/' if ant_barra => return &l[..i - 1],
                _ => {}
            },
        }
        ant_barra = c == '/' && aspas.is_none() && !ant_barra;
    }
    l
}

fn desaspar(s: &str) -> &str {
    s.trim().trim_matches(|c| matches!(c, '"' | '`'))
}

/// Linhas `godebug` do `go.mod` ou do `go.work`: `godebug k=v` e bloco `godebug ( ... )`.
pub(super) fn analisar_godebug(texto: &str) -> Vec<Achado> {
    let mut saida = Vec::new();
    let mut bloco_godebug = false;
    let mut bloco_outro = false;
    for (i, bruta) in texto.lines().enumerate() {
        let linha = i as u32 + 1;
        let l = sem_comentario(bruta).trim();
        if l.is_empty() {
            continue;
        }
        if bloco_godebug || bloco_outro {
            if l == ")" {
                bloco_godebug = false;
                bloco_outro = false;
            } else if bloco_godebug {
                avaliar("godebug", desaspar(l), linha, &mut saida);
            }
            continue;
        }
        let (palavra, resto) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
        let resto = resto.trim();
        if resto == "(" {
            if palavra == "godebug" {
                bloco_godebug = true;
            } else {
                bloco_outro = true;
            }
        } else if palavra == "godebug" {
            avaliar("godebug", desaspar(resto), linha, &mut saida);
        }
    }
    saida
}

/// `//go:debug chave=valor` antes de `package`, em pacote `main` (ou em `*_test.go`).
pub(super) fn analisar_fonte(caminho: &str, texto: &str) -> Vec<Achado> {
    let mut candidatos: Vec<(u32, &str)> = Vec::new();
    let mut em_bloco = false;
    let mut pacote: Option<&str> = None;
    for (i, bruta) in texto.lines().enumerate() {
        let linha = i as u32 + 1;
        let l = bruta.trim_end_matches('\r');
        if em_bloco {
            if let Some((_, resto)) = l.split_once("*/") {
                em_bloco = false;
                if !resto.trim().is_empty() && !resto.trim_start().starts_with("//") {
                    pacote = resto.trim().strip_prefix("package ");
                    break;
                }
            }
            continue;
        }
        if let Some(d) = l.strip_prefix("//go:debug") {
            if d.starts_with([' ', '\t']) {
                candidatos.push((linha, d.trim()));
            }
            continue;
        }
        let t = l.trim();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        if t.starts_with("/*") {
            em_bloco = !t.contains("*/");
            continue;
        }
        pacote = t.strip_prefix("package ");
        break;
    }
    let nome = pacote.map(|p| {
        p.split(|c: char| c.is_whitespace() || c == ';')
            .next()
            .unwrap_or("")
    });
    let vale = nome == Some("main") || (nome.is_some() && caminho.ends_with("_test.go"));
    let mut saida = Vec::new();
    if vale {
        for (linha, entrada) in candidatos {
            avaliar("//go:debug", entrada, linha, &mut saida);
        }
    }
    saida
}
