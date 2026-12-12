//! Trechos CC-BY-SA sem atribuição (`licenses.cc-by-sa-without-attribution`). Lê os arquivos de texto
//! de documentação e de código do escopo, procura o marcador da licença e confere se há atribuição por
//! perto.

use crate::conectores::padrao_seguro::codigo_conferido;
use crate::escopo::Escopo;
use crate::i18n::{Msg, msg};
use std::collections::BTreeSet;

/// Extensões de documento lidas, além do código que o `secure-defaults` confere.
const DOCUMENTOS: &[&str] = &["md", "markdown", "txt", "rst", "adoc", "html", "htm"];

/// Maior arquivo lido, em bytes.
const LIMITE_BYTES: u64 = 1024 * 1024;

/// Quantos bytes do início são examinados atrás de um byte NUL (arquivo binário).
const BYTES_DO_INICIO: usize = 8 * 1024;

/// Quantas linhas antes e depois do marcador contam para a atribuição.
const LINHAS_AO_REDOR: usize = 3;

/// Palavras (e o símbolo) que indicam atribuição, no início de uma palavra: `authors` e `sources` valem.
const PALAVRAS_DE_ATRIBUICAO: &[&str] = &[
    "author",
    "autor",
    "source",
    "fonte",
    "attribution",
    "atribuição",
    "atribuicao",
    "copyright",
];

/// Um marcador sem atribuição: arquivo, linha (a partir de 1) e o trecho que casou.
#[derive(Debug, PartialEq, Eq)]
pub struct SemAtribuicao {
    pub arquivo: String,
    pub linha: u32,
    pub marcador: String,
}

/// O resultado da varredura: os achados e quantos arquivos foram lidos.
#[derive(Debug, Default)]
pub struct Varredura {
    pub achados: Vec<SemAtribuicao>,
    pub lidos: Vec<String>,
    /// Arquivos de texto candidatos que não foram lidos (grandes demais ou ilegíveis). Binário não entra.
    pub fora: Vec<(String, Msg)>,
}

fn e_palavra(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Um arquivo que a varredura lê: documento ou código, fora os `.texto` embutidos.
fn e_candidato(caminho: &str) -> bool {
    let nome = caminho.rsplit('/').next().unwrap_or(caminho);
    let Some((_, ext)) = nome.rsplit_once('.') else {
        return false;
    };
    let ext = ext.to_ascii_lowercase();
    ext != "texto" && (DOCUMENTOS.contains(&ext.as_str()) || codigo_conferido(caminho))
}

/// O marcador `cc-by-sa` (separado por hífen ou espaço, sem diferenciar maiúsculas, como palavra) ou o
/// endereço `creativecommons.org/licenses/by-sa`. Devolve o trecho que casou, em minúsculas.
fn marcador(linha: &str) -> Option<String> {
    let l = linha.to_ascii_lowercase();
    if l.contains("creativecommons.org/licenses/by-sa") {
        return Some("creativecommons.org/licenses/by-sa".to_string());
    }
    let b = l.as_bytes();
    let mut ini = 0;
    while let Some(p) = l[ini..].find("cc") {
        let a = ini + p;
        ini = a + 2;
        let antes_ok = !l[..a].chars().next_back().is_some_and(e_palavra);
        let sep = |i: usize| matches!(b.get(i), Some(b'-' | b' '));
        let ok = antes_ok
            && sep(a + 2)
            && l[a + 3..].starts_with("by")
            && sep(a + 5)
            && l[a + 6..].starts_with("sa")
            && !l[a + 8..].chars().next().is_some_and(e_palavra);
        if ok {
            return Some(l[a..a + 8].replace(' ', "-"));
        }
    }
    None
}

/// Os hosts dos endereços `http://` e `https://` da linha.
fn hosts(linha: &str) -> Vec<String> {
    let l = linha.to_ascii_lowercase();
    let mut v = Vec::new();
    for esquema in ["http://", "https://"] {
        let mut ini = 0;
        while let Some(p) = l[ini..].find(esquema) {
            let a = ini + p + esquema.len();
            ini = a;
            let host: String = l[a..]
                .chars()
                .take_while(|c| {
                    !c.is_whitespace()
                        && !matches!(
                            c,
                            '/' | '?' | '#' | ':' | ')' | '>' | ']' | '"' | '\'' | '<' | ','
                        )
                })
                .collect();
            if !host.is_empty() {
                v.push(host);
            }
        }
    }
    v
}

fn e_da_creative_commons(host: &str) -> bool {
    host == "creativecommons.org" || host.ends_with(".creativecommons.org")
}

/// A linha traz atribuição: um endereço de outro host que não o da Creative Commons, o símbolo `©` ou
/// uma das palavras de atribuição.
fn tem_atribuicao(linha: &str) -> bool {
    if hosts(linha).iter().any(|h| !e_da_creative_commons(h)) || linha.contains('©') {
        return true;
    }
    let l = linha.to_lowercase();
    PALAVRAS_DE_ATRIBUICAO.iter().any(|p| {
        l.match_indices(p)
            .any(|(i, _)| !l[..i].chars().next_back().is_some_and(e_palavra))
    })
}

/// Os marcadores sem atribuição de um texto: `(linha, trecho)`.
pub fn achar_sem_atribuicao(texto: &str) -> Vec<(u32, String)> {
    let linhas: Vec<&str> = texto.lines().collect();
    let mut saida = Vec::new();
    for (i, l) in linhas.iter().enumerate() {
        let Some(m) = marcador(l) else {
            continue;
        };
        let de = i.saturating_sub(LINHAS_AO_REDOR);
        let ate = (i + LINHAS_AO_REDOR + 1).min(linhas.len());
        if !linhas[de..ate].iter().any(|x| tem_atribuicao(x)) {
            saida.push((i as u32 + 1, m));
        }
    }
    saida
}

/// Varre os arquivos do escopo. `licencas` são os arquivos de licença da raiz, que ficam de fora.
pub fn varrer(escopo: &Escopo, arquivos: &[String], licencas: &[String]) -> Varredura {
    let fora: BTreeSet<&str> = licencas.iter().map(String::as_str).collect();
    let mut v = Varredura::default();
    for arq in arquivos {
        if fora.contains(arq.as_str()) || !e_candidato(arq) {
            continue;
        }
        match escopo.metadados(arq) {
            Ok(m) if m.is_file() && m.len() > LIMITE_BYTES => {
                v.fora.push((arq.clone(), msg::coverage_too_large()));
                continue;
            }
            Ok(m) if m.is_file() => {}
            _ => {
                v.fora.push((arq.clone(), msg::coverage_unreadable()));
                continue;
            }
        }
        let Some(bytes) = escopo.ler(arq) else {
            v.fora.push((arq.clone(), msg::coverage_unreadable()));
            continue;
        };
        if bytes[..bytes.len().min(BYTES_DO_INICIO)].contains(&0) {
            continue;
        }
        v.lidos.push(arq.clone());
        for (linha, marcador) in achar_sem_atribuicao(&String::from_utf8_lossy(&bytes)) {
            v.achados.push(SemAtribuicao {
                arquivo: arq.clone(),
                linha,
                marcador,
            });
        }
    }
    v
}
