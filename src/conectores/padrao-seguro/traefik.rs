//! Leitor de Traefik (YAML e TOML), por linhas: `insecureSkipVerify: true`, `minVersion`,
//! `maxVersion` e `curvePreferences`. Chaves sem diferenciar maiúsculas, como o Traefik.

use super::{Achado, PROTOCOLO_ANTIGO, VERIFICACAO_TLS, avaliar_grupos, externo};

const MAX_LINHAS_LISTA: usize = 64;

/// Tira comentário `#` fora de aspas.
fn sem_comentario(l: &str) -> &str {
    let mut aspas: Option<char> = None;
    let mut anterior_espaco = true;
    for (i, c) in l.char_indices() {
        match aspas {
            Some(q) => {
                if c == q {
                    aspas = None;
                }
            }
            None => match c {
                '"' | '\'' => aspas = Some(c),
                '#' if anterior_espaco => return &l[..i],
                _ => {}
            },
        }
        anterior_espaco = c.is_whitespace();
    }
    l
}

fn desaspar(v: &str) -> &str {
    v.trim().trim_matches(|c| matches!(c, '"' | '\''))
}

fn indentacao(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

/// Divide `chave: valor` ou `chave = valor` (também `- chave: valor`).
fn par(l: &str) -> Option<(String, &str)> {
    let l = l.trim_start();
    let l = l.strip_prefix("- ").unwrap_or(l);
    let i = l.find([':', '='])?;
    let chave = desaspar(&l[..i]).to_ascii_lowercase();
    if chave.is_empty() || chave.contains(char::is_whitespace) {
        return None;
    }
    Some((chave, l[i + 1..].trim()))
}

fn itens_da_lista(linhas: &[&str], i: usize, valor: &str, indent: usize) -> Vec<String> {
    let mut itens = Vec::new();
    let mut texto = valor.to_string();
    if texto.starts_with('[') {
        // Lista em fluxo (YAML) ou matriz do TOML, possivelmente em várias linhas.
        let mut j = i;
        while !texto.contains(']') && j + 1 < linhas.len() && j - i < MAX_LINHAS_LISTA {
            j += 1;
            texto.push(' ');
            texto.push_str(sem_comentario(linhas[j]));
        }
        let miolo = texto.trim_start_matches('[');
        let miolo = miolo.split(']').next().unwrap_or("");
        for p in miolo.split(',') {
            let p = desaspar(p);
            if !p.is_empty() {
                itens.push(p.to_string());
            }
        }
    } else if texto.is_empty() {
        // Lista em bloco: linhas `- item` logo abaixo.
        for l in linhas.iter().skip(i + 1).take(MAX_LINHAS_LISTA) {
            let l = sem_comentario(l);
            let t = l.trim();
            if t.is_empty() {
                continue;
            }
            match t.strip_prefix('-') {
                Some(item) if indentacao(l) >= indent => {
                    let item = desaspar(item);
                    if !item.is_empty() {
                        itens.push(item.to_string());
                    }
                }
                _ => break,
            }
        }
    }
    itens
}

pub(super) fn analisar(texto: &str) -> Vec<Achado> {
    let mut saida = Vec::new();
    let linhas: Vec<&str> = texto.lines().map(|l| l.trim_end_matches('\r')).collect();
    for (i, bruta) in linhas.iter().enumerate() {
        let linha = i as u32 + 1;
        let l = sem_comentario(bruta);
        let Some((chave, valor)) = par(l) else {
            continue;
        };
        let v = desaspar(valor);
        match chave.as_str() {
            "insecureskipverify" => {
                if externo(v) {
                    saida.push(Achado::externo("insecureSkipVerify", linha));
                } else if v.eq_ignore_ascii_case("true") {
                    saida.push(Achado::critica(
                        VERIFICACAO_TLS,
                        linha,
                        &["insecureSkipVerify", "true"],
                    ));
                }
            }
            "minversion" | "maxversion" => {
                let min = chave == "minversion";
                let nome = if min { "minVersion" } else { "maxVersion" };
                if externo(v) {
                    saida.push(Achado::externo(nome, linha));
                    continue;
                }
                let n = v.to_ascii_lowercase();
                let ruim = if min {
                    matches!(n.as_str(), "versiontls10" | "versiontls11")
                } else {
                    matches!(n.as_str(), "versiontls10" | "versiontls11" | "versiontls12")
                };
                if ruim {
                    saida.push(Achado::critica(PROTOCOLO_ANTIGO, linha, &[nome, v]));
                }
            }
            "curvepreferences" => {
                let itens = itens_da_lista(&linhas, i, valor, indentacao(l));
                let refs: Vec<&str> = itens.iter().map(String::as_str).collect();
                avaliar_grupos("curvePreferences", &refs, ", ", linha, &mut saida);
            }
            _ => {}
        }
    }
    saida
}
