//! Leitor de HAProxy: `verify none` em linha `server`/`default-server` e `ssl-server-verify none`
//! (alto); `curves`, `ssl-default-*-curves`, `ssl-min-ver`, `ssl-max-ver`, `force-*` e `no-tlsv13`.
//! `verify none` em linha `bind` não é crítica: ali `verify` trata o certificado do cliente.

use super::{Achado, PROTOCOLO_ANTIGO, VERIFICACAO_TLS, avaliar_grupos, externo, linhas_logicas};

fn versao_antiga(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "sslv3" | "tlsv1.0" | "tlsv1.1"
    )
}

/// `ssl-max-ver` que deixa o TLS 1.3 de fora.
fn versao_sem_tls13(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "sslv3" | "tlsv1.0" | "tlsv1.1" | "tlsv1.2"
    )
}

/// Varre as opções de uma linha (`bind`, `server`, `default-server`, `ssl-default-*-options`).
fn opcoes(t: &[String], linha: u32, verificacao: bool, saida: &mut Vec<Achado>) {
    let dir = &t[0];
    let mut i = 1;
    while i < t.len() {
        let chave = t[i].to_ascii_lowercase();
        let valor = t.get(i + 1);
        match chave.as_str() {
            "verify" if verificacao => {
                if let Some(v) = valor {
                    if externo(v) {
                        saida.push(Achado::externo("verify", linha));
                    } else if v.eq_ignore_ascii_case("none") {
                        saida.push(Achado::critica(
                            VERIFICACAO_TLS,
                            linha,
                            &[dir, "verify none"],
                        ));
                    }
                }
                i += 1;
            }
            "curves" => {
                if let Some(v) = valor {
                    let itens: Vec<&str> = v.split(':').collect();
                    avaliar_grupos("curves", &itens, ":", linha, saida);
                }
                i += 1;
            }
            "ssl-min-ver" | "ssl-max-ver" => {
                if let Some(v) = valor {
                    let min = chave == "ssl-min-ver";
                    if externo(v) {
                        saida.push(Achado::externo(&chave, linha));
                    } else if (min && versao_antiga(v)) || (!min && versao_sem_tls13(v)) {
                        saida.push(Achado::critica(PROTOCOLO_ANTIGO, linha, &[&chave, v]));
                    }
                }
                i += 1;
            }
            "force-sslv3" | "force-tlsv10" | "force-tlsv11" | "force-tlsv12" | "no-tlsv13" => {
                saida.push(Achado::critica(PROTOCOLO_ANTIGO, linha, &[&chave]));
            }
            _ => {}
        }
        i += 1;
    }
}

pub(super) fn analisar(texto: &str) -> Vec<Achado> {
    let mut saida = Vec::new();
    for (linha, t) in linhas_logicas(texto, true) {
        let nome = t[0].to_ascii_lowercase();
        match nome.as_str() {
            "server" | "default-server" | "server-template" => opcoes(&t, linha, true, &mut saida),
            "bind" | "ssl-default-bind-options" | "ssl-default-server-options" => {
                opcoes(&t, linha, false, &mut saida);
            }
            "ssl-default-bind-curves" | "ssl-default-server-curves" => {
                if let Some(v) = t.get(1) {
                    let itens: Vec<&str> = v.split(':').collect();
                    avaliar_grupos(&t[0], &itens, ":", linha, &mut saida);
                }
            }
            "ssl-server-verify" => {
                if let Some(v) = t.get(1) {
                    if externo(v) {
                        saida.push(Achado::externo(&t[0], linha));
                    } else if v.eq_ignore_ascii_case("none") {
                        saida.push(Achado::critica(VERIFICACAO_TLS, linha, &[&t[0], v]));
                    }
                }
            }
            _ => {}
        }
    }
    saida
}
