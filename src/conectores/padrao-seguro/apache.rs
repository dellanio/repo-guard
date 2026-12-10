//! Leitor de Apache httpd: `SSLProtocol`, `SSLProxyProtocol`, `SSLOpenSSLConfCmd Groups|Curves`,
//! `SSLProxyVerify`, `SSLProxyCheckPeer*` e `Include`.
//!
//! `SSLProtocol all` não é crítica (decisão do registro de viabilidade): só protocolo antigo
//! nomeado de forma explícita (`+TLSv1`, `TLSv1.1`...) ou lista que deixa o TLS 1.3 de fora.

use super::{
    Achado, PROTOCOLO_ANTIGO, VERIFICACAO_TLS, avaliar_grupos, caminho_fora_da_raiz, externo,
    linhas_logicas,
};

fn antigo(nome: &str) -> bool {
    matches!(
        nome.to_ascii_lowercase().as_str(),
        "sslv2" | "sslv3" | "tlsv1" | "tlsv1.0" | "tlsv1.1"
    )
}

/// Avalia `[+|-]protocolo ...`. Sem nenhum token com `+`/`-` a lista é absoluta (parte do vazio);
/// com sinais, parte do padrão (`all -SSLv3`: TLS 1.3 ligado e nenhum antigo nomeado).
fn avaliar_protocolos(diretiva: &str, args: &[String], linha: u32, saida: &mut Vec<Achado>) {
    let literais: Vec<&String> = args.iter().filter(|a| !externo(a)).collect();
    let tem_externo = literais.len() != args.len();
    let absoluta = literais.iter().any(|a| !a.starts_with(['+', '-']));
    let mut tls13 = !absoluta;
    let mut antigos: Vec<String> = Vec::new();
    for a in &literais {
        let (sinal, nome) = match a.strip_prefix('+') {
            Some(n) => (true, n),
            None => match a.strip_prefix('-') {
                Some(n) => (false, n),
                None => (true, a.as_str()),
            },
        };
        let n = nome.to_ascii_lowercase();
        if n == "all" {
            // `all` liga o TLS 1.3, mas não conta como protocolo antigo nomeado.
            tls13 = sinal;
            if !sinal {
                antigos.clear();
            }
        } else if n == "tlsv1.3" {
            tls13 = sinal;
        } else if antigo(&n) {
            if sinal {
                if !antigos.contains(&n) {
                    antigos.push(nome.to_string());
                }
            } else {
                antigos.retain(|x| !x.eq_ignore_ascii_case(nome));
            }
        }
    }
    if let Some(p) = antigos.first() {
        saida.push(Achado::critica(PROTOCOLO_ANTIGO, linha, &[diretiva, p]));
    } else if !tem_externo && !literais.is_empty() && !tls13 {
        saida.push(Achado::critica(
            PROTOCOLO_ANTIGO,
            linha,
            &[diretiva, &args.join(" "), "(sem TLSv1.3)"],
        ));
    }
    if tem_externo {
        saida.push(Achado::externo(diretiva, linha));
    }
}

pub(super) fn analisar(texto: &str, raiz: &str) -> Vec<Achado> {
    let mut saida = Vec::new();
    for (linha, t) in linhas_logicas(texto, true) {
        let nome = t[0].to_ascii_lowercase();
        let args = &t[1..];
        match nome.as_str() {
            "sslprotocol" | "sslproxyprotocol" => {
                avaliar_protocolos(&t[0], args, linha, &mut saida);
            }
            "sslopensslconfcmd" => {
                if args.len() >= 2
                    && matches!(args[0].to_ascii_lowercase().as_str(), "groups" | "curves")
                {
                    let itens: Vec<&str> = args[1].split(':').collect();
                    avaliar_grupos(&t[0], &itens, ":", linha, &mut saida);
                }
            }
            "sslproxyverify" => {
                if let Some(v) = args.first() {
                    if externo(v) {
                        saida.push(Achado::externo(&t[0], linha));
                    } else if matches!(v.to_ascii_lowercase().as_str(), "none" | "optional_no_ca") {
                        saida.push(Achado::critica(VERIFICACAO_TLS, linha, &[&t[0], v]));
                    }
                }
            }
            "sslproxycheckpeername" | "sslproxycheckpeercn" | "sslproxycheckpeerexpire" => {
                if let Some(v) = args.first() {
                    if externo(v) {
                        saida.push(Achado::externo(&t[0], linha));
                    } else if v.eq_ignore_ascii_case("off") {
                        saida.push(Achado::critica(VERIFICACAO_TLS, linha, &[&t[0], v]));
                    }
                }
            }
            "include" | "includeoptional" => {
                if let Some(c) = args.first()
                    && caminho_fora_da_raiz(raiz, c)
                {
                    saida.push(Achado::include_fora(&t[0], linha));
                }
            }
            _ => {}
        }
    }
    saida
}
