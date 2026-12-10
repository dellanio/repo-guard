//! Leitor de nginx: `ssl_protocols` e variantes de upstream, `ssl_ecdh_curve`,
//! `ssl_conf_command Groups|Curves` e `*_ssl_verify off`.

use super::{
    Achado, PROTOCOLO_ANTIGO, VERIFICACAO_TLS, avaliar_grupos, caminho_fora_da_raiz, externo,
};

/// Divide o texto em declarações (`diretiva arg arg;`), com a linha do primeiro token. Chaves
/// encerram a declaração (o nome do bloco). Comentário `#` só no começo de um token; aspas agrupam.
fn declaracoes(texto: &str) -> Vec<(u32, Vec<String>)> {
    let mut saida = Vec::new();
    let mut tokens: Vec<String> = Vec::new();
    let mut atual = String::new();
    let mut tem = false;
    let mut aspas: Option<char> = None;
    let mut em_variavel = false;
    let mut linha = 1u32;
    let mut inicio = 1u32;
    let mut it = texto.chars().peekable();

    fn fechar(tokens: &mut Vec<String>, atual: &mut String, tem: &mut bool) {
        if *tem {
            tokens.push(std::mem::take(atual));
            *tem = false;
        }
    }

    while let Some(c) = it.next() {
        if c == '\n' {
            linha += 1;
        }
        if let Some(q) = aspas {
            if c == q {
                aspas = None;
            } else if c == '\\' && it.peek().is_some() {
                let p = it.next().unwrap_or('\\');
                if p == '\n' {
                    linha += 1;
                }
                atual.push(p);
            } else {
                atual.push(c);
            }
            continue;
        }
        if em_variavel {
            atual.push(c);
            if c == '}' {
                em_variavel = false;
            }
            continue;
        }
        match c {
            '#' if !tem => {
                while it.peek().is_some_and(|&n| n != '\n') {
                    it.next();
                }
            }
            '"' | '\'' => {
                if tokens.is_empty() && !tem {
                    inicio = linha;
                }
                aspas = Some(c);
                tem = true;
            }
            '{' if atual.ends_with('$') => {
                atual.push(c);
                em_variavel = true;
            }
            ';' | '{' | '}' => {
                fechar(&mut tokens, &mut atual, &mut tem);
                if !tokens.is_empty() {
                    saida.push((inicio, std::mem::take(&mut tokens)));
                }
            }
            c if c.is_whitespace() => fechar(&mut tokens, &mut atual, &mut tem),
            c => {
                if tokens.is_empty() && !tem {
                    inicio = linha;
                }
                atual.push(c);
                tem = true;
            }
        }
    }
    saida
}

fn protocolo_antigo(p: &str) -> bool {
    matches!(
        p.to_ascii_lowercase().as_str(),
        "sslv2" | "sslv3" | "tlsv1" | "tlsv1.0" | "tlsv1.1"
    )
}

fn avaliar_protocolos(diretiva: &str, args: &[String], linha: u32, saida: &mut Vec<Achado>) {
    let literais: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !externo(a))
        .collect();
    let tem_externo = literais.len() != args.len();
    if let Some(antigo) = literais.iter().find(|p| protocolo_antigo(p)) {
        saida.push(Achado::critica(
            PROTOCOLO_ANTIGO,
            linha,
            &[diretiva, antigo],
        ));
    } else if !tem_externo
        && !literais.is_empty()
        && !literais.iter().any(|p| p.eq_ignore_ascii_case("tlsv1.3"))
    {
        saida.push(Achado::critica(
            PROTOCOLO_ANTIGO,
            linha,
            &[diretiva, &literais.join(" "), "(sem TLSv1.3)"],
        ));
    }
    if tem_externo {
        saida.push(Achado::externo(diretiva, linha));
    }
}

pub(super) fn analisar(texto: &str, raiz: &str) -> Vec<Achado> {
    let mut saida = Vec::new();
    for (linha, t) in declaracoes(texto) {
        let nome = t[0].to_ascii_lowercase();
        let args = &t[1..];
        match nome.as_str() {
            "ssl_protocols"
            | "proxy_ssl_protocols"
            | "grpc_ssl_protocols"
            | "uwsgi_ssl_protocols" => avaliar_protocolos(&t[0], args, linha, &mut saida),
            "ssl_ecdh_curve" => {
                // `auto` é o padrão do nginx (registro §4): escrevê-lo não é regressão.
                if let Some(lista) = args.first().filter(|l| !l.eq_ignore_ascii_case("auto")) {
                    let itens: Vec<&str> = lista.split(':').collect();
                    avaliar_grupos(&t[0], &itens, ":", linha, &mut saida);
                }
            }
            "ssl_conf_command" => {
                if args.len() >= 2
                    && matches!(args[0].to_ascii_lowercase().as_str(), "groups" | "curves")
                {
                    let itens: Vec<&str> = args[1].split(':').collect();
                    avaliar_grupos(&t[0], &itens, ":", linha, &mut saida);
                }
            }
            "proxy_ssl_verify" | "grpc_ssl_verify" | "uwsgi_ssl_verify" => {
                if let Some(v) = args.first() {
                    if externo(v) {
                        saida.push(Achado::externo(&t[0], linha));
                    } else if v.eq_ignore_ascii_case("off") {
                        saida.push(Achado::critica(VERIFICACAO_TLS, linha, &[&t[0], v]));
                    }
                }
            }
            "include" => {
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
