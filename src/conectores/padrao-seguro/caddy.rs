//! Leitor de Caddyfile: `tls { curves ... }`, `tls { protocols <min> [<max>] }`,
//! `tls_insecure_skip_verify` e `tls_curves` (em `transport http`), mais `import` de caminho fora.

use super::{
    Achado, PROTOCOLO_ANTIGO, VERIFICACAO_TLS, avaliar_grupos, caminho_fora_da_raiz, externo,
    linhas_logicas,
};

fn versao_antiga(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "tls1.0" | "tls1.1")
}

/// Máximo que deixa o TLS 1.3 de fora.
fn versao_sem_tls13(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "tls1.0" | "tls1.1" | "tls1.2"
    )
}

pub(super) fn analisar(texto: &str, raiz: &str) -> Vec<Achado> {
    let mut saida = Vec::new();
    // Pilha de blocos abertos: o nome da diretiva que abriu cada `{`.
    let mut pilha: Vec<String> = Vec::new();
    for (linha, t) in linhas_logicas(texto, false) {
        let nome = t[0].to_ascii_lowercase();
        if nome == "}" {
            pilha.pop();
            continue;
        }
        let args = &t[1..];
        let em_tls = pilha.last().is_some_and(|b| b == "tls");
        let abre = t.last().is_some_and(|u| u == "{");
        let args_sem_chave: &[String] = if abre && !args.is_empty() {
            &args[..args.len() - 1]
        } else {
            args
        };
        match nome.as_str() {
            "tls_insecure_skip_verify" => {
                saida.push(Achado::critica(VERIFICACAO_TLS, linha, &[&t[0]]));
            }
            "tls_curves" => {
                let itens: Vec<&str> = args_sem_chave.iter().map(String::as_str).collect();
                avaliar_grupos(&t[0], &itens, " ", linha, &mut saida);
            }
            "curves" if em_tls => {
                let itens: Vec<&str> = args_sem_chave.iter().map(String::as_str).collect();
                avaliar_grupos(&t[0], &itens, " ", linha, &mut saida);
            }
            "protocols" if em_tls => {
                if let Some(min) = args_sem_chave.first() {
                    if externo(min) {
                        saida.push(Achado::externo(&t[0], linha));
                    } else if versao_antiga(min) {
                        saida.push(Achado::critica(PROTOCOLO_ANTIGO, linha, &[&t[0], min]));
                    }
                }
                if let Some(max) = args_sem_chave.get(1) {
                    if externo(max) {
                        saida.push(Achado::externo(&t[0], linha));
                    } else if versao_sem_tls13(max) {
                        saida.push(Achado::critica(
                            PROTOCOLO_ANTIGO,
                            linha,
                            &[&t[0], min_ou_vazio(args_sem_chave), max],
                        ));
                    }
                }
            }
            "import" => {
                if let Some(c) = args_sem_chave.first()
                    && (c.contains(['/', '\\']) || c.contains(':'))
                    && caminho_fora_da_raiz(raiz, c)
                {
                    saida.push(Achado::include_fora(&t[0], linha));
                }
            }
            _ => {}
        }
        if abre {
            pilha.push(nome);
        }
    }
    saida
}

fn min_ou_vazio(a: &[String]) -> &str {
    a.first().map_or("", String::as_str)
}
