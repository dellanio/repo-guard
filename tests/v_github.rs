//! Conector `github` (§4.5): alvo, token, cliente da API e as verificações, sempre contra respostas
//! montadas aqui (`ClienteFalso`). Nenhum teste toca a rede nem usa token real.

use repoguard::conectores::github::alvo::Alvo;
use repoguard::conectores::github::http::{Token, resolver_token};

/// Valor de token falso: único, para a busca literal nas saídas.
const TOKEN_FALSO: &str = "TOKEN-FALSO-DE-TESTE-repoguard-0001";

// ---- Alvo ----

#[test]
fn alvo_aceita_dono_e_repositorio() {
    let a = Alvo::ler("dellanio/repo-guard").unwrap();
    assert_eq!(a.dono(), "dellanio");
    assert_eq!(a.repo(), "repo-guard");
    assert_eq!(a.to_string(), "dellanio/repo-guard");
    assert!(Alvo::ler("Org-1/x.y_z").is_ok());
}

#[test]
fn alvo_recusa_formato_invalido() {
    for ruim in [
        "",
        "dono",
        "dono/",
        "/repo",
        "a/b/c",
        "dono/..",
        "dono/.",
        "-dono/repo",
        "dono/re po",
        "dono/repo?x=1",
        "https://github.com/dono/repo",
        "dono\\repo",
        "do..no/repo",
    ] {
        assert!(Alvo::ler(ruim).is_err(), "{ruim:?} devia ser recusado");
    }
}

// ---- Token ----

fn sem_variaveis(_: &str) -> Option<String> {
    None
}

#[test]
fn token_segue_a_ordem_gh_token_github_token_gh() {
    let ambos = |n: &str| match n {
        "GH_TOKEN" => Some("primeiro".to_string()),
        "GITHUB_TOKEN" => Some("segundo".to_string()),
        _ => None,
    };
    let gh_chamado = std::cell::Cell::new(false);
    let gh = || {
        gh_chamado.set(true);
        Some("terceiro".to_string())
    };
    assert_eq!(resolver_token(&ambos, &gh).unwrap().valor(), "primeiro");
    assert!(!gh_chamado.get(), "com variável, o gh não roda");

    let so_github = |n: &str| (n == "GITHUB_TOKEN").then(|| "segundo".to_string());
    assert_eq!(resolver_token(&so_github, &gh).unwrap().valor(), "segundo");

    assert_eq!(
        resolver_token(&sem_variaveis, &gh).unwrap().valor(),
        "terceiro"
    );
    assert!(resolver_token(&sem_variaveis, &|| None).is_none());
}

#[test]
fn token_vazio_ou_com_caractere_estranho_e_descartado() {
    let vazio = |n: &str| (n == "GH_TOKEN").then(|| "   ".to_string());
    assert_eq!(
        resolver_token(&vazio, &|| Some(" do-gh \n".to_string()))
            .unwrap()
            .valor(),
        "do-gh"
    );
    let quebra = |n: &str| (n == "GH_TOKEN").then(|| "abc\r\nX-Injetado: 1".to_string());
    assert!(resolver_token(&quebra, &|| None).is_none());
    let espaco = |n: &str| (n == "GH_TOKEN").then(|| "abc def".to_string());
    assert!(resolver_token(&espaco, &|| None).is_none());
}

#[test]
fn debug_do_token_nao_mostra_o_valor() {
    let t = Token::novo(TOKEN_FALSO).unwrap();
    let d = format!("{t:?}");
    assert!(!d.contains(TOKEN_FALSO), "{d}");
    assert!(d.contains("redacted"), "{d}");
}

#[test]
fn gh_so_e_procurado_em_entrada_absoluta_do_path() {
    use repoguard::conectores::github::http::procurar_gh;
    let d = tempfile::tempdir().unwrap();
    let nome = if cfg!(windows) { "gh.exe" } else { "gh" };
    std::fs::write(d.path().join(nome), b"").unwrap();
    let absoluto = std::env::join_paths([d.path()]).unwrap();
    assert_eq!(procurar_gh(Some(absoluto)).unwrap(), d.path().join(nome));
    // Entrada relativa (como `.` ou `pasta/bin`) nunca conta, seja qual for a pasta atual.
    let relativo =
        std::env::join_paths([std::path::Path::new("."), std::path::Path::new("bin")]).unwrap();
    assert!(procurar_gh(Some(relativo)).is_none());
    assert!(procurar_gh(None).is_none());
}

// ---- Cliente falso e API ----

use repoguard::conectores::github::api::{Api, Contagem, Falha, Lista, MAX_PAGINAS};
use repoguard::conectores::github::http::{ClienteHttp, ErroHttp, Resposta};
use std::collections::HashMap;
use std::sync::Mutex;

/// Respostas por caminho; caminho sem resposta devolve 404 `Not Found`. Grava cada pedido e o token
/// usado, para provar que o token foi enviado (e só ao cliente).
#[derive(Default)]
pub struct ClienteFalso {
    respostas: HashMap<String, Result<Resposta, ErroHttp>>,
    pedidos: Mutex<Vec<(String, Option<String>)>>,
}

impl ClienteFalso {
    pub fn com(mut self, caminho: &str, status: u16, corpo: serde_json::Value) -> Self {
        let corpo = if corpo.is_null() {
            String::new()
        } else {
            corpo.to_string()
        };
        self.respostas.insert(
            caminho.to_string(),
            Ok(Resposta {
                status,
                corpo,
                ..Default::default()
            }),
        );
        self
    }

    pub fn com_resposta(mut self, caminho: &str, r: Result<Resposta, ErroHttp>) -> Self {
        self.respostas.insert(caminho.to_string(), r);
        self
    }

    pub fn pedidos(&self) -> Vec<(String, Option<String>)> {
        self.pedidos.lock().unwrap().clone()
    }

    pub fn pediu(&self, prefixo: &str) -> bool {
        self.pedidos().iter().any(|(c, _)| c.starts_with(prefixo))
    }
}

impl ClienteHttp for ClienteFalso {
    fn get(&self, caminho: &str, token: Option<&Token>) -> Result<Resposta, ErroHttp> {
        self.pedidos
            .lock()
            .unwrap()
            .push((caminho.to_string(), token.map(|t| t.valor().to_string())));
        self.respostas.get(caminho).cloned().unwrap_or_else(|| {
            Ok(Resposta {
                status: 404,
                corpo: r#"{"message":"Not Found"}"#.to_string(),
                ..Default::default()
            })
        })
    }
}

fn token() -> Token {
    Token::novo(TOKEN_FALSO).unwrap()
}

#[test]
fn api_envia_o_token_e_le_json_e_204() {
    let c = ClienteFalso::default()
        .com("/a", 200, serde_json::json!({"x": 1}))
        .com("/b", 204, serde_json::Value::Null);
    let t = token();
    let api = Api::new(&c, Some(&t));
    let a = api.get("/a").unwrap();
    assert_eq!(a.status, 200);
    assert_eq!(a.json["x"], 1);
    assert!(api.get("/b").unwrap().json.is_null());
    assert!(
        c.pedidos()
            .iter()
            .all(|(_, t)| t.as_deref() == Some(TOKEN_FALSO))
    );
    let sem = Api::new(&c, None);
    sem.get("/a").unwrap();
    assert_eq!(c.pedidos().last().unwrap().1, None);
}

#[test]
fn api_classifica_os_status() {
    let limite = Resposta {
        status: 403,
        corpo: r#"{"message":"API rate limit exceeded"}"#.into(),
        limite_esgotado: true,
        ..Default::default()
    };
    let c = ClienteFalso::default()
        .com(
            "/401",
            401,
            serde_json::json!({"message": "Bad credentials"}),
        )
        .com_resposta("/limite", Ok(limite))
        .com("/429", 429, serde_json::json!({}))
        .com("/301", 301, serde_json::json!({}))
        .com(
            "/400",
            400,
            serde_json::json!({"message": "Unsupported 'X-GitHub-Api-Version' header"}),
        )
        .com("/500", 502, serde_json::json!({}))
        .com_resposta(
            "/ruim",
            Ok(Resposta {
                status: 200,
                corpo: "{não é json".into(),
                ..Default::default()
            }),
        )
        .com_resposta("/tempo", Err(ErroHttp::TempoEsgotado))
        .com(
            "/403",
            403,
            serde_json::json!({"message": "Resource not accessible"}),
        );
    let api = Api::new(&c, None);
    assert_eq!(api.get("/401").unwrap_err(), Falha::TokenRecusado);
    assert_eq!(api.get("/limite").unwrap_err(), Falha::Limite);
    assert_eq!(api.get("/429").unwrap_err(), Falha::Limite);
    assert_eq!(api.get("/301").unwrap_err(), Falha::Movido(301));
    assert_eq!(api.get("/400").unwrap_err(), Falha::VersaoRecusada);
    assert_eq!(api.get("/500").unwrap_err(), Falha::Status(502));
    assert_eq!(api.get("/ruim").unwrap_err(), Falha::JsonInvalido);
    assert_eq!(
        api.get("/tempo").unwrap_err(),
        Falha::Rede(ErroHttp::TempoEsgotado)
    );
    // 403 sem limite e 404 voltam como leitura: quem chama decide o que significam.
    let l = api.get("/403").unwrap();
    assert_eq!(
        (l.status, l.mensagem.as_str()),
        (403, "Resource not accessible")
    );
    assert_eq!(api.get("/nada").unwrap().status, 404);
}

fn pagina(itens: serde_json::Value, link: Option<String>) -> Result<Resposta, ErroHttp> {
    Ok(Resposta {
        status: 200,
        corpo: itens.to_string(),
        link,
        ..Default::default()
    })
}

#[test]
fn api_pagina_pelo_link_e_para_no_teto() {
    let base = "https://api.github.com";
    let mut c = ClienteFalso::default();
    for p in 1..=(MAX_PAGINAS as u32 + 2) {
        let caminho = if p == 1 {
            "/l?per_page=100".to_string()
        } else {
            format!("/l?per_page=100&page={p}")
        };
        let link = format!(r#"<{base}/l?per_page=100&page={}>; rel="next""#, p + 1);
        c = c.com_resposta(&caminho, pagina(serde_json::json!([p]), Some(link)));
    }
    let api = Api::new(&c, None);
    match api.paginar("/l?per_page=100", None).unwrap() {
        Lista::Itens { itens, truncada } => {
            assert_eq!(itens.len(), MAX_PAGINAS);
            assert!(truncada);
        }
        Lista::Recusada(l) => panic!("recusada: {}", l.status),
    }

    // Duas páginas, a segunda sem `next`; itens dentro de uma chave.
    let c = ClienteFalso::default()
        .com_resposta(
            "/r",
            pagina(
                serde_json::json!({"runners": [1, 2]}),
                Some(format!(
                    r#"<{base}/r?page=2>; rel="next", <{base}/r?page=2>; rel="last""#
                )),
            ),
        )
        .com_resposta(
            "/r?page=2",
            pagina(serde_json::json!({"runners": [3]}), None),
        );
    match Api::new(&c, None).paginar("/r", Some("runners")).unwrap() {
        Lista::Itens { itens, truncada } => {
            assert_eq!(itens.len(), 3);
            assert!(!truncada);
        }
        Lista::Recusada(_) => panic!(),
    }
}

#[test]
fn api_nunca_segue_link_para_outro_host() {
    let c = ClienteFalso::default().com_resposta(
        "/l",
        pagina(
            serde_json::json!([1]),
            Some(r#"<https://evil.example/l?page=2>; rel="next""#.to_string()),
        ),
    );
    match Api::new(&c, None).paginar("/l", None).unwrap() {
        Lista::Itens { itens, truncada } => {
            assert_eq!(itens.len(), 1);
            assert!(
                truncada,
                "link para outro host não é seguido e marca truncado"
            );
        }
        Lista::Recusada(_) => panic!(),
    }
    assert_eq!(c.pedidos().len(), 1);
}

#[test]
fn api_conta_pelo_rel_last() {
    let base = "https://api.github.com";
    let c = ClienteFalso::default()
        .com_resposta(
            "/issues?state=all&per_page=1",
            pagina(
                serde_json::json!([{}]),
                Some(format!(
                    r#"<{base}/repositories/1/issues?state=all&per_page=1&page=2>; rel="next", <{base}/repositories/1/issues?state=all&per_page=1&page=37>; rel="last""#
                )),
            ),
        )
        .com_resposta("/um", pagina(serde_json::json!([{}]), None))
        .com_resposta("/zero", pagina(serde_json::json!([]), None));
    let api = Api::new(&c, None);
    assert_eq!(
        api.contar("/issues?state=all&per_page=1").unwrap(),
        Contagem::Total(37)
    );
    assert_eq!(api.contar("/um").unwrap(), Contagem::Total(1));
    assert_eq!(api.contar("/zero").unwrap(), Contagem::Total(0));
    assert!(matches!(
        api.contar("/nada").unwrap(),
        Contagem::Recusada(_)
    ));
}
