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

// ---- Cenários do §6: respostas gravadas da API ----

use chrono::NaiveDate;
use repoguard::conectores::github::{Preparado, preparar, ruleset_protege_v};
use repoguard::config::{AlcanceWaiver, ConfigProjeto, Waiver};
use repoguard::escopo::Escopo;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::politica::{Avaliacao, EstadoCritica, PodePublicar, Tipo, Veredito, avaliar};
use repoguard::validador::{
    Contexto, EstadoValidador, ResultadoValidador, Validador, executar_todos,
};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const R: &str = "/repos/dono/repo";

fn hoje() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 13).unwrap()
}

fn repo_json(visibilidade: &str, admin: bool) -> Value {
    json!({
        "full_name": "dono/repo",
        "visibility": visibilidade,
        "private": visibilidade != "public",
        "default_branch": "main",
        "owner": {"login": "dono", "type": "User"},
        "permissions": {"admin": admin, "push": true, "pull": true},
        "has_wiki": false,
        "has_pages": false,
        "open_issues_count": 0,
        "security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "enabled"},
            "secret_scanning_non_provider_patterns": {"status": "enabled"},
            "secret_scanning_validity_checks": {"status": "enabled"},
            "dependabot_security_updates": {"status": "enabled"}
        }
    })
}

fn protecao_completa() -> Value {
    json!({
        "required_status_checks": {"strict": true, "contexts": ["ci"], "checks": [{"context": "ci"}]},
        "required_pull_request_reviews": {"required_approving_review_count": 1},
        "allow_force_pushes": {"enabled": false},
        "allow_deletions": {"enabled": false},
        "enforce_admins": {"enabled": true}
    })
}

fn ruleset_de_tag(include: &str, regras: &[&str]) -> Value {
    json!({
        "id": 7, "target": "tag", "enforcement": "active",
        "conditions": {"ref_name": {"include": [include], "exclude": []}},
        "rules": regras.iter().map(|t| json!({"type": t})).collect::<Vec<_>>()
    })
}

/// Um contador de `per_page=1` com `n` itens (cabeçalho `Link` com `rel="last"`).
fn contagem(caminho: &str, n: u64) -> Result<Resposta, ErroHttp> {
    let corpo = if n == 0 { "[]" } else { "[{}]" };
    Ok(Resposta {
        status: 200,
        corpo: corpo.to_string(),
        link: (n > 1).then(|| format!(r#"<https://api.github.com{caminho}&page={n}>; rel="last""#)),
        ..Default::default()
    })
}

/// Repositório público, token de admin, tudo ligado: nenhuma crítica.
fn tudo_certo(visibilidade: &str) -> ClienteFalso {
    let mut c = ClienteFalso::default()
        .com(R, 200, repo_json(visibilidade, true))
        .com("/user", 200, json!({"login": "dono", "plan": {"name": "pro"}}))
        .com(&format!("{R}/branches/main/protection"), 200, protecao_completa())
        .com(&format!("{R}/rules/branches/main?per_page=100"), 200, json!([]))
        .com(&format!("{R}/vulnerability-alerts"), 204, Value::Null)
        .com(
            &format!("{R}/actions/permissions/workflow"),
            200,
            json!({"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false}),
        )
        .com(&format!("{R}/private-vulnerability-reporting"), 200, json!({"enabled": true}))
        .com(
            &format!("{R}/actions/permissions/fork-pr-contributor-approval"),
            200,
            json!({"approval_policy": "all_external_contributors"}),
        )
        .com(
            &format!("{R}/actions/runners?per_page=100"),
            200,
            json!({"total_count": 0, "runners": []}),
        )
        .com(
            &format!("{R}/rulesets?targets=tag&includes_parents=true&per_page=100"),
            200,
            json!([{"id": 7, "target": "tag", "enforcement": "active"}]),
        )
        .com(
            &format!("{R}/rulesets/7"),
            200,
            ruleset_de_tag("refs/tags/v*", &["creation", "update", "deletion"]),
        )
        .com(
            &format!("{R}/immutable-releases"),
            200,
            json!({"enabled": true, "enforced_by_owner": false}),
        )
        .com(
            &format!("{R}/actions/runs?per_page=1"),
            200,
            json!({"total_count": 0, "workflow_runs": []}),
        );
    c = protecoes_em_ordem(c).com(
        &format!("{R}/code-scanning/default-setup"),
        200,
        json!({"state": "configured", "languages": ["python"]}),
    );
    for p in [
        "/issues?state=all&per_page=1",
        "/pulls?state=all&per_page=1",
        "/pulls?state=closed&per_page=1",
        "/issues/comments?per_page=1",
        "/pulls/comments?per_page=1",
        "/comments?per_page=1",
    ] {
        let caminho = format!("{R}{p}");
        c = c.com_resposta(&caminho, contagem(&caminho, 0));
    }
    c
}

/// Chaves, webhooks, permissão das Actions, colaboradores e linguagens sem nada a apontar.
fn protecoes_em_ordem(c: ClienteFalso) -> ClienteFalso {
    c.com(&format!("{R}/languages"), 200, json!({}))
        .com(&format!("{R}/keys?per_page=100"), 200, json!([]))
        .com(&format!("{R}/hooks?per_page=100"), 200, json!([]))
        .com(
            &format!("{R}/actions/permissions"),
            200,
            json!({"enabled": true, "allowed_actions": "all", "sha_pinning_required": true}),
        )
        .com(
            &format!("{R}/collaborators?affiliation=all&per_page=100"),
            200,
            json!([{"login": "Dono", "permissions": {"push": true, "admin": true}}]),
        )
}

struct Rodada {
    cliente: Arc<ClienteFalso>,
    preparado_nota: String,
    visibilidade_api: Option<Visibilidade>,
    resultados: Vec<ResultadoValidador>,
    avaliacao: Avaliacao,
}

impl Rodada {
    fn regras(&self) -> Vec<String> {
        self.avaliacao
            .criticas
            .iter()
            .map(|c| c.critica.regra.clone())
            .collect()
    }

    fn github(&self) -> &ResultadoValidador {
        self.resultados.iter().find(|r| r.id == "github").unwrap()
    }

    fn nv_motivos(&self) -> Vec<String> {
        self.avaliacao
            .nao_verificados
            .iter()
            .map(|n| repoguard::i18n::t(repoguard::i18n::Idioma::En, &n.motivo))
            .collect()
    }
}

fn rodar_com(
    c: ClienteFalso,
    token: bool,
    vis: Option<Visibilidade>,
    perfil: Perfil,
    cfg: ConfigProjeto,
) -> Rodada {
    let cliente = Arc::new(c);
    let dyn_cliente: Arc<dyn ClienteHttp> = cliente.clone();
    let alvo = Alvo::ler("dono/repo").unwrap();
    let Preparado {
        validador,
        nota,
        visibilidade,
    } = preparar(&alvo, dyn_cliente, token.then(self::token));
    let validador = validador.map(|g| g.na_data(hoje()));
    let vis_efetiva = vis.or(visibilidade).unwrap_or(Visibilidade::Privada);
    let d = tempfile::tempdir().unwrap();
    let ctx = Arc::new(Contexto {
        escopo: Escopo::para_teste(d.path().to_path_buf(), vec![], vec![]),
        stacks: vec![],
        perfil,
        visibilidade: vis_efetiva,
        config: cfg.clone(),
        denylist: None,
    });
    let lista: Vec<Box<dyn Validador>> = validador
        .map(|g| vec![Box::new(g) as Box<dyn Validador>])
        .unwrap_or_default();
    let resultados = executar_todos(lista, ctx, Duration::from_secs(60))
        .into_iter()
        .filter(|r| r.id == "github")
        .collect::<Vec<_>>();
    let avaliacao = avaliar(&resultados, perfil, vis_efetiva, &cfg, None, hoje());
    Rodada {
        cliente,
        preparado_nota: repoguard::i18n::t(repoguard::i18n::Idioma::En, &nota),
        visibilidade_api: visibilidade,
        resultados,
        avaliacao,
    }
}

fn rodar(c: ClienteFalso, vis: Option<Visibilidade>, perfil: Perfil) -> Rodada {
    rodar_com(c, true, vis, perfil, ConfigProjeto::default())
}

#[test]
fn tudo_ligado_em_publico_sai_seguro_e_pode_publicar() {
    let r = rodar(tudo_certo("public"), None, Perfil::Producao);
    assert_eq!(r.visibilidade_api, Some(Visibilidade::Publica));
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert!(
        r.avaliacao.nao_verificados.is_empty(),
        "{:?}",
        r.nv_motivos()
    );
    assert_eq!(r.github().estado, EstadoValidador::Ok);
    assert_eq!(r.avaliacao.veredito, Veredito::Seguro);
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::Sim));
    assert!(
        r.preparado_nota.starts_with("GitHub validated: dono/repo"),
        "{}",
        r.preparado_nota
    );
    assert!(
        r.preparado_nota.contains("plan pro"),
        "{}",
        r.preparado_nota
    );
    // Toda requisição levou o token, e nenhuma saiu do repositório pedido (salvo `/user`).
    for (c, t) in r.cliente.pedidos() {
        assert_eq!(t.as_deref(), Some(TOKEN_FALSO), "{c}");
        assert!(c.starts_with(R) || c == "/user", "{c}");
    }
}

#[test]
fn protecao_so_por_rulesets_cumpre_os_criterios() {
    let c = tudo_certo("public")
        .com(
            &format!("{R}/branches/main/protection"),
            404,
            json!({"message": "Branch not protected"}),
        )
        .com(
            &format!("{R}/rules/branches/main?per_page=100"),
            200,
            json!([
                {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
                {"type": "non_fast_forward"},
                {"type": "deletion"},
                {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "ci"}]}}
            ]),
        );
    let r = rodar(c, None, Perfil::Producao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert!(r.avaliacao.nao_verificados.is_empty());
}

#[test]
fn sem_protecao_nenhuma_sai_so_branch_desprotegida() {
    let c = tudo_certo("public").com(
        &format!("{R}/branches/main/protection"),
        404,
        json!({"message": "Branch not protected"}),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(r.regras(), vec!["github.unprotected-branch"]);
    let c = &r.avaliacao.criticas[0];
    assert_eq!(
        c.critica.local.arquivo.as_deref(),
        Some("dono/repo/branches/main")
    );
    assert_eq!(c.estado, EstadoCritica::Ativa(Tipo::Erro));
    assert_eq!(r.avaliacao.veredito, Veredito::Inseguro);
}

#[test]
fn protecao_parcial_aponta_cada_criterio_que_falta() {
    let c = tudo_certo("public").com(
        &format!("{R}/branches/main/protection"),
        200,
        json!({
            "required_pull_request_reviews": {"required_approving_review_count": 0},
            "allow_force_pushes": {"enabled": true},
            "allow_deletions": {"enabled": false}
        }),
    );
    let mut regras = rodar(c, None, Perfil::Producao).regras();
    regras.sort();
    assert_eq!(
        regras,
        vec![
            "github.force-push-allowed",
            "github.human-review",
            "github.missing-status-checks"
        ]
    );
}

#[test]
fn privado_em_plano_gratuito_sai_plano_sem_protecao() {
    let c = tudo_certo("private")
        .com("/user", 200, json!({"login": "dono", "plan": {"name": "free"}}))
        .com(
            &format!("{R}/branches/main/protection"),
            403,
            json!({"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."}),
        )
        .com(
            &format!("{R}/rules/branches/main?per_page=100"),
            403,
            json!({"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."}),
        );
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(r.visibilidade_api, Some(Visibilidade::Privada));
    assert_eq!(r.regras(), vec!["github.plan-without-protection"]);
    let ev = r.avaliacao.criticas[0]
        .critica
        .evidencia
        .em(repoguard::i18n::Idioma::En);
    assert!(ev.contains("free") && ev.contains("not enforced"), "{ev}");
    assert!(r.avaliacao.nao_verificados.is_empty());
}

#[test]
fn token_sem_permissao_vira_nao_verificado_com_a_permissao() {
    let sem_admin = repo_json("public", false)
        .as_object()
        .unwrap()
        .iter()
        .filter(|(k, _)| *k != "security_and_analysis")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect::<serde_json::Map<_, _>>();
    let proibido = json!({"message": "Resource not accessible by personal access token"});
    let mut c = tudo_certo("public").com(R, 200, Value::Object(sem_admin));
    for p in [
        "/branches/main/protection",
        "/vulnerability-alerts",
        "/actions/permissions/workflow",
        "/actions/permissions/fork-pr-contributor-approval",
        "/actions/runners?per_page=100",
        "/private-vulnerability-reporting",
    ] {
        c = c.com(&format!("{R}{p}"), 403, proibido.clone());
    }
    let r = rodar(c, None, Perfil::Padrao);
    // Nada de crítica de branch sem prova (rulesets vazios + clássica ilegível).
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    let motivos = r.nv_motivos();
    assert!(
        motivos
            .iter()
            .any(|m| m.contains("403") && m.contains("Administration: read")),
        "{motivos:?}"
    );
    assert!(
        motivos.iter().any(|m| m.contains("security_and_analysis")),
        "{motivos:?}"
    );
    assert!(matches!(r.github().estado, EstadoValidador::Ok));
    // `standard`: o parcial não muda o veredito; em público, `pode_publicar` fica `not_verified`.
    assert_eq!(r.avaliacao.veredito, Veredito::Seguro);
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::NaoVerificado));
}

#[test]
fn parcial_conta_para_o_veredito_em_producao() {
    let c = tudo_certo("private").com(
        &format!("{R}/branches/main/protection"),
        403,
        json!({"message": "Resource not accessible by personal access token"}),
    );
    let r = rodar(c, None, Perfil::Producao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert_eq!(r.avaliacao.veredito, Veredito::NaoVerificado);
    // Em `standard` e privado, o mesmo parcial não pesa.
    let c = tudo_certo("private").com(
        &format!("{R}/branches/main/protection"),
        403,
        json!({"message": "Resource not accessible by personal access token"}),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(r.avaliacao.veredito, Veredito::Seguro);
    assert_eq!(r.avaliacao.pode_publicar, None);
}

#[test]
fn sem_token_nao_chama_o_que_exige_autenticacao() {
    let mut repo = repo_json("public", false);
    repo.as_object_mut()
        .unwrap()
        .remove("security_and_analysis");
    repo.as_object_mut().unwrap().remove("permissions");
    let c = tudo_certo("public").com(R, 200, repo);
    let r = rodar_com(c, false, None, Perfil::Padrao, ConfigProjeto::default());
    for p in [
        "/branches/main/protection",
        "/vulnerability-alerts",
        "/actions/permissions",
        "/actions/runners",
        "/immutable-releases",
    ] {
        assert!(
            !r.cliente.pediu(&format!("{R}{p}")),
            "{p} não devia ser chamado"
        );
    }
    assert!(!r.cliente.pediu("/user"));
    assert!(r.cliente.pedidos().iter().all(|(_, t)| t.is_none()));
    let motivos = r.nv_motivos();
    assert!(
        motivos
            .iter()
            .any(|m| m == "needs a GitHub token with Administration: read"),
        "{motivos:?}"
    );
    let resolver = r
        .avaliacao
        .nao_verificados
        .iter()
        .map(|n| repoguard::i18n::t(repoguard::i18n::Idioma::En, &n.como_resolver))
        .collect::<Vec<_>>();
    assert!(
        resolver.iter().any(|m| m.contains("GH_TOKEN")),
        "{resolver:?}"
    );
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::NaoVerificado));
}

#[test]
fn repositorio_inexistente_com_token_so_deixa_a_nota() {
    // Só o próprio dono (login do token) prova que o repositório não existe.
    let c = ClienteFalso::default().com_resposta("/user", user_do_dono(Some("repo")));
    let r = rodar(c, Some(Visibilidade::Publica), Perfil::Producao);
    assert_eq!(
        r.preparado_nota,
        "GitHub not validated: repository does not exist"
    );
    assert!(r.resultados.is_empty());
    assert_eq!(r.avaliacao.veredito, Veredito::Seguro);
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::Sim));
}

#[test]
fn sem_token_404_pode_ser_privado_e_fica_nao_verificado() {
    let r = rodar_com(
        ClienteFalso::default(),
        false,
        None,
        Perfil::Padrao,
        ConfigProjeto::default(),
    );
    assert!(
        r.preparado_nota.contains("cannot see it"),
        "{}",
        r.preparado_nota
    );
    assert!(matches!(
        r.github().estado,
        EstadoValidador::NaoVerificado(_)
    ));
    assert_eq!(r.avaliacao.veredito, Veredito::NaoVerificado);
    assert!(r.nv_motivos()[0].contains("may be private"));
}

#[test]
fn falha_de_rede_ou_token_recusado_deixa_o_github_inteiro_nao_verificado() {
    let c = ClienteFalso::default().com_resposta(R, Err(ErroHttp::Conexao));
    let r = rodar(c, None, Perfil::Padrao);
    assert!(matches!(
        r.github().estado,
        EstadoValidador::NaoVerificado(_)
    ));
    assert_eq!(r.avaliacao.veredito, Veredito::NaoVerificado);
    let c = ClienteFalso::default().com(R, 401, json!({"message": "Bad credentials"}));
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(r.nv_motivos(), vec!["GitHub rejected the token (401)"]);
    // `poc`: só segredos e arquivos proibidos pesam.
    let c = ClienteFalso::default().com_resposta(R, Err(ErroHttp::TempoEsgotado));
    assert_eq!(
        rodar(c, None, Perfil::Poc).avaliacao.veredito,
        Veredito::Seguro
    );
}

#[test]
fn tags_v_protegidas_ou_nao() {
    assert!(ruleset_protege_v(&ruleset_de_tag(
        "refs/tags/v*",
        &["creation"]
    )));
    assert!(ruleset_protege_v(&ruleset_de_tag("v*", &["update"])));
    assert!(ruleset_protege_v(&ruleset_de_tag("~ALL", &["update"])));
    assert!(ruleset_protege_v(&ruleset_de_tag(
        "refs/tags/**",
        &["creation"]
    )));
    assert!(!ruleset_protege_v(&ruleset_de_tag(
        "refs/tags/v*",
        &["deletion"]
    )));
    assert!(!ruleset_protege_v(&ruleset_de_tag(
        "refs/tags/release-*",
        &["creation"]
    )));
    let mut excluido = ruleset_de_tag("~ALL", &["creation"]);
    excluido["conditions"]["ref_name"]["exclude"] = json!(["refs/tags/v*"]);
    assert!(!ruleset_protege_v(&excluido));
    let mut avaliando = ruleset_de_tag("refs/tags/v*", &["creation"]);
    avaliando["enforcement"] = json!("evaluate");
    assert!(!ruleset_protege_v(&avaliando));

    let c = tudo_certo("public").com(
        &format!("{R}/rulesets/7"),
        200,
        ruleset_de_tag("refs/tags/v*", &["deletion"]),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(r.regras(), vec!["github.unprotected-release-tags"]);
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::Nao));
    let c = tudo_certo("public").com(
        &format!("{R}/rulesets?targets=tag&includes_parents=true&per_page=100"),
        200,
        json!([]),
    );
    assert_eq!(
        rodar(c, None, Perfil::Padrao).regras(),
        vec!["github.unprotected-release-tags"]
    );
}

#[test]
fn pvr_desligado_impede_publicar() {
    let c = tudo_certo("public").com(
        &format!("{R}/private-vulnerability-reporting"),
        200,
        json!({"enabled": false}),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(r.regras(), vec!["github.pvr-disabled"]);
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::Nao));
    // Em privado as regras `pub` nem são lidas.
    let c = tudo_certo("private").com(
        &format!("{R}/private-vulnerability-reporting"),
        200,
        json!({"enabled": false}),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert!(r.regras().is_empty());
    assert!(
        !r.cliente
            .pediu(&format!("{R}/private-vulnerability-reporting"))
    );
}

#[test]
fn configuracoes_desligadas_viram_criticas() {
    let mut repo = repo_json("public", true);
    let sa = &mut repo["security_and_analysis"];
    sa["secret_scanning"]["status"] = json!("disabled");
    sa["secret_scanning_push_protection"]["status"] = json!("disabled");
    sa["secret_scanning_validity_checks"]["status"] = json!("disabled");
    let c = tudo_certo("public")
        .com(R, 200, repo)
        .com(
            &format!("{R}/vulnerability-alerts"),
            404,
            json!({"message": "Not Found"}),
        )
        .com(
            &format!("{R}/actions/permissions/workflow"),
            200,
            json!({"default_workflow_permissions": "write"}),
        )
        .com(
            &format!("{R}/actions/permissions/fork-pr-contributor-approval"),
            200,
            json!({"approval_policy": "first_time_contributors"}),
        )
        .com(
            &format!("{R}/actions/runners?per_page=100"),
            200,
            json!({"total_count": 1, "runners": [{"id": 1}]}),
        )
        .com(
            &format!("{R}/immutable-releases"),
            200,
            json!({"enabled": false, "enforced_by_owner": false}),
        );
    let r = rodar(c, None, Perfil::Padrao);
    let mut regras = r.regras();
    regras.sort();
    assert_eq!(
        regras,
        vec![
            "github.actions-token-write",
            "github.dependabot-disabled",
            "github.fork-pr-without-approval",
            "github.mutable-releases",
            "github.push-protection-disabled",
            "github.secret-scanning-disabled",
            "github.secret-scanning-without-extras",
            "github.self-hosted-runner",
        ]
    );
    assert_eq!(r.avaliacao.veredito, Veredito::Inseguro);
}

#[test]
fn releases_imutaveis_sem_prova_vao_para_conferir_a_mao() {
    // 404 sem admin: pode ser "desligado" ou "sem permissão".
    let mut repo = repo_json("public", false);
    repo["permissions"]["admin"] = json!(false);
    let c = tudo_certo("public")
        .com(R, 200, repo)
        .com(
            &format!("{R}/immutable-releases"),
            404,
            json!({"message": "Not Found"}),
        )
        .com(&format!("{R}/vulnerability-alerts"), 204, Value::Null);
    let r = rodar(c, None, Perfil::Padrao);
    assert!(!r.regras().contains(&"github.mutable-releases".to_string()));
    // Releases imutáveis e o e-mail.
    assert_eq!(r.github().conferir_a_mao.len(), 2);
    assert_eq!(r.avaliacao.veredito, Veredito::ComRessalvas);
    // Com admin, o 404 é "desligado" (documentação da API).
    let c = tudo_certo("public").com(
        &format!("{R}/immutable-releases"),
        404,
        json!({"message": "Not Found"}),
    );
    assert_eq!(
        rodar(c, None, Perfil::Padrao).regras(),
        vec!["github.mutable-releases"]
    );
}

#[test]
fn armadilha_privado_para_publico() {
    let mut c = tudo_certo("private");
    for (p, n) in [
        ("/issues?state=all&per_page=1", 3),
        ("/pulls?state=closed&per_page=1", 1),
        ("/pulls?state=all&per_page=1", 2),
        ("/issues/comments?per_page=1", 4),
    ] {
        let caminho = format!("{R}{p}");
        c = c.com_resposta(&caminho, contagem(&caminho, n));
    }
    let c = c.com(
        &format!("{R}/actions/runs?per_page=1"),
        200,
        json!({"total_count": 5, "workflow_runs": [{}]}),
    );
    let r = rodar(c, Some(Visibilidade::Publica), Perfil::Padrao);
    let regras = r.regras();
    assert!(
        regras.contains(&"github.history-outside-git".to_string()),
        "{regras:?}"
    );
    for inv in [
        "github.inventory.actions-runs",
        "github.inventory.issues",
        "github.inventory.pull-requests",
        "github.inventory.comments",
    ] {
        assert!(regras.contains(&inv.to_string()), "{inv}: {regras:?}");
    }
    let hist = r
        .avaliacao
        .criticas
        .iter()
        .find(|c| c.critica.regra == "github.history-outside-git")
        .unwrap();
    let ev = hist.critica.evidencia.em(repoguard::i18n::Idioma::En);
    assert!(ev.contains("issues and pull requests: 3"), "{ev}");
    assert!(ev.contains("Actions runs: 5"), "{ev}");
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::Nao));

    // Privado sem nada fora do Git: sem armadilha.
    let r = rodar(
        tudo_certo("private"),
        Some(Visibilidade::Publica),
        Perfil::Padrao,
    );
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::Sim));

    // Repositório já público: inventário, nunca a armadilha.
    let caminho = format!("{R}/issues?state=all&per_page=1");
    let c = tudo_certo("public").com_resposta(&caminho, contagem(&caminho, 2));
    let regras = rodar(c, None, Perfil::Padrao).regras();
    assert_eq!(regras, vec!["github.inventory.issues"]);
}

#[test]
fn armadilha_sem_leitura_fica_nao_verificada() {
    let c = tudo_certo("private").com(
        &format!("{R}/issues?state=all&per_page=1"),
        403,
        json!({"message": "Resource not accessible by personal access token"}),
    );
    let r = rodar(c, Some(Visibilidade::Publica), Perfil::Padrao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert!(r.nv_motivos().iter().any(|m| m.contains("Issues: read")));
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::NaoVerificado));
}

#[test]
fn waiver_alvo_github_cobre_critica_e_nao_verificado() {
    let w = |id: &str| Waiver {
        id: id.to_string(),
        alcance: AlcanceWaiver::Github,
        motivo: Some("controle compensatório registrado".into()),
        autor: Some("teste".into()),
        expira_em: NaiveDate::from_ymd_opt(2027, 1, 31),
        pacote: None,
        vulnerabilidade: None,
        host: None,
        achado: None,
        aprovado_em: None,
    };
    let cfg = ConfigProjeto {
        waivers: vec![w("github.unprotected-branch"), w("github")],
        ..Default::default()
    };
    let c = tudo_certo("private")
        .com(
            &format!("{R}/branches/main/protection"),
            404,
            json!({"message": "Branch not protected"}),
        )
        .com(
            &format!("{R}/actions/permissions/workflow"),
            403,
            json!({"message": "Resource not accessible by personal access token"}),
        );
    let r = rodar_com(c, true, None, Perfil::Producao, cfg);
    assert_eq!(r.regras(), vec!["github.unprotected-branch"]);
    assert!(matches!(
        r.avaliacao.criticas[0].estado,
        EstadoCritica::Aceita { .. }
    ));
    assert!(r.avaliacao.nao_verificados.is_empty());
    assert_eq!(r.avaliacao.nao_verificados_aceitos.len(), 1);
    assert_eq!(r.avaliacao.veredito, Veredito::ComRessalvas);
}

// ---- `github check` de ponta a ponta (biblioteca) e vazamento do token ----

use repoguard::conectores::github::Acesso;
use repoguard::relatorio::{Formato, Relatorio, renderizar};
use repoguard::scan::{OpcoesGithub, executar_github_check};

fn opcoes(pasta: &std::path::Path, alvo: Option<&str>) -> OpcoesGithub {
    OpcoesGithub {
        pasta: pasta.to_path_buf(),
        alvo: alvo.map(str::to_string),
        perfil: None,
        visibilidade: None,
        fail_on: None,
        idioma: repoguard::i18n::Idioma::En,
    }
}

fn check(o: &OpcoesGithub, c: ClienteFalso, com_token: bool) -> (Arc<ClienteFalso>, Relatorio) {
    let cliente = Arc::new(c);
    let dyn_cliente: Arc<dyn ClienteHttp> = cliente.clone();
    let acesso = move || Acesso {
        cliente: Arc::clone(&dyn_cliente),
        token: com_token.then(token),
    };
    let r = executar_github_check(o, hoje(), &acesso).unwrap();
    (cliente, r)
}

fn todas_as_saidas(r: &Relatorio) -> Vec<String> {
    [Formato::Texto, Formato::Json, Formato::Markdown]
        .into_iter()
        .map(|f| renderizar(r, f))
        .collect()
}

#[test]
fn github_check_sem_alvo_fecha_com_a_nota_e_codigo_2() {
    let d = tempfile::tempdir().unwrap();
    let (c, r) = check(&opcoes(d.path(), None), ClienteFalso::default(), true);
    assert!(c.pedidos().is_empty(), "sem alvo, nenhuma requisição");
    let json = renderizar(&r, Formato::Json);
    let v: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["github"]["validated"], false);
    assert_eq!(v["github"]["note"], "GitHub not validated: not provided");
    assert_eq!(v["coverage"]["history"], "not_scanned");
    assert_eq!(r.avaliacao.codigo_saida, 2);
    assert!(
        renderizar(&r, Formato::Texto)
            .trim_end()
            .ends_with("GitHub not validated: not provided")
    );
}

#[test]
fn github_check_usa_github_repo_do_yml_e_le_a_visibilidade_da_api() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join(".repoguard.yml"),
        "github:\n  repo: dono/repo\n",
    )
    .unwrap();
    let (c, r) = check(&opcoes(d.path(), None), tudo_certo("public"), true);
    assert!(c.pediu(R));
    assert_eq!(r.visibilidade, Visibilidade::Publica);
    assert!(r.visibilidade_informada);
    assert_eq!(
        r.avaliacao.codigo_saida,
        0,
        "{}",
        renderizar(&r, Formato::Texto)
    );
    let v: Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    assert_eq!(v["github"]["validated"], true);
    assert_eq!(v["visibility"], "public");
    assert_eq!(v["coverage_status"], "complete");
    let validadores = v["validators"].as_array().unwrap();
    assert_eq!(validadores.len(), 1);
    assert_eq!(validadores[0]["id"], "github");
    let texto = renderizar(&r, Formato::Texto);
    assert!(
        texto.contains("visibility read from GitHub: public"),
        "{texto}"
    );
    // A flag vence a API.
    let mut o = opcoes(d.path(), None);
    o.visibilidade = Some(Visibilidade::Privada);
    let (_, r) = check(&o, tudo_certo("public"), true);
    assert_eq!(r.visibilidade, Visibilidade::Privada);
}

#[test]
fn github_check_404_fecha_com_a_nota_de_inexistente() {
    let d = tempfile::tempdir().unwrap();
    let (_, r) = check(
        &opcoes(d.path(), Some("dono/repo")),
        ClienteFalso::default().com_resposta("/user", user_do_dono(Some("repo"))),
        true,
    );
    let v: Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    assert_eq!(
        v["github"]["note"],
        "GitHub not validated: repository does not exist"
    );
    assert_eq!(v["github"]["validated"], false);
    assert_eq!(r.avaliacao.codigo_saida, 2);
}

#[test]
fn github_check_recusa_alvo_invalido() {
    let d = tempfile::tempdir().unwrap();
    let acesso = || Acesso {
        cliente: Arc::new(ClienteFalso::default()),
        token: None,
    };
    let e = executar_github_check(&opcoes(d.path(), Some("nao-e-alvo")), hoje(), &acesso)
        .err()
        .expect("alvo inválido é erro");
    assert!(e.texto(repoguard::i18n::Idioma::En).contains("OWNER/REPO"));
}

/// Servidor que devolve o token em toda mensagem de erro: nada disso pode chegar às saídas.
fn cliente_que_ecoa_o_token() -> ClienteFalso {
    let eco = json!({"message": format!("Bad thing for {TOKEN_FALSO}"), "token": TOKEN_FALSO});
    let mut c = tudo_certo("private");
    for p in [
        "/branches/main/protection",
        "/vulnerability-alerts",
        "/actions/permissions/workflow",
        "/actions/permissions/fork-pr-contributor-approval",
        "/actions/runners?per_page=100",
        "/private-vulnerability-reporting",
        "/immutable-releases",
        "/issues?state=all&per_page=1",
        "/rules/branches/main?per_page=100",
        "/code-scanning/default-setup",
        "/keys?per_page=100",
        "/hooks?per_page=100",
        "/actions/permissions",
        "/collaborators?affiliation=all&per_page=100",
    ] {
        c = c.com(&format!("{R}{p}"), 403, eco.clone());
    }
    c.com(&format!("{R}/actions/runs?per_page=1"), 502, eco)
}

#[test]
fn token_nunca_aparece_em_nenhuma_saida() {
    let d = tempfile::tempdir().unwrap();
    for (vis, perfil) in [
        (Some(Visibilidade::Publica), Some(Perfil::Producao)),
        (None, None),
    ] {
        let mut o = opcoes(d.path(), Some("dono/repo"));
        o.visibilidade = vis;
        o.perfil = perfil;
        let (c, r) = check(&o, cliente_que_ecoa_o_token(), true);
        assert!(
            c.pedidos()
                .iter()
                .all(|(_, t)| t.as_deref() == Some(TOKEN_FALSO)),
            "o token foi usado"
        );
        assert!(!r.avaliacao.nao_verificados.is_empty());
        for s in todas_as_saidas(&r) {
            assert!(!s.contains(TOKEN_FALSO), "token vazou:\n{s}");
        }
        assert!(!format!("{:?}", r.resultados).contains(TOKEN_FALSO));
    }
    // A consulta inicial falhando (401 com eco) também não vaza.
    let c = ClienteFalso::default().com(R, 401, json!({"message": TOKEN_FALSO}));
    let (_, r) = check(&opcoes(d.path(), Some("dono/repo")), c, true);
    for s in todas_as_saidas(&r) {
        assert!(!s.contains(TOKEN_FALSO), "token vazou:\n{s}");
    }
}

// ---- Respostas reais (capturadas com `gh api`, saneadas: login, ids e cursor falsos) ----

fn real(nome: &str) -> (String, Resposta) {
    let caminho = format!(
        "{}/tests/dados/github-real/{nome}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&caminho).unwrap()).unwrap();
    let corpo = if v["corpo"].is_null() {
        String::new()
    } else {
        v["corpo"].to_string()
    };
    (
        v["caminho"].as_str().unwrap().to_string(),
        Resposta {
            status: v["status"].as_u64().unwrap() as u16,
            corpo,
            link: v["link"].as_str().map(str::to_string),
            ..Default::default()
        },
    )
}

const REAIS: &[&str] = &[
    "repo",
    "user",
    "protecao",
    "regras-da-branch",
    "rulesets-de-tag",
    "pvr",
    "aprovacao-de-fork",
    "alertas-dependabot",
    "immutable-releases",
    "token-das-actions",
    "issues-1",
    "issues-100",
    "pulls-1",
    "pulls-fechados-1",
    "comentarios-issues-1",
    "comentarios-pulls-1",
    "comentarios-commits-1",
    "runs-1",
    "runners",
    "retencao",
];

/// O repositório privado do plano gratuito, como a API real respondeu.
fn cliente_real() -> ClienteFalso {
    let c = REAIS.iter().fold(ClienteFalso::default(), |c, n| {
        let (caminho, r) = real(n);
        c.com_resposta(&caminho, Ok(r))
    });
    // Os endpoints sem captura real respondem "nada a apontar".
    protecoes_em_ordem(c)
}

#[test]
fn contagem_por_cursor_segue_o_next_em_vez_de_contar_a_pagina() {
    // `/issues` real: `rel="next"` com `after=` e sem `rel="last"`.
    let (c1, r1) = real("issues-1");
    let (c100, r100) = real("issues-100");
    let c = ClienteFalso::default()
        .com_resposta(&c1, Ok(r1))
        .com_resposta(&c100, Ok(r100));
    let t = token();
    let api = Api::new(&c, Some(&t));
    assert_eq!(api.contar(&c1).unwrap(), Contagem::Total(3));
    assert!(c.pediu(&c100), "{:?}", c.pedidos());
}

#[test]
fn contagem_por_cursor_no_teto_sai_pelo_menos() {
    let base = "/repos/dono/repo/issues?state=all&per_page=1";
    let cheia: Vec<Value> = (0..100).map(|n| json!({"number": n})).collect();
    let mut c = ClienteFalso::default().com_resposta(
        base,
        pagina(
            json!([{}]),
            Some(
                r#"<https://api.github.com/repositories/1/issues?per_page=1&after=X&page=2>; rel="next""#
                    .to_string(),
            ),
        ),
    );
    c = c.com_resposta(
        "/repos/dono/repo/issues?state=all&per_page=100",
        pagina(
            Value::Array(cheia.clone()),
            Some(r#"<https://api.github.com/repositories/1/issues?per_page=100&after=A&page=2>; rel="next""#.to_string()),
        ),
    );
    for p in 2..=12 {
        c = c.com_resposta(
            &format!("/repositories/1/issues?per_page=100&after=A&page={p}"),
            pagina(
                Value::Array(cheia.clone()),
                Some(format!(
                    r#"<https://api.github.com/repositories/1/issues?per_page=100&after=A&page={}>; rel="next""#,
                    p + 1
                )),
            ),
        );
    }
    let t = token();
    let api = Api::new(&c, Some(&t));
    assert_eq!(
        api.contar(base).unwrap(),
        Contagem::PeloMenos(100 * MAX_PAGINAS as u64)
    );
}

fn textos_de_conferir(r: &Rodada) -> Vec<String> {
    r.resultados
        .iter()
        .flat_map(|x| x.conferir_a_mao.iter())
        .map(|c| {
            format!(
                "{} :: {}",
                c.o_que.em(repoguard::i18n::Idioma::En),
                repoguard::i18n::t(repoguard::i18n::Idioma::En, &c.motivo)
            )
        })
        .collect()
}

#[test]
fn respostas_reais_do_privado_gratuito_nao_viram_falta_de_permissao() {
    let r = rodar(
        cliente_real(),
        Some(Visibilidade::Publica),
        Perfil::Producao,
    );
    let regras = r.regras();
    for esperada in [
        "github.plan-without-protection",
        "github.dependabot-disabled",
        "github.mutable-releases",
        "github.history-outside-git",
        "github.inventory.actions-runs",
        "github.inventory.issues",
        "github.inventory.pull-requests",
    ] {
        assert!(
            regras.iter().any(|x| x == esperada),
            "{esperada}: {regras:?}"
        );
    }
    // Limites de plano e de visibilidade não são permissão que falta; em público, são `not_verified`.
    let conferir: Vec<String> = r
        .avaliacao
        .nao_verificados
        .iter()
        .map(|n| {
            format!(
                "{} :: {} :: {}",
                n.o_que.em(repoguard::i18n::Idioma::En),
                repoguard::i18n::t(repoguard::i18n::Idioma::En, &n.motivo),
                repoguard::i18n::t(repoguard::i18n::Idioma::En, &n.como_resolver)
            )
        })
        .collect();
    for parte in [
        "Private Vulnerability Reporting",
        "fork pull requests",
        "release tags",
        "security_and_analysis",
    ] {
        assert!(
            conferir.iter().any(|c| c.contains(parte)),
            "{parte}: {conferir:?}"
        );
    }
    for c in &conferir {
        assert!(
            !c.contains("try again later") && !c.contains("give the token"),
            "{c}"
        );
    }
    // A contagem de issues sai 3 (cursor), não o tamanho da página.
    let ev = |regra: &str| {
        r.avaliacao
            .criticas
            .iter()
            .find(|c| c.critica.regra == regra)
            .unwrap()
            .critica
            .evidencia
            .em(repoguard::i18n::Idioma::En)
    };
    assert!(
        ev("github.inventory.issues").starts_with("issues and pull requests: 3 "),
        "{}",
        ev("github.inventory.issues")
    );
    assert!(
        ev("github.history-outside-git").contains("issues and pull requests: 3;"),
        "{}",
        ev("github.history-outside-git")
    );
    assert!(ev("github.inventory.actions-runs").contains("10"));
}

#[test]
fn outro_4xx_guarda_a_mensagem_do_github_e_o_endpoint() {
    let c = tudo_certo("public").com(
        &format!("{R}/actions/permissions/workflow"),
        422,
        json!({"message": "Validation Failed", "errors": [{"message": "linha um\nlinha dois"}, "x".repeat(400)]}),
    );
    let r = rodar(c, None, Perfil::Padrao);
    let motivos = r.nv_motivos();
    let m = motivos
        .iter()
        .find(|m| m.contains("422"))
        .unwrap_or_else(|| panic!("{motivos:?}"));
    assert!(m.contains("/actions/permissions/workflow"), "{m}");
    assert!(
        m.contains("Validation Failed") && m.contains("linha um linha dois"),
        "{m}"
    );
    assert!(
        !m.contains('\n') && !m.contains("x".repeat(250).as_str()),
        "{m}"
    );
    assert!(!m.contains("try again later"));
    let resolver = r
        .avaliacao
        .nao_verificados
        .iter()
        .map(|n| repoguard::i18n::t(repoguard::i18n::Idioma::En, &n.como_resolver))
        .collect::<Vec<_>>();
    assert!(
        resolver.iter().all(|x| !x.contains("try again later")),
        "{resolver:?}"
    );
}

#[test]
fn repositorio_404_com_token_de_outro_login_e_nao_verificado_inteiro() {
    for user in [
        json!({"login": "outra-pessoa"}),
        json!({"message": "Requires authentication"}),
    ] {
        let status = if user.get("login").is_some() {
            200
        } else {
            403
        };
        let c = ClienteFalso::default().com("/user", status, user);
        let r = rodar(c, Some(Visibilidade::Publica), Perfil::Padrao);
        assert_eq!(
            r.preparado_nota,
            "GitHub not validated: repository does not exist or the token cannot see it"
        );
        assert!(matches!(
            r.github().estado,
            EstadoValidador::NaoVerificado(_)
        ));
        assert_eq!(r.avaliacao.veredito, Veredito::NaoVerificado);
        assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::NaoVerificado));
    }
}

#[test]
fn repositorio_404_de_organizacao_nunca_e_prova_de_inexistente() {
    let c = ClienteFalso::default().com("/user", 200, json!({"login": "dono"}));
    let cliente = Arc::new(c);
    let dyn_cliente: Arc<dyn ClienteHttp> = cliente.clone();
    // O login do token coincide com o dono só por nome; aqui o alvo é `org/repo`.
    let p = preparar(&Alvo::ler("org/repo").unwrap(), dyn_cliente, Some(token()));
    assert!(p.validador.is_some());
    assert!(repoguard::i18n::t(repoguard::i18n::Idioma::En, &p.nota).contains("cannot see it"));
}

#[test]
fn sem_token_404_tem_a_nota_das_duas_hipoteses() {
    let r = rodar_com(
        ClienteFalso::default(),
        false,
        None,
        Perfil::Padrao,
        ConfigProjeto::default(),
    );
    assert_eq!(
        r.preparado_nota,
        "GitHub not validated: repository does not exist or the token cannot see it"
    );
}

#[test]
fn github_check_falha_inteira_traz_o_como_resolver_do_github() {
    let d = tempfile::tempdir().unwrap();
    let c = ClienteFalso::default().com(R, 401, json!({"message": "Bad credentials"}));
    let (_, r) = check(&opcoes(d.path(), Some("dono/repo")), c, true);
    let resolver = r
        .avaliacao
        .nao_verificados
        .iter()
        .map(|n| repoguard::i18n::t(repoguard::i18n::Idioma::En, &n.como_resolver))
        .collect::<Vec<_>>();
    assert!(
        resolver.iter().any(|x| x.contains("GH_TOKEN")),
        "{resolver:?}"
    );
}

#[test]
fn comentarios_somam_issues_revisoes_e_commits() {
    let mut c = tudo_certo("private");
    for (p, n) in [
        ("/issues/comments?per_page=1", 0),
        ("/pulls/comments?per_page=1", 2),
        ("/comments?per_page=1", 1),
    ] {
        let caminho = format!("{R}{p}");
        c = c.com_resposta(&caminho, contagem(&caminho, n));
    }
    let r = rodar(c, Some(Visibilidade::Publica), Perfil::Padrao);
    let ev = r
        .avaliacao
        .criticas
        .iter()
        .find(|x| x.critica.regra == "github.inventory.comments")
        .unwrap()
        .critica
        .evidencia
        .em(repoguard::i18n::Idioma::En);
    assert!(ev.ends_with(": 3"), "{ev}");
}

#[test]
fn publicar_um_privado_gratuito_pede_a_protecao_depois() {
    let r = rodar(cliente_real(), Some(Visibilidade::Publica), Perfil::Padrao);
    let motivos = r.nv_motivos();
    assert!(
        motivos.iter().any(|c| c.contains("after publishing")),
        "{motivos:?}"
    );
    // Sem `--public`, só a crítica do plano.
    let r = rodar(cliente_real(), Some(Visibilidade::Privada), Perfil::Padrao);
    assert!(
        !textos_de_conferir(&r)
            .iter()
            .any(|c| c.contains("after publishing"))
    );
}

/// O repositório privado gratuito novo (nada fora do Git), como a API real respondeu.
fn cliente_real_vazio() -> ClienteFalso {
    let mut c = cliente_real();
    for p in [
        "/issues?state=all&per_page=1",
        "/pulls?state=all&per_page=1",
        "/pulls?state=closed&per_page=1",
    ] {
        let caminho = format!("{R}{p}");
        c = c.com_resposta(&caminho, contagem(&caminho, 0));
    }
    c.com(
        &format!("{R}/actions/runs?per_page=1"),
        200,
        json!({"total_count": 0, "workflow_runs": []}),
    )
}

#[test]
fn em_publico_limite_que_impede_criterio_publico_nunca_deixa_publicar() {
    for perfil in [Perfil::Padrao, Perfil::Producao] {
        let r = rodar(cliente_real_vazio(), Some(Visibilidade::Publica), perfil);
        assert_eq!(
            r.avaliacao.pode_publicar,
            Some(PodePublicar::NaoVerificado),
            "{perfil:?}: {:?}",
            r.nv_motivos()
        );
        let motivos = r.nv_motivos();
        for parte in ["Upgrade to GitHub Pro", "Not Found", "Fork PR approval"] {
            assert!(
                motivos.iter().any(|m| m.contains(parte)),
                "{parte}: {motivos:?}"
            );
        }
    }
}

#[test]
fn em_privado_os_limites_ficam_em_conferir_a_mao() {
    let r = rodar(
        cliente_real_vazio(),
        Some(Visibilidade::Privada),
        Perfil::Padrao,
    );
    assert!(
        r.avaliacao.nao_verificados.is_empty(),
        "{:?}",
        r.nv_motivos()
    );
    assert!(
        textos_de_conferir(&r)
            .iter()
            .any(|c| c.contains("security_and_analysis")),
        "{:?}",
        textos_de_conferir(&r)
    );
}

#[test]
fn subcampo_ausente_de_security_and_analysis_continua_nao_verificado() {
    let mut repo = repo_json("private", true);
    repo["security_and_analysis"]
        .as_object_mut()
        .unwrap()
        .remove("secret_scanning");
    let c = tudo_certo("private").com(R, 200, repo);
    let r = rodar(c, Some(Visibilidade::Privada), Perfil::Padrao);
    assert!(
        r.nv_motivos().iter().any(|m| m.contains("secret_scanning")),
        "{:?}",
        r.nv_motivos()
    );
    assert!(
        textos_de_conferir(&r).is_empty(),
        "{:?}",
        textos_de_conferir(&r)
    );
}

fn user_do_dono(escopos: Option<&str>) -> Result<Resposta, ErroHttp> {
    Ok(Resposta {
        status: 200,
        corpo: json!({"login": "dono", "type": "User"}).to_string(),
        escopos: escopos.map(str::to_string),
        ..Default::default()
    })
}

#[test]
fn inexistente_so_com_token_classico_do_dono_com_escopo_repo() {
    for escopos in [None, Some("public_repo, read:org"), Some("")] {
        let c = ClienteFalso::default().com_resposta("/user", user_do_dono(escopos));
        let r = rodar(c, Some(Visibilidade::Publica), Perfil::Padrao);
        assert_eq!(
            r.preparado_nota,
            "GitHub not validated: repository does not exist or the token cannot see it",
            "{escopos:?}"
        );
        assert_eq!(r.avaliacao.veredito, Veredito::NaoVerificado);
    }
    let c = ClienteFalso::default()
        .com_resposta("/user", user_do_dono(Some("read:org, repo, workflow")));
    let r = rodar(c, Some(Visibilidade::Publica), Perfil::Padrao);
    assert_eq!(
        r.preparado_nota,
        "GitHub not validated: repository does not exist"
    );
}

// ---- Análise de código, chaves, webhooks, SHA, colaboradores e e-mail ----

/// Um exemplo da descrição OpenAPI do GitHub (`tests/dados/github-docs/`): o caminho e o corpo.
fn exemplo(nome: &str) -> (String, Value) {
    let caminho = format!(
        "{}/tests/dados/github-docs/{nome}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&caminho).unwrap()).unwrap();
    (
        v["caminho"].as_str().unwrap().to_string(),
        v["corpo"].clone(),
    )
}

const ANALISES: &str =
    "/repos/dono/repo/code-scanning/analyses?ref=refs%2Fheads%2Fmain&per_page=30";
const LINGUAGENS: &str = "/repos/dono/repo/languages";
const SETUP: &str = "/repos/dono/repo/code-scanning/default-setup";

/// Uma análise do exemplo do GitHub com a data e o erro trocados.
fn analise(data: &str, erro: &str) -> Value {
    let (_, corpo) = exemplo("analises");
    let mut a = corpo[0].clone();
    a["created_at"] = json!(data);
    a["error"] = json!(erro);
    a
}

/// `default-setup` sem configuração (o exemplo do GitHub com `state` trocado), Python no repositório.
fn sem_default_setup(analises: Value) -> ClienteFalso {
    let (_, mut setup) = exemplo("default-setup");
    setup["state"] = json!("not-configured");
    let (_, linguagens) = exemplo("linguagens");
    tudo_certo("public")
        .com(SETUP, 200, setup)
        .com(ANALISES, 200, analises)
        .com(LINGUAGENS, 200, linguagens)
}

fn evidencias(r: &Rodada, regra: &str) -> Vec<String> {
    r.avaliacao
        .criticas
        .iter()
        .filter(|c| c.critica.regra == regra)
        .map(|c| c.critica.evidencia.em(repoguard::i18n::Idioma::En))
        .collect()
}

const CS: &str = "github.code-scanning-disabled";

#[test]
fn default_setup_configurado_nao_pede_mais_nada() {
    let r = rodar(tudo_certo("public"), None, Perfil::Padrao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert!(r.cliente.pediu(SETUP));
    assert!(!r.cliente.pediu(&format!("{R}/code-scanning/analyses")));
    assert!(!r.cliente.pediu(LINGUAGENS));
}

#[test]
fn analise_por_workflow_proprio_nao_e_achado() {
    // 10 e 90 dias antes de 2026-12-13: conta, de qualquer ferramenta, e as linguagens nem são pedidas.
    for data in ["2026-12-03T15:05:21Z", "2026-09-14T00:00:00Z"] {
        let mut a = analise(data, "");
        a["tool"]["name"] = json!("Outra ferramenta");
        let r = rodar(sem_default_setup(json!([a])), None, Perfil::Padrao);
        assert!(r.regras().is_empty(), "{data}: {:?}", r.regras());
        assert!(r.avaliacao.nao_verificados.is_empty(), "{data}");
        assert!(!r.cliente.pediu(LINGUAGENS));
    }
    // A mais nova sem erro vale, mesmo com falhas depois dela.
    let r = rodar(
        sem_default_setup(json!([
            analise("2026-12-12T00:00:00Z", "falhou"),
            analise("2026-12-01T00:00:00Z", "")
        ])),
        None,
        Perfil::Padrao,
    );
    assert!(r.regras().is_empty(), "{:?}", r.regras());

    let r = rodar(
        sem_default_setup(json!([analise("2026-09-13T23:00:00Z", "")])),
        None,
        Perfil::Padrao,
    );
    assert_eq!(r.regras(), vec![CS]);
    // A data, não a idade: o id do achado não muda de um dia para o outro.
    assert!(
        evidencias(&r, CS)[0].ends_with("last successful code scanning analysis on 2026-09-13"),
        "{:?}",
        evidencias(&r, CS)
    );
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::Nao));

    // Sem análise: 404 `no analysis found`, lista vazia, ou só análises com erro.
    for c in [
        sem_default_setup(json!([])).com(ANALISES, 404, json!({"message": "no analysis found"})),
        sem_default_setup(json!([])),
        sem_default_setup(json!([analise("2026-12-12T00:00:00Z", "falhou")])),
    ] {
        let r = rodar(c, None, Perfil::Padrao);
        assert_eq!(r.regras(), vec![CS]);
        assert!(
            evidencias(&r, CS)[0].contains("no successful"),
            "{:?}",
            evidencias(&r, CS)
        );
        assert!(
            r.avaliacao.nao_verificados.is_empty(),
            "{:?}",
            r.nv_motivos()
        );
    }

    // Sem linguagem do CodeQL: não se aplica.
    for linguagens in [json!({}), json!({"Shell": 10, "Dockerfile": 3, "PHP": 9})] {
        let c = sem_default_setup(json!([])).com(LINGUAGENS, 200, linguagens);
        let r = rodar(c, None, Perfil::Padrao);
        assert!(r.regras().is_empty(), "{:?}", r.regras());
        assert!(r.avaliacao.nao_verificados.is_empty());
    }

    // Repositório privado, relatório privado: não roda.
    let r = rodar(tudo_certo("private"), None, Perfil::Producao);
    assert!(!r.cliente.pediu(&format!("{R}/code-scanning")));
    assert!(!r.cliente.pediu(LINGUAGENS));
}

#[test]
fn analise_na_branch_padrao_com_barra_vai_codificada() {
    let mut repo = repo_json("public", true);
    repo["default_branch"] = json!("release/v1");
    let c = sem_default_setup(json!([])).com(R, 200, repo);
    let r = rodar(c, None, Perfil::Padrao);
    assert!(r.cliente.pediu(&format!(
        "{R}/code-scanning/analyses?ref=refs%2Fheads%2Frelease%2Fv1&per_page=30"
    )));
}

#[test]
fn analise_de_codigo_sem_prova_fica_nao_verificada() {
    let proibido = json!({"message": "Resource not accessible by personal access token"});
    let recente = json!([analise("2026-12-01T00:00:00Z", "")]);
    // `default-setup` ilegível mas análise recente: está provado.
    let c = sem_default_setup(recente).com(SETUP, 403, proibido.clone());
    let r = rodar(c, None, Perfil::Padrao);
    assert!(r.regras().is_empty() && r.avaliacao.nao_verificados.is_empty());

    let casos: Vec<(ClienteFalso, &str)> = vec![
        (
            sem_default_setup(json!([])).com(SETUP, 403, proibido.clone()),
            "Administration: read",
        ),
        (
            sem_default_setup(json!([])).com(ANALISES, 403, proibido.clone()),
            "Code scanning alerts: read",
        ),
        (
            // 404 que não fala de análise não é prova.
            sem_default_setup(json!([])).com(ANALISES, 404, json!({"message": "Not Found"})),
            "Code scanning alerts: read",
        ),
        (
            sem_default_setup(json!([])).com(SETUP, 200, json!({"state": "outro"})),
            "state",
        ),
        (sem_default_setup(json!({"x": 1})), "analyses"),
        (
            sem_default_setup(json!([analise("2026-12-15T00:00:00Z", "")])),
            "created_at",
        ),
        (
            sem_default_setup(json!([analise("ontem", "")])),
            "created_at",
        ),
        (
            sem_default_setup(json!([])).com(LINGUAGENS, 200, json!([1])),
            "languages",
        ),
        (
            sem_default_setup(json!([])).com(LINGUAGENS, 403, proibido.clone()),
            "Metadata: read",
        ),
    ];
    for (c, parte) in casos {
        let r = rodar(c, None, Perfil::Padrao);
        assert!(r.regras().is_empty(), "{parte}: {:?}", r.regras());
        let motivos = r.nv_motivos();
        assert!(
            motivos.iter().any(|m| m.contains(parte)),
            "{parte}: {motivos:?}"
        );
        assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::NaoVerificado));
    }

    // Uma data de amanhã (fuso) ainda vale.
    let c = sem_default_setup(json!([analise("2026-12-14T01:00:00Z", "")]));
    let r = rodar(c, None, Perfil::Padrao);
    assert!(r.regras().is_empty() && r.avaliacao.nao_verificados.is_empty());

    // Página cheia só de falhas recentes: pode haver uma análise boa na página seguinte.
    let link = format!(r#"<https://api.github.com{ANALISES}&page=2>; rel="next""#);
    let c = sem_default_setup(json!([])).com_resposta(
        ANALISES,
        pagina(
            json!([analise("2026-12-12T00:00:00Z", "falhou")]),
            Some(link),
        ),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert!(
        r.nv_motivos()
            .iter()
            .any(|m| m.contains("more analyses than one page"))
    );
}

#[test]
fn analise_de_codigo_em_privado_com_public_e_limite_de_visibilidade() {
    let recusa = json!({"message": "Code Security must be enabled for this repository to use code scanning."});
    let c = tudo_certo("private")
        .com(SETUP, 403, recusa.clone())
        .com(ANALISES, 403, recusa.clone())
        .com(LINGUAGENS, 200, json!({"Rust": 1}));
    let r = rodar(c, Some(Visibilidade::Publica), Perfil::Padrao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    let motivos = r.nv_motivos();
    assert!(
        motivos
            .iter()
            .any(|m| m.contains("only on public repositories")),
        "{motivos:?}"
    );
    assert!(
        !motivos.iter().any(|m| m.contains("Code scanning alerts")),
        "{motivos:?}"
    );
}

const CHAVES: &str = "/repos/dono/repo/keys?per_page=100";
const GANCHOS: &str = "/repos/dono/repo/hooks?per_page=100";

fn chave(id: u64, so_leitura: bool) -> Value {
    let (_, corpo) = exemplo("chaves");
    let mut k = corpo[0].clone();
    k["id"] = json!(id);
    k["read_only"] = json!(so_leitura);
    k["title"] = json!("TITULO-SECRETO-DA-CHAVE");
    k["added_by"] = json!("LOGIN-DE-QUEM-ADICIONOU");
    k
}

#[test]
fn chave_de_deploy_com_escrita() {
    let c = tudo_certo("private").com(
        CHAVES,
        200,
        json!([chave(11, false), chave(12, true), chave(13, false)]),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(
        r.regras(),
        vec!["github.deploy-key-write", "github.deploy-key-write"]
    );
    assert_eq!(
        evidencias(&r, "github.deploy-key-write"),
        vec![
            "deploy key 11 has write access",
            "deploy key 13 has write access"
        ]
    );
}

#[test]
fn chave_so_leitura() {
    let mut desligada = chave(14, false);
    desligada["enabled"] = json!(false);
    let c = tudo_certo("private").com(CHAVES, 200, json!([chave(12, true), desligada]));
    let r = rodar(c, None, Perfil::Producao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert!(r.avaliacao.nao_verificados.is_empty());

    // Sem `read_only` não há prova nem de um lado nem do outro.
    let mut sem_campo = chave(15, false);
    sem_campo.as_object_mut().unwrap().remove("read_only");
    let c = tudo_certo("private").com(CHAVES, 200, json!([sem_campo]));
    let r = rodar(c, None, Perfil::Producao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert!(r.nv_motivos().iter().any(|m| m.contains("read_only")));
}

#[test]
fn chaves_e_webhooks_seguem_a_paginacao_e_a_lista_cortada_fica_nao_verificada() {
    let proxima = |c: &str| format!(r#"<https://api.github.com{c}&page=2>; rel="next""#);
    let c = tudo_certo("private")
        .com_resposta(
            CHAVES,
            pagina(json!([chave(1, true)]), Some(proxima(CHAVES))),
        )
        .com(&format!("{CHAVES}&page=2"), 200, json!([chave(2, false)]));
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(
        evidencias(&r, "github.deploy-key-write"),
        vec!["deploy key 2 has write access"]
    );

    let fora = r#"<https://evil.example/x>; rel="next""#.to_string();
    for caminho in [CHAVES, GANCHOS] {
        let c = tudo_certo("private").com_resposta(caminho, pagina(json!([]), Some(fora.clone())));
        let r = rodar(c, None, Perfil::Padrao);
        assert!(!r.avaliacao.nao_verificados.is_empty(), "{caminho}");
    }
}

fn gancho(id: u64, url: &str, insecure_ssl: Value, segredo: Option<&str>) -> Value {
    let (_, corpo) = exemplo("webhooks");
    let mut g = corpo[0].clone();
    g["id"] = json!(id);
    g["config"]["url"] = json!(url);
    g["config"]["insecure_ssl"] = insecure_ssl;
    if let Some(s) = segredo {
        g["config"]["secret"] = json!(s);
    }
    g
}

const URL_SECRETA: &str = "https://ganchos.example.invalid/SEGREDO-NO-CAMINHO";

#[test]
fn webhook_inseguro() {
    let http = "HTTP://ganchos.example.invalid/SEGREDO-NO-CAMINHO";
    let mut inativo = gancho(9, http, json!("1"), None);
    inativo["active"] = json!(false);
    let c = tudo_certo("private").com(
        GANCHOS,
        200,
        json!([
            gancho(1, http, json!("0"), Some("********")),
            gancho(2, URL_SECRETA, json!("1"), Some("********")),
            gancho(3, URL_SECRETA, json!(0), None),
            gancho(4, URL_SECRETA, json!("0"), Some("")),
            gancho(5, http, json!(1), None),
            gancho(6, URL_SECRETA, json!("0"), Some("********")),
            inativo,
        ]),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(
        evidencias(&r, "github.insecure-webhook"),
        vec![
            "webhook 1: url: http",
            "webhook 2: insecure_ssl: 1",
            "webhook 3: secret: none",
            "webhook 4: secret: none",
            "webhook 5: url: http; insecure_ssl: 1; secret: none",
        ]
    );
    assert!(
        r.avaliacao.nao_verificados.is_empty(),
        "{:?}",
        r.nv_motivos()
    );
}

#[test]
fn webhook_incompleto_fica_nao_verificado() {
    let segredo = Some("********");
    let mut sem_config = gancho(1, URL_SECRETA, json!("0"), segredo);
    sem_config.as_object_mut().unwrap().remove("config");
    let mut sem_url = gancho(2, URL_SECRETA, json!("0"), segredo);
    sem_url["config"].as_object_mut().unwrap().remove("url");
    let mut sem_ssl = gancho(3, URL_SECRETA, json!("0"), segredo);
    sem_ssl["config"]
        .as_object_mut()
        .unwrap()
        .remove("insecure_ssl");
    let mut segredo_numero = gancho(4, URL_SECRETA, json!("0"), None);
    segredo_numero["config"]["secret"] = json!(5);
    for g in [
        sem_config,
        sem_url,
        sem_ssl,
        segredo_numero,
        gancho(5, URL_SECRETA, json!("2"), segredo),
        gancho(6, "ftp://ganchos.example.invalid/x", json!("0"), segredo),
    ] {
        let c = tudo_certo("private").com(GANCHOS, 200, json!([g.clone()]));
        let r = rodar(c, None, Perfil::Padrao);
        assert!(r.regras().is_empty(), "{g}: {:?}", r.regras());
        assert_eq!(r.avaliacao.nao_verificados.len(), 1, "{g}");
    }
    // Sem `active`, conta como ligado.
    let mut sem_active = gancho(7, URL_SECRETA, json!("0"), None);
    sem_active.as_object_mut().unwrap().remove("active");
    let c = tudo_certo("private").com(GANCHOS, 200, json!([sem_active]));
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(r.regras(), vec!["github.insecure-webhook"]);
}

#[test]
fn url_de_webhook_titulo_de_chave_e_login_nao_saem_em_nenhum_formato() {
    let d = tempfile::tempdir().unwrap();
    let eco = json!({
        "message": format!("Bad {URL_SECRETA} TITULO-SECRETO-DA-CHAVE LOGIN-DE-QUEM-ADICIONOU")
    });
    let listas = |status: u16| {
        let corpo = |lista: Value| if status == 200 { lista } else { eco.clone() };
        tudo_certo("public")
            .com(
                GANCHOS,
                status,
                corpo(json!([
                    gancho(1, URL_SECRETA, json!("1"), None),
                    gancho(2, URL_SECRETA, json!("x"), None),
                ])),
            )
            .com(CHAVES, status, corpo(json!([chave(11, false)])))
            .com(
                &format!("{R}/collaborators?affiliation=all&per_page=100"),
                status,
                corpo(json!([
                    {"login": "LOGIN-DE-QUEM-ADICIONOU", "permissions": {"push": true}}
                ])),
            )
    };
    for status in [200, 403, 422] {
        let mut o = opcoes(d.path(), Some("dono/repo"));
        o.perfil = Some(Perfil::Producao);
        let (_, r) = check(&o, listas(status), true);
        let mut saidas = todas_as_saidas(&r);
        saidas.push(format!("{:?}", r.resultados));
        for s in saidas {
            for proibido in [
                "SEGREDO-NO-CAMINHO",
                "ganchos.example",
                "TITULO-SECRETO",
                "LOGIN-DE-QUEM",
                "ssh-rsa",
            ] {
                assert!(!s.contains(proibido), "{status}: {proibido} vazou:\n{s}");
            }
        }
    }
}

#[test]
fn sha_nao_exigido() {
    let permissoes = format!("{R}/actions/permissions");
    let (_, mut exemplo_de_permissoes) = exemplo("permissoes-actions");
    exemplo_de_permissoes["sha_pinning_required"] = json!(false);
    let c = tudo_certo("private").com(&permissoes, 200, exemplo_de_permissoes);
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(r.regras(), vec!["github.sha-pinning-not-required"]);

    // Actions desligadas ou só locais: não há o que exigir.
    for corpo in [
        json!({"enabled": false}),
        json!({"enabled": true, "allowed_actions": "local_only", "sha_pinning_required": false}),
    ] {
        let c = tudo_certo("private").com(&permissoes, 200, corpo);
        let r = rodar(c, None, Perfil::Padrao);
        assert!(r.regras().is_empty(), "{:?}", r.regras());
        assert!(r.avaliacao.nao_verificados.is_empty());
    }
    // Campo ausente, tipo errado ou valor desconhecido: nem achado nem `ok`.
    for corpo in [
        json!({"enabled": true, "allowed_actions": "all"}),
        json!({"enabled": true, "allowed_actions": "all", "sha_pinning_required": "false"}),
        json!({"allowed_actions": "all", "sha_pinning_required": false}),
        json!({"enabled": true, "allowed_actions": "novo", "sha_pinning_required": false}),
    ] {
        let c = tudo_certo("private").com(&permissoes, 200, corpo.clone());
        let r = rodar(c, None, Perfil::Producao);
        assert!(r.regras().is_empty(), "{corpo}: {:?}", r.regras());
        assert_eq!(r.avaliacao.nao_verificados.len(), 1, "{corpo}");
        assert_eq!(r.avaliacao.veredito, Veredito::NaoVerificado);
    }
}

const OUTSIDE: &str = "/repos/dono/repo/collaborators?affiliation=outside&per_page=100";
const TODOS_COL: &str = "/repos/dono/repo/collaborators?affiliation=all&per_page=100";
const COL: &str = "github.outside-collaborators";

fn colaborador(login: &str, push: bool) -> Value {
    let (_, corpo) = exemplo("colaboradores");
    let mut c = corpo[0].clone();
    c["login"] = json!(login);
    c["permissions"]["push"] = json!(push);
    c
}

fn de_organizacao(lista: Value) -> ClienteFalso {
    let mut repo = repo_json("private", true);
    repo["owner"]["type"] = json!("Organization");
    tudo_certo("private")
        .com(R, 200, repo)
        .com(OUTSIDE, 200, lista)
}

#[test]
fn colaboradores_externos() {
    let c = de_organizacao(json!([
        colaborador("a", true),
        colaborador("b", true),
        colaborador("c", false)
    ]));
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(r.regras(), vec![COL]);
    assert_eq!(
        evidencias(&r, COL),
        vec!["outside collaborators with write access: 2"]
    );
    assert_eq!(r.avaliacao.veredito, Veredito::Seguro);

    let r = rodar(de_organizacao(json!([])), None, Perfil::Producao);
    assert!(r.regras().is_empty() && r.avaliacao.nao_verificados.is_empty());

    // Conta pessoal: todos menos o dono, sem diferenciar maiúsculas.
    let c = tudo_certo("private").com(
        TODOS_COL,
        200,
        json!([colaborador("DONO", true), colaborador("outra", true)]),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(
        evidencias(&r, COL),
        vec!["outside collaborators with write access: 1"]
    );
    assert!(!r.cliente.pediu(OUTSIDE));

    // Lista cortada: "pelo menos".
    let fora = r#"<https://evil.example/x>; rel="next""#.to_string();
    let c = tudo_certo("private").com_resposta(
        TODOS_COL,
        pagina(json!([colaborador("outra", true)]), Some(fora.clone())),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert_eq!(
        evidencias(&r, COL),
        vec!["outside collaborators with write access: at least 1"]
    );
    // Cortada sem ninguém contado: não há prova de que não há.
    let c = tudo_certo("private").com_resposta(TODOS_COL, pagina(json!([]), Some(fora)));
    let r = rodar(c, None, Perfil::Padrao);
    assert!(r.regras().is_empty());
    assert_eq!(r.avaliacao.nao_verificados.len(), 1);

    // Sem `permissions`, sem prova.
    let mut sem = colaborador("outra", true);
    sem.as_object_mut().unwrap().remove("permissions");
    let c = tudo_certo("private").com(TODOS_COL, 200, json!([sem]));
    let r = rodar(c, None, Perfil::Padrao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert!(r.nv_motivos().iter().any(|m| m.contains("permissions")));
}

#[test]
fn sem_administrador() {
    for (status, mensagem) in [
        (403, "Resource not accessible by personal access token"),
        (404, "Not Found"),
    ] {
        let corpo = json!({"message": mensagem});
        let c = tudo_certo("private")
            .com(R, 200, repo_json("private", false))
            .com(CHAVES, status, corpo.clone())
            .com(GANCHOS, status, corpo.clone());
        let r = rodar(c, None, Perfil::Producao);
        assert!(r.regras().is_empty(), "{:?}", r.regras());
        let motivos = r.nv_motivos();
        for (caminho, permissao) in [
            ("/repos/dono/repo/keys", "Administration: read"),
            ("/repos/dono/repo/hooks", "Webhooks: read"),
        ] {
            assert!(
                motivos
                    .iter()
                    .any(|m| m.contains(caminho) && m.contains(permissao)),
                "{status} {caminho}: {motivos:?}"
            );
        }
    }
}

#[test]
fn email_privado_e_item_para_conferir() {
    let email = |r: &Rodada| {
        textos_de_conferir(r)
            .into_iter()
            .filter(|t| t.contains("Keep my email addresses private"))
            .collect::<Vec<_>>()
    };
    let r = rodar(tudo_certo("public"), None, Perfil::Padrao);
    let itens = email(&r);
    assert_eq!(itens.len(), 1, "{itens:?}");
    assert!(
        itens[0].contains("https://github.com/settings/emails"),
        "{itens:?}"
    );
    assert!(itens[0].contains("personal address"), "{itens:?}");
    let r = rodar(tudo_certo("private"), None, Perfil::Padrao);
    assert!(email(&r).is_empty());
}

/// As formas das respostas que o GitHub deu a um admin deste próprio projeto em 22/12/2026: `default-setup`
/// `not-configured` com workflow próprio ativo, análises recentes com `error` vazio, listas vazias,
/// `sha_pinning_required: false` e o dono na lista de colaboradores.
#[test]
fn respostas_de_um_repositorio_com_codeql_proprio_so_apontam_o_sha() {
    let analise_real =
        |data: &str| json!({"created_at": data, "error": "", "tool": {"name": "CodeQL"}});
    let c = tudo_certo("public")
        .com(SETUP, 200, json!({"state": "not-configured"}))
        .com(
            ANALISES,
            200,
            json!([
                analise_real("2026-12-22T17:27:59Z"),
                analise_real("2026-12-22T12:51:50Z"),
                analise_real("2026-12-22T12:46:31Z")
            ]),
        )
        .com(
            &format!("{R}/actions/permissions"),
            200,
            json!({"enabled": true, "allowed_actions": "all", "sha_pinning_required": false}),
        )
        .com(
            TODOS_COL,
            200,
            json!([{"login": "dono", "role_name": "admin", "permissions": {"push": true}}]),
        );
    let d = tempfile::tempdir().unwrap();
    let cliente: Arc<dyn ClienteHttp> = Arc::new(c);
    let acesso = move || Acesso {
        cliente: Arc::clone(&cliente),
        token: Some(token()),
    };
    let dia = NaiveDate::from_ymd_opt(2026, 12, 22).unwrap();
    let r = executar_github_check(&opcoes(d.path(), Some("dono/repo")), dia, &acesso).unwrap();
    let regras: Vec<&str> = r
        .avaliacao
        .criticas
        .iter()
        .map(|c| c.critica.regra.as_str())
        .collect();
    assert_eq!(regras, vec!["github.sha-pinning-not-required"]);
    assert!(r.avaliacao.nao_verificados.is_empty());
    assert_eq!(r.conferir_a_mao.len(), 1);
    assert!(renderizar(&r, Formato::Texto).contains("Keep my email addresses private"));
}

// ---- Permissão dos colaboradores, campos malformados, SSO e Code Security ----

fn como_resolver(r: &Rodada) -> Vec<String> {
    r.avaliacao
        .nao_verificados
        .iter()
        .map(|n| repoguard::i18n::t(repoguard::i18n::Idioma::En, &n.como_resolver))
        .collect()
}

fn o_que(r: &Rodada) -> Vec<String> {
    r.avaliacao
        .nao_verificados
        .iter()
        .map(|n| n.o_que.em(repoguard::i18n::Idioma::En))
        .collect()
}

#[test]
fn recusa_dos_colaboradores_diz_o_que_o_usuario_do_token_precisa() {
    let recusa = json!({"message": "Must have push access to view repository collaborators."});
    for (c, organizacao) in [
        (
            tudo_certo("private").com(TODOS_COL, 403, recusa.clone()),
            false,
        ),
        (
            de_organizacao(json!([])).com(OUTSIDE, 403, recusa.clone()),
            true,
        ),
        (
            de_organizacao(json!([])).com(OUTSIDE, 404, json!({"message": "Not Found"})),
            true,
        ),
    ] {
        let r = rodar(c, None, Perfil::Padrao);
        let textos = como_resolver(&r);
        assert_eq!(textos.len(), 1, "{organizacao}: {textos:?}");
        for parte in [
            "write access",
            "`Metadata: read`",
            "`repo` and `read:org`",
            "member of the organization",
        ] {
            assert!(textos[0].contains(parte), "{parte}: {textos:?}");
        }
    }
}

#[test]
fn campo_malformado_fica_nao_verificado_sem_achado() {
    let mut chave_enabled = chave(21, false);
    chave_enabled["enabled"] = json!("sim");
    let mut chave_sem_id = chave(22, false);
    chave_sem_id.as_object_mut().unwrap().remove("id");
    let mut gancho_active = gancho(23, URL_SECRETA, json!("1"), None);
    gancho_active["active"] = json!("sim");
    let mut gancho_sem_id = gancho(24, URL_SECRETA, json!("1"), None);
    gancho_sem_id.as_object_mut().unwrap().remove("id");
    let mut dono_estranho = repo_json("private", true);
    dono_estranho["owner"]["type"] = json!("Bot");
    let mut sem_login = colaborador("outra", true);
    sem_login.as_object_mut().unwrap().remove("login");
    let mut erro_numero = analise("2026-12-01T00:00:00Z", "");
    erro_numero["error"] = json!(1);

    // (cenário, campo no motivo, item nomeado)
    let casos: Vec<(ClienteFalso, &str, &str)> = vec![
        (
            tudo_certo("private").com(CHAVES, 200, json!([chave_enabled])),
            "enabled",
            "deploy key 21",
        ),
        (
            tudo_certo("private").com(CHAVES, 200, json!([chave_sem_id])),
            "id",
            "deploy keys",
        ),
        (
            tudo_certo("private").com(GANCHOS, 200, json!([gancho_active])),
            "active",
            "repository webhook 23",
        ),
        (
            tudo_certo("private").com(GANCHOS, 200, json!([gancho_sem_id])),
            "id",
            "repository webhooks",
        ),
        (
            tudo_certo("private").com(R, 200, dono_estranho),
            "owner.type",
            "collaborators with write access",
        ),
        (
            tudo_certo("private").com(TODOS_COL, 200, json!([sem_login])),
            "login",
            "collaborators with write access",
        ),
        (
            sem_default_setup(json!([erro_numero])),
            "error",
            "code scanning analyses of the branch main",
        ),
    ];
    for (c, campo, item) in casos {
        let r = rodar(c, None, Perfil::Padrao);
        assert!(r.regras().is_empty(), "{campo} {item}: {:?}", r.regras());
        assert_eq!(
            r.nv_motivos(),
            vec![format!(
                "the API returned {campo} in a form repo-guard cannot read"
            )],
            "{item}"
        );
        assert_eq!(o_que(&r), vec![item.to_string()]);
    }
}

#[test]
fn chave_e_webhook_nao_verificados_trazem_o_id() {
    let mut sem_campo = chave(15, false);
    sem_campo.as_object_mut().unwrap().remove("read_only");
    let c = tudo_certo("private")
        .com(CHAVES, 200, json!([sem_campo]))
        .com(
            GANCHOS,
            200,
            json!([gancho(4, URL_SECRETA, json!("2"), Some("********"))]),
        );
    let r = rodar(c, None, Perfil::Padrao);
    let mut itens = o_que(&r);
    itens.sort();
    assert_eq!(itens, vec!["deploy key 15", "repository webhook 4"]);
}

#[test]
fn sem_token_nenhuma_lista_e_pedida() {
    let mut repo = repo_json("public", false);
    repo.as_object_mut().unwrap().remove("permissions");
    let c = tudo_certo("public").com(R, 200, repo);
    let r = rodar_com(c, false, None, Perfil::Padrao, ConfigProjeto::default());
    for p in ["/keys", "/hooks", "/collaborators"] {
        assert!(
            !r.cliente.pediu(&format!("{R}{p}")),
            "{p} não devia ser chamado"
        );
    }
    let itens = o_que(&r);
    for item in [
        "deploy keys",
        "repository webhooks",
        "collaborators with write access",
    ] {
        assert!(itens.iter().any(|x| x == item), "{item}: {itens:?}");
    }
}

#[test]
fn pagina_de_analises_cortada_so_prova_quando_passa_de_90_dias() {
    let link = format!(r#"<https://api.github.com{ANALISES}&page=2>; rel="next""#);
    let com_pagina = |data: &str| {
        sem_default_setup(json!([])).com_resposta(
            ANALISES,
            pagina(json!([analise(data, "falhou")]), Some(link.clone())),
        )
    };
    let r = rodar(com_pagina("2026-09-14T00:00:00Z"), None, Perfil::Padrao);
    assert!(r.regras().is_empty(), "{:?}", r.regras());
    assert_eq!(o_que(&r), vec!["code scanning analyses of the branch main"]);
    let r = rodar(com_pagina("2026-09-13T00:00:00Z"), None, Perfil::Padrao);
    assert_eq!(r.regras(), vec![CS]);
    assert!(
        r.avaliacao.nao_verificados.is_empty(),
        "{:?}",
        r.nv_motivos()
    );
}

#[test]
fn privado_sem_code_security_vira_limite_e_nao_achado() {
    let cenario = |sa: Option<(&str, &str)>| {
        let mut repo = repo_json("private", true);
        if let Some((campo, status)) = sa {
            repo["security_and_analysis"][campo] = json!({"status": status});
        }
        let c = sem_default_setup(json!([])).com(R, 200, repo).com(
            ANALISES,
            404,
            json!({"message": "no analysis found"}),
        );
        rodar(c, Some(Visibilidade::Publica), Perfil::Padrao)
    };
    for sa in [None, Some(("code_security", "disabled"))] {
        let r = cenario(sa);
        assert!(evidencias(&r, CS).is_empty(), "{sa:?}");
        let motivos = r.nv_motivos();
        assert!(
            motivos.iter().any(|m| m.contains("Code Security")),
            "{sa:?}: {motivos:?}"
        );
        assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::NaoVerificado));
    }
    for campo in ["code_security", "advanced_security"] {
        let r = cenario(Some((campo, "enabled")));
        assert_eq!(evidencias(&r, CS).len(), 1, "{campo}");
    }
}

#[test]
fn recusa_por_sso_pede_a_autorizacao_sem_repetir_o_texto() {
    let sso = json!({"message": "Resource protected by organization SAML enforcement. TEXTO-DO-SERVIDOR"});
    for caminho in [
        format!("{R}/keys?per_page=100"),
        format!("{R}/hooks?per_page=100"),
        format!("{R}/actions/permissions"),
        format!("{R}/branches/main/protection"),
        TODOS_COL.to_string(),
    ] {
        let c = tudo_certo("private").com(&caminho, 403, sso.clone());
        let r = rodar(c, None, Perfil::Padrao);
        assert_eq!(
            como_resolver(&r),
            vec!["authorize the token for the organization (SSO)"],
            "{caminho}"
        );
        let motivos = r.nv_motivos();
        assert!(
            motivos[0].contains("403") && motivos[0].contains("SSO"),
            "{motivos:?}"
        );
        assert!(
            !format!("{motivos:?}").contains("TEXTO-DO-SERVIDOR"),
            "{motivos:?}"
        );
    }
    // A consulta inicial também.
    let d = tempfile::tempdir().unwrap();
    let c = ClienteFalso::default().com(R, 403, sso.clone());
    let (_, r) = check(&opcoes(d.path(), Some("dono/repo")), c, true);
    let textos: Vec<String> = r
        .avaliacao
        .nao_verificados
        .iter()
        .map(|n| repoguard::i18n::t(repoguard::i18n::Idioma::En, &n.como_resolver))
        .collect();
    assert_eq!(
        textos,
        vec!["authorize the token for the organization (SSO)"]
    );
    assert!(!renderizar(&r, Formato::Json).contains("TEXTO-DO-SERVIDOR"));
    // `sso` dentro de outra palavra não conta.
    let c = tudo_certo("private").com(
        &format!("{R}/actions/permissions"),
        403,
        json!({"message": "Resource associated with another lesson"}),
    );
    let r = rodar(c, None, Perfil::Padrao);
    assert!(
        r.nv_motivos()[0].contains("associated"),
        "{:?}",
        r.nv_motivos()
    );
}

// ---- Download de logs do Actions ----

use repoguard::conectores::github::http::{
    ErroDownload, RespostaDownload, destino_permitido, e_host_de_log, seguir_um_redirecionamento,
};

#[test]
fn host_de_log_so_no_formato_exato() {
    assert!(e_host_de_log(
        "https://productionresultssa12.blob.core.windows.net/x?sig=1"
    ));
    assert!(e_host_de_log(
        "https://productionresultssa0.blob.core.windows.net"
    ));
    for ruim in [
        "http://productionresultssa12.blob.core.windows.net/x",
        "https://productionresultssa.blob.core.windows.net/x",
        "https://productionresultssa12a.blob.core.windows.net/x",
        "https://productionresultssa12.blob.core.windows.net.mal.com/x",
        "https://xproductionresultssa1.blob.core.windows.net/x",
        "https://usuario@productionresultssa12.blob.core.windows.net/x",
        "https://productionresultssa12.blob.core.windows.net:443/x",
        "https://productionresultssa12.blob.core.windows.net\\@mal.com/x",
        "https://mal.com/productionresultssa12.blob.core.windows.net",
        "https://outraconta.blob.core.windows.net/x",
        "https://objects.githubusercontent.com/x",
        "",
    ] {
        assert!(!e_host_de_log(ruim), "{ruim:?}");
    }
    // O host de asset e o de log não se confundem.
    assert!(!destino_permitido(
        "https://productionresultssa12.blob.core.windows.net/x"
    ));
}

type Pedidos = Vec<(String, Option<String>)>;

/// Roda o redirecionamento contra respostas em ordem e devolve cada URL pedida com o token que foi junto.
fn redirecionar(respostas: Vec<(u16, Option<&str>, bool)>) -> (Result<u16, ErroDownload>, Pedidos) {
    let token = Token::novo(TOKEN_FALSO).unwrap();
    let mut pedidos = Vec::new();
    let mut fila = respostas.into_iter();
    let r = seguir_um_redirecionamento(
        "https://api.github.com/repos/o/r/actions/jobs/1/logs",
        Some(&token),
        e_host_de_log,
        &mut |url, t| {
            pedidos.push((url.to_string(), t.map(|t| t.valor().to_string())));
            let (status, destino, limite_esgotado) = fila.next().expect("pedido a mais");
            Ok(RespostaDownload {
                status,
                destino: destino.map(str::to_string),
                limite_esgotado,
                corpo: status,
            })
        },
    );
    (r, pedidos)
}

const DESTINO_DE_LOG: &str = "https://productionresultssa1.blob.core.windows.net/l?sig=segredo";

#[test]
fn token_nao_segue_o_redirecionamento() {
    let (r, pedidos) = redirecionar(vec![(302, Some(DESTINO_DE_LOG), false), (200, None, false)]);
    assert_eq!(r, Ok(200));
    assert_eq!(
        pedidos,
        vec![
            (
                "https://api.github.com/repos/o/r/actions/jobs/1/logs".to_string(),
                Some(TOKEN_FALSO.to_string())
            ),
            (DESTINO_DE_LOG.to_string(), None),
        ]
    );
}

#[test]
fn segundo_redirecionamento_e_host_estranho_sao_recusados() {
    let (r, pedidos) = redirecionar(vec![
        (302, Some(DESTINO_DE_LOG), false),
        (302, Some(DESTINO_DE_LOG), false),
    ]);
    assert_eq!(r, Err(ErroDownload::Status(302)));
    assert_eq!(pedidos.len(), 2);

    for destino in [Some("https://mal.example/l"), None] {
        let (r, pedidos) = redirecionar(vec![(302, destino, false)]);
        assert_eq!(r, Err(ErroDownload::Redirecionamento), "{destino:?}");
        assert_eq!(pedidos.len(), 1, "o destino recusado não é pedido");
    }
}

#[test]
fn limite_de_taxa_do_download_tem_erro_proprio() {
    for (status, esgotado, esperado) in [
        (429, false, ErroDownload::Limite(429)),
        (403, true, ErroDownload::Limite(403)),
        (403, false, ErroDownload::Status(403)),
        (410, false, ErroDownload::Status(410)),
        // Uma resposta boa com o último pedido da janela não é limite.
        (404, true, ErroDownload::Status(404)),
    ] {
        let (r, _) = redirecionar(vec![(status, None, esgotado)]);
        assert_eq!(r, Err(esperado), "{status} {esgotado}");
    }
}

#[test]
fn paginar_ate_respeita_o_teto() {
    let base = "https://api.github.com";
    let mut c = ClienteFalso::default();
    for p in 1..=102u32 {
        let caminho = if p == 1 {
            "/l?per_page=100".to_string()
        } else {
            format!("/l?per_page=100&page={p}")
        };
        let link = format!(r#"<{base}/l?per_page=100&page={}>; rel="next""#, p + 1);
        c = c.com_resposta(&caminho, pagina(serde_json::json!([p]), Some(link)));
    }
    let api = Api::new(&c, None);
    let itens = |l: Lista| match l {
        Lista::Itens { itens, truncada } => (itens.len(), truncada),
        Lista::Recusada(l) => panic!("recusada: {}", l.status),
    };
    assert_eq!(
        itens(api.paginar_ate("/l?per_page=100", None, 100).unwrap()),
        (100, true)
    );
    assert_eq!(c.pedidos().len(), 100);
    assert_eq!(
        itens(api.paginar("/l?per_page=100", None).unwrap()),
        (MAX_PAGINAS, true)
    );
    assert_eq!(MAX_PAGINAS, 10);
}

#[test]
fn github_check_publico_indica_o_comando() {
    let comando = |r: &Rodada| {
        textos_de_conferir(r)
            .into_iter()
            .filter(|t| t.contains("repoguard github content dono/repo"))
            .count()
    };
    let caminho = format!("{R}/issues?state=all&per_page=1");
    let com_issues = |vis: &str| tudo_certo(vis).com_resposta(&caminho, contagem(&caminho, 3));
    // Junto do inventário, sem baixar o veredito nem o "pode publicar".
    let r = rodar(com_issues("public"), None, Perfil::Producao);
    assert!(r.regras().contains(&"github.inventory.issues".to_string()));
    assert_eq!(comando(&r), 1, "{:?}", textos_de_conferir(&r));
    assert_eq!(r.avaliacao.veredito, Veredito::Seguro);
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::Sim));
    // Sem nada a varrer, ou em relatório privado, a linha não sai.
    let r = rodar(tudo_certo("public"), None, Perfil::Producao);
    assert_eq!(comando(&r), 0);
    let r = rodar(com_issues("private"), None, Perfil::Padrao);
    assert_eq!(comando(&r), 0);
}
