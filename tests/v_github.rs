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
