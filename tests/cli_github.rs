//! `repoguard github check` e `scan --github` pela linha de comando, só nos caminhos que não tocam a
//! rede: sem alvo, alvo inválido e `github.repo` sem `--github`. O resto é coberto em `v_github.rs` com
//! respostas montadas.

mod comum;

use assert_cmd::Command;
use serde_json::Value;
use std::path::Path;

const TOKEN_FALSO: &str = "TOKEN-FALSO-DE-TESTE-repoguard-0002";

fn rg(dir: &Path) -> Command {
    let mut c = comum::repoguard();
    c.current_dir(dir)
        .env("REPOGUARD_DENYLIST", dir.join("nao-existe-denylist.yml"))
        .env("GH_TOKEN", TOKEN_FALSO)
        .env_remove("GITHUB_TOKEN");
    c
}

fn texto(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn github_check_sem_alvo_imprime_a_nota_e_sai_com_2() {
    let d = tempfile::tempdir().unwrap();
    for formato in ["text", "json", "markdown"] {
        let s = rg(d.path())
            .args(["github", "check", "--format", formato])
            .output()
            .unwrap();
        assert_eq!(s.status.code(), Some(2), "{formato}: {}", texto(&s.stderr));
        let out = texto(&s.stdout);
        assert!(out.contains("GitHub not validated: not provided"), "{out}");
        assert!(!out.contains(TOKEN_FALSO) && !texto(&s.stderr).contains(TOKEN_FALSO));
        if formato == "json" {
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["github"]["validated"], false);
            assert_eq!(v["coverage"]["history"], "not_scanned");
            assert!(v["validators"].as_array().unwrap().is_empty());
        }
    }
}

#[test]
fn alvo_invalido_e_erro_de_uso_sem_vazar_o_token() {
    let d = tempfile::tempdir().unwrap();
    for args in [
        vec!["github", "check", "https://github.com/dono/repo"],
        vec!["scan", "--github", "dono"],
    ] {
        let s = rg(d.path()).args(&args).output().unwrap();
        assert_eq!(s.status.code(), Some(3), "{args:?}");
        let err = texto(&s.stderr);
        assert!(err.contains("OWNER/REPO"), "{err}");
        assert!(!err.contains(TOKEN_FALSO) && !texto(&s.stdout).contains(TOKEN_FALSO));
    }
}

#[test]
fn github_repo_do_yml_nao_deixa_o_scan_online() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join(".repoguard.yml"),
        "github:\n  repo: dono/repo\n",
    )
    .unwrap();
    let s = rg(d.path())
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let out = texto(&s.stdout);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["github"]["note"], "GitHub not validated: not provided");
    assert_eq!(v["github"]["validated"], false);
    assert!(
        v["validators"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["id"] != "github")
    );
    assert!(!out.contains(TOKEN_FALSO) && !texto(&s.stderr).contains(TOKEN_FALSO));
}

#[test]
fn ajuda_lista_o_comando_e_a_flag() {
    let d = tempfile::tempdir().unwrap();
    let ajuda = texto(&rg(d.path()).arg("--help").output().unwrap().stdout);
    assert!(ajuda.contains("github"), "{ajuda}");
    let ajuda = texto(
        &rg(d.path())
            .args(["scan", "--help"])
            .output()
            .unwrap()
            .stdout,
    );
    assert!(ajuda.contains("--github <OWNER/REPO>"), "{ajuda}");
    let ajuda = texto(
        &rg(d.path())
            .args(["github", "check", "--help"])
            .output()
            .unwrap()
            .stdout,
    );
    assert!(ajuda.contains("[OWNER/REPO]"), "{ajuda}");
}

#[test]
fn github_content_sem_alvo_imprime_a_nota_e_sai_com_2() {
    let d = tempfile::tempdir().unwrap();
    let s = rg(d.path())
        .args(["github", "content", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(s.status.code(), Some(2), "{}", texto(&s.stderr));
    let v: Value = serde_json::from_str(&texto(&s.stdout)).unwrap();
    assert_eq!(v["github"]["validated"], false);
    assert_eq!(v["github"]["note"], "GitHub not validated: not provided");
}

#[test]
fn runs_invalido_e_erro_de_uso() {
    let d = tempfile::tempdir().unwrap();
    for runs in ["--runs=1001", "--runs=-1", "--runs=muitos"] {
        // Sem alvo: nada pode tocar a rede.
        let s = rg(d.path())
            .args(["github", "content", runs])
            .output()
            .unwrap();
        assert_eq!(s.status.code(), Some(3), "{runs}: {}", texto(&s.stderr));
        assert!(texto(&s.stderr).contains("--runs"), "{}", texto(&s.stderr));
        assert!(s.stdout.is_empty());
    }
    for runs in ["0", "1000"] {
        let s = rg(d.path())
            .args(["github", "content", "--runs", runs])
            .output()
            .unwrap();
        assert_eq!(s.status.code(), Some(2), "{runs}");
    }
}
