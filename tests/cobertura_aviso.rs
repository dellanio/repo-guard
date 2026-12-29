//! Aviso prévio da base OSV ausente e a instrução de como resolver.

mod comum;
#[path = "comum/cobertura.rs"]
mod fixtures;

use chrono::TimeDelta;
use comum::RepoTeste;
use fixtures::*;
use serde_json::Value;

const COMANDO: &str = "repoguard doctor --update-db";

#[test]
fn scan_avisa_no_stderr_a_base_que_falta() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    let (_, out, err) = a.rodar(r.caminho(), &["scan", "--format", "json"]);
    assert!(
        err.contains("Missing OSV database: crates.io") && err.contains(COMANDO),
        "{err}"
    );
    assert!(serde_json::from_str::<Value>(&out).is_ok(), "{out}");
}

#[test]
fn repositorio_sem_lockfile_nao_avisa_da_base() {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# P\n");
    r.escrever("package.json", "{}");
    r.commit("base");
    let a = Ambiente::novo();
    let (_, _, err) = a.rodar(r.caminho(), &["scan"]);
    assert!(!err.contains("OSV database"), "{err}");
    assert!(!err.contains(COMANDO), "{err}");
}

#[test]
fn com_a_base_nao_avisa() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    a.com_base(&["crates.io"], agora());
    let (_, _, err) = a.rodar(r.caminho(), &["scan"]);
    assert!(!err.contains("OSV database"), "{err}");
}

fn como_resolver(v: &Value, code: &str) -> String {
    v["not_verified"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["code"] == code)
        .unwrap_or_else(|| panic!("sem {code}: {v}"))["how_to_resolve"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn falta_total_e_base_velha_dizem_o_comando() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    a.todas_as_ferramentas_falsas();
    let (_, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    assert!(
        como_resolver(&v, "dependencies.database_missing_all").contains(COMANDO),
        "{v}"
    );

    a.com_base(&["crates.io"], agora() - TimeDelta::days(45));
    let (_, v) = a.json(
        r.caminho(),
        &["scan", "--format", "json", "--profile", "production"],
    );
    assert!(
        como_resolver(&v, "dependencies.database_too_old").contains(COMANDO),
        "{v}"
    );
}
