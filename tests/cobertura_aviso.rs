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
