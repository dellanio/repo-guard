//! `waiver add --line` seguido de `scan`: a exceção fica presa ao conteúdo da linha.

mod comum;

use assert_cmd::Command;
use chrono::Days;
use comum::RepoTeste;
use repoguard::scan::hoje_utc;
use serde_json::Value;
use std::path::Path;

const REGRA: &str = "hidden-text.bidi-control";
const COM_MARCA: &str = "um\nlet a = 1; // \u{202E}\ntres\n";
const COM_OUTRA_LINHA: &str = "um\nlet b = 2; // \u{202E}\ntres\n";

fn rg(dir: &Path) -> Command {
    let mut c = comum::repoguard();
    c.current_dir(dir)
        .env("REPOGUARD_DENYLIST", dir.join("nao-existe-denylist.yml"));
    c
}

fn waiver_na_linha_2(r: &RepoTeste) {
    let data = hoje_utc() + Days::new(10);
    rg(r.caminho())
        .args(["waiver", "add", "--rule", REGRA, "--file", "a.txt"])
        .args(["--line", "2", "--reason", "teste", "--author", "dono"])
        .args(["--expires-on", &data.to_string()])
        .assert()
        .code(0);
}

fn scan(r: &RepoTeste) -> Value {
    let saida = rg(r.caminho())
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    serde_json::from_slice(&saida.stdout).unwrap()
}

/// Os achados da regra na árvore (sem commit): se cada um foi aceito por waiver.
fn aceitos_na_arvore(v: &Value) -> Vec<bool> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["rule"] == REGRA && c["commit"].is_null())
        .map(|c| !c["waiver"].is_null())
        .collect()
}

fn desatualizados(v: &Value) -> usize {
    v["remarks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["code"] == "waiver.line_changed")
        .count()
}

#[test]
fn scan_aceita_a_linha_do_waiver_e_reprova_quando_ela_muda() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", COM_MARCA);
    r.commit("base");
    waiver_na_linha_2(&r);

    let v = scan(&r);
    assert_eq!(aceitos_na_arvore(&v), [true], "{v}");
    assert_eq!(desatualizados(&v), 0, "{v}");
    assert_eq!(v["active_waivers"].as_array().unwrap().len(), 1, "{v}");

    r.escrever("a.txt", COM_OUTRA_LINHA);
    let saida = rg(r.caminho())
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(saida.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap();
    assert_eq!(aceitos_na_arvore(&v), [false], "{v}");
    assert_eq!(desatualizados(&v), 1, "{v}");
}

#[test]
fn relatorio_de_texto_e_markdown_dizem_que_o_waiver_esta_desatualizado() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", COM_MARCA);
    waiver_na_linha_2(&r);
    r.escrever("a.txt", COM_OUTRA_LINHA);
    r.commit("base");
    for formato in ["text", "markdown"] {
        let saida = rg(r.caminho())
            .args(["scan", "--format", formato])
            .output()
            .unwrap();
        let texto = String::from_utf8_lossy(&saida.stdout);
        assert!(texto.contains("repoguard waiver add"), "{texto}");
        assert!(texto.contains("a.txt:2"), "{texto}");
        assert!(!texto.contains("let b = 2"), "{texto}");
    }
}
