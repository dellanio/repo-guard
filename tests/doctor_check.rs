//! `repoguard doctor --check`: o que um `scan` do mesmo repositório verificaria.

mod comum;
#[path = "comum/cobertura.rs"]
mod fixtures;

use comum::RepoTeste;
use fixtures::*;
use serde_json::Value;

fn ids(v: &Value, lista: &str, chave: &str, valor: &str) -> Vec<String> {
    let mut r: Vec<String> = v[lista]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x[chave] == valor)
        .map(|x| x["id"].as_str().unwrap().to_string())
        .collect();
    r.sort();
    r
}

fn conector(v: &Value, id: &str) -> Value {
    v["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == id)
        .unwrap_or_else(|| panic!("{id}: {v}"))
        .clone()
}

const CHECK: [&str; 4] = ["doctor", "--check", "--format", "json"];

#[test]
fn check_e_scan_concordam_sobre_quem_nao_roda() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    let (codigo, d) = a.json(r.caminho(), &CHECK);
    assert_eq!(codigo, 2, "{d}");
    assert_eq!(d["coverage_status"], "partial");
    let (_, s) = a.json(r.caminho(), &["scan", "--format", "json"]);
    let nao_rodam = ids(&d, "connectors", "status", "will_not_run");
    assert!(nao_rodam.contains(&"dependencies".to_string()), "{d}");
    assert_eq!(
        nao_rodam,
        ids(&s, "validators", "status", "not_verified"),
        "{d}\n{s}"
    );
    assert_eq!(
        ids(&d, "connectors", "status", "not_applicable"),
        ids(&s, "validators", "status", "skipped"),
    );
    assert_eq!(
        lacunas_obrigatorias(&d),
        lacunas_obrigatorias(&s),
        "{d}\n{s}"
    );
    assert_eq!(d["missing_databases"], s["missing_databases"]);
    assert_eq!(
        conector(&d, "secrets")["reason_code"],
        "secrets.gitleaks_missing"
    );
}

#[test]
fn check_sai_0_quando_nada_falta() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    a.todas_as_ferramentas_falsas();
    a.com_base(&["crates.io"], agora());
    // `authors` pede a lista privada de e-mails: aceita por waiver.
    r.escrever(".repoguard.yml", waivers(&["authors"]));
    r.commit("waivers");
    let (codigo, d) = a.json(r.caminho(), &CHECK);
    assert_eq!(codigo, 0, "{d}");
    assert_eq!(d["coverage_status"], "complete");
    assert_eq!(conector(&d, "dependencies")["status"], "runs");
    assert_eq!(d["osv_database"][0]["ecosystem"], "crates.io");
    assert_eq!(d["osv_database"][0]["age_days"], 0);
    let (codigo, out, _) = a.rodar(r.caminho(), &["doctor", "--check"]);
    assert_eq!(codigo, 0, "{out}");
    assert!(out.contains("dependencies: runs"), "{out}");
}

#[test]
fn check_aceita_perfil_visibilidade_e_pasta() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    let fora = tempfile::tempdir().unwrap();
    let pasta = r.caminho().to_str().unwrap();
    let (codigo, d) = a.json(
        fora.path(),
        &[
            "doctor",
            pasta,
            "--check",
            "--format",
            "json",
            "--profile",
            "poc",
            "--public",
        ],
    );
    assert_eq!(codigo, 2, "{d}");
    assert_eq!(d["profile"], "poc");
    assert_eq!(d["visibility"], "public");
}

#[test]
fn check_base_velha_em_producao_diz_o_comando() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    a.todas_as_ferramentas_falsas();
    a.com_base(&["crates.io"], agora() - chrono::TimeDelta::days(45));
    let (codigo, d) = a.json(
        r.caminho(),
        &[
            "doctor",
            "--check",
            "--format",
            "json",
            "--profile",
            "production",
        ],
    );
    assert_eq!(codigo, 2, "{d}");
    let c = conector(&d, "dependencies");
    assert_eq!(c["status"], "will_not_run");
    assert_eq!(c["reason_code"], "dependencies.database_too_old");
    assert!(
        c["how_to_resolve"]
            .as_str()
            .unwrap()
            .contains("repoguard doctor --update-db"),
        "{d}"
    );
}

#[cfg(unix)]
#[test]
fn check_ferramenta_sem_permissao_de_execucao() {
    use std::os::unix::fs::PermissionsExt;
    let r = repo_com_lock();
    let a = Ambiente::novo();
    let bin = a.ferramenta_falsa("gitleaks", "x");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (_, d) = a.json(r.caminho(), &CHECK);
    let c = conector(&d, "secrets");
    assert_eq!(c["status"], "will_not_run", "{d}");
    assert_eq!(c["reason_code"], "tools.not_executable");
}

#[test]
fn check_erro_de_configuracao_sai_3() {
    let r = RepoTeste::novo();
    r.escrever(".repoguard.yml", "chave_que_nao_existe: 1\n");
    r.commit("cfg");
    let a = Ambiente::novo();
    let (codigo, _, err) = a.rodar(r.caminho(), &["doctor", "--check"]);
    assert_eq!(codigo, 3, "{err}");
}

#[test]
fn check_conflita_com_instalar_e_as_opcoes_pedem_o_check() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    for args in [
        vec!["doctor", "--check", "--install"],
        vec!["doctor", "--check", "--update-db"],
        vec!["doctor", "."],
        vec!["doctor", "--format", "json"],
        vec!["doctor", "--profile", "poc"],
        vec!["doctor", "--public"],
    ] {
        let (codigo, _, err) = a.rodar(r.caminho(), &args);
        assert_eq!(codigo, 3, "{args:?}: {err}");
    }
    // Sem `--check`, tudo como antes.
    let (codigo, out, _) = a.rodar(r.caminho(), &["doctor"]);
    assert_eq!(codigo, 0, "{out}");
    assert!(!out.contains("Coverage:"), "{out}");
}

#[test]
fn check_em_outro_idioma() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    let (_, out, _) = a.rodar(r.caminho(), &["doctor", "--check", "--lang", "pt-BR"]);
    assert!(out.contains("Cobertura:"), "{out}");
    assert!(!out.contains("doctor.check"), "{out}");
}

#[test]
fn check_em_publico_concorda_com_o_scan_e_diz_como_criar_a_denylist() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    let publico = ["--profile", "poc", "--public"];
    let (_, d) = a.json(r.caminho(), &[&CHECK[..], &publico[..]].concat());
    let (_, s) = a.json(
        r.caminho(),
        &[&["scan", "--format", "json"][..], &publico[..]].concat(),
    );
    assert_eq!(d["coverage_status"], s["coverage_status"]);
    assert_eq!(
        lacunas_obrigatorias(&d),
        lacunas_obrigatorias(&s),
        "{d}\n{s}"
    );
    let ids = lacunas_obrigatorias(&d);
    assert!(ids.contains(&"personal-data".to_string()), "{ids:?}");
    let (_, out, _) = a.rodar(r.caminho(), &["doctor", "--check"]);
    let linha = out
        .lines()
        .find(|l| l.starts_with("Denylist:"))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(linha.contains("REPOGUARD_DENYLIST"), "{linha}");
    assert!(!linha.contains("denylist-inexistente"), "{linha}");
}
