//! A cobertura que aparece no resumo e no JSON quando uma verificação obrigatória não foi feita.

mod comum;
#[path = "comum/cobertura.rs"]
mod fixtures;

use comum::RepoTeste;
use fixtures::*;
use serde_json::Value;

const COMANDO: &str = "repoguard doctor --update-db";

/// A linha de cobertura do resumo.
fn linha(out: &str) -> Option<&str> {
    out.lines().find(|l| l.contains("Coverage:"))
}

#[test]
fn com_achado_critico_o_resumo_ainda_diz_o_que_faltou() {
    let r = repo_com_lock();
    r.escrever(".env", ["API_TOKEN=", "valor-sintetico"].concat());
    r.commit("env");
    let a = Ambiente::novo();
    let (codigo, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    assert_eq!(codigo, 1, "{v}");
    assert_eq!(v["verdict"], "unsafe");
    assert_eq!(v["coverage_status"], "partial");

    let (codigo, out, _) = a.rodar(r.caminho(), &["scan"]);
    assert_eq!(codigo, 1);
    let l = linha(&out).unwrap_or_else(|| panic!("{out}"));
    assert!(l.contains("dependencies") && l.contains(COMANDO), "{l}");
    // No topo do resumo: antes do veredito.
    assert!(
        out.find("Coverage:").unwrap() < out.find("Security:").unwrap(),
        "{out}"
    );
    let (_, md, _) = a.rodar(r.caminho(), &["scan", "--format", "markdown"]);
    let l = linha(&md.replace('*', "")).map(str::to_string);
    assert!(l.is_some_and(|l| l.contains("dependencies")), "{md}");
}

#[test]
fn sem_o_achado_sai_2() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    let (codigo, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    assert_eq!(codigo, 2, "{v}");
    assert_eq!(v["coverage_status"], "partial");
}

#[test]
fn fail_on_never_e_out_tambem_mostram_a_linha() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    let (codigo, out, _) = a.rodar(r.caminho(), &["scan", "--fail-on", "never"]);
    assert_eq!(codigo, 0);
    assert!(
        linha(&out).is_some_and(|l| l.contains("dependencies")),
        "{out}"
    );

    let destino = tempfile::tempdir().unwrap();
    let arquivo = destino.path().join("r.json");
    let (_, out, _) = a.rodar(
        r.caminho(),
        &[
            "scan",
            "--format",
            "json",
            "--out",
            arquivo.to_str().unwrap(),
        ],
    );
    let l = linha(&out).unwrap_or_else(|| panic!("{out}"));
    assert!(l.contains("dependencies") && l.contains(COMANDO), "{l}");
}

#[test]
fn json_traz_as_lacunas_e_as_bases() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    a.todas_as_ferramentas_falsas();
    let (_, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    assert_eq!(v["schema_version"], 3);
    assert_eq!(v["missing_databases"], serde_json::json!(["crates.io"]));
    let g = v["coverage_gaps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["validator"] == "dependencies")
        .unwrap_or_else(|| panic!("{v}"));
    assert_eq!(g["code"], "dependencies.database_missing_all");
    assert_eq!(g["required"], true);
    assert_eq!(g["accepted"], false);
    assert!(g["how_to_resolve"].as_str().unwrap().contains(COMANDO));
    // Os campos que já existiam continuam, com o mesmo tipo.
    let antigo = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "dependencies")
        .unwrap();
    let chaves: Vec<&String> = antigo.as_object().unwrap().keys().collect();
    let mut esperadas = vec![
        "coverage",
        "duration_ms",
        "findings_omitted",
        "id",
        "items_scanned",
        "partial",
        "reason",
        "reason_code",
        "status",
        "tool",
        "version",
    ];
    esperadas.sort_unstable();
    let mut chaves: Vec<&str> = chaves.iter().map(|s| s.as_str()).collect();
    chaves.sort_unstable();
    assert_eq!(chaves, esperadas);
    assert_eq!(antigo["status"], "not_verified");
    assert_eq!(antigo["partial"], false, "não rodou: não é parcial");
    assert_eq!(antigo["findings_omitted"], 0);
}

/// Um conector que rodou e deixou algo sem verificar.
#[test]
fn conector_que_rodou_com_lacuna_e_parcial() {
    let r = repo_com_lock();
    // Código sem o Opengrep: o `secure-defaults` lê a configuração e deixa a parte de código de fora.
    r.escrever("app.py", "print(1)\n");
    r.commit("codigo");
    let a = Ambiente::novo();
    let (_, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    let de = |id: &str| -> Value {
        v["validators"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == id)
            .unwrap_or_else(|| panic!("{id}: {v}"))
            .clone()
    };
    assert_eq!(de("secure-defaults")["partial"], true, "{v}");
    assert_eq!(de("hygiene")["partial"], false, "{v}");
}

#[test]
fn conector_que_nao_se_aplica_nao_e_lacuna() {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# P\n");
    r.commit("base");
    let a = Ambiente::novo();
    let (_, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    let ids = lacunas_obrigatorias(&v);
    assert!(!ids.contains(&"dependencies".to_string()), "{ids:?}");
    assert_eq!(v["missing_databases"], serde_json::json!([]));
}

#[test]
fn lacuna_aceita_por_waiver_nao_torna_parcial() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    let (_, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    let ids = lacunas_obrigatorias(&v);
    assert!(!ids.is_empty());
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    r.escrever(".repoguard.yml", waivers(&ids));
    r.commit("waivers");
    let (_, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    assert_eq!(v["coverage_status"], "complete", "{v}");
    assert!(
        v["coverage_gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["validator"] == "dependencies" && g["accepted"] == true),
        "{v}"
    );
    let (_, out, _) = a.rodar(r.caminho(), &["scan"]);
    assert!(
        !out.lines()
            .take_while(|l| !l.starts_with("=="))
            .any(|l| l.starts_with("Coverage:")),
        "{out}"
    );
}

/// Com a base e o OSV-Scanner (falso) no lugar, e o resto aceito por waiver, a cobertura fecha.
#[cfg(unix)]
#[test]
fn com_base_sintetica_a_cobertura_e_completa() {
    let r = repo_com_lock();
    let a = Ambiente::novo();
    a.com_base(&["crates.io"], agora());
    let script = r#"#!/bin/sh
saida=
while [ $# -gt 1 ]; do
  if [ "$1" = --output-file ]; then saida=$2; shift; fi
  shift
done
printf '{"results":[{"source":{"path":"%s/Cargo.lock"},"packages":[]}]}' "$1" > "$saida"
"#;
    a.ferramenta_falsa("osv-scanner", script);
    let (_, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    let outros: Vec<String> = lacunas_obrigatorias(&v);
    assert!(!outros.contains(&"dependencies".to_string()), "{v}");
    let outros: Vec<&str> = outros.iter().map(String::as_str).collect();
    r.escrever(".repoguard.yml", waivers(&outros));
    r.commit("waivers");
    let (_, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    assert_eq!(v["coverage_status"], "complete", "{v}");
    assert_eq!(v["missing_databases"], serde_json::json!([]));
}
