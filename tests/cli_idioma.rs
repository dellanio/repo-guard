//! Escolha do idioma (§6.4): `--lang`, `REPOGUARD_LANG` e `language:` no `.repoguard.yml`.

mod comum;

use assert_cmd::Command;
use serde_json::Value;
use std::path::Path;
use tempfile::TempDir;

/// Pasta com um arquivo qualquer e, se `config` vier, o `.repoguard.yml`.
fn pasta(config: Option<&str>) -> TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.txt"), "a\n").unwrap();
    if let Some(c) = config {
        std::fs::write(d.path().join(".repoguard.yml"), c).unwrap();
    }
    d
}

fn rg(dir: &Path) -> Command {
    let mut c = comum::repoguard();
    c.current_dir(dir)
        .env("REPOGUARD_DENYLIST", dir.join("nao-existe-denylist.yml"));
    c
}

/// O idioma que o `scan --format json` declara, com os argumentos e a variável dados.
fn idioma_do_json(dir: &Path, extra: &[&str], variavel: Option<&str>) -> String {
    let mut c = rg(dir);
    c.args(["scan", "--format", "json", "--fail-on", "never"])
        .args(extra);
    if let Some(v) = variavel {
        c.env("REPOGUARD_LANG", v);
    }
    let o = c.output().unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    v["language"].as_str().unwrap().to_string()
}

#[test]
fn json_traz_language_en_por_padrao() {
    let d = pasta(None);
    assert_eq!(idioma_do_json(d.path(), &[], None), "en");
}

#[test]
fn language_vem_logo_depois_de_schema_version() {
    let d = pasta(None);
    let o = rg(d.path())
        .args(["scan", "--format", "json", "--fail-on", "never"])
        .output()
        .unwrap();
    let texto = String::from_utf8(o.stdout).unwrap();
    let chaves: Vec<&str> = texto
        .lines()
        .filter(|l| l.starts_with("  \""))
        .map(|l| l.trim().split('"').nth(1).unwrap())
        .collect();
    assert_eq!(chaves[0], "schema_version");
    assert_eq!(chaves[1], "language");
}

#[test]
fn flag_vence_variavel_e_config() {
    let d = pasta(Some("language: fr\n"));
    assert_eq!(
        idioma_do_json(d.path(), &["--lang", "pt_br"], Some("es")),
        "pt-BR"
    );
}

#[test]
fn variavel_vence_config() {
    let d = pasta(Some("language: fr\n"));
    assert_eq!(idioma_do_json(d.path(), &[], Some("es")), "es");
}

#[test]
fn config_vale_sem_flag_nem_variavel() {
    let d = pasta(Some("language: zh-CN\n"));
    assert_eq!(idioma_do_json(d.path(), &[], None), "zh-CN");
}

#[test]
fn variavel_vazia_conta_como_ausente() {
    let d = pasta(Some("language: fr\n"));
    assert_eq!(idioma_do_json(d.path(), &[], Some("")), "fr");
    assert_eq!(idioma_do_json(d.path(), &[], Some("  ")), "fr");
}

fn confere_desconhecido(saida: std::process::Output, valor: &str) {
    let err = String::from_utf8_lossy(&saida.stderr).to_string();
    assert_eq!(saida.status.code(), Some(3), "{err}");
    assert!(err.contains(valor), "{err}");
    assert!(err.contains("en, pt-BR, es, fr, zh-CN"), "{err}");
}

#[test]
fn idioma_desconhecido_e_codigo_3() {
    let d = pasta(None);
    confere_desconhecido(
        rg(d.path())
            .args(["scan", "--lang", "de"])
            .output()
            .unwrap(),
        "de",
    );
    confere_desconhecido(
        rg(d.path())
            .arg("scan")
            .env("REPOGUARD_LANG", "xx")
            .output()
            .unwrap(),
        "xx",
    );
    let d = pasta(Some("language: pt\n"));
    confere_desconhecido(rg(d.path()).arg("scan").output().unwrap(), "pt");
}

#[test]
fn idioma_desconhecido_da_flag_sai_no_idioma_da_variavel() {
    let d = pasta(None);
    let o = rg(d.path())
        .args(["scan", "--lang", "de"])
        .env("REPOGUARD_LANG", "pt-BR")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(err.contains("idioma desconhecido: de"), "{err}");
}

#[test]
fn yaml_quebrado_com_flag() {
    let d = pasta(Some("profile: [\n"));
    for extra in [&["--lang", "es"][..], &[][..]] {
        let o = rg(d.path()).arg("scan").args(extra).output().unwrap();
        assert_eq!(
            o.status.code(),
            Some(3),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[test]
fn waiver_add_preserva_language() {
    let d = pasta(Some("language: pt-BR\n"));
    let amanha = repoguard::scan::hoje_utc() + chrono::Days::new(30);
    let o = rg(d.path())
        .args([
            "waiver",
            "add",
            "--rule",
            "secrets.secret-in-code",
            "--repository-scope",
            "--reason",
            "teste",
            "--author",
            "eu",
            "--expires-on",
            &amanha.to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let texto = std::fs::read_to_string(d.path().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("language: pt-BR"), "{texto}");
    assert!(texto.contains("waivers"), "{texto}");
}

#[test]
fn lang_aceito_em_todo_comando() {
    let d = pasta(None);
    for args in [
        &["detect"][..],
        &["explain", "secrets.secret-in-code"][..],
        &["doctor"][..],
        &["waiver", "list"][..],
    ] {
        let o = rg(d.path())
            .args(args)
            .args(["--lang", "fr"])
            .output()
            .unwrap();
        assert_eq!(
            o.status.code(),
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// Tira, em qualquer nível, os campos de texto para pessoas e a duração (varia a cada execução): o resto é contrato e não muda com o idioma.
fn sem_textos(v: &mut Value) {
    const TEXTOS: [&str; 12] = [
        "language",
        "title",
        "why",
        "how_to_fix",
        "evidence",
        "what",
        "reason",
        "how_to_resolve",
        "text",
        "caveat",
        "note",
        "duration_ms",
    ];
    match v {
        Value::Object(m) => {
            m.retain(|k, _| !TEXTOS.contains(&k.as_str()));
            m.values_mut().for_each(sem_textos);
        }
        Value::Array(a) => a.iter_mut().for_each(sem_textos),
        _ => {}
    }
}

#[test]
fn mesmo_scan_cinco_idiomas_mesmo_json() {
    // Críticas de mais de um conector, sem depender do Gitleaks: `.env` versionado (forbidden-files)
    // e higiene (sem SECURITY.md, sem .gitignore completo).
    let r = comum::RepoTeste::novo();
    r.escrever("README.md", "# P\n");
    r.escrever(".env", "A=1\n");
    r.commit("base");
    let rodar = |lang: &str, fail_on: &str| {
        rg(r.caminho())
            .args(["scan", "--public", "--format", "json", "--fail-on", fail_on])
            .args(["--lang", lang])
            .output()
            .unwrap()
    };
    let mut base: Option<Value> = None;
    for lang in ["en", "pt-BR", "es", "fr", "zh-CN"] {
        let o = rodar(lang, "never");
        assert_eq!(
            o.status.code(),
            Some(0),
            "{lang}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let mut v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["language"], lang);
        let conectores: std::collections::BTreeSet<&str> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule"].as_str().unwrap().split('.').next().unwrap())
            .collect();
        assert!(conectores.len() >= 2, "{lang}: {conectores:?}");
        sem_textos(&mut v);
        match &base {
            None => base = Some(v),
            Some(b) => assert_eq!(b, &v, "{lang} difere do inglês"),
        }
    }
    let codigo_en = rodar("en", "high").status.code();
    assert_ne!(codigo_en, Some(0));
    for lang in ["pt-BR", "es", "fr", "zh-CN"] {
        assert_eq!(rodar(lang, "high").status.code(), codigo_en, "{lang}");
    }
}

#[test]
fn explain_em_pt_br() {
    let sem_repo = || {
        let mut c = comum::repoguard();
        c.current_dir(std::env::temp_dir());
        c
    };
    let pt = sem_repo()
        .args(["explain", "secrets.secret-in-code", "--lang", "pt-BR"])
        .output()
        .unwrap();
    assert_eq!(pt.status.code(), Some(0));
    let pt = String::from_utf8_lossy(&pt.stdout).to_string();
    let titulo_pt =
        repoguard::catalogo::textos(repoguard::i18n::Idioma::PtBr, "secrets.secret-in-code").titulo;
    let titulo_en =
        repoguard::catalogo::textos(repoguard::i18n::Idioma::En, "secrets.secret-in-code").titulo;
    assert_ne!(titulo_pt, titulo_en);
    assert!(pt.starts_with(&titulo_pt), "{pt}");
    assert!(pt.contains("Nível: critical"), "{pt}");
    assert!(pt.contains("Categoria: Segurança"), "{pt}");
    assert!(pt.contains("Só público:"), "{pt}");

    let en = sem_repo()
        .args(["explain", "secrets.secret-in-code"])
        .output()
        .unwrap();
    let en = String::from_utf8_lossy(&en.stdout).to_string();
    assert!(en.starts_with(&titulo_en), "{en}");
    assert!(en.contains("Level: critical"), "{en}");
    assert!(en.contains("Category: Security"), "{en}");
    assert!(en.contains("Public only:"), "{en}");
}
