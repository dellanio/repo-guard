//! Checagem de ferramentas no início do `scan` (Tarefa 9 do Plano 2a).

mod comum;

use assert_cmd::Command;
use comum::RepoTeste;
use repoguard::ferramentas::{self, checagem};
use repoguard::modelo::Categoria;
use repoguard::validador::{Esperado, Estado, VALIDADORES_ESPERADOS};
use serde_json::Value;
use std::path::Path;

fn esperado(id: &'static str, estado: Estado, ferramentas: &'static [&'static str]) -> Esperado {
    Esperado {
        id,
        stack: None,
        so_publico: false,
        categoria: Categoria::Seguranca,
        estado,
        ferramentas,
    }
}

fn nunca_presente(_: &ferramentas::Ferramenta) -> bool {
    false
}

#[test]
fn checar_lista_so_ferramentas_de_conectores_aplicaveis() {
    let esperados = [
        esperado("aplicavel", Estado::Ativo, &["gitleaks"]),
        esperado("nao-aplicavel", Estado::Ativo, &["gitleaks"]),
    ];
    let so_o_primeiro = |e: &Esperado| e.id == "aplicavel";
    let r = checagem::checar_com(&esperados, &so_o_primeiro, &nunca_presente);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].conectores, vec!["aplicavel"]);

    let nenhum = |_: &Esperado| false;
    assert!(checagem::checar_com(&esperados, &nenhum, &nunca_presente).is_empty());
}

#[test]
fn checar_agrupa_conectores_por_ferramenta() {
    let esperados = [
        esperado("zeta", Estado::Ativo, &["gitleaks"]),
        esperado("alfa", Estado::Ativo, &["gitleaks"]),
    ];
    let r = checagem::checar_com(&esperados, &|_| true, &nunca_presente);
    assert_eq!(r.len(), 1, "uma entrada por ferramenta");
    assert_eq!(r[0].ferramenta, "gitleaks");
    assert_eq!(r[0].versao, ferramentas::buscar("gitleaks").unwrap().versao);
    assert_eq!(r[0].conectores, vec!["alfa", "zeta"], "ordenados");

    // Presente: não entra.
    assert!(checagem::checar_com(&esperados, &|_| true, &|_| true).is_empty());
}

#[test]
fn planejado_nao_entra_na_checagem() {
    let esperados = [esperado("futuro", Estado::Planejado, &["gitleaks"])];
    let r = checagem::checar_com(&esperados, &|_| true, &nunca_presente);
    assert!(r.is_empty());
}

#[test]
fn aviso_tem_o_formato_do_desenho() {
    let ausentes = vec![
        checagem::FerramentaAusente {
            ferramenta: "gitleaks".into(),
            versao: "1".into(),
            conectores: vec!["segredos".into()],
        },
        checagem::FerramentaAusente {
            ferramenta: "opengrep".into(),
            versao: "1".into(),
            conectores: vec!["sast".into(), "padrao-seguro".into()],
        },
    ];
    assert_eq!(
        checagem::aviso(&ausentes).unwrap(),
        "Faltam 2 ferramentas: gitleaks (segredos), opengrep (sast, padrao-seguro)\n→ rode: repoguard doctor --install"
    );
    assert!(checagem::aviso(&[]).is_none());
    let uma = checagem::aviso(&ausentes[..1]).unwrap();
    assert!(
        uma.starts_with("Falta 1 ferramenta: gitleaks (segredos)\n"),
        "{uma}"
    );
}

#[test]
fn checar_com_duas_ferramentas_usa_o_plural() {
    let esperados = [
        esperado("segredos", Estado::Ativo, &["gitleaks"]),
        esperado("outro", Estado::Ativo, &["gitleaks"]),
    ];
    let mut r = checagem::checar_com(&esperados, &|_| true, &nunca_presente);
    let mut segunda = r[0].clone();
    segunda.ferramenta = "opengrep".into();
    r.push(segunda);
    let a = checagem::aviso(&r).unwrap();
    assert!(
        a.starts_with("Faltam 2 ferramentas: gitleaks (outro, segredos), opengrep"),
        "{a}"
    );
}

#[test]
fn todo_conector_do_manifesto_declara_ferramenta_existente() {
    for e in VALIDADORES_ESPERADOS {
        for f in e.ferramentas {
            assert!(ferramentas::buscar(f).is_some(), "{}: {f}", e.id);
        }
    }
}

fn repo_minimo() -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# P\n");
    r.commit("base");
    r
}

fn rg(dir: &Path, tools: &Path) -> Command {
    let mut c = Command::cargo_bin("repoguard").unwrap();
    c.current_dir(dir)
        .env("REPOGUARD_DENYLIST", dir.join("nao-existe-denylist.yml"))
        .env("REPOGUARD_TOOLS_DIR", tools);
    c
}

#[test]
fn scan_avisa_no_stderr_e_json_fica_limpo() {
    let r = repo_minimo();
    let vazia = tempfile::tempdir().unwrap();
    let o = rg(r.caminho(), vazia.path())
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).expect("stdout é JSON válido");
    assert_eq!(v["schema_version"], 2);
    let aus = v["ferramentas_ausentes"].as_array().unwrap();
    assert!(aus.iter().any(|a| {
        a["ferramenta"] == "gitleaks"
            && a["conectores"]
                .as_array()
                .unwrap()
                .contains(&"segredos".into())
            && a["versao"].is_string()
    }));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("Falta 1 ferramenta: gitleaks (segredos)"),
        "{err}"
    );
    assert!(err.contains("repoguard doctor --install"), "{err}");
    assert!(!String::from_utf8_lossy(&o.stdout).contains("Faltam 1 ferramentas"));
}

#[test]
fn scan_texto_e_markdown_mostram_a_lista() {
    let r = repo_minimo();
    let vazia = tempfile::tempdir().unwrap();
    for formato in ["text", "markdown"] {
        let o = rg(r.caminho(), vazia.path())
            .args(["scan", "--format", formato])
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(out.contains("Ferramentas ausentes"), "{formato}: {out}");
        assert!(out.contains("gitleaks (segredos)"), "{formato}: {out}");
    }
}

#[test]
fn scan_sem_ausentes_nao_imprime_aviso() {
    let r = repo_minimo();
    let pasta = tempfile::tempdir().unwrap();
    let p = ferramentas::plataforma_atual().expect("plataforma suportada");
    let f = ferramentas::buscar("gitleaks").unwrap();
    let bin = ferramentas::caminho_instalado(f, p, pasta.path()).unwrap();
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(&bin, b"nao e um executavel").unwrap();
    let o = rg(r.caminho(), pasta.path())
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["ferramentas_ausentes"].as_array().unwrap().len(), 0);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("Faltam"), "{err}");
}

#[test]
fn doctor_mostra_conectores_por_ferramenta() {
    let r = repo_minimo();
    let vazia = tempfile::tempdir().unwrap();
    let o = rg(r.caminho(), vazia.path())
        .arg("doctor")
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    let linha = out
        .lines()
        .find(|l| l.contains("gitleaks:"))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(linha.contains("ausente"), "{linha}");
    assert!(linha.contains("usada por: segredos"), "{linha}");
}
