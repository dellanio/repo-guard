//! Checagem de ferramentas no início do `scan` (Tarefa 9 do Plano 2a).

mod comum;

use assert_cmd::Command;
use comum::RepoTeste;
use repoguard::ferramentas::{self, checagem};
use repoguard::i18n::Idioma;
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
            conectores: vec!["secrets".into()],
        },
        checagem::FerramentaAusente {
            ferramenta: "opengrep".into(),
            versao: "1".into(),
            conectores: vec!["sast".into(), "secure-defaults".into()],
        },
    ];
    assert_eq!(
        checagem::aviso(Idioma::En, &ausentes).unwrap(),
        "Missing 2 tools: gitleaks (secrets), opengrep (sast, secure-defaults)\n→ run: repoguard doctor --install"
    );
    assert!(checagem::aviso(Idioma::En, &[]).is_none());
    let uma = checagem::aviso(Idioma::En, &ausentes[..1]).unwrap();
    assert!(
        uma.starts_with("Missing 1 tool: gitleaks (secrets)\n"),
        "{uma}"
    );
}

#[test]
fn checar_com_duas_ferramentas_usa_o_plural() {
    let esperados = [
        esperado("secrets", Estado::Ativo, &["gitleaks"]),
        esperado("outro", Estado::Ativo, &["gitleaks"]),
    ];
    let mut r = checagem::checar_com(&esperados, &|_| true, &nunca_presente);
    let mut segunda = r[0].clone();
    segunda.ferramenta = "opengrep".into();
    r.push(segunda);
    let a = checagem::aviso(Idioma::En, &r).unwrap();
    assert!(
        a.starts_with("Missing 2 tools: gitleaks (outro, secrets), opengrep"),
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
    let mut c = comum::repoguard();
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
    assert_eq!(v["schema_version"], 3);
    let aus = v["missing_tools"].as_array().unwrap();
    assert!(aus.iter().any(|a| {
        a["tool"] == "gitleaks"
            && a["connectors"]
                .as_array()
                .unwrap()
                .contains(&"secrets".into())
            && a["version"].is_string()
    }));
    // O `sast` e o `secure-defaults` são ativos e universais: o Opengrep entra na lista mesmo que o
    // repositório não tenha arquivo das linguagens deles (a checagem olha a stack e a configuração, não
    // os arquivos).
    assert!(aus.iter().any(|a| {
        a["tool"] == "opengrep" && a["connectors"].as_array().unwrap().contains(&"sast".into())
    }));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("Missing 4 tools: gitleaks (secrets), opengrep (sast, secure-defaults), osv-scanner (dependencies), safe-anything (patterns)"),
        "{err}"
    );
    assert!(err.contains("repoguard doctor --install"), "{err}");
    assert!(!String::from_utf8_lossy(&o.stdout).contains("Missing 4 tools"));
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
        assert!(out.contains("Missing tools"), "{formato}: {out}");
        assert!(out.contains("gitleaks (secrets)"), "{formato}: {out}");
    }
}

#[test]
fn scan_sem_ausentes_nao_imprime_aviso() {
    let r = repo_minimo();
    let pasta = tempfile::tempdir().unwrap();
    let p = ferramentas::plataforma_atual().expect("plataforma suportada");
    // Toda ferramenta de conector ativo, com os companheiros do pacote (as DLLs do Opengrep no Windows).
    for nome in ["gitleaks", "opengrep", "osv-scanner", "safe-anything"] {
        let f = ferramentas::buscar(nome).unwrap();
        let bin = ferramentas::caminho_instalado(f, p, pasta.path()).unwrap();
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"nao e um executavel").unwrap();
        for c in f.pacote(p).unwrap().companheiros {
            std::fs::write(bin.parent().unwrap().join(c), b"x").unwrap();
        }
    }
    let o = rg(r.caminho(), pasta.path())
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["missing_tools"].as_array().unwrap().len(), 0);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("Missing"), "{err}");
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
    assert!(linha.contains("missing"), "{linha}");
    assert!(linha.contains("used by: secrets"), "{linha}");
}
