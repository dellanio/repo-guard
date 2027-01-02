//! `scan --policy`: a configuração que quem propõe a mudança não alcança, e os campos `finding` e
//! `approved_on` dos waivers.

mod comum;

use assert_cmd::Command;
use comum::RepoTeste;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn data_em(dias: i64) -> String {
    let hoje = repoguard::scan::hoje_utc();
    (hoje + chrono::TimeDelta::days(dias)).to_string()
}

/// Repositório com um `.env` versionado (erro), um arquivo de agente e um `.repoguard.yml`.
fn repo(config: &str) -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever(".env", "A=1\n");
    r.escrever("CLAUDE.md", "x\n");
    r.escrever("sub/a.txt", "a\n");
    r.escrever("vendor/b.txt", "b\n");
    r.escrever(".repoguard.yml", config);
    r.commit("base");
    r
}

/// Pasta fora do repositório com um arquivo de política.
fn politica(conteudo: &str) -> (TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("policy.yml");
    std::fs::write(&p, conteudo).unwrap();
    (d, p)
}

fn rg(dir: &Path) -> Command {
    let mut c = comum::repoguard();
    c.current_dir(dir)
        .env("REPOGUARD_DENYLIST", dir.join("nao-existe-denylist.yml"));
    c
}

fn rodar(dir: &Path, politica: Option<&Path>, extra: &[&str]) -> (i32, String, String) {
    let mut c = rg(dir);
    c.arg("scan").args(extra);
    if let Some(p) = politica {
        c.arg("--policy").arg(p);
    }
    let s = c.output().unwrap();
    (
        s.status.code().unwrap(),
        String::from_utf8_lossy(&s.stdout).into_owned(),
        String::from_utf8_lossy(&s.stderr).into_owned(),
    )
}

fn json_de(dir: &Path, politica: Option<&Path>) -> (i32, Value) {
    let (codigo, saida, erro) = rodar(dir, politica, &["--format", "json"]);
    let v = serde_json::from_str(&saida).unwrap_or_else(|e| panic!("{e}: {saida}{erro}"));
    (codigo, v)
}

/// O que decide o resultado: perfil, visibilidade, veredito, resumo, achados e cobertura.
fn decisao(dir: &Path, politica: Option<&Path>) -> Value {
    let (codigo, v) = json_de(dir, politica);
    let mut achados: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| format!("{} {} {}", c["rule"], c["file"], c["type"]))
        .collect();
    achados.sort();
    let mut lacunas: Vec<String> = v["coverage_gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| format!("{} {} {}", c["validator"], c["code"], c["accepted"]))
        .collect();
    lacunas.sort();
    json!([
        codigo,
        v["outcome"],
        v["profile"],
        v["visibility"],
        v["verdict"],
        v["summary"]["can_publish"],
        v["summary"]["administrative"],
        achados,
        v["coverage_status"],
        lacunas,
        v["disabled"],
        v["ignored"],
        v["allowed_agents"],
        v["active_waivers"],
    ])
}

fn achado<'a>(v: &'a Value, regra: &str) -> &'a Value {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["rule"] == regra)
        .unwrap_or_else(|| panic!("sem {regra}: {v}"))
}

const ENV: &str = "forbidden-files.committed-env";

fn waiver_env(extra: &str) -> String {
    format!(
        "waivers:\n  - id: {ENV}\n    file: .env\n    reason: motivo\n    author: autora\n    expires_on: {}\n{extra}",
        data_em(30)
    )
}

fn nao_muda(na_arvore: &str, na_politica: &str) {
    let limpo = repo("");
    let sujo = repo(na_arvore);
    let (_d, p) = politica(na_politica);
    assert_eq!(
        decisao(sujo.caminho(), Some(&p)),
        decisao(limpo.caminho(), Some(&p)),
        "{na_arvore}"
    );
    // Sem `--policy` a árvore continua valendo: o cenário prova alguma coisa.
    let (_e, base) = politica(na_politica);
    assert_ne!(
        decisao(sujo.caminho(), None),
        decisao(limpo.caminho(), Some(&base)),
        "{na_arvore}"
    );
}

#[test]
fn profile_da_arvore_nao_muda_nada() {
    nao_muda("profile: poc\n", "visibility: public\n");
}

#[test]
fn visibility_da_arvore_nao_muda_nada() {
    nao_muda("visibility: private\n", "visibility: public\n");
}

#[test]
fn waivers_da_arvore_nao_mudam_nada() {
    nao_muda(&waiver_env(""), "");
}

#[test]
fn disabled_da_arvore_nao_muda_nada() {
    nao_muda("disabled: [forbidden-files]\n", "");
}

#[test]
fn ignored_da_arvore_nao_muda_nada() {
    nao_muda("ignored: [\"vendor/**\"]\n", "");
}

#[test]
fn allowed_agents_da_arvore_nao_muda_nada() {
    nao_muda(
        "allowed_agents:\n  - path: CLAUDE.md\n    reason: x\n",
        "visibility: private\n",
    );
}

#[test]
fn a_politica_vale_por_inteiro_e_a_flag_vence() {
    let r = repo("");
    let (_d, p) = politica(&format!("profile: production\n{}", waiver_env("")));
    let (_, v) = json_de(r.caminho(), Some(&p));
    assert_eq!(v["profile"], "production");
    assert_eq!(v["policy"], json!({ "source": "file" }));
    assert_eq!(achado(&v, ENV)["type"], "accepted");
    assert_eq!(v["proposed_waivers"], json!([]));
    let (_, saida, _) = rodar(
        r.caminho(),
        Some(&p),
        &["--format", "json", "--profile", "poc", "--public"],
    );
    let v: Value = serde_json::from_str(&saida).unwrap();
    assert_eq!(v["profile"], "poc");
    assert_eq!(v["visibility"], "public");
    assert!(!saida.contains("policy.yml"), "{saida}");
}

#[test]
fn waivers_da_arvore_sao_so_propostos() {
    let r = repo(&waiver_env(&format!(
        "    finding: 0123456789ab\n    approved_on: {}\n",
        data_em(-1)
    )));
    let (_d, p) = politica("");
    let (_, v) = json_de(r.caminho(), Some(&p));
    assert_eq!(v["active_waivers"], json!([]));
    let w = &v["proposed_waivers"][0];
    assert_eq!(w["id"], ENV);
    assert_eq!(w["scope"], "file:.env");
    assert_eq!(w["reason"], "motivo");
    assert_eq!(w["author"], "autora");
    assert_eq!(w["finding"], "0123456789ab");
    assert_eq!(w["approved_on"], data_em(-1));
    for formato in ["text", "markdown"] {
        let (_, saida, _) = rodar(r.caminho(), Some(&p), &["--format", formato]);
        assert!(
            saida.contains("1 waiver in the repository ignored"),
            "{saida}"
        );
    }
    let (_, v) = json_de(r.caminho(), None);
    assert_eq!(v["policy"], json!({ "source": "repository" }));
    assert_eq!(v["proposed_waivers"], json!([]));
}

fn recusada(dir: &Path, p: &Path) {
    let (codigo, saida, erro) = rodar(dir, Some(p), &["--format", "json"]);
    assert_eq!(codigo, 3, "{}: {saida}{erro}", p.display());
    assert!(erro.contains("--policy"), "{erro}");
}

#[test]
fn politica_dentro_da_raiz_e_recusada() {
    let r = repo("");
    let raiz = r.caminho();
    r.escrever("p.yml", "");
    recusada(raiz, &raiz.join("p.yml"));
    recusada(raiz, Path::new("p.yml"));
    recusada(raiz, Path::new("sub/../p.yml"));
    recusada(raiz, Path::new(".repoguard.yml"));
    recusada(&raiz.join("sub"), Path::new("../p.yml"));
    // Passa por dentro e sai: o caminho dado depende do que há na árvore.
    let (d, p) = politica("");
    let volta = raiz
        .join("..")
        .join(d.path().file_name().unwrap())
        .join("policy.yml");
    assert!(volta.is_file() && p.is_file());
    recusada(raiz, &volta);
}

#[test]
fn caminho_relativo_para_fora_vale() {
    let r = repo("");
    let (d, _p) = politica("profile: production\n");
    let rel = Path::new("..")
        .join(d.path().file_name().unwrap())
        .join("policy.yml");
    let (_, v) = json_de(r.caminho(), Some(&rel));
    assert_eq!(v["profile"], "production");
}

#[cfg(windows)]
#[test]
fn caixa_diferente_no_windows_continua_dentro() {
    let r = repo("");
    r.escrever("p.yml", "");
    let maiusculo = r
        .caminho()
        .join("P.YML")
        .display()
        .to_string()
        .to_uppercase();
    recusada(r.caminho(), Path::new(&maiusculo));
}

#[cfg(unix)]
#[test]
fn links_que_passam_pela_raiz_sao_recusados() {
    use std::os::unix::fs::symlink;
    let r = repo("");
    r.escrever("p.yml", "");
    let (d, p) = politica("");
    // De fora para dentro.
    let entra = d.path().join("entra.yml");
    symlink(r.caminho().join("p.yml"), &entra).unwrap();
    recusada(r.caminho(), &entra);
    // De dentro para fora.
    let sai = r.caminho().join("sai.yml");
    symlink(&p, &sai).unwrap();
    recusada(r.caminho(), &sai);
    // De fora, por um link que a árvore controla, e para fora de novo.
    let cadeia = d.path().join("cadeia.yml");
    symlink(&sai, &cadeia).unwrap();
    recusada(r.caminho(), &cadeia);
    // Pasta de fora que é link para a raiz.
    let pasta = d.path().join("pasta");
    symlink(r.caminho(), &pasta).unwrap();
    recusada(r.caminho(), &pasta.join("p.yml"));
    // Link que não passa pela raiz vale.
    let bom = d.path().join("bom.yml");
    symlink(&p, &bom).unwrap();
    let (_, v) = json_de(r.caminho(), Some(&bom));
    assert_eq!(v["policy"]["source"], "file");
}

#[test]
fn politica_ausente_ou_invalida_sai_3() {
    let r = repo("profile: poc\n");
    let (d, _p) = politica("");
    recusada(r.caminho(), &d.path().join("nao-existe.yml"));
    recusada(r.caminho(), d.path());
    for ruim in ["profile: [\n", "chave_inventada: 1\n", "disabled: [nada]\n"] {
        let (_e, p) = politica(ruim);
        recusada(r.caminho(), &p);
    }
}

#[test]
fn config_da_arvore_quebrada_continua_3() {
    let r = repo("profile: [\n");
    let (_d, p) = politica("");
    let (codigo, _, erro) = rodar(r.caminho(), Some(&p), &[]);
    assert_eq!(codigo, 3, "{erro}");
}

#[test]
fn waiver_invalido_da_politica_nao_aponta_para_a_arvore() {
    let r = repo("");
    let vencido = format!(
        "waivers:\n  - id: {ENV}\n    file: .env\n    reason: m\n    author: a\n    expires_on: {}\n",
        data_em(-1)
    );
    let invalido = format!("waivers:\n  - id: {ENV}\n    file: .env\n");
    for (yaml, regra) in [(vencido, "waivers.expired"), (invalido, "waivers.invalid")] {
        let (_d, p) = politica(&yaml);
        let (_, v) = json_de(r.caminho(), Some(&p));
        let c = achado(&v, regra);
        assert_eq!(c["file"], Value::Null, "{c}");
        assert!(c["evidence"].as_str().unwrap().contains("--policy"), "{c}");
        assert!(!c.to_string().contains(".repoguard.yml"), "{c}");
    }
}

#[test]
fn finding_certo_aceita_e_errado_nao() {
    let r = repo("");
    let (_, v) = json_de(r.caminho(), None);
    let id = achado(&v, ENV)["id"].as_str().unwrap().to_string();

    r.escrever(
        ".repoguard.yml",
        waiver_env(&format!("    finding: {id}\n")),
    );
    let (_, v) = json_de(r.caminho(), None);
    let c = achado(&v, ENV);
    assert_eq!(c["type"], "accepted");
    assert_eq!(c["waiver"]["finding"], id.as_str());
    assert_eq!(c["waiver"]["approved_on"], Value::Null);
    assert_eq!(v["active_waivers"][0]["finding"], id.as_str());

    r.escrever(
        ".repoguard.yml",
        waiver_env("    finding: \"000000000000\"\n"),
    );
    let (_, v) = json_de(r.caminho(), None);
    assert_eq!(achado(&v, ENV)["type"], "error");
}

#[test]
fn finding_ou_approved_on_ruim_invalida_o_waiver() {
    let casos = [
        "    finding: ZZZsegredo99\n".to_string(),
        "    finding: ABCDEF012345\n".to_string(),
        "    finding: abc\n".to_string(),
        "    finding: \"\"\n".to_string(),
        format!("    approved_on: {}\n", data_em(2)),
    ];
    for extra in casos {
        let r = repo(&waiver_env(&extra));
        let (_, v) = json_de(r.caminho(), None);
        assert_eq!(achado(&v, ENV)["type"], "error", "{extra}");
        achado(&v, "waivers.invalid");
        for formato in ["text", "json", "markdown"] {
            let (_, saida, erro) = rodar(r.caminho(), None, &["--format", formato]);
            for valor in ["ZZZsegredo99", "ABCDEF012345"] {
                assert!(!format!("{saida}{erro}").contains(valor), "{formato}");
            }
        }
    }
    // Hoje vale.
    let r = repo(&waiver_env(&format!("    approved_on: {}\n", data_em(0))));
    let (_, v) = json_de(r.caminho(), None);
    assert_eq!(achado(&v, ENV)["type"], "accepted");
}

#[test]
fn finding_nunca_aceita_scope_nem_validador() {
    for id in ["scope", "forbidden-files"] {
        let r = repo(&format!(
            "disabled: [forbidden-files]\nignored: [\"vendor/**\"]\nwaivers:\n  - id: {id}\n    scope: repository\n    reason: m\n    author: a\n    expires_on: {}\n    finding: 0123456789ab\n",
            data_em(30)
        ));
        let (_, v) = json_de(r.caminho(), None);
        achado(&v, "waivers.invalid");
        assert!(
            v["coverage_gaps"]
                .as_array()
                .unwrap()
                .iter()
                .all(|l| l["accepted"] == false),
            "{v}"
        );
    }
}

#[test]
fn waiver_add_grava_e_lista_finding_e_approved_on() {
    let r = repo("");
    let expira = data_em(30);
    let hoje = data_em(0);
    let base = [
        "waiver",
        "add",
        "--rule",
        ENV,
        "--file",
        ".env",
        "--reason",
        "m",
        "--author",
        "a",
        "--expires-on",
        expira.as_str(),
    ];
    let amanha = data_em(2);
    for ruim in [
        ["--finding", "ZZZsegredo99"],
        ["--approved-on", amanha.as_str()],
    ] {
        let s = rg(r.caminho()).args(base).args(ruim).output().unwrap();
        assert_eq!(s.status.code(), Some(3), "{ruim:?}");
        assert!(!String::from_utf8_lossy(&s.stderr).contains("ZZZsegredo99"));
    }
    rg(r.caminho())
        .args(base)
        .args(["--finding", "012345678901", "--approved-on", &hoje])
        .assert()
        .success();
    // Um segundo `add` preserva os campos do primeiro.
    rg(r.caminho()).args(base).assert().success();
    let s = rg(r.caminho()).args(["waiver", "list"]).output().unwrap();
    let saida = String::from_utf8_lossy(&s.stdout);
    assert!(saida.contains("finding 012345678901"), "{saida}");
    assert!(saida.contains(&format!("approved on {hoje}")), "{saida}");
}
