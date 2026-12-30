mod comum;

use assert_cmd::Command;
use comum::RepoTeste;
use predicates::prelude::*;
use serde_json::Value;
use std::path::Path;

const GITIGNORE_COMPLETO: &str =
    ".env\n.env.*\n!.env.example\ntarget/\nnode_modules/\n*.log\n.idea/\n.DS_Store\ntmp/\n";
const WORKFLOW_PR: &str = "name: ci\non:\n  pull_request:\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo oi\n";
const README: &str = "# P\n## Instalação\nx\n## Build\nx\n## Testes\nx\n## Limitações\nx\n";
const SECURITY: &str = "Use https://github.com/x/y/security/advisories/new\n";
const DEPENDABOT: &str =
    "version: 2\nupdates:\n  - package-ecosystem: \"github-actions\"\n    directory: \"/\"\n";

/// Repositório que satisfaz a higiene, exceto pelo CONTRIBUTING quando `com_contributing` é falso.
fn repo(com_contributing: bool) -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", README);
    r.escrever("SECURITY.md", SECURITY);
    r.escrever(".gitignore", GITIGNORE_COMPLETO);
    r.escrever(".github/dependabot.yml", DEPENDABOT);
    r.escrever(".github/workflows/ci.yml", WORKFLOW_PR);
    r.escrever(".gitattributes", "* text=auto eol=lf\n");
    if com_contributing {
        r.escrever("CONTRIBUTING.md", "x\n");
    }
    r.commit("base");
    r
}

fn rg(dir: &Path) -> Command {
    let mut c = comum::repoguard();
    c.current_dir(dir)
        .env("REPOGUARD_DENYLIST", dir.join("nao-existe-denylist.yml"));
    c
}

fn json(r: &RepoTeste, extra: &[&str]) -> (i32, Value) {
    let saida = rg(r.caminho())
        .args(["scan", "--format", "json"])
        .args(extra)
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap_or_else(|e| {
        panic!(
            "json inválido ({e}): {}",
            String::from_utf8_lossy(&saida.stdout)
        )
    });
    (saida.status.code().unwrap(), v)
}

fn tem_regra(v: &Value, regra: &str) -> bool {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["rule"] == regra)
}

/// Sem as ferramentas (pasta vazia), o repositório limpo sai `not_verified`. A pasta é fixada porque, com
/// todas as ferramentas instaladas, o mesmo repositório (sem arquivo de dependência, `dependencies`
/// pulado) sai seguro com ressalvas.
#[test]
fn scan_repo_limpo_e_nao_verificado() {
    let r = repo(true);
    let vazia = tempfile::tempdir().unwrap();
    let saida = rg(r.caminho())
        .env("REPOGUARD_TOOLS_DIR", vazia.path())
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap();
    assert_eq!(saida.status.code(), Some(2), "{v}");
    assert_eq!(v["verdict"], "not_verified");
}

#[test]
fn scan_com_claude_commitado_sai_1_em_padrao() {
    let r = repo(true);
    r.escrever(".claude/settings.json", "{}");
    r.commit("claude");
    let (codigo, v) = json(&r, &["--profile", "standard"]);
    assert_eq!(codigo, 1, "{v}");
    assert!(tem_regra(&v, "forbidden-files.agent-trace"));
}

#[test]
fn scan_com_claude_commitado_sai_2_em_poc() {
    let r = repo(true);
    r.escrever(".claude/settings.json", "{}");
    r.commit("claude");
    // Sem o Gitleaks (pasta de ferramentas vazia), `secrets` fica `nao_verificado`, e na `poc` isso pesa;
    // o rastro de agente é só aviso. Com o Gitleaks instalado o mesmo repositório sairia 0.
    let ferramentas_vazia = tempfile::tempdir().unwrap();
    let saida = rg(r.caminho())
        .env("REPOGUARD_TOOLS_DIR", ferramentas_vazia.path())
        .args(["scan", "--format", "json", "--profile", "poc"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap();
    assert_eq!(saida.status.code(), Some(2), "{v}");
    assert!(tem_regra(&v, "forbidden-files.agent-trace"));
}

#[test]
fn scan_ignorados_listados() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "ignored:\n  - \"fixtures/**\"\n");
    r.escrever("fixtures/a.txt", "x\n");
    r.commit("cfg");
    let (_, v) = json(&r, &[]);
    let globs: Vec<&str> = v["ignored"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["glob"].as_str().unwrap())
        .collect();
    assert_eq!(globs, ["fixtures/**"]);
}

#[test]
fn scan_publico_lista_regras_pub() {
    let r = repo(false);
    let (_, publico) = json(&r, &["--public"]);
    assert!(tem_regra(&publico, "hygiene.missing-contributing"));
    let (_, privado) = json(&r, &[]);
    assert!(!tem_regra(&privado, "hygiene.missing-contributing"));
}

#[test]
fn opcoes_antigas_sao_erro_de_uso() {
    let r = repo(true);
    for args in [
        vec!["scan", "--fail-on", "critico"],
        vec!["scan", "--profile", "padrao"],
        vec!["scan", "--publico"],
        vec!["scan", "--privado"],
        vec!["init", "--forcar"],
        vec!["waiver", "add", "--regra", "x"],
    ] {
        let s = rg(r.caminho()).args(&args).output().unwrap();
        assert_eq!(s.status.code(), Some(3), "{args:?}");
    }
}

#[test]
fn opcoes_novas_funcionam() {
    let r = repo(true);
    let s = rg(r.caminho())
        .args([
            "scan",
            "--public",
            "--profile",
            "production",
            "--fail-on",
            "never",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(s.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&s.stdout).unwrap();
    assert_eq!(v["profile"], "production");
    assert_eq!(v["visibility"], "public");
}

#[test]
fn config_invalida_sai_3() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "profile: standard\nchave_inventada: 1\n");
    rg(r.caminho())
        .arg("scan")
        .assert()
        .code(3)
        .stderr(predicate::str::contains(".repoguard.yml"));
}

#[test]
fn chave_antiga_explica_a_nova() {
    let r = repo(true);
    r.escrever(
        ".repoguard.yml",
        "perfil: padrao\nwaivers:\n  - id: w1\n    escopo: repositorio\n    motivo: segredo-que-nao-deve-aparecer\n",
    );
    let s = rg(r.caminho()).arg("scan").output().unwrap();
    assert_eq!(s.status.code(), Some(3));
    let err = String::from_utf8_lossy(&s.stderr);
    assert!(
        err.contains("key 'perfil' is now called 'profile'"),
        "{err}"
    );
    assert!(!err.contains("segredo-que-nao-deve-aparecer"), "{err}");
    assert!(!err.contains("padrao"), "{err}");
}

#[test]
fn chave_antiga_de_waiver_e_de_agente_explica_a_nova() {
    for (yaml, antiga, nova) in [
        (
            "waivers:\n  - id: w1\n    scope: repository\n    motivo: valor-secreto-1\n",
            "motivo",
            "reason",
        ),
        (
            "waivers:\n  - id: w1\n    expira_em: 2030-01-01\n",
            "expira_em",
            "expires_on",
        ),
        (
            "allowed_agents:\n  - caminho: valor-secreto-1\n",
            "caminho",
            "path",
        ),
        ("desligados: [valor-secreto-1]\n", "desligados", "disabled"),
    ] {
        let r = repo(true);
        r.escrever(".repoguard.yml", yaml);
        let s = rg(r.caminho()).arg("scan").output().unwrap();
        assert_eq!(s.status.code(), Some(3), "{yaml}");
        let err = String::from_utf8_lossy(&s.stderr);
        assert!(
            err.contains(&format!("key '{antiga}' is now called '{nova}'")),
            "{err}"
        );
        assert!(!err.contains("valor-secreto-1"), "{err}");
    }
}

#[test]
fn waiver_com_id_antigo_e_invalido() {
    let r = repo(true);
    r.escrever(
        ".repoguard.yml",
        format!(
            "waivers:\n  - id: segredos.segredo-no-codigo\n    scope: repository\n    reason: x\n    author: y\n    expires_on: {}\n",
            data_em(30)
        ),
    );
    let (_, v) = json(&r, &["--fail-on", "never"]);
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["rule"] == "waivers.invalid"),
        "{v}"
    );
}

#[test]
fn conector_desconhecido_em_disabled_e_erro() {
    for id in ["segredos", "inexistente"] {
        let r = repo(true);
        r.escrever(".repoguard.yml", format!("disabled: [{id}]\n"));
        let s = rg(r.caminho()).arg("scan").output().unwrap();
        assert_eq!(s.status.code(), Some(3), "{id}");
        let err = String::from_utf8_lossy(&s.stderr);
        assert!(
            err.contains(&format!("disabled: unknown connector '{id}'")),
            "{err}"
        );
    }
}

#[test]
fn disabled_aceita_conector_do_catalogo_ativo_planejado_e_de_nucleo() {
    let r = repo(true);
    r.escrever(
        ".repoguard.yml",
        "disabled: [hygiene, android-build, github, waivers]\n",
    );
    let s = rg(r.caminho()).arg("scan").output().unwrap();
    assert_ne!(
        s.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&s.stderr)
    );
}

#[test]
fn init_escreve_chaves_novas() {
    let r = repo(true);
    rg(r.caminho())
        .args(["init", "--profile", "standard", "--private", "--force"])
        .assert()
        .code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("profile: standard"), "{texto}");
    assert!(texto.contains("visibility: private"), "{texto}");
    assert!(!texto.contains("perfil"), "{texto}");
    assert!(!texto.contains("visibilidade"), "{texto}");
}

#[test]
fn erro_de_uso_sai_3() {
    let r = repo(true);
    rg(r.caminho())
        .args(["scan", "--nao-existe"])
        .assert()
        .code(3);
}

#[test]
fn fail_on_never_sai_0() {
    let r = repo(true);
    r.escrever(".claude/settings.json", "{}");
    r.commit("claude");
    rg(r.caminho())
        .args(["scan", "--fail-on", "never", "--format", "json"])
        .assert()
        .code(0);
}

#[test]
fn out_grava_arquivo_e_imprime_resumo() {
    let r = repo(true);
    let saida = r
        .caminho()
        .join("..")
        .join("relatorio-repoguard-teste.json");
    let _ = std::fs::remove_file(&saida);
    // Sem as ferramentas (pasta vazia): o veredito é `not_verified` mesmo quando quem roda os testes as tem.
    let vazia = tempfile::tempdir().unwrap();
    let o = rg(r.caminho())
        .env("REPOGUARD_TOOLS_DIR", vazia.path())
        .args(["scan", "--format", "json", "--out"])
        .arg(&saida)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("Security:") && out.contains("Administrative:"),
        "{out}"
    );
    assert!(!out.contains("== Not verified =="), "{out}");
    let v: Value = serde_json::from_slice(&std::fs::read(&saida).unwrap()).unwrap();
    assert_eq!(v["verdict"], "not_verified");
    let _ = std::fs::remove_file(&saida);
}

#[test]
fn init_nao_interativo_cria_arquivo() {
    let r = repo(true);
    rg(r.caminho())
        .args([
            "init",
            "--profile",
            "production",
            "--private",
            "--github",
            "dono/repo",
        ])
        .assert()
        .code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("profile: production"), "{texto}");
    assert!(texto.contains("private"), "{texto}");
    assert!(texto.contains("dono/repo"), "{texto}");
}

#[test]
fn init_sem_flags_grava_perfil_padrao_sem_visibilidade() {
    let r = repo(true);
    rg(r.caminho()).arg("init").assert().code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("profile: standard"), "{texto}");
    assert!(!texto.contains("visibility"), "{texto}");
}

#[test]
fn init_recusa_sobrescrever() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "profile: poc\n");
    rg(r.caminho()).arg("init").assert().code(3);
    assert_eq!(
        std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap(),
        "profile: poc\n"
    );
    rg(r.caminho())
        .args(["init", "--force", "--profile", "production"])
        .assert()
        .code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("profile: production"), "{texto}");
}

fn data_em(dias: i64) -> String {
    let hoje = repoguard::scan::hoje_utc();
    (hoje + chrono::Days::new(dias as u64)).to_string()
}

fn waiver_add(r: &RepoTeste, regra: &str, extra: &[&str], dias: i64) -> assert_cmd::assert::Assert {
    rg(r.caminho())
        .args(["waiver", "add", "--rule", regra])
        .args(extra)
        .args(["--reason", "teste", "--author", "dono", "--expires-on"])
        .arg(data_em(dias))
        .assert()
}

#[test]
fn waiver_add_aceita_id_de_conector_e_recusa_id_antigo() {
    let r = repo(true);
    waiver_add(&r, "github", &["--repository-scope"], 30).code(0);
    waiver_add(
        &r,
        "segredos.segredo-no-historico",
        &["--repository-scope"],
        30,
    )
    .code(3);
}

#[test]
fn waiver_add_com_100_dias_recusa() {
    let r = repo(true);
    waiver_add(
        &r,
        "forbidden-files.agent-trace",
        &["--repository-scope"],
        100,
    )
    .code(3);
    assert!(!r.caminho().join(".repoguard.yml").exists());
}

#[test]
fn waiver_add_valido_aparece_no_topo() {
    let r = repo(true);
    r.escrever(".claude/settings.json", "{}");
    r.commit("claude");
    waiver_add(
        &r,
        "forbidden-files.agent-trace",
        &["--repository-scope"],
        30,
    )
    .code(0)
    .stderr(predicate::str::contains("comments in .repoguard.yml"));
    let (codigo, v) = json(&r, &[]);
    // O waiver aceito não bloqueia: 0 com as ferramentas instaladas (CI), 2 quando falta alguma.
    assert!(codigo == 0 || codigo == 2, "{v}");
    let aceita = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "forbidden-files.agent-trace")
        .expect("achado do waiver");
    assert_eq!(aceita["type"], "accepted", "{v}");
    let ids: Vec<&str> = v["active_waivers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["forbidden-files.agent-trace"]);
    rg(r.caminho())
        .args(["waiver", "list"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("forbidden-files.agent-trace"));
}

#[test]
fn waiver_add_aceita_id_de_validador() {
    let r = repo(true);
    waiver_add(&r, "dependencies", &["--repository-scope"], 10).code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("dependencies"), "{texto}");
}

#[test]
fn waiver_add_regra_desconhecida_sai_3() {
    let r = repo(true);
    waiver_add(&r, "nao.existe", &["--repository-scope"], 10).code(3);
}

#[test]
fn waiver_add_com_linha_grava_hash() {
    let r = repo(true);
    r.escrever("src/a.txt", "um\n  dois  \ntres\n");
    r.commit("a");
    waiver_add(
        &r,
        "personal-data.email",
        &["--file", "src/a.txt", "--line", "2"],
        10,
    )
    .code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("line_hash"), "{texto}");
    waiver_add(
        &r,
        "personal-data.email",
        &["--file", "src/a.txt", "--line", "9"],
        10,
    )
    .code(3);
    waiver_add(
        &r,
        "personal-data.email",
        &["--repository-scope", "--line", "2"],
        10,
    )
    .code(3);
}

#[test]
fn doctor_le_denylist_da_variavel() {
    let r = repo(true);
    let arq = r.caminho().join("..").join("denylist-doctor-teste.yml");
    std::fs::write(
        &arq,
        "literals:\n  - SEGREDO-UM\n  - SEGREDO-DOIS\nregex:\n  - 'ZZ[0-9]+'\n",
    )
    .unwrap();
    let mut c = rg(r.caminho());
    c.env("REPOGUARD_DENYLIST", &arq).arg("doctor");
    let o = c.output().unwrap();
    let _ = std::fs::remove_file(&arq);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("3 entries"), "{out}");
    assert!(
        !out.contains("SEGREDO-UM") && !out.contains("ZZ[0-9]+"),
        "{out}"
    );
}

#[test]
fn doctor_com_denylist_invalida_sai_3() {
    let r = repo(true);
    let arq = r.caminho().join("..").join("denylist-ruim-teste.yml");
    std::fs::write(&arq, "outra_chave: 1\n").unwrap();
    let mut c = rg(r.caminho());
    c.env("REPOGUARD_DENYLIST", &arq).arg("doctor");
    let o = c.output().unwrap();
    let _ = std::fs::remove_file(&arq);
    assert_eq!(o.status.code(), Some(3));
}

#[test]
fn explain_regra_conhecida() {
    let r = repo(true);
    rg(r.caminho())
        .args(["explain", "hygiene.missing-contributing"])
        .assert()
        .code(0)
        .stdout(
            predicate::str::contains("CONTRIBUTING").and(predicate::str::contains("How to fix")),
        );
}

#[test]
fn explain_desconhecida_sai_3() {
    let r = repo(true);
    rg(r.caminho())
        .args(["explain", "nao.existe"])
        .assert()
        .code(3);
}

#[test]
fn detect_lista_stacks_e_validadores() {
    let r = repo(true);
    rg(r.caminho()).arg("detect").assert().code(0).stdout(
        predicate::str::contains("github_actions")
            .and(predicate::str::contains("hygiene"))
            .and(predicate::str::contains("ai-traces: would run"))
            .and(predicate::str::contains("metadata: would run"))
            .and(predicate::str::contains("privacy: would run"))
            // Sem Android, nenhum conector universal falta mais (o último saiu no Plano 2c-2).
            .and(predicate::str::contains("not available yet").not()),
    );
}

#[test]
fn denylist_malformada_nao_vaza_valor_no_doctor_nem_no_scan() {
    let r = repo(true);
    let arq = r.caminho().join("..").join("denylist-vaza-teste.yml");
    std::fs::write(&arq, "literals: SEGREDO-X\n").unwrap();
    for args in [vec!["doctor"], vec!["scan"]] {
        let mut c = rg(r.caminho());
        c.env("REPOGUARD_DENYLIST", &arq).args(&args);
        let o = c.output().unwrap();
        assert_eq!(o.status.code(), Some(3), "{args:?}");
        let tudo = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(!tudo.contains("SEGREDO-X"), "{args:?}: {tudo}");
    }
    let _ = std::fs::remove_file(&arq);
}

#[test]
fn denylist_com_regex_invalida_sai_3_sem_mostrar_o_padrao() {
    let r = repo(true);
    let arq = r.caminho().join("..").join("denylist-regex-ruim-teste.yml");
    std::fs::write(&arq, "regex: [\"ok\", \"(abc\"]\n").unwrap();
    let mut c = rg(r.caminho());
    c.env("REPOGUARD_DENYLIST", &arq).arg("scan");
    let o = c.output().unwrap();
    let _ = std::fs::remove_file(&arq);
    assert_eq!(o.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&o.stderr).contains("(abc"));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("(abc"));
}

#[test]
fn waiver_add_recusa_caminhos_inseguros_e_campos_em_branco() {
    let r = repo(true);
    for extra in [
        vec!["--file", "../fora.txt"],
        vec!["--file", r"a\b.txt"],
        vec!["--file", "/etc/passwd"],
        vec!["--folder", "../x"],
        vec!["--folder", "C:/x"],
    ] {
        waiver_add(&r, "personal-data.email", &extra, 10).code(3);
    }
    rg(r.caminho())
        .args([
            "waiver",
            "add",
            "--rule",
            "dependencies",
            "--repository-scope",
        ])
        .args(["--reason", "  ", "--author", "dono", "--expires-on"])
        .arg(data_em(10))
        .assert()
        .code(3);
    rg(r.caminho())
        .args([
            "waiver",
            "add",
            "--rule",
            "dependencies",
            "--repository-scope",
        ])
        .args(["--reason", "x", "--author", "", "--expires-on"])
        .arg(data_em(10))
        .assert()
        .code(3);
    assert!(!r.caminho().join(".repoguard.yml").exists());
}

#[test]
fn waiver_list_marca_vencido() {
    let r = repo(true);
    r.escrever(
        ".repoguard.yml",
        "waivers:\n  - id: dependencies\n    scope: repository\n    reason: m\n    author: a\n    expires_on: 2020-01-01\n",
    );
    rg(r.caminho())
        .args(["waiver", "list"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("expired"));
}

#[test]
fn perfil_rebaixado_aparece_na_saida() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "profile: standard\n");
    r.commit("cfg");
    rg(r.caminho())
        .args(["scan", "--profile", "poc"])
        .assert()
        .stdout(predicate::str::contains(
            "profile downgraded from standard to poc",
        ));
}

#[test]
fn cabecalho_usa_visibilidade_no_idioma() {
    let r = repo(true);
    rg(r.caminho())
        .args(["scan", "--public"])
        .assert()
        .stdout(predicate::str::contains("visibility: public"));
}

fn saida(r: &RepoTeste, formato: &str) -> String {
    let o = rg(r.caminho())
        .args(["scan", "--format", formato])
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn fora_de_validador_aparece_nos_tres_formatos() {
    let r = repo(true);
    r.escrever("solto.bin", b"abc\0def");
    let (_, v) = json(&r, &[]);
    let ign = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "loose-suppressions")
        .unwrap();
    let fora = ign["coverage"]["excluded"].as_array().unwrap();
    assert!(
        fora.iter()
            .any(|f| f["code"] == "loose-suppressions.binary_not_read"
                && f["reason"] == "binary: content not read"
                && f["what"].is_string()),
        "{ign}"
    );
    for formato in ["text", "markdown"] {
        let s = saida(&r, formato);
        assert!(s.contains("binary: content not read"), "{formato}: {s}");
    }
}

/// Formas em que um caminho absoluto apareceria no texto ou no JSON (com `\`, com `/` e escapado).
fn formas(p: &Path) -> Vec<String> {
    let s = p.to_string_lossy().to_string();
    let mut v = vec![s.replace('\\', "/"), s.replace('\\', "\\\\")];
    v.push(s.clone());
    v.retain(|x| x.len() > 3);
    v
}

#[test]
fn relatorio_nao_traz_caminho_local_absoluto() {
    let r = repo(true);
    r.escrever("sub/dir/a.txt", "a\n");
    r.commit("sub");
    let pedido = r.caminho().join("sub").join("dir");
    let mut proibidos = formas(r.caminho());
    if let Ok(c) = std::fs::canonicalize(r.caminho()) {
        proibidos.extend(formas(&c));
    }
    if let Some(home) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
        proibidos.extend(formas(Path::new(&home)));
    }
    let nome = r
        .caminho()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    for formato in ["json", "markdown"] {
        let o = rg(r.caminho())
            .args(["scan", "--format", formato])
            .arg(&pedido)
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&o.stdout).to_string();
        assert!(s.contains(&nome), "{formato}: sem o nome da raiz: {s}");
        for p in &proibidos {
            assert!(!s.contains(p.as_str()), "{formato} traz {p}: {s}");
        }
        if formato == "json" {
            let v: Value = serde_json::from_str(&s).unwrap();
            assert_eq!(v["coverage"]["root"], nome.as_str());
            assert_eq!(v["coverage"]["requested"], "sub/dir");
        } else {
            assert!(s.contains("`sub/dir`"), "{s}");
        }
    }
}

const VALOR_CFG: &str = "segredo-super-123";

#[test]
fn config_com_valor_invalido_nao_ecoa_no_stderr() {
    let r = repo(true);
    r.escrever(".repoguard.yml", format!("profile: {VALOR_CFG} abc\n"));
    let o = rg(r.caminho()).arg("scan").output().unwrap();
    assert_eq!(o.status.code(), Some(3));
    let tudo = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!tudo.contains(VALOR_CFG), "{tudo}");
    assert!(tudo.contains(".repoguard.yml:1:"), "{tudo}");
}

#[test]
fn config_por_link_simbolico_sai_3_sem_ler_nem_gravar_o_alvo() {
    let r = repo(true);
    let externo = tempfile::tempdir().unwrap();
    let alvo = externo.path().join("alvo.yml");
    let conteudo = format!("perfil: {VALOR_CFG}\n");
    std::fs::write(&alvo, &conteudo).unwrap();
    if !comum::link_arquivo(&alvo, &r.caminho().join(".repoguard.yml")) {
        return;
    }
    let o = rg(r.caminho()).arg("scan").output().unwrap();
    assert_eq!(o.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(!stderr.contains(VALOR_CFG), "{stderr}");
    assert!(stderr.contains("symbolic link"), "{stderr}");

    waiver_add(&r, "dependencies", &["--repository-scope"], 10).code(3);
    rg(r.caminho())
        .args(["init", "--force", "--profile", "standard", "--private"])
        .args(["--github", "a/b"])
        .assert()
        .code(3);
    assert_eq!(std::fs::read_to_string(&alvo).unwrap(), conteudo);
}

#[test]
fn waiver_add_linha_nao_le_por_pasta_ligada() {
    let r = repo(true);
    let externo = tempfile::tempdir().unwrap();
    std::fs::write(externo.path().join("a.txt"), format!("{VALOR_CFG}\n")).unwrap();
    if !comum::link_pasta(externo.path(), &r.caminho().join("ligada")) {
        return;
    }
    let o = rg(r.caminho())
        .args(["waiver", "add", "--rule", "personal-data.email"])
        .args(["--file", "ligada/a.txt", "--line", "1"])
        .args(["--reason", "m", "--author", "a", "--expires-on"])
        .arg(data_em(10))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    let tudo = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(tudo.contains("symbolic link"), "{tudo}");
    assert!(!r.caminho().join(".repoguard.yml").exists());
}

const LINHA_HISTORICO: &str = "content of files that exist only in history (large binaries, cloud client config) is not evaluated in this version";

#[test]
fn conferir_a_mao_avisa_conteudo_so_no_historico() {
    let r = repo(true);
    let (_, v) = json(&r, &[]);
    let mao = v["manual_review"].as_array().unwrap();
    assert!(!mao.iter().any(|x| x["what"] == LINHA_HISTORICO), "{v}");
    assert!(
        !mao.iter()
            .any(|x| x["code"] == "scope.history_keeps_removed_files"),
        "{v}"
    );

    r.escrever("velho.bin", "x");
    r.commit("velho");
    r.remover("velho.bin");
    r.commit("remove");
    let (_, v) = json(&r, &[]);
    let mao = v["manual_review"].as_array().unwrap();
    assert!(
        mao.iter().any(|x| x["what"] == LINHA_HISTORICO),
        "{}",
        v["manual_review"]
    );
}

#[test]
fn waiver_list_neutraliza_caracteres_de_controle() {
    let r = repo(true);
    r.escrever(
        ".repoguard.yml",
        "waivers:\n  - id: dependencies\n    scope: repository\n    reason: \"a\\e[31mb\\rc\"\n    author: \"x\\ey\"\n    expires_on: 2020-01-01\nallowed_agents:\n  - path: AGENTS.md\n    reason: \"g\\e]0;t\\u0007h\"\n",
    );
    let o = rg(r.caminho()).args(["waiver", "list"]).output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(!out.contains('\x1b'), "{out:?}");
    assert!(!out.contains('\r'), "{out:?}");
    assert!(!out.contains('\x07'), "{out:?}");
    assert!(out.contains("expired"), "{out}");
}

#[test]
fn scan_limpo_nao_imprime_linha_generica_de_panico() {
    let r = repo(true);
    let saida = rg(r.caminho()).args(["scan"]).output().unwrap();
    let err = String::from_utf8_lossy(&saida.stderr);
    assert!(!err.contains("internal repoguard error"), "{err}");
    assert!(!err.contains("erro interno do repoguard"), "{err}");
}

/// Situação de cada validador esperado segundo o `detect`: o texto depois de `id: `.
fn situacoes_do_detect(r: &RepoTeste) -> std::collections::BTreeMap<String, String> {
    let saida = rg(r.caminho()).arg("detect").output().unwrap();
    assert_eq!(saida.status.code(), Some(0));
    let texto = String::from_utf8_lossy(&saida.stdout).to_string();
    let depois = texto.split("Validators:").nth(1).unwrap();
    depois
        .lines()
        .filter_map(|l| l.trim().split_once(": "))
        .map(|(id, s)| (id.to_string(), s.to_string()))
        .collect()
}

#[test]
fn detect_e_scan_concordam_na_aplicabilidade() {
    let r = repo(true);
    r.escrever(
        "app/src/main/AndroidManifest.xml",
        "<manifest package=\"a.b\"/>\n",
    );
    r.escrever(
        "build.gradle.kts",
        "plugins { id(\"com.android.application\") }\n",
    );
    r.escrever(
        ".repoguard.yml",
        "visibility: private\ndisabled:\n  - hygiene\n  - android-build\n",
    );
    r.commit("android");
    let detect = situacoes_do_detect(&r);
    let (_, v) = json(&r, &[]);
    for val in v["validators"].as_array().unwrap() {
        let id = val["id"].as_str().unwrap();
        let sit = detect
            .get(id)
            .unwrap_or_else(|| panic!("detect não lista {id}"));
        if val["status"] == "skipped" {
            let motivo = val["reason_code"].as_str().unwrap_or("");
            // Pulado por `aplica` (sem candidatos): o `detect` só olha stack e configuração e
            // diz "would run"; o validador decide ao ver os arquivos.
            let sem_candidatos = (id == "secure-defaults"
                && sit == "would run"
                && motivo == "secure-defaults.not_applicable")
                // Sem `--github` não há artefato para ler: o conector se pula em `standard`.
                || (id == "android-artifact"
                    && sit == "would run"
                    && motivo == "android-artifact.no_artifact");
            assert!(sem_candidatos, "{id}: detect '{sit}' x scan '{motivo}'");
        } else if sit.starts_with("turned off") {
            // Desligado que se aplicaria não é mais `skipped`: é `not_verified` com o motivo
            // `validator.disabled` (a checagem não foi feita).
            assert!(
                val["status"] == "not_verified" && val["reason_code"] == "validator.disabled",
                "{id}: detect '{sit}' x scan {} {}",
                val["status"],
                val["reason_code"]
            );
        } else {
            assert!(
                sit == "would run" || sit == "not available yet",
                "{id}: detect '{sit}' x scan {}",
                val["status"]
            );
        }
    }
    // Quem o scan não lista (só público ou fora da stack) o detect diz que não se aplica.
    let listados: Vec<&str> = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap())
        .collect();
    for (id, sit) in &detect {
        if !listados.contains(&id.as_str()) {
            assert!(sit.starts_with("not applicable"), "{id}: {sit}");
        }
    }
    assert!(detect["authors"].starts_with("not applicable"));
    assert!(detect["hygiene"].starts_with("turned off"));
}

/// Commits antigos (anteriores à tarefa que montou os valores das fixtures em tempo de execução) cujo
/// texto ainda dispara o Gitleaks no histórico. Reescrever o histórico fica para antes de publicar;
/// nessa hora esta lista some e o teste passa a exigir histórico limpo.
/// Auto-varredura: o próprio repositório, com o Gitleaks real, não tem segredo no código atual nem
/// no histórico. Exige `REPOGUARD_TEST_TOOLS=1` e as ferramentas instaladas (a pasta vem de
/// `REPOGUARD_TOOLS_DIR`, herdada do ambiente).
#[test]
fn auto_varredura_sem_segredos() {
    if std::env::var("REPOGUARD_TEST_TOOLS").as_deref() != Ok("1") {
        eprintln!(
            "auto_varredura_sem_segredos: ignorado (defina REPOGUARD_TEST_TOOLS=1 para rodar o Gitleaks)"
        );
        return;
    }
    let saida = rg(Path::new(env!("CARGO_MANIFEST_DIR")))
        .args(["scan", "--public", "--format", "json", "--fail-on", "never"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap_or_else(|e| {
        panic!(
            "json inválido ({e}): {}",
            String::from_utf8_lossy(&saida.stdout)
        )
    });
    let segredos = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "secrets")
        .expect("segredos precisa constar nos validadores");
    assert!(
        matches!(segredos["status"].as_str(), Some("ok" | "has_findings")),
        "segredos precisa ter rodado de verdade: {segredos}"
    );
    let achados: Vec<&Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["rule"].as_str().unwrap_or("").starts_with("secrets."))
        .collect();
    assert!(achados.is_empty(), "segredo na auto-varredura: {achados:?}");
    assert_eq!(
        segredos["status"], "ok",
        "segredos precisa sair ok: {segredos}"
    );
}

/// Revisão final, Crítico 1: uma expressão SPDX com 20 000 parênteses aninhados (no `LICENSE` e na
/// licença de uma dependência) não derruba o scan; a licença sai `licenses.non-spdx`.
#[test]
fn expressao_spdx_aninhada_demais_nao_derruba_o_scan() {
    let r = repo(true);
    let e = format!("{}MIT{}", "(".repeat(20_000), ")".repeat(20_000));
    r.escrever("LICENSE", format!("SPDX-License-Identifier: {e}\n"));
    r.escrever(
        "package-lock.json",
        format!(
            r#"{{"lockfileVersion": 3, "packages": {{"": {{"name": "app"}},
            "node_modules/fundo": {{"version": "1.0.0", "license": "{e}"}}}}}}"#
        ),
    );
    r.commit("aninhada");
    let vazia = tempfile::tempdir().unwrap();
    let saida = rg(r.caminho())
        .env("REPOGUARD_TOOLS_DIR", vazia.path())
        .args(["scan", "--public", "--format", "json", "--fail-on", "never"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap_or_else(|e| {
        panic!(
            "json inválido ({e}); stderr: {}",
            String::from_utf8_lossy(&saida.stderr)
        )
    });
    assert!(tem_regra(&v, "licenses.non-spdx"), "{v}");
}

// ---- personal-data e authors ponta a ponta ----
// Os valores sensíveis são montados em tempo de execução, para a auto-varredura não acusar este arquivo.

fn cpf() -> String {
    ["529", ".982", ".247-25"].concat()
}
fn email_pessoal(n: &str) -> String {
    [n, "@empresa", ".com"].concat()
}
fn telefone() -> String {
    ["(11) 98765", "-4321"].concat()
}
fn ip_privado() -> String {
    ["100.101", ".102.", "103"].concat()
}
/// Nome incomum de propósito: a busca só pelo nome não pode acertar nem errar por acaso.
const NOME_NO_CAMINHO: &str = "qvzkjx7w";
fn caminho_usuario() -> String {
    ["C:\\Us", "ers\\", NOME_NO_CAMINHO, "\\proj"].concat()
}
fn termo_privado() -> String {
    ["zq", "xk-", "dono"].concat()
}

#[test]
fn mascaramento_em_todos_os_formatos() {
    const REGRAS_ESPERADAS: [&str; 7] = [
        "personal-data.tax-id",
        "personal-data.email",
        "personal-data.phone",
        "personal-data.private-ip",
        "personal-data.user-path",
        "personal-data.private-term",
        "authors.personal-email",
    ];
    let r = RepoTeste::novo();
    let autor = email_pessoal("autor");
    let dados = [
        cpf(),
        email_pessoal("fulano"),
        telefone(),
        ip_privado(),
        caminho_usuario(),
        termo_privado(),
    ];
    r.escrever("README.md", "oi");
    r.escrever("dados.txt", dados.join("\n"));
    r.commit_como(&autor, "base");

    let lista = tempfile::tempdir().unwrap();
    let arq = lista.path().join("denylist.yml");
    std::fs::write(
        &arq,
        format!(
            "literals:\n  - {}\nallowed_git_emails:\n  - \"*@users.noreply.github.com\"\n",
            termo_privado()
        ),
    )
    .unwrap();

    let mut plantados: Vec<String> = dados.to_vec();
    plantados.push(autor);
    // O caminho tem barras invertidas: um vazamento em JSON apareceria escapado, e só o nome sobrevive
    // a qualquer escape.
    plantados.push(caminho_usuario().replace('\\', "\\\\"));
    plantados.push(NOME_NO_CAMINHO.to_string());
    for formato in ["text", "json", "markdown"] {
        let mut c = rg(r.caminho());
        c.env("REPOGUARD_DENYLIST", &arq)
            .args(["scan", "--public", "--format", formato]);
        let o = c.output().unwrap();
        let tudo = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        // O scan rodou e apresentou os achados (1 ou 2), não um erro de uso ou de configuração.
        assert!(
            matches!(o.status.code(), Some(1 | 2)),
            "{formato}: saída {:?}",
            o.status.code()
        );
        // Texto e markdown citam o id de toda regra que o JSON reporta.
        if formato != "json" {
            for regra in REGRAS_ESPERADAS {
                assert!(tudo.contains(regra), "{formato}: falta {regra}");
            }
        }
        for v in &plantados {
            assert!(
                !tudo.contains(v.as_str()),
                "{formato}: um valor plantado vazou"
            );
        }
        if formato == "json" {
            let v: Value = serde_json::from_slice(&o.stdout).unwrap();
            for regra in REGRAS_ESPERADAS {
                assert!(tem_regra(&v, regra), "falta {regra}");
            }
        }
    }
}

#[test]
fn publico_sem_denylist_pode_publicar_nao_e_sim() {
    let r = repo(true);
    let (_, v) = json(&r, &["--public"]);
    assert_ne!(v["summary"]["can_publish"], "yes", "{}", v["summary"]);
    let nv = v["not_verified"].as_array().unwrap();
    for (validador, codigo) in [
        ("personal-data", "personal-data.denylist_missing"),
        ("authors", "authors.allowed_emails_missing"),
    ] {
        assert!(
            nv.iter()
                .any(|n| n["validator"] == validador && n["code"] == codigo),
            "{validador}: {nv:?}"
        );
    }
}

#[test]
fn privado_sem_authors() {
    let r = repo(true);
    let (_, v) = json(&r, &[]);
    assert_eq!(v["visibility"], "private");
    let ids: Vec<&Value> = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| &x["id"])
        .collect();
    assert!(!ids.iter().any(|i| *i == "authors"), "{ids:?}");
    assert!(ids.iter().any(|i| *i == "personal-data"), "{ids:?}");
}

/// JPEG mínimo com um APP1 EXIF cujo IFD de GPS tem latitude e longitude não nulas.
fn jpeg_com_gps() -> Vec<u8> {
    let mut t = b"II*\0".to_vec();
    t.extend(8u32.to_le_bytes());
    t.extend(1u16.to_le_bytes());
    t.extend(0x8825u16.to_le_bytes());
    t.extend(4u16.to_le_bytes());
    t.extend(1u32.to_le_bytes());
    t.extend(26u32.to_le_bytes());
    t.extend(0u32.to_le_bytes());
    t.extend(2u16.to_le_bytes());
    for (i, tag) in [0x0002u16, 0x0004].iter().enumerate() {
        t.extend(tag.to_le_bytes());
        t.extend(5u16.to_le_bytes());
        t.extend(3u32.to_le_bytes());
        t.extend((56 + 24 * i as u32).to_le_bytes());
    }
    t.extend(0u32.to_le_bytes());
    for n in [23u32, 33, 12, 46, 38, 1] {
        t.extend(n.to_le_bytes());
        t.extend(1u32.to_le_bytes());
    }
    let mut app1 = b"Exif\0\0".to_vec();
    app1.extend(t);
    let mut v = vec![0xFF, 0xD8, 0xFF, 0xE1];
    v.extend(((app1.len() + 2) as u16).to_be_bytes());
    v.extend(app1);
    v.extend([0xFF, 0xDA, 0, 2, 0xFF, 0xD9]);
    v
}

/// Spec §6: rastros de agente e de conversa e imagem com GPS, em público e em privado, com a busca
/// literal dos valores plantados nas três saídas. Todo marcador é montado em tempo de execução.
#[test]
fn spec_rastros_metadados_e_privacidade_ponta_a_ponta() {
    let r = repo(true);
    let conversa = "conteudo-secreto-da-conversa";
    let id_link = "segredo1234abcd";
    let autor = "Fulano-Segredo-Autor";
    let imp = ["EXTREMELY", "_IMPORTANT"].concat();
    r.escrever(
        "notas.md",
        format!(
            "{}: {conversa}\n{}: ok\n{}: ok\n<{imp}>\n{conversa}\n</{imp}>\n",
            "User",
            ["Assis", "tant"].concat(),
            "User"
        ),
    );
    r.escrever(
        "README.md",
        format!(
            "{README}\nVeja {}\n",
            ["https://cla", "ude.ai/share/", id_link].concat()
        ),
    );
    r.escrever("fotos/praia.jpg", jpeg_com_gps());
    r.escrever(
        "docs/manual.pdf",
        format!("%PDF-1.4\n1 0 obj\n<< /Author ({autor}) >>\nendobj\n%%EOF\n"),
    );
    r.commit(&format!(
        "fix: ajuste\n\n{}\n",
        ["Of course! ", "Here is the fix."].concat()
    ));
    r.nota(&format!(
        "{{\"ro{}\": \"user\", \"c\": \"{conversa}\"}}\n{{\"ro{}\": \"assistant\"}}\n",
        "le", "le"
    ));
    r.escrever("b.txt", "b");
    r.commit(&format!(
        "feat: b\n\n{}\n",
        ["Co-Authored-By: Cla", "ude <noreply@anthro", "pic.com>"].concat()
    ));

    let (_, publico) = json(&r, &["--public"]);
    for regra in [
        "ai-traces.dialogue",
        "ai-traces.prompt-envelope",
        "ai-traces.conversation-link",
        "ai-traces.commit-message",
        "ai-traces.git-notes",
        "ai-traces.agent-trailer",
        "metadata.gps",
        "metadata.author-serial-or-path",
        "privacy.missing-policy",
    ] {
        assert!(tem_regra(&publico, regra), "{regra}: {publico}");
    }
    assert_eq!(publico["summary"]["can_publish"], "no", "{publico}");
    let lembrete = publico["manual_review"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["code"] == "metadata.review_screenshot");
    assert!(!lembrete, "nenhuma imagem em docs/ nem ligada pelo README");

    let (_, privado) = json(&r, &[]);
    assert!(tem_regra(&privado, "ai-traces.dialogue"));
    assert!(tem_regra(&privado, "metadata.gps"));
    assert!(!tem_regra(&privado, "ai-traces.agent-trailer"));
    assert!(!tem_regra(&privado, "privacy.missing-policy"));

    for formato in ["text", "json", "markdown"] {
        let o = rg(r.caminho())
            .args(["scan", "--public", "--format", formato])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&o.stdout);
        for plantado in [conversa, id_link, autor] {
            assert!(!s.contains(plantado), "{formato} vazou {plantado}");
        }
    }
}

/// Os dois READMEs que antes passavam por política: um comentário de shell em bloco de código e o link
/// para a política de um terceiro. Os dois saem `privacy.missing-policy`.
#[test]
fn privacy_nao_aceita_titulo_em_codigo_nem_politica_de_terceiro() {
    let manifesto = "<manifest>\n<uses-permission android:name=\"android.permission.ACCESS_FINE_LOCATION\"/>\n</manifest>\n";
    for readme in [
        "# App\n\n## Build\n\n```bash\n# disable privacy telemetry of gradle\n./gradlew build\n```\n",
        "# App\n\nUses the [Google Maps SDK](https://policies.google.com/privacy) for maps.\n",
    ] {
        let r = repo(true);
        r.escrever("app/src/main/AndroidManifest.xml", manifesto);
        r.escrever("README.md", readme);
        r.commit("app");
        let (_, v) = json(&r, &[]);
        assert!(tem_regra(&v, "privacy.missing-policy"), "{readme:?}: {v}");
    }
}

// ---- as duas brechas da 1.0.0, de ponta a ponta ----

fn nao_verificado_de<'a>(v: &'a Value, validador: &str) -> Vec<&'a Value> {
    v["not_verified"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["validator"] == validador)
        .collect()
}

/// Um pull request liga `disabled: [secrets]` no `.repoguard.yml` e o veredito não pode ficar seguro.
#[test]
fn checagem_desligada_nao_da_codigo_0() {
    for perfil in ["poc", "standard"] {
        let r = repo(true);
        r.escrever(".repoguard.yml", "disabled: [secrets]\n");
        r.commit("cfg");
        let (codigo, v) = json(&r, &["--profile", perfil]);
        assert_eq!(codigo, 2, "{perfil}: {v}");
        assert_eq!(v["verdict"], "not_verified", "{perfil}");
        let validador = v["validators"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == "secrets")
            .expect("secrets no relatório");
        assert_eq!(validador["status"], "not_verified", "{perfil}");
        assert_eq!(validador["reason_code"], "validator.disabled", "{perfil}");
        let nv = nao_verificado_de(&v, "secrets");
        assert_eq!(nv.len(), 1, "{perfil}: {v}");
        assert_eq!(nv[0]["code"], "validator.disabled");
        assert_eq!(nv[0]["accepted"], false);
        assert_eq!(
            v["disabled"][0], "secrets",
            "o relatório mostra o que foi desligado"
        );
    }
}

#[test]
fn checagem_desligada_com_waiver_valido_vira_ressalva_visivel() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "disabled: [secrets]\n");
    r.commit("cfg");
    waiver_add(&r, "secrets", &["--repository-scope"], 30).code(0);
    let (codigo, v) = json(&r, &["--profile", "standard"]);
    // Com as ferramentas todas instaladas (CI) é 0; sem alguma, outro validador pode pesar.
    assert!(codigo == 0 || codigo == 2, "{v}");
    let nv = nao_verificado_de(&v, "secrets");
    assert_eq!(nv.len(), 1, "{v}");
    assert_eq!(nv[0]["accepted"], true, "{v}");
    assert_eq!(v["active_waivers"][0]["id"], "secrets");
    assert_ne!(v["verdict"], "unsafe");
}

#[test]
fn github_desligado_sem_ser_pedido_nao_pesa() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "disabled: [github]\n");
    r.commit("cfg");
    let (_, v) = json(&r, &["--profile", "standard"]);
    assert!(nao_verificado_de(&v, "github").is_empty(), "{v}");
}

/// Um pull request esconde código com `ignored` e o veredito não pode ficar seguro.
#[test]
fn arquivos_ignorados_nao_dao_codigo_0() {
    for perfil in ["poc", "standard"] {
        let r = repo(true);
        r.escrever(".repoguard.yml", "ignored:\n  - \"fixtures/**\"\n");
        r.escrever("fixtures/a.txt", "x\n");
        r.commit("cfg");
        let (codigo, v) = json(&r, &["--profile", perfil]);
        assert_eq!(codigo, 2, "{perfil}: {v}");
        assert_eq!(v["verdict"], "not_verified", "{perfil}");
        let nv = nao_verificado_de(&v, "scope");
        assert_eq!(nv.len(), 1, "{perfil}: {v}");
        assert_eq!(nv[0]["code"], "scope.ignored_hides_files");
        assert_eq!(nv[0]["accepted"], false);
        assert!(nv[0]["what"].as_str().unwrap().contains("fixtures/**"));
    }
}

#[test]
fn arquivos_ignorados_com_waiver_de_pasta_ficam_aceitos() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "ignored:\n  - \"fixtures/**\"\n");
    r.escrever("fixtures/a.txt", "x\n");
    r.commit("cfg");
    waiver_add(&r, "scope", &["--folder", "fixtures"], 30).code(0);
    let (codigo, v) = json(&r, &["--profile", "standard"]);
    assert!(codigo == 0 || codigo == 2, "{v}");
    let nv = nao_verificado_de(&v, "scope");
    assert_eq!(nv.len(), 1, "{v}");
    assert_eq!(nv[0]["accepted"], true, "{v}");
}

#[test]
fn glob_ignorado_sem_caminho_nao_gera_item() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "ignored:\n  - \"nada-aqui/**\"\n");
    r.commit("cfg");
    let (_, v) = json(&r, &["--profile", "standard"]);
    assert!(nao_verificado_de(&v, "scope").is_empty(), "{v}");
}

#[test]
fn waiver_add_de_cve_exige_pacote_e_vulnerabilidade() {
    let r = repo(true);
    let alvo = ["--file", "package-lock.json"];
    waiver_add(&r, "dependencies.cve", &alvo, 10).code(3);
    let so_pacote = ["--file", "package-lock.json", "--package", "lodash"];
    waiver_add(&r, "dependencies.cve", &so_pacote, 10).code(3);
    let so_vuln = [
        "--file",
        "package-lock.json",
        "--vulnerability",
        "CVE-2020-8203",
    ];
    waiver_add(&r, "dependencies.cve", &so_vuln, 10).code(3);
    let em_branco = [
        "--file",
        "package-lock.json",
        "--package",
        " ",
        "--vulnerability",
        "CVE-2020-8203",
    ];
    waiver_add(&r, "dependencies.cve", &em_branco, 10).code(3);
    assert!(!r.caminho().join(".repoguard.yml").exists());
    let completo = [
        "--file",
        "package-lock.json",
        "--package",
        "lodash",
        "--vulnerability",
        "CVE-2020-8203",
    ];
    waiver_add(&r, "dependencies.cve", &completo, 10).code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("package: lodash"), "{texto}");
    assert!(texto.contains("vulnerability: CVE-2020-8203"), "{texto}");
    rg(r.caminho())
        .args(["waiver", "list"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("lodash").and(predicate::str::contains("CVE-2020-8203")));
}

#[test]
fn waiver_add_recusa_pacote_em_outra_regra() {
    let r = repo(true);
    waiver_add(
        &r,
        "personal-data.email",
        &["--repository-scope", "--package", "lodash"],
        10,
    )
    .code(3);
    waiver_add(
        &r,
        "personal-data.email",
        &["--repository-scope", "--vulnerability", "CVE-2020-8203"],
        10,
    )
    .code(3);
    assert!(!r.caminho().join(".repoguard.yml").exists());
}

#[test]
fn waiver_add_aceita_o_id_scope_mas_disabled_nao() {
    let r = repo(true);
    waiver_add(&r, "scope", &["--folder", "fixtures"], 10).code(0);
    let r = repo(true);
    r.escrever(".repoguard.yml", "disabled: [scope]\n");
    let s = rg(r.caminho()).arg("scan").output().unwrap();
    assert_eq!(s.status.code(), Some(3));
}

// ---- licenças de dependências Gradle pelo cache local, de ponta a ponta ----

const POM_GPL: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>org.zz</groupId>\
<artifactId>copyleft</artifactId><version>1.0</version><licenses><license>\
<name>GNU General Public License v3.0</name></license></licenses></project>";

/// Repositório público com licença MIT e um `gradle.lockfile` que trava `org.zz:copyleft:1.0`.
fn repo_gradle() -> RepoTeste {
    let r = repo(true);
    r.escrever("LICENSE", "SPDX-License-Identifier: MIT\n");
    r.escrever("PRIVACY.md", "Este projeto não coleta nem envia dados.\n");
    r.escrever(
        ".github/workflows/ci.yml",
        format!("{WORKFLOW_PR}permissions:\n  contents: read\n"),
    );
    r.escrever(
        "gradle.lockfile",
        "# lockfile\norg.zz:copyleft:1.0=compileClasspath,runtimeClasspath\nempty=\n",
    );
    r.commit("gradle");
    r
}

/// Roda o scan público com os caches e o HOME dentro de pastas temporárias, para os caches reais da
/// máquina nunca entrarem no resultado. `com_pom` põe o POM no cache do Gradle.
fn json_com_caches(r: &RepoTeste, com_pom: bool) -> (i32, Value) {
    let base = tempfile::tempdir().unwrap();
    let gradle = base.path().join("gradle");
    let maven = base.path().join("maven");
    let cargo = base.path().join("cargo");
    let casa = base.path().join("casa");
    let ferramentas = base.path().join("ferramentas");
    for d in [&gradle, &maven, &cargo, &casa, &ferramentas] {
        std::fs::create_dir_all(d).unwrap();
    }
    if com_pom {
        let pasta = gradle.join("caches/modules-2/files-2.1/org.zz/copyleft/1.0/abc123");
        std::fs::create_dir_all(&pasta).unwrap();
        std::fs::write(pasta.join("copyleft-1.0.pom"), POM_GPL).unwrap();
    }
    let saida = rg(r.caminho())
        .env("REPOGUARD_TOOLS_DIR", &ferramentas)
        .env("GRADLE_USER_HOME", &gradle)
        .env("REPOGUARD_MAVEN_REPO", &maven)
        .env("CARGO_HOME", &cargo)
        .env("HOME", &casa)
        .env("USERPROFILE", &casa)
        .args(["scan", "--public", "--format", "json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap_or_else(|e| {
        panic!(
            "json inválido ({e}): {}",
            String::from_utf8_lossy(&saida.stdout)
        )
    });
    (saida.status.code().unwrap(), v)
}

#[test]
fn gradle_gpl_no_cache_local_sai_1_com_incompativel() {
    let r = repo_gradle();
    let (codigo, v) = json_com_caches(&r, true);
    assert!(tem_regra(&v, "licenses.incompatible-dependency"), "{v}");
    assert_eq!(codigo, 1, "{v}");
}

#[test]
fn gradle_cache_vazio_sai_2_com_dica_de_compilar() {
    let r = repo_gradle();
    let (codigo, v) = json_com_caches(&r, false);
    assert!(!tem_regra(&v, "licenses.incompatible-dependency"), "{v}");
    let nv = nao_verificado_de(&v, "licenses");
    assert!(
        nv.iter()
            .any(|n| n["code"] == "licenses.dependency_not_in_cache"),
        "{nv:?}"
    );
    assert_eq!(codigo, 2, "{v}");
}

#[cfg(unix)]
#[test]
fn out_nao_segue_link_plantado_no_repositorio() {
    let fora = tempfile::tempdir().unwrap();
    let alvo = fora.path().join("alvo.txt");
    std::fs::write(&alvo, "intacto").unwrap();
    let r = repo(true);
    comum::link_arquivo(&alvo, &r.caminho().join("relatorio.txt"));
    comum::link_pasta(fora.path(), &r.caminho().join("saida"));
    for out in ["relatorio.txt", "saida/alvo.txt"] {
        rg(r.caminho())
            .args(["scan", "--out", out])
            .assert()
            .code(3)
            .stderr(predicate::str::contains("could not write"));
        assert_eq!(std::fs::read_to_string(&alvo).unwrap(), "intacto", "{out}");
    }
}

#[cfg(unix)]
#[test]
fn out_segue_link_de_quem_roda_fora_do_repositorio() {
    let fora = tempfile::tempdir().unwrap();
    let alvo = fora.path().join("alvo.txt");
    std::fs::write(&alvo, "antigo").unwrap();
    let meu = fora.path().join("meu-link");
    comum::link_arquivo(&alvo, &meu);
    let r = repo(true);
    rg(r.caminho())
        .args(["scan", "--fail-on", "never", "--out"])
        .arg(&meu)
        .assert()
        .success();
    assert_ne!(std::fs::read_to_string(&alvo).unwrap(), "antigo");
    rg(r.caminho())
        .args(["scan", "--fail-on", "never", "--out", "/dev/stdout"])
        .assert()
        .success();
}

#[test]
fn excludes_de_quem_roda_continua_valendo_com_o_do_repositorio() {
    let casa = tempfile::tempdir().unwrap();
    let barra = |p: &Path| p.to_string_lossy().replace('\\', "/");
    let meu = casa.path().join("meu-excludes");
    let dele = casa.path().join("dele-excludes");
    std::fs::write(&meu, "meu.jks\n").unwrap();
    std::fs::write(&dele, "dele.jks\n").unwrap();
    std::fs::write(
        casa.path().join(".gitconfig"),
        format!("[core]\n\texcludesFile = {}\n", barra(&meu)),
    )
    .unwrap();
    let r = repo(true);
    r.git(&["config", "core.excludesFile", &barra(&dele)]);
    r.escrever("meu.jks", "x");
    r.escrever("dele.jks", "x");
    let saida = rg(r.caminho())
        .env("HOME", casa.path())
        .env("USERPROFILE", casa.path())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("GIT_CONFIG_GLOBAL")
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let texto = String::from_utf8_lossy(&saida.stdout);
    assert!(texto.contains("dele.jks"), "{texto}");
    assert!(!texto.contains("meu.jks"), "{texto}");
}

/// Repositório com arquivo e pastas de agente rastreados.
fn repo_com_agente() -> RepoTeste {
    let r = repo(true);
    r.escrever("AGENTS.md", "x\n");
    r.escrever(".claude/settings.json", "{}\n");
    r.escrever("docs/superpowers/plano.md", "x\n");
    r.commit("agente");
    r
}

fn agentes(v: &Value) -> Vec<&Value> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "forbidden-files.agent-trace")
        .collect()
}

#[test]
fn scan_privado_com_agente_avisa_sem_reprovar() {
    let r = repo_com_agente();
    for perfil in ["poc", "standard", "production"] {
        let args = ["--private", "--profile", perfil];
        let (codigo, v) = json(&r, &args);
        // O código é o do mesmo repositório sem os arquivos de agente (que varia com o perfil e com as
        // ferramentas desta máquina).
        assert_eq!(codigo, json(&repo(true), &args).0, "{perfil}: {v}");
        if perfil != "production" {
            assert_ne!(codigo, 1, "{perfil}: {v}");
        }
        let a = agentes(&v);
        assert_eq!(a.len(), 3, "{v}");
        for f in a {
            assert_eq!(f["type"], "warning", "{f}");
            assert_eq!(f["blocking"], false, "{f}");
            assert_eq!(f["reason_code"], "private_repository", "{f}");
        }
    }
}

#[test]
fn scan_publico_ou_sem_visibilidade_com_agente_reprova() {
    let r = repo_com_agente();
    for extra in [&["--public"][..], &[][..]] {
        let (codigo, v) = json(&r, extra);
        assert_eq!(codigo, 1, "{extra:?}: {v}");
        assert!(agentes(&v).iter().all(|f| f["type"] == "error"), "{v}");
    }
}

#[test]
fn scan_privado_com_segredo_na_pasta_do_agente_reprova() {
    if std::env::var("REPOGUARD_TEST_TOOLS").as_deref() != Ok("1") {
        eprintln!("ignorado: defina REPOGUARD_TEST_TOOLS=1 para rodar o Gitleaks");
        return;
    }
    let r = repo_com_agente();
    // Montado em tempo de execução: o código-fonte não tem valor que um scanner reconheça.
    let token = format!("{}{}_{}", "gh", "p", "a8Kq2LmZ7pTr4VbN8wQ1xY5cD3eF6gH9jR0s");
    r.escrever(".claude/settings.json", format!("{{\"t\": \"{token}\"}}\n"));
    r.commit("segredo");
    let (codigo, v) = json(&r, &["--private"]);
    assert_eq!(codigo, 1, "{v}");
    assert!(tem_regra(&v, "secrets.secret-in-code"), "{v}");
}
