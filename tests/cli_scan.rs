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
    let mut c = Command::cargo_bin("repoguard").unwrap();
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
    v["criticas"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["regra"] == regra)
}

#[test]
fn scan_repo_limpo_e_nao_verificado() {
    let r = repo(true);
    let (codigo, v) = json(&r, &[]);
    assert_eq!(codigo, 2, "{v}");
    assert_eq!(v["veredito"], "nao_verificado");
}

#[test]
fn scan_com_claude_commitado_sai_1_em_padrao() {
    let r = repo(true);
    r.escrever(".claude/settings.json", "{}");
    r.commit("claude");
    let (codigo, v) = json(&r, &["--profile", "padrao"]);
    assert_eq!(codigo, 1, "{v}");
    assert!(tem_regra(&v, "arquivos-proibidos.rastro-de-agente"));
}

#[test]
fn scan_com_claude_commitado_sai_2_em_poc() {
    let r = repo(true);
    r.escrever(".claude/settings.json", "{}");
    r.commit("claude");
    // Sem o Gitleaks (pasta de ferramentas vazia), `segredos` fica `nao_verificado`, e na `poc` isso pesa;
    // o rastro de agente é só aviso. Com o Gitleaks instalado o mesmo repositório sairia 0.
    let ferramentas_vazia = tempfile::tempdir().unwrap();
    let saida = rg(r.caminho())
        .env("REPOGUARD_TOOLS_DIR", ferramentas_vazia.path())
        .args(["scan", "--format", "json", "--profile", "poc"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap();
    assert_eq!(saida.status.code(), Some(2), "{v}");
    assert!(tem_regra(&v, "arquivos-proibidos.rastro-de-agente"));
}

#[test]
fn scan_ignorados_listados() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "ignorados:\n  - \"fixtures/**\"\n");
    r.escrever("fixtures/a.txt", "x\n");
    r.commit("cfg");
    let (_, v) = json(&r, &[]);
    let globs: Vec<&str> = v["ignorados"]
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
    let (_, publico) = json(&r, &["--publico"]);
    assert!(tem_regra(&publico, "higiene.sem-contributing"));
    let (_, privado) = json(&r, &[]);
    assert!(!tem_regra(&privado, "higiene.sem-contributing"));
}

#[test]
fn public_e_sinonimo() {
    let r = repo(false);
    let (c1, a) = json(&r, &["--publico"]);
    let (c2, b) = json(&r, &["--public"]);
    assert_eq!(c1, c2);
    assert_eq!(a["visibilidade"], "publica");
    assert_eq!(b["visibilidade"], "publica");
    assert!(tem_regra(&b, "higiene.sem-contributing"));
}

#[test]
fn config_invalida_sai_3() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "perfil: padrao\nchave_inventada: 1\n");
    rg(r.caminho())
        .arg("scan")
        .assert()
        .code(3)
        .stderr(predicate::str::contains(".repoguard.yml"));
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
    let o = rg(r.caminho())
        .args(["scan", "--format", "json", "--out"])
        .arg(&saida)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("Segurança:") && out.contains("Administrativo:"),
        "{out}"
    );
    assert!(!out.contains("== Não verificado =="), "{out}");
    let v: Value = serde_json::from_slice(&std::fs::read(&saida).unwrap()).unwrap();
    assert_eq!(v["veredito"], "nao_verificado");
    let _ = std::fs::remove_file(&saida);
}

#[test]
fn init_nao_interativo_cria_arquivo() {
    let r = repo(true);
    rg(r.caminho())
        .args([
            "init",
            "--profile",
            "producao",
            "--privado",
            "--github",
            "dono/repo",
        ])
        .assert()
        .code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("perfil: producao"), "{texto}");
    assert!(texto.contains("privada"), "{texto}");
    assert!(texto.contains("dono/repo"), "{texto}");
}

#[test]
fn init_sem_flags_grava_perfil_padrao_sem_visibilidade() {
    let r = repo(true);
    rg(r.caminho()).arg("init").assert().code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("perfil: padrao"), "{texto}");
    assert!(!texto.contains("visibilidade"), "{texto}");
}

#[test]
fn init_recusa_sobrescrever() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "perfil: poc\n");
    rg(r.caminho()).arg("init").assert().code(3);
    assert_eq!(
        std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap(),
        "perfil: poc\n"
    );
    rg(r.caminho())
        .args(["init", "--forcar", "--profile", "producao"])
        .assert()
        .code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("perfil: producao"), "{texto}");
}

fn data_em(dias: i64) -> String {
    let hoje = repoguard::scan::hoje_utc();
    (hoje + chrono::Days::new(dias as u64)).to_string()
}

fn waiver_add(r: &RepoTeste, regra: &str, extra: &[&str], dias: i64) -> assert_cmd::assert::Assert {
    rg(r.caminho())
        .args(["waiver", "add", "--regra", regra])
        .args(extra)
        .args(["--motivo", "teste", "--autor", "dono", "--expira-em"])
        .arg(data_em(dias))
        .assert()
}

#[test]
fn waiver_add_com_100_dias_recusa() {
    let r = repo(true);
    waiver_add(
        &r,
        "arquivos-proibidos.rastro-de-agente",
        &["--escopo-repositorio"],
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
        "arquivos-proibidos.rastro-de-agente",
        &["--escopo-repositorio"],
        30,
    )
    .code(0)
    .stderr(predicate::str::contains("comentários"));
    let (codigo, v) = json(&r, &[]);
    assert_eq!(codigo, 2, "{v}");
    let ids: Vec<&str> = v["waivers_ativos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["arquivos-proibidos.rastro-de-agente"]);
    rg(r.caminho())
        .args(["waiver", "list"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains(
            "arquivos-proibidos.rastro-de-agente",
        ));
}

#[test]
fn waiver_add_aceita_id_de_validador() {
    let r = repo(true);
    waiver_add(&r, "dependencias", &["--escopo-repositorio"], 10).code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("dependencias"), "{texto}");
}

#[test]
fn waiver_add_regra_desconhecida_sai_3() {
    let r = repo(true);
    waiver_add(&r, "nao.existe", &["--escopo-repositorio"], 10).code(3);
}

#[test]
fn waiver_add_com_linha_grava_hash() {
    let r = repo(true);
    r.escrever("src/a.txt", "um\n  dois  \ntres\n");
    r.commit("a");
    waiver_add(
        &r,
        "dados-pessoais.email",
        &["--arquivo", "src/a.txt", "--linha", "2"],
        10,
    )
    .code(0);
    let texto = std::fs::read_to_string(r.caminho().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("hash_linha"), "{texto}");
    waiver_add(
        &r,
        "dados-pessoais.email",
        &["--arquivo", "src/a.txt", "--linha", "9"],
        10,
    )
    .code(3);
    waiver_add(
        &r,
        "dados-pessoais.email",
        &["--escopo-repositorio", "--linha", "2"],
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
        "literais:\n  - SEGREDO-UM\n  - SEGREDO-DOIS\nregex:\n  - 'ZZ[0-9]+'\n",
    )
    .unwrap();
    let mut c = rg(r.caminho());
    c.env("REPOGUARD_DENYLIST", &arq).arg("doctor");
    let o = c.output().unwrap();
    let _ = std::fs::remove_file(&arq);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("3 entradas"), "{out}");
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
        .args(["explain", "higiene.sem-contributing"])
        .assert()
        .code(0)
        .stdout(
            predicate::str::contains("CONTRIBUTING").and(predicate::str::contains("Como corrigir")),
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
            .and(predicate::str::contains("higiene"))
            .and(predicate::str::contains("ainda não disponível")),
    );
}

#[test]
fn denylist_malformada_nao_vaza_valor_no_doctor_nem_no_scan() {
    let r = repo(true);
    let arq = r.caminho().join("..").join("denylist-vaza-teste.yml");
    std::fs::write(&arq, "literais: SEGREDO-X\n").unwrap();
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
fn waiver_add_recusa_caminhos_inseguros_e_campos_em_branco() {
    let r = repo(true);
    for extra in [
        vec!["--arquivo", "../fora.txt"],
        vec!["--arquivo", r"a\b.txt"],
        vec!["--arquivo", "/etc/passwd"],
        vec!["--pasta", "../x"],
        vec!["--pasta", "C:/x"],
    ] {
        waiver_add(&r, "dados-pessoais.email", &extra, 10).code(3);
    }
    rg(r.caminho())
        .args([
            "waiver",
            "add",
            "--regra",
            "dependencias",
            "--escopo-repositorio",
        ])
        .args(["--motivo", "  ", "--autor", "dono", "--expira-em"])
        .arg(data_em(10))
        .assert()
        .code(3);
    rg(r.caminho())
        .args([
            "waiver",
            "add",
            "--regra",
            "dependencias",
            "--escopo-repositorio",
        ])
        .args(["--motivo", "x", "--autor", "", "--expira-em"])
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
        "waivers:\n  - id: dependencias\n    escopo: repositorio\n    motivo: m\n    autor: a\n    expira_em: 2020-01-01\n",
    );
    rg(r.caminho())
        .args(["waiver", "list"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("vencido"));
}

#[test]
fn perfil_rebaixado_aparece_na_saida() {
    let r = repo(true);
    r.escrever(".repoguard.yml", "perfil: padrao\n");
    r.commit("cfg");
    rg(r.caminho())
        .args(["scan", "--profile", "poc"])
        .assert()
        .stdout(predicate::str::contains(
            "perfil rebaixado de padrao para poc",
        ));
}

#[test]
fn cabecalho_usa_visibilidade_com_acento() {
    let r = repo(true);
    rg(r.caminho())
        .args(["scan", "--publico"])
        .assert()
        .stdout(predicate::str::contains("visibilidade: pública"));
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
    let ign = v["validadores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "ignores-soltos")
        .unwrap();
    let fora = ign["cobertura"]["fora"].as_array().unwrap();
    assert!(
        fora.iter()
            .any(|f| f["motivo"] == "binário: conteúdo não lido" && f["o_que"].is_string()),
        "{ign}"
    );
    for formato in ["text", "markdown"] {
        let s = saida(&r, formato);
        assert!(s.contains("binário: conteúdo não lido"), "{formato}: {s}");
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
            assert_eq!(v["cobertura"]["raiz"], nome.as_str());
            assert_eq!(v["cobertura"]["pedido"], "sub/dir");
        } else {
            assert!(s.contains("`sub/dir`"), "{s}");
        }
    }
}

const VALOR_CFG: &str = "segredo-super-123";

#[test]
fn config_com_valor_invalido_nao_ecoa_no_stderr() {
    let r = repo(true);
    r.escrever(".repoguard.yml", format!("perfil: {VALOR_CFG} abc\n"));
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
    assert!(stderr.contains("link simbólico"), "{stderr}");

    waiver_add(&r, "dependencias", &["--escopo-repositorio"], 10).code(3);
    rg(r.caminho())
        .args(["init", "--forcar", "--profile", "padrao", "--privado"])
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
        .args(["waiver", "add", "--regra", "dados-pessoais.email"])
        .args(["--arquivo", "ligada/a.txt", "--linha", "1"])
        .args(["--motivo", "m", "--autor", "a", "--expira-em"])
        .arg(data_em(10))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    let tudo = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(tudo.contains("link simbólico"), "{tudo}");
    assert!(!r.caminho().join(".repoguard.yml").exists());
}

const LINHA_HISTORICO: &str = "conteúdo de arquivos só no histórico (binários grandes, config de cliente cloud) não é avaliado nesta versão";

#[test]
fn conferir_a_mao_avisa_conteudo_so_no_historico() {
    let r = repo(true);
    let (_, v) = json(&r, &[]);
    let mao = v["conferir_a_mao"].as_array().unwrap();
    assert!(!mao.iter().any(|x| x["o_que"] == LINHA_HISTORICO), "{v}");

    r.escrever("velho.bin", "x");
    r.commit("velho");
    r.remover("velho.bin");
    r.commit("remove");
    let (_, v) = json(&r, &[]);
    let mao = v["conferir_a_mao"].as_array().unwrap();
    assert!(
        mao.iter().any(|x| x["o_que"] == LINHA_HISTORICO),
        "{}",
        v["conferir_a_mao"]
    );
}

#[test]
fn waiver_list_neutraliza_caracteres_de_controle() {
    let r = repo(true);
    r.escrever(
        ".repoguard.yml",
        "waivers:\n  - id: dependencias\n    escopo: repositorio\n    motivo: \"a\\e[31mb\\rc\"\n    autor: \"x\\ey\"\n    expira_em: 2020-01-01\nagentes_permitidos:\n  - caminho: AGENTS.md\n    motivo: \"g\\e]0;t\\u0007h\"\n",
    );
    let o = rg(r.caminho()).args(["waiver", "list"]).output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(!out.contains('\x1b'), "{out:?}");
    assert!(!out.contains('\r'), "{out:?}");
    assert!(!out.contains('\x07'), "{out:?}");
    assert!(out.contains("vencido"), "{out}");
}

#[test]
fn scan_limpo_nao_imprime_linha_generica_de_panico() {
    let r = repo(true);
    let saida = rg(r.caminho()).args(["scan"]).output().unwrap();
    let err = String::from_utf8_lossy(&saida.stderr);
    assert!(!err.contains("erro interno do repoguard"), "{err}");
}

/// Situação de cada validador esperado segundo o `detect`: o texto depois de `id: `.
fn situacoes_do_detect(r: &RepoTeste) -> std::collections::BTreeMap<String, String> {
    let saida = rg(r.caminho()).arg("detect").output().unwrap();
    assert_eq!(saida.status.code(), Some(0));
    let texto = String::from_utf8_lossy(&saida.stdout).to_string();
    let depois = texto.split("Validadores:").nth(1).unwrap();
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
        "visibilidade: privada\ndesligados:\n  - higiene\n  - android-build\n",
    );
    r.commit("android");
    let detect = situacoes_do_detect(&r);
    let (_, v) = json(&r, &[]);
    for val in v["validadores"].as_array().unwrap() {
        let id = val["id"].as_str().unwrap();
        let sit = detect
            .get(id)
            .unwrap_or_else(|| panic!("detect não lista {id}"));
        if val["estado"] == "pulado" {
            let motivo = val["motivo"].as_str().unwrap_or("");
            // Pulado por `aplica` (sem candidatos): o `detect` só olha stack e configuração e
            // diz "rodaria"; o validador decide ao ver os arquivos.
            let sem_candidatos = id == "padrao-seguro"
                && sit == "rodaria"
                && motivo == "nenhuma configuração TLS, go.mod ou Cargo.toml";
            assert!(
                sem_candidatos || (sit.starts_with("desligado") && motivo.contains("desligado")),
                "{id}: detect '{sit}' x scan '{motivo}'"
            );
        } else {
            assert!(
                sit == "rodaria" || sit == "ainda não disponível",
                "{id}: detect '{sit}' x scan {}",
                val["estado"]
            );
        }
    }
    // Quem o scan não lista (só público ou fora da stack) o detect diz que não se aplica.
    let listados: Vec<&str> = v["validadores"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap())
        .collect();
    for (id, sit) in &detect {
        if !listados.contains(&id.as_str()) {
            assert!(sit.starts_with("não se aplica"), "{id}: {sit}");
        }
    }
    assert!(detect["autores"].starts_with("não se aplica"));
    assert!(detect["higiene"].starts_with("desligado"));
}

/// Commits antigos (anteriores à tarefa que montou os valores das fixtures em tempo de execução) cujo
/// texto ainda dispara o Gitleaks no histórico. Reescrever o histórico fica para antes de publicar;
/// nessa hora esta lista some e o teste passa a exigir histórico limpo.
// TEMPORÁRIO: remover esta lista (e a exceção no laço abaixo) quando o histórico for reescrito sem
// esses commits; depois disso, qualquer crítica de `segredos` na auto-varredura reprova o teste.
const COMMITS_ANTIGOS_COM_FIXTURE_LITERAL: [&str; 3] = ["fcc3f9d3", "3fb28392", "af7103a0"];

/// Auto-varredura: o próprio repositório, com o Gitleaks real, não tem segredo no código atual nem em
/// commit novo. Exige `REPOGUARD_TESTES_FERRAMENTAS=1` e as ferramentas instaladas (a pasta vem de
/// `REPOGUARD_TOOLS_DIR`, herdada do ambiente).
#[test]
fn auto_varredura_sem_segredos() {
    if std::env::var("REPOGUARD_TESTES_FERRAMENTAS").as_deref() != Ok("1") {
        eprintln!(
            "auto_varredura_sem_segredos: ignorado (defina REPOGUARD_TESTES_FERRAMENTAS=1 para rodar o Gitleaks)"
        );
        return;
    }
    let saida = rg(Path::new(env!("CARGO_MANIFEST_DIR")))
        .args([
            "scan",
            "--publico",
            "--format",
            "json",
            "--fail-on",
            "never",
        ])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap_or_else(|e| {
        panic!(
            "json inválido ({e}): {}",
            String::from_utf8_lossy(&saida.stdout)
        )
    });
    let segredos = v["validadores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "segredos")
        .expect("segredos precisa constar nos validadores");
    assert!(
        matches!(segredos["estado"].as_str(), Some("ok" | "com_criticas")),
        "segredos precisa ter rodado de verdade: {segredos}"
    );
    for c in v["criticas"].as_array().unwrap() {
        let regra = c["regra"].as_str().unwrap();
        if !regra.starts_with("segredos.") {
            continue;
        }
        let commit = c["commit"].as_str().unwrap_or("");
        assert!(
            regra == "segredos.segredo-no-historico"
                && COMMITS_ANTIGOS_COM_FIXTURE_LITERAL
                    .iter()
                    .any(|p| commit.starts_with(p)),
            "crítica inesperada de segredos: {c}"
        );
    }
}
