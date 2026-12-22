mod comum;

use comum::RepoTeste;
use repoguard::conectores::{Higiene, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::Texto;
use repoguard::modelo::{Critica, Grupo, Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};

fn ctx(r: &RepoTeste) -> Contexto {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    let stacks = stack::detectar(&escopo);
    Contexto {
        escopo,
        stacks,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

fn rodar(r: &RepoTeste) -> SaidaValidador {
    Higiene.executar(&ctx(r)).unwrap()
}

fn da_regra<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

fn tem(s: &SaidaValidador, regra: &str) -> bool {
    !da_regra(s, regra).is_empty()
}

const GITIGNORE_COMPLETO: &str =
    ".env\n.env.*\n!.env.example\ntarget/\nnode_modules/\n*.log\n.idea/\n.DS_Store\ntmp/\n";

const WORKFLOW_PR: &str = "name: ci\non:\n  pull_request:\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo oi\n";

fn base() -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# Projeto\n");
    r.escrever(".gitignore", GITIGNORE_COMPLETO);
    r.commit("base");
    r
}

#[test]
fn registrado_em_todos() {
    let ids: Vec<&str> = todos().iter().map(|v| v.id()).collect();
    assert!(ids.contains(&"hygiene"));
    assert!(ids.contains(&"loose-suppressions"));
}

#[test]
fn repo_minimo_sem_readme_security_dependabot_ci() {
    let r = RepoTeste::novo();
    r.escrever("src/main.rs", "fn main() {}\n");
    r.commit("c");
    let s = rodar(&r);
    for regra in [
        "hygiene.missing-readme",
        "hygiene.missing-security-md",
        "hygiene.missing-dependabot",
        "hygiene.missing-pr-ci",
    ] {
        let c = da_regra(&s, regra);
        assert_eq!(c.len(), 1, "{regra}: {:?}", s.criticas);
        assert_eq!(c[0].local.grupo, Grupo::Rastreado);
        assert_eq!(c[0].local.arquivo, None);
    }
    assert!(s.cobertura.itens_varridos > 0);
}

#[test]
fn repo_vazio_ainda_emite_ausencias() {
    let r = RepoTeste::novo();
    let s = rodar(&r);
    assert!(tem(&s, "hygiene.missing-readme"));
    assert!(tem(&s, "hygiene.gitignore-without-secrets"));
    assert!(tem(&s, "hygiene.incomplete-gitignore"));
}

#[test]
fn readme_security_e_ci_presentes_nao_geram_critica() {
    let r = base();
    r.escrever(
        "security.md",
        "Use https://github.com/x/y/security/advisories/new\n",
    );
    r.escrever(".github/workflows/ci.yml", WORKFLOW_PR);
    r.escrever(
        ".github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: \"github-actions\"\n    directory: \"/\"\n",
    );
    r.commit("mais");
    let s = rodar(&r);
    for regra in [
        "hygiene.missing-readme",
        "hygiene.missing-security-md",
        "hygiene.missing-dependabot",
        "hygiene.missing-pr-ci",
        "hygiene.security-md-without-pvr",
    ] {
        assert!(!tem(&s, regra), "{regra}: {:?}", s.criticas);
    }
}

#[test]
fn gitignore_sem_env_e_critica() {
    let r = RepoTeste::novo();
    r.escrever("README.md", "x");
    r.escrever(".gitignore", "target/\n*.log\n.idea/\ntmp/\n");
    r.commit("c");
    let s = rodar(&r);
    assert!(tem(&s, "hygiene.gitignore-without-secrets"));
    assert!(!tem(&s, "hygiene.incomplete-gitignore"), "{:?}", s.criticas);
}

#[test]
fn gitignore_completo_sem_criticas_de_gitignore() {
    let s = rodar(&base());
    assert!(!tem(&s, "hygiene.gitignore-without-secrets"));
    assert!(!tem(&s, "hygiene.incomplete-gitignore"));
}

#[test]
fn sem_gitignore_evidencia_em_ingles() {
    let r = RepoTeste::novo();
    r.escrever("README.md", "x");
    r.commit("c");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.incomplete-gitignore");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(
        c[0].evidencia.em(Idioma::En),
        "missing blocks: build, local data, IDE/OS, screenshots/drafts"
    );
}

fn incompleto_sem(linha_faltante_bloco: &str, conteudo: &str) {
    let r = RepoTeste::novo();
    r.escrever("README.md", "x");
    r.escrever(".gitignore", conteudo);
    r.commit("c");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.incomplete-gitignore");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert!(
        c[0].evidencia.em(Idioma::En).contains(linha_faltante_bloco),
        "{}",
        c[0].evidencia.em(Idioma::En)
    );
    assert!(!tem(&s, "hygiene.gitignore-without-secrets"));
}

#[test]
fn gitignore_sem_bloco_build() {
    incompleto_sem("build", ".env\n*.log\n.idea\ntmp\n");
}

#[test]
fn gitignore_sem_bloco_dados_locais() {
    incompleto_sem("local data", ".env\ntarget\n.idea\ntmp\n");
}

#[test]
fn gitignore_sem_bloco_ide() {
    incompleto_sem("IDE", ".env\ntarget\n*.log\ntmp\n");
}

#[test]
fn gitignore_sem_bloco_capturas() {
    incompleto_sem("screenshots", ".env\ntarget\n*.log\n.idea\n");
}

#[test]
fn gitignore_aceita_variantes_de_barra_e_asteriscos() {
    let r = RepoTeste::novo();
    r.escrever("README.md", "x");
    r.escrever(
        ".gitignore",
        "# comentário\n/.env\n**/target/\n/logs/\n**/.vscode\n  screenshots/  \n",
    );
    r.commit("c");
    let s = rodar(&r);
    assert!(
        !tem(&s, "hygiene.gitignore-without-secrets"),
        "{:?}",
        s.criticas
    );
    assert!(!tem(&s, "hygiene.incomplete-gitignore"), "{:?}", s.criticas);
}

#[test]
fn bloco_build_depende_da_stack() {
    // Projeto Node: `target` não satisfaz, `node_modules` satisfaz.
    let r = RepoTeste::novo();
    r.escrever("README.md", "x");
    r.escrever("package.json", "{}");
    r.escrever(".gitignore", ".env\ntarget\n*.log\n.idea\ntmp\n");
    r.commit("c");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.incomplete-gitignore");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert!(c[0].evidencia.em(Idioma::En).contains("build"));

    let r = RepoTeste::novo();
    r.escrever("README.md", "x");
    r.escrever("package.json", "{}");
    r.escrever(".gitignore", ".env\nnode_modules\n*.log\n.idea\ntmp\n");
    r.commit("c");
    assert!(!tem(&rodar(&r), "hygiene.incomplete-gitignore"));
}

#[test]
fn claude_local_nao_ignorado_e_agente_sem_gitignore() {
    let r = base();
    r.escrever(".claude/settings.local.json", "{}");
    r.escrever(".claude/outro.md", "x");
    r.escrever("AGENTS.md", "x");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.agent-folder-not-ignored");
    assert_eq!(c.len(), 2, "{:?}", s.criticas);
    assert!(c.iter().all(|x| x.local.grupo == Grupo::NaoRastreado));
    let arquivos: Vec<_> = c
        .iter()
        .filter_map(|x| x.local.arquivo.as_deref())
        .collect();
    assert!(arquivos.contains(&".claude/"), "{arquivos:?}");
    assert!(arquivos.contains(&"AGENTS.md"), "{arquivos:?}");
}

#[test]
fn claude_local_ignorado_nao_gera_critica() {
    let r = base();
    r.escrever(".gitignore", format!("{GITIGNORE_COMPLETO}.claude/\n"));
    r.escrever(".claude/settings.local.json", "{}");
    let s = rodar(&r);
    assert!(
        !tem(&s, "hygiene.agent-folder-not-ignored"),
        "{:?}",
        s.criticas
    );
}

#[test]
fn agente_rastreado_nao_e_agente_sem_gitignore() {
    let r = base();
    r.escrever(".claude/x.md", "x");
    r.commit("agente");
    let s = rodar(&r);
    assert!(!tem(&s, "hygiene.agent-folder-not-ignored"));
}

#[test]
fn dependabot_sem_github_actions_com_workflows() {
    let r = base();
    r.escrever(".github/workflows/ci.yml", WORKFLOW_PR);
    r.escrever(
        ".github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n",
    );
    r.commit("c");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.missing-dependabot");
    assert_eq!(c.len(), 1);
    assert_eq!(
        c[0].evidencia.em(Idioma::En),
        "dependabot without the github-actions ecosystem"
    );
}

#[test]
fn renovate_satisfaz_dependabot() {
    let r = base();
    r.escrever("renovate.json", "{}");
    r.commit("c");
    assert!(!tem(&rodar(&r), "hygiene.missing-dependabot"));
}

fn ci_com_on(on: &str) -> SaidaValidador {
    let r = base();
    r.escrever(
        ".github/workflows/ci.yml",
        format!("name: ci\n{on}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"),
    );
    r.commit("c");
    rodar(&r)
}

#[test]
fn workflow_on_em_varias_formas() {
    assert!(!tem(
        &ci_com_on("on: pull_request"),
        "hygiene.missing-pr-ci"
    ));
    assert!(!tem(
        &ci_com_on("on: [push, pull_request]"),
        "hygiene.missing-pr-ci"
    ));
    assert!(!tem(
        &ci_com_on("on:\n  push:\n  pull_request:\n    branches: [main]"),
        "hygiene.missing-pr-ci"
    ));
    assert!(tem(&ci_com_on("on: push"), "hygiene.missing-pr-ci"));
    assert!(tem(
        &ci_com_on("on:\n  push:\n    branches: [main]"),
        "hygiene.missing-pr-ci"
    ));
}

#[test]
fn workflow_com_yaml_invalido_e_nao_verificado() {
    let s = ci_com_on("on: [pull_request");
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    let n = &s.nao_verificados[0];
    assert_eq!(n.validador, "hygiene");
    assert_eq!(n.o_que, Texto::literal(".github/workflows/ci.yml"));
    assert_eq!(n.motivo.chave(), "hygiene.invalid_workflow_yaml");
}

#[test]
fn regras_pub_sao_emitidas_e_politica_filtra() {
    let s = rodar(&base());
    assert!(tem(&s, "hygiene.missing-contributing"));
    assert!(tem(&s, "hygiene.missing-gitattributes"));
    assert!(tem(&s, "hygiene.incomplete-readme"));
}

#[test]
fn contributing_e_gitattributes_presentes() {
    let r = base();
    r.escrever(".github/CONTRIBUTING.md", "x");
    r.escrever(".gitattributes", "* text=auto eol=lf\n");
    r.commit("c");
    let s = rodar(&r);
    assert!(!tem(&s, "hygiene.missing-contributing"));
    assert!(!tem(&s, "hygiene.missing-gitattributes"));
}

#[test]
fn gitattributes_sem_normalizacao() {
    let r = base();
    r.escrever(".gitattributes", "*.png binary\n");
    r.commit("c");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.missing-gitattributes");
    assert_eq!(c.len(), 1);
    assert_eq!(
        c[0].evidencia.em(Idioma::En),
        "no line-ending normalization"
    );
}

#[test]
fn readme_completo_nao_e_incompleto_e_incompleto_lista_faltas() {
    let r = base();
    r.escrever(
        "README.md",
        "# P\n## Instalação\nx\n## Build\nx\n## Testes\nx\n## Limitações\nx\n",
    );
    r.commit("c");
    assert!(!tem(&rodar(&r), "hygiene.incomplete-readme"));

    let r = base();
    r.escrever("README.md", "# P\n## Install\nx\n## Build\nx\n");
    r.commit("c");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.incomplete-readme");
    assert_eq!(c.len(), 1);
    let ev = c[0].evidencia.em(Idioma::En);
    assert!(ev.contains("tests") && ev.contains("limitations"), "{ev}");
    assert!(!ev.contains("installation"), "{ev}");
}

#[test]
fn caminho_fixo_em_build_gradle() {
    let r = base();
    r.escrever(
        "local/build.gradle",
        ["ok=1\nsdk.dir=C:\\\\Us", "ers\\\\fulano\\\\Android\n"].concat(),
    );
    r.escrever(
        "Makefile",
        ["X=/ho", "me/fulano/bin\nY=/Us", "ers/ana/x\nZ=ok\n"].concat(),
    );
    r.commit("c");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.hardcoded-path-in-build");
    assert_eq!(c.len(), 3, "{:?}", s.criticas);
    let g = c
        .iter()
        .find(|x| x.local.arquivo.as_deref() == Some("local/build.gradle"))
        .unwrap();
    assert_eq!(g.local.linha, Some(2));
    assert_eq!(g.evidencia.em(Idioma::En), "[REDACTED:path]");
    assert!(!format!("{:?}", s.criticas).contains("fulano"));
}

#[test]
fn security_md_com_email_e_critica() {
    let r = base();
    let contato = ["seg", "@exemplo", ".com"].concat();
    r.escrever("SECURITY.md", format!("Reporte para {contato}\n"));
    r.commit("c");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.security-md-without-pvr");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].evidencia.em(Idioma::En), "[REDACTED:email]");
    assert!(!format!("{:?}", s.criticas).contains(&contato));
}

#[test]
fn security_md_sem_pvr_e_critica() {
    let r = base();
    r.escrever(".github/SECURITY.md", "Avise-nos.\n");
    r.commit("c");
    let s = rodar(&r);
    assert!(tem(&s, "hygiene.security-md-without-pvr"));
    assert!(!tem(&s, "hygiene.missing-security-md"));
}

#[test]
fn env_example_incoerente_lista_so_nomes() {
    let r = base();
    r.escrever(
        "src/main.rs",
        "fn main(){ let _ = std::env::var(\"API_TOKEN\"); let _ = env::var(\"OUTRA\"); }\n",
    );
    r.escrever(
        "app.py",
        "import os\nos.environ[\"PY_VAR\"]\nos.getenv(\"PY2\")\n",
    );
    r.escrever("web.js", "const a = process.env.JS_VAR;\n");
    r.escrever("K.kt", "System.getenv(\"KT_VAR\")\n");
    // Montado em tempo de execução: o fonte não contém um valor detectável como segredo.
    let valor_secreto = ["valor-", "secreto-", "123"].concat();
    r.escrever(
        ".env.example",
        format!("API_TOKEN={valor_secreto}\nPY_VAR=\n"),
    );
    r.commit("c");
    let s = rodar(&r);
    let c = da_regra(&s, "hygiene.env-example-mismatch");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    let ev = c[0].evidencia.em(Idioma::En);
    for n in ["OUTRA", "PY2", "JS_VAR", "KT_VAR"] {
        assert!(ev.contains(n), "{ev}");
    }
    assert!(!ev.contains("API_TOKEN") && !ev.contains("PY_VAR"), "{ev}");
    assert!(!ev.contains("valor-secreto"), "{ev}");
}

#[test]
fn env_example_coerente_sem_critica() {
    let r = base();
    r.escrever(
        "src/main.rs",
        "fn main(){ let _ = std::env::var(\"A\"); }\n",
    );
    r.escrever(".env.example", "A=\n");
    r.commit("c");
    assert!(!tem(&rodar(&r), "hygiene.env-example-mismatch"));
}

#[test]
fn env_example_ignora_leituras_em_arquivos_de_teste() {
    let r = base();
    r.escrever(
        "src/main.rs",
        "fn main(){ let _ = std::env::var(\"A\"); }\n",
    );
    r.escrever(".env.example", "A=\n");
    r.escrever(
        "tests/x.rs",
        "fn t(){ let _ = std::env::var(\"SO_DE_TESTE\"); }\n",
    );
    r.escrever("web/app.test.js", "const a = process.env.JS_TESTE;\n");
    r.escrever("py/test_algo.py", "import os\nos.getenv(\"PY_TESTE\")\n");
    r.commit("c");
    let s = rodar(&r);
    assert!(!tem(&s, "hygiene.env-example-mismatch"), "{:?}", s.criticas);
}

#[test]
fn env_example_leitura_fora_de_pasta_de_teste_gera_critica() {
    let r = base();
    r.escrever(
        "src/main.rs",
        "fn main(){ let _ = std::env::var(\"A\"); }\n",
    );
    r.escrever(".env.example", "A=\n");
    r.escrever(
        "src/outro.rs",
        "fn t(){ let _ = std::env::var(\"SO_DE_TESTE\"); }\n",
    );
    r.commit("c");
    let s = rodar(&r);
    assert!(tem(&s, "hygiene.env-example-mismatch"), "{:?}", s.criticas);
}

fn nao_lido(s: &SaidaValidador, arq: &str) -> bool {
    s.nao_verificados
        .iter()
        .any(|n| n.o_que == Texto::literal(arq))
        && s.cobertura
            .fora
            .iter()
            .any(|f| f.o_que == Texto::literal(arq))
}

#[test]
fn gitignore_gigante_nao_vira_ausencia() {
    let r = RepoTeste::novo();
    r.escrever("README.md", "x");
    r.escrever(".gitignore", vec![b'a'; 5 * 1024 * 1024 + 10]);
    r.commit("c");
    let s = rodar(&r);
    assert!(
        !tem(&s, "hygiene.gitignore-without-secrets"),
        "{:?}",
        s.criticas
    );
    assert!(!tem(&s, "hygiene.incomplete-gitignore"), "{:?}", s.criticas);
    assert!(nao_lido(&s, ".gitignore"), "{:?}", s.nao_verificados);
}

#[test]
fn readme_binario_nao_e_incompleto() {
    let r = base();
    r.escrever("README.md", [0u8, 1, 2, 3]);
    r.commit("c");
    let s = rodar(&r);
    assert!(!tem(&s, "hygiene.incomplete-readme"));
    assert!(!tem(&s, "hygiene.missing-readme"));
    assert!(nao_lido(&s, "README.md"));
}

#[test]
fn security_e_gitattributes_ilegiveis_nao_geram_critica() {
    let r = base();
    r.escrever("SECURITY.md", [0u8, 1]);
    r.escrever(".gitattributes", [0u8, 1]);
    r.commit("c");
    let s = rodar(&r);
    assert!(!tem(&s, "hygiene.security-md-without-pvr"));
    assert!(!tem(&s, "hygiene.missing-gitattributes"));
    assert!(nao_lido(&s, "SECURITY.md") && nao_lido(&s, ".gitattributes"));
}

#[test]
fn itens_varridos_so_conta_o_que_foi_lido() {
    let r = RepoTeste::novo();
    r.escrever("README.md", [0u8, 1]);
    r.commit("c");
    assert_eq!(rodar(&r).cobertura.itens_varridos, 0);
}

#[test]
fn env_example_ilegivel_nao_gera_critica() {
    let r = base();
    r.escrever(
        "src/main.rs",
        "fn main(){ let _ = std::env::var(\"A\"); }\n",
    );
    r.escrever(".env.example", [0u8, 1, 2]);
    r.commit("c");
    let s = rodar(&r);
    assert!(!tem(&s, "hygiene.env-example-mismatch"), "{:?}", s.criticas);
    assert_eq!(
        s.nao_verificados
            .iter()
            .filter(|n| n.o_que == Texto::literal(".env.example"))
            .count(),
        1
    );
}

#[test]
fn env_example_gigante_nao_gera_critica() {
    let r = base();
    r.escrever(
        "src/main.rs",
        "fn main(){ let _ = std::env::var(\"A\"); }\n",
    );
    r.escrever(".env.example", vec![b'a'; 5 * 1024 * 1024 + 10]);
    r.commit("c");
    let s = rodar(&r);
    assert!(!tem(&s, "hygiene.env-example-mismatch"), "{:?}", s.criticas);
    assert!(nao_lido(&s, ".env.example"));
}

#[test]
fn readme_md_tem_preferencia_e_nao_texto_e_ignorado() {
    let r = base();
    r.escrever("README.png", [0u8, 1, 2]);
    r.escrever(
        "README.md",
        "# P\n## Instalação\n## Build\n## Testes\n## Limitações\n",
    );
    r.commit("c");
    let s = rodar(&r);
    assert!(!tem(&s, "hygiene.incomplete-readme"), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);

    let r = RepoTeste::novo();
    r.escrever("README.png", [0u8, 1, 2]);
    r.commit("c");
    assert!(tem(&rodar(&r), "hygiene.missing-readme"));
}

#[test]
fn bomba_de_aliases_no_workflow_e_nao_verificado() {
    let r = base();
    let itens = vec!["x"; 2000].join(",");
    let usos = vec!["*a0"; 1000].join(",");
    r.escrever(
        ".github/workflows/a.yml",
        format!("on: pull_request\na0: &a0 [{itens}]\njobs: [{usos}]\n"),
    );
    let s = rodar(&r);
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo == repoguard::i18n::msg::hygiene_invalid_workflow_yaml()),
        "{:?}",
        s.nao_verificados
    );
}
