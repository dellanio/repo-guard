//! Conector `actions` (Tarefa 8 do Plano 2b-1): regras próprias sobre o YAML dos workflows, zizmor 1.33.1
//! e actionlint 1.7.12. As regras próprias, os parsers e o mapeamento rodam sempre, com as fixtures de
//! `src/conectores/actions/fixtures/*.yml.fixture` (copiadas para `.github/workflows/` de uma pasta
//! temporária) e os JSON gravados na Tarefa 0. Os testes que rodam as ferramentas de verdade exigem
//! `REPOGUARD_TEST_TOOLS=1` (e as ferramentas na pasta de `REPOGUARD_TOOLS_DIR`) e, sem isso, retornam
//! cedo.
//!
//! O comentário de ignorar do zizmor nunca aparece literal: é montado em tempo de execução.

use repoguard::catalogo::{self, NivelRegra};
use repoguard::conectores::actions::actionlint::{self, AchadoActionlint, Destino};
use repoguard::conectores::actions::workflow::{self, Gatilhos, Tipo};
use repoguard::conectores::actions::zizmor::{self, AchadoZizmor};
use repoguard::conectores::actions::{
    Actions, criticas_do_zizmor, entra_na_copia, executar_ate, resultado_do_actionlint,
};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::{Idioma, Msg, t};
use repoguard::materializar::Origem;
use repoguard::modelo::{Critica, Grupo, Local, Nivel, Perfil, Visibilidade};
use repoguard::validador::{
    self, Contexto, Estado, EstadoValidador, SaidaValidador, Validador, executar_todos,
};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const INSEGURO: &str = include_str!("../src/conectores/actions/fixtures/inseguro.yml.fixture");
const REVISAO: &str = include_str!("../src/conectores/actions/fixtures/revisao.yml.fixture");
const LIMPO: &str = include_str!("../src/conectores/actions/fixtures/limpo.yml.fixture");
const QUEBRADO: &str = include_str!("../src/conectores/actions/fixtures/quebrado.yml.fixture");
const GATILHOS: &str = include_str!("../src/conectores/actions/fixtures/gatilhos.yml.fixture");

const Z_PONTO: &[u8] = include_bytes!("dados/ferramentas/zizmor/json-alvo-ponto.json");
const Z_ABSOLUTO: &[u8] = include_bytes!("dados/ferramentas/zizmor/json-alvo-absoluto.json");
const Z_SEM: &[u8] = include_bytes!("dados/ferramentas/zizmor/json-sem-achados.json");
const A_EXPRESSAO: &[u8] =
    include_bytes!("dados/ferramentas/actionlint/json-expressao-nao-confiavel.json");
const A_SINTAXE: &[u8] = include_bytes!("dados/ferramentas/actionlint/json-syntax-check.json");
const A_SEM: &[u8] = include_bytes!("dados/ferramentas/actionlint/json-sem-achados.json");

/// As fixtures e o nome com que cada uma entra em `.github/workflows/`.
const FIXTURES: [(&str, &str); 5] = [
    ("inseguro.yml", INSEGURO),
    ("revisao.yml", REVISAO),
    ("limpo.yml", LIMPO),
    ("quebrado.yml", QUEBRADO),
    ("gatilhos.yml", GATILHOS),
];

fn com_ferramentas(teste: &str) -> bool {
    let sim = std::env::var("REPOGUARD_TEST_TOOLS").as_deref() == Ok("1");
    if !sim {
        eprintln!(
            "{teste}: ignorado (defina REPOGUARD_TEST_TOOLS=1 para rodar zizmor e actionlint)"
        );
    }
    sim
}

fn escrever(dir: &Path, rel: &str, conteudo: impl AsRef<[u8]>) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, conteudo).unwrap();
}

/// Uma pasta com `arquivos` (todos rastreados).
fn pasta(arquivos: &[(&str, &str)]) -> (TempDir, Escopo) {
    let d = tempfile::tempdir().unwrap();
    for (rel, c) in arquivos {
        escrever(d.path(), rel, c);
    }
    let e = Escopo::para_teste(
        d.path().to_path_buf(),
        arquivos.iter().map(|(r, _)| r.to_string()).collect(),
        vec![],
    );
    (d, e)
}

/// As cinco fixtures em `.github/workflows/`.
fn pasta_das_fixtures() -> (TempDir, Escopo) {
    let arquivos: Vec<(String, &str)> = FIXTURES
        .iter()
        .map(|(n, c)| (format!(".github/workflows/{n}"), *c))
        .collect();
    let refs: Vec<(&str, &str)> = arquivos.iter().map(|(r, c)| (r.as_str(), *c)).collect();
    pasta(&refs)
}

fn contexto(escopo: Escopo) -> Contexto {
    Contexto {
        escopo,
        stacks: vec![],
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

fn wf(nome: &str) -> String {
    format!(".github/workflows/{nome}")
}

/// `(regra, linha)` das críticas, em ordem.
fn regras_e_linhas(c: &[Critica]) -> Vec<(String, u32)> {
    let mut v: Vec<(String, u32)> = c
        .iter()
        .map(|c| (c.regra.clone(), c.local.linha.unwrap_or(0)))
        .collect();
    v.sort();
    v
}

fn par(regra: &str, linha: u32) -> (String, u32) {
    (regra.to_string(), linha)
}

fn prazo_folgado() -> Instant {
    Instant::now() + Duration::from_secs(90)
}

// ---------------------------------------------------------------------------------------------------
// Declaração (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn identidade_e_catalogo() {
    let e = validador::esperado("actions").unwrap();
    assert_eq!(e.estado, Estado::Ativo);
    assert_eq!(e.ferramentas, &["zizmor", "actionlint"]);
    assert_eq!(Actions.id(), "actions");
    assert_eq!(Actions.ferramenta(), "zizmor, actionlint");
    assert_eq!(Actions.versao().as_deref(), Some("1.33.1, 1.7.12"));
    let r = catalogo::buscar("actions.zizmor.cache-poisoning").expect("família actions.zizmor.*");
    assert_eq!(r.id, "actions.zizmor.*");
    assert_eq!(r.dono, "actions");
    assert_eq!(r.nivel, NivelRegra::DaOrigem);
    assert_eq!(r.fontes, &["https://docs.zizmor.sh/audits/"]);
    // As regras com id exato continuam com nível fixo e não caem na família.
    let s = catalogo::buscar("actions.script-injection").unwrap();
    assert_eq!(s.nivel, NivelRegra::Fixo(Nivel::Alto));
    assert!(
        repoguard::conectores::todos()
            .iter()
            .any(|v| v.id() == "actions"),
        "Actions precisa estar em conectores::todos()"
    );
}

#[test]
fn tipos_de_arquivo() {
    for (rel, tipo) in [
        (".github/workflows/ci.yml", Some(Tipo::Workflow)),
        (".github/workflows/CI.YAML", Some(Tipo::Workflow)),
        (".github/workflows/sub/ci.yml", None),
        (".github/workflows/ci.yml.fixture", None),
        ("src/conectores/actions/fixtures/limpo.yml.fixture", None),
        ("action.yml", Some(Tipo::Acao)),
        ("acoes/x/action.yaml", Some(Tipo::Acao)),
        ("acoes/x/Action.yml", None),
        (".github/dependabot.yml", None),
        ("ci.yml", None),
    ] {
        assert_eq!(workflow::tipo(rel), tipo, "{rel}");
    }
    for rel in [
        ".github/workflows/ci.yml",
        ".github/dependabot.yml",
        ".github/zizmor.yml",
        "a/action.yml",
    ] {
        assert!(entra_na_copia(rel), "{rel}");
    }
    for rel in ["src/a.yml", "README.md", "github/workflows/ci.yml"] {
        assert!(!entra_na_copia(rel), "{rel}");
    }
}

// ---------------------------------------------------------------------------------------------------
// Regras próprias (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn regras_proprias_no_workflow_inseguro() {
    let (c, conferir) = workflow::regras_proprias(&wf("inseguro.yml"), INSEGURO);
    assert_eq!(
        regras_e_linhas(&c),
        {
            let mut v = vec![
                par("actions.missing-top-level-permissions", 1),
                par("actions.self-hosted-runner", 6),
                par("actions.broad-permissions", 7),
                par("actions.unpinned-action", 9),
                par("actions.checkout-persists-credentials", 9),
                par("actions.unpinned-action", 15),
                par("actions.unpinned-action", 22),
                par("actions.self-hosted-runner", 24),
                par("actions.unpinned-action", 26),
                par("actions.checkout-persists-credentials", 26),
            ];
            v.sort();
            v
        },
        "linha 10 (fixada, persist-credentials \"false\"), 13 (./), 14 (docker com sha256), 16 \
         (dono/repo/caminho@sha) e o `uses:` dentro do bloco `run: |` não contam"
    );
    assert!(conferir.is_empty(), "{conferir:?}");
    for crit in &c {
        assert_eq!(crit.ferramenta, "repo-guard");
        assert_eq!(crit.nivel_origem, None);
        assert_eq!(
            crit.local.arquivo.as_deref(),
            Some(".github/workflows/inseguro.yml")
        );
    }
    let ev: Vec<String> = c
        .iter()
        .filter(|c| c.regra == "actions.unpinned-action")
        .map(|c| c.evidencia.em(Idioma::En))
        .collect();
    assert!(ev.contains(&"docker://alpine:3".to_string()), "{ev:?}");
    assert!(
        ev.contains(&"dono/repo/.github/workflows/x.yml@main".to_string()),
        "{ev:?}"
    );
    let sem_permissoes = c
        .iter()
        .find(|c| c.regra == "actions.missing-top-level-permissions")
        .unwrap();
    assert_eq!(
        sem_permissoes.evidencia.codigo(),
        Some("actions.no_top_level_permissions")
    );
}

#[test]
fn expressao_grupo_e_rotulo_desconhecido_vao_para_conferir() {
    let (c, conferir) = workflow::regras_proprias(&wf("revisao.yml"), REVISAO);
    assert_eq!(
        regras_e_linhas(&c),
        vec![par("actions.self-hosted-runner", 23)],
        "só `labels: [self-hosted, ...]` é crítica; `ubuntu-24.04-arm` é hospedado"
    );
    let mut itens: Vec<(&'static str, u32, String)> = conferir
        .iter()
        .map(|i| {
            assert_eq!(i.validador, "actions");
            assert_eq!(i.arquivo.as_deref(), Some(".github/workflows/revisao.yml"));
            (i.motivo.chave(), i.linha.unwrap(), i.o_que.em(Idioma::En))
        })
        .collect();
    itens.sort();
    assert_eq!(
        itens,
        vec![
            (
                "actions.runner_group",
                10,
                "`runs-on` of job `grupo`: group: x".to_string()
            ),
            (
                "actions.unknown_runner_label",
                15,
                "`runs-on` of job `rotulo`: gpu-box".to_string()
            ),
            (
                "actions.value_is_expression",
                6,
                "`runs-on` of job `matriz`: ${{ matrix.os }}".to_string()
            ),
            (
                "actions.value_is_expression",
                8,
                "`uses: ${{ matrix.acao }}`".to_string()
            ),
        ]
    );
}

#[test]
fn workflow_limpo_nao_tem_critica_nem_conferir() {
    let a = workflow::analisar(&wf("limpo.yml"), LIMPO);
    assert!(a.criticas.is_empty(), "{:?}", a.criticas);
    assert!(a.conferir.is_empty(), "{:?}", a.conferir);
    assert!(!a.ilegivel);
    assert_eq!(
        a.gatilhos.eventos,
        BTreeSet::from(["push".to_string(), "pull_request".to_string()])
    );
}

#[test]
fn yaml_ilegivel_vai_para_conferir_e_marca_o_arquivo() {
    let a = workflow::analisar(&wf("quebrado.yml"), QUEBRADO);
    assert!(a.ilegivel);
    assert!(a.criticas.is_empty());
    assert_eq!(a.conferir.len(), 1);
    assert_eq!(a.conferir[0].motivo.chave(), "actions.invalid_yaml");
    assert_eq!(
        a.conferir[0].arquivo.as_deref(),
        Some(".github/workflows/quebrado.yml")
    );
    // Um documento que não é mapa também não é workflow.
    for texto in ["", "- a\n- b\n", "só texto\n"] {
        let a = workflow::analisar(&wf("x.yml"), texto);
        assert!(a.ilegivel, "{texto:?}");
    }
}

#[test]
fn gatilhos_do_workflow() {
    let a = workflow::analisar(&wf("gatilhos.yml"), GATILHOS);
    assert!(a.gatilhos.tem("workflow_run"));
    assert!(!a.gatilhos.tem("pull_request_target"));
    assert!(a.criticas.is_empty(), "{:?}", a.criticas);
    for (texto, esperados) in [
        (
            "on: pull_request_target\njobs: {}\n",
            vec!["pull_request_target"],
        ),
        (
            "on: [push, workflow_run]\njobs: {}\n",
            vec!["push", "workflow_run"],
        ),
        (
            "\"on\":\n  pull_request_target:\n    types: [opened]\n  push:\njobs: {}\n",
            vec!["pull_request_target", "push"],
        ),
    ] {
        let g = workflow::analisar(&wf("x.yml"), texto).gatilhos;
        let esperados: BTreeSet<String> = esperados.into_iter().map(String::from).collect();
        assert_eq!(g.eventos, esperados, "{texto}");
    }
}

#[test]
fn action_composta_confere_uses_e_checkout_sem_regras_de_workflow() {
    let texto = "name: x\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n    - uses: ./interna\n    - run: echo\n      shell: bash\n";
    let (c, conferir) = workflow::regras_proprias("acoes/x/action.yml", texto);
    assert_eq!(
        regras_e_linhas(&c),
        vec![
            par("actions.checkout-persists-credentials", 5),
            par("actions.unpinned-action", 5),
        ]
    );
    assert!(conferir.is_empty());
}

#[test]
fn referencias_fixadas() {
    for u in [
        "./x",
        "./.github/workflows/r.yml",
        "dono/repo@0123456789abcdef0123456789abcdef01234567",
        "dono/repo/a/b@0123456789ABCDEF0123456789abcdef01234567",
        "docker://ghcr.io/x/y@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ] {
        assert!(workflow::fixado(u), "{u}");
    }
    for u in [
        "dono/repo@v4",
        "dono/repo@main",
        "dono/repo@0123456789abcdef0123456789abcdef0123456",
        "dono/repo@0123456789abcdef0123456789abcdef012345678",
        "dono/repo@g123456789abcdef0123456789abcdef01234567",
        "repo@0123456789abcdef0123456789abcdef01234567",
        "/repo@0123456789abcdef0123456789abcdef01234567",
        "docker://alpine:3",
        "docker://alpine@sha256:abc",
        "../x",
        "",
    ] {
        assert!(!workflow::fixado(u), "{u}");
    }
}

#[test]
fn rotulos_hospedados() {
    for r in [
        "ubuntu-latest",
        "ubuntu-24.04",
        "ubuntu-24.04-arm",
        "windows-2022",
        "macos-14",
        "macos-latest-xlarge",
    ] {
        assert!(workflow::hospedado(r), "{r}");
    }
    for r in [
        "ubuntu",
        "ubuntu-",
        "gpu-box",
        "Ubuntu-latest",
        "linux",
        "self-hosted",
        "windows_2022",
    ] {
        assert!(!workflow::hospedado(r), "{r}");
    }
}

#[test]
fn persist_credentials_falso_por_texto_ou_booleano() {
    let base = |v: &str| {
        format!(
            "on: push\npermissions: {{}}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n        with:\n          persist-credentials: {v}\n"
        )
    };
    for v in ["false", "\"false\"", "'FALSE'"] {
        let (c, _) = workflow::regras_proprias(&wf("x.yml"), &base(v));
        assert!(c.is_empty(), "{v}: {c:?}");
    }
    for v in ["true", "\"true\"", "${{ inputs.p }}", "0"] {
        let (c, _) = workflow::regras_proprias(&wf("x.yml"), &base(v));
        assert_eq!(
            regras_e_linhas(&c),
            vec![par("actions.checkout-persists-credentials", 7)],
            "{v}"
        );
    }
}

#[test]
fn linhas_das_chaves_pulam_blocos_e_comentarios() {
    let texto = "a: 1\n# uses: comentario\nrun: |\n  uses: dentro\n  b: 2\nuses: x\n- uses: y\n  'uses': z\nlista:\n  - >-\n    uses: dobrado\n  - uses: w\n";
    let t = workflow::linhas_das_chaves(texto);
    assert_eq!(t.get("uses"), Some(&vec![6, 7, 8, 12]));
    assert_eq!(t.get("b"), None);
    assert_eq!(t.get("run"), Some(&vec![3]));
}

#[test]
fn write_all_em_qualquer_nivel() {
    let texto = "on: push\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    permissions: write-all\n    steps: []\n";
    let (c, _) = workflow::regras_proprias(&wf("x.yml"), texto);
    assert_eq!(
        regras_e_linhas(&c),
        vec![
            par("actions.broad-permissions", 2),
            par("actions.broad-permissions", 6)
        ]
    );
}

/// Com âncora e alias, o parser expande o alias e a chave aparece mais vezes no mapa que no texto: os
/// valores dessa chave ficam sem linha, em vez de ganhar a linha de outra ocorrência.
#[test]
fn alias_nao_desloca_a_linha() {
    let texto = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps: &passos\n      - uses: actions/checkout@v4\n  b:\n    runs-on: ubuntu-latest\n    steps: *passos\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/setup-node@v4\n";
    let (c, _) = workflow::regras_proprias(&wf("x.yml"), texto);
    let unpinned: Vec<Option<u32>> = c
        .iter()
        .filter(|c| c.regra == "actions.unpinned-action")
        .map(|c| c.local.linha)
        .collect();
    assert_eq!(unpinned.len(), 3, "{c:?}");
    assert!(
        unpinned.iter().all(Option::is_none),
        "sem a guarda, o alias do job `b` levaria a linha 14 do `setup-node`: {unpinned:?}"
    );
    // A chave sem alias (`runs-on`, três no mapa e três no texto) continua com linha.
    let sem_alias = texto.replace("steps: *passos", "steps: []");
    let (c, _) = workflow::regras_proprias(&wf("x.yml"), &sem_alias);
    let linhas: Vec<Option<u32>> = c
        .iter()
        .filter(|c| c.regra == "actions.unpinned-action")
        .map(|c| c.local.linha)
        .collect();
    assert_eq!(linhas, vec![Some(7), Some(14)]);
}

// ---------------------------------------------------------------------------------------------------
// zizmor: parser e mapeamento (sempre)
// ---------------------------------------------------------------------------------------------------

fn erro_zizmor(codigo: Option<i32>, bytes: &[u8]) -> &'static str {
    match zizmor::interpretar(codigo, bytes) {
        Ok(r) => panic!("devia rejeitar: {r:?}"),
        Err(m) => m.chave(),
    }
}

#[test]
fn interpreta_zizmor_real() {
    let r = zizmor::interpretar(Some(14), Z_PONTO).unwrap();
    let resumo: Vec<(&str, Nivel, &str, u32, Option<&str>)> = r
        .iter()
        .map(|a| {
            (
                a.ident.as_str(),
                a.nivel,
                a.caminho.as_str(),
                a.linha,
                a.gatilho.as_deref(),
            )
        })
        .collect();
    let inj = ".\\.github\\workflows\\inj.yml";
    let wr = ".\\.github\\workflows\\wr.yml";
    assert_eq!(
        resumo,
        vec![
            ("artipacked", Nivel::Medio, inj, 8, None),
            ("excessive-permissions", Nivel::Medio, inj, 5, None),
            (
                "dangerous-triggers",
                Nivel::Alto,
                inj,
                3,
                Some("pull_request_target")
            ),
            ("template-injection", Nivel::Alto, inj, 9, None),
            ("unpinned-uses", Nivel::Alto, inj, 8, None),
            (
                "dangerous-triggers",
                Nivel::Alto,
                wr,
                3,
                Some("workflow_run")
            ),
        ]
    );
    assert_eq!(
        r[1].anotacao,
        zizmor::PERMISSOES_PADRAO,
        "o `excessive-permissions` gravado é o de permissões padrão"
    );
    assert_eq!(
        r[3].descricao, "code injection via template expansion",
        "a evidência é a `desc` da auditoria, nunca o trecho do workflow"
    );
    let abs = zizmor::interpretar(Some(14), Z_ABSOLUTO).unwrap();
    assert_eq!(abs.len(), 6);
    assert_eq!(abs[3].caminho, "<PASTA>\\.github\\workflows\\inj.yml");
    assert!(zizmor::interpretar(Some(0), Z_SEM).unwrap().is_empty());
}

/// Com `--no-ignores`, o zizmor mostra o achado suprimido por comentário no workflow com
/// `"ignored": true`. Ele conta como achado.
#[test]
fn achado_ignorado_conta() {
    let texto = String::from_utf8(Z_PONTO.to_vec()).unwrap();
    assert!(texto.contains("\"ignored\": false"));
    let ignorados = texto.replace("\"ignored\": false", "\"ignored\": true");
    let r = zizmor::interpretar(Some(14), ignorados.as_bytes()).unwrap();
    assert_eq!(r.len(), 6);
    assert!(r.iter().any(|a| a.ident == "template-injection"));
    // E vira crítica como qualquer outro.
    let (_d, copia, origens) =
        copia_com(&[".github/workflows/inj.yml", ".github/workflows/wr.yml"]);
    let tab = tabela(&origens);
    let c = criticas_do_zizmor(&r, copia.as_path(), &tab, &HashMap::new()).unwrap();
    assert!(
        c.iter()
            .any(|c| c.regra == "actions.script-injection" && c.local.linha == Some(9)),
        "{c:?}"
    );
}

#[test]
fn codigos_do_zizmor() {
    for c in [11, 12, 13, 14] {
        assert_eq!(
            zizmor::interpretar(Some(c), Z_PONTO).unwrap().len(),
            6,
            "{c}"
        );
    }
    // 0 com achados acontece quando todos estão suprimidos; vale.
    assert_eq!(zizmor::interpretar(Some(0), Z_PONTO).unwrap().len(), 6);
    assert_eq!(erro_zizmor(Some(1), Z_PONTO), "engine.exit_code_unexpected");
    assert_eq!(
        erro_zizmor(Some(3), b""),
        "engine.exit_code_unexpected",
        "3 (sem entradas) com workflows na cópia é falha"
    );
    assert_eq!(erro_zizmor(Some(2), Z_SEM), "engine.exit_code_unexpected");
    assert_eq!(erro_zizmor(None, Z_PONTO), "engine.no_exit_code");
    assert_eq!(erro_zizmor(Some(14), Z_SEM), "actions.exit_code_mismatch");
    assert_eq!(erro_zizmor(Some(0), b""), "engine.output_invalid");
    assert_eq!(erro_zizmor(Some(0), b"  \n"), "engine.output_invalid");
    assert_eq!(erro_zizmor(Some(14), b"lixo {"), "engine.output_invalid");
    assert_eq!(erro_zizmor(Some(0), b"{}"), "engine.output_invalid");
    let texto = String::from_utf8(Z_PONTO.to_vec()).unwrap();
    let estranha = texto.replacen("\"severity\": \"Medium\"", "\"severity\": \"Unknown\"", 1);
    assert_eq!(
        erro_zizmor(Some(14), estranha.as_bytes()),
        "actions.zizmor_unexpected_severity"
    );
    let sem_primario = texto.replace("\"kind\": \"Primary\"", "\"kind\": \"Related\"");
    assert_eq!(
        erro_zizmor(Some(14), sem_primario.as_bytes()),
        "engine.output_invalid"
    );
    let remoto = texto.replace("\"Local\": {", "\"Remote\": {");
    assert_eq!(
        erro_zizmor(Some(14), remoto.as_bytes()),
        "engine.output_invalid"
    );
}

fn achado_z(ident: &str, severidade: Nivel, gatilho: Option<&str>) -> AchadoZizmor {
    AchadoZizmor {
        ident: ident.into(),
        nivel: severidade,
        caminho: ".github/workflows/a.yml".into(),
        linha: 4,
        gatilho: gatilho.map(String::from),
        anotacao: String::new(),
        descricao: format!("desc de {ident}"),
    }
}

fn gatilhos(eventos: &[&str]) -> Gatilhos {
    Gatilhos {
        eventos: eventos.iter().map(|e| e.to_string()).collect(),
    }
}

#[test]
fn mapeamento_do_zizmor() {
    let nenhum = Gatilhos::default();
    let m = |ident: &str, g: &Gatilhos, gat: Option<&str>| {
        zizmor::mapear(&achado_z(ident, Nivel::Alto, gat), g)
    };
    assert_eq!(
        m("template-injection", &nenhum, None).as_deref(),
        Some("actions.script-injection")
    );
    assert_eq!(
        m("excessive-permissions", &nenhum, None).as_deref(),
        Some("actions.broad-permissions")
    );
    // `excessive-permissions` por falta de bloco `permissions:` é da `actions.missing-top-level-permissions`
    // (Ruling 19); o de permissões amplas explícitas continua `actions.broad-permissions`.
    let com_anotacao = |anotacao: &str| {
        let mut a = achado_z("excessive-permissions", Nivel::Medio, None);
        a.anotacao = anotacao.into();
        zizmor::mapear(&a, &nenhum)
    };
    assert_eq!(
        zizmor::PERMISSOES_PADRAO,
        "default permissions used due to no permissions: block"
    );
    assert_eq!(com_anotacao(zizmor::PERMISSOES_PADRAO), None);
    assert_eq!(
        com_anotacao("uses write-all permissions").as_deref(),
        Some("actions.broad-permissions")
    );
    for descartado in ["unpinned-uses", "artipacked", "self-hosted-runner"] {
        assert_eq!(m(descartado, &nenhum, None), None, "{descartado}");
    }
    // `dangerous-triggers`: pelo gatilho que o repo-guard leu do workflow...
    let prt = gatilhos(&["pull_request_target", "push"]);
    let wr = gatilhos(&["workflow_run"]);
    let os_dois = gatilhos(&["pull_request_target", "workflow_run"]);
    assert_eq!(
        m("dangerous-triggers", &prt, None).as_deref(),
        Some("actions.unsafe-pull-request-target")
    );
    assert_eq!(
        m("dangerous-triggers", &wr, None).as_deref(),
        Some("actions.unsafe-workflow-run")
    );
    // ... mesmo que a anotação diga outra coisa ...
    assert_eq!(
        m("dangerous-triggers", &wr, Some("pull_request_target")).as_deref(),
        Some("actions.unsafe-workflow-run")
    );
    // ... e, com os dois gatilhos (ou nenhum lido), pela anotação.
    assert_eq!(
        m("dangerous-triggers", &os_dois, Some("workflow_run")).as_deref(),
        Some("actions.unsafe-workflow-run")
    );
    assert_eq!(
        m("dangerous-triggers", &nenhum, Some("pull_request_target")).as_deref(),
        Some("actions.unsafe-pull-request-target")
    );
    assert_eq!(
        m("dangerous-triggers", &os_dois, None).as_deref(),
        Some("actions.zizmor.dangerous-triggers"),
        "sem como decidir, o achado sai na família, nunca some"
    );
    for (ident, regra) in [
        ("cache-poisoning", "actions.zizmor.cache-poisoning"),
        ("dependabot-cooldown", "actions.zizmor.dependabot-cooldown"),
        ("github-env", "actions.zizmor.github-env"),
    ] {
        assert_eq!(m(ident, &nenhum, None).as_deref(), Some(regra));
        assert!(
            catalogo::buscar(regra).is_some_and(|r| r.id == "actions.zizmor.*"),
            "{regra}"
        );
    }
}

/// Uma cópia de mentira com `arquivos` (vazios) e as origens deles.
fn copia_com(arquivos: &[&str]) -> (TempDir, std::path::PathBuf, Vec<Origem>) {
    let d = tempfile::tempdir().unwrap();
    let copia = d.path().join("copia");
    let mut origens = Vec::new();
    for rel in arquivos {
        escrever(&copia, rel, "x\n");
        origens.push(Origem {
            relativo_na_pasta: rel.to_string(),
            local: Local {
                grupo: Grupo::Rastreado,
                arquivo: Some(rel.to_string()),
                linha: None,
                commit: None,
            },
            parte: None,
        });
    }
    (d, copia, origens)
}

fn tabela(origens: &[Origem]) -> HashMap<&str, &Origem> {
    origens
        .iter()
        .map(|o| (o.relativo_na_pasta.as_str(), o))
        .collect()
}

/// O nível de `actions.zizmor.*` é o do zizmor, convertido; nas regras com id próprio o catálogo manda.
#[test]
fn criticas_do_zizmor_com_nivel_convertido() {
    let (_d, copia, origens) = copia_com(&[".github/workflows/a.yml"]);
    let tab = tabela(&origens);
    let achados = vec![
        achado_z("cache-poisoning", Nivel::Baixo, None),
        achado_z("template-injection", Nivel::Alto, None),
        achado_z("unpinned-uses", Nivel::Alto, None),
    ];
    let c = criticas_do_zizmor(&achados, &copia, &tab, &HashMap::new()).unwrap();
    type Resumo<'a> = (&'a str, Option<Nivel>, Option<u32>, &'a str, String);
    let resumo: Vec<Resumo> = c
        .iter()
        .map(|c| {
            (
                c.regra.as_str(),
                c.nivel_origem,
                c.local.linha,
                c.ferramenta.as_str(),
                c.evidencia.em(Idioma::En),
            )
        })
        .collect();
    assert_eq!(
        resumo,
        vec![
            (
                "actions.zizmor.cache-poisoning",
                Some(Nivel::Baixo),
                Some(4),
                "zizmor",
                "desc de cache-poisoning".to_string()
            ),
            (
                "actions.script-injection",
                Some(Nivel::Alto),
                Some(4),
                "zizmor",
                "desc de template-injection".to_string()
            ),
        ]
    );
    for (sev, nivel) in [
        ("High", Nivel::Alto),
        ("Medium", Nivel::Medio),
        ("Low", Nivel::Baixo),
        ("Informational", Nivel::Baixo),
    ] {
        let texto = String::from_utf8(Z_PONTO.to_vec())
            .unwrap()
            .replace(
                "\"severity\": \"Medium\"",
                &format!("\"severity\": \"{sev}\""),
            )
            .replace(
                "\"severity\": \"High\"",
                &format!("\"severity\": \"{sev}\""),
            );
        let r = zizmor::interpretar(Some(14), texto.as_bytes()).unwrap();
        assert!(r.iter().all(|a| a.nivel == nivel), "{sev}");
    }
}

/// Caminhos do zizmor com alvo absoluto (separadores misturados) e com `.\` voltam ao arquivo original; os
/// gatilhos lidos pelo repo-guard decidem `dangerous-triggers`.
#[test]
fn zizmor_real_mapeado_para_os_arquivos() {
    let (_d, copia, origens) =
        copia_com(&[".github/workflows/inj.yml", ".github/workflows/wr.yml"]);
    let tab = tabela(&origens);
    let mut g = HashMap::new();
    g.insert(wf("inj.yml"), gatilhos(&["pull_request_target"]));
    g.insert(wf("wr.yml"), gatilhos(&["workflow_run"]));
    let pasta_com_barras = copia.to_string_lossy().replace('\\', "/");
    let absoluto = String::from_utf8(Z_ABSOLUTO.to_vec())
        .unwrap()
        .replace("<PASTA>", &pasta_com_barras.replace('\\', "\\\\"));
    // `.\…` é relativo: resolve contra a cópia.
    for bytes in [absoluto.as_bytes(), Z_PONTO] {
        let r = zizmor::interpretar(Some(14), bytes).unwrap();
        let c = criticas_do_zizmor(&r, &copia, &tab, &g).unwrap();
        let mut resumo: Vec<(String, String, u32)> = c
            .iter()
            .map(|c| {
                (
                    c.regra.clone(),
                    c.local.arquivo.clone().unwrap(),
                    c.local.linha.unwrap(),
                )
            })
            .collect();
        resumo.sort();
        assert_eq!(
            resumo,
            vec![
                ("actions.script-injection".into(), wf("inj.yml"), 9),
                (
                    "actions.unsafe-pull-request-target".into(),
                    wf("inj.yml"),
                    3
                ),
                ("actions.unsafe-workflow-run".into(), wf("wr.yml"), 3),
            ],
            "artipacked e unpinned-uses são das regras próprias; o `excessive-permissions` de \
             permissões padrão (inj.yml:5) é da `actions.missing-top-level-permissions`"
        );
    }
    // Caminho que não volta à cópia: a parte do zizmor não vale.
    let mut fora = zizmor::interpretar(Some(14), Z_PONTO).unwrap();
    fora[0].caminho = "../outro/x.yml".into();
    let e = criticas_do_zizmor(&fora, &copia, &tab, &g).unwrap_err();
    assert_eq!(e.chave(), "engine.path_outside_copy");
}

// ---------------------------------------------------------------------------------------------------
// actionlint: parser e mapeamento (sempre)
// ---------------------------------------------------------------------------------------------------

fn erro_actionlint(codigo: Option<i32>, bytes: &[u8]) -> &'static str {
    match actionlint::interpretar(codigo, bytes) {
        Ok(r) => panic!("devia rejeitar: {r:?}"),
        Err(m) => m.chave(),
    }
}

#[test]
fn interpreta_actionlint_real() {
    let r = actionlint::interpretar(Some(1), A_EXPRESSAO).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].tipo, "expression");
    assert_eq!(r[0].caminho, ".github/workflows/inj.yml");
    assert_eq!(r[0].linha, Some(9));
    assert!(r[0].mensagem.contains("is potentially untrusted"));
    assert_eq!(
        actionlint::mapear(&r[0]),
        Destino::Regra("actions.script-injection")
    );
    let s = actionlint::interpretar(Some(1), A_SINTAXE).unwrap();
    assert_eq!(s[0].tipo, "syntax-check");
    assert_eq!(s[0].linha, Some(6));
    assert_eq!(actionlint::mapear(&s[0]), Destino::ConferirAMao);
    assert!(actionlint::interpretar(Some(0), A_SEM).unwrap().is_empty());
    let lint = AchadoActionlint {
        tipo: "runner-label".into(),
        mensagem: "label \"x\" is unknown".into(),
        caminho: "a".into(),
        linha: Some(1),
    };
    assert_eq!(actionlint::mapear(&lint), Destino::Descartado);
    let outra_expressao = AchadoActionlint {
        tipo: "expression".into(),
        mensagem: "property \"x\" is not defined".into(),
        ..lint
    };
    assert_eq!(actionlint::mapear(&outra_expressao), Destino::Descartado);
}

#[test]
fn codigos_do_actionlint() {
    assert_eq!(
        erro_actionlint(Some(2), A_SEM),
        "engine.exit_code_unexpected"
    );
    assert_eq!(
        erro_actionlint(Some(3), A_EXPRESSAO),
        "engine.exit_code_unexpected"
    );
    assert_eq!(erro_actionlint(None, A_SEM), "engine.no_exit_code");
    assert_eq!(
        erro_actionlint(Some(1), A_SEM),
        "actions.exit_code_mismatch"
    );
    assert_eq!(
        erro_actionlint(Some(0), A_EXPRESSAO),
        "actions.exit_code_mismatch"
    );
    assert_eq!(erro_actionlint(Some(0), b""), "engine.output_invalid");
    assert_eq!(erro_actionlint(Some(1), b"lixo"), "engine.output_invalid");
    assert_eq!(erro_actionlint(Some(1), b"{}"), "engine.output_invalid");
}

#[test]
fn actionlint_mapeado_para_os_arquivos() {
    let (_d, copia, origens) =
        copia_com(&[".github/workflows/inj.yml", ".github/workflows/bad.yml"]);
    let tab = tabela(&origens);
    let mut achados = actionlint::interpretar(Some(1), A_EXPRESSAO).unwrap();
    achados.extend(actionlint::interpretar(Some(1), A_SINTAXE).unwrap());
    // Com o argumento absoluto, o actionlint escreve o caminho relativo com `\`.
    achados[0].caminho = ".github\\workflows\\inj.yml".into();
    let (c, conferir) = resultado_do_actionlint(&achados, &copia, &tab).unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].regra, "actions.script-injection");
    assert_eq!(
        c[0].local.arquivo.as_deref(),
        Some(".github/workflows/inj.yml")
    );
    assert_eq!(c[0].local.linha, Some(9));
    assert_eq!(c[0].ferramenta, "actionlint");
    assert_eq!(conferir.len(), 1);
    assert_eq!(conferir[0].motivo.chave(), "actions.syntax_check");
    assert_eq!(
        conferir[0].arquivo.as_deref(),
        Some(".github/workflows/bad.yml")
    );
    assert_eq!(conferir[0].linha, Some(6));
    assert!(
        t(Idioma::En, &conferir[0].motivo).contains("did not find expected '-' indicator"),
        "{}",
        t(Idioma::En, &conferir[0].motivo)
    );
    achados[0].caminho = "/fora/x.yml".into();
    let e = resultado_do_actionlint(&achados, &copia, &tab).unwrap_err();
    assert_eq!(e.chave(), "engine.path_outside_copy");
}

fn achado_expressao(linha: u32, propriedade: &str) -> AchadoActionlint {
    AchadoActionlint {
        tipo: "expression".into(),
        mensagem: format!(
            "\"{propriedade}\" is potentially untrusted. avoid using it directly in inline scripts"
        ),
        caminho: ".github/workflows/inj.yml".into(),
        linha: Some(linha),
    }
}

/// O texto de `deduplicacao_com_as_ferramentas`: injeção em `run:` de uma linha (7), em bloco `|` (8,
/// expressão na 10), em bloco dobrado `>-` (11, expressão na 13), num bloco que só cita a propriedade
/// fora de expressão (15) e de novo em uma linha, logo depois desse bloco (17).
const QUATRO_RUNS: &str = "on: issues\npermissions: {}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n      - run: |\n          echo oi\n          echo \"${{ github.event.issue.body }}\"\n      - run: >-\n          echo\n          \"${{ github.event.comment.body }}\"\n      - name: x\n        run: |\n          echo github.event.pull_request.title\n      - run: echo \"${{ github.event.pull_request.title }}\"\n";

/// A injeção do actionlint num bloco `run:` vai para a linha da expressão (a que o zizmor aponta); sem
/// achar a expressão com a propriedade dentro do bloco, fica a linha do actionlint.
#[test]
fn linha_da_expressao_no_bloco() {
    let l = |linha: u32, prop: &str| {
        actionlint::linha_da_expressao(QUATRO_RUNS, linha, &achado_expressao(linha, prop).mensagem)
    };
    assert_eq!(l(7, "github.event.issue.title"), 7, "uma linha: a mesma");
    assert_eq!(l(8, "github.event.issue.body"), 10, "bloco `|`");
    assert_eq!(l(11, "github.event.comment.body"), 13, "bloco `>-`");
    // Só a propriedade, sem `${{`, no bloco; e a expressão da linha 17 está fora do bloco.
    assert_eq!(l(15, "github.event.pull_request.title"), 15);
    // Propriedade que o bloco não tem, mensagem sem aspas, linha fora do arquivo.
    assert_eq!(l(8, "github.head_ref"), 8);
    assert_eq!(
        actionlint::linha_da_expressao(QUATRO_RUNS, 8, "sem aspas is potentially untrusted"),
        8
    );
    assert_eq!(l(99, "github.event.issue.body"), 99);
    // Com `\r\n`, o mesmo.
    let crlf = QUATRO_RUNS.replace('\n', "\r\n");
    assert_eq!(
        actionlint::linha_da_expressao(
            &crlf,
            11,
            &achado_expressao(11, "github.event.comment.body").mensagem
        ),
        13
    );
}

/// `resultado_do_actionlint` lê o workflow materializado na cópia para achar a linha da expressão.
#[test]
fn actionlint_no_bloco_usa_a_linha_da_expressao() {
    let (_d, copia, origens) = copia_com(&[".github/workflows/inj.yml"]);
    escrever(&copia, ".github/workflows/inj.yml", QUATRO_RUNS);
    let tab = tabela(&origens);
    let achados = vec![
        achado_expressao(7, "github.event.issue.title"),
        achado_expressao(8, "github.event.issue.body"),
        achado_expressao(11, "github.event.comment.body"),
    ];
    let (c, _) = resultado_do_actionlint(&achados, &copia, &tab).unwrap();
    let linhas: Vec<Option<u32>> = c.iter().map(|c| c.local.linha).collect();
    assert_eq!(linhas, vec![Some(7), Some(10), Some(13)]);
}

// ---------------------------------------------------------------------------------------------------
// Deduplicação: zizmor e actionlint na mesma linha viram uma crítica (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn zizmor_e_actionlint_na_mesma_linha_viram_uma_critica() {
    let (_d, copia, origens) =
        copia_com(&[".github/workflows/inj.yml", ".github/workflows/wr.yml"]);
    let tab = tabela(&origens);
    let z = zizmor::interpretar(Some(14), Z_PONTO).unwrap();
    let mut criticas = criticas_do_zizmor(&z, &copia, &tab, &HashMap::new()).unwrap();
    let a = actionlint::interpretar(Some(1), A_EXPRESSAO).unwrap();
    criticas.extend(resultado_do_actionlint(&a, &copia, &tab).unwrap().0);

    struct Fixo(std::sync::Mutex<Vec<Critica>>);
    impl Validador for Fixo {
        fn id(&self) -> &'static str {
            "actions"
        }
        fn aplica(&self, _: &Contexto) -> bool {
            true
        }
        fn executar(&self, _: &Contexto) -> Result<SaidaValidador, Msg> {
            let mut s = SaidaValidador {
                criticas: std::mem::take(&mut *self.0.lock().unwrap()),
                ..Default::default()
            };
            s.cobertura.itens_varridos = 1;
            Ok(s)
        }
    }
    let d = tempfile::tempdir().unwrap();
    let ctx = Arc::new(contexto(Escopo::para_teste(
        d.path().to_path_buf(),
        vec![],
        vec![],
    )));
    let r = executar_todos(
        vec![Box::new(Fixo(std::sync::Mutex::new(criticas)))],
        ctx,
        Duration::from_secs(30),
    );
    let a = r.iter().find(|x| x.id == "actions").unwrap();
    let injecoes: Vec<&Critica> = a
        .criticas
        .iter()
        .filter(|c| c.regra == "actions.script-injection")
        .collect();
    assert_eq!(injecoes.len(), 1, "{injecoes:?}");
    assert_eq!(injecoes[0].local.linha, Some(9));
}

// ---------------------------------------------------------------------------------------------------
// Validador sem ferramenta, com ferramenta que falha e sem tempo (sempre)
// ---------------------------------------------------------------------------------------------------

fn chaves_nv(s: &SaidaValidador) -> Vec<(&'static str, String)> {
    let mut v: Vec<(&'static str, String)> = s
        .nao_verificados
        .iter()
        .map(|n| {
            assert_eq!(n.validador, "actions");
            (n.motivo.chave(), n.o_que.em(Idioma::En))
        })
        .collect();
    v.sort();
    v
}

/// Contagem de críticas por arquivo.
fn por_arquivo(s: &SaidaValidador) -> Vec<(String, usize)> {
    let mut m: HashMap<String, usize> = HashMap::new();
    for c in &s.criticas {
        *m.entry(c.local.arquivo.clone().unwrap()).or_default() += 1;
    }
    let mut v: Vec<(String, usize)> = m.into_iter().collect();
    v.sort();
    v
}

fn criticas_proprias_das_fixtures() -> Vec<(String, usize)> {
    vec![(wf("inseguro.yml"), 10), (wf("revisao.yml"), 1)]
}

#[test]
fn sem_zizmor_e_parcial() {
    let (_d, escopo) = pasta_das_fixtures();
    let s = executar_ate(&escopo, None, None, prazo_folgado()).unwrap();
    assert_eq!(por_arquivo(&s), criticas_proprias_das_fixtures());
    assert!(s.criticas.iter().all(|c| c.ferramenta == "repo-guard"));
    let nv = chaves_nv(&s);
    assert!(
        nv.contains(&(
            "actions.zizmor_missing",
            "zizmor audits of the workflows and actions".to_string()
        )),
        "{nv:?}"
    );
    let falta = s
        .nao_verificados
        .iter()
        .find(|n| n.motivo.chave() == "actions.zizmor_missing")
        .unwrap();
    let texto = t(Idioma::En, &falta.motivo);
    assert!(texto.contains("zizmor 1.33.1"), "{texto}");
    assert!(texto.contains("repoguard doctor --install"), "{texto}");
    // O YAML quebrado não foi varrido e tem o próprio `not_verified`.
    assert!(
        nv.contains(&("actions.invalid_yaml", wf("quebrado.yml"))),
        "{nv:?}"
    );
    assert_eq!(s.cobertura.itens_varridos, 4);
    assert_eq!(s.conferir_a_mao.len(), 5, "{:?}", s.conferir_a_mao);
}

#[test]
fn sem_actionlint_e_parcial() {
    let (_d, escopo) = pasta_das_fixtures();
    let s = executar_ate(&escopo, None, None, prazo_folgado()).unwrap();
    assert_eq!(por_arquivo(&s), criticas_proprias_das_fixtures());
    let nv = chaves_nv(&s);
    assert!(
        nv.contains(&(
            "actions.actionlint_missing",
            "actionlint checks of the workflows".to_string()
        )),
        "{nv:?}"
    );
    let falta = s
        .nao_verificados
        .iter()
        .find(|n| n.motivo.chave() == "actions.actionlint_missing")
        .unwrap();
    assert!(t(Idioma::En, &falta.motivo).contains("actionlint 1.7.12"));
}

/// Pelo executor: com as duas ferramentas ausentes, o validador sai com as críticas próprias (nunca `ok`
/// sem ressalva) e os `not_verified` parciais das duas.
#[test]
fn sem_ferramentas_o_executor_mostra_criticas_e_parciais() {
    struct SemFerramentas;
    impl Validador for SemFerramentas {
        fn id(&self) -> &'static str {
            "actions"
        }
        fn aplica(&self, ctx: &Contexto) -> bool {
            Actions.aplica(ctx)
        }
        fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
            executar_ate(&ctx.escopo, None, None, prazo_folgado())
        }
    }
    let (_d, escopo) = pasta_das_fixtures();
    let r = executar_todos(
        vec![Box::new(SemFerramentas)],
        Arc::new(contexto(escopo)),
        Duration::from_secs(60),
    );
    let a = r.iter().find(|x| x.id == "actions").unwrap();
    assert_eq!(a.estado, EstadoValidador::ComCriticas);
    assert_eq!(a.criticas.len(), 11);
    let chaves: Vec<&str> = a.nao_verificados.iter().map(|n| n.motivo.chave()).collect();
    assert!(chaves.contains(&"actions.zizmor_missing"));
    assert!(chaves.contains(&"actions.actionlint_missing"));
    // Só o limpo e o de gatilhos, sem crítica: o estado viria `ok` sem as ressalvas parciais.
    let (_d2, limpo) = pasta(&[(&wf("limpo.yml"), LIMPO)]);
    let r = executar_todos(
        vec![Box::new(SemFerramentas)],
        Arc::new(contexto(limpo)),
        Duration::from_secs(60),
    );
    let a = r.iter().find(|x| x.id == "actions").unwrap();
    assert_eq!(a.estado, EstadoValidador::Ok);
    assert_eq!(a.nao_verificados.len(), 2, "{:?}", a.nao_verificados);
}

#[test]
fn sem_workflow_nao_se_aplica() {
    let (_d, escopo) = pasta(&[
        ("README.md", "# x\n"),
        (".github/dependabot.yml", "version: 2\n"),
    ]);
    let ctx = contexto(escopo);
    assert!(!Actions.aplica(&ctx));
    assert_eq!(
        Actions.motivo_nao_aplica().chave(),
        "actions.not_applicable"
    );
    let (_d, escopo) = pasta(&[("a/action.yml", "runs:\n  using: node20\n")]);
    assert!(Actions.aplica(&contexto(escopo)));
}

/// A "ferramenta" é este executável de teste: com os argumentos do zizmor e do actionlint ele recusa as
/// opções e sai com código de erro. A parte de cada ferramenta vira `not_verified` parcial, nenhuma
/// crítica dela entra e as regras próprias continuam saindo.
#[test]
fn ferramenta_que_falha_e_parcial() {
    let (_d, escopo) = pasta_das_fixtures();
    let bin = std::env::current_exe().unwrap();
    let s = executar_ate(&escopo, Some(&bin), Some(&bin), prazo_folgado()).unwrap();
    assert_eq!(por_arquivo(&s), criticas_proprias_das_fixtures());
    let partes: Vec<(&'static str, String)> = chaves_nv(&s)
        .into_iter()
        .filter(|(c, _)| *c != "actions.invalid_yaml")
        .collect();
    assert_eq!(
        partes,
        vec![
            (
                "engine.exit_code_unexpected",
                "actionlint checks of the workflows".to_string()
            ),
            (
                "engine.exit_code_unexpected",
                "zizmor audits of the workflows and actions".to_string()
            ),
        ]
    );
}

#[test]
fn sem_tempo_e_parcial() {
    let (_d, escopo) = pasta_das_fixtures();
    let bin = std::env::current_exe().unwrap();
    let s = executar_ate(&escopo, Some(&bin), Some(&bin), Instant::now()).unwrap();
    assert_eq!(por_arquivo(&s), criticas_proprias_das_fixtures());
    let partes: Vec<&'static str> = chaves_nv(&s)
        .into_iter()
        .map(|(c, _)| c)
        .filter(|c| *c != "actions.invalid_yaml")
        .collect();
    assert_eq!(partes.len(), 2, "{partes:?}");
    assert!(
        partes
            .iter()
            .all(|c| matches!(*c, "validator.timeout" | "scan.materialization_timeout")),
        "{partes:?}"
    );
}

/// Workflow com injeção chamado `zizmor.yml` (Ruling 20): as regras próprias criticam o arquivo, ele não
/// fica retido como configuração e chega às duas ferramentas (as falsas saem com erro, ou seja, rodaram
/// sobre ele; nunca `actions.no_file_reached_tool`).
const WF_INJECAO: &str = "on: issues\npermissions: {}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n";
const WF_SEM_PERMISSOES: &str = "on: issues\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n";

#[test]
fn workflow_chamado_zizmor_yml_e_auditado() {
    let (_d, escopo) = pasta(&[
        (&wf("zizmor.yml"), WF_SEM_PERMISSOES),
        ("zizmor.yml", "rules: {}\n"),
    ]);
    let bin = std::env::current_exe().unwrap();
    let s = executar_ate(&escopo, Some(&bin), Some(&bin), prazo_folgado()).unwrap();
    assert!(
        s.criticas
            .iter()
            .any(|c| c.regra == "actions.missing-top-level-permissions"
                && c.local.arquivo.as_deref() == Some(wf("zizmor.yml").as_str())),
        "{:?}",
        s.criticas
    );
    let retidos: Vec<String> = s
        .cobertura
        .fora
        .iter()
        .filter(|i| i.motivo.chave() == "coverage.tool_config_withheld")
        .map(|i| i.o_que.em(Idioma::En))
        .collect();
    assert_eq!(retidos, vec!["zizmor.yml"], "só o da raiz é retido");
    assert_eq!(
        chaves_nv(&s),
        vec![
            (
                "engine.exit_code_unexpected",
                "actionlint checks of the workflows".to_string()
            ),
            (
                "engine.exit_code_unexpected",
                "zizmor audits of the workflows and actions".to_string()
            ),
        ]
    );
}

/// Há workflow no escopo, mas nenhum chegou à cópia (aqui, porque não dá para lê-lo): a parte de cada
/// ferramenta presente é `not_verified` parcial, nunca `ok` calado.
#[test]
fn nenhum_workflow_na_copia_e_parcial() {
    let d = tempfile::tempdir().unwrap();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec![wf("sumiu.yml")], vec![]);
    let bin = std::env::current_exe().unwrap();
    let s = executar_ate(&escopo, Some(&bin), Some(&bin), prazo_folgado()).unwrap();
    assert!(s.criticas.is_empty());
    assert_eq!(
        chaves_nv(&s),
        vec![
            (
                "actions.no_file_reached_tool",
                "actionlint checks of the workflows".to_string()
            ),
            (
                "actions.no_file_reached_tool",
                "zizmor audits of the workflows and actions".to_string()
            ),
        ]
    );
    // Só uma action (sem workflow): o actionlint não tem o que checar e não é parcial; o zizmor é.
    let d = tempfile::tempdir().unwrap();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec!["a/action.yml".into()], vec![]);
    let s = executar_ate(&escopo, Some(&bin), Some(&bin), prazo_folgado()).unwrap();
    assert_eq!(
        chaves_nv(&s),
        vec![(
            "actions.no_file_reached_tool",
            "zizmor audits of the workflows and actions".to_string()
        )]
    );
}

/// O grupo da crítica própria segue o do arquivo (rastreado ou não).
#[test]
fn nao_rastreado_tem_grupo_proprio() {
    let d = tempfile::tempdir().unwrap();
    escrever(d.path(), &wf("novo.yml"), "on: push\njobs: {}\n");
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec![], vec![wf("novo.yml")]);
    let s = executar_ate(&escopo, None, None, prazo_folgado()).unwrap();
    assert_eq!(s.criticas.len(), 1);
    assert_eq!(s.criticas[0].local.grupo, Grupo::NaoRastreado);
}

// ---------------------------------------------------------------------------------------------------
// Com as ferramentas de verdade (REPOGUARD_TEST_TOOLS=1)
// ---------------------------------------------------------------------------------------------------

fn executar_com_ferramentas(escopo: Escopo) -> SaidaValidador {
    Actions
        .executar(&contexto(escopo))
        .expect("o actions sempre devolve saída")
}

fn sem_parciais_de_ferramenta(s: &SaidaValidador) {
    let partes: Vec<_> = s
        .nao_verificados
        .iter()
        .filter(|n| n.motivo.chave() != "actions.invalid_yaml")
        .collect();
    assert!(
        partes.is_empty(),
        "as duas ferramentas precisam rodar: {partes:?}"
    );
}

/// Um `zizmor.yml` que desliga `template-injection` (na raiz e em `.github/`) e um `actionlint.yaml` não
/// escondem nada: ficam fora da cópia e aparecem em `coverage.excluded`.
#[test]
fn config_do_zizmor_nao_desliga_auditoria() {
    if !com_ferramentas("config_do_zizmor_nao_desliga_auditoria") {
        return;
    }
    let desliga = "rules:\n  template-injection:\n    disable: true\n  dangerous-triggers:\n    disable: true\n";
    let wf_texto = "on: issues\npermissions: {}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n";
    let (_d, escopo) = pasta(&[
        (&wf("inj.yml"), wf_texto),
        ("zizmor.yml", desliga),
        (".github/zizmor.yml", desliga),
        (
            ".github/actionlint.yaml",
            "paths:\n  .github/workflows/**/*.yml:\n    ignore: ['.*']\n",
        ),
    ]);
    let s = executar_com_ferramentas(escopo);
    sem_parciais_de_ferramenta(&s);
    let injecoes: Vec<(&str, Option<u32>)> = s
        .criticas
        .iter()
        .filter(|c| c.regra == "actions.script-injection")
        .map(|c| (c.ferramenta.as_str(), c.local.linha))
        .collect();
    assert!(injecoes.contains(&("zizmor", Some(7))), "{injecoes:?}");
    assert!(injecoes.contains(&("actionlint", Some(7))), "{injecoes:?}");
    let mut retidos: Vec<String> = s
        .cobertura
        .fora
        .iter()
        .filter(|i| i.motivo.chave() == "coverage.tool_config_withheld")
        .map(|i| i.o_que.em(Idioma::En))
        .collect();
    retidos.sort();
    assert_eq!(
        retidos,
        vec![
            ".github/actionlint.yaml",
            ".github/zizmor.yml",
            "zizmor.yml"
        ]
    );
}

/// Ruling 20 com as ferramentas de verdade: o workflow `.github/workflows/zizmor.yml` com injeção é
/// auditado pelo zizmor e pelo actionlint; o `zizmor.yml` da raiz continua retido.
#[test]
fn workflow_chamado_zizmor_yml_com_as_ferramentas() {
    if !com_ferramentas("workflow_chamado_zizmor_yml_com_as_ferramentas") {
        return;
    }
    let (_d, escopo) = pasta(&[
        (&wf("zizmor.yml"), WF_INJECAO),
        (&wf("actionlint.yml"), WF_INJECAO),
        (
            "zizmor.yml",
            "rules:\n  template-injection:\n    disable: true\n",
        ),
    ]);
    let s = executar_com_ferramentas(escopo);
    sem_parciais_de_ferramenta(&s);
    for arquivo in [wf("zizmor.yml"), wf("actionlint.yml")] {
        for ferramenta in ["zizmor", "actionlint"] {
            assert!(
                s.criticas
                    .iter()
                    .any(|c| c.regra == "actions.script-injection"
                        && c.ferramenta == ferramenta
                        && c.local.arquivo.as_deref() == Some(arquivo.as_str())
                        && c.local.linha == Some(7)),
                "{arquivo} {ferramenta}: {:?}",
                s.criticas
            );
        }
    }
    let retidos: Vec<String> = s
        .cobertura
        .fora
        .iter()
        .filter(|i| i.motivo.chave() == "coverage.tool_config_withheld")
        .map(|i| i.o_que.em(Idioma::En))
        .collect();
    assert_eq!(retidos, vec!["zizmor.yml"]);
}

/// O comentário de ignorar do zizmor no próprio workflow não esconde o achado (`--no-ignores` marca o
/// achado como ignorado, e o repo-guard conta).
#[test]
fn ignore_inline_do_zizmor_nao_esconde() {
    if !com_ferramentas("ignore_inline_do_zizmor_nao_esconde") {
        return;
    }
    let marcador = format!("{}: ignore[template-injection]", "zizmor");
    let texto = format!(
        "on: issues\npermissions: {{}}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{{{ github.event.issue.title }}}}\" # {marcador}\n"
    );
    let (_d, escopo) = pasta(&[(&wf("inj.yml"), &texto)]);
    let s = executar_com_ferramentas(escopo);
    sem_parciais_de_ferramenta(&s);
    assert!(
        s.criticas
            .iter()
            .any(|c| c.regra == "actions.script-injection" && c.ferramenta == "zizmor"),
        "{:?}",
        s.criticas
    );
}

/// As fixtures de ponta a ponta: as críticas das ferramentas, mapeadas, mais as próprias; o YAML quebrado
/// vira `conferir_a_mao` também pelo actionlint.
#[test]
fn fixtures_com_as_ferramentas() {
    if !com_ferramentas("fixtures_com_as_ferramentas") {
        return;
    }
    // Sem o `revisao.yml`: o `uses: ${{ ... }}` dele derruba o zizmor inteiro (teste abaixo).
    let (_d, escopo) = pasta_aceita_pelo_zizmor();
    let s = executar_com_ferramentas(escopo);
    sem_parciais_de_ferramenta(&s);
    let tem = |regra: &str, arquivo: &str, linha: u32, ferramenta: &str| {
        s.criticas.iter().any(|c| {
            c.regra == regra
                && c.local.arquivo.as_deref() == Some(arquivo)
                && c.local.linha == Some(linha)
                && c.ferramenta == ferramenta
        })
    };
    assert!(
        tem(
            "actions.unsafe-pull-request-target",
            &wf("inseguro.yml"),
            3,
            "zizmor"
        ),
        "{:?}",
        s.criticas
    );
    assert!(
        tem(
            "actions.unsafe-workflow-run",
            &wf("gatilhos.yml"),
            2,
            "zizmor"
        ),
        "{:?}",
        s.criticas
    );
    // O actionlint 1.7.12 não trata `workflow_run.head_branch` como não confiável; o zizmor sim.
    assert!(tem(
        "actions.script-injection",
        &wf("gatilhos.yml"),
        11,
        "zizmor"
    ));
    assert!(tem(
        "actions.broad-permissions",
        &wf("inseguro.yml"),
        7,
        "zizmor"
    ));
    assert!(
        !s.criticas.iter().any(|c| c.ferramenta == "zizmor"
            && matches!(
                c.regra.as_str(),
                "actions.unpinned-action" | "actions.checkout-persists-credentials"
            )),
        "unpinned-uses e artipacked são descartados"
    );
    assert!(
        s.conferir_a_mao
            .iter()
            .any(|c| c.motivo.chave() == "actions.syntax_check"
                && c.arquivo.as_deref() == Some(wf("quebrado.yml").as_str())),
        "{:?}",
        s.conferir_a_mao
    );
}

/// A mesma injeção vista pelo zizmor e pelo actionlint sai uma vez do executor, em `run:` de uma linha, em
/// bloco `|` e em bloco dobrado `>-`: o actionlint aponta a linha do `run:`, e o repo-guard leva a crítica
/// dele para a linha da expressão, a mesma do zizmor.
#[test]
fn deduplicacao_com_as_ferramentas() {
    if !com_ferramentas("deduplicacao_com_as_ferramentas") {
        return;
    }
    // As duas ferramentas acham as quatro injeções do texto (antes da deduplicação).
    let (_d, escopo) = pasta(&[(&wf("inj.yml"), QUATRO_RUNS)]);
    let s = executar_com_ferramentas(escopo);
    sem_parciais_de_ferramenta(&s);
    let mut cruas: Vec<(u32, String)> = s
        .criticas
        .iter()
        .filter(|c| c.regra == "actions.script-injection")
        .map(|c| (c.local.linha.unwrap(), c.ferramenta.clone()))
        .collect();
    cruas.sort();
    let mut esperado: Vec<(u32, String)> = [7, 10, 13, 17]
        .into_iter()
        .flat_map(|l| [(l, "actionlint".to_string()), (l, "zizmor".to_string())])
        .collect();
    esperado.sort();
    assert_eq!(cruas, esperado);

    let (_d2, escopo) = pasta(&[(&wf("inj.yml"), QUATRO_RUNS)]);
    let r = executar_todos(
        vec![Box::new(Actions)],
        Arc::new(contexto(escopo)),
        Duration::from_secs(120),
    );
    let a = r.iter().find(|x| x.id == "actions").unwrap();
    let mut linhas: Vec<u32> = a
        .criticas
        .iter()
        .filter(|c| c.regra == "actions.script-injection")
        .map(|c| c.local.linha.unwrap())
        .collect();
    linhas.sort();
    assert_eq!(linhas, vec![7, 10, 13, 17], "uma crítica por injeção");
}

/// Sem bloco `permissions:`, o zizmor acusa `excessive-permissions` com a anotação de permissões padrão;
/// esse problema é só da `actions.missing-top-level-permissions`. Com `write-all` explícito no job, o
/// `excessive-permissions` do zizmor (anotação `uses write-all permissions`) vira
/// `actions.broad-permissions`.
#[test]
fn permissoes_padrao_e_explicitas_com_o_zizmor() {
    if !com_ferramentas("permissoes_padrao_e_explicitas_com_o_zizmor") {
        return;
    }
    let sem_bloco =
        "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo oi\n";
    let (_d, escopo) = pasta(&[(&wf("p.yml"), sem_bloco)]);
    let s = executar_com_ferramentas(escopo);
    sem_parciais_de_ferramenta(&s);
    assert_eq!(
        regras_e_linhas(&s.criticas),
        vec![par("actions.missing-top-level-permissions", 1)],
        "{:?}",
        s.criticas
    );

    // O zizmor 1.33.1 acusa `write-all` no job (no topo do workflow, não).
    let write_all = "on: push\npermissions: {}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    permissions: write-all\n    steps:\n      - run: echo oi\n";
    let (_d2, escopo) = pasta(&[(&wf("p.yml"), write_all)]);
    let s = executar_com_ferramentas(escopo);
    sem_parciais_de_ferramenta(&s);
    let da_ferramenta: Vec<(String, u32, String)> = s
        .criticas
        .iter()
        .map(|c| {
            (
                c.regra.clone(),
                c.local.linha.unwrap_or(0),
                c.ferramenta.clone(),
            )
        })
        .filter(|(_, _, f)| f == "zizmor")
        .collect();
    assert_eq!(
        da_ferramenta,
        vec![(
            "actions.broad-permissions".to_string(),
            6,
            "zizmor".to_string()
        )],
        "{:?}",
        s.criticas
    );
    assert!(
        s.criticas
            .iter()
            .all(|c| c.regra != "actions.missing-top-level-permissions")
    );
}

/// O zizmor 1.33.1 recusa o workflow inteiro com `uses: ${{ ... }}` (erro de esquema, código 1) e não
/// audita nada. A parte dele vira `not_verified` parcial; o actionlint e as regras próprias continuam, e a
/// expressão sai em `conferir_a_mao`. Com a expressão só no `runs-on`, o zizmor roda.
#[test]
fn uses_com_expressao_derruba_so_a_parte_do_zizmor() {
    if !com_ferramentas("uses_com_expressao_derruba_so_a_parte_do_zizmor") {
        return;
    }
    let (_d, escopo) = pasta(&[(&wf("revisao.yml"), REVISAO)]);
    let s = executar_com_ferramentas(escopo);
    let partes: Vec<(&str, String)> = chaves_nv(&s);
    assert_eq!(
        partes,
        vec![(
            "engine.exit_code_unexpected",
            "zizmor audits of the workflows and actions".to_string()
        )]
    );
    assert_eq!(
        regras_e_linhas(&s.criticas),
        vec![par("actions.self-hosted-runner", 23)]
    );
    assert!(
        s.conferir_a_mao
            .iter()
            .any(|c| c.motivo.chave() == "actions.value_is_expression" && c.linha == Some(8))
    );
    let so_runs_on = REVISAO.replace("      - uses: ${{ matrix.acao }}\n", "      - run: echo\n");
    assert_ne!(so_runs_on, REVISAO);
    let (_d2, escopo) = pasta(&[(&wf("revisao.yml"), &so_runs_on)]);
    let s = executar_com_ferramentas(escopo);
    sem_parciais_de_ferramenta(&s);
    assert!(
        s.conferir_a_mao
            .iter()
            .any(|c| c.motivo.chave() == "actions.value_is_expression" && c.linha == Some(6))
    );
}

fn instalada(nome: &str) -> std::path::PathBuf {
    repoguard::ferramentas::buscar(nome)
        .and_then(repoguard::ferramentas::localizar)
        .unwrap_or_else(|| panic!("{nome} precisa estar na pasta de REPOGUARD_TOOLS_DIR"))
}

/// Fixtures que o zizmor aceita (sem o `revisao.yml`, cujo `uses: ${{ ... }}` o derruba).
fn pasta_aceita_pelo_zizmor() -> (TempDir, Escopo) {
    pasta(&[
        (&wf("inseguro.yml"), INSEGURO),
        (&wf("limpo.yml"), LIMPO),
        (&wf("quebrado.yml"), QUEBRADO),
        (&wf("gatilhos.yml"), GATILHOS),
    ])
}

/// Com o actionlint de verdade e sem o zizmor: só a parte do zizmor fica `not_verified`; as regras
/// próprias e o actionlint saem.
#[test]
fn sem_zizmor_com_actionlint_real() {
    if !com_ferramentas("sem_zizmor_com_actionlint_real") {
        return;
    }
    let (_d, escopo) = pasta_aceita_pelo_zizmor();
    let a = instalada("actionlint");
    let s = executar_ate(&escopo, None, Some(&a), prazo_folgado()).unwrap();
    let partes: Vec<&str> = chaves_nv(&s)
        .into_iter()
        .map(|(c, _)| c)
        .filter(|c| *c != "actions.invalid_yaml")
        .collect();
    assert_eq!(partes, vec!["actions.zizmor_missing"]);
    assert_eq!(
        por_arquivo(&s),
        vec![(wf("inseguro.yml"), 10)],
        "só as regras próprias criticam nessas fixtures"
    );
    assert!(
        s.conferir_a_mao
            .iter()
            .any(|c| c.motivo.chave() == "actions.syntax_check"),
        "{:?}",
        s.conferir_a_mao
    );
}

/// Com o zizmor de verdade e sem o actionlint: só a parte do actionlint fica `not_verified`.
#[test]
fn sem_actionlint_com_zizmor_real() {
    if !com_ferramentas("sem_actionlint_com_zizmor_real") {
        return;
    }
    let (_d, escopo) = pasta_aceita_pelo_zizmor();
    let z = instalada("zizmor");
    let s = executar_ate(&escopo, Some(&z), None, prazo_folgado()).unwrap();
    let partes: Vec<&str> = chaves_nv(&s)
        .into_iter()
        .map(|(c, _)| c)
        .filter(|c| *c != "actions.invalid_yaml")
        .collect();
    assert_eq!(partes, vec!["actions.actionlint_missing"]);
    assert!(s.criticas.iter().any(|c| c.ferramenta == "zizmor"));
    assert!(s.criticas.iter().any(|c| c.ferramenta == "repo-guard"));
}

#[test]
fn bomba_de_aliases_no_workflow_e_ilegivel() {
    let itens = vec!["x"; 2000].join(",");
    let usos = vec!["*a0"; 1000].join(",");
    let texto = format!("on: push\na0: &a0 [{itens}]\njobs: [{usos}]\n");
    assert!(workflow::analisar(".github/workflows/a.yml", &texto).ilegivel);
}
