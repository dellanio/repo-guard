mod comum;

use comum::RepoTeste;
use repoguard::conectores::IgnoresSoltos;
use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};

fn rodar(r: &RepoTeste) -> SaidaValidador {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    let stacks = stack::detectar(&escopo);
    let ctx = Contexto {
        escopo,
        stacks,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    IgnoresSoltos.executar(&ctx).unwrap()
}

const REGRA: &str = "loose-suppressions.suppression-comment";

// Os marcadores são montados em tempo de execução para este arquivo não os ter literais (o repo-guard se varre).
fn semgrep() -> String {
    ["no", "semgrep"].concat()
}

fn gitleaks() -> String {
    ["gitleaks", ":allow"].concat()
}

fn bandit() -> String {
    ["no", "sec"].concat()
}

fn safe_anything() -> String {
    ["safe-anything", ":ignore"].concat()
}

fn suppress_lint(id: &str) -> String {
    format!("{}{id}\")", ["@Suppress", "Lint(\""].concat())
}

#[test]
fn nosemgrep_e_gitleaks_allow_com_linha() {
    let r = RepoTeste::novo();
    let (sg, gl) = (semgrep(), gitleaks());
    r.escrever(
        "a.py",
        format!("x = 1\ny = f(token)  # {sg}: regra\nz = 2\nk = 'abc'  # {gl}\n"),
    );
    r.commit("c");
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 2, "{:?}", s.criticas);
    assert!(s.criticas.iter().all(|c| c.regra == REGRA));
    let mut linhas: Vec<_> = s.criticas.iter().map(|c| c.local.linha.unwrap()).collect();
    linhas.sort();
    assert_eq!(linhas, vec![2, 4]);
    let evs: Vec<_> = s
        .criticas
        .iter()
        .map(|c| c.evidencia.em(Idioma::En))
        .collect();
    assert!(
        evs.iter().any(|e| *e == sg) && evs.iter().any(|e| *e == gl),
        "{evs:?}"
    );
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn nosec_safe_anything_e_suppresslint() {
    let r = RepoTeste::novo();
    r.escrever("b.py", format!("a()  # {}\n", bandit()));
    r.escrever("c.md", format!("<!-- {} -->\n", safe_anything()));
    r.escrever(
        "D.java",
        format!(
            "{}\n{}\nint x;\n",
            suppress_lint("SetJavaScriptEnabled"),
            suppress_lint("Foo")
        ),
    );
    r.commit("c");
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 3, "{:?}", s.criticas);
}

#[test]
fn nao_rastreado_tambem_e_lido() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "limpo\n");
    r.commit("c");
    r.escrever("novo.py", format!("# {}\n", bandit()));
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 1);
    assert_eq!(s.criticas[0].local.arquivo.as_deref(), Some("novo.py"));
}

#[test]
fn ignore_em_binario_nao_e_lido() {
    let r = RepoTeste::novo();
    let mut b = vec![0u8, 1, 2];
    b.extend_from_slice(semgrep().as_bytes());
    r.escrever("blob.bin", b);
    r.commit("c");
    let s = rodar(&r);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn sem_arquivos_nao_varre_nada() {
    let r = RepoTeste::novo();
    let s = rodar(&r);
    assert_eq!(s.cobertura.itens_varridos, 0);
}

/// O comentário de ignorar do zizmor e a forma curta do marcador do Opengrep, montados em tempo de execução
/// para este arquivo não ter os marcadores literais (o repo-guard se varre).
fn zizmor_ignore() -> String {
    format!("{}: ignore[template-injection]", "zizmor")
}

fn opengrep_curto() -> String {
    format!("no{}", "sem")
}

#[test]
fn ignore_do_zizmor_e_forma_curta_do_opengrep() {
    let r = RepoTeste::novo();
    let z = zizmor_ignore();
    let o = opengrep_curto();
    r.escrever(
        ".github/workflows/a.yml",
        format!("on: push\njobs: {{}}\n      - run: echo  # {z}\n"),
    );
    r.escrever(
        "a.py",
        format!("x = 1  # {o}\ny = 2  // {o}: regra.id\nz = 3  # {o}antic\nw = 4  # x{o}\n"),
    );
    r.escrever("ci.sh", format!("opengrep scan --disable-{o} --json .\n"));
    r.commit("c");
    let s = rodar(&r);
    let mut achados: Vec<(String, u32, String)> = s
        .criticas
        .iter()
        .map(|c| {
            assert_eq!(c.regra, REGRA);
            (
                c.local.arquivo.clone().unwrap(),
                c.local.linha.unwrap(),
                c.evidencia.em(Idioma::En),
            )
        })
        .collect();
    achados.sort();
    let marcador_zizmor = format!("{}: ignore[", "zizmor");
    assert_eq!(
        achados,
        vec![
            (".github/workflows/a.yml".to_string(), 3, marcador_zizmor),
            ("a.py".to_string(), 1, o.clone()),
            ("a.py".to_string(), 2, o.clone()),
        ],
        "a palavra mais longa, a que só termina no marcador e a flag do Opengrep não contam"
    );
}
