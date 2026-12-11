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

#[test]
fn nosemgrep_e_gitleaks_allow_com_linha() {
    let r = RepoTeste::novo();
    r.escrever(
        "a.py",
        "x = 1\ny = f(token)  # nosemgrep: regra\nz = 2\nk = 'abc'  # gitleaks:allow\n",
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
        evs.iter().any(|e| e == "nosemgrep") && evs.iter().any(|e| e == "gitleaks:allow"),
        "{evs:?}"
    );
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn nosec_safe_anything_e_suppresslint() {
    let r = RepoTeste::novo();
    r.escrever("b.py", "a()  # nosec\n");
    r.escrever("c.md", "<!-- safe-anything:ignore -->\n");
    r.escrever(
        "D.java",
        "@SuppressLint(\"SetJavaScriptEnabled\")\n@SuppressLint(\"Foo\")\nint x;\n",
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
    r.escrever("novo.py", "# nosec\n");
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 1);
    assert_eq!(s.criticas[0].local.arquivo.as_deref(), Some("novo.py"));
}

#[test]
fn ignore_em_binario_nao_e_lido() {
    let r = RepoTeste::novo();
    let mut b = vec![0u8, 1, 2];
    b.extend_from_slice(b"nosemgrep");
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
