//! Validador `authors`. E-mails pessoais são montados em tempo de execução para a auto-varredura não
//! acusar estes testes; literais completos só aparecem onde o validador deve ignorar.

mod comum;

use comum::RepoTeste;
use repoguard::conectores::{Autores, todos};
use repoguard::config::{ConfigProjeto, Denylist};
use repoguard::escopo::montar_escopo;
use repoguard::modelo::{Grupo, Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};
use serde_json::Value;

fn pessoal(n: &str) -> String {
    [n, "@empresa", ".com"].concat()
}

fn lista(permitidos: &[&str]) -> Option<Denylist> {
    Some(Denylist {
        literais: vec![],
        regex: vec![],
        allowed_git_emails: permitidos.iter().map(|s| s.to_string()).collect(),
    })
}

fn contexto(r: &RepoTeste, denylist: Option<Denylist>) -> Contexto {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist,
    }
}

fn rodar(r: &RepoTeste, d: Option<Denylist>) -> SaidaValidador {
    Autores.executar(&contexto(r, d)).unwrap()
}

fn base(email: &str) -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", "oi");
    r.commit_como(email, "base");
    r
}

fn sem_lista(s: &SaidaValidador) -> bool {
    s.nao_verificados.iter().any(|n| {
        n.validador == "authors"
            && matches!(&n.o_que, repoguard::modelo::Texto::Literal(t) if t == "allowed_git_emails")
    })
}

#[test]
fn registrado_em_todos() {
    assert!(todos().iter().any(|x| x.id() == "authors"));
}

#[test]
fn email_fora_da_lista_acusa_uma_vez() {
    let r = base(&pessoal("fulano"));
    let segundo = r.commit_como(&pessoal("FULANO"), "outro");
    let primeiro = r.git(&["rev-parse", &format!("{segundo}~1")]);
    // O commit mais novo vem primeiro; o "primeiro commit" do e-mail na ordem de leitura é o mais novo.
    let s = rodar(&r, lista(&["*@users.noreply.github.com"]));
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    let c = &s.criticas[0];
    assert_eq!(c.regra, "authors.personal-email");
    assert_eq!(c.local.grupo, Grupo::Historico);
    assert!(c.local.arquivo.is_none() && c.local.linha.is_none());
    let commit = c.local.commit.as_deref().unwrap();
    assert!(commit == segundo || commit == primeiro, "{commit}");
    assert_eq!(
        c.evidencia,
        repoguard::modelo::Evidencia::mascarada("email")
    );
    assert!(!sem_lista(&s));
    assert_eq!(s.cobertura.itens_varridos, 2);
}

#[test]
fn email_permitido_por_glob_nao_acusa() {
    let r = base(&["Fulano", "@Users.Noreply", ".GitHub.com"].concat());
    let s = rodar(&r, lista(&["*@users.noreply.github.com"]));
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    let r = base(&pessoal("Fulano"));
    let s = rodar(&r, lista(&[&["*@EMPRESA", ".com"].concat()]));
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn noreply_nao_acusa_sem_lista() {
    let r = base("noreply@example.com");
    let s = rodar(&r, None);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(sem_lista(&s));
}

#[test]
fn tagger_acusa() {
    let r = base("noreply@example.com");
    let alvo = r.git(&["rev-parse", "HEAD"]);
    let tag = format!(
        "object {alvo}\ntype commit\ntag v1\ntagger Fulano <{}> 1700000000 +0000\n\nmsg\n",
        pessoal("tagger")
    );
    let obj = r.git_entrada(&["mktag"], tag.as_bytes());
    r.git(&["update-ref", "refs/tags/v1", &obj]);
    let s = rodar(&r, lista(&["*@users.noreply.github.com"]));
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    assert_eq!(s.criticas[0].local.commit.as_deref(), Some("v1"));
    assert_eq!(s.cobertura.itens_varridos, 2);
}

#[test]
fn sem_lista_e_nao_verificado_parcial() {
    let r = base(&pessoal("fulano"));
    for d in [None, lista(&[])] {
        let s = rodar(&r, d);
        assert_eq!(s.criticas.len(), 1, "as críticas continuam");
        assert!(sem_lista(&s));
    }
}

#[test]
fn raso_e_sem_git_sao_nao_verificado_inteiro() {
    let r = base(&pessoal("fulano"));
    r.commit_como(&pessoal("fulano"), "dois");
    let raso = r.clonar_raso();
    assert!(Autores.executar(&contexto(&raso, lista(&["*"]))).is_err());

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "x").unwrap();
    let escopo = montar_escopo(dir.path(), &[]).unwrap();
    let ctx = Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: lista(&["*"]),
    };
    assert!(Autores.executar(&ctx).is_err());
}

#[test]
fn privado_e_pulado() {
    let r = base(&pessoal("fulano"));
    r.escrever(".repoguard.yml", "visibility: private\n");
    r.commit_como(&pessoal("fulano"), "cfg");
    let saida = comum::repoguard()
        .current_dir(r.caminho())
        .env(
            "REPOGUARD_DENYLIST",
            r.caminho().join("nao-existe-denylist.yml"),
        )
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap();
    // O núcleo nem lista um validador só público numa repo privada: ele não roda e não acusa.
    let ids: Vec<&str> = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap())
        .collect();
    assert!(!ids.contains(&"authors"), "{ids:?}");
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["rule"] != "authors.personal-email")
    );
}
