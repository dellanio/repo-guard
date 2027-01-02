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
    assert_eq!(commit, segundo, "o commit mais novo é o primeiro lido");
    assert_ne!(commit, primeiro);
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
    // Endereço que não é noreply nem de domínio de exemplo: só o glob o libera.
    let r = base(&pessoal("Fulano"));
    let s = rodar(&r, lista(&[&["*@EMPRESA", ".com"].concat()]));
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    // Controle: sem um glob que case, o mesmo endereço acusa.
    let s = rodar(&r, lista(&[&["*@outra", ".com"].concat()]));
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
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
    let s = Autores.executar(&contexto(&raso, lista(&["*"]))).unwrap();
    assert_eq!(s.cobertura.itens_varridos, 0);
    assert!(!s.nao_verificados.is_empty());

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
    let s = Autores.executar(&ctx).unwrap();
    assert_eq!(s.cobertura.itens_varridos, 0);
    assert_eq!(s.nao_verificados[0].motivo.chave(), "history.no_git");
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
    // A repo foi mesmo avaliada como privada (e não por falha de leitura da configuração).
    assert_eq!(v["visibility"], "private", "{}", v["visibility"]);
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

#[test]
fn dominios_de_exemplo_e_teste_nao_acusam() {
    for e in [
        "a@b.invalid",
        "a@host.test",
        "a@example.com",
        "a@test.com",
        "a@foo.example",
    ] {
        let r = base(e);
        let s = rodar(&r, lista(&["*@users.noreply.github.com"]));
        assert!(s.criticas.is_empty(), "{e}: {:?}", s.criticas);
    }
}

#[test]
fn raso_usa_o_mesmo_motivo_e_fix_do_personal_data() {
    let r = base(&pessoal("fulano"));
    r.commit_como(&pessoal("fulano"), "dois");
    let raso = r.clonar_raso();
    let s = Autores.executar(&contexto(&raso, lista(&["*"]))).unwrap();
    let nv = s
        .nao_verificados
        .iter()
        .find(|n| n.o_que.codigo() == Some("scope.history"))
        .expect("parcial de histórico");
    assert_eq!(nv.motivo.chave(), "history.shallow");
    assert_eq!(nv.como_resolver.chave(), "history.fix_shallow");
}

#[test]
fn ref_quebrada_vira_nao_verificado() {
    let r = base(&pessoal("fulano"));
    r.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/nao-existe",
    ]);
    let s = rodar(&r, lista(&["*@users.noreply.github.com"]));
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.o_que.codigo() == Some("personal-data.unread_items")),
        "{:?}",
        s.nao_verificados
    );
    assert!(!s.cobertura.fora.is_empty());
}

#[test]
fn conta_de_servico_do_firebase_nao_e_autor_pessoal() {
    let r = base(&["SecureToken", "@System.GServiceAccount", ".com"].concat());
    let s = rodar(&r, lista(&["*@users.noreply.github.com"]));
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    let r = base(&["outro", "@system.gserviceaccount", ".com"].concat());
    let s = rodar(&r, lista(&["*@users.noreply.github.com"]));
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
}
