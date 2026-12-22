//! Validador `ai-traces`. Todo marcador é montado em tempo de execução, para que a auto-varredura do
//! repo-guard não acuse este arquivo.

mod comum;

use comum::RepoTeste;
use repoguard::conectores::{RastroIa, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Critica, Grupo, Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};

fn contexto(escopo: repoguard::escopo::Escopo, visibilidade: Visibilidade) -> Contexto {
    Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

fn rodar_com(r: &RepoTeste, vis: Visibilidade) -> SaidaValidador {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    RastroIa.executar(&contexto(escopo, vis)).unwrap()
}

fn rodar(r: &RepoTeste) -> SaidaValidador {
    rodar_com(r, Visibilidade::Publica)
}

fn da_regra<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

fn tag(nome: &str) -> String {
    ["<", nome, ">"].concat()
}
fn importante() -> String {
    ["EXTREMELY", "_IMPORTANT"].concat()
}
fn envelope(conteudo: &str) -> String {
    let n = importante();
    format!("{}\n{conteudo}\n{}\n", tag(&n), ["</", &n, ">"].concat())
}
fn dialogo() -> String {
    format!(
        "{}: me ajuda\n{}: claro\n{}: valeu\n",
        "User",
        ["Assis", "tant"].concat(),
        "User"
    )
}
fn link(id: &str) -> String {
    ["https://cla", "ude.ai/share/", id].concat()
}
fn frase_chat() -> String {
    ["Of course! ", "Here is the updated function."].concat()
}
fn papel(p: &str) -> String {
    ["{\"ro", "le\": \"", p, "\", \"content\": \"x\"}"].concat()
}
fn transcricao() -> String {
    format!("{}\n{}\n", papel("user"), papel("assistant"))
}
fn trailer() -> String {
    ["Co-Authored-By: Cla", "ude <noreply@anthro", "pic.com>"].concat()
}
fn nota_conversa() -> String {
    ["como decidido ", "na conversa de ontem"].concat()
}

fn base() -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# Projeto\n");
    r.commit("base");
    r
}

#[test]
fn registrado_em_todos() {
    assert!(todos().iter().any(|x| x.id() == "ai-traces"));
}

#[test]
fn spec_rastros_de_agentes_e_conversas() {
    let r = base();
    r.escrever(
        "notas.md",
        format!("{}\n{}", dialogo(), envelope("instrução")),
    );
    r.escrever(
        "README.md",
        format!("# Projeto\n\nVeja {}\n", link("0a1b2c3d4e5f")),
    );
    r.commit(&format!("fix: ajuste\n\n{}\n", frase_chat()));
    r.nota(&transcricao());
    r.escrever("b.txt", "b");
    r.commit(&format!("feat: b\n\n{}\n", trailer()));
    let s = rodar(&r);
    let d = da_regra(&s, "ai-traces.dialogue");
    assert_eq!(d.len(), 1, "{:?}", s.criticas);
    assert_eq!(d[0].local.arquivo.as_deref(), Some("notas.md"));
    assert_eq!(d[0].local.linha, Some(1));
    assert!(!da_regra(&s, "ai-traces.prompt-envelope").is_empty());
    let l = da_regra(&s, "ai-traces.conversation-link");
    assert_eq!(l.len(), 1, "{:?}", s.criticas);
    assert_eq!(l[0].local.grupo, Grupo::Rastreado);
    let m = da_regra(&s, "ai-traces.commit-message");
    assert_eq!(m.len(), 1, "{:?}", s.criticas);
    assert!(m[0].local.commit.is_some() && m[0].local.arquivo.is_none());
    let n = da_regra(&s, "ai-traces.git-notes");
    assert_eq!(n.len(), 1, "{:?}", s.criticas);
    assert_eq!(n[0].local.grupo, Grupo::Notes);
    assert_eq!(da_regra(&s, "ai-traces.agent-trailer").len(), 1);
    assert!(da_regra(&s, "ai-traces.transcript").is_empty());
    assert!(da_regra(&s, "ai-traces.chat-phrase").is_empty());
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

#[test]
fn trailer_e_nota_de_conversa_so_em_publico() {
    let r = base();
    r.escrever("docs/a.md", format!("{}\n", nota_conversa()));
    r.commit(&format!("feat: a\n\n{}\n", trailer()));
    let s = rodar_com(&r, Visibilidade::Privada);
    assert!(da_regra(&s, "ai-traces.agent-trailer").is_empty());
    assert!(da_regra(&s, "ai-traces.conversation-note").is_empty());
    assert!(da_regra(&s, "ai-traces.commit-message").is_empty());
    let s = rodar(&r);
    assert_eq!(da_regra(&s, "ai-traces.agent-trailer").len(), 1);
    assert_eq!(da_regra(&s, "ai-traces.conversation-note").len(), 1);
}

#[test]
fn nota_de_conversa_em_mensagem_continua_nota_de_conversa() {
    let r = base();
    r.escrever("a.txt", "a");
    r.commit(&format!("fix: {}\n", nota_conversa()));
    let s = rodar(&r);
    assert_eq!(da_regra(&s, "ai-traces.conversation-note").len(), 1);
    assert!(da_regra(&s, "ai-traces.commit-message").is_empty());
    let s = rodar_com(&r, Visibilidade::Privada);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn arquivo_apagado_continua_no_historico() {
    let r = base();
    r.escrever("sessao.jsonl", transcricao());
    let c = r.commit("sessao");
    r.remover("sessao.jsonl");
    r.commit("remove");
    let s = rodar(&r);
    let t = da_regra(&s, "ai-traces.transcript");
    assert_eq!(t.len(), 1, "{:?}", s.criticas);
    assert_eq!(t[0].local.grupo, Grupo::Historico);
    assert_eq!(t[0].local.arquivo.as_deref(), Some("sessao.jsonl"));
    assert_eq!(t[0].local.commit.as_deref(), Some(c.as_str()));
}

#[test]
fn mesma_linha_na_arvore_e_no_historico_vira_uma() {
    let r = RepoTeste::novo();
    r.escrever("README.md", format!("{}\n", link("0a1b2c3d4e5f")));
    r.commit("um");
    r.escrever("README.md", format!("{}\noutra\n", link("0a1b2c3d4e5f")));
    r.commit("dois");
    let s = rodar(&r);
    let l = da_regra(&s, "ai-traces.conversation-link");
    assert_eq!(l.len(), 1, "{:?}", s.criticas);
    assert_eq!(l[0].local.grupo, Grupo::Rastreado);
}

#[test]
fn mensagem_de_tag_acusa() {
    let r = base();
    r.tag_anotada("v1", &format!("release\n\n{}\n", link("ffff0000aaaa")));
    let s = rodar(&r);
    let m = da_regra(&s, "ai-traces.commit-message");
    assert_eq!(m.len(), 1, "{:?}", s.criticas);
    assert_eq!(m[0].local.commit.as_deref(), Some("v1"));
}

#[test]
fn binario_nao_passa_pelos_detectores() {
    let r = base();
    let mut b = vec![0u8, 1, 2, 3];
    b.extend(envelope("x").bytes());
    r.escrever("blob.bin", b);
    r.commit("bin");
    let s = rodar(&r);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.cobertura.itens_varridos >= 2);
}

#[test]
fn limite_de_200_por_regra() {
    let r = base();
    let texto: String = (0..250)
        .map(|i| format!("{}\n", link(&format!("id{i:08}"))))
        .collect();
    r.escrever("links.md", texto);
    r.commit("muitos");
    let s = rodar(&r);
    assert_eq!(da_regra(&s, "ai-traces.conversation-link").len(), 200);
    let m: Vec<_> = s
        .conferir_a_mao
        .iter()
        .filter(|c| c.o_que.em(Idioma::En) == "ai-traces.conversation-link")
        .collect();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].motivo.chave(), "ai-traces.too_many_findings");
}

#[test]
fn historico_raso_e_sem_git_parciais() {
    let r = base();
    r.escrever("a.md", envelope("x"));
    r.commit("dois");
    let raso = r.clonar_raso();
    let s = rodar(&raso);
    let nv = s
        .nao_verificados
        .iter()
        .find(|n| n.o_que.codigo() == Some("scope.history"))
        .expect("parcial de histórico");
    assert_eq!(nv.validador, "ai-traces");
    assert_eq!(nv.motivo.chave(), "history.shallow");
    assert!(!da_regra(&s, "ai-traces.prompt-envelope").is_empty());

    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.md"), envelope("x")).unwrap();
    let escopo = montar_escopo(d.path(), &[]).unwrap();
    let s = RastroIa
        .executar(&contexto(escopo, Visibilidade::Publica))
        .unwrap();
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "history.no_git")
    );
    assert!(!da_regra(&s, "ai-traces.prompt-envelope").is_empty());
}

#[test]
fn arquivo_acima_do_limite_vira_nao_verificado_parcial() {
    let r = base();
    r.escrever("grande.txt", vec![b'a'; 6 * 1024 * 1024]);
    let s = rodar(&r);
    assert!(!s.cobertura.fora.is_empty());
    let nv = s
        .nao_verificados
        .iter()
        .find(|n| n.o_que.codigo() == Some("ai-traces.unread_items"))
        .expect("parcial de itens não lidos");
    assert_eq!(nv.como_resolver.chave(), "ai-traces.fix_unread_items");
}

#[test]
fn repositorio_limpo_fica_sem_criticas() {
    let r = RepoTeste::novo();
    r.escrever(
        "README.md",
        "# Projeto\n\nUse `cargo test`.\n\nMarcadores como `<x>` e o assistente.\n",
    );
    r.escrever(
        "src/cliente.py",
        format!("msgs = [{}, {}]\n", papel("user"), papel("assistant")),
    );
    r.commit("docs: CONTRIBUTING proíbe trailers de agente");
    let s = rodar(&r);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    assert!(s.cobertura.itens_varridos > 0);
}

#[test]
fn evidencia_nunca_traz_a_conversa() {
    let r = base();
    let segredo = "conteudo-da-conversa-que-nao-pode-sair";
    r.escrever("a.md", envelope(segredo));
    r.escrever(
        "b.md",
        format!("{}: {segredo}\n{}: ok\n{}: ok\n", "User", "Claude", "User"),
    );
    r.escrever("c.md", link("segredo12345678"));
    r.commit("c");
    let s = rodar(&r);
    assert!(s.criticas.len() >= 3, "{:?}", s.criticas);
    for c in &s.criticas {
        let e = c.evidencia.em(Idioma::En);
        assert!(!e.contains("conteudo-da") && !e.contains("segredo1"), "{e}");
    }
}

#[test]
fn link_antigo_depois_de_linha_em_branco_nao_some() {
    let r = base();
    let curto = |id: &str| ["cla", "ude.ai/share/", id].concat();
    r.escrever("a.md", format!("x\n\n{}\n", curto("0a1b2c3d4e5f")));
    r.commit("um");
    r.escrever("a.md", format!("x\n\n{}\n", curto("ffff0000aaaa")));
    r.commit("dois");
    let s = rodar(&r);
    let l = da_regra(&s, "ai-traces.conversation-link");
    assert_eq!(l.len(), 2, "{:?}", s.criticas);
    assert!(l.iter().all(|c| c.local.linha == Some(3)), "{l:?}");
}
