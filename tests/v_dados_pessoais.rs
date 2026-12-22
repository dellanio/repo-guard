//! Validador `personal-data`. Valores sensíveis são montados em tempo de execução para a auto-varredura
//! não acusar estes testes; literais completos só aparecem onde o detector deve ignorar.

mod comum;

use comum::RepoTeste;
use repoguard::conectores::{DadosPessoais, todos};
use repoguard::config::{ConfigProjeto, Denylist};
use repoguard::escopo::montar_escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Critica, Grupo, Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};

fn ctx(r: &RepoTeste, vis: Visibilidade, denylist: Option<Denylist>) -> Contexto {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    contexto(escopo, vis, denylist)
}

fn contexto(
    escopo: repoguard::escopo::Escopo,
    visibilidade: Visibilidade,
    denylist: Option<Denylist>,
) -> Contexto {
    Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade,
        config: ConfigProjeto::default(),
        denylist,
    }
}

fn rodar(r: &RepoTeste) -> SaidaValidador {
    rodar_com(r, Visibilidade::Publica, None)
}

fn rodar_com(r: &RepoTeste, vis: Visibilidade, d: Option<Denylist>) -> SaidaValidador {
    DadosPessoais.executar(&ctx(r, vis, d)).unwrap()
}

fn da_regra<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

fn cpf_a() -> String {
    ["529", ".982", ".247-25"].concat()
}
fn cpf_b() -> String {
    ["111", ".444", ".777-35"].concat()
}
fn email(n: &str) -> String {
    [n, "@empresa", ".com"].concat()
}
fn pix(sufixo: &str) -> String {
    ["chave ", "pix ", "123e4567-e89b-42d3-a456-42661417", sufixo].concat()
}
fn ip(final_: &str) -> String {
    ["100.101", ".102.", final_].concat()
}
fn caminho_win(nome: &str) -> String {
    ["C:\\Us", "ers\\", nome, "\\proj"].concat()
}
fn telefone() -> String {
    ["(11) 98765", "-4321"].concat()
}

fn base() -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", "oi");
    r.commit("base");
    r
}

#[test]
fn registrado_em_todos() {
    assert!(todos().iter().any(|x| x.id() == "personal-data"));
}

#[test]
fn spec_modo_open_source() {
    let r = base();
    r.escrever(
        "antigo.txt",
        format!(
            "{}\n{}\n{}\n{}\n",
            cpf_b(),
            pix("4001"),
            ip("104"),
            caminho_win("beltrano")
        ),
    );
    r.commit("antigo");
    r.remover("antigo.txt");
    r.commit("remove");
    r.escrever(
        "dados.txt",
        format!(
            "{}\n{}\n{}\n{}\n",
            cpf_a(),
            pix("4000"),
            ip("103"),
            caminho_win("fulano")
        ),
    );
    r.escrever(
        "app.js.map",
        format!(
            "{{\"sources\":[\"{}\"]}}",
            caminho_win("sicrano").replace('\\', "\\\\")
        ),
    );
    r.commit("atual");
    let s = rodar(&r);
    for regra in [
        "personal-data.tax-id",
        "personal-data.pix-key",
        "personal-data.private-ip",
        "personal-data.user-path",
    ] {
        let c = da_regra(&s, regra);
        assert!(
            c.iter().any(|c| c.local.grupo == Grupo::Rastreado),
            "{regra}: {:?}",
            s.criticas
        );
        assert!(
            c.iter().any(|c| c.local.grupo == Grupo::Historico
                && c.local.arquivo.as_deref() == Some("antigo.txt")
                && c.local.commit.is_some()),
            "{regra}: {:?}",
            s.criticas
        );
    }
    let mapa: Vec<_> = da_regra(&s, "personal-data.user-path")
        .into_iter()
        .filter(|c| c.local.arquivo.as_deref() == Some("app.js.map"))
        .collect();
    assert_eq!(mapa.len(), 1);
}

#[test]
fn termo_da_denylist_no_readme() {
    let r = RepoTeste::novo();
    r.escrever("README.md", "contém Projeto-Secreto aqui");
    r.commit("base");
    let d = Denylist {
        literais: vec!["Projeto-Secreto".into()],
        ..Default::default()
    };
    let s = rodar_com(&r, Visibilidade::Publica, Some(d));
    let c = da_regra(&s, "personal-data.private-term");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].evidencia.em(Idioma::En), "[REDACTED:denylist]");
    assert!(s.nao_verificados.is_empty());
}

#[test]
fn nota_e_mensagem_de_commit_acusam() {
    let r = base();
    r.escrever("b.txt", "b");
    r.commit(&format!("fix de {}", email("ana")));
    r.nota(&format!("contato {}", email("bia")));
    let s = rodar(&r);
    let c = da_regra(&s, "personal-data.email");
    assert_eq!(c.len(), 2, "{:?}", s.criticas);
    assert!(c.iter().any(|c| c.local.grupo == Grupo::Notes));
    assert!(
        c.iter()
            .any(|c| c.local.grupo == Grupo::Historico && c.local.arquivo.is_none())
    );
}

#[test]
fn mensagem_de_tag_acusa() {
    let r = base();
    r.tag_anotada("v1", &format!("release, ligar {}", telefone()));
    let s = rodar(&r);
    let c = da_regra(&s, "personal-data.phone");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.commit.as_deref(), Some("v1"));
    assert_eq!(c[0].local.arquivo, None);
}

#[test]
fn mesmo_valor_na_arvore_e_no_historico_vira_uma() {
    let r = RepoTeste::novo();
    r.escrever("README.md", format!("fale com {}", email("ana")));
    r.commit("um");
    r.escrever("README.md", format!("fale com {} hoje", email("ana")));
    r.commit("dois");
    let s = rodar(&r);
    let c = da_regra(&s, "personal-data.email");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.grupo, Grupo::Rastreado);
}

#[test]
fn fixture_vira_real_data_in_fixture() {
    let r = base();
    r.escrever("tests/dados.json", format!("{{\"doc\":\"{}\"}}", cpf_a()));
    r.commit("fixture");
    let s = rodar(&r);
    assert_eq!(
        da_regra(&s, "personal-data.real-data-in-fixture").len(),
        1,
        "{:?}",
        s.criticas
    );
    assert!(da_regra(&s, "personal-data.tax-id").is_empty());
}

#[test]
fn crlf_e_latin1() {
    let r = base();
    let mut b = b"a\r\nb\r\n".to_vec();
    b.extend(cpf_a().bytes());
    b.extend(b"\r\ncaf\xE9\r\n");
    r.escrever("dados.txt", b);
    r.commit("crlf");
    let s = rodar(&r);
    let c = da_regra(&s, "personal-data.tax-id");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, Some(3));
}

#[test]
fn limite_de_200_por_regra() {
    let r = base();
    let texto: String = (0..250)
        .map(|i| format!("{}\n", email(&format!("u{i}"))))
        .collect();
    r.escrever("lista.txt", texto);
    r.commit("muitos");
    let s = rodar(&r);
    assert_eq!(da_regra(&s, "personal-data.email").len(), 200);
    let m: Vec<_> = s
        .conferir_a_mao
        .iter()
        .filter(|c| c.o_que.em(Idioma::En) == "personal-data.email")
        .collect();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].motivo.chave(), "personal-data.too_many_findings");
}

#[test]
fn publico_sem_denylist_e_nao_verificado_parcial() {
    let r = base();
    r.escrever("a.txt", cpf_a());
    r.commit("a");
    let s = rodar(&r);
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "personal-data.denylist_missing")
    );
    assert_eq!(da_regra(&s, "personal-data.tax-id").len(), 1);
}

#[test]
fn publico_com_denylist_so_de_emails_e_nao_verificado() {
    let r = base();
    let d = Denylist {
        allowed_git_emails: vec!["*@users.noreply.github.com".into()],
        ..Default::default()
    };
    let s = rodar_com(&r, Visibilidade::Publica, Some(d));
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "personal-data.denylist_missing")
    );
}

#[test]
fn privado_sem_denylist_pode_ser_ok() {
    let r = base();
    let s = rodar_com(&r, Visibilidade::Privada, None);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    assert!(s.criticas.is_empty());
    assert!(s.cobertura.itens_varridos > 0);
}

#[test]
fn historico_raso_e_sem_git_parciais() {
    let r = base();
    r.escrever("a.txt", "a");
    r.commit("dois");
    let raso = r.clonar_raso();
    let s = rodar(&raso);
    let nv = s
        .nao_verificados
        .iter()
        .find(|n| n.o_que.codigo() == Some("scope.history"))
        .expect("parcial de histórico");
    assert_eq!(nv.validador, "personal-data");
    assert_eq!(nv.motivo.chave(), "history.shallow");
    assert_eq!(nv.como_resolver.chave(), "history.fix_shallow");
    assert!(s.cobertura.itens_varridos > 0);

    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.txt"), cpf_a()).unwrap();
    let escopo = montar_escopo(d.path(), &[]).unwrap();
    let c = contexto(escopo, Visibilidade::Publica, None);
    let s = DadosPessoais.executar(&c).unwrap();
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "history.no_git")
    );
    assert_eq!(da_regra(&s, "personal-data.tax-id").len(), 1);
}

#[test]
fn arquivo_acima_do_limite_vira_nao_verificado_parcial() {
    let r = base();
    r.escrever("grande.txt", vec![b'a'; 6 * 1024 * 1024]);
    let s = rodar(&r);
    assert!(!s.cobertura.fora.is_empty());
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.o_que.codigo() == Some("personal-data.unread_items"))
    );
}

#[test]
fn repositorio_limpo_sem_falso_positivo() {
    let r = RepoTeste::novo();
    r.escrever(
        "README.md",
        "contato example@example.com e noreply@github.com\nhost 127.0.0.1\nrede 10.0.0.0/8\n\
         pasta C:\\Users\\name\nhttps://api.github.com/users/x\n",
    );
    r.commit("base");
    let s = rodar(&r);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn dois_valores_na_mesma_linha_da_arvore_nao_reaparecem_no_historico() {
    let r = RepoTeste::novo();
    r.escrever("README.md", format!("{} e {}", email("ana"), email("bia")));
    r.commit(&format!("contatos {} {}", email("ana"), email("bia")));
    let s = rodar(&r);
    let c = da_regra(&s, "personal-data.email");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.grupo, Grupo::Rastreado);
}

#[test]
fn email_ignorado_nunca_vira_fixture() {
    let r = RepoTeste::novo();
    r.escrever(
        "tests/dados.txt",
        "eu@users.noreply.github.com\na@exemplo.com\n",
    );
    r.commit("c");
    let s = rodar(&r);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn ref_quebrada_vira_nao_verificado_parcial() {
    let r = base();
    r.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/nao-existe",
    ]);
    let s = rodar_com(&r, Visibilidade::Privada, None);
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.o_que.codigo() == Some("personal-data.unread_items")
                && n.como_resolver.chave() == "personal-data.fix_unread_items"),
        "{:?}",
        s.nao_verificados
    );
    assert!(!s.cobertura.fora.is_empty());
}

#[test]
fn email_em_lockfile_nao_acusa_mas_no_manifesto_e_em_authors_sim() {
    let r = base();
    let linha = format!("authors = [\"{}\"]\n", email("jane"));
    r.escrever("Cargo.lock", &linha);
    r.escrever("composer.lock", &linha);
    r.escrever("Cargo.toml", &linha);
    r.escrever("AUTHORS", format!("{}\n", email("jane")));
    r.commit("manifestos");
    let s = rodar(&r);
    let achados: Vec<_> = da_regra(&s, "personal-data.email")
        .iter()
        .filter_map(|c| c.local.arquivo.clone())
        .collect();
    assert!(achados.iter().any(|a| a == "Cargo.toml"), "{achados:?}");
    assert!(achados.iter().any(|a| a == "AUTHORS"), "{achados:?}");
    assert!(!achados.iter().any(|a| a.ends_with(".lock")), "{achados:?}");
}

#[test]
fn email_so_em_lockfile_no_historico_nao_acusa() {
    let r = base();
    r.escrever("package-lock.json", format!("\"{}\"\n", email("maint")));
    r.commit("lock");
    r.remover("package-lock.json");
    r.commit("remove");
    let s = rodar(&r);
    assert!(da_regra(&s, "personal-data.email").is_empty());
}

#[test]
fn caminho_em_imagem_e_do_metadata_mas_em_pdf_e_do_personal_data() {
    let r = base();
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\0".to_vec();
    png.extend(caminho_win("fulano").bytes());
    r.escrever("docs/print.png", &png);
    r.escrever(
        "manual.PDF",
        format!("%PDF-1.4\n/Title ({})\n", caminho_win("beltrano")),
    );
    r.escrever("notas.txt", caminho_win("sicrano"));
    r.commit("arquivos");
    let s = rodar(&r);
    let mut achados: Vec<_> = da_regra(&s, "personal-data.user-path")
        .iter()
        .filter_map(|c| c.local.arquivo.clone())
        .collect();
    achados.sort();
    achados.dedup();
    assert_eq!(
        achados,
        vec!["manual.PDF".to_string(), "notas.txt".to_string()],
        "{:?}",
        s.criticas
    );
}

#[test]
fn pdf_com_caminho_fora_do_info_e_acusado() {
    let r = base();
    let figura = ["C:/Us", "ers/joana/figs/plot.pdf"].concat();
    let link = ["file:///C:/Us", "ers/joana/docs/rascunho.docx"].concat();
    r.escrever(
        "artigo.pdf",
        format!(
            "%PDF-1.5\n5 0 obj\n<< /PTEX.FileName ({figura}) >>\nendobj\n\
             6 0 obj\n<< /S /URI /URI ({link}) >>\nendobj\n%%EOF\n"
        ),
    );
    r.commit("artigo");
    let s = rodar(&r);
    let achados = da_regra(&s, "personal-data.user-path");
    assert!(
        achados
            .iter()
            .any(|c| c.local.arquivo.as_deref() == Some("artigo.pdf")),
        "{:?}",
        s.criticas
    );
}

/// Texto em UTF-16 com BOM, como o `>` do PowerShell 5.1 grava.
fn utf16(texto: &str, le: bool) -> Vec<u8> {
    let mut b = if le {
        vec![0xFF, 0xFE]
    } else {
        vec![0xFE, 0xFF]
    };
    for u in texto.encode_utf16() {
        b.extend(if le { u.to_le_bytes() } else { u.to_be_bytes() });
    }
    b
}

#[test]
fn utf16_com_bom_e_lido_na_arvore_e_no_historico() {
    let r = base();
    r.escrever(
        "apagado.csv",
        utf16(&format!("nome,cpf\r\n\r\nx,{}\r\n", cpf_b()), false),
    );
    r.commit("antigo");
    r.remover("apagado.csv");
    r.escrever(
        "dados.csv",
        utf16(
            &format!("nome,cpf\r\nProjeto-Secreto,{}\r\n", cpf_a()),
            true,
        ),
    );
    r.commit("novo");
    let d = Denylist {
        literais: vec!["Projeto-Secreto".into()],
        ..Default::default()
    };
    let s = rodar_com(&r, Visibilidade::Publica, Some(d));
    let c = da_regra(&s, "personal-data.tax-id");
    assert_eq!(c.len(), 2, "{:?}", s.criticas);
    assert!(
        c.iter()
            .any(|c| c.local.grupo == Grupo::Rastreado && c.local.linha == Some(2))
    );
    assert!(
        c.iter()
            .any(|c| c.local.grupo == Grupo::Historico && c.local.linha == Some(3))
    );
    let t = da_regra(&s, "personal-data.private-term");
    assert_eq!(t.len(), 1, "{:?}", s.criticas);
    assert_eq!(t[0].local.linha, Some(2));
}
