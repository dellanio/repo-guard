//! Validador `metadata`, sobre imagens e PDFs sintéticos montados aqui.

mod comum;

use comum::RepoTeste;
use repoguard::conectores::{Metadados, todos};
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
    Metadados.executar(&contexto(escopo, vis)).unwrap()
}

fn rodar(r: &RepoTeste) -> SaidaValidador {
    rodar_com(r, Visibilidade::Publica)
}

fn da_regra<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

/// JPEG com um APP1 EXIF que tem só o IFD de GPS (latitude e longitude).
fn jpeg_com_gps(grau: u32) -> Vec<u8> {
    let mut t = b"II*\0".to_vec();
    t.extend(8u32.to_le_bytes());
    // IFD0: 1 entrada (ponteiro GPS) -> GPS IFD em 8 + 2 + 12 + 4 = 26.
    t.extend(1u16.to_le_bytes());
    t.extend(0x8825u16.to_le_bytes());
    t.extend(4u16.to_le_bytes());
    t.extend(1u32.to_le_bytes());
    t.extend(26u32.to_le_bytes());
    t.extend(0u32.to_le_bytes());
    // GPS IFD: 2 entradas, dados em 26 + 2 + 24 + 4 = 56.
    t.extend(2u16.to_le_bytes());
    for (i, tag) in [0x0002u16, 0x0004].iter().enumerate() {
        t.extend(tag.to_le_bytes());
        t.extend(5u16.to_le_bytes());
        t.extend(3u32.to_le_bytes());
        t.extend((56 + 24 * i as u32).to_le_bytes());
    }
    t.extend(0u32.to_le_bytes());
    for _ in 0..2 {
        for n in [grau, grau.min(1) * 30, 0] {
            t.extend(n.to_le_bytes());
            t.extend(1u32.to_le_bytes());
        }
    }
    let mut app1 = b"Exif\0\0".to_vec();
    app1.extend(t);
    let mut v = vec![0xFF, 0xD8, 0xFF, 0xE1];
    v.extend(((app1.len() + 2) as u16).to_be_bytes());
    v.extend(app1);
    v.extend([0xFF, 0xDA, 0, 2, 0xFF, 0xD9]);
    v
}

fn pdf_com_autor(autor: &str) -> Vec<u8> {
    format!("%PDF-1.4\n1 0 obj\n<< /Author ({autor}) >>\nendobj\n%%EOF\n").into_bytes()
}

fn png_limpo() -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    for (t, d) in [(&b"IHDR"[..], &[0u8; 13][..]), (b"IEND", &[])] {
        v.extend((d.len() as u32).to_be_bytes());
        v.extend(t);
        v.extend(d);
        v.extend([0, 0, 0, 0]);
    }
    v
}

fn base() -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# Projeto\n");
    r.commit("base");
    r
}

#[test]
fn registrado_em_todos() {
    assert!(todos().iter().any(|x| x.id() == "metadata"));
}

#[test]
fn spec_imagem_com_gps_no_exif() {
    let r = base();
    r.escrever("fotos/praia.jpg", jpeg_com_gps(23));
    r.commit("foto");
    let s = rodar(&r);
    let g = da_regra(&s, "metadata.gps");
    assert_eq!(g.len(), 1, "{:?}", s.criticas);
    assert_eq!(g[0].local.arquivo.as_deref(), Some("fotos/praia.jpg"));
    assert_eq!(g[0].local.grupo, Grupo::Rastreado);
    assert_eq!(g[0].local.linha, None);
    assert_eq!(g[0].evidencia.em(Idioma::En), "[REDACTED:gps]");
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

#[test]
fn pdf_apagado_continua_no_historico() {
    let r = base();
    r.escrever("manual.pdf", pdf_com_autor("Fulano de Tal"));
    let c = r.commit("pdf");
    r.remover("manual.pdf");
    r.commit("remove");
    let s = rodar(&r);
    let a = da_regra(&s, "metadata.author-serial-or-path");
    assert_eq!(a.len(), 1, "{:?}", s.criticas);
    assert_eq!(a[0].local.grupo, Grupo::Historico);
    assert_eq!(a[0].local.commit.as_deref(), Some(c.as_str()));
    assert_eq!(a[0].evidencia.em(Idioma::En), "[REDACTED:author]");
}

#[test]
fn mesma_imagem_na_arvore_e_no_historico_vira_uma() {
    let r = RepoTeste::novo();
    r.escrever("a.jpg", jpeg_com_gps(23));
    r.commit("um");
    let mut outra = jpeg_com_gps(23);
    outra.extend([0, 0]);
    r.escrever("a.jpg", outra);
    r.commit("dois");
    let s = rodar(&r);
    assert_eq!(da_regra(&s, "metadata.gps").len(), 1, "{:?}", s.criticas);
}

#[test]
fn malformado_vira_nao_verificado_parcial() {
    let r = base();
    r.escrever(
        "quebrada.png",
        "version https://git-lfs.github.com/spec/v1\n",
    );
    r.escrever("b.jpg", jpeg_com_gps(10));
    r.commit("c");
    let s = rodar(&r);
    assert_eq!(da_regra(&s, "metadata.gps").len(), 1);
    assert!(
        s.cobertura
            .fora
            .iter()
            .any(|f| f.o_que.em(Idioma::En) == "quebrada.png"
                && f.motivo.chave() == "metadata.malformed"),
        "{:?}",
        s.cobertura.fora
    );
    let nv = s
        .nao_verificados
        .iter()
        .find(|n| n.o_que.codigo() == Some("metadata.unread_items"))
        .expect("parcial");
    assert_eq!(nv.como_resolver.chave(), "metadata.fix_unread_items");
}

#[test]
fn pdf_cifrado_vira_nao_suportado() {
    let r = base();
    r.escrever("c.pdf", "%PDF-1.4\n1 0 obj\n<< /Encrypt 2 0 R >>\nendobj\n");
    r.commit("c");
    let s = rodar(&r);
    assert!(
        s.cobertura
            .fora
            .iter()
            .any(|f| f.motivo.chave() == "metadata.unsupported")
    );
    assert!(!s.nao_verificados.is_empty());
}

#[test]
fn lembrete_de_print_em_publico() {
    let r = RepoTeste::novo();
    r.escrever(
        "README.md",
        "# P\n\n![tela](./img/tela.png)\n<img src=\"assets/logo.webp\" width=\"9\">\n\
         ![fora](https://exemplo.invalid/x.png)\n![ausente](nao/existe.png)\n",
    );
    r.escrever("img/tela.png", png_limpo());
    r.escrever("assets/logo.webp", b"RIFF\x04\0\0\0WEBP");
    r.escrever("docs/guia/passo.jpg", jpeg_com_gps(0));
    r.escrever("outra/nao.png", png_limpo());
    r.commit("imagens");
    let s = rodar(&r);
    let mut lembretes: Vec<String> = s
        .conferir_a_mao
        .iter()
        .filter(|c| c.motivo.chave() == "metadata.review_screenshot")
        .filter_map(|c| c.arquivo.clone())
        .collect();
    lembretes.sort();
    assert_eq!(
        lembretes,
        vec!["assets/logo.webp", "docs/guia/passo.jpg", "img/tela.png"]
    );
    let s = rodar_com(&r, Visibilidade::Privada);
    assert!(s.conferir_a_mao.is_empty(), "{:?}", s.conferir_a_mao);
}

#[test]
fn lembretes_acima_de_50_viram_um_item_com_a_contagem() {
    let r = base();
    for i in 0..55 {
        r.escrever(&format!("docs/p{i:02}.png"), png_limpo());
    }
    r.commit("muitas");
    let s = rodar(&r);
    let por_arquivo = s
        .conferir_a_mao
        .iter()
        .filter(|c| c.motivo.chave() == "metadata.review_screenshot")
        .count();
    assert_eq!(por_arquivo, 50);
    let resto: Vec<_> = s
        .conferir_a_mao
        .iter()
        .filter(|c| c.motivo.chave() == "metadata.too_many_screenshots")
        .collect();
    assert_eq!(resto.len(), 1);
    assert_eq!(resto[0].motivo.contagem(), Some(5));
}

#[test]
fn historico_raso_e_sem_git_parciais() {
    let r = base();
    r.escrever("a.jpg", jpeg_com_gps(23));
    r.commit("dois");
    let raso = r.clonar_raso();
    let s = rodar(&raso);
    let nv = s
        .nao_verificados
        .iter()
        .find(|n| n.o_que.codigo() == Some("scope.history"))
        .expect("parcial de histórico");
    assert_eq!(nv.validador, "metadata");
    assert_eq!(nv.motivo.chave(), "history.shallow");
    assert_eq!(da_regra(&s, "metadata.gps").len(), 1);

    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.jpg"), jpeg_com_gps(23)).unwrap();
    let escopo = montar_escopo(d.path(), &[]).unwrap();
    let s = Metadados
        .executar(&contexto(escopo, Visibilidade::Publica))
        .unwrap();
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "history.no_git")
    );
    assert_eq!(da_regra(&s, "metadata.gps").len(), 1);
}

#[test]
fn repositorio_sem_imagens_fica_ok() {
    let r = base();
    r.escrever("src/main.rs", "fn main() {}\n");
    r.commit("c");
    let s = rodar_com(&r, Visibilidade::Privada);
    assert!(s.criticas.is_empty());
    assert!(s.nao_verificados.is_empty());
    assert!(s.cobertura.itens_varridos > 0);
}

#[test]
fn imagem_limpa_nao_acusa() {
    let r = base();
    r.escrever("a.png", png_limpo());
    r.escrever("b.jpg", jpeg_com_gps(0));
    r.commit("c");
    let s = rodar_com(&r, Visibilidade::Privada);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}
