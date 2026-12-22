//! Validador `hidden-text`. Todo caractere invisível é escrito como escape `\u{...}`, para que o próprio
//! repositório não tenha nenhum deles.

mod comum;

use comum::RepoTeste;
use repoguard::conectores::texto_invisivel::detector::{Achado, Regra, detectar};
use repoguard::conectores::{TextoInvisivel, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::{ROTULO_INDICE, montar_escopo};
use repoguard::modelo::{Critica, Grupo, Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};

fn regras(texto: &str) -> Vec<Regra> {
    detectar(texto).iter().map(|a| a.regra).collect()
}

fn um(texto: &str) -> Achado {
    let mut v = detectar(texto);
    assert_eq!(v.len(), 1, "{texto:?}: {v:?}");
    v.remove(0)
}

fn tags(texto: &str) -> String {
    texto
        .chars()
        .map(|c| char::from_u32(0xE0000 + c as u32).unwrap())
        .collect()
}

#[test]
fn bidi_e_achado() {
    for (c, nome) in [
        ('\u{202A}', "LEFT-TO-RIGHT EMBEDDING (U+202A)"),
        ('\u{202B}', "RIGHT-TO-LEFT EMBEDDING (U+202B)"),
        ('\u{202C}', "POP DIRECTIONAL FORMATTING (U+202C)"),
        ('\u{202D}', "LEFT-TO-RIGHT OVERRIDE (U+202D)"),
        ('\u{202E}', "RIGHT-TO-LEFT OVERRIDE (U+202E)"),
        ('\u{2066}', "LEFT-TO-RIGHT ISOLATE (U+2066)"),
        ('\u{2067}', "RIGHT-TO-LEFT ISOLATE (U+2067)"),
        ('\u{2068}', "FIRST STRONG ISOLATE (U+2068)"),
        ('\u{2069}', "POP DIRECTIONAL ISOLATE (U+2069)"),
    ] {
        let a = um(&format!("a{c}b"));
        assert_eq!((a.regra, a.caractere), (Regra::Bidi, nome));
    }
    let a = um("a\nb\u{202E}c\u{202C}");
    assert_eq!(a.regra, Regra::Bidi);
    assert_eq!(a.linha, 2);
    assert_eq!(a.quantidade, 2);
    assert_eq!(a.caractere, "RIGHT-TO-LEFT OVERRIDE (U+202E)");
}

#[test]
fn tags_e_seletores_sao_carga() {
    let a = um("x\u{E0041}");
    assert_eq!(a.regra, Regra::Invisivel);
    assert_eq!(a.caractere, "TAG CHARACTER (U+E0000..U+E007F)");
    let seletores = [
        '\u{FE00}',
        '\u{FE0F}',
        '\u{E0100}',
        '\u{E01EF}',
        '\u{FE01}',
        '\u{E0101}',
        '\u{FE02}',
        '\u{E0102}',
    ];
    let oito: String = seletores.iter().collect();
    let a = um(&format!("x{oito}"));
    assert_eq!(a.regra, Regra::Invisivel);
    assert_eq!(a.quantidade, 8);
    assert_eq!(
        a.caractere,
        "VARIATION SELECTOR (U+FE00..U+FE0F, U+E0100..U+E01EF)"
    );
    let sete: String = seletores[..7].iter().collect();
    assert!(detectar(&format!("x{sete}")).is_empty());
    // Duas sequências curtas separadas não somam.
    assert!(detectar(&format!("x{sete}y{sete}")).is_empty());
}

#[test]
fn bandeira_so_passa_no_formato_exato() {
    let bandeira = |meio: &str| format!("\u{1F3F4}{}\u{E007F}", tags(meio));
    for meio in ["usa", "gbeng", "gbsct1"] {
        assert!(detectar(&bandeira(meio)).is_empty(), "{meio}");
    }
    let longa = um(&bandeira(&"a".repeat(40)));
    assert_eq!(longa.regra, Regra::Invisivel);
    assert_eq!(longa.quantidade, 41);
    assert_eq!(regras(&bandeira("ab")), [Regra::Invisivel]);
    assert_eq!(regras(&bandeira("abcdefg")), [Regra::Invisivel]);
    assert_eq!(regras(&bandeira("GBENG")), [Regra::Invisivel]);
    let sem_fim = format!("\u{1F3F4}{}", tags("gbeng"));
    assert_eq!(regras(&sem_fim), [Regra::Invisivel]);
    // O que vem depois de uma bandeira válida continua contando.
    let a = um(&format!("{}{}", bandeira("gbeng"), tags("xy")));
    assert_eq!(a.quantidade, 2);
}

#[test]
fn largura_zero() {
    for (c, nome) in [
        ('\u{200B}', "ZERO WIDTH SPACE (U+200B)"),
        ('\u{2060}', "WORD JOINER (U+2060)"),
        ('\u{FEFF}', "ZERO WIDTH NO-BREAK SPACE (U+FEFF)"),
    ] {
        let a = um(&format!("a b{c} c"));
        assert_eq!((a.regra, a.caractere), (Regra::LarguraZero, nome));
    }
    assert_eq!(regras("a\u{200D}\u{E9}"), [Regra::LarguraZero]);
    assert_eq!(regras("a\u{200C}b"), [Regra::LarguraZero]);
    assert_eq!(um("a\u{200C}\u{200D}\u{200C}b").quantidade, 3);
}

#[test]
fn usos_legitimos_nao_sao_achados() {
    for texto in [
        "\u{FEFF}fn main() {}",
        "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
        "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
        "\u{2764}\u{FE0F}",
        "a\u{200D}",
        "\u{200D}a",
        "",
    ] {
        assert!(detectar(texto).is_empty(), "{texto:?}");
    }
}

#[test]
fn saida_em_ordem_de_regra_com_a_primeira_linha_de_cada_uma() {
    let v = detectar("a\u{200B}\nb\u{E0041}\nc\u{202E}\nd\u{202E}");
    let visto: Vec<(Regra, u32, u32)> =
        v.iter().map(|a| (a.regra, a.linha, a.quantidade)).collect();
    assert_eq!(
        visto,
        [
            (Regra::Bidi, 3, 2),
            (Regra::Invisivel, 2, 1),
            (Regra::LarguraZero, 1, 1)
        ]
    );
}

#[test]
fn entrada_hostil_grande_e_linear() {
    const MIB_5: usize = 5 * 1024 * 1024;
    let repetir = |s: &str| s.repeat(MIB_5 / s.len());
    let n = |s: &str| u32::try_from(MIB_5 / s.len()).unwrap();
    let quase_bandeira = format!("\u{1F3F4}{}", tags("gbsct1"));
    let inicio = std::time::Instant::now();
    assert_eq!(um(&repetir("\u{FE00}")).quantidade, n("\u{FE00}"));
    let juntores = format!("a{}b", repetir("\u{200D}"));
    assert_eq!(um(&juntores).quantidade, n("\u{200D}"));
    assert_eq!(um(&repetir("\u{E0041}")).quantidade, n("\u{E0041}"));
    assert!(detectar(&repetir("\u{1F3F4}")).is_empty());
    assert_eq!(
        um(&repetir(&quase_bandeira)).quantidade,
        6 * n(&quase_bandeira)
    );
    assert!(inicio.elapsed().as_secs() < 30);
}

fn rodar(r: &RepoTeste) -> SaidaValidador {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    TextoInvisivel
        .executar(&Contexto {
            stacks: stack::detectar(&escopo),
            escopo,
            perfil: Perfil::Padrao,
            visibilidade: Visibilidade::Privada,
            config: ConfigProjeto::default(),
            denylist: None,
        })
        .unwrap()
}

fn da_regra<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

#[test]
fn registrado_em_todos() {
    assert!(todos().iter().any(|x| x.id() == "hidden-text"));
}

#[test]
fn arquivo_commit_e_tag_sao_lidos() {
    let r = RepoTeste::novo();
    r.escrever("src/a.rs", "// um\n// \u{202E}dois\n");
    let c = r.commit(&format!("fix: ajuste{}\n", tags("oi")));
    r.tag_anotada("v1", "release\u{200B}");
    r.escrever("solto.txt", "x\u{200B}y\n");
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 4, "{:?}", s.criticas);

    let arvore = da_regra(&s, "hidden-text.bidi-control");
    assert_eq!(arvore.len(), 1);
    assert_eq!(arvore[0].local.grupo, Grupo::Rastreado);
    assert_eq!(arvore[0].local.arquivo.as_deref(), Some("src/a.rs"));
    assert_eq!(arvore[0].local.linha, Some(2));

    let commit = da_regra(&s, "hidden-text.invisible-payload");
    assert_eq!(commit.len(), 1);
    assert_eq!(commit[0].local.grupo, Grupo::Historico);
    assert_eq!(commit[0].local.commit.as_deref(), Some(c.as_str()));
    assert_eq!(commit[0].local.arquivo, None);

    let largura = da_regra(&s, "hidden-text.zero-width");
    assert_eq!(largura.len(), 2);
    assert!(largura.iter().any(|x| {
        x.local.grupo == Grupo::NaoRastreado && x.local.arquivo.as_deref() == Some("solto.txt")
    }));
    assert!(
        largura
            .iter()
            .any(|x| { x.local.commit.as_deref() == Some("v1") && x.local.arquivo.is_none() })
    );
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

#[test]
fn utf16_com_bom_e_lido() {
    let r = RepoTeste::novo();
    let bytes: Vec<u8> = "\u{FEFF}um\r\ndois \u{202E}\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    r.escrever("a.ps1", bytes);
    r.commit("utf16");
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    assert_eq!(s.criticas[0].regra, "hidden-text.bidi-control");
    assert_eq!(s.criticas[0].local.linha, Some(2));
}

#[test]
fn binario_conta_como_item_sem_achado() {
    let r = RepoTeste::novo();
    r.escrever("blob.bin", "\0\u{202E}");
    r.commit("bin");
    let s = rodar(&r);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    assert!(s.cobertura.fora.is_empty(), "{:?}", s.cobertura.fora);
    // O arquivo e a mensagem do commit.
    assert_eq!(s.cobertura.itens_varridos, 2);
}

#[test]
fn arquivo_acima_do_limite_sai_nao_verificado() {
    let r = RepoTeste::novo();
    r.escrever("grande.txt", vec![b'a'; 5 * 1024 * 1024 + 1]);
    r.commit("grande");
    let s = rodar(&r);
    assert_eq!(s.cobertura.fora.len(), 1, "{:?}", s.cobertura.fora);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(s.nao_verificados[0].validador, "hidden-text");
}

#[test]
fn historico_raso_sai_nao_verificado() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("um");
    r.commit("dois");
    let s = rodar(&r.clonar_raso());
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
}

#[test]
fn excedente_de_uma_regra_vai_para_conferir_a_mao() {
    let r = RepoTeste::novo();
    for i in 0..201 {
        r.escrever(&format!("a{i}.txt"), "x\u{200B}");
    }
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 200);
    assert_eq!(s.conferir_a_mao.len(), 1, "{:?}", s.conferir_a_mao);
}

fn scan(r: &RepoTeste, formato: &str) -> String {
    let saida = comum::repoguard()
        .current_dir(r.caminho())
        .env(
            "REPOGUARD_DENYLIST",
            r.caminho().join("nao-existe-denylist.yml"),
        )
        .args(["scan", "--format", formato])
        .output()
        .unwrap();
    String::from_utf8(saida.stdout).unwrap()
}

#[test]
fn traducao_rtl_aceita_waiver_por_arquivo() {
    let r = RepoTeste::novo();
    r.escrever("locales/he.txt", "a\u{202B}b\u{202C}\n");
    r.escrever("src/a.rs", "// \u{202E}\n");
    r.commit("base");
    let expira = (repoguard::scan::hoje_utc() + chrono::Days::new(30)).to_string();
    comum::repoguard()
        .current_dir(r.caminho())
        .args(["waiver", "add", "--rule", "hidden-text.bidi-control"])
        .args(["--file", "locales/he.txt", "--reason", "hebraico"])
        .args(["--author", "dono", "--expires-on", &expira])
        .assert()
        .success();
    let v: serde_json::Value = serde_json::from_str(&scan(&r, "json")).unwrap();
    let mut tipos: Vec<(String, String)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "hidden-text.bidi-control")
        .map(|f| {
            (
                f["file"].as_str().unwrap().to_string(),
                f["type"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    tipos.sort();
    assert_eq!(tipos.len(), 2, "{v}");
    assert_eq!(tipos[0], ("locales/he.txt".into(), "accepted".into()));
    assert_eq!(tipos[1].0, "src/a.rs");
    assert_ne!(tipos[1].1, "accepted", "{v}");
}

#[test]
fn evidencia_nao_traz_o_texto_da_linha() {
    let r = RepoTeste::novo();
    r.escrever("src/a.rs", "// SEGREDO-X \u{202E} SEGREDO-X\n");
    r.commit("base");
    for formato in ["text", "json", "markdown"] {
        let saida = scan(&r, formato);
        assert!(saida.contains("hidden-text.bidi-control"), "{saida}");
        assert!(saida.contains("RIGHT-TO-LEFT OVERRIDE (U+202E)"), "{saida}");
        assert!(!saida.contains("SEGREDO-X"), "{saida}");
        assert!(!saida.contains('\u{202E}'), "{formato}");
    }
}

fn do_indice(s: &SaidaValidador) -> Vec<&Critica> {
    s.criticas
        .iter()
        .filter(|c| c.local.commit.as_deref() == Some(ROTULO_INDICE))
        .collect()
}

#[test]
fn conteudo_preparado_no_indice_e_lido() {
    let r = RepoTeste::novo();
    r.escrever("a.rs", "// limpo\n");
    r.commit("base");
    r.escrever("a.rs", "// um\n// \u{202E}\n");
    r.git(&["add", "a.rs"]);
    r.escrever("a.rs", "// limpo\n");
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    let c = do_indice(&s)[0];
    assert_eq!(c.regra, "hidden-text.bidi-control");
    assert_eq!(c.local.grupo, Grupo::Historico);
    assert_eq!(c.local.arquivo.as_deref(), Some("a.rs"));
    assert_eq!(c.local.linha, Some(2));
}

/// O índice guarda o que já foi commitado e o disco foi limpo sem `git add`: o próximo commit ainda
/// publica o caractere.
#[test]
fn conteudo_no_indice_ja_commitado_e_lido() {
    let r = RepoTeste::novo();
    r.escrever("a.rs", "// \u{202E}\n");
    r.commit("base");
    r.escrever("a.rs", "// limpo\n");
    let s = rodar(&r);
    assert_eq!(do_indice(&s).len(), 1, "{:?}", s.criticas);
}

#[test]
fn mesmo_conteudo_no_indice_e_no_disco_e_um_achado_so() {
    let r = RepoTeste::novo();
    r.escrever("a.rs", "// \u{202E}\n");
    r.git(&["add", "a.rs"]);
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    assert!(do_indice(&s).is_empty());
}

#[test]
fn preparado_acima_do_limite_sai_nao_verificado() {
    let r = RepoTeste::novo();
    r.escrever("g.txt", vec![b'a'; 5 * 1024 * 1024 + 1]);
    r.git(&["add", "g.txt"]);
    r.escrever("g.txt", "pequeno");
    let s = rodar(&r);
    assert_eq!(s.cobertura.fora.len(), 1, "{:?}", s.cobertura.fora);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
}

#[test]
fn clone_raso_com_preparado_nao_sai_limpo() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("um");
    r.commit("dois");
    let raso = r.clonar_raso();
    raso.escrever("a.txt", "x\u{202E}");
    raso.git(&["add", "a.txt"]);
    raso.escrever("a.txt", "a");
    let escopo = montar_escopo(raso.caminho(), &[]).unwrap();
    assert_eq!(escopo.fora.len(), 1, "{:?}", escopo.fora);
    assert_eq!(rodar(&raso).nao_verificados.len(), 1);
}

#[test]
fn nulo_tardio_em_utf8_valido_nao_esconde() {
    let r = RepoTeste::novo();
    let mut b = vec![b'a'; 9000];
    b.extend("\0\u{202E}".as_bytes());
    r.escrever("a.txt", b);
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
}

#[test]
fn nulo_tardio_fora_de_utf8_e_binario() {
    let r = RepoTeste::novo();
    let mut b = vec![b'a'; 9000];
    b.extend("\0\u{202E}".as_bytes());
    b.push(0xFF);
    r.escrever("a.bin", b);
    let s = rodar(&r);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.cobertura.itens_varridos, 1);
    assert!(s.cobertura.fora.is_empty());
}

/// Como o checkout com `core.autocrlf=true`: o índice em LF, o disco em CRLF.
fn indice_lf_disco_crlf(r: &RepoTeste, arquivo: &str, indice: &str, disco: &str) {
    r.escrever(arquivo, indice);
    r.git(&["add", arquivo]);
    r.escrever(arquivo, disco.replace('\n', "\r\n"));
}

#[test]
fn achado_do_indice_igual_ao_do_disco_nao_se_repete() {
    let r = RepoTeste::novo();
    let texto = "um\n// \u{202E}\n";
    indice_lf_disco_crlf(&r, "a.rs", texto, texto);
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    assert!(do_indice(&s).is_empty());
}

#[test]
fn achado_do_indice_diferente_do_disco_fica() {
    let r = RepoTeste::novo();
    indice_lf_disco_crlf(&r, "a.rs", "// \u{202E}\u{202C}\n", "// \u{202E}\n");
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 2, "{:?}", s.criticas);
    assert_eq!(do_indice(&s).len(), 1);
}

#[test]
fn repetido_do_indice_nao_conta_no_excedente() {
    let r = RepoTeste::novo();
    for i in 0..201 {
        indice_lf_disco_crlf(&r, &format!("a{i}.txt"), "x\u{200B}\n", "x\u{200B}\n");
    }
    let s = rodar(&r);
    assert_eq!(s.criticas.len(), 200);
    assert!(do_indice(&s).is_empty());
    assert_eq!(s.conferir_a_mao.len(), 1, "{:?}", s.conferir_a_mao);
    assert_eq!(
        s.conferir_a_mao[0].motivo,
        repoguard::i18n::msg::hidden_text_too_many_findings(1)
    );
}
