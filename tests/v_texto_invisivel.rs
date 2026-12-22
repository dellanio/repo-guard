//! Validador `hidden-text`. Todo caractere invisível é escrito como escape `\u{...}`, para que o próprio
//! repositório não tenha nenhum deles.

use repoguard::conectores::texto_invisivel::detector::{Achado, Regra, detectar};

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
    let inicio = std::time::Instant::now();
    for c in ['\u{FE00}', '\u{200D}', '\u{E0041}', '\u{1F3F4}'] {
        let texto = c.to_string().repeat(5 * 1024 * 1024 / c.len_utf8());
        detectar(&texto);
    }
    assert!(inicio.elapsed().as_secs() < 30);
}
