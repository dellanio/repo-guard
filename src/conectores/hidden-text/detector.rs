//! Detector puro de caracteres invisíveis e bidirecionais. Devolve só o nome do caractere, a linha e a
//! quantidade: o texto ao redor nunca sai daqui. O tempo é linear no tamanho do texto.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Regra {
    Bidi,
    Invisivel,
    LarguraZero,
}

/// No máximo um por regra: a primeira linha, o nome do primeiro caractere e o total no texto.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Achado {
    pub regra: Regra,
    pub caractere: &'static str,
    pub linha: u32,
    pub quantidade: u32,
}

const NOME_TAG: &str = "TAG CHARACTER (U+E0000..U+E007F)";
const NOME_SELETOR: &str = "VARIATION SELECTOR (U+FE00..U+FE0F, U+E0100..U+E01EF)";
/// A partir de quantos seletores de variação seguidos há texto escondido neles.
const SELETORES_SEGUIDOS: usize = 8;
const BANDEIRA: char = '\u{1F3F4}';
const FIM_DE_BANDEIRA: char = '\u{E007F}';

fn nome_bidi(c: char) -> Option<&'static str> {
    Some(match c {
        '\u{202A}' => "LEFT-TO-RIGHT EMBEDDING (U+202A)",
        '\u{202B}' => "RIGHT-TO-LEFT EMBEDDING (U+202B)",
        '\u{202C}' => "POP DIRECTIONAL FORMATTING (U+202C)",
        '\u{202D}' => "LEFT-TO-RIGHT OVERRIDE (U+202D)",
        '\u{202E}' => "RIGHT-TO-LEFT OVERRIDE (U+202E)",
        '\u{2066}' => "LEFT-TO-RIGHT ISOLATE (U+2066)",
        '\u{2067}' => "RIGHT-TO-LEFT ISOLATE (U+2067)",
        '\u{2068}' => "FIRST STRONG ISOLATE (U+2068)",
        '\u{2069}' => "POP DIRECTIONAL ISOLATE (U+2069)",
        _ => return None,
    })
}

fn eh_tag(c: char) -> bool {
    matches!(c, '\u{E0000}'..='\u{E007F}')
}

fn eh_seletor(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// U+200C e U+200D: legítimos em emoji e em escritas que os usam, suspeitos entre letras latinas.
fn eh_juntor(c: char) -> bool {
    matches!(c, '\u{200C}' | '\u{200D}')
}

fn eh_letra_latina(c: char) -> bool {
    c.is_alphabetic()
        && matches!(c, '\0'..='\u{7F}' | '\u{C0}'..='\u{24F}' | '\u{1E00}'..='\u{1EFF}')
}

/// Quantos caracteres seguidos a partir de `i` satisfazem `f`.
fn sequencia(texto: &[char], i: usize, f: fn(char) -> bool) -> usize {
    texto[i..].iter().take_while(|&&c| f(c)).count()
}

/// Tamanho da bandeira de subdivisão que começa em `i`: U+1F3F4, de 3 a 6 tags de `[a-z0-9]` e U+E007F.
/// Qualquer outra forma não é bandeira, e as tags dela contam.
fn bandeira(texto: &[char], i: usize) -> Option<usize> {
    if texto[i] != BANDEIRA {
        return None;
    }
    let letras = texto[i + 1..]
        .iter()
        .take(7)
        .take_while(|&&c| matches!(c, '\u{E0030}'..='\u{E0039}' | '\u{E0061}'..='\u{E007A}'))
        .count();
    let fecha = texto.get(i + 1 + letras) == Some(&FIM_DE_BANDEIRA);
    ((3..=6).contains(&letras) && fecha).then_some(letras + 2)
}

#[derive(Default)]
struct Contagem([Option<Achado>; 3]);

impl Contagem {
    fn somar(&mut self, regra: Regra, caractere: &'static str, linha: u32, quantidade: usize) {
        let a = self.0[regra as usize].get_or_insert(Achado {
            regra,
            caractere,
            linha,
            quantidade: 0,
        });
        a.quantidade = a
            .quantidade
            .saturating_add(u32::try_from(quantidade).unwrap_or(u32::MAX));
    }
}

/// Os achados do texto, no máximo um por regra, na ordem de [`Regra`].
pub fn detectar(texto: &str) -> Vec<Achado> {
    // Todo caractere procurado fica fora do ASCII.
    if texto.is_ascii() {
        return Vec::new();
    }
    let texto: Vec<char> = texto.chars().collect();
    let mut c = Contagem::default();
    let mut linha = 1u32;
    let mut i = 0;
    while i < texto.len() {
        let atual = texto[i];
        let mut passo = 1;
        if atual == '\n' {
            linha = linha.saturating_add(1);
        } else if let Some(nome) = nome_bidi(atual) {
            c.somar(Regra::Bidi, nome, linha, 1);
        } else if let Some(n) = bandeira(&texto, i) {
            passo = n;
        } else if eh_tag(atual) {
            c.somar(Regra::Invisivel, NOME_TAG, linha, 1);
        } else if eh_seletor(atual) {
            passo = sequencia(&texto, i, eh_seletor);
            if passo >= SELETORES_SEGUIDOS {
                c.somar(Regra::Invisivel, NOME_SELETOR, linha, passo);
            }
        } else if eh_juntor(atual) {
            passo = sequencia(&texto, i, eh_juntor);
            let antes = i.checked_sub(1).map(|j| texto[j]);
            let depois = texto.get(i + passo).copied();
            if antes.is_some_and(eh_letra_latina) && depois.is_some_and(eh_letra_latina) {
                let nome = if atual == '\u{200C}' {
                    "ZERO WIDTH NON-JOINER (U+200C)"
                } else {
                    "ZERO WIDTH JOINER (U+200D)"
                };
                c.somar(Regra::LarguraZero, nome, linha, passo);
            }
        } else if atual == '\u{200B}' {
            c.somar(Regra::LarguraZero, "ZERO WIDTH SPACE (U+200B)", linha, 1);
        } else if atual == '\u{2060}' {
            c.somar(Regra::LarguraZero, "WORD JOINER (U+2060)", linha, 1);
        } else if atual == '\u{FEFF}' && i > 0 {
            // Na posição 0 é o BOM do arquivo.
            c.somar(
                Regra::LarguraZero,
                "ZERO WIDTH NO-BREAK SPACE (U+FEFF)",
                linha,
                1,
            );
        }
        i += passo;
    }
    c.0.into_iter().flatten().collect()
}
