//! Leitura heurística de `build.gradle` e `build.gradle.kts`, sem executar o Gradle.
//!
//! 1. `limpar`: comentários (`//`, `/* */`) viram espaços, preservando posições e quebras de linha; as
//!    cadeias (`"…"`, `'…'`, `"""…"""`) ficam e são marcadas, para que nada dentro delas conte como código.
//! 2. Blocos: cada `{` fora de cadeia abre um bloco com nome. O nome é o identificador antes do `{`
//!    (`release {`), ou o da chamada (`android.buildTypes {` guarda `android`, `buildTypes`); em
//!    `getByName("release") {`, `named`, `create`, `register` e `maybeCreate`, o nome é a cadeia do argumento.
//! 3. Atribuições: `chave = valor`, `chave valor` (Groovy), `chave(valor)` e `setChave(valor)`. O valor é um
//!    literal (booleano, inteiro, cadeia sem interpolação), uma cadeia interpolada ou uma expressão. Só o
//!    literal é julgado; o resto é "não dá para saber sem executar".
//!
//! Público para o `android-manifest`, que lê daqui o `targetSdk` do módulo.

use regex::Regex;
use std::sync::LazyLock;

/// O valor de uma atribuição.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Valor {
    Booleano(bool),
    Inteiro(u32),
    /// Cadeia literal sem interpolação (o conteúdo nunca vai para o relatório).
    Texto(String),
    /// Cadeia com `$` (Kotlin ou Groovy com aspas duplas): o valor vem de fora.
    Interpolado,
    /// Variável, chamada, catálogo de versões, propriedade: não dá para saber sem executar.
    Expressao,
}

/// Uma atribuição achada: a chave como escrita, a posição (byte) da chave e o valor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atribuicao {
    pub chave: String,
    pub pos: usize,
    pub valor: Valor,
}

#[derive(Clone, Debug)]
struct Bloco {
    /// Os nomes do bloco: o prefixo pontuado e o nome (`android.buildTypes {` → `android`, `buildTypes`).
    nomes: Vec<String>,
    abre: usize,
    fecha: usize,
}

/// Um arquivo Gradle lido.
pub struct Arquivo {
    original: String,
    limpo: String,
    em_cadeia: Vec<bool>,
    blocos: Vec<Bloco>,
}

/// Chamadas cujo argumento de cadeia dá nome ao bloco (`getByName("release") {`).
const CHAMADAS_COM_NOME: &[&str] = &["getByName", "named", "create", "register", "maybeCreate"];

fn eh_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Apaga os comentários (vira espaço, mantendo `\n`) e marca os bytes dentro de cadeias.
fn limpar(texto: &str) -> (String, Vec<bool>) {
    let b = texto.as_bytes();
    let mut out = b.to_vec();
    let mut marca = vec![false; b.len()];
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(b"//") {
            while i < b.len() && b[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
        } else if b[i..].starts_with(b"/*") {
            while i < b.len() && !b[i..].starts_with(b"*/") {
                if b[i] != b'\n' {
                    out[i] = b' ';
                }
                i += 1;
            }
            for _ in 0..2 {
                if i < b.len() {
                    out[i] = b' ';
                    i += 1;
                }
            }
        } else if b[i..].starts_with(b"\"\"\"") || b[i..].starts_with(b"'''") {
            let fim: &[u8] = &b[i..i + 3];
            let fim = fim.to_vec();
            i += 3;
            while i < b.len() && !b[i..].starts_with(&fim) {
                marca[i] = true;
                i += 1;
            }
            i = (i + 3).min(b.len());
        } else if b[i] == b'"' || b[i] == b'\'' {
            let aspa = b[i];
            i += 1;
            while i < b.len() && b[i] != aspa && b[i] != b'\n' {
                marca[i] = true;
                if b[i] == b'\\' && i + 1 < b.len() {
                    marca[i + 1] = true;
                    i += 1;
                }
                i += 1;
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    // Só bytes ASCII de comentário viraram espaço; um caractere multibyte num comentário vira vários
    // espaços. O resultado é UTF-8 válido porque cada sequência foi trocada inteira.
    let limpo = String::from_utf8(out).unwrap_or_else(|e| {
        String::from_utf8_lossy(e.as_bytes())
            .chars()
            .map(|c| if c == '\u{fffd}' { ' ' } else { c })
            .collect()
    });
    (limpo, marca)
}

impl Arquivo {
    pub fn novo(texto: &str) -> Arquivo {
        let (limpo, em_cadeia) = limpar(texto);
        let mut a = Arquivo {
            original: texto.to_string(),
            limpo,
            em_cadeia,
            blocos: Vec::new(),
        };
        a.blocos = a.achar_blocos();
        a
    }

    /// O texto sem comentários (cadeias preservadas).
    pub fn limpo(&self) -> &str {
        &self.limpo
    }

    /// `true` se o byte `i` é código (fora de cadeia; comentário já virou espaço).
    pub fn em_codigo(&self, i: usize) -> bool {
        !self.em_cadeia.get(i).copied().unwrap_or(false)
    }

    /// Linha (a partir de 1) da posição `pos`.
    pub fn linha(&self, pos: usize) -> u32 {
        let pos = pos.min(self.original.len());
        self.original.as_bytes()[..pos]
            .iter()
            .filter(|c| **c == b'\n')
            .count() as u32
            + 1
    }

    fn achar_blocos(&self) -> Vec<Bloco> {
        let b = self.limpo.as_bytes();
        let mut pilha: Vec<usize> = Vec::new();
        let mut blocos: Vec<Bloco> = Vec::new();
        for i in 0..b.len() {
            if !self.em_codigo(i) {
                continue;
            }
            match b[i] {
                b'{' => {
                    blocos.push(Bloco {
                        nomes: self.nome_antes(i),
                        abre: i,
                        fecha: b.len(),
                    });
                    pilha.push(blocos.len() - 1);
                }
                b'}' => {
                    if let Some(k) = pilha.pop() {
                        blocos[k].fecha = i;
                    }
                }
                _ => {}
            }
        }
        blocos
    }

    /// Os nomes do bloco que abre em `i`.
    fn nome_antes(&self, i: usize) -> Vec<String> {
        let b = self.limpo.as_bytes();
        let mut j = i;
        while j > 0 && b[j - 1].is_ascii_whitespace() {
            j -= 1;
        }
        let mut argumento: Option<String> = None;
        if j > 0 && b[j - 1] == b')' && self.em_codigo(j - 1) {
            // Volta até o `(` que casa, fora de cadeia.
            let mut prof = 0i32;
            let mut k = j - 1;
            loop {
                if self.em_codigo(k) {
                    match b[k] {
                        b')' => prof += 1,
                        b'(' => {
                            prof -= 1;
                            if prof == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if k == 0 {
                    return Vec::new();
                }
                k -= 1;
            }
            let args = &self.limpo[k + 1..j - 1];
            argumento = PRIMEIRA_CADEIA
                .captures(args)
                .and_then(|c| c.get(1).or_else(|| c.get(2)))
                .map(|m| m.as_str().to_string());
            j = k;
            while j > 0 && b[j - 1].is_ascii_whitespace() {
                j -= 1;
            }
        }
        // Cadeia pontuada de identificadores terminando em `j`.
        let mut nomes = Vec::new();
        let mut fim = j;
        loop {
            let mut ini = fim;
            while ini > 0 && eh_ident(b[ini - 1]) {
                ini -= 1;
            }
            if ini == fim {
                break;
            }
            nomes.push(self.limpo[ini..fim].to_string());
            if ini > 0 && b[ini - 1] == b'.' {
                fim = ini - 1;
            } else {
                break;
            }
        }
        nomes.reverse();
        if let Some(ultimo) = nomes.last_mut()
            && CHAMADAS_COM_NOME.contains(&ultimo.as_str())
            && let Some(a) = argumento
        {
            *ultimo = a;
        }
        nomes
    }

    /// As posições dos `{` dos blocos que envolvem `pos`, do mais interno ao mais externo.
    pub fn aberturas(&self, pos: usize) -> Vec<usize> {
        let mut v: Vec<usize> = self
            .blocos
            .iter()
            .filter(|bl| bl.abre < pos && pos < bl.fecha)
            .map(|bl| bl.abre)
            .collect();
        v.sort_unstable_by(|a, b| b.cmp(a));
        v
    }

    /// Onde fecha o bloco que abre em `abre` (o fim do texto se nunca fecha).
    pub fn fecha(&self, abre: usize) -> Option<usize> {
        self.blocos
            .iter()
            .find(|bl| bl.abre == abre)
            .map(|bl| bl.fecha)
    }

    /// Os nomes dos blocos que envolvem `pos`, do mais externo ao mais interno, já achatados.
    pub fn ancestrais(&self, pos: usize) -> Vec<&str> {
        let mut v: Vec<&Bloco> = self
            .blocos
            .iter()
            .filter(|bl| bl.abre < pos && pos < bl.fecha)
            .collect();
        v.sort_by_key(|bl| bl.abre);
        v.iter()
            .flat_map(|bl| bl.nomes.iter().map(String::as_str))
            .collect()
    }

    /// As faixas `(abre, fecha)` dos blocos cujo último nome é `nome` e que estão dentro de um bloco (ou
    /// prefixo) chamado `dentro_de`, se houver.
    pub fn blocos(&self, nome: &str, dentro_de: Option<&str>) -> Vec<(usize, usize)> {
        self.blocos
            .iter()
            .filter(|bl| bl.nomes.last().is_some_and(|n| n == nome))
            .filter(|bl| {
                dentro_de.is_none_or(|d| {
                    bl.nomes[..bl.nomes.len() - 1].iter().any(|n| n == d)
                        || self.ancestrais(bl.abre).contains(&d)
                })
            })
            .map(|bl| (bl.abre, bl.fecha))
            .collect()
    }

    /// As atribuições das chaves `chaves` (e de `set<Chave>`) em código, na ordem do arquivo.
    pub fn atribuicoes(&self, chaves: &[&str]) -> Vec<Atribuicao> {
        let mut v = Vec::new();
        for m in IDENT.find_iter(&self.limpo) {
            if !self.em_codigo(m.start()) {
                continue;
            }
            let palavra = m.as_str();
            let chave = chaves.iter().find(|c| {
                **c == palavra
                    || palavra.strip_prefix("set").is_some_and(|r| {
                        let mut cs = c.chars();
                        cs.next().is_some_and(|p| {
                            r.starts_with(p.to_ascii_uppercase()) && r[1..] == *cs.as_str()
                        })
                    })
            });
            let Some(chave) = chave else { continue };
            if let Some(valor) = self.valor_depois(m.end()) {
                v.push(Atribuicao {
                    chave: (*chave).to_string(),
                    pos: m.start(),
                    valor,
                });
            }
        }
        v
    }

    /// O valor atribuído a partir de `i` (logo depois da chave), ou `None` se não é atribuição.
    fn valor_depois(&self, mut i: usize) -> Option<Valor> {
        let b = self.limpo.as_bytes();
        let espacos = |i: &mut usize| {
            while *i < b.len() && (b[*i] == b' ' || b[*i] == b'\t') {
                *i += 1;
            }
        };
        espacos(&mut i);
        let mut parenteses = false;
        let mut separador = false;
        if i < b.len() && b[i] == b'=' {
            if b.get(i + 1) == Some(&b'=') {
                return None;
            }
            i += 1;
            separador = true;
        } else if i < b.len() && b[i] == b'(' {
            i += 1;
            parenteses = true;
            separador = true;
        }
        espacos(&mut i);
        if i >= b.len() {
            return None;
        }
        let c = b[i];
        if !separador && !(c == b'"' || c == b'\'' || c.is_ascii_digit() || eh_ident(c)) {
            return None;
        }
        if matches!(c, b'\n' | b'\r' | b')' | b',' | b'.' | b'}' | b'{' | b';') {
            return None;
        }
        // Onde o valor termina e o que vem depois decide se é literal simples.
        let termina_ok = |j: usize| -> bool {
            let mut k = j;
            while k < b.len() && (b[k] == b' ' || b[k] == b'\t') {
                k += 1;
            }
            k >= b.len()
                || matches!(b[k], b'\n' | b'\r' | b';' | b'}')
                || (parenteses && b[k] == b')')
        };
        if c == b'"' || c == b'\'' {
            let aspa = c;
            let ini = i + 1;
            let mut j = ini;
            while j < b.len() && self.em_cadeia[j] {
                j += 1;
            }
            if j >= b.len() || b[j] != aspa {
                return Some(Valor::Expressao);
            }
            let conteudo = &self.limpo[ini..j];
            if !termina_ok(j + 1) {
                return Some(Valor::Expressao);
            }
            if aspa == b'"' && conteudo.contains('$') {
                return Some(Valor::Interpolado);
            }
            return Some(Valor::Texto(conteudo.to_string()));
        }
        let mut j = i;
        while j < b.len() && eh_ident(b[j]) {
            j += 1;
        }
        let token = &self.limpo[i..j];
        if !termina_ok(j) {
            return Some(Valor::Expressao);
        }
        if let Ok(n) = token.parse::<u32>() {
            return Some(Valor::Inteiro(n));
        }
        match token {
            "true" => Some(Valor::Booleano(true)),
            "false" => Some(Valor::Booleano(false)),
            _ => Some(Valor::Expressao),
        }
    }

    /// `true` se o arquivo aplica o plugin de aplicativo Android.
    pub fn eh_app(&self) -> bool {
        APP.is_match(&self.limpo)
    }
}

static IDENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]*\b").expect("regex fixa"));
static PRIMEIRA_CADEIA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""([^"]*)"|'([^']*)'"#).expect("regex fixa"));
static APP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"com\.android\.application|plugins\.android\.application\b").expect("regex fixa")
});

/// O `targetSdk` de um arquivo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sdk {
    /// O menor literal declarado (vários sabores), com a posição dele.
    Literal(u32, usize),
    /// Há declaração que não é literal (variável, catálogo): posição da primeira.
    NaoResolvido(usize),
    Ausente,
}

/// As chaves de `targetSdk`.
pub const CHAVES_TARGET: &[&str] = &["targetSdk", "targetSdkVersion"];

/// O `targetSdk` do arquivo: o menor literal, ou `NaoResolvido` se alguma declaração não é literal.
pub fn target_sdk(a: &Arquivo) -> Sdk {
    let mut menor: Option<(u32, usize)> = None;
    for at in a.atribuicoes(CHAVES_TARGET) {
        let n = match &at.valor {
            Valor::Inteiro(n) => Some(*n),
            Valor::Texto(t) => t.trim().parse::<u32>().ok(),
            _ => None,
        };
        match n {
            Some(n) => {
                if menor.is_none_or(|(m, _)| n < m) {
                    menor = Some((n, at.pos));
                }
            }
            None => return Sdk::NaoResolvido(at.pos),
        }
    }
    menor.map_or(Sdk::Ausente, |(n, p)| Sdk::Literal(n, p))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn blocos_com_nome() {
        let a = Arquivo::novo(
            "android {\n buildTypes {\n  getByName(\"release\") {\n   x = 1\n  }\n }\n}\n",
        );
        let pos = a.limpo().find("x =").unwrap();
        assert_eq!(a.ancestrais(pos), vec!["android", "buildTypes", "release"]);
        assert_eq!(a.blocos("release", Some("buildTypes")).len(), 1);
    }

    #[test]
    fn atribuicoes_e_valores() {
        let a = Arquivo::novo(
            "a = false\nb true\nc(12)\nsetD(\"x\")\ne = \"$y\"\nf = g.h\nif (a == b) {}\n// a = true\n",
        );
        let v = a.atribuicoes(&["a", "b", "c", "d", "e", "f"]);
        let par: Vec<(&str, &Valor)> = v.iter().map(|x| (x.chave.as_str(), &x.valor)).collect();
        assert_eq!(
            par,
            vec![
                ("a", &Valor::Booleano(false)),
                ("b", &Valor::Booleano(true)),
                ("c", &Valor::Inteiro(12)),
                ("d", &Valor::Texto("x".into())),
                ("e", &Valor::Interpolado),
                ("f", &Valor::Expressao),
            ]
        );
    }
}
