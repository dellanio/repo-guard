//! Referência a variável de ambiente no achado do `generic-api-key`: a linha apontada é relida na cópia
//! materializada e, se o que o Gitleaks casou é só o nome de uma variável de ambiente, o achado vira
//! `info`. O texto lido é descartado aqui: não entra em estrutura, erro, log nem relatório.
//!
//! Só há as formas que o Gitleaks do manifesto acusa: `env.X`, `c.env.X` e `Bun.env.X`. As outras
//! (`process.env.X`, `import.meta.env.X`, `os.environ[...]`, `os.getenv(...)`, `${X}`) as palavras de
//! parada dele já liberam. Na dúvida nada muda.

use regex::Regex;
use std::sync::LazyLock;

/// A única regra cujo achado pode ser rebaixado: as de formato conhecido nunca são.
pub(super) const REGRA_GENERICA: &str = "generic-api-key";

/// A linha INTEIRA tem de ser uma atribuição simples da referência: sem valor padrão, concatenação,
/// ternário, chamada, comentário nem outro comando.
static ATRIBUICAO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^[ \t]*(?:export[ \t]+)?(?:(?:const|let|var)[ \t]+)?",
        r#"(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*|"[A-Za-z0-9_.-]+"|'[A-Za-z0-9_.-]+')"#,
        r"[ \t]*[=:][ \t]*((?:env|c\.env|Bun\.env)\.[A-Z][A-Z0-9_]{0,99})[ \t]*;?[ \t]*$",
    ))
    .expect("expressão fixa")
});

/// Só em JavaScript e TypeScript o texto sem aspas é uma expressão; num `.env` ou YAML é o valor.
fn linguagem_com_referencia(arquivo: &str) -> bool {
    arquivo.rsplit_once('.').is_some_and(|(_, e)| {
        ["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts"]
            .iter()
            .any(|x| e.eq_ignore_ascii_case(x))
    })
}

/// A linha de baixo pode continuar a expressão (`|| "x"`, `+ "x"`, `? :`, um comentário antes disso)?
/// Só se aceita o que começa um comando novo ou fecha um bloco.
fn pode_continuar(seguinte: &[u8]) -> bool {
    !matches!(
        seguinte.first(),
        None | Some(b'}' | b']' | b')' | b'_' | b'$')
    ) && !seguinte[0].is_ascii_alphabetic()
}

/// Se o trecho casado na linha `linha` (a partir de 1) de `conteudo`, das colunas `inicio` a `fim` como o
/// Gitleaks as conta, é a atribuição de uma referência pura.
pub(super) fn e_referencia(
    conteudo: &[u8],
    arquivo: &str,
    linha: u32,
    (inicio, fim): (u32, u32),
) -> bool {
    if linha == 0 || !linguagem_com_referencia(arquivo) {
        return false;
    }
    // O Gitleaks 8.30.1 conta a coluna de 1 na primeira linha do arquivo e de 2 nas demais.
    let base = if linha == 1 { 1 } else { 2 };
    let (Some(inicio), Some(fim)) = (inicio.checked_sub(base), fim.checked_sub(base)) else {
        return false;
    };
    let mut linhas = conteudo.split(|&b| b == b'\n').skip(linha as usize - 1);
    let Some(texto) = linhas.next().and_then(|l| std::str::from_utf8(l).ok()) else {
        return false;
    };
    let texto = texto.trim_end_matches('\r');
    // Um `\r` sozinho no meio também quebra linha em JavaScript.
    if texto.contains('\r') {
        return false;
    }
    let Some(referencia) = ATRIBUICAO.captures(texto).and_then(|c| c.get(1)) else {
        return false;
    };
    // O trecho começa antes da referência e termina nela ou no caractere que a encerra.
    let (inicio, fim) = (inicio as usize, fim as usize);
    let bate =
        inicio < referencia.start() && (fim + 1 == referencia.end() || fim == referencia.end());
    bate && (texto.trim_end().ends_with(';')
        || !linhas
            .map(<[u8]>::trim_ascii)
            .find(|l| !l.is_empty())
            .is_some_and(pode_continuar))
}
