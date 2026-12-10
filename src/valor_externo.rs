//! Detecção de valor que vem de fora do repositório (§4.2): variável de ambiente numa configuração.
//! O `include` fora da raiz é decidido por quem lê a configuração, com o caminho em mãos.

/// Tipo de valor externo reconhecido.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TipoExterno {
    VariavelDeAmbiente,
    IncludeExterno,
}

/// Reconhece `$VAR`, `${VAR}`, `{env.VAR}`, `{$VAR}` e `%VAR%` em qualquer ponto do valor.
/// `$` ou `%` sem nome depois (`"US$ 10"`, `"100%"`) não conta.
pub fn detectar(valor: &str) -> Option<TipoExterno> {
    let b = valor.as_bytes();
    let inicio_nome = |c: u8| c.is_ascii_alphabetic() || c == b'_';
    let nome_em = |i: usize| b.get(i).is_some_and(|&c| inicio_nome(c));
    for (i, &c) in b.iter().enumerate() {
        let achou = match c {
            b'$' => nome_em(i + 1) || (matches!(b.get(i + 1), Some(b'{')) && nome_em(i + 2)),
            b'{' => {
                let resto = &valor[i + 1..];
                (resto.starts_with("env.") && nome_em(i + 5))
                    || (resto.starts_with('$') && nome_em(i + 2))
            }
            b'%' => {
                nome_em(i + 1)
                    && b[i + 1..]
                        .iter()
                        .position(|&x| !(x.is_ascii_alphanumeric() || x == b'_'))
                        .is_some_and(|p| b[i + 1 + p] == b'%')
            }
            _ => false,
        };
        if achou {
            return Some(TipoExterno::VariavelDeAmbiente);
        }
    }
    None
}
