//! Idiomas dos textos para pessoas (§6.3 e §6.4 do desenho): `en` (padrão e referência), `pt-BR`, `es`,
//! `fr` e `zh-CN`.
//!
//! As mensagens moram em catálogos YAML (`src/i18n/<idioma>.yml`), validados pelo `build.rs` com o
//! esquema de `esquema.rs`. Para cada chave do inglês o build gera uma função em [`msg`] que devolve um
//! [`Msg`] (chave e argumentos); o texto só é montado por [`t`], no idioma pedido, caindo no inglês
//! quando falta a tradução. O idioma nunca muda chaves, IDs, vereditos nem códigos de saída.

pub mod esquema;

/// Um idioma de saída.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Idioma {
    #[default]
    En,
    PtBr,
    Es,
    Fr,
    ZhCn,
}

impl Idioma {
    /// Todos os idiomas, na ordem de `esquema::IDIOMAS` e das tabelas geradas.
    pub const TODOS: [Idioma; 5] = [
        Idioma::En,
        Idioma::PtBr,
        Idioma::Es,
        Idioma::Fr,
        Idioma::ZhCn,
    ];

    /// O código exato: `en`, `pt-BR`, `es`, `fr` ou `zh-CN`.
    pub fn codigo(self) -> &'static str {
        esquema::IDIOMAS[self as usize].0
    }

    /// O idioma de um código. Ignora maiúsculas e aceita `_` no lugar de `-` (`pt_br`, `ZH_cn`);
    /// qualquer outro valor, inclusive `pt` e `zh`, é desconhecido.
    pub fn de_codigo(s: &str) -> Option<Idioma> {
        let s = s.replace('_', "-");
        Idioma::TODOS
            .into_iter()
            .find(|i| i.codigo().eq_ignore_ascii_case(&s))
    }

    /// Os códigos aceitos, para mensagens de erro.
    pub fn aceitos() -> &'static str {
        "en, pt-BR, es, fr, zh-CN"
    }
}

/// A forma de plural de um número num idioma.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forma {
    One,
    Other,
}

/// `en`, `pt-BR` e `es`: `one` só para 1; `fr`: `one` para 0 e 1; `zh-CN`: sempre `other`.
pub fn forma_plural(idioma: Idioma, n: u64) -> Forma {
    let one = match idioma {
        Idioma::En | Idioma::PtBr | Idioma::Es => n == 1,
        Idioma::Fr => n <= 1,
        Idioma::ZhCn => false,
    };
    if one { Forma::One } else { Forma::Other }
}

/// Uma mensagem ainda sem idioma: a chave do catálogo e os argumentos dos marcadores. Construída só
/// pelas funções geradas em [`msg`], que garantem chave existente e argumentos completos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg {
    chave: &'static str,
    /// Em ordem alfabética do nome do marcador.
    args: Vec<(&'static str, String)>,
    /// O número que escolhe a forma de plural, nas mensagens com `one`/`other`.
    contagem: Option<u64>,
}

impl Msg {
    /// A chave do catálogo (`scan.missing_tools`): estável, serve de `code` para máquinas.
    pub fn chave(&self) -> &'static str {
        self.chave
    }

    /// A mesma mensagem sem os valores de fora: só ficam os argumentos que o próprio repo-guard escreve
    /// (listas fechadas, nomes de chave e números). Argumento novo é escondido até entrar na lista.
    pub fn sem_valores(&self) -> Msg {
        const DO_PROGRAMA: [&str; 7] =
            ["accepted", "found", "index", "limit", "names", "new", "old"];
        let mut m = self.clone();
        for (nome, valor) in &mut m.args {
            if !DO_PROGRAMA.contains(nome) {
                *valor = "…".to_string();
            }
        }
        m
    }

    /// Os argumentos, em ordem alfabética do nome do marcador.
    pub fn args(&self) -> &[(&'static str, String)] {
        &self.args
    }

    /// O número que escolhe a forma de plural, se a mensagem for plural.
    pub fn contagem(&self) -> Option<u64> {
        self.contagem
    }

    /// A mesma mensagem com `f` aplicada ao valor de cada argumento (a neutralização do relatório).
    /// O texto do catálogo não passa por `f`.
    pub fn mapear_args(&self, f: &dyn Fn(&str) -> String) -> Msg {
        Msg {
            chave: self.chave,
            args: self.args.iter().map(|(n, v)| (*n, f(v))).collect(),
            contagem: self.contagem,
        }
    }
}

/// Um modelo do catálogo gerado.
#[derive(Clone, Copy, Debug)]
pub enum Modelo {
    Simples(&'static str),
    Plural {
        one: Option<&'static str>,
        other: &'static str,
    },
}

// `pub mod msg` (uma função por chave do inglês) e `TABELAS` (por idioma, ordenadas por chave).
include!(concat!(env!("OUT_DIR"), "/mensagens_gerado.rs"));

fn buscar(idioma: Idioma, chave: &str) -> Option<Modelo> {
    buscar_em(&TABELAS, idioma, chave)
}

fn buscar_em(tabelas: &[&[(&'static str, Modelo)]], idioma: Idioma, chave: &str) -> Option<Modelo> {
    let tabela = tabelas.get(idioma as usize)?;
    tabela
        .binary_search_by(|(k, _)| (*k).cmp(chave))
        .ok()
        .map(|i| tabela[i].1)
}

/// O modelo de `m` no idioma, se a chave e a forma de plural necessária existirem nele.
fn modelo(tabelas: &[&[(&'static str, Modelo)]], idioma: Idioma, m: &Msg) -> Option<&'static str> {
    match buscar_em(tabelas, idioma, m.chave)? {
        Modelo::Simples(s) => Some(s),
        Modelo::Plural { one, other } => match m.contagem.map(|n| forma_plural(idioma, n)) {
            Some(Forma::One) => one,
            _ => Some(other),
        },
    }
}

/// O texto de `m` no idioma, ou o inglês se a chave (ou a forma de plural necessária) faltar.
pub fn t(idioma: Idioma, m: &Msg) -> String {
    t_em(&TABELAS, idioma, m)
}

/// A resolução de `t` sobre tabelas dadas (uma por idioma, na ordem de `Idioma`, cada uma ordenada por
/// chave): serve `t` com as tabelas geradas e os testes com tabelas sintéticas, sem depender de que um
/// idioma real esteja incompleto.
pub fn t_em(tabelas: &[&[(&'static str, Modelo)]], idioma: Idioma, m: &Msg) -> String {
    let texto = modelo(tabelas, idioma, m)
        .or_else(|| modelo(tabelas, Idioma::En, m))
        .unwrap_or(m.chave);
    formatar(texto, &m.args)
}

/// Troca cada marcador `{nome}` de `modelo` pelo argumento de mesmo nome, numa passada só: o valor de
/// um argumento nunca é expandido de novo. Chaves que não formam marcador e marcadores sem argumento
/// ficam como estão.
pub fn formatar(modelo: &str, args: &[(&str, String)]) -> String {
    let mut s = String::with_capacity(modelo.len());
    for p in esquema::pedacos(modelo) {
        match p {
            esquema::Pedaco::Literal(l) => s.push_str(l),
            esquema::Pedaco::Marcador(nome) => match args.iter().find(|(n, _)| *n == nome) {
                Some((_, v)) => s.push_str(v),
                None => {
                    s.push('{');
                    s.push_str(nome);
                    s.push('}');
                }
            },
        }
    }
    s
}

/// As chaves sem tradução no idioma (vazio para `en`): mensagens do inglês (núcleo e conectores) e
/// textos de regra (`<id da regra>.title|why|how_to_fix`).
pub fn faltantes(idioma: Idioma) -> Vec<&'static str> {
    if idioma == Idioma::En {
        return Vec::new();
    }
    let mut chaves: Vec<&'static str> = TABELAS[Idioma::En as usize]
        .iter()
        .map(|(k, _)| *k)
        .filter(|k| buscar(idioma, k).is_none())
        .collect();
    chaves.extend(crate::catalogo::textos_faltantes(idioma));
    chaves
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn tabelas_ordenadas_e_alinhadas_aos_idiomas() {
        assert_eq!(Idioma::TODOS.len(), esquema::IDIOMAS.len());
        assert_eq!(TABELAS.len(), esquema::IDIOMAS.len());
        for tabela in TABELAS {
            assert!(tabela.windows(2).all(|w| w[0].0 < w[1].0));
        }
        let aceitos: Vec<&str> = Idioma::TODOS.iter().map(|i| i.codigo()).collect();
        assert_eq!(Idioma::aceitos(), aceitos.join(", "));
    }
}
