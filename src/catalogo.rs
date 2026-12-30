//! Consulta ao catálogo de regras (§4.6.1 do desenho). O catálogo é gerado no build a partir dos
//! `conector.yml` de `src/conectores/` (§4.2): os textos de cada regra moram no conector dono.

use crate::conectores::gerado::{CHAVES_DE_TEXTO, REGRAS, TEXTOS_TRADUZIDOS};
use crate::i18n::Idioma;
use crate::modelo::{Categoria, Confianca, Nivel};

/// Nível de uma regra: fixo no catálogo, ou vindo do scanner de origem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NivelRegra {
    Fixo(Nivel),
    /// Famílias de scanner (`patterns.*`, `dependencies.cve`): o nível é convertido da origem.
    DaOrigem,
}

/// Descrição de uma regra do catálogo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegraInfo {
    pub id: &'static str,
    /// Id do conector dono: o único validador que pode emitir a regra (§4.2, "Dono único").
    pub dono: &'static str,
    pub categoria: Categoria,
    pub nivel: NivelRegra,
    pub confianca: Confianca,
    /// `true` quando a regra só vale em repositório público (`pub` na tabela).
    pub so_publico: bool,
    pub titulo: &'static str,
    pub por_que: &'static str,
    pub como_corrigir: &'static str,
    pub como_verificar: &'static str,
    /// Fontes primárias da regra, todas `https://` (o esquema do `conector.yml` garante).
    pub fontes: &'static [&'static str],
}

/// Procura pelo id exato; se não achar, por uma família `prefixo.*`.
pub fn buscar(id: &str) -> Option<&'static RegraInfo> {
    if let Some(regra) = REGRAS.iter().find(|r| r.id == id) {
        return Some(regra);
    }
    REGRAS.iter().find(|r| {
        r.id.strip_suffix('*')
            .is_some_and(|prefixo| id.starts_with(prefixo))
    })
}

/// Todas as regras do catálogo.
pub fn todas() -> &'static [RegraInfo] {
    REGRAS
}

/// Os campos de uma regra que se traduzem. `como_verificar` é um comando e `fontes` são links: só
/// existem em inglês.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CampoTexto {
    Titulo,
    PorQue,
    ComoCorrigir,
}

/// A tradução de uma regra num idioma (`texts.<idioma>.yml`); campo ausente cai no inglês.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextoRegra {
    pub titulo: Option<&'static str>,
    pub por_que: Option<&'static str>,
    pub como_corrigir: Option<&'static str>,
}

/// Os textos de uma regra prontos para o relatório.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Textos {
    pub titulo: String,
    pub por_que: String,
    pub como_corrigir: String,
    pub como_verificar: String,
}

/// Os textos da regra `id` no idioma, campo a campo: o que falta na tradução sai em inglês. Resolve a
/// família `prefixo.*` como `buscar`. Regra desconhecida: o título é o próprio id e o resto vem vazio.
pub fn textos(idioma: Idioma, id: &str) -> Textos {
    let Some(info) = buscar(id) else {
        return Textos {
            titulo: id.to_string(),
            por_que: String::new(),
            como_corrigir: String::new(),
            como_verificar: String::new(),
        };
    };
    let tabela = TEXTOS_TRADUZIDOS[idioma as usize];
    let traducao = tabela
        .binary_search_by(|(k, _)| (*k).cmp(info.id))
        .ok()
        .map(|i| &tabela[i].1);
    aplicar_traducao(info, traducao)
}

/// Junta o inglês da regra com a tradução, campo a campo (a lógica de queda de `textos`, separada da
/// tabela gerada para ser testável). `como_verificar` é sempre o inglês.
pub fn aplicar_traducao(info: &RegraInfo, traducao: Option<&TextoRegra>) -> Textos {
    let t = traducao.copied().unwrap_or_default();
    Textos {
        titulo: t.titulo.unwrap_or(info.titulo).to_string(),
        por_que: t.por_que.unwrap_or(info.por_que).to_string(),
        como_corrigir: t.como_corrigir.unwrap_or(info.como_corrigir).to_string(),
        como_verificar: info.como_verificar.to_string(),
    }
}

/// As chaves de texto de regra (`<id da regra>.title|why|how_to_fix`) sem tradução no idioma.
pub(crate) fn textos_faltantes(idioma: Idioma) -> Vec<&'static str> {
    let tabela = TEXTOS_TRADUZIDOS[idioma as usize];
    CHAVES_DE_TEXTO
        .iter()
        .filter(|(_, regra, campo)| {
            let t = tabela
                .binary_search_by(|(k, _)| (*k).cmp(regra))
                .ok()
                .map(|i| &tabela[i].1);
            let presente = t.and_then(|t| match campo {
                CampoTexto::Titulo => t.titulo,
                CampoTexto::PorQue => t.por_que,
                CampoTexto::ComoCorrigir => t.como_corrigir,
            });
            presente.is_none()
        })
        .map(|(chave, _, _)| *chave)
        .collect()
}
