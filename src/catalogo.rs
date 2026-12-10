//! Consulta ao catálogo de regras (§4.6.1 do desenho). O catálogo é gerado no build a partir dos
//! `conector.yml` de `src/conectores/` (§4.2): os textos de cada regra moram no conector dono.

use crate::conectores::gerado::REGRAS;
use crate::modelo::{Categoria, Nivel};

/// Nível de uma regra: fixo no catálogo, ou vindo do scanner de origem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NivelRegra {
    Fixo(Nivel),
    /// Famílias de scanner (`patterns.*`, `sast.*`, `dependencies.cve`): o nível é convertido da origem.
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
