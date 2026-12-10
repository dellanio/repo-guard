//! Validadores próprios do repo-guard.

mod arquivos_proibidos;

pub use arquivos_proibidos::ArquivosProibidos;

use crate::validador::Validador;

/// Todos os validadores implementados nesta versão.
pub fn todos() -> Vec<Box<dyn Validador>> {
    vec![Box::new(ArquivosProibidos)]
}
