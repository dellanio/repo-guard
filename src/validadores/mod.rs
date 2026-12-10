//! Validadores próprios do repo-guard.

mod arquivos_proibidos;
mod higiene;
mod ignores_soltos;

pub use arquivos_proibidos::ArquivosProibidos;
pub use higiene::Higiene;
pub use ignores_soltos::IgnoresSoltos;

use crate::validador::Validador;

/// Todos os validadores implementados nesta versão.
pub fn todos() -> Vec<Box<dyn Validador>> {
    vec![
        Box::new(ArquivosProibidos),
        Box::new(Higiene),
        Box::new(IgnoresSoltos),
    ]
}
