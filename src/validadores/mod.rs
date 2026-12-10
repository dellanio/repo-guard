//! Validadores próprios do repo-guard.

mod ignores_soltos;

pub use crate::conectores::ArquivosProibidos;
pub use crate::conectores::Higiene;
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
