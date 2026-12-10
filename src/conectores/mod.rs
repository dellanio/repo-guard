//! Conectores (§4.2 do desenho): cada verificação é uma pasta `src/conectores/<id>/`.

#[path = "arquivos-proibidos/mod.rs"]
mod arquivos_proibidos;
mod higiene;
#[path = "ignores-soltos/mod.rs"]
mod ignores_soltos;

pub use arquivos_proibidos::ArquivosProibidos;
pub use higiene::Higiene;
pub use ignores_soltos::IgnoresSoltos;

use crate::validador::Validador;

/// Registro: uma linha por conector implementado.
pub fn todos() -> Vec<Box<dyn Validador>> {
    vec![
        Box::new(ArquivosProibidos),
        Box::new(Higiene),
        Box::new(IgnoresSoltos),
    ]
}
