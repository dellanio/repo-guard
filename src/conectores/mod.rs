//! Conectores (§4.2 do desenho): cada verificação é uma pasta `src/conectores/<id>/` com um
//! `conector.yml` (declaração e textos das regras) e, no sabor `rust`, um `mod.rs`. O `build.rs` lê as
//! declarações e gera o catálogo de regras e a lista de validadores esperados. Pastas que começam com
//! `_` (como `_template`) ficam de fora.

pub mod esquema;

#[path = "forbidden-files/mod.rs"]
mod arquivos_proibidos;
#[path = "hygiene/mod.rs"]
mod higiene;
#[path = "loose-suppressions/mod.rs"]
mod ignores_soltos;
#[path = "secure-defaults/mod.rs"]
mod padrao_seguro;
/// Público para os testes do parser e do mapeamento do relatório do Gitleaks.
#[path = "secrets/mod.rs"]
pub mod segredos;

/// O modelo só compila nos testes, para não envelhecer sem aviso; nunca é registrado.
#[cfg(test)]
#[path = "_template/mod.rs"]
mod modelo;

pub use arquivos_proibidos::ArquivosProibidos;
pub use higiene::Higiene;
pub use ignores_soltos::IgnoresSoltos;
pub use padrao_seguro::PadraoSeguro;
pub use segredos::Segredos;

use crate::validador::Validador;

/// Catálogo e validadores esperados gerados pelo `build.rs`.
pub(crate) mod gerado {
    include!(concat!(env!("OUT_DIR"), "/catalogo_gerado.rs"));
}

/// Registro: uma linha por conector `rust` ativo. Um teste confere que toda pasta `rust` ativa está
/// aqui e vice-versa.
pub fn todos() -> Vec<Box<dyn Validador>> {
    vec![
        Box::new(ArquivosProibidos),
        Box::new(Higiene),
        Box::new(IgnoresSoltos),
        Box::new(PadraoSeguro),
        Box::new(Segredos),
    ]
}
