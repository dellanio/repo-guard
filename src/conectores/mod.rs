//! Conectores (§4.2 do desenho): cada verificação é uma pasta `src/conectores/<id>/`.

#[path = "arquivos-proibidos/mod.rs"]
mod arquivos_proibidos;
mod higiene;

pub use arquivos_proibidos::ArquivosProibidos;
pub use higiene::Higiene;
