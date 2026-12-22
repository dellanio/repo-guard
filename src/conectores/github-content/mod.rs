//! O que o repositório publica fora do Git (issues, pull requests, comentários, revisões, Releases e seus
//! arquivos de texto, logs do Actions): a coleta numa pasta temporária, a busca de segredos e de termos
//! privados e os achados, sempre com o link e nunca com o valor.
//!
//! É dono de núcleo (`kind: core`), fora de `todos()`: só o comando `github content` o roda.

pub mod coleta;
mod partes;

pub const ID: &str = "github-content";
