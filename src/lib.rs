//! Biblioteca do `repoguard`: orquestra scanners de segurança locais e emite um relatório.

pub mod area_temporaria;
pub mod catalogo;
pub mod conectores;
pub mod config;
pub mod contexto;
pub mod denylist;
pub mod diagnostico;
pub mod escopo;
pub mod ferramentas;
pub mod i18n;
pub mod linha_waiver;
pub mod materializar;
pub mod modelo;
pub mod nomes_gitleaks;
pub mod padroes_proibidos;
pub mod politica;
pub mod relatorio;
pub mod scan;
pub mod stack;
pub mod texto_utf16;
pub mod validador;
pub mod valor_externo;
pub mod yaml;
pub mod zip_seguro;
