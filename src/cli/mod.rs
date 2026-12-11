//! Subcomandos da linha de comando. Cada módulo traz os argumentos `clap` e a execução do seu comando.

pub mod detect;
pub mod doctor;
pub mod explain;
pub mod idioma;
pub mod init;
pub mod scan;
pub mod waiver;

use clap::ValueEnum;
use repoguard::i18n::{Idioma, Msg, msg, t};
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack::Stack;
use std::process::ExitCode;

pub const SAIDA_ERRO: u8 = 3;

#[derive(Clone, Copy, ValueEnum)]
pub enum PerfilArg {
    Poc,
    #[value(name = "standard")]
    Padrao,
    #[value(name = "production")]
    Producao,
}

impl From<PerfilArg> for Perfil {
    fn from(p: PerfilArg) -> Self {
        match p {
            PerfilArg::Poc => Perfil::Poc,
            PerfilArg::Padrao => Perfil::Padrao,
            PerfilArg::Producao => Perfil::Producao,
        }
    }
}

/// Imprime `erro: <mensagem>` no stderr, no idioma escolhido, e devolve o código de saída 3.
pub fn erro(idioma: Idioma, m: &Msg) -> ExitCode {
    erro_texto(idioma, &t(idioma, m))
}

/// Como `erro`, para um texto já montado (erro de configuração, de escopo ou de instalação, que
/// embrulham outras mensagens).
pub fn erro_texto(idioma: Idioma, texto: &str) -> ExitCode {
    eprintln!("{}", t(idioma, &msg::cli_error(texto)));
    ExitCode::from(SAIDA_ERRO)
}

pub fn visibilidade_da_flag(publico: bool, privado: bool) -> Option<Visibilidade> {
    if publico {
        Some(Visibilidade::Publica)
    } else if privado {
        Some(Visibilidade::Privada)
    } else {
        None
    }
}

pub fn nome_stack(s: &Stack) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}
