//! Subcomandos da linha de comando. Cada módulo traz os argumentos `clap` e a execução do seu comando.

pub mod artifact;
pub mod detect;
pub mod doctor;
pub mod explain;
pub mod github;
pub mod idioma;
pub mod init;
pub mod scan;
pub mod waiver;

use clap::ValueEnum;
use repoguard::i18n::{Idioma, Msg, msg, t};
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::relatorio::renderizar_erro;
use repoguard::scan::ErroScan;
use repoguard::stack::Stack;
use std::io::Write;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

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

/// `--format json` no comando em execução: o erro operacional também sai em JSON.
static SAIDA_JSON: AtomicBool = AtomicBool::new(false);
/// O relatório já começou a sair no stdout: nenhum segundo JSON pode vir depois.
static STDOUT_USADO: AtomicBool = AtomicBool::new(false);

pub fn pedir_json() {
    SAIDA_JSON.store(true, Ordering::Relaxed);
}

pub fn usar_stdout() {
    STDOUT_USADO.store(true, Ordering::Relaxed);
}

/// Com `--format json`, escreve no stdout o documento do erro.
pub fn erro_no_json(idioma: Idioma, codigo: &str, mensagem: &str) {
    if SAIDA_JSON.load(Ordering::Relaxed) && !STDOUT_USADO.swap(true, Ordering::Relaxed) {
        // Sem `print!`: com o stdout fechado, o código 3 e o stderr continuam valendo.
        let doc = renderizar_erro(idioma, codigo, mensagem);
        let _ = std::io::stdout().write_all(doc.as_bytes());
        let _ = std::io::stdout().flush();
    }
}

/// Como `erro`, e com `--format json` também o documento do erro no stdout.
pub fn erro_operacional(idioma: Idioma, m: &Msg) -> ExitCode {
    erro_no_json(idioma, m.chave(), &t(idioma, &m.sem_valores()));
    erro(idioma, m)
}

/// O mesmo para o erro de um comando de avaliação.
pub fn erro_de_avaliacao(idioma: Idioma, e: &ErroScan) -> ExitCode {
    let (codigo, mensagem) = e.para_json(idioma);
    erro_no_json(idioma, codigo, &mensagem);
    erro_texto(idioma, &e.texto(idioma))
}

/// Mostra o erro sem encerrar: para quem conta as falhas e decide o código de saída no fim (o
/// `doctor`, que segue para a próxima ferramenta ou base).
pub fn mostrar_erro(idioma: Idioma, m: &Msg) {
    eprintln!("{}", t(idioma, &msg::cli_error(t(idioma, m))));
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
