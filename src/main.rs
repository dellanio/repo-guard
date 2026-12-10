mod cli;

use clap::error::ErrorKind;
use clap::{Parser, Subcommand};
use cli::SAIDA_ERRO;
use cli::init::ArgsInit;
use cli::scan::ArgsScan;
use cli::waiver::{AcaoWaiver, cmd_waiver_add, cmd_waiver_list};
use repoguard::validador;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// Orquestra scanners de segurança locais e emite um relatório sobre um repositório.
#[derive(Parser)]
#[command(name = "repoguard", version)]
struct Cli {
    #[command(subcommand)]
    comando: Comando,
}

#[derive(Subcommand)]
enum Comando {
    /// Varre o repositório e emite o relatório.
    Scan(ArgsScan),
    /// Cria o `.repoguard.yml`.
    Init(ArgsInit),
    /// Mostra as stacks detectadas e os validadores que rodariam.
    Detect {
        #[arg(default_value = ".")]
        caminho: PathBuf,
    },
    /// Explica uma regra do catálogo.
    Explain { regra: String },
    /// Gerencia waivers (exceções com prazo).
    Waiver {
        #[command(subcommand)]
        acao: AcaoWaiver,
    },
    /// Mostra o estado da denylist, das ferramentas externas e o perfil e a visibilidade efetivos.
    Doctor {
        /// Baixa e instala, conferindo o SHA-256 do manifesto, as ferramentas ausentes nesta plataforma.
        #[arg(long)]
        install: bool,
    },
}

/// Troca a mensagem padrão de pânico (que traz o texto do pânico, às vezes com dado do repositório) por
/// uma linha genérica. O detalhe só sai com `REPOGUARD_DEBUG`.
fn instalar_gancho_de_panico() {
    std::panic::set_hook(Box::new(|info| {
        // Pânico em thread de validador já vira `nao_verificado`: sem linha genérica.
        if !validador::deve_imprimir_panico(std::thread::current().name()) {
            return;
        }
        let mut err = std::io::stderr();
        let _ = if validador::depuracao() {
            writeln!(err, "erro interno do repoguard: {info}")
        } else {
            writeln!(
                err,
                "erro interno do repoguard (pânico); rode com REPOGUARD_DEBUG=1 para ver o detalhe"
            )
        };
    }));
}

fn main() -> ExitCode {
    instalar_gancho_de_panico();
    // Pânico fora dos validadores (que o executor já captura) é erro da ferramenta: código 3.
    std::panic::catch_unwind(executar).unwrap_or(ExitCode::from(SAIDA_ERRO))
}

fn executar() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            return match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = e.print();
                    ExitCode::SUCCESS
                }
                _ => {
                    let _ = e.print();
                    ExitCode::from(SAIDA_ERRO)
                }
            };
        }
    };
    match cli.comando {
        Comando::Scan(a) => cli::scan::cmd_scan(a),
        Comando::Init(a) => cli::init::cmd_init(a),
        Comando::Detect { caminho } => cli::detect::cmd_detect(&caminho),
        Comando::Explain { regra } => cli::explain::cmd_explain(&regra),
        Comando::Waiver { acao } => match acao {
            AcaoWaiver::Add(a) => cmd_waiver_add(a),
            AcaoWaiver::List { caminho } => cmd_waiver_list(&caminho),
        },
        Comando::Doctor { install } => cli::doctor::cmd_doctor(install),
    }
}
