mod cli;

use clap::error::ErrorKind;
use clap::{Parser, Subcommand};
use cli::SAIDA_ERRO;
use cli::idioma::resolver_ou_sair;
use cli::init::ArgsInit;
use cli::scan::ArgsScan;
use cli::waiver::{AcaoWaiver, cmd_waiver_add, cmd_waiver_list};
use repoguard::validador;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// Runs local security scanners and reports on a repository.
#[derive(Parser)]
#[command(name = "repoguard", version)]
struct Cli {
    /// Language of the output: en, pt-BR, es, fr or zh-CN (overrides REPOGUARD_LANG and `language:` in
    /// `.repoguard.yml`; the default is en).
    #[arg(long, value_name = "LANG", global = true)]
    lang: Option<String>,
    #[command(subcommand)]
    comando: Comando,
}

#[derive(Subcommand)]
enum Comando {
    /// Scan the repository and print the report.
    Scan(ArgsScan),
    /// Create `.repoguard.yml`.
    Init(ArgsInit),
    /// Show the detected stacks and the validators that would run.
    Detect {
        /// Repository folder.
        #[arg(value_name = "PATH", default_value = ".")]
        caminho: PathBuf,
    },
    /// Explain a rule from the catalog.
    Explain {
        /// Rule id.
        #[arg(value_name = "RULE")]
        regra: String,
    },
    /// Manage waivers (exceptions with an expiry date).
    Waiver {
        #[command(subcommand)]
        acao: AcaoWaiver,
    },
    /// Show the state of the denylist and the external tools, and the effective profile and visibility.
    Doctor {
        /// Download and install the tools missing on this platform, checking the manifest SHA-256.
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
    // A pasta de onde o `language:` é lido: o caminho do comando, ou a pasta atual quando não há.
    let pasta = match &cli.comando {
        Comando::Scan(a) => a.caminho.clone(),
        Comando::Init(a) => a.caminho.clone(),
        Comando::Detect { caminho } => caminho.clone(),
        Comando::Waiver {
            acao: AcaoWaiver::Add(a),
        } => a.caminho.clone(),
        Comando::Waiver {
            acao: AcaoWaiver::List { caminho },
        } => caminho.clone(),
        Comando::Explain { .. } | Comando::Doctor { .. } => PathBuf::from("."),
    };
    let idioma = match resolver_ou_sair(cli.lang.as_deref(), &pasta) {
        Ok(i) => i,
        Err(codigo) => return codigo,
    };
    match cli.comando {
        Comando::Scan(a) => cli::scan::cmd_scan(a, idioma),
        Comando::Init(a) => cli::init::cmd_init(a, idioma),
        Comando::Detect { caminho } => cli::detect::cmd_detect(&caminho, idioma),
        Comando::Explain { regra } => cli::explain::cmd_explain(&regra, idioma),
        Comando::Waiver { acao } => match acao {
            AcaoWaiver::Add(a) => cmd_waiver_add(a, idioma),
            AcaoWaiver::List { caminho } => cmd_waiver_list(&caminho, idioma),
        },
        Comando::Doctor { install } => cli::doctor::cmd_doctor(install, idioma),
    }
}
