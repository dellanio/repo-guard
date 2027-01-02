mod cli;

use clap::error::ErrorKind;
use clap::{Parser, Subcommand};
use cli::SAIDA_ERRO;
use cli::artifact::AcaoArtifact;
use cli::doctor::ArgsCheck;
use cli::github::AcaoGithub;
use cli::idioma::{de_flag_ou_variavel, resolver_ou_sair};
use cli::init::ArgsInit;
use cli::scan::{ArgsScan, FormatoArg};
use cli::waiver::{AcaoWaiver, cmd_waiver_add, cmd_waiver_list};
use repoguard::i18n::{Idioma, msg, t};
use repoguard::validador;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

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
    /// Check a repository on GitHub: its settings and what it publishes outside Git.
    Github {
        #[command(subcommand)]
        acao: AcaoGithub,
    },
    /// Check published Android artifacts (APK and AAB), local or from GitHub Releases.
    Artifact {
        #[command(subcommand)]
        acao: AcaoArtifact,
    },
    /// Manage waivers (exceptions with an expiry date).
    Waiver {
        #[command(subcommand)]
        acao: AcaoWaiver,
    },
    /// Show the state of the denylist, the external tools and the OSV database, and the effective profile and visibility.
    Doctor {
        /// Download and install the tools missing on this platform, checking the manifest SHA-256, and download the
        /// OSV database ecosystems that are missing.
        #[arg(long)]
        install: bool,
        /// Download the OSV vulnerability database (one zip per ecosystem) used by the dependency scan.
        #[arg(long = "update-db")]
        update_db: bool,
        #[command(flatten)]
        check: ArgsCheck,
    },
}

/// O idioma da linha de pânico: o de `--lang` ou `REPOGUARD_LANG`, guardado assim que a linha de comando
/// é lida (sem ler arquivo, porque o gancho não pode falhar). Antes disso, e sem valor válido, é `en`.
static IDIOMA_DO_PANICO: OnceLock<Idioma> = OnceLock::new();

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
            // Saída de depuração: sempre em inglês, fora do catálogo.
            writeln!(err, "internal repoguard error: {info}")
        } else {
            let idioma = IDIOMA_DO_PANICO.get().copied().unwrap_or_default();
            writeln!(err, "{}", t(idioma, &msg::cli_panic()))
        };
    }));
}

fn main() -> ExitCode {
    instalar_gancho_de_panico();
    // Pânico fora dos validadores (que o executor já captura) é erro da ferramenta: código 3.
    std::panic::catch_unwind(executar).unwrap_or_else(|_| {
        let idioma = IDIOMA_DO_PANICO.get().copied().unwrap_or_default();
        let m = msg::cli_panic();
        cli::erro_no_json(idioma, m.chave(), &t(idioma, &m));
        ExitCode::from(SAIDA_ERRO)
    })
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
    let _ = IDIOMA_DO_PANICO.set(de_flag_ou_variavel(cli.lang.as_deref()).unwrap_or_default());
    let formato = match &cli.comando {
        Comando::Scan(a) => Some(a.format),
        Comando::Github {
            acao: AcaoGithub::Check(a),
        } => Some(a.format),
        Comando::Github {
            acao: AcaoGithub::Content(a),
        } => Some(a.comum.format),
        Comando::Artifact {
            acao: AcaoArtifact::Check(a),
        } => Some(a.format),
        _ => None,
    };
    if matches!(formato, Some(FormatoArg::Json)) {
        cli::pedir_json();
    }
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
        Comando::Github {
            acao: AcaoGithub::Check(a),
        } => a.caminho.clone(),
        Comando::Github {
            acao: AcaoGithub::Content(a),
        } => a.comum.caminho.clone(),
        Comando::Artifact {
            acao: AcaoArtifact::Check(a),
        } => a.caminho.clone(),
        Comando::Doctor { check, .. } => check.pasta(),
        Comando::Explain { .. } => PathBuf::from("."),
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
        Comando::Github {
            acao: AcaoGithub::Check(a),
        } => cli::github::cmd_github_check(a, idioma),
        Comando::Github {
            acao: AcaoGithub::Content(a),
        } => cli::github::cmd_github_content(a, idioma),
        Comando::Artifact {
            acao: AcaoArtifact::Check(a),
        } => cli::artifact::cmd_artifact_check(a, idioma),
        Comando::Waiver { acao } => match acao {
            AcaoWaiver::Add(a) => cmd_waiver_add(*a, idioma),
            AcaoWaiver::List { caminho } => cmd_waiver_list(&caminho, idioma),
        },
        Comando::Doctor {
            install,
            update_db,
            check,
        } => cli::doctor::cmd_doctor(install, update_db, check, idioma),
    }
}
