//! `repoguard github check [OWNER/REPO]`: só as configurações do repositório no GitHub (§4.5).
//! `repoguard github content [OWNER/REPO]`: só o que ele publica fora do Git.

use super::scan::{FailOnArg, FormatoArg, imprimir};
use super::{PerfilArg, erro_texto, visibilidade_da_flag};
use clap::{ArgGroup, Args, Subcommand};
use repoguard::conectores::github::Acesso;
use repoguard::i18n::Idioma;
use repoguard::scan::{OpcoesGithub, executar_github_check, executar_github_content, hoje_utc};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum AcaoGithub {
    /// Check the repository's GitHub settings (branch protection, secret scanning, Dependabot, Actions,
    /// and, with --public, the public-only rules and the pre-publication inventory).
    Check(ArgsGithubCheck),
    /// Search what the repository publishes outside Git (issues, pull requests, comments, reviews,
    /// Releases and Actions logs) for secrets and terms of the private list.
    Content(ArgsGithubContent),
}

#[derive(Args)]
pub struct ArgsGithubContent {
    #[command(flatten)]
    pub comum: ArgsGithubCheck,
    /// How many of the newest Actions runs have their logs read.
    #[arg(long, value_name = "N", default_value_t = 50,
          value_parser = clap::value_parser!(u32).range(0..=1000))]
    pub runs: u32,
}

#[derive(Args)]
#[command(group(ArgGroup::new("vis").args(["publico", "privado"])))]
pub struct ArgsGithubCheck {
    /// Repository to check; without it, `github.repo` from `.repoguard.yml`.
    #[arg(value_name = "OWNER/REPO")]
    pub alvo: Option<String>,
    /// Folder whose `.repoguard.yml` gives the default repository, profile, visibility and waivers.
    #[arg(long = "path", value_name = "PATH", default_value = ".")]
    pub caminho: PathBuf,
    /// Profile that sets how strict the verdict is.
    #[arg(long = "profile", value_name = "PROFILE", value_enum)]
    pub perfil: Option<PerfilArg>,
    /// Treat the repository as public (or about to become public).
    #[arg(long = "public")]
    pub publico: bool,
    /// Treat the repository as private.
    #[arg(long = "private")]
    pub privado: bool,
    /// Report format.
    #[arg(long, value_name = "FORMAT", value_enum, default_value = "text")]
    pub format: FormatoArg,
    /// Write the report to this file and print only the summary.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Lowest severity that makes the check fail; `never` always exits 0.
    #[arg(long = "fail-on", value_name = "LEVEL", value_enum)]
    pub fail_on: Option<FailOnArg>,
}

fn opcoes(a: ArgsGithubCheck, idioma: Idioma) -> OpcoesGithub {
    OpcoesGithub {
        pasta: a.caminho,
        alvo: a.alvo,
        perfil: a.perfil.map(Into::into),
        visibilidade: visibilidade_da_flag(a.publico, a.privado),
        fail_on: a.fail_on.map(Into::into),
        idioma,
    }
}

pub fn cmd_github_check(a: ArgsGithubCheck, idioma: Idioma) -> ExitCode {
    let (formato, out) = (a.format, a.out.clone());
    let o = opcoes(a, idioma);
    match executar_github_check(&o, hoje_utc(), &Acesso::real) {
        Ok(r) => imprimir(&r, formato, out, idioma, &o.pasta),
        Err(e) => erro_texto(idioma, &e.texto(idioma)),
    }
}

pub fn cmd_github_content(a: ArgsGithubContent, idioma: Idioma) -> ExitCode {
    let (formato, out) = (a.comum.format, a.comum.out.clone());
    let o = opcoes(a.comum, idioma);
    match executar_github_content(&o, a.runs, hoje_utc(), &Acesso::real) {
        Ok(r) => imprimir(&r, formato, out, idioma, &o.pasta),
        Err(e) => erro_texto(idioma, &e.texto(idioma)),
    }
}
