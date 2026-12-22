//! `repoguard artifact check FILE... [--github OWNER/REPO]`: o APK ou AAB publicado (§4.4 e §4.11).

use super::scan::{FailOnArg, FormatoArg, imprimir};
use super::{PerfilArg, erro_texto, visibilidade_da_flag};
use clap::{ArgGroup, Args, Subcommand};
use repoguard::conectores::android_artifact::comando::{OpcoesArtefato, executar_artifact_check};
use repoguard::conectores::github::Acesso;
use repoguard::i18n::Idioma;
use repoguard::scan::hoje_utc;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum AcaoArtifact {
    /// Check published APK or AAB files (debug certificate, debuggable, allowBackup, v2/v3 signature,
    /// staleness) and, with --github, the APK and AAB assets of the latest Release.
    Check(ArgsArtifactCheck),
}

#[derive(Args)]
#[command(group(ArgGroup::new("vis").args(["publico", "privado"])))]
pub struct ArgsArtifactCheck {
    /// APK or AAB files to check.
    #[arg(value_name = "FILE")]
    pub arquivos: Vec<PathBuf>,
    /// Also check the APK and AAB assets of this repository's latest Release (with --public, the
    /// `public_releases` most recent ones).
    #[arg(long = "github", value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// Folder whose `.repoguard.yml` gives the profile, visibility and waivers, and whose
    /// `build.gradle` gives the code version for the staleness check.
    #[arg(long = "path", value_name = "PATH", default_value = ".")]
    pub caminho: PathBuf,
    /// Profile that sets how strict the verdict is.
    #[arg(long = "profile", value_name = "PROFILE", value_enum)]
    pub perfil: Option<PerfilArg>,
    /// Treat the repository as public (old Releases are checked too).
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

pub fn cmd_artifact_check(a: ArgsArtifactCheck, idioma: Idioma) -> ExitCode {
    let o = OpcoesArtefato {
        arquivos: a.arquivos,
        github: a.github,
        pasta: a.caminho,
        perfil: a.perfil.map(Into::into),
        visibilidade: visibilidade_da_flag(a.publico, a.privado),
        fail_on: a.fail_on.map(Into::into),
        idioma,
    };
    let pasta = o.pasta.clone();
    match executar_artifact_check(&o, hoje_utc(), &Acesso::real) {
        Ok(r) => imprimir(&r, a.format, a.out, idioma, &pasta),
        Err(e) => erro_texto(idioma, &e.texto(idioma)),
    }
}
