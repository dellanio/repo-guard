use super::{PerfilArg, erro, visibilidade_da_flag};
use clap::{ArgGroup, Args};
use repoguard::config::{ConfigProjeto, salvar_config};
use repoguard::escopo::descobrir_raiz;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Perfil, Visibilidade};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Args)]
#[command(group(ArgGroup::new("vis").args(["publico", "privado"])))]
pub struct ArgsInit {
    /// Repository folder where `.repoguard.yml` is created.
    #[arg(value_name = "PATH", default_value = ".")]
    pub caminho: PathBuf,
    /// Profile to write into the config.
    #[arg(long = "profile", value_name = "PROFILE", value_enum)]
    pub perfil: Option<PerfilArg>,
    /// Mark the repository as public.
    #[arg(long = "public")]
    pub publico: bool,
    /// Mark the repository as private.
    #[arg(long = "private")]
    pub privado: bool,
    /// GitHub repository, as OWNER/REPO.
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// Overwrite an existing `.repoguard.yml`.
    #[arg(long = "force")]
    pub forcar: bool,
}

fn perguntar(texto: &str) -> Option<String> {
    print!("{texto}");
    let _ = std::io::stdout().flush();
    let mut linha = String::new();
    std::io::stdin().read_line(&mut linha).ok()?;
    let t = linha.trim().to_string();
    (!t.is_empty()).then_some(t)
}

pub fn cmd_init(a: ArgsInit, _idioma: Idioma) -> ExitCode {
    let raiz = match descobrir_raiz(&a.caminho) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    let destino = raiz.join(".repoguard.yml");
    if std::fs::symlink_metadata(&destino).is_ok() && !a.forcar {
        return erro(format!(
            "{} já existe; use --force para sobrescrever",
            destino.display()
        ));
    }
    let mut perfil: Option<Perfil> = a.perfil.map(Into::into);
    let mut vis = visibilidade_da_flag(a.publico, a.privado);
    let mut github = a.github;
    let falta_flag = perfil.is_none() || vis.is_none() || github.is_none();
    if falta_flag && std::io::stdin().is_terminal() {
        if perfil.is_none() {
            perfil = match perguntar("Perfil (poc/standard/production) [vazio = standard]: ")
                .as_deref()
            {
                Some("poc") => Some(Perfil::Poc),
                Some("production") => Some(Perfil::Producao),
                Some("standard") | None => None,
                Some(outro) => return erro(format!("perfil desconhecido: {outro}")),
            };
        }
        if vis.is_none() {
            vis = match perguntar("Visibilidade (public/private) [vazio = não informar]: ")
                .as_deref()
            {
                Some("public") => Some(Visibilidade::Publica),
                Some("private") => Some(Visibilidade::Privada),
                None => None,
                Some(outro) => return erro(format!("visibilidade desconhecida: {outro}")),
            };
        }
        if github.is_none() {
            github = perguntar("Repositório GitHub (DONO/REPO) [vazio = não informar]: ");
        }
    }
    let cfg = ConfigProjeto {
        perfil: Some(perfil.unwrap_or(Perfil::Padrao)),
        visibilidade: vis,
        github_repo: github,
        ..ConfigProjeto::default()
    };
    if let Err(e) = salvar_config(&raiz, &cfg) {
        return erro(format!(
            "não foi possível gravar {}: {e}",
            destino.display()
        ));
    }
    println!("Criado {}", destino.display());
    ExitCode::SUCCESS
}
