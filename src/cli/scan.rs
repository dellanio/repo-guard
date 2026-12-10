use super::{PerfilArg, erro, visibilidade_da_flag};
use clap::{ArgGroup, Args, ValueEnum};
use repoguard::ferramentas::checagem::aviso;
use repoguard::modelo::Nivel;
use repoguard::politica::LimiteFalha;
use repoguard::relatorio::{Formato, renderizar, resumo};
use repoguard::scan::{OpcoesScan, executar_scan_com_aviso, hoje_utc};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
pub enum FormatoArg {
    Text,
    Json,
    Markdown,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum FailOnArg {
    Critico,
    Alto,
    Medio,
    Baixo,
    Never,
}

impl From<FailOnArg> for LimiteFalha {
    fn from(f: FailOnArg) -> Self {
        match f {
            FailOnArg::Critico => LimiteFalha::Nivel(Nivel::Critico),
            FailOnArg::Alto => LimiteFalha::Nivel(Nivel::Alto),
            FailOnArg::Medio => LimiteFalha::Nivel(Nivel::Medio),
            FailOnArg::Baixo => LimiteFalha::Nivel(Nivel::Baixo),
            FailOnArg::Never => LimiteFalha::Nunca,
        }
    }
}

#[derive(Args)]
#[command(group(ArgGroup::new("vis").args(["publico", "privado"])))]
pub struct ArgsScan {
    #[arg(default_value = ".")]
    pub caminho: PathBuf,
    #[arg(long = "profile", value_enum)]
    pub perfil: Option<PerfilArg>,
    /// Repositório público.
    #[arg(long, visible_alias = "public")]
    pub publico: bool,
    /// Repositório privado.
    #[arg(long)]
    pub privado: bool,
    #[arg(long, value_enum, default_value = "text")]
    pub format: FormatoArg,
    /// Grava o relatório neste arquivo e imprime só o resumo.
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long = "fail-on", value_enum)]
    pub fail_on: Option<FailOnArg>,
}

pub fn cmd_scan(a: ArgsScan) -> ExitCode {
    let opcoes = OpcoesScan {
        caminho: a.caminho,
        perfil: a.perfil.map(Into::into),
        visibilidade: visibilidade_da_flag(a.publico, a.privado),
        fail_on: a.fail_on.map(Into::into),
    };
    let relatorio = match executar_scan_com_aviso(&opcoes, hoje_utc(), &|ausentes| {
        // No stderr, em qualquer formato: o stdout fica só com o relatório.
        if let Some(a) = aviso(ausentes) {
            eprintln!("{a}");
        }
    }) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    let formato = match a.format {
        FormatoArg::Text => Formato::Texto,
        FormatoArg::Json => Formato::Json,
        FormatoArg::Markdown => Formato::Markdown,
    };
    match a.out {
        Some(arquivo) => {
            let completo = renderizar(&relatorio, formato);
            if let Err(e) = std::fs::write(&arquivo, completo) {
                return erro(format!(
                    "não foi possível gravar {}: {e}",
                    arquivo.display()
                ));
            }
            print!("{}", resumo(&relatorio));
            println!("Relatório gravado em {}", arquivo.display());
        }
        None => {
            print!("{}", renderizar(&relatorio, formato));
        }
    }
    let _ = std::io::stdout().flush();
    ExitCode::from(relatorio.avaliacao.codigo_saida.clamp(0, 255) as u8)
}
