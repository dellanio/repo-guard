use super::{PerfilArg, erro_de_avaliacao, erro_operacional, usar_stdout, visibilidade_da_flag};
use clap::{ArgGroup, Args, ValueEnum};
use repoguard::escopo::descobrir_raiz;
use repoguard::ferramentas::checagem::{aviso, aviso_bases};
use repoguard::i18n::{Idioma, msg, t};
use repoguard::modelo::Nivel;
use repoguard::politica::LimiteFalha;
use repoguard::relatorio::{Formato, Relatorio, codigo_do_processo, renderizar, resumo};
use repoguard::scan::{OpcoesScan, executar_scan_com_aviso, hoje_utc};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
pub enum FormatoArg {
    Text,
    Json,
    Markdown,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum FailOnArg {
    #[value(name = "critical")]
    Critico,
    #[value(name = "high")]
    Alto,
    #[value(name = "medium")]
    Medio,
    #[value(name = "low")]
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
    /// Repository folder to scan.
    #[arg(value_name = "PATH", default_value = ".")]
    pub caminho: PathBuf,
    /// Profile that sets how strict the verdict is.
    #[arg(long = "profile", value_name = "PROFILE", value_enum)]
    pub perfil: Option<PerfilArg>,
    /// Treat the repository as public.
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
    /// Lowest severity that makes the scan fail; `never` always exits 0.
    #[arg(long = "fail-on", value_name = "LEVEL", value_enum)]
    pub fail_on: Option<FailOnArg>,
    /// Also validate this GitHub repository's settings (the only way `scan` goes online).
    #[arg(long = "github", value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// Take the whole configuration from this file (same format as `.repoguard.yml`), which must be
    /// outside the scanned repository; the repository's waivers are only listed as proposed.
    #[arg(long = "policy", value_name = "FILE")]
    pub politica: Option<PathBuf>,
}

pub fn cmd_scan(a: ArgsScan, idioma: Idioma) -> ExitCode {
    let pasta = a.caminho.clone();
    let opcoes = OpcoesScan {
        caminho: a.caminho,
        perfil: a.perfil.map(Into::into),
        visibilidade: visibilidade_da_flag(a.publico, a.privado),
        fail_on: a.fail_on.map(Into::into),
        idioma,
        github: a.github,
        politica: a.politica,
    };
    let relatorio = match executar_scan_com_aviso(&opcoes, hoje_utc(), &|ausentes, bases| {
        // No stderr, em qualquer formato: o stdout fica só com o relatório.
        for a in [aviso(idioma, ausentes), aviso_bases(idioma, bases)]
            .into_iter()
            .flatten()
        {
            eprintln!("{a}");
        }
    }) {
        Ok(r) => r,
        Err(e) => return erro_de_avaliacao(idioma, &e),
    };
    imprimir(&relatorio, a.format, a.out, idioma, &pasta)
}

/// Imprime o relatório no formato pedido (ou grava em `out` e imprime só o resumo) e devolve o código
/// de saída. O `github check` e o `artifact check` usam o mesmo caminho. `pasta` é a pasta avaliada: um
/// link simbólico plantado dentro do repositório dela não leva a gravação para outro lugar.
pub fn imprimir(
    relatorio: &Relatorio,
    formato: FormatoArg,
    out: Option<PathBuf>,
    idioma: Idioma,
    pasta: &Path,
) -> ExitCode {
    let formato = match formato {
        FormatoArg::Text => Formato::Texto,
        FormatoArg::Json => Formato::Json,
        FormatoArg::Markdown => Formato::Markdown,
    };
    match out {
        Some(arquivo) => {
            let completo = renderizar(relatorio, formato);
            let raiz = descobrir_raiz(pasta).unwrap_or_else(|_| pasta.to_path_buf());
            if passa_por_link_do_repo(&arquivo, &raiz) {
                return erro_operacional(idioma, &msg::scan_out_symlink(arquivo.display()));
            }
            if let Err(e) = gravar(&arquivo, completo.as_bytes()) {
                return erro_operacional(idioma, &msg::scan_write_failed(e, arquivo.display()));
            }
            usar_stdout();
            print!("{}", resumo(relatorio));
            println!(
                "{}",
                t(idioma, &msg::scan_report_written(arquivo.display()))
            );
        }
        None => {
            usar_stdout();
            print!("{}", renderizar(relatorio, formato));
        }
    }
    let _ = std::io::stdout().flush();
    ExitCode::from(codigo_do_processo(&relatorio.avaliacao))
}

/// `true` se o caminho de `destino` passa por um link simbólico que está dentro do repositório avaliado:
/// o próprio destino, ou uma pasta do caminho que leva para fora dele. Links de quem roda, fora do
/// repositório (como `/dev/stdout`), continuam valendo.
fn passa_por_link_do_repo(destino: &Path, raiz: &Path) -> bool {
    let (Ok(raiz), Ok(destino)) = (std::fs::canonicalize(raiz), std::path::absolute(destino))
    else {
        return true;
    };
    destino.ancestors().any(|parte| {
        if !std::fs::symlink_metadata(parte).is_ok_and(|m| m.file_type().is_symlink()) {
            return false;
        }
        let (Some(pai), Some(nome)) = (parte.parent(), parte.file_name()) else {
            return false;
        };
        // Onde o link está de fato, resolvidos os links das pastas acima dele.
        let Ok(local) = std::fs::canonicalize(pai).map(|p| p.join(nome)) else {
            return true;
        };
        local.starts_with(&raiz)
            && (parte == destino
                || !std::fs::canonicalize(parte).is_ok_and(|alvo| alvo.starts_with(&raiz)))
    })
}

/// Como `std::fs::write`. No Unix, se o destino não era link ao ser conferido, `O_NOFOLLOW` recusa um que
/// apareça depois.
fn gravar(destino: &Path, conteudo: &[u8]) -> std::io::Result<()> {
    let mut opcoes = std::fs::OpenOptions::new();
    opcoes.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if !std::fs::symlink_metadata(destino).is_ok_and(|m| m.file_type().is_symlink()) {
        use std::os::unix::fs::OpenOptionsExt;
        opcoes.custom_flags(libc::O_NOFOLLOW);
    }
    opcoes.open(destino)?.write_all(conteudo)
}
