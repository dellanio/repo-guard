use super::{erro, erro_texto};
use chrono::{Days, NaiveDate};
use clap::{ArgGroup, Args, Subcommand};
use repoguard::config::{
    AlcanceWaiver, ErroConfig, Waiver, carregar_config, id_de_waiver_conhecido,
    ler_arquivo_do_repo, salvar_config,
};
use repoguard::escopo::descobrir_raiz;
use repoguard::i18n::{Idioma, Msg, msg, t};
use repoguard::linha_waiver::hash_da_linha_n;
use repoguard::politica::{
    PRAZO_MAXIMO_WAIVER_DIAS, REGRAS_COM_HOST, SituacaoWaiver, achado_do_waiver, host_do_waiver,
    situacao_waiver,
};
use repoguard::relatorio::uma_linha;
use repoguard::scan::hoje_utc;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum AcaoWaiver {
    /// Add a waiver (90 days at most).
    Add(Box<ArgsWaiverAdd>),
    /// List the waivers and the allowed agents.
    List {
        /// Repository folder.
        #[arg(value_name = "PATH", default_value = ".")]
        caminho: PathBuf,
    },
}

#[derive(Args)]
#[command(group(ArgGroup::new("alcance").required(true).multiple(false)
    .args(["arquivo", "alvo_github", "pasta", "escopo_repositorio"])))]
pub struct ArgsWaiverAdd {
    /// Rule id to waive.
    #[arg(long = "rule", value_name = "RULE")]
    pub regra: String,
    /// Scope: a file, as a path relative to the repository root.
    #[arg(long = "file", value_name = "FILE")]
    pub arquivo: Option<String>,
    /// Line number in `--file`; the waiver is tied to that line's content.
    #[arg(long = "line", value_name = "LINE")]
    pub linha: Option<u32>,
    /// Scope: the GitHub settings target.
    #[arg(long = "github-target")]
    pub alvo_github: bool,
    /// Scope: a folder, as a path relative to the repository root.
    #[arg(long = "folder", value_name = "FOLDER")]
    pub pasta: Option<String>,
    /// Scope: the whole repository.
    #[arg(long = "repository-scope")]
    pub escopo_repositorio: bool,
    /// Package the waiver covers (only for `dependencies.cve`, where it is required).
    #[arg(long = "package", value_name = "NAME")]
    pub pacote: Option<String>,
    /// Vulnerability id or alias the waiver covers (only for `dependencies.cve`, where it is required).
    #[arg(long = "vulnerability", value_name = "ID")]
    pub vulnerabilidade: Option<String>,
    /// Host the waiver covers, as shown in the evidence (required for supply-chain.insecure-source,
    /// .unknown-source, .unpinned-git and .wrapper-unverified, refused for other rules).
    #[arg(long = "host", value_name = "HOST")]
    pub host: Option<String>,
    /// Accept only the finding with this id (12 hex characters, as shown in the report).
    #[arg(long = "finding", value_name = "ID")]
    pub achado: Option<String>,
    /// Date the exception was approved (YYYY-MM-DD), not in the future.
    #[arg(long = "approved-on", value_name = "DATE", value_parser = parse_data)]
    pub aprovado_em: Option<NaiveDate>,
    /// Why the waiver is acceptable.
    #[arg(long = "reason", value_name = "TEXT")]
    pub motivo: String,
    /// Who approved the waiver.
    #[arg(long = "author", value_name = "NAME")]
    pub autor: String,
    /// Expiry date (YYYY-MM-DD), at most 90 days from today.
    #[arg(long = "expires-on", value_name = "DATE", value_parser = parse_data)]
    pub expira_em: NaiveDate,
    /// Repository folder.
    #[arg(long = "path", value_name = "PATH", default_value = ".")]
    pub caminho: PathBuf,
}

pub fn parse_data(s: &str) -> Result<NaiveDate, String> {
    s.parse::<NaiveDate>()
        // O analisador do clap roda antes de o idioma existir: a mensagem sai em inglês, como o resto do clap.
        .map_err(|_| t(Idioma::En, &msg::waiver_invalid_date(s)))
}

fn caminho_relativo_seguro(c: &str) -> bool {
    !c.is_empty()
        && !c.contains('\\')
        && !c.starts_with('/')
        && !c.contains(':')
        && !c.split('/').any(|s| s == "..")
}

pub fn cmd_waiver_add(a: ArgsWaiverAdd, idioma: Idioma) -> ExitCode {
    if !id_de_waiver_conhecido(&a.regra) {
        return erro(idioma, &msg::waiver_unknown_rule(&a.regra));
    }
    // `package` e `vulnerability` são exigidos em `dependencies.cve` e recusados nas outras regras.
    let em_branco = |v: &Option<String>| v.as_deref().is_none_or(|s| s.trim().is_empty());
    if a.regra == "dependencies.cve" {
        if em_branco(&a.pacote) || em_branco(&a.vulnerabilidade) {
            return erro(
                idioma,
                &msg::waiver_package_and_vulnerability_required(&a.regra),
            );
        }
    } else if a.pacote.is_some() || a.vulnerabilidade.is_some() {
        return erro(idioma, &msg::waiver_package_and_vulnerability_not_allowed());
    }
    let host = if REGRAS_COM_HOST.contains(&a.regra.as_str()) {
        if em_branco(&a.host) {
            return erro(idioma, &msg::waiver_host_flag_required(&a.regra));
        }
        let Some(h) = a.host.as_deref().and_then(host_do_waiver) else {
            return erro(idioma, &msg::waiver_host_flag_malformed());
        };
        Some(h)
    } else if a.host.is_some() {
        return erro(idioma, &msg::waiver_host_flag_not_allowed());
    } else {
        None
    };
    if a.motivo.trim().is_empty() || a.autor.trim().is_empty() {
        return erro(idioma, &msg::waiver_blank_reason_or_author());
    }
    for caminho in [a.arquivo.as_deref(), a.pasta.as_deref()]
        .into_iter()
        .flatten()
    {
        if !caminho_relativo_seguro(caminho) {
            return erro(idioma, &msg::waiver_invalid_path(caminho));
        }
    }
    if a.linha.is_some() && a.arquivo.is_none() {
        return erro(idioma, &msg::waiver_line_needs_file());
    }
    let hoje = hoje_utc();
    if let Some(f) = a.achado.as_deref() {
        if achado_do_waiver(f).is_none() {
            return erro(idioma, &msg::waiver_finding_flag_malformed());
        }
        if repoguard::catalogo::buscar(&a.regra).is_none() {
            return erro(idioma, &msg::waiver_finding_only_for_rules(&a.regra));
        }
    }
    if a.aprovado_em.is_some_and(|d| d > hoje) {
        return erro(idioma, &msg::waiver_approved_on_future(&a.regra));
    }
    let limite = hoje.checked_add_days(Days::new(PRAZO_MAXIMO_WAIVER_DIAS));
    if a.expira_em < hoje || limite.is_none_or(|l| a.expira_em > l) {
        return erro(
            idioma,
            &msg::waiver_expiry_out_of_range(PRAZO_MAXIMO_WAIVER_DIAS, hoje),
        );
    }
    let raiz = match descobrir_raiz(&a.caminho) {
        Ok(r) => r,
        Err(e) => return erro(idioma, &e),
    };
    let mut cfg = match carregar_config(&raiz) {
        Ok(c) => c,
        Err(e) => return erro_texto(idioma, &e.texto(idioma)),
    };
    let alcance = if let Some(arquivo) = a.arquivo {
        let hash_linha = match a.linha {
            None => None,
            Some(n) => {
                let conteudo = match ler_arquivo_do_repo(&raiz, &arquivo) {
                    Ok(Some(b)) => b,
                    Ok(None) => return erro(idioma, &msg::waiver_file_missing(&arquivo)),
                    Err(ErroConfig::Invalida(m)) => return erro(idioma, &m),
                    Err(e) => return erro_texto(idioma, &e.texto(idioma)),
                };
                let Some(hash) = hash_da_linha_n(&conteudo, n) else {
                    return erro(idioma, &msg::waiver_no_such_line(&arquivo, n));
                };
                Some(hash)
            }
        };
        AlcanceWaiver::Arquivo {
            arquivo,
            linha: a.linha,
            hash_linha,
        }
    } else if a.alvo_github {
        AlcanceWaiver::Github
    } else if let Some(p) = a.pasta {
        AlcanceWaiver::Pasta(p)
    } else {
        AlcanceWaiver::Repositorio
    };
    cfg.waivers.push(Waiver {
        id: a.regra,
        alcance,
        motivo: Some(a.motivo),
        autor: Some(a.autor),
        expira_em: Some(a.expira_em),
        pacote: a.pacote,
        vulnerabilidade: a.vulnerabilidade,
        host,
        achado: a.achado,
        aprovado_em: a.aprovado_em,
    });
    if let Err(e) = salvar_config(&raiz, &cfg) {
        return erro(idioma, &msg::waiver_write_failed(e));
    }
    eprintln!("{}", t(idioma, &msg::waiver_comments_not_preserved()));
    println!(
        "{}",
        t(
            idioma,
            &msg::waiver_added(raiz.join(".repoguard.yml").display())
        )
    );
    ExitCode::SUCCESS
}

fn descricao_alcance(a: &AlcanceWaiver) -> Msg {
    match a {
        AlcanceWaiver::Arquivo { arquivo, linha, .. } => match linha {
            Some(l) => msg::waiver_scope_file_line(arquivo, l),
            None => msg::waiver_scope_file(arquivo),
        },
        AlcanceWaiver::Github => msg::waiver_scope_github(),
        AlcanceWaiver::Pasta(p) => msg::waiver_scope_folder(p),
        AlcanceWaiver::Repositorio => msg::waiver_scope_repository(),
    }
}

fn status_waiver(w: &Waiver, hoje: NaiveDate) -> Msg {
    match situacao_waiver(w, hoje) {
        SituacaoWaiver::Valido => msg::waiver_status_valid(),
        SituacaoWaiver::Vencido => msg::waiver_status_expired(),
        SituacaoWaiver::Invalido => msg::waiver_status_invalid(),
    }
}

/// `finding` (só bem formado) e `approved_on`, como aparecem ao lado do alcance.
fn notas_de_aprovacao(idioma: Idioma, w: &Waiver) -> String {
    let achado = w.achado.as_deref().and_then(achado_do_waiver);
    [
        achado.map(msg::report_waiver_finding),
        w.aprovado_em
            .map(|d| msg::report_waiver_approved_on(d.to_string())),
    ]
    .into_iter()
    .flatten()
    .map(|m| format!(" ({})", t(idioma, &m)))
    .collect()
}

pub fn cmd_waiver_list(caminho: &Path, idioma: Idioma) -> ExitCode {
    let raiz = match descobrir_raiz(caminho) {
        Ok(r) => r,
        Err(e) => return erro(idioma, &e),
    };
    let cfg = match carregar_config(&raiz) {
        Ok(c) => c,
        Err(e) => return erro_texto(idioma, &e.texto(idioma)),
    };
    let hoje = hoje_utc();
    println!("{}", t(idioma, &msg::waiver_list_header()));
    if cfg.waivers.is_empty() {
        println!("{}", t(idioma, &msg::waiver_none()));
    }
    // Texto do .repoguard.yml passa pela mesma neutralização do relatório (sem ESC, CR, LF…).
    for w in &cfg.waivers {
        let mut escopo = t(idioma, &descricao_alcance(&w.alcance));
        if let (Some(p), Some(v)) = (&w.pacote, &w.vulnerabilidade) {
            escopo.push_str(&format!(
                " ({})",
                t(idioma, &msg::report_waiver_dependency(p, v))
            ));
        }
        if let Some(h) = w.host.as_deref().and_then(host_do_waiver) {
            escopo.push_str(&format!(" ({})", t(idioma, &msg::report_waiver_host(&h))));
        }
        escopo.push_str(&notas_de_aprovacao(idioma, w));
        let status = t(idioma, &status_waiver(w, hoje));
        println!(
            "{}",
            t(
                idioma,
                &msg::waiver_list_line(
                    uma_linha(w.autor.as_deref().unwrap_or("-")),
                    w.expira_em.map_or("-".to_string(), |d| d.to_string()),
                    uma_linha(&w.id),
                    uma_linha(w.motivo.as_deref().unwrap_or("-")),
                    uma_linha(&escopo),
                    status,
                )
            )
        );
    }
    println!("{}", t(idioma, &msg::waiver_allowed_agents_header()));
    if cfg.agentes_permitidos.is_empty() {
        println!("{}", t(idioma, &msg::waiver_none()));
    }
    for g in &cfg.agentes_permitidos {
        println!(
            "{}",
            t(
                idioma,
                &msg::waiver_allowed_agent_line(uma_linha(&g.caminho), uma_linha(&g.motivo))
            )
        );
    }
    ExitCode::SUCCESS
}
