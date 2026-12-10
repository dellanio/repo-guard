use chrono::{Days, NaiveDate};
use clap::error::ErrorKind;
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use repoguard::catalogo::{self, NivelRegra};
use repoguard::config::{
    AlcanceWaiver, ConfigProjeto, ErroConfig, Waiver, caminho_denylist, carregar_config,
    carregar_denylist, ler_arquivo_do_repo, salvar_config,
};
use repoguard::escopo::{descobrir_raiz, montar_escopo};
use repoguard::modelo::{Categoria, Nivel, Perfil, Visibilidade};
use repoguard::politica::{LimiteFalha, PRAZO_MAXIMO_WAIVER_DIAS, SituacaoWaiver, situacao_waiver};
use repoguard::relatorio::{Formato, renderizar, resumo, uma_linha};
use repoguard::scan::{
    OpcoesScan, executar_scan, hoje_utc, nome_perfil, nome_visibilidade, stacks_sem_validador,
};
use repoguard::stack::{self, Stack};
use repoguard::validador::{self, VALIDADORES_ESPERADOS};
use repoguard::validadores;
use sha2::{Digest, Sha256};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const SAIDA_ERRO: u8 = 3;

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
    /// Mostra o estado da denylist e o perfil e a visibilidade efetivos.
    Doctor,
}

#[derive(Clone, Copy, ValueEnum)]
enum PerfilArg {
    Poc,
    Padrao,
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

#[derive(Clone, Copy, ValueEnum)]
enum FormatoArg {
    Text,
    Json,
    Markdown,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOnArg {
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
struct ArgsScan {
    #[arg(default_value = ".")]
    caminho: PathBuf,
    #[arg(long = "profile", value_enum)]
    perfil: Option<PerfilArg>,
    /// Repositório público.
    #[arg(long, visible_alias = "public")]
    publico: bool,
    /// Repositório privado.
    #[arg(long)]
    privado: bool,
    #[arg(long, value_enum, default_value = "text")]
    format: FormatoArg,
    /// Grava o relatório neste arquivo e imprime só o resumo.
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long = "fail-on", value_enum)]
    fail_on: Option<FailOnArg>,
}

#[derive(Args)]
#[command(group(ArgGroup::new("vis").args(["publico", "privado"])))]
struct ArgsInit {
    #[arg(default_value = ".")]
    caminho: PathBuf,
    #[arg(long = "profile", value_enum)]
    perfil: Option<PerfilArg>,
    #[arg(long, visible_alias = "public")]
    publico: bool,
    #[arg(long)]
    privado: bool,
    /// Repositório no GitHub, no formato DONO/REPO.
    #[arg(long)]
    github: Option<String>,
    /// Sobrescreve um `.repoguard.yml` existente.
    #[arg(long)]
    forcar: bool,
}

#[derive(Subcommand)]
enum AcaoWaiver {
    /// Adiciona um waiver (prazo máximo de 90 dias).
    Add(ArgsWaiverAdd),
    /// Lista os waivers e os agentes permitidos.
    List {
        #[arg(default_value = ".")]
        caminho: PathBuf,
    },
}

#[derive(Args)]
#[command(group(ArgGroup::new("alcance").required(true).multiple(false)
    .args(["arquivo", "alvo_github", "pasta", "escopo_repositorio"])))]
struct ArgsWaiverAdd {
    #[arg(long)]
    regra: String,
    #[arg(long)]
    arquivo: Option<String>,
    #[arg(long)]
    linha: Option<u32>,
    #[arg(long = "alvo-github")]
    alvo_github: bool,
    #[arg(long)]
    pasta: Option<String>,
    #[arg(long = "escopo-repositorio")]
    escopo_repositorio: bool,
    #[arg(long)]
    motivo: String,
    #[arg(long)]
    autor: String,
    #[arg(long = "expira-em", value_parser = parse_data)]
    expira_em: NaiveDate,
    #[arg(long, default_value = ".")]
    caminho: PathBuf,
}

fn parse_data(s: &str) -> Result<NaiveDate, String> {
    s.parse::<NaiveDate>()
        .map_err(|_| format!("data inválida: '{s}' (use AAAA-MM-DD)"))
}

fn erro(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("erro: {msg}");
    ExitCode::from(SAIDA_ERRO)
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
        Comando::Scan(a) => cmd_scan(a),
        Comando::Init(a) => cmd_init(a),
        Comando::Detect { caminho } => cmd_detect(&caminho),
        Comando::Explain { regra } => cmd_explain(&regra),
        Comando::Waiver { acao } => match acao {
            AcaoWaiver::Add(a) => cmd_waiver_add(a),
            AcaoWaiver::List { caminho } => cmd_waiver_list(&caminho),
        },
        Comando::Doctor => cmd_doctor(),
    }
}

fn visibilidade_da_flag(publico: bool, privado: bool) -> Option<Visibilidade> {
    if publico {
        Some(Visibilidade::Publica)
    } else if privado {
        Some(Visibilidade::Privada)
    } else {
        None
    }
}

fn nome_stack(s: &Stack) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

// ---- scan ----

fn cmd_scan(a: ArgsScan) -> ExitCode {
    let opcoes = OpcoesScan {
        caminho: a.caminho,
        perfil: a.perfil.map(Into::into),
        visibilidade: visibilidade_da_flag(a.publico, a.privado),
        fail_on: a.fail_on.map(Into::into),
    };
    let relatorio = match executar_scan(&opcoes, hoje_utc()) {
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

// ---- init ----

fn perguntar(texto: &str) -> Option<String> {
    print!("{texto}");
    let _ = std::io::stdout().flush();
    let mut linha = String::new();
    std::io::stdin().read_line(&mut linha).ok()?;
    let t = linha.trim().to_string();
    (!t.is_empty()).then_some(t)
}

fn cmd_init(a: ArgsInit) -> ExitCode {
    let raiz = match descobrir_raiz(&a.caminho) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    let destino = raiz.join(".repoguard.yml");
    if std::fs::symlink_metadata(&destino).is_ok() && !a.forcar {
        return erro(format!(
            "{} já existe; use --forcar para sobrescrever",
            destino.display()
        ));
    }
    let mut perfil: Option<Perfil> = a.perfil.map(Into::into);
    let mut vis = visibilidade_da_flag(a.publico, a.privado);
    let mut github = a.github;
    let falta_flag = perfil.is_none() || vis.is_none() || github.is_none();
    if falta_flag && std::io::stdin().is_terminal() {
        if perfil.is_none() {
            perfil = match perguntar("Perfil (poc/padrao/producao) [vazio = padrao]: ").as_deref() {
                Some("poc") => Some(Perfil::Poc),
                Some("producao") => Some(Perfil::Producao),
                Some("padrao") | None => None,
                Some(outro) => return erro(format!("perfil desconhecido: {outro}")),
            };
        }
        if vis.is_none() {
            vis = match perguntar("Visibilidade (publica/privada) [vazio = não informar]: ")
                .as_deref()
            {
                Some("publica" | "publico" | "pública") => Some(Visibilidade::Publica),
                Some("privada" | "privado") => Some(Visibilidade::Privada),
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

// ---- detect ----

fn cmd_detect(caminho: &Path) -> ExitCode {
    let raiz = match descobrir_raiz(caminho) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    let cfg = match carregar_config(&raiz) {
        Ok(c) => c,
        Err(e) => return erro(e),
    };
    let escopo = match montar_escopo(caminho, &cfg.ignorados) {
        Ok(e) => e,
        Err(e) => return erro(e),
    };
    let stacks = stack::detectar(&escopo);
    let lista = if stacks.is_empty() {
        "nenhuma".to_string()
    } else {
        stacks.iter().map(nome_stack).collect::<Vec<_>>().join(", ")
    };
    println!("Stacks detectadas: {lista}");
    let sem = stacks_sem_validador(&stacks);
    if !sem.is_empty() {
        let l: Vec<String> = sem.iter().map(nome_stack).collect();
        println!("Sem validador esperado para: {}", l.join(", "));
    }
    let publica = cfg.visibilidade == Some(Visibilidade::Publica);
    let implementados: Vec<&str> = validadores::todos().iter().map(|v| v.id()).collect();
    println!("\nValidadores:");
    for e in VALIDADORES_ESPERADOS {
        let situacao = if e.so_publico && !publica {
            "não se aplica (só em repositório público)".to_string()
        } else if e.stack.is_some_and(|s| !stacks.contains(&s)) {
            "não se aplica (stack não detectada)".to_string()
        } else if cfg.desligados.iter().any(|d| d == e.id) {
            "desligado na configuração".to_string()
        } else if implementados.contains(&e.id) {
            "rodaria".to_string()
        } else {
            "ainda não disponível".to_string()
        };
        println!("  {}: {situacao}", e.id);
    }
    ExitCode::SUCCESS
}

// ---- explain ----

fn cmd_explain(id: &str) -> ExitCode {
    let Some(r) = catalogo::buscar(id) else {
        return erro(format!("regra desconhecida: {id}"));
    };
    let categoria = match r.categoria {
        Categoria::Seguranca => "segurança",
        Categoria::Publicacao => "publicação",
        Categoria::Administrativa => "administrativa",
    };
    let nivel = match r.nivel {
        NivelRegra::Fixo(n) => format!("{n:?}").to_lowercase(),
        NivelRegra::DaOrigem => "do scanner".to_string(),
    };
    println!("{} ({})", r.titulo, r.id);
    println!("Categoria: {categoria}");
    println!("Nível: {nivel}");
    println!("Só público: {}", if r.so_publico { "sim" } else { "não" });
    println!("Por quê: {}", r.por_que);
    println!("Como corrigir: {}", r.como_corrigir);
    println!("Como verificar: {}", r.como_verificar);
    ExitCode::SUCCESS
}

// ---- waiver ----

fn hash_da_linha(linha: &str) -> String {
    hex::encode(Sha256::digest(linha.trim().as_bytes()))[..12].to_string()
}

fn caminho_relativo_seguro(c: &str) -> bool {
    !c.is_empty()
        && !c.contains('\\')
        && !c.starts_with('/')
        && !c.contains(':')
        && !c.split('/').any(|s| s == "..")
}

fn cmd_waiver_add(a: ArgsWaiverAdd) -> ExitCode {
    if catalogo::buscar(&a.regra).is_none() && validador::esperado(&a.regra).is_none() {
        return erro(format!(
            "regra desconhecida: {} (use um id do catálogo ou de validador)",
            a.regra
        ));
    }
    if a.motivo.trim().is_empty() || a.autor.trim().is_empty() {
        return erro("--motivo e --autor não podem ficar em branco");
    }
    for caminho in [a.arquivo.as_deref(), a.pasta.as_deref()]
        .into_iter()
        .flatten()
    {
        if !caminho_relativo_seguro(caminho) {
            return erro(format!(
                "caminho inválido '{caminho}': use um caminho relativo à raiz, com '/', sem '..'"
            ));
        }
    }
    if a.linha.is_some() && a.arquivo.is_none() {
        return erro("--linha exige --arquivo");
    }
    let hoje = hoje_utc();
    let limite = hoje.checked_add_days(Days::new(PRAZO_MAXIMO_WAIVER_DIAS));
    if a.expira_em < hoje || limite.is_none_or(|l| a.expira_em > l) {
        return erro(format!(
            "expira-em deve ser de hoje ({hoje}) até {PRAZO_MAXIMO_WAIVER_DIAS} dias depois"
        ));
    }
    let raiz = match descobrir_raiz(&a.caminho) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    let mut cfg = match carregar_config(&raiz) {
        Ok(c) => c,
        Err(e) => return erro(e),
    };
    let alcance = if let Some(arquivo) = a.arquivo {
        let hash_linha = match a.linha {
            None => None,
            Some(n) => {
                let texto = match ler_arquivo_do_repo(&raiz, &arquivo) {
                    Ok(Some(b)) => String::from_utf8_lossy(&b).into_owned(),
                    Ok(None) => return erro(format!("não foi possível ler {arquivo}: não existe")),
                    Err(ErroConfig::Invalida(m)) => return erro(m),
                    Err(e) => return erro(e),
                };
                let Some(linha) = (n as usize)
                    .checked_sub(1)
                    .and_then(|i| texto.lines().nth(i))
                else {
                    return erro(format!("{arquivo} não tem a linha {n}"));
                };
                Some(hash_da_linha(linha))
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
    });
    if let Err(e) = salvar_config(&raiz, &cfg) {
        return erro(format!("não foi possível gravar .repoguard.yml: {e}"));
    }
    eprintln!("aviso: comentários do .repoguard.yml não são preservados");
    println!(
        "Waiver adicionado em {}",
        raiz.join(".repoguard.yml").display()
    );
    ExitCode::SUCCESS
}

fn descricao_alcance(a: &AlcanceWaiver) -> String {
    match a {
        AlcanceWaiver::Arquivo { arquivo, linha, .. } => match linha {
            Some(l) => format!("arquivo {arquivo}:{l}"),
            None => format!("arquivo {arquivo}"),
        },
        AlcanceWaiver::Github => "alvo github".to_string(),
        AlcanceWaiver::Pasta(p) => format!("pasta {p}"),
        AlcanceWaiver::Repositorio => "repositório inteiro".to_string(),
    }
}

fn status_waiver(w: &Waiver, hoje: NaiveDate) -> &'static str {
    match situacao_waiver(w, hoje) {
        SituacaoWaiver::Valido => "válido",
        SituacaoWaiver::Vencido => "vencido",
        SituacaoWaiver::Invalido => "inválido",
    }
}

fn cmd_waiver_list(caminho: &Path) -> ExitCode {
    let raiz = match descobrir_raiz(caminho) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    let cfg = match carregar_config(&raiz) {
        Ok(c) => c,
        Err(e) => return erro(e),
    };
    let hoje = hoje_utc();
    println!("Waivers:");
    if cfg.waivers.is_empty() {
        println!("  nenhum");
    }
    // Texto do .repoguard.yml passa pela mesma neutralização do relatório (sem ESC, CR, LF…).
    for w in &cfg.waivers {
        println!(
            "  {} | {} | motivo: {} | autor: {} | expira em: {} | {}",
            uma_linha(&w.id),
            uma_linha(&descricao_alcance(&w.alcance)),
            uma_linha(w.motivo.as_deref().unwrap_or("-")),
            uma_linha(w.autor.as_deref().unwrap_or("-")),
            w.expira_em.map_or("-".to_string(), |d| d.to_string()),
            status_waiver(w, hoje)
        );
    }
    println!("Agentes permitidos:");
    if cfg.agentes_permitidos.is_empty() {
        println!("  nenhum");
    }
    for g in &cfg.agentes_permitidos {
        println!(
            "  {} | motivo: {}",
            uma_linha(&g.caminho),
            uma_linha(&g.motivo)
        );
    }
    ExitCode::SUCCESS
}

// ---- doctor ----

fn cmd_doctor() -> ExitCode {
    let caminho = caminho_denylist();
    println!("Denylist: {}", caminho.display());
    match carregar_denylist() {
        Err(e) => return erro(e),
        Ok(None) => println!("  não existe"),
        Ok(Some(d)) => {
            let n = d.literais.len() + d.regex.len() + d.allowed_git_emails.len();
            println!("  existe, {n} entradas");
        }
    }
    let raiz = match descobrir_raiz(Path::new(".")) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    let cfg = match carregar_config(&raiz) {
        Ok(c) => c,
        Err(e) => return erro(e),
    };
    let perfil = cfg.perfil.unwrap_or(Perfil::Padrao);
    let (vis, nota) = match cfg.visibilidade {
        Some(v) => (v, ""),
        None => (Visibilidade::Privada, " (assumida: não informada)"),
    };
    println!("Repositório: {}", raiz.display());
    println!("Perfil efetivo: {}", nome_perfil(perfil));
    println!("Visibilidade efetiva: {}{nota}", nome_visibilidade(vis));
    ExitCode::SUCCESS
}
