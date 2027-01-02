use super::{PerfilArg, SAIDA_ERRO, erro, erro_texto, mostrar_erro, visibilidade_da_flag};
use clap::{ArgGroup, Args, ValueEnum};
use repoguard::config::{caminho_denylist, carregar_config, carregar_denylist};
use repoguard::diagnostico::diagnosticar;
use repoguard::escopo::descobrir_raiz;
use repoguard::ferramentas::base_osv::{
    ECOSSISTEMAS_OSV, agora_utc, atualizar, ler_registro, pasta_base_osv, zip_disponivel,
};
use repoguard::ferramentas::checagem::conectores_por_ferramenta;
use repoguard::ferramentas::instalar::{baixar_https, baixar_https_para_arquivo};
use repoguard::ferramentas::{
    EstadoFerramenta, FERRAMENTAS, Plataforma, estado_em, instalar, pasta_ferramentas,
    plataforma_atual,
};
use repoguard::i18n::{Idioma, msg, t};
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::scan::{OpcoesScan, hoje_utc, nome_perfil, nome_visibilidade};
use repoguard::validador::VALIDADORES_ESPERADOS;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
pub enum FormatoCheck {
    Text,
    Json,
}

#[derive(Args)]
#[command(group(ArgGroup::new("vis_check").args(["publico", "privado"])))]
pub struct ArgsCheck {
    /// With --check: the repository folder (default: the current one).
    #[arg(value_name = "PATH", requires = "check")]
    caminho: Option<PathBuf>,
    /// Say what a scan of the repository would leave unverified, without running the connectors or using the
    /// network. Exits 0 if the coverage would be complete, 2 if partial and 3 on a configuration error.
    #[arg(long, conflicts_with_all = ["install", "update_db"])]
    check: bool,
    /// With --check: output format.
    #[arg(long, value_name = "FORMAT", value_enum, requires = "check")]
    format: Option<FormatoCheck>,
    /// With --check: the profile, as in `scan`.
    #[arg(
        long = "profile",
        value_name = "PROFILE",
        value_enum,
        requires = "check"
    )]
    perfil: Option<PerfilArg>,
    /// With --check: treat the repository as public.
    #[arg(long = "public", requires = "check")]
    publico: bool,
    /// With --check: treat the repository as private.
    #[arg(long = "private", requires = "check")]
    privado: bool,
}

impl ArgsCheck {
    /// A pasta do repositório do comando.
    pub fn pasta(&self) -> PathBuf {
        self.caminho.clone().unwrap_or_else(|| PathBuf::from("."))
    }
}

fn cmd_check(a: ArgsCheck, idioma: Idioma) -> ExitCode {
    let opcoes = OpcoesScan {
        politica: None,
        caminho: a.pasta(),
        perfil: a.perfil.map(Into::into),
        visibilidade: visibilidade_da_flag(a.publico, a.privado),
        fail_on: None,
        idioma,
        github: None,
    };
    let d = match diagnosticar(&opcoes, hoje_utc()) {
        Ok(d) => d,
        Err(e) => return erro_texto(idioma, &e.texto(idioma)),
    };
    match a.format {
        Some(FormatoCheck::Json) => print!("{}", d.json()),
        _ => print!("{}", d.texto()),
    }
    ExitCode::from(d.codigo_saida())
}

pub fn cmd_doctor(install: bool, update_db: bool, check: ArgsCheck, idioma: Idioma) -> ExitCode {
    if check.check {
        return cmd_check(check, idioma);
    }
    if install || update_db {
        return cmd_install(install, update_db, idioma);
    }
    let caminho = caminho_denylist();
    println!("{}", t(idioma, &msg::doctor_denylist(caminho.display())));
    match carregar_denylist() {
        Err(e) => return erro_texto(idioma, &e.texto(idioma)),
        Ok(None) => println!("{}", t(idioma, &msg::doctor_denylist_missing())),
        Ok(Some(d)) => {
            let n = d.literais.len() + d.regex.len() + d.allowed_git_emails.len();
            println!("{}", t(idioma, &msg::doctor_denylist_exists(n as u64)));
        }
    }
    listar_ferramentas(idioma);
    // Opcional e fora do manifesto (§4.13): só informa onde está.
    let apksigner = match repoguard::conectores::android_artifact::apksigner::localizar() {
        Some(c) => msg::android_artifact_doctor_apksigner_found(c.caminho().display()),
        None => msg::android_artifact_doctor_apksigner_missing(),
    };
    println!("{}", t(idioma, &apksigner));
    listar_base_osv(idioma);
    let raiz = match descobrir_raiz(Path::new(".")) {
        Ok(r) => r,
        Err(e) => return erro(idioma, &e),
    };
    let cfg = match carregar_config(&raiz) {
        Ok(c) => c,
        Err(e) => return erro_texto(idioma, &e.texto(idioma)),
    };
    let perfil = cfg.perfil.unwrap_or(Perfil::Padrao);
    let visibilidade = match cfg.visibilidade {
        Some(v) => msg::doctor_effective_visibility(nome_visibilidade(v)),
        None => msg::doctor_effective_visibility_assumed(nome_visibilidade(Visibilidade::Privada)),
    };
    println!("{}", t(idioma, &msg::doctor_repository(raiz.display())));
    println!(
        "{}",
        t(idioma, &msg::doctor_effective_profile(nome_perfil(perfil)))
    );
    println!("{}", t(idioma, &visibilidade));
    ExitCode::SUCCESS
}

/// Lista cada ferramenta do manifesto: instalada (na versão do manifesto), ausente ou em outra versão.
/// Só a pasta do repo-guard conta; uma cópia no `PATH` é ignorada.
fn listar_ferramentas(idioma: Idioma) {
    let pasta = pasta_ferramentas();
    println!("{}", t(idioma, &msg::doctor_tools_folder(pasta.display())));
    if !pasta.is_absolute() {
        println!("{}", t(idioma, &msg::doctor_tools_folder_not_absolute()));
    }
    let Some(p) = plataforma_atual() else {
        println!("{}", t(idioma, &msg::doctor_no_platform_packages()));
        return;
    };
    let usos = conectores_por_ferramenta(VALIDADORES_ESPERADOS);
    let mut faltam = false;
    for f in FERRAMENTAS {
        let usado_por = match usos.get(f.nome) {
            Some(c) if !c.is_empty() => t(idioma, &msg::doctor_used_by(c.join(", "))),
            _ => t(idioma, &msg::doctor_used_by_none()),
        };
        let linha = match estado_em(f, p, &pasta) {
            EstadoFerramenta::Instalada(_) => {
                msg::doctor_tool_installed(f.nome, usado_por, f.versao)
            }
            EstadoFerramenta::OutraVersao(outras) => {
                faltam = true;
                msg::doctor_tool_other_version(outras.join(", "), f.nome, usado_por, f.versao)
            }
            EstadoFerramenta::Ausente => {
                faltam = true;
                msg::doctor_tool_missing(f.nome, usado_por, f.versao)
            }
            EstadoFerramenta::SemPacote => msg::doctor_tool_no_package(p, f.nome, usado_por),
        };
        println!("{}", t(idioma, &linha));
    }
    if faltam {
        println!("{}", t(idioma, &msg::doctor_run_install()));
    }
}

/// Lista a pasta da base do OSV e, por ecossistema, a data do download e a idade em dias, ou "missing".
fn listar_base_osv(idioma: Idioma) {
    let pasta = match pasta_base_osv() {
        Ok(p) => p,
        Err(e) => {
            println!(
                "{}",
                t(idioma, &msg::doctor_osv_db_folder_invalid(t(idioma, &e)))
            );
            return;
        }
    };
    println!("{}", t(idioma, &msg::doctor_osv_db_folder(pasta.display())));
    let reg = ler_registro(&pasta);
    let agora = agora_utc();
    let mut faltam = false;
    for eco in ECOSSISTEMAS_OSV {
        let linha = match reg.ecossistemas.get(eco) {
            Some(e) if zip_disponivel(&pasta, &reg, eco) => {
                let dias = (agora - e.baixado_em).num_days().max(0) as u64;
                msg::doctor_osv_db_present(dias, e.baixado_em.date_naive(), eco)
            }
            _ => {
                faltam = true;
                msg::doctor_osv_db_missing(eco)
            }
        };
        println!("{}", t(idioma, &linha));
    }
    if faltam {
        println!("{}", t(idioma, &msg::doctor_run_update_db()));
    }
}

/// `doctor --install` e `doctor --update-db`: a única parte do produto que usa a rede.
///
/// - `--install`: instala as ferramentas ausentes (ou em outra versão) desta plataforma, conferindo o
///   SHA-256 do manifesto, e baixa os ecossistemas da base do OSV que faltam. Sai com 3 se uma ferramenta
///   falhar.
/// - `--update-db`: baixa de novo os 8 ecossistemas da base do OSV.
///
/// Sai com 3 em erro de configuração e com 1 se algum ecossistema da base falhar.
fn cmd_install(install: bool, update_db: bool, idioma: Idioma) -> ExitCode {
    // Toda a configuração é conferida antes do primeiro download.
    let ferramentas = if install {
        match preparar_ferramentas(idioma) {
            Ok(x) => Some(x),
            Err(codigo) => return codigo,
        }
    } else {
        None
    };
    let pasta_db = match pasta_base_osv() {
        Ok(p) => p,
        Err(e) => return erro(idioma, &e),
    };
    let falhas_ferramentas = match ferramentas {
        Some((pasta, p)) => instalar_ferramentas(&pasta, p, idioma),
        None => 0,
    };
    println!(
        "{}",
        t(idioma, &msg::doctor_osv_db_folder(pasta_db.display()))
    );
    let reg = ler_registro(&pasta_db);
    let ecos: Vec<&str> = ECOSSISTEMAS_OSV
        .into_iter()
        .filter(|e| update_db || !zip_disponivel(&pasta_db, &reg, e))
        .collect();
    let mut falhas_base = 0;
    for eco in &ecos {
        println!("{}", t(idioma, &msg::doctor_osv_db_downloading(eco)));
        // Um ecossistema por vez: a linha de cada um sai assim que ele termina.
        let r = atualizar(&pasta_db, &[eco], &baixar_https_para_arquivo, agora_utc());
        for (nome, res) in r {
            match res {
                Ok(e) => println!(
                    "{}",
                    t(
                        idioma,
                        &msg::doctor_osv_db_updated(nome, e.entradas, e.bytes / (1 << 20))
                    )
                ),
                Err(e) => {
                    mostrar_erro(idioma, &msg::doctor_osv_db_failed(nome, e.texto(idioma)));
                    falhas_base += 1;
                }
            }
        }
    }
    if falhas_ferramentas > 0 {
        ExitCode::from(SAIDA_ERRO)
    } else if falhas_base > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Confere a pasta das ferramentas e a plataforma. Devolve o código de saída de um erro de configuração.
fn preparar_ferramentas(idioma: Idioma) -> Result<(PathBuf, Plataforma), ExitCode> {
    let pasta = pasta_ferramentas();
    if !pasta.is_absolute() {
        return Err(erro(
            idioma,
            &msg::doctor_install_folder_not_absolute(pasta.display()),
        ));
    }
    let Some(p) = plataforma_atual() else {
        return Err(erro(idioma, &msg::doctor_install_no_platform_packages()));
    };
    Ok((pasta, p))
}

/// Instala as ferramentas que faltam. Devolve quantas falharam.
fn instalar_ferramentas(pasta: &Path, p: Plataforma, idioma: Idioma) -> u32 {
    println!("{}", t(idioma, &msg::doctor_tools_folder(pasta.display())));
    let mut falhas = 0;
    for f in FERRAMENTAS {
        match estado_em(f, p, pasta) {
            EstadoFerramenta::Instalada(_) => println!(
                "{}",
                t(idioma, &msg::doctor_tool_installed(f.nome, "", f.versao))
            ),
            EstadoFerramenta::SemPacote => {
                println!("{}", t(idioma, &msg::doctor_tool_no_package(p, f.nome, "")))
            }
            EstadoFerramenta::Ausente | EstadoFerramenta::OutraVersao(_) => {
                println!(
                    "{}",
                    t(idioma, &msg::doctor_install_downloading(f.nome, f.versao))
                );
                match instalar(f, p, &baixar_https) {
                    Ok(_) => println!(
                        "{}",
                        t(idioma, &msg::doctor_tool_installed(f.nome, "", f.versao))
                    ),
                    Err(e) => {
                        mostrar_erro(
                            idioma,
                            &msg::doctor_install_tool_failed(e.texto(idioma), f.nome),
                        );
                        falhas += 1;
                    }
                }
            }
        }
    }
    falhas
}
