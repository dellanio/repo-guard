use super::{SAIDA_ERRO, erro, erro_texto};
use repoguard::config::{caminho_denylist, carregar_config, carregar_denylist};
use repoguard::escopo::descobrir_raiz;
use repoguard::ferramentas::checagem::conectores_por_ferramenta;
use repoguard::ferramentas::instalar::baixar_https;
use repoguard::ferramentas::{
    EstadoFerramenta, FERRAMENTAS, estado_em, instalar, pasta_ferramentas, plataforma_atual,
};
use repoguard::i18n::{Idioma, msg, t};
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::scan::{nome_perfil, nome_visibilidade};
use repoguard::validador::VALIDADORES_ESPERADOS;
use std::path::Path;
use std::process::ExitCode;

pub fn cmd_doctor(install: bool, idioma: Idioma) -> ExitCode {
    if install {
        return cmd_install(idioma);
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

/// `doctor --install`: instala as ferramentas ausentes (ou em outra versão) desta plataforma, conferindo
/// o SHA-256 do manifesto. Sai com 3 se alguma falhar. É o único comando que usa a rede.
fn cmd_install(idioma: Idioma) -> ExitCode {
    let pasta = pasta_ferramentas();
    if !pasta.is_absolute() {
        return erro(
            idioma,
            &msg::doctor_install_folder_not_absolute(pasta.display()),
        );
    }
    let Some(p) = plataforma_atual() else {
        return erro(idioma, &msg::doctor_install_no_platform_packages());
    };
    println!("{}", t(idioma, &msg::doctor_tools_folder(pasta.display())));
    let mut falhas = 0;
    for f in FERRAMENTAS {
        match estado_em(f, p, &pasta) {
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
                        erro(
                            idioma,
                            &msg::doctor_install_tool_failed(e.texto(idioma), f.nome),
                        );
                        falhas += 1;
                    }
                }
            }
        }
    }
    if falhas > 0 {
        ExitCode::from(SAIDA_ERRO)
    } else {
        ExitCode::SUCCESS
    }
}
