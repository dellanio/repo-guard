use super::{SAIDA_ERRO, erro};
use repoguard::config::{caminho_denylist, carregar_config, carregar_denylist};
use repoguard::escopo::descobrir_raiz;
use repoguard::ferramentas::checagem::conectores_por_ferramenta;
use repoguard::ferramentas::instalar::baixar_https;
use repoguard::ferramentas::{
    EstadoFerramenta, FERRAMENTAS, estado_em, instalar, pasta_ferramentas, plataforma_atual,
};
use repoguard::i18n::Idioma;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::scan::{nome_perfil, nome_visibilidade};
use repoguard::validador::VALIDADORES_ESPERADOS;
use std::path::Path;
use std::process::ExitCode;

pub fn cmd_doctor(install: bool, _idioma: Idioma) -> ExitCode {
    if install {
        return cmd_install();
    }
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
    listar_ferramentas();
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

/// Lista cada ferramenta do manifesto: instalada (na versão do manifesto), ausente ou em outra versão.
/// Só a pasta do repo-guard conta; uma cópia no `PATH` é ignorada.
fn listar_ferramentas() {
    let pasta = pasta_ferramentas();
    println!("Ferramentas: {}", pasta.display());
    if !pasta.is_absolute() {
        println!("  aviso: a pasta não é um caminho absoluto; nenhuma ferramenta é usada");
    }
    let Some(p) = plataforma_atual() else {
        println!("  esta plataforma não tem pacotes no manifesto");
        return;
    };
    let usos = conectores_por_ferramenta(VALIDADORES_ESPERADOS);
    let mut faltam = false;
    for f in FERRAMENTAS {
        let usado_por = match usos.get(f.nome) {
            Some(c) if !c.is_empty() => format!("; usada por: {}", c.join(", ")),
            _ => "; nenhum conector a usa".to_string(),
        };
        match estado_em(f, p, &pasta) {
            EstadoFerramenta::Instalada(_) => {
                println!("  {}: instalada ({}){usado_por}", f.nome, f.versao)
            }
            EstadoFerramenta::OutraVersao(outras) => {
                faltam = true;
                println!(
                    "  {}: outra versão instalada, use --install (instalada: {}; manifesto: {}){usado_por}",
                    f.nome,
                    outras.join(", "),
                    f.versao
                );
            }
            EstadoFerramenta::Ausente => {
                faltam = true;
                println!("  {}: ausente (manifesto: {}){usado_por}", f.nome, f.versao);
            }
            EstadoFerramenta::SemPacote => {
                println!("  {}: sem pacote para {p}{usado_por}", f.nome)
            }
        }
    }
    if faltam {
        println!("  → rode: repoguard doctor --install");
    }
}

/// `doctor --install`: instala as ferramentas ausentes (ou em outra versão) desta plataforma, conferindo
/// o SHA-256 do manifesto. Sai com 3 se alguma falhar. É o único comando que usa a rede.
fn cmd_install() -> ExitCode {
    let pasta = pasta_ferramentas();
    if !pasta.is_absolute() {
        return erro(format!(
            "a pasta de ferramentas `{}` não é um caminho absoluto; use um caminho absoluto em \
             REPOGUARD_TOOLS_DIR",
            pasta.display()
        ));
    }
    let Some(p) = plataforma_atual() else {
        return erro("esta plataforma não tem pacotes no manifesto de ferramentas");
    };
    println!("Ferramentas: {}", pasta.display());
    let mut falhas = 0;
    for f in FERRAMENTAS {
        match estado_em(f, p, &pasta) {
            EstadoFerramenta::Instalada(_) => println!("  {}: instalada ({})", f.nome, f.versao),
            EstadoFerramenta::SemPacote => println!("  {}: sem pacote para {p}", f.nome),
            EstadoFerramenta::Ausente | EstadoFerramenta::OutraVersao(_) => {
                println!("  {}: baixando a versão {}", f.nome, f.versao);
                match instalar(f, p, &baixar_https) {
                    Ok(_) => println!("  {}: instalada ({})", f.nome, f.versao),
                    Err(e) => {
                        eprintln!("erro: {}: {e}", f.nome);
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
