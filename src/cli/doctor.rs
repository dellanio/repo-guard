use super::erro;
use repoguard::config::{caminho_denylist, carregar_config, carregar_denylist};
use repoguard::escopo::descobrir_raiz;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::scan::{nome_perfil, nome_visibilidade};
use std::path::Path;
use std::process::ExitCode;

pub fn cmd_doctor() -> ExitCode {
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
