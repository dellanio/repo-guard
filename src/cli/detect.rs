use super::{erro, erro_texto, nome_stack};
use repoguard::conectores;
use repoguard::config::carregar_config;
use repoguard::escopo::{descobrir_raiz, montar_escopo};
use repoguard::i18n::{Idioma, msg, t};
use repoguard::modelo::Visibilidade;
use repoguard::scan::stacks_sem_validador;
use repoguard::stack;
use repoguard::validador::{Aplicabilidade, VALIDADORES_ESPERADOS, aplicabilidade};
use std::path::Path;
use std::process::ExitCode;

pub fn cmd_detect(caminho: &Path, idioma: Idioma) -> ExitCode {
    let raiz = match descobrir_raiz(caminho) {
        Ok(r) => r,
        Err(e) => return erro(idioma, &e),
    };
    let cfg = match carregar_config(&raiz) {
        Ok(c) => c,
        Err(e) => return erro_texto(idioma, &e.texto(idioma)),
    };
    let escopo = match montar_escopo(caminho, &cfg.ignorados) {
        Ok(e) => e,
        Err(e) => return erro(idioma, &e),
    };
    let stacks = stack::detectar(&escopo);
    let lista = if stacks.is_empty() {
        t(idioma, &msg::detect_stacks_none())
    } else {
        stacks.iter().map(nome_stack).collect::<Vec<_>>().join(", ")
    };
    println!("{}", t(idioma, &msg::detect_stacks(lista)));
    let sem = stacks_sem_validador(&stacks);
    if !sem.is_empty() {
        let l: Vec<String> = sem.iter().map(nome_stack).collect();
        println!(
            "{}",
            t(idioma, &msg::detect_no_expected_validator(l.join(", ")))
        );
    }
    let visibilidade = cfg.visibilidade.unwrap_or(Visibilidade::Privada);
    let implementados: Vec<&str> = conectores::todos().iter().map(|v| v.id()).collect();
    println!("\n{}", t(idioma, &msg::detect_validators_header()));
    for e in VALIDADORES_ESPERADOS {
        let implementado = implementados.contains(&e.id);
        let situacao = match aplicabilidade(e, &stacks, visibilidade, &cfg, implementado) {
            Aplicabilidade::SoPublico => msg::detect_public_only(),
            Aplicabilidade::StackAusente => msg::detect_stack_absent(),
            Aplicabilidade::Desligado => msg::detect_disabled(),
            Aplicabilidade::NaoImplementado => msg::detect_not_available(),
            Aplicabilidade::Roda => msg::detect_would_run(),
        };
        println!(
            "{}",
            t(
                idioma,
                &msg::detect_validator_line(e.id, t(idioma, &situacao))
            )
        );
    }
    ExitCode::SUCCESS
}
