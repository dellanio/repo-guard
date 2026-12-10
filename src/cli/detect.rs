use super::{erro, nome_stack};
use repoguard::config::carregar_config;
use repoguard::escopo::{descobrir_raiz, montar_escopo};
use repoguard::modelo::Visibilidade;
use repoguard::scan::stacks_sem_validador;
use repoguard::stack;
use repoguard::validador::VALIDADORES_ESPERADOS;
use repoguard::validadores;
use std::path::Path;
use std::process::ExitCode;

pub fn cmd_detect(caminho: &Path) -> ExitCode {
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
