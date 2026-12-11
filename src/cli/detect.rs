use super::{erro, nome_stack};
use repoguard::conectores;
use repoguard::config::carregar_config;
use repoguard::escopo::{descobrir_raiz, montar_escopo};
use repoguard::i18n::Idioma;
use repoguard::modelo::Visibilidade;
use repoguard::scan::stacks_sem_validador;
use repoguard::stack;
use repoguard::validador::{Aplicabilidade, VALIDADORES_ESPERADOS, aplicabilidade};
use std::path::Path;
use std::process::ExitCode;

pub fn cmd_detect(caminho: &Path, _idioma: Idioma) -> ExitCode {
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
    let visibilidade = cfg.visibilidade.unwrap_or(Visibilidade::Privada);
    let implementados: Vec<&str> = conectores::todos().iter().map(|v| v.id()).collect();
    println!(
        "
Validadores:"
    );
    for e in VALIDADORES_ESPERADOS {
        let implementado = implementados.contains(&e.id);
        let situacao = match aplicabilidade(e, &stacks, visibilidade, &cfg, implementado) {
            Aplicabilidade::SoPublico => "não se aplica (só em repositório público)",
            Aplicabilidade::StackAusente => "não se aplica (stack não detectada)",
            Aplicabilidade::Desligado => "desligado na configuração",
            Aplicabilidade::NaoImplementado => "ainda não disponível",
            Aplicabilidade::Roda => "rodaria",
        };
        println!("  {}: {situacao}", e.id);
    }
    ExitCode::SUCCESS
}
