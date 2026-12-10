use super::erro;
use repoguard::catalogo::{self, NivelRegra};
use repoguard::modelo::Categoria;
use std::process::ExitCode;

pub fn cmd_explain(id: &str) -> ExitCode {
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
    if !r.fontes.is_empty() {
        println!("Fontes:");
        for f in r.fontes {
            println!("  {f}");
        }
    }
    ExitCode::SUCCESS
}
