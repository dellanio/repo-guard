use super::erro;
use repoguard::catalogo::{self, NivelRegra};
use repoguard::i18n::{Idioma, Msg, msg, t};
use repoguard::relatorio;
use std::process::ExitCode;

pub fn cmd_explain(id: &str, idioma: Idioma) -> ExitCode {
    let Some(r) = catalogo::buscar(id) else {
        return erro(idioma, &msg::explain_unknown_rule(id));
    };
    let tr = |m: Msg| t(idioma, &m);
    let categoria = tr(relatorio::titulo_categoria(r.categoria));
    let nivel = match r.nivel {
        NivelRegra::Fixo(n) => relatorio::nome(&n),
        NivelRegra::DaOrigem => tr(msg::explain_level_from_scanner()),
    };
    let sim_nao = if r.so_publico {
        msg::explain_yes()
    } else {
        msg::explain_no()
    };
    let tx = catalogo::textos(idioma, r.id);
    println!("{} ({})", tx.titulo, r.id);
    println!("{}", tr(msg::explain_category(categoria)));
    println!("{}", tr(msg::explain_level(nivel)));
    println!("{}", tr(msg::explain_public_only(tr(sim_nao))));
    println!("{}", tr(msg::explain_why(&tx.por_que)));
    println!("{}", tr(msg::explain_how_to_fix(&tx.como_corrigir)));
    println!("{}", tr(msg::explain_verify(&tx.como_verificar)));
    if !r.fontes.is_empty() {
        println!("{}", tr(msg::explain_sources()));
        for f in r.fontes {
            println!("  {f}");
        }
    }
    ExitCode::SUCCESS
}
