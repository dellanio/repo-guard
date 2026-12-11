//! Saída em Markdown, para colar em PR ou nota.

use super::texto::{descricao_historico, linha_administrativo, linha_publicacao, linha_seguranca};
use super::*;
use std::fmt::Write;

/// Texto fora de trecho de código: `<` e `>` viram entidades, para que texto vindo do repositório não
/// vire HTML ao colar o Markdown num PR ou numa issue.
fn md(s: &str) -> String {
    s.replace('<', "&lt;").replace('>', "&gt;")
}

/// Célula de tabela: sem quebra de linha, com `|` escapado e sem HTML.
fn celula(s: &str) -> String {
    md(&uma_linha(s).replace('\\', "\\\\").replace('|', "\\|"))
}

pub(super) fn renderizar(r: &Relatorio) -> String {
    let a = &r.avaliacao;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# Relatório repoguard {}\n\nPerfil `{}`, visibilidade {}. Stacks: {}.\n",
        r.versao_repoguard,
        nome(&r.perfil),
        nome_visibilidade(r.visibilidade),
        if r.stacks.is_empty() {
            "nenhuma".to_string()
        } else {
            r.stacks.iter().map(nome).collect::<Vec<_>>().join(", ")
        }
    );

    // 1. Resumo
    let _ = writeln!(o, "## Resumo\n");
    let _ = writeln!(o, "- **Segurança:** {}", linha_seguranca(r));
    let _ = writeln!(o, "- **Publicação:** {}", linha_publicacao(r));
    let _ = writeln!(o, "- **Administrativo:** {}", linha_administrativo(r));
    for obs in observacoes(r) {
        let _ = writeln!(o, "- _Observação:_ {}", md(&t(r.idioma, &obs)));
    }
    if let Some(l) = linha_ferramentas_ausentes(r) {
        let _ = writeln!(o, "- _Ferramentas ausentes:_ {}", md(&l));
    }

    // 2. Exceções e permissões
    let _ = writeln!(o, "\n## Exceções e permissões\n");
    let _ = writeln!(o, "**Waivers ativos**\n");
    let ws = waivers_ativos(r);
    if ws.is_empty() {
        let _ = writeln!(o, "nenhum");
    }
    for w in ws {
        let aviso = if matches!(w.alcance, AlcanceWaiver::Repositorio) {
            " **(cobre o repositório inteiro)**"
        } else {
            ""
        };
        let _ = writeln!(
            o,
            "- `{}` em `{}`{}: {} (autor {}, expira em {})",
            w.id,
            alcance_str(&w.alcance),
            aviso,
            md(w.motivo.as_deref().unwrap_or("-")),
            md(w.autor.as_deref().unwrap_or("-")),
            expira_str(w).unwrap_or_else(|| "-".to_string())
        );
    }
    let _ = writeln!(o, "\n**Agentes permitidos**\n");
    let ag = agentes_usados(r);
    if ag.is_empty() {
        let _ = writeln!(o, "nenhum");
    }
    for g in ag {
        let _ = writeln!(o, "- `{}`: {}", g.caminho, md(&g.motivo));
    }
    let _ = writeln!(o, "\n**Caminhos ignorados em .repoguard.yml**\n");
    if r.ignorados.is_empty() {
        let _ = writeln!(o, "nenhum");
    }
    for i in &r.ignorados {
        let _ = writeln!(
            o,
            "- `{}`: {} caminho(s) ignorado(s)",
            i.glob,
            i.caminhos.len()
        );
        let (lista, resto) = caminhos_listados(i);
        for c in lista {
            let _ = writeln!(o, "  - `{c}`");
        }
        if resto > 0 {
            let _ = writeln!(o, "  - … e mais {resto}");
        }
        for n in &i.nao_ignoraveis {
            let _ = writeln!(o, "  - continua avaliado (não ignorável): `{n}`");
        }
    }

    let _ = writeln!(o, "\n**Validadores desligados em .repoguard.yml**\n");
    if r.config.desligados.is_empty() {
        let _ = writeln!(o, "nenhum");
    }
    for d in &r.config.desligados {
        let _ = writeln!(o, "- `{d}`");
    }

    // 3. Avaliação parcial
    let _ = writeln!(o, "\n## Avaliação parcial\n");
    if r.avaliacao_parcial.is_empty() {
        let _ = writeln!(o, "nenhuma");
    } else {
        let _ = writeln!(
            o,
            "Avaliação parcial: {} (stacks detectadas sem validador completo nesta versão).",
            r.avaliacao_parcial
                .iter()
                .map(nome)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    // 4. Críticas
    let todas = criticas_ordenadas(r);
    for (cat, titulo) in CATEGORIAS {
        let doc: Vec<_> = todas.iter().filter(|c| c.categoria == cat).collect();
        let _ = writeln!(o, "\n## Críticas — {titulo} ({})\n", doc.len());
        if doc.is_empty() {
            let _ = writeln!(o, "nenhuma");
            continue;
        }
        let _ = writeln!(
            o,
            "| Nível | Tipo | Regra | Local | Evidência | Como corrigir |"
        );
        let _ = writeln!(o, "|---|---|---|---|---|---|");
        for c in doc {
            let (tipo, teria) = tipo_de(&c.estado);
            let tipo_txt = match teria {
                Some(t) => format!("{tipo} (seria {t})"),
                None => tipo.to_string(),
            };
            let t = catalogo::textos(Idioma::En, &c.critica.regra);
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {} |",
                nome(&c.nivel),
                celula(&tipo_txt),
                celula(&c.critica.regra),
                celula(&local_str(c)),
                celula(&c.critica.evidencia.em(r.idioma)),
                celula(&t.como_corrigir)
            );
        }
    }

    // 5. Não verificado
    let _ = writeln!(o, "\n## Não verificado\n");
    if a.nao_verificados.is_empty() && a.nao_verificados_aceitos.is_empty() {
        let _ = writeln!(o, "nenhum");
    }
    for (n, aceito) in a
        .nao_verificados
        .iter()
        .map(|n| (n, false))
        .chain(a.nao_verificados_aceitos.iter().map(|n| (n, true)))
    {
        let _ = writeln!(
            o,
            "- **{}** — {}: {}{}. Como resolver: {}",
            md(&n.validador),
            md(&n.o_que.em(r.idioma)),
            md(&t(r.idioma, &n.motivo)),
            if aceito { " (aceito por waiver)" } else { "" },
            md(&t(r.idioma, &n.como_resolver))
        );
    }

    // 6. Cobertura
    let c = &r.cobertura;
    let _ = writeln!(o, "\n## Cobertura\n");
    match &c.pedido {
        Some(p) => {
            let _ = writeln!(o, "- Raiz: `{}` (pasta pedida: `{p}`)", c.raiz);
        }
        None => {
            let _ = writeln!(o, "- Raiz: `{}`", c.raiz);
        }
    }
    let _ = writeln!(
        o,
        "- Arquivos: {} rastreados, {} não rastreados",
        c.rastreados, c.nao_rastreados
    );
    let _ = writeln!(o, "- Histórico: {}", descricao_historico(c));
    if c.fora.is_empty() && algum_validador_com_fora(r) {
        let _ = writeln!(
            o,
            "- Fora da varredura: nada no escopo; o que cada validador deixou de fora está abaixo"
        );
    } else if c.fora.is_empty() {
        let _ = writeln!(o, "- Fora da varredura: nada");
    } else {
        let _ = writeln!(o, "- Fora da varredura:");
        for f in &c.fora {
            let _ = writeln!(
                o,
                "  - `{}`: {}",
                f.o_que.em(r.idioma),
                md(&t(r.idioma, &f.motivo))
            );
        }
    }
    let _ = writeln!(o, "- Validadores:");
    for v in &r.resultados {
        let (estado, motivo) = estado_validador(&v.estado);
        let _ = writeln!(
            o,
            "  - `{}` ({}): {}{}",
            v.id,
            md(&v.ferramenta),
            estado,
            motivo
                .map(|m| format!(" ({})", md(&t(r.idioma, m))))
                .unwrap_or_default()
        );
        for f in &v.cobertura.fora {
            let _ = writeln!(
                o,
                "    - fora: `{}`: {}",
                f.o_que.em(r.idioma),
                md(&t(r.idioma, &f.motivo))
            );
        }
    }

    // 7. Conferir à mão
    let _ = writeln!(o, "\n## Conferir à mão\n");
    if r.conferir_a_mao.is_empty() {
        let _ = writeln!(o, "nada");
    }
    for c in &r.conferir_a_mao {
        let _ = writeln!(o, "- {}", linha_conferir(c, r.idioma, md));
    }

    // 8. GitHub
    let _ = writeln!(o, "\n## GitHub\n");
    let _ = writeln!(o, "{}", md(&t(r.idioma, &r.nota_github)));
    o
}
