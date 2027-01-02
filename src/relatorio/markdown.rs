//! Saída em Markdown, para colar em PR ou nota.

use super::texto::{
    cobertura_do_resumo, descricao_historico, linha_administrativo, linha_publicacao,
    linha_seguranca, lista_stacks,
};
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
    let tr = |m: Msg| t(r.idioma, &m);
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# {}\n\n{}\n",
        tr(msg::report_md_title(&r.versao_repoguard)),
        tr(msg::report_md_intro(
            nome(&r.perfil),
            lista_stacks(r, &r.stacks),
            tr(nome_visibilidade(r.visibilidade))
        ))
    );

    // 1. Resumo
    let _ = writeln!(o, "## {}\n", tr(msg::report_section_summary()));
    if let Some(l) = cobertura_do_resumo(r) {
        let _ = writeln!(o, "- **{}** {}", tr(msg::report_label_coverage()), md(&l));
    }
    let _ = writeln!(
        o,
        "- **{}** {}",
        tr(msg::report_label_security()),
        linha_seguranca(r)
    );
    let _ = writeln!(
        o,
        "- **{}** {}",
        tr(msg::report_label_publication()),
        linha_publicacao(r)
    );
    let _ = writeln!(
        o,
        "- **{}** {}",
        tr(msg::report_label_administrative()),
        linha_administrativo(r)
    );
    if let Some(l) = linha_sem_bloqueio(r) {
        let _ = writeln!(o, "- _{}_ {}", tr(msg::report_label_remark()), md(&l));
    }
    for obs in observacoes(r) {
        let _ = writeln!(o, "- _{}_ {}", tr(msg::report_label_remark()), md(&tr(obs)));
    }
    if let Some(l) = linha_ferramentas_ausentes(r) {
        let _ = writeln!(
            o,
            "- _{}_ {}",
            tr(msg::report_label_missing_tools()),
            md(&l)
        );
    }

    // 2. Exceções e permissões
    let _ = writeln!(o, "\n## {}\n", tr(msg::report_section_exceptions()));
    let _ = writeln!(
        o,
        "**{}**\n",
        sem_dois_pontos(&tr(msg::report_active_waivers()))
    );
    let ws = waivers_ativos(r);
    if ws.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_none()));
    }
    for w in ws {
        let mut aviso = if matches!(w.alcance, AlcanceWaiver::Repositorio) {
            format!(" {}", tr(msg::report_waiver_whole_repo_md()))
        } else {
            String::new()
        };
        if let (Some(p), Some(v)) = (&w.pacote, &w.vulnerabilidade) {
            aviso.push_str(&format!(
                " ({})",
                tr(msg::report_waiver_dependency(
                    format!("`{}`", md(p)),
                    format!("`{}`", md(v))
                ))
            ));
        }
        if let Some(h) = w.host.as_deref().and_then(host_do_waiver) {
            aviso.push_str(&format!(
                " ({})",
                tr(msg::report_waiver_host(format!("`{}`", md(&h))))
            ));
        }
        aviso.push_str(&notas_de_aprovacao(r.idioma, w, |v| format!("`{}`", md(v))));
        let _ = writeln!(
            o,
            "- {}",
            tr(msg::report_waiver_line(
                md(w.autor.as_deref().unwrap_or("-")),
                expira_str(w).unwrap_or_else(|| "-".to_string()),
                format!("`{}`", w.id),
                md(w.motivo.as_deref().unwrap_or("-")),
                format!("`{}`", alcance_str(&w.alcance)),
                aviso
            ))
        );
    }
    let _ = writeln!(
        o,
        "\n**{}**\n",
        sem_dois_pontos(&tr(msg::report_allowed_agents()))
    );
    let ag = agentes_usados(r);
    if ag.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_none()));
    }
    for g in ag {
        let _ = writeln!(o, "- `{}`: {}", g.caminho, md(&g.motivo));
    }
    let _ = writeln!(
        o,
        "\n**{}**\n",
        sem_dois_pontos(&tr(msg::report_ignored_paths_heading()))
    );
    if r.ignorados.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_none()));
    }
    for i in &r.ignorados {
        let _ = writeln!(
            o,
            "- `{}`: {}",
            i.glob,
            tr(msg::report_ignored_count(i.caminhos.len() as u64))
        );
        let (lista, resto) = caminhos_listados(i);
        for c in lista {
            let _ = writeln!(o, "  - `{c}`");
        }
        if resto > 0 {
            let _ = writeln!(o, "  - {}", tr(msg::report_and_more(resto as u64)));
        }
        for n in &i.nao_ignoraveis {
            let _ = writeln!(o, "  - {}", tr(msg::report_not_ignorable(format!("`{n}`"))));
        }
    }

    let _ = writeln!(
        o,
        "\n**{}**\n",
        sem_dois_pontos(&tr(msg::report_disabled_validators()))
    );
    if r.config.desligados.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_none()));
    }
    for d in &r.config.desligados {
        let _ = writeln!(o, "- `{d}`");
    }

    // 3. Avaliação parcial
    let _ = writeln!(o, "\n## {}\n", tr(msg::report_section_partial()));
    if r.avaliacao_parcial.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_none_f()));
    } else {
        let _ = writeln!(
            o,
            "{}",
            maiuscula(&tr(msg::report_partial_evaluation(lista_stacks(
                r,
                &r.avaliacao_parcial
            ))))
        );
    }

    // 4. Críticas
    let todas = criticas_ordenadas(r);
    for cat in CATEGORIAS {
        let doc: Vec<_> = todas.iter().filter(|c| c.categoria == cat).collect();
        let _ = writeln!(
            o,
            "\n## {}\n",
            tr(msg::report_section_findings(
                tr(titulo_categoria(cat)),
                doc.len()
            ))
        );
        if doc.is_empty() {
            let _ = writeln!(o, "{}", tr(msg::report_none_f()));
            continue;
        }
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} |",
            tr(msg::report_table_level()),
            tr(msg::report_table_type()),
            tr(msg::report_table_rule()),
            tr(msg::report_table_location()),
            tr(msg::report_table_evidence()),
            tr(msg::report_table_how_to_fix())
        );
        let _ = writeln!(o, "|---|---|---|---|---|---|");
        for c in doc {
            let (tipo, teria) = tipo_de(&c.estado);
            let mut tipo_txt = match teria {
                Some(w) => tr(msg::report_finding_would_be(tipo, w)),
                None => tipo.to_string(),
            };
            if c.liberada_pelo_contexto {
                tipo_txt = format!("{tipo_txt} ({})", tr(msg::report_finding_non_blocking()));
            }
            if let Some(n) = nota_do_motivo(r, c) {
                tipo_txt = format!("{tipo_txt} ({n})");
            }
            let tx = catalogo::textos(r.idioma, &c.critica.regra);
            let mut local = local_str(c);
            if c.critica.ajuste.ocorrencias > 1 {
                let total = msg::report_finding_occurrences(c.critica.ajuste.ocorrencias);
                local = format!("{local} ({})", tr(total));
            }
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {} |",
                nome(&c.nivel),
                celula(&tipo_txt),
                celula(&c.critica.regra),
                celula(&local),
                celula(&c.critica.evidencia.em(r.idioma)),
                celula(&tx.como_corrigir)
            );
        }
    }

    // 5. Não verificado
    let _ = writeln!(o, "\n## {}\n", tr(msg::report_section_not_verified()));
    if a.nao_verificados.is_empty() && a.nao_verificados_aceitos.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_none()));
    }
    for (n, aceito) in a
        .nao_verificados
        .iter()
        .map(|n| (n, false))
        .chain(a.nao_verificados_aceitos.iter().map(|n| (n, true)))
    {
        let _ = writeln!(
            o,
            "- **{}** — {}: {}{}. {} {}",
            md(&n.validador),
            md(&n.o_que.em(r.idioma)),
            md(&t(r.idioma, &n.motivo)),
            if aceito {
                format!(" ({})", tr(msg::report_accepted_by_waiver()))
            } else {
                String::new()
            },
            maiuscula(&tr(msg::report_how_to_resolve())),
            md(&t(r.idioma, &n.como_resolver))
        );
    }

    // 6. Cobertura
    let c = &r.cobertura;
    let _ = writeln!(o, "\n## {}\n", tr(msg::report_section_coverage()));
    let item = |m: Msg| format!("- {}", maiuscula(&tr(m)));
    match &c.pedido {
        Some(p) => {
            let _ = writeln!(
                o,
                "{}",
                item(msg::report_coverage_root_requested(
                    format!("`{p}`"),
                    format!("`{}`", c.raiz)
                ))
            );
        }
        None => {
            let _ = writeln!(
                o,
                "{}",
                item(msg::report_coverage_root(format!("`{}`", c.raiz)))
            );
        }
    }
    let _ = writeln!(
        o,
        "{}",
        item(msg::report_coverage_files(c.rastreados, c.nao_rastreados))
    );
    let _ = writeln!(
        o,
        "{}",
        item(msg::report_coverage_history(descricao_historico(r)))
    );
    if c.fora.is_empty() && algum_validador_com_fora(r) {
        let _ = writeln!(o, "{}", item(msg::report_coverage_excluded_none_in_scope()));
    } else if c.fora.is_empty() {
        let _ = writeln!(o, "{}", item(msg::report_coverage_excluded_none()));
    } else {
        let _ = writeln!(o, "{}", item(msg::report_coverage_excluded()));
        for f in &c.fora {
            let _ = writeln!(
                o,
                "  - `{}`: {}",
                f.o_que.em(r.idioma),
                md(&t(r.idioma, &f.motivo))
            );
        }
    }
    let _ = writeln!(o, "{}", item(msg::report_coverage_validators()));
    for v in &r.resultados {
        let (_, motivo) = estado_validador(&v.estado);
        let _ = writeln!(
            o,
            "  - `{}` ({}): {}{}",
            v.id,
            md(&v.ferramenta),
            tr(nome_estado_validador(&v.estado)),
            motivo
                .map(|m| format!(" ({})", md(&t(r.idioma, m))))
                .unwrap_or_default()
        );
        for f in &v.cobertura.fora {
            let _ = writeln!(
                o,
                "    - {} `{}`: {}",
                tr(msg::report_coverage_validator_excluded()),
                f.o_que.em(r.idioma),
                md(&t(r.idioma, &f.motivo))
            );
        }
    }

    // 7. Conferir à mão
    let _ = writeln!(o, "\n## {}\n", tr(msg::report_section_manual_review()));
    if r.conferir_a_mao.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_nothing()));
    }
    for c in &r.conferir_a_mao {
        let _ = writeln!(o, "- {}", linha_conferir(c, r.idioma, md));
    }

    // 8. GitHub
    let _ = writeln!(o, "\n## GitHub\n");
    let _ = writeln!(o, "{}", md(&t(r.idioma, &r.nota_github)));
    o
}
