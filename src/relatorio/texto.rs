//! Saída em texto, para o terminal.

use super::*;
use std::fmt::Write;

pub(super) fn linha_publicacao(r: &Relatorio) -> String {
    use crate::politica::PodePublicar::*;
    match r.avaliacao.pode_publicar {
        None => t(r.idioma, &msg::report_publish_not_applicable()),
        Some(Sim) => "can_publish = yes".to_string(),
        Some(Nao) => "can_publish = no".to_string(),
        Some(NaoVerificado) => "can_publish = not_verified".to_string(),
    }
}

pub(super) fn linha_administrativo(r: &Relatorio) -> String {
    use crate::politica::EstadoAdministrativo::*;
    let a = &r.avaliacao;
    let m = match a.administrativo {
        Ok => msg::report_administrative_status_ok(),
        ComCriticas => {
            let detalhes = format!(
                "{}, {}",
                t(
                    r.idioma,
                    &msg::report_error_count(a.administrativo_erros.into())
                ),
                t(
                    r.idioma,
                    &msg::report_warning_count(a.administrativo_avisos.into())
                )
            );
            msg::report_administrative_status_has_findings(detalhes)
        }
        NaoVerificado => msg::report_administrative_status_not_verified(),
    };
    t(r.idioma, &m)
}

pub(super) fn linha_seguranca(r: &Relatorio) -> String {
    let v = t(r.idioma, &nome_veredito(&r.avaliacao.veredito));
    match ressalva(r) {
        s if s.is_empty() => v,
        s => format!("{v} ({s})"),
    }
}

pub(super) fn descricao_historico(r: &Relatorio) -> String {
    let c = &r.cobertura;
    let m = match c.historico {
        "complete" => msg::report_history_complete(c.commits, c.notas, c.refs),
        "shallow" => msg::report_history_shallow(),
        "artifact_only" => msg::android_artifact_history_not_scanned(),
        "not_scanned"
            if r.resultados
                .iter()
                .any(|v| v.id == crate::conectores::conteudo_github::ID) =>
        {
            msg::github_content_history_not_scanned()
        }
        "not_scanned" => msg::github_history_not_scanned(),
        _ => msg::report_history_no_git(),
    };
    t(r.idioma, &m)
}

pub(super) fn lista_stacks(r: &Relatorio, v: &[Stack]) -> String {
    if v.is_empty() {
        t(r.idioma, &msg::report_none_f())
    } else {
        v.iter().map(nome).collect::<Vec<_>>().join(", ")
    }
}

pub(super) fn cobertura_do_resumo(r: &Relatorio) -> Option<String> {
    let l = lacunas_do_relatorio(r);
    linha_cobertura(r.idioma, &l, &r.bases_ausentes)
}

pub(super) fn resumo(r: &Relatorio) -> String {
    let tr = |m: Msg| t(r.idioma, &m);
    let mut o = String::new();
    if let Some(l) = cobertura_do_resumo(r) {
        let _ = writeln!(o, "{} {l}", tr(msg::report_label_coverage()));
    }
    let _ = writeln!(
        o,
        "{} {}",
        tr(msg::report_label_security()),
        linha_seguranca(r)
    );
    let _ = writeln!(
        o,
        "{} {}",
        tr(msg::report_label_publication()),
        linha_publicacao(r)
    );
    let _ = writeln!(
        o,
        "{} {}",
        tr(msg::report_label_administrative()),
        linha_administrativo(r)
    );
    if let Some(l) = linha_sem_bloqueio(r) {
        let _ = writeln!(o, "{} {l}", tr(msg::report_label_remark()));
    }
    for obs in observacoes(r) {
        let _ = writeln!(o, "{} {}", tr(msg::report_label_remark()), tr(obs));
    }
    if let Some(l) = linha_ferramentas_ausentes(r) {
        let _ = writeln!(o, "{} {l}", tr(msg::report_label_missing_tools()));
    }
    o
}

pub(super) fn renderizar(r: &Relatorio) -> String {
    let a = &r.avaliacao;
    let tr = |m: Msg| t(r.idioma, &m);
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{}",
        tr(msg::report_text_header(
            nome(&r.perfil),
            &r.versao_repoguard,
            tr(nome_visibilidade(r.visibilidade))
        ))
    );
    let _ = writeln!(
        o,
        "{}",
        tr(msg::report_stacks_line(lista_stacks(r, &r.stacks)))
    );
    let _ = writeln!(o);

    // 1. Resumo
    o.push_str(&resumo(r));

    // 2. Exceções e permissões
    let _ = writeln!(o, "\n== {} ==", tr(msg::report_section_exceptions()));
    let _ = writeln!(o, "{}", tr(msg::report_active_waivers()));
    let ws = waivers_ativos(r);
    if ws.is_empty() {
        let _ = writeln!(o, "  {}", tr(msg::report_none()));
    }
    for w in ws {
        let mut aviso = if matches!(w.alcance, AlcanceWaiver::Repositorio) {
            format!(" {}", tr(msg::report_waiver_whole_repo_text()))
        } else {
            String::new()
        };
        if let (Some(p), Some(v)) = (&w.pacote, &w.vulnerabilidade) {
            aviso.push_str(&format!(" ({})", tr(msg::report_waiver_dependency(p, v))));
        }
        if let Some(h) = w.host.as_deref().and_then(host_do_waiver) {
            aviso.push_str(&format!(" ({})", tr(msg::report_waiver_host(h))));
        }
        aviso.push_str(&notas_de_aprovacao(r.idioma, w, str::to_string));
        let _ = writeln!(
            o,
            "  - {}",
            tr(msg::report_waiver_line(
                w.autor.as_deref().unwrap_or("-"),
                expira_str(w).unwrap_or_else(|| "-".to_string()),
                &w.id,
                w.motivo.as_deref().unwrap_or("-"),
                alcance_str(&w.alcance),
                aviso
            ))
        );
    }
    let _ = writeln!(o, "{}", tr(msg::report_allowed_agents()));
    let ag = agentes_usados(r);
    if ag.is_empty() {
        let _ = writeln!(o, "  {}", tr(msg::report_none()));
    }
    for g in ag {
        let _ = writeln!(o, "  - {}: {}", g.caminho, g.motivo);
    }
    let _ = writeln!(o, "{}", tr(msg::report_ignored_paths_heading()));
    if r.ignorados.is_empty() {
        let _ = writeln!(o, "  {}", tr(msg::report_none()));
    }
    for i in &r.ignorados {
        let _ = writeln!(
            o,
            "  - {}: {}",
            i.glob,
            tr(msg::report_ignored_count(i.caminhos.len() as u64))
        );
        let (lista, resto) = caminhos_listados(i);
        for c in lista {
            let _ = writeln!(o, "      {c}");
        }
        if resto > 0 {
            let _ = writeln!(o, "      {}", tr(msg::report_and_more(resto as u64)));
        }
        for n in &i.nao_ignoraveis {
            let _ = writeln!(o, "      {}", tr(msg::report_not_ignorable(n)));
        }
    }

    let _ = writeln!(o, "{}", tr(msg::report_disabled_validators()));
    if r.config.desligados.is_empty() {
        let _ = writeln!(o, "  {}", tr(msg::report_none()));
    }
    for d in &r.config.desligados {
        let _ = writeln!(o, "  - {d}");
    }

    // 3. Avaliação parcial
    let _ = writeln!(o, "\n== {} ==", tr(msg::report_section_partial()));
    if r.avaliacao_parcial.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_none_f()));
    } else {
        let _ = writeln!(
            o,
            "{}",
            tr(msg::report_partial_evaluation(lista_stacks(
                r,
                &r.avaliacao_parcial
            )))
        );
    }

    // 4. Críticas por categoria
    let todas = criticas_ordenadas(r);
    for cat in CATEGORIAS {
        let doc: Vec<_> = todas.iter().filter(|c| c.categoria == cat).collect();
        let _ = writeln!(
            o,
            "\n== {} ==",
            tr(msg::report_section_findings(
                tr(titulo_categoria(cat)),
                doc.len()
            ))
        );
        if doc.is_empty() {
            let _ = writeln!(o, "{}", tr(msg::report_none_f()));
        }
        for c in doc {
            let (tipo, teria) = tipo_de(&c.estado);
            let tipo_txt = match teria {
                Some(w) => tr(msg::report_finding_would_be(tipo, w)),
                None => tipo.to_string(),
            };
            let tx = catalogo::textos(r.idioma, &c.critica.regra);
            let _ = writeln!(
                o,
                "[{}] {} — {} — {}",
                nome(&c.nivel),
                tipo_txt,
                c.critica.regra,
                local_str(c)
            );
            let _ = writeln!(o, "    {}", tx.titulo);
            if c.liberada_pelo_contexto {
                let _ = writeln!(o, "    {}", tr(msg::report_finding_non_blocking()));
            }
            if let Some(n) = nota_do_motivo(r, c) {
                let _ = writeln!(o, "    {n}");
            }
            let _ = writeln!(
                o,
                "    {} {}",
                tr(msg::report_finding_evidence()),
                uma_linha(&c.critica.evidencia.em(r.idioma))
            );
            if c.critica.ajuste.ocorrencias > 1 {
                let _ = writeln!(
                    o,
                    "    {}",
                    tr(msg::report_finding_occurrences(
                        c.critica.ajuste.ocorrencias
                    ))
                );
            }
            if !tx.por_que.is_empty() {
                let _ = writeln!(o, "    {} {}", tr(msg::report_finding_why()), tx.por_que);
            }
            if !tx.como_corrigir.is_empty() {
                let _ = writeln!(
                    o,
                    "    {} {}",
                    tr(msg::report_finding_how_to_fix()),
                    tx.como_corrigir
                );
            }
            if !tx.como_verificar.is_empty() {
                let _ = writeln!(
                    o,
                    "    {} {}",
                    tr(msg::report_finding_verify()),
                    tx.como_verificar
                );
            }
            let _ = writeln!(
                o,
                "    {}",
                tr(msg::report_finding_tool(
                    &c.id_estavel,
                    &c.critica.ferramenta
                ))
            );
            if let Some(w) = waiver_da(r, c) {
                let _ = writeln!(
                    o,
                    "    {}",
                    tr(msg::report_finding_waiver(
                        w.autor.as_deref().unwrap_or("-"),
                        expira_str(w).unwrap_or_else(|| "-".to_string()),
                        w.motivo.as_deref().unwrap_or("-")
                    ))
                );
            }
        }
    }

    // 5. Não verificado
    let _ = writeln!(o, "\n== {} ==", tr(msg::report_section_not_verified()));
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
            "- [{}] {}: {}{}",
            n.validador,
            n.o_que.em(r.idioma),
            t(r.idioma, &n.motivo),
            if aceito {
                format!(" ({})", tr(msg::report_accepted_by_waiver()))
            } else {
                String::new()
            }
        );
        let _ = writeln!(
            o,
            "    {} {}",
            tr(msg::report_how_to_resolve()),
            t(r.idioma, &n.como_resolver)
        );
    }

    // 6. Cobertura
    let c = &r.cobertura;
    let _ = writeln!(o, "\n== {} ==", tr(msg::report_section_coverage()));
    let _ = writeln!(o, "{}", tr(msg::report_coverage_root(&c.raiz_local)));
    if let Some(p) = &c.pedido {
        let _ = writeln!(o, "{}", tr(msg::report_coverage_requested(p)));
    }
    let _ = writeln!(
        o,
        "{}",
        tr(msg::report_coverage_files(c.rastreados, c.nao_rastreados))
    );
    let _ = writeln!(
        o,
        "{}",
        tr(msg::report_coverage_history(descricao_historico(r)))
    );
    if c.fora.is_empty() && algum_validador_com_fora(r) {
        let _ = writeln!(o, "{}", tr(msg::report_coverage_excluded_none_in_scope()));
    } else if c.fora.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_coverage_excluded_none()));
    } else {
        let _ = writeln!(o, "{}", tr(msg::report_coverage_excluded()));
        for f in &c.fora {
            let _ = writeln!(
                o,
                "  - {}: {}",
                f.o_que.em(r.idioma),
                t(r.idioma, &f.motivo)
            );
        }
    }
    let _ = writeln!(o, "{}", tr(msg::report_coverage_validators()));
    for v in &r.resultados {
        let (_, motivo) = estado_validador(&v.estado);
        let _ = writeln!(
            o,
            "  - {} ({}{}): {}{} — {}",
            v.id,
            v.ferramenta,
            v.versao
                .as_deref()
                .map(|x| format!(" {x}"))
                .unwrap_or_default(),
            tr(nome_estado_validador(&v.estado)),
            motivo
                .map(|m| format!(" ({})", t(r.idioma, m)))
                .unwrap_or_default(),
            tr(msg::report_coverage_validator_items(
                v.cobertura.itens_varridos,
                v.duracao_ms
            ))
        );
        for f in &v.cobertura.fora {
            let _ = writeln!(
                o,
                "      {} {}: {}",
                tr(msg::report_coverage_validator_excluded()),
                f.o_que.em(r.idioma),
                t(r.idioma, &f.motivo)
            );
        }
    }

    // 7. Conferir à mão
    let _ = writeln!(o, "\n== {} ==", tr(msg::report_section_manual_review()));
    if r.conferir_a_mao.is_empty() {
        let _ = writeln!(o, "{}", tr(msg::report_nothing()));
    }
    for c in &r.conferir_a_mao {
        let _ = writeln!(o, "- {}", linha_conferir(c, r.idioma, |s| s.to_string()));
    }

    // 8. GitHub
    let _ = writeln!(o, "\n== GitHub ==");
    let _ = writeln!(o, "{}", t(r.idioma, &r.nota_github));
    o
}
