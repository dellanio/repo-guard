//! Saída em texto, para o terminal.

use super::*;
use std::fmt::Write;

pub(super) fn linha_publicacao(r: &Relatorio) -> String {
    use crate::politica::PodePublicar::*;
    match r.avaliacao.pode_publicar {
        None => "não se aplica (repositório privado)".to_string(),
        Some(Sim) => "can_publish = yes".to_string(),
        Some(Nao) => "can_publish = no".to_string(),
        Some(NaoVerificado) => "can_publish = not_verified".to_string(),
    }
}

pub(super) fn linha_administrativo(r: &Relatorio) -> String {
    use crate::politica::EstadoAdministrativo::*;
    let a = &r.avaliacao;
    match a.administrativo {
        Ok => "ok".to_string(),
        ComCriticas => format!(
            "has_findings ({} erros, {} avisos)",
            a.administrativo_erros, a.administrativo_avisos
        ),
        NaoVerificado => "not_verified".to_string(),
    }
}

pub(super) fn linha_seguranca(r: &Relatorio) -> String {
    let v = nome(&r.avaliacao.veredito);
    match ressalva(r) {
        s if s.is_empty() => v,
        s => format!("{v} ({s})"),
    }
}

pub(super) fn descricao_historico(c: &CoberturaEscopo) -> String {
    match c.historico {
        "complete" => format!(
            "complete ({} commits, {} refs, {} notes)",
            c.commits, c.refs, c.notas
        ),
        "shallow" => "shallow (clone raso: histórico não verificado)".to_string(),
        _ => "no_git (a pasta não é um repositório Git)".to_string(),
    }
}

fn lista_stacks(v: &[Stack]) -> String {
    if v.is_empty() {
        "nenhuma".to_string()
    } else {
        v.iter().map(nome).collect::<Vec<_>>().join(", ")
    }
}

pub(super) fn resumo(r: &Relatorio) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "Segurança: {}", linha_seguranca(r));
    let _ = writeln!(o, "Publicação: {}", linha_publicacao(r));
    let _ = writeln!(o, "Administrativo: {}", linha_administrativo(r));
    for obs in observacoes(r) {
        let _ = writeln!(o, "Observação: {}", t(r.idioma, &obs));
    }
    if let Some(l) = linha_ferramentas_ausentes(r) {
        let _ = writeln!(o, "Ferramentas ausentes: {l}");
    }
    o
}

pub(super) fn renderizar(r: &Relatorio) -> String {
    let a = &r.avaliacao;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "repoguard {} — perfil {}, visibilidade: {}",
        r.versao_repoguard,
        nome(&r.perfil),
        nome_visibilidade(r.visibilidade)
    );
    let _ = writeln!(o, "Stacks: {}", lista_stacks(&r.stacks));
    let _ = writeln!(o);

    // 1. Resumo
    o.push_str(&resumo(r));

    // 2. Exceções e permissões
    let _ = writeln!(o, "\n== Exceções e permissões ==");
    let _ = writeln!(o, "Waivers ativos:");
    let ws = waivers_ativos(r);
    if ws.is_empty() {
        let _ = writeln!(o, "  nenhum");
    }
    for w in ws {
        let aviso = if matches!(w.alcance, AlcanceWaiver::Repositorio) {
            " [ATENÇÃO: cobre o repositório inteiro]"
        } else {
            ""
        };
        let _ = writeln!(
            o,
            "  - {} em {}{}: {} (autor {}, expira em {})",
            w.id,
            alcance_str(&w.alcance),
            aviso,
            w.motivo.as_deref().unwrap_or("-"),
            w.autor.as_deref().unwrap_or("-"),
            expira_str(w).unwrap_or_else(|| "-".to_string())
        );
    }
    let _ = writeln!(o, "Agentes permitidos:");
    let ag = agentes_usados(r);
    if ag.is_empty() {
        let _ = writeln!(o, "  nenhum");
    }
    for g in ag {
        let _ = writeln!(o, "  - {}: {}", g.caminho, g.motivo);
    }
    let _ = writeln!(o, "Caminhos ignorados em .repoguard.yml:");
    if r.ignorados.is_empty() {
        let _ = writeln!(o, "  nenhum");
    }
    for i in &r.ignorados {
        let _ = writeln!(
            o,
            "  - {}: {} caminho(s) ignorado(s)",
            i.glob,
            i.caminhos.len()
        );
        let (lista, resto) = caminhos_listados(i);
        for c in lista {
            let _ = writeln!(o, "      {c}");
        }
        if resto > 0 {
            let _ = writeln!(o, "      … e mais {resto}");
        }
        for n in &i.nao_ignoraveis {
            let _ = writeln!(o, "      continua avaliado (não ignorável): {n}");
        }
    }

    let _ = writeln!(o, "Validadores desligados em .repoguard.yml:");
    if r.config.desligados.is_empty() {
        let _ = writeln!(o, "  nenhum");
    }
    for d in &r.config.desligados {
        let _ = writeln!(o, "  - {d}");
    }

    // 3. Avaliação parcial
    let _ = writeln!(o, "\n== Avaliação parcial ==");
    if r.avaliacao_parcial.is_empty() {
        let _ = writeln!(o, "nenhuma");
    } else {
        let _ = writeln!(
            o,
            "avaliação parcial: {} (stacks detectadas sem validador completo nesta versão)",
            lista_stacks(&r.avaliacao_parcial)
        );
    }

    // 4. Críticas por categoria
    let todas = criticas_ordenadas(r);
    for (cat, titulo) in CATEGORIAS {
        let doc: Vec<_> = todas.iter().filter(|c| c.categoria == cat).collect();
        let _ = writeln!(o, "\n== Críticas — {titulo} ({}) ==", doc.len());
        if doc.is_empty() {
            let _ = writeln!(o, "nenhuma");
        }
        for c in doc {
            let (tipo, teria) = tipo_de(&c.estado);
            let tipo_txt = match teria {
                Some(t) => format!("{tipo} (seria {t})"),
                None => tipo.to_string(),
            };
            let t = catalogo::textos(Idioma::En, &c.critica.regra);
            let _ = writeln!(
                o,
                "[{}] {} — {} — {}",
                nome(&c.nivel),
                tipo_txt,
                c.critica.regra,
                local_str(c)
            );
            let _ = writeln!(o, "    {}", t.titulo);
            let _ = writeln!(
                o,
                "    evidência: {}",
                uma_linha(&c.critica.evidencia.em(r.idioma))
            );
            if !t.por_que.is_empty() {
                let _ = writeln!(o, "    por quê: {}", t.por_que);
            }
            if !t.como_corrigir.is_empty() {
                let _ = writeln!(o, "    como corrigir: {}", t.como_corrigir);
            }
            if !t.como_verificar.is_empty() {
                let _ = writeln!(o, "    como verificar: {}", t.como_verificar);
            }
            let _ = writeln!(
                o,
                "    ferramenta: {} (id {})",
                c.critica.ferramenta, c.id_estavel
            );
            if let Some(w) = waiver_da(r, c) {
                let _ = writeln!(
                    o,
                    "    waiver: {} (autor {}, expira em {})",
                    w.motivo.as_deref().unwrap_or("-"),
                    w.autor.as_deref().unwrap_or("-"),
                    expira_str(w).unwrap_or_else(|| "-".to_string())
                );
            }
        }
    }

    // 5. Não verificado
    let _ = writeln!(o, "\n== Não verificado ==");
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
            "- [{}] {}: {}{}",
            n.validador,
            n.o_que.em(r.idioma),
            t(r.idioma, &n.motivo),
            if aceito { " (aceito por waiver)" } else { "" }
        );
        let _ = writeln!(o, "    como resolver: {}", t(r.idioma, &n.como_resolver));
    }

    // 6. Cobertura
    let c = &r.cobertura;
    let _ = writeln!(o, "\n== Cobertura ==");
    let _ = writeln!(o, "raiz: {}", c.raiz_local);
    if let Some(p) = &c.pedido {
        let _ = writeln!(o, "pasta pedida: {p}");
    }
    let _ = writeln!(
        o,
        "arquivos: {} rastreados, {} não rastreados",
        c.rastreados, c.nao_rastreados
    );
    let _ = writeln!(o, "histórico: {}", descricao_historico(c));
    if c.fora.is_empty() && algum_validador_com_fora(r) {
        let _ = writeln!(
            o,
            "fora da varredura: nada no escopo; o que cada validador deixou de fora está abaixo"
        );
    } else if c.fora.is_empty() {
        let _ = writeln!(o, "fora da varredura: nada");
    } else {
        let _ = writeln!(o, "fora da varredura:");
        for f in &c.fora {
            let _ = writeln!(
                o,
                "  - {}: {}",
                f.o_que.em(r.idioma),
                t(r.idioma, &f.motivo)
            );
        }
    }
    let _ = writeln!(o, "validadores:");
    for v in &r.resultados {
        let (estado, motivo) = estado_validador(&v.estado);
        let _ = writeln!(
            o,
            "  - {} ({}{}): {}{} — {} itens, {} ms",
            v.id,
            v.ferramenta,
            v.versao
                .as_deref()
                .map(|x| format!(" {x}"))
                .unwrap_or_default(),
            estado,
            motivo
                .map(|m| format!(" ({})", t(r.idioma, m)))
                .unwrap_or_default(),
            v.cobertura.itens_varridos,
            v.duracao_ms
        );
        for f in &v.cobertura.fora {
            let _ = writeln!(
                o,
                "      fora: {}: {}",
                f.o_que.em(r.idioma),
                t(r.idioma, &f.motivo)
            );
        }
    }

    // 7. Conferir à mão
    let _ = writeln!(o, "\n== Conferir à mão ==");
    if r.conferir_a_mao.is_empty() {
        let _ = writeln!(o, "nada");
    }
    for c in &r.conferir_a_mao {
        let _ = writeln!(o, "- {}", linha_conferir(c, r.idioma, |s| s.to_string()));
    }

    // 8. GitHub
    let _ = writeln!(o, "\n== GitHub ==");
    let _ = writeln!(o, "{}", t(r.idioma, &r.nota_github));
    o
}
