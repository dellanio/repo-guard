//! Saída JSON (`schema_version` 3). Os nomes das chaves são contrato com agentes e ferramentas.

use super::*;
use crate::politica::host_do_waiver;
use serde_json::{Value, json};

/// Um item de `cobertura.fora`: `code` (a chave do motivo) primeiro.
fn item_fora(f: &ItemFora, idioma: Idioma) -> Value {
    json!({
        "code": f.motivo.chave(),
        "what": f.o_que.em(idioma),
        "reason": t(idioma, &f.motivo),
    })
}

/// Quantos achados o validador cortou da lista: a soma do que os itens de corte dele informam.
fn achados_omitidos(v: &ResultadoValidador) -> u64 {
    let corte = msg::personal_data_too_many_findings(0, 0).chave();
    v.conferir_a_mao
        .iter()
        .filter(|c| c.motivo.chave() == corte)
        .filter_map(|c| c.motivo.contagem())
        .sum()
}

/// `coverage_gaps`, igual no `scan` e no `doctor --check`.
pub(crate) fn lacunas_em_json(lacunas: &[Lacuna], idioma: Idioma) -> Vec<Value> {
    lacunas
        .iter()
        .map(|l| {
            json!({
                "validator": l.item.validador,
                "code": l.item.motivo.chave(),
                "required": l.obrigatoria,
                "how_to_resolve": t(idioma, &l.item.como_resolver),
                "accepted": l.aceita,
            })
        })
        .collect()
}

fn itens_fora(fora: &[ItemFora], idioma: Idioma) -> Vec<Value> {
    fora.iter().map(|f| item_fora(f, idioma)).collect()
}

/// O GitHub foi lido: o validador `github` (ou o `github-content`, no comando dele) rodou, com ou sem
/// críticas, mesmo com lacunas parciais.
fn github_validado(r: &Relatorio) -> bool {
    r.resultados.iter().any(|v| {
        (v.id == "github" || v.id == crate::conectores::conteudo_github::ID)
            && matches!(v.estado, EstadoValidador::Ok | EstadoValidador::ComCriticas)
    })
}

/// O documento de um erro operacional: não há relatório, só o código e o texto.
pub fn renderizar_erro(idioma: Idioma, codigo: &str, mensagem: &str) -> String {
    texto_do_json(&json!({
        "schema_version": 3,
        "language": idioma.codigo(),
        "repoguard_version": env!("CARGO_PKG_VERSION"),
        "outcome": "error",
        "exit_code": 3,
        "error": { "code": codigo, "message": mensagem },
    }))
}

fn texto_do_json(doc: &Value) -> String {
    let mut s = serde_json::to_string_pretty(doc).expect("o JSON é serializável");
    s.push('\n');
    s
}

pub(super) fn renderizar(r: &Relatorio) -> String {
    let a = &r.avaliacao;
    let idioma = r.idioma;
    let criticas: Vec<Value> = criticas_ordenadas(r)
        .into_iter()
        .map(|c| {
            let (tipo, teria) = tipo_de(&c.estado);
            let t = catalogo::textos(idioma, &c.critica.regra);
            let waiver = waiver_da(r, c).map(|w| {
                json!({
                    "id": w.id,
                    "reason": w.motivo,
                    "author": w.autor,
                    "expires_on": expira_str(w),
                    "package": w.pacote,
                    "vulnerability": w.vulnerabilidade,
                    "host": w.host.as_deref().and_then(host_do_waiver),
                })
            });
            json!({
                "id": c.id_estavel,
                "rule": c.critica.regra,
                "category": nome(&c.categoria),
                "level": nome(&c.nivel),
                "type": tipo,
                "would_be_type": teria,
                "file": c.critica.local.arquivo,
                "line": c.critica.local.linha,
                "commit": c.critica.local.commit,
                "group": nome(&c.critica.local.grupo),
                "evidence": c.critica.evidencia.em(idioma),
                "evidence_code": c.critica.evidencia.codigo(),
                "title": t.titulo,
                "why": t.por_que,
                "how_to_fix": t.como_corrigir,
                "how_to_verify": t.como_verificar,
                "tool": c.critica.ferramenta,
                "waiver": waiver,
                "context": c.contexto,
                "confidence": c.confianca,
                "reason_code": c.motivo,
                "note": nota_do_motivo(r, c),
                "occurrences": c.critica.ajuste.ocorrencias,
                "blocking": c.bloqueia,
                "needs_review": c.revisao_humana,
            })
        })
        .collect();

    let validadores: Vec<Value> = r
        .resultados
        .iter()
        .map(|v| {
            let (estado, motivo) = estado_validador(&v.estado);
            json!({
                "id": v.id,
                "tool": v.ferramenta,
                "version": v.versao,
                "status": estado,
                "reason": motivo.map(|m| t(idioma, m)),
                "reason_code": motivo.map(Msg::chave),
                "duration_ms": v.duracao_ms,
                "items_scanned": v.cobertura.itens_varridos,
                "partial": matches!(v.estado, EstadoValidador::Ok | EstadoValidador::ComCriticas)
                    && !v.nao_verificados.is_empty(),
                "findings_omitted": achados_omitidos(v),
                "coverage": {
                    "items_scanned": v.cobertura.itens_varridos,
                    "excluded": itens_fora(&v.cobertura.fora, idioma),
                },
            })
        })
        .collect();

    let waivers: Vec<Value> = waivers_ativos(r)
        .into_iter()
        .map(|w| {
            json!({
                "id": w.id,
                "scope": alcance_str(&w.alcance),
                "reason": w.motivo,
                "author": w.autor,
                "expires_on": expira_str(w),
                "package": w.pacote,
                "vulnerability": w.vulnerabilidade,
                "host": w.host.as_deref().and_then(host_do_waiver),
            })
        })
        .collect();

    let agentes: Vec<Value> = agentes_usados(r)
        .into_iter()
        .map(|g| json!({ "path": g.caminho, "reason": g.motivo }))
        .collect();

    let ignorados: Vec<Value> = r
        .ignorados
        .iter()
        .map(|i| {
            json!({
                "glob": i.glob,
                "count": i.caminhos.len(),
                "paths": i.caminhos,
                "non_ignorable": i.nao_ignoraveis,
            })
        })
        .collect();

    let nao_verificado: Vec<Value> = a
        .nao_verificados
        .iter()
        .map(|n| (n, false))
        .chain(a.nao_verificados_aceitos.iter().map(|n| (n, true)))
        .map(|(n, aceito)| {
            json!({
                "code": n.motivo.chave(),
                "validator": n.validador,
                "what": n.o_que.em(idioma),
                "reason": t(idioma, &n.motivo),
                "how_to_resolve": t(idioma, &n.como_resolver),
                "accepted": aceito,
            })
        })
        .collect();

    let abertas = lacunas_do_relatorio(r);
    let lacunas_json = lacunas_em_json(&abertas, idioma);

    let conferir: Vec<Value> = r
        .conferir_a_mao
        .iter()
        .map(|c| {
            json!({
                "code": c.motivo.chave(),
                "validator": c.validador,
                "what": c.o_que.em(idioma),
                "reason": t(idioma, &c.motivo),
                "file": c.arquivo,
                "line": c.linha,
            })
        })
        .collect();

    let observacoes: Vec<Value> = observacoes(r)
        .iter()
        .map(|m| json!({ "code": m.chave(), "text": t(idioma, m) }))
        .collect();

    let c = &r.cobertura;
    let doc = json!({
        "schema_version": 3,
        "language": r.idioma.codigo(),
        "repoguard_version": r.versao_repoguard,
        "outcome": a.desfecho,
        "exit_code": codigo_do_processo(a),
        "verdict": nome(&a.veredito),
        "profile": nome(&r.perfil),
        "visibility": nome(&r.visibilidade),
        "stacks": r.stacks.iter().map(nome).collect::<Vec<_>>(),
        "partial_evaluation": r.avaliacao_parcial.iter().map(nome).collect::<Vec<_>>(),
        "summary": {
            "security": nome(&a.veredito),
            "caveat": ressalva(r),
            "can_publish": a.pode_publicar.map(|p| nome(&p)),
            "administrative": nome(&a.administrativo),
            "administrative_errors": a.administrativo_erros,
            "administrative_warnings": a.administrativo_avisos,
        },
        "remarks": observacoes,
        "missing_tools": r.ferramentas_ausentes,
        "coverage": {
            "tracked": c.rastreados,
            "untracked": c.nao_rastreados,
            "commits": c.commits,
            "refs": c.refs,
            "notes": c.notas,
            "history": c.historico,
            "root": c.raiz,
            "requested": c.pedido,
            "excluded": itens_fora(&c.fora, idioma),
        },
        "validators": validadores,
        "findings": criticas,
        "active_waivers": waivers,
        "allowed_agents": agentes,
        "disabled": r.config.desligados,
        "ignored": ignorados,
        "github": { "validated": github_validado(r), "note": t(idioma, &r.nota_github) },
        "not_verified": nao_verificado,
        "manual_review": conferir,
        "coverage_status": status_da_cobertura(&abertas),
        "coverage_gaps": lacunas_json,
        "missing_databases": bases_que_faltam(&r.bases_ausentes, &abertas),
    });
    texto_do_json(&doc)
}
