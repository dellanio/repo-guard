//! Saída JSON (`schema_version` 2). Os nomes das chaves são contrato com agentes e ferramentas.

use super::*;
use serde_json::{Value, json};

pub(super) fn renderizar(r: &Relatorio) -> String {
    let a = &r.avaliacao;
    let criticas: Vec<Value> = criticas_ordenadas(r)
        .into_iter()
        .map(|c| {
            let (tipo, teria) = tipo_de(&c.estado);
            let t = textos(&c.critica.regra);
            let waiver = waiver_da(r, c).map(|w| {
                json!({
                    "id": w.id,
                    "motivo": w.motivo,
                    "autor": w.autor,
                    "expira_em": expira_str(w),
                })
            });
            json!({
                "id": c.id_estavel,
                "regra": c.critica.regra,
                "categoria": nome(&c.categoria),
                "nivel": nome(&c.nivel),
                "tipo": tipo,
                "tipo_que_teria": teria,
                "arquivo": c.critica.local.arquivo,
                "linha": c.critica.local.linha,
                "commit": c.critica.local.commit,
                "grupo": nome(&c.critica.local.grupo),
                "evidencia": c.critica.evidencia.como_str(),
                "titulo": t.titulo,
                "por_que": t.por_que,
                "como_corrigir": t.como_corrigir,
                "como_verificar": t.como_verificar,
                "ferramenta": c.critica.ferramenta,
                "waiver": waiver,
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
                "ferramenta": v.ferramenta,
                "versao": v.versao,
                "estado": estado,
                "motivo": motivo,
                "duracao_ms": v.duracao_ms,
                "itens_varridos": v.cobertura.itens_varridos,
                "cobertura": {
                    "itens_varridos": v.cobertura.itens_varridos,
                    "fora": v.cobertura.fora,
                },
            })
        })
        .collect();

    let waivers: Vec<Value> = waivers_ativos(r)
        .into_iter()
        .map(|w| {
            json!({
                "id": w.id,
                "alcance": alcance_str(&w.alcance),
                "motivo": w.motivo,
                "autor": w.autor,
                "expira_em": expira_str(w),
            })
        })
        .collect();

    let agentes: Vec<Value> = agentes_usados(r)
        .into_iter()
        .map(|g| json!({ "caminho": g.caminho, "motivo": g.motivo }))
        .collect();

    let ignorados: Vec<Value> = r
        .ignorados
        .iter()
        .map(|i| {
            json!({
                "glob": i.glob,
                "quantidade": i.caminhos.len(),
                "caminhos": i.caminhos,
                "nao_ignoraveis": i.nao_ignoraveis,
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
                "validador": n.validador,
                "o_que": n.o_que,
                "motivo": n.motivo,
                "como_resolver": n.como_resolver,
                "aceito": aceito,
            })
        })
        .collect();

    let c = &r.cobertura;
    let doc = json!({
        "schema_version": 2,
        "versao_repoguard": r.versao_repoguard,
        "veredito": nome(&a.veredito),
        "perfil": nome(&r.perfil),
        "visibilidade": nome(&r.visibilidade),
        "stacks": r.stacks.iter().map(nome).collect::<Vec<_>>(),
        "avaliacao_parcial": r.avaliacao_parcial.iter().map(nome).collect::<Vec<_>>(),
        "resumo": {
            "seguranca": nome(&a.veredito),
            "ressalva": ressalva(r),
            "pode_publicar": a.pode_publicar.map(|p| nome(&p)),
            "administrativo": nome(&a.administrativo),
            "administrativo_erros": a.administrativo_erros,
            "administrativo_avisos": a.administrativo_avisos,
        },
        "observacoes": observacoes(r),
        "ferramentas_ausentes": r.ferramentas_ausentes,
        "cobertura": {
            "rastreados": c.rastreados,
            "nao_rastreados": c.nao_rastreados,
            "commits": c.commits,
            "refs": c.refs,
            "notas": c.notas,
            "historico": c.historico,
            "raiz": c.raiz,
            "pedido": c.pedido,
            "fora": c.fora,
        },
        "validadores": validadores,
        "criticas": criticas,
        "waivers_ativos": waivers,
        "agentes_permitidos": agentes,
        "desligados": r.config.desligados,
        "ignorados": ignorados,
        "github": { "validado": false, "nota": r.nota_github },
        "nao_verificado": nao_verificado,
        "conferir_a_mao": r.conferir_a_mao,
    });
    let mut s = serde_json::to_string_pretty(&doc).expect("o relatório é serializável em JSON");
    s.push('\n');
    s
}
