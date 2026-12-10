mod comum;

use chrono::NaiveDate;
use repoguard::config::{AgentePermitido, AlcanceWaiver, ConfigProjeto, Waiver};
use repoguard::escopo::{Ignorado, montar_escopo};
use repoguard::modelo::{
    Cobertura, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Perfil, Visibilidade,
};
use repoguard::politica::avaliar;
use repoguard::relatorio::{CoberturaEscopo, Formato, Relatorio, renderizar};
use repoguard::stack::Stack;
use repoguard::validador::{EstadoValidador, ResultadoValidador, VALIDADORES_ESPERADOS};

const CPF: &str = "123.456.789-09";

fn hoje() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 10).unwrap()
}

fn res(id: &str, estado: EstadoValidador, criticas: Vec<Critica>) -> ResultadoValidador {
    ResultadoValidador {
        id: id.to_string(),
        ferramenta: "repo-guard".to_string(),
        versao: Some("1.0".to_string()),
        estado,
        duracao_ms: 7,
        cobertura: Cobertura::default(),
        nao_verificados: vec![],
        criticas,
    }
}

fn critica(regra: &str, evidencia: Evidencia, arquivo: &str, linha: u32) -> Critica {
    Critica {
        regra: regra.to_string(),
        nivel_origem: None,
        local: Local {
            grupo: Grupo::Rastreado,
            arquivo: Some(arquivo.to_string()),
            linha: Some(linha),
            commit: None,
        },
        evidencia,
        ferramenta: "repo-guard".to_string(),
    }
}

fn todos_ok() -> Vec<ResultadoValidador> {
    VALIDADORES_ESPERADOS
        .iter()
        .filter(|e| e.stack.is_none())
        .map(|e| res(e.id, EstadoValidador::Ok, vec![]))
        .collect()
}

fn cobertura() -> CoberturaEscopo {
    CoberturaEscopo {
        rastreados: 10,
        nao_rastreados: 2,
        commits: 5,
        refs: 3,
        notas: 1,
        historico: "completo",
        raiz: "C:/tmp/repo".to_string(),
        fora: vec![ItemFora {
            o_que: "big.bin".to_string(),
            motivo: "acima do limite de tamanho".to_string(),
        }],
    }
}

fn montar(
    resultados: Vec<ResultadoValidador>,
    perfil: Perfil,
    vis: Visibilidade,
    config: ConfigProjeto,
    ignorados: Vec<Ignorado>,
) -> Relatorio {
    let avaliacao = avaliar(&resultados, perfil, vis, &config, None, hoje());
    Relatorio {
        versao_repoguard: "0.1.0".to_string(),
        perfil,
        visibilidade: vis,
        visibilidade_informada: true,
        stacks: vec![Stack::Rust],
        avaliacao_parcial: vec![Stack::Go],
        cobertura: cobertura(),
        ignorados,
        resultados,
        avaliacao,
        nota_github: "GitHub não validado: não informado".to_string(),
        conferir_a_mao: vec!["Restrição de chaves no console do Firebase".to_string()],
        observacoes: vec![],
        config,
    }
}

fn com_cpf() -> Relatorio {
    let c = critica(
        "dados-pessoais.documento",
        Evidencia::mascarada("cpf"),
        "docs/a.md",
        3,
    );
    let mut r = todos_ok();
    r.retain(|x| x.id != "dados-pessoais");
    r.push(res("dados-pessoais", EstadoValidador::ComCriticas, vec![c]));
    montar(
        r,
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    )
}

fn limpo(perfil: Perfil) -> Relatorio {
    montar(
        todos_ok(),
        perfil,
        Visibilidade::Privada,
        ConfigProjeto::default(),
        vec![],
    )
}

fn ignorado() -> Ignorado {
    Ignorado {
        glob: "fixtures/**".to_string(),
        caminhos: vec![
            "fixtures/a".to_string(),
            "fixtures/b".to_string(),
            "fixtures/c".to_string(),
        ],
        nao_ignoraveis: vec!["fixtures/.env".to_string()],
    }
}

#[test]
fn json_tem_chaves_da_especificacao() {
    let mut cfg = ConfigProjeto::default();
    cfg.waivers.push(Waiver {
        id: "dados-pessoais.documento".to_string(),
        alcance: AlcanceWaiver::Arquivo {
            arquivo: "docs/a.md".to_string(),
            linha: Some(3),
            hash_linha: None,
        },
        motivo: Some("fixture".to_string()),
        autor: Some("dellanio".to_string()),
        expira_em: Some(NaiveDate::from_ymd_opt(2027, 1, 10).unwrap()),
    });
    cfg.agentes_permitidos.push(AgentePermitido {
        caminho: "AGENTS.md".to_string(),
        motivo: "guia".to_string(),
    });
    let mut r = com_cpf();
    r.config = cfg;
    r.avaliacao = avaliar(
        &r.resultados,
        r.perfil,
        r.visibilidade,
        &r.config,
        None,
        hoje(),
    );
    r.ignorados = vec![ignorado()];
    let v: serde_json::Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    let o = v.as_object().unwrap();
    let esperadas = [
        "schema_version",
        "versao_repoguard",
        "veredito",
        "perfil",
        "visibilidade",
        "stacks",
        "avaliacao_parcial",
        "resumo",
        "observacoes",
        "cobertura",
        "validadores",
        "criticas",
        "waivers_ativos",
        "agentes_permitidos",
        "ignorados",
        "github",
        "nao_verificado",
        "conferir_a_mao",
    ];
    for k in esperadas {
        assert!(o.contains_key(k), "falta a chave {k}");
    }
    assert_eq!(o.len(), esperadas.len(), "chaves extras: {:?}", o.keys());
    assert_eq!(v["schema_version"], 1);
    for k in [
        "seguranca",
        "ressalva",
        "pode_publicar",
        "administrativo",
        "administrativo_erros",
        "administrativo_avisos",
    ] {
        assert!(v["resumo"].get(k).is_some(), "falta resumo.{k}");
    }
    assert_eq!(v["resumo"]["pode_publicar"], "sim");
    let c = &v["criticas"][0];
    for k in [
        "id",
        "regra",
        "categoria",
        "nivel",
        "tipo",
        "tipo_que_teria",
        "arquivo",
        "linha",
        "grupo",
        "evidencia",
        "titulo",
        "por_que",
        "como_corrigir",
        "como_verificar",
        "ferramenta",
        "waiver",
    ] {
        assert!(c.get(k).is_some(), "falta criticas[].{k}");
    }
    assert_eq!(c["tipo"], "aceito");
    assert_eq!(c["tipo_que_teria"], "erro");
    assert_eq!(c["waiver"]["autor"], "dellanio");
    assert_eq!(c["evidencia"], "[MASCARADO:cpf]");
    assert_eq!(v["waivers_ativos"][0]["alcance"], "arquivo:docs/a.md:3");
    assert_eq!(v["agentes_permitidos"].as_array().unwrap().len(), 0);
    assert_eq!(v["github"]["validado"], false);
    assert_eq!(v["github"]["nota"], "GitHub não validado: não informado");
    assert_eq!(v["ignorados"][0]["quantidade"], 3);
    assert_eq!(v["cobertura"]["historico"], "completo");
    assert!(v["validadores"][0]["estado"].is_string());
    assert_eq!(v["avaliacao_parcial"][0], "go");
}

#[test]
fn seguro_traz_ressalva_de_regua() {
    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&limpo(Perfil::Padrao), f);
        assert!(
            t.contains(
                "segundo a régua `padrao` e os validadores listados; não é garantia de segurança"
            ),
            "{t}"
        );
        assert!(!t.contains("não é para produção"));
        let p = renderizar(&limpo(Perfil::Poc), f);
        assert!(p.contains("não é para produção"), "{p}");
    }
    let v: serde_json::Value =
        serde_json::from_str(&renderizar(&limpo(Perfil::Poc), Formato::Json)).unwrap();
    assert_eq!(v["veredito"], "seguro");
    assert!(
        v["resumo"]["ressalva"]
            .as_str()
            .unwrap()
            .contains("não é garantia de segurança")
    );
}

#[test]
fn ordem_das_secoes_no_texto() {
    let mut r = com_cpf();
    r.config.agentes_permitidos.push(AgentePermitido {
        caminho: "AGENTS.md".to_string(),
        motivo: "guia".to_string(),
    });
    r.ignorados = vec![ignorado()];
    let mut res_nv = res(
        "rastro-ia",
        EstadoValidador::NaoVerificado(NaoVerificado {
            validador: "rastro-ia".to_string(),
            o_que: "validador inteiro".to_string(),
            motivo: "teste".to_string(),
            como_resolver: "rode de novo".to_string(),
        }),
        vec![],
    );
    res_nv.nao_verificados.clear();
    r.resultados.retain(|x| x.id != "rastro-ia");
    r.resultados.push(res_nv);
    r.avaliacao = avaliar(
        &r.resultados,
        r.perfil,
        r.visibilidade,
        &r.config,
        None,
        hoje(),
    );
    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&r, f);
        let ancoras = [
            "Segurança:",
            "Caminhos ignorados",
            "Avaliação parcial",
            "Críticas — Segurança",
            "Não verificado",
            "Cobertura",
            "Conferir à mão",
            "GitHub não validado",
        ];
        let mut ult = 0;
        for a in ancoras {
            let pos = t[ult..]
                .find(a)
                .unwrap_or_else(|| panic!("âncora {a} ausente ou fora de ordem em:\n{t}"));
            ult += pos + a.len();
        }
    }
}

#[test]
fn valor_sensivel_nunca_aparece() {
    let r = com_cpf();
    for f in [Formato::Texto, Formato::Json, Formato::Markdown] {
        let t = renderizar(&r, f);
        assert!(!t.contains(CPF), "vazou em {f:?}");
        assert!(t.contains("[MASCARADO:cpf]"), "sem máscara em {f:?}");
    }
}

#[test]
fn markdown_e_tabela_valida() {
    let t = renderizar(&com_cpf(), Formato::Markdown);
    let linhas: Vec<&str> = t
        .lines()
        .filter(|l| l.contains("dados-pessoais.documento"))
        .collect();
    assert!(!linhas.is_empty(), "{t}");
    for l in &linhas {
        assert!(l.starts_with('|'), "{l}");
    }
    assert!(t.contains("| Nível | Tipo | Regra | Local | Evidência | Como corrigir |"));
    assert!(t.contains("|---|---|---|---|---|---|"));
}

#[test]
fn markdown_escapa_barra_vertical() {
    let c = critica(
        "dados-pessoais.documento",
        Evidencia::texto("a|b"),
        "x|y.md",
        1,
    );
    let r = montar(
        vec![res("dados-pessoais", EstadoValidador::ComCriticas, vec![c])],
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    let t = renderizar(&r, Formato::Markdown);
    assert!(t.contains("a\\|b"));
    assert!(t.contains("x\\|y.md"));
}

#[test]
fn ignorados_aparecem_nas_tres_saidas() {
    let mut r = limpo(Perfil::Padrao);
    r.ignorados = vec![ignorado()];
    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&r, f);
        assert!(t.contains("fixtures/**"), "{f:?}: {t}");
        assert!(t.contains("3 caminho"), "{f:?}: {t}");
        assert!(t.contains("fixtures/.env"), "{f:?}: {t}");
    }
    let v: serde_json::Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    assert_eq!(v["ignorados"][0]["glob"], "fixtures/**");
    assert_eq!(v["ignorados"][0]["quantidade"], 3);
    assert_eq!(v["ignorados"][0]["caminhos"].as_array().unwrap().len(), 3);
    assert_eq!(v["ignorados"][0]["nao_ignoraveis"][0], "fixtures/.env");
}

#[test]
fn visibilidade_nao_informada_gera_observacao() {
    let mut r = limpo(Perfil::Padrao);
    r.visibilidade_informada = false;
    r.observacoes
        .push("perfil rebaixado de padrao para poc".to_string());
    let t = renderizar(&r, Formato::Texto);
    assert!(t.contains("visibilidade não informada: assumida privada"));
    assert!(t.contains("perfil rebaixado de padrao para poc"));
    let v: serde_json::Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    let obs = v["observacoes"].as_array().unwrap();
    assert_eq!(obs.len(), 2);
    assert!(
        obs[0]
            .as_str()
            .unwrap()
            .contains("visibilidade não informada")
    );
}

#[test]
fn cobertura_de_escopo_de_repositorio_git() {
    let repo = comum::RepoTeste::novo();
    repo.escrever("a.txt", "oi");
    repo.git(&["add", "a.txt"]);
    repo.commit("um");
    repo.escrever("b.txt", "solto");
    let e = montar_escopo(repo.caminho(), &[]).unwrap();
    let c = CoberturaEscopo::de(&e);
    assert_eq!(c.historico, "completo");
    assert_eq!(c.rastreados, 1);
    assert_eq!(c.nao_rastreados, 1);
    assert_eq!(c.commits, 1);
    assert!(!c.raiz.contains('\\'));

    let sem = tempfile::tempdir().unwrap();
    std::fs::write(sem.path().join("x"), "1").unwrap();
    let e = montar_escopo(sem.path(), &[]).unwrap();
    let c = CoberturaEscopo::de(&e);
    assert_eq!(c.historico, "sem_git");
    assert_eq!(c.commits, 0);
}
