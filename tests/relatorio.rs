mod comum;

use chrono::NaiveDate;
use repoguard::config::{AgentePermitido, AlcanceWaiver, ConfigProjeto, Waiver};
use repoguard::escopo::{Ignorado, montar_escopo};
use repoguard::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Perfil,
    Visibilidade,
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
        conferir_a_mao: vec![],
    }
}

fn mao(o_que: &str) -> ConferirAMao {
    ConferirAMao {
        validador: "escopo".to_string(),
        o_que: o_que.to_string(),
        motivo: "m".to_string(),
        arquivo: None,
        linha: None,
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
        raiz: "repo".to_string(),
        pedido: None,
        raiz_local: "~/tmp/repo".to_string(),
        raiz_absoluta: std::path::PathBuf::from("/tmp/repo"),
        home: None,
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
        conferir_a_mao: vec![mao("Restrição de chaves no console do Firebase")],
        observacoes: vec![],
        ferramentas_ausentes: vec![],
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
        autor: Some("fulano".to_string()),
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
        "ferramentas_ausentes",
        "cobertura",
        "validadores",
        "criticas",
        "waivers_ativos",
        "agentes_permitidos",
        "desligados",
        "ignorados",
        "github",
        "nao_verificado",
        "conferir_a_mao",
    ];
    for k in esperadas {
        assert!(o.contains_key(k), "falta a chave {k}");
    }
    assert_eq!(o.len(), esperadas.len(), "chaves extras: {:?}", o.keys());
    assert_eq!(v["schema_version"], 2);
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
        "commit",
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
    assert_eq!(c["waiver"]["autor"], "fulano");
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

fn nv_texto(validador: &str, o_que: &str) -> NaoVerificado {
    NaoVerificado {
        validador: validador.to_string(),
        o_que: o_que.to_string(),
        motivo: format!("motivo de {o_que}"),
        como_resolver: format!("resolva {o_que}"),
    }
}

fn waiver_validador(id: &str) -> Waiver {
    Waiver {
        id: id.to_string(),
        alcance: AlcanceWaiver::Repositorio,
        motivo: Some("aceito".to_string()),
        autor: Some("fulano".to_string()),
        expira_em: Some(NaiveDate::from_ymd_opt(2027, 1, 10).unwrap()),
    }
}

fn json_de(r: &Relatorio) -> serde_json::Value {
    serde_json::from_str(&renderizar(r, Formato::Json)).unwrap()
}

#[test]
fn nao_verificado_inteiro_aparece_nas_tres_saidas() {
    let nv = nv_texto("rastro-ia", "o_que inteiro");
    let mut rs = todos_ok();
    rs.retain(|x| x.id != "rastro-ia");
    rs.push(res("rastro-ia", EstadoValidador::NaoVerificado(nv), vec![]));
    let r = montar(
        rs,
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&r, f);
        for p in [
            "o_que inteiro",
            "motivo de o_que inteiro",
            "resolva o_que inteiro",
        ] {
            assert!(t.contains(p), "{f:?} sem {p}:\n{t}");
        }
        assert!(!t.contains("aceito por waiver"));
    }
    let v = json_de(&r);
    let n = &v["nao_verificado"][0];
    assert_eq!(n["validador"], "rastro-ia");
    assert_eq!(n["o_que"], "o_que inteiro");
    assert_eq!(n["motivo"], "motivo de o_que inteiro");
    assert_eq!(n["como_resolver"], "resolva o_que inteiro");
    assert_eq!(n["aceito"], false);
}

#[test]
fn nao_verificado_parcial_e_aceito_aparecem() {
    // Parcial: validador Ok, mas com item não verificado.
    let mut ap = res("arquivos-proibidos", EstadoValidador::Ok, vec![]);
    ap.nao_verificados
        .push(nv_texto("arquivos-proibidos", "historico raso"));
    // Parcial aceito por waiver de validador.
    let mut sg = res("segredos", EstadoValidador::Ok, vec![]);
    sg.nao_verificados
        .push(nv_texto("segredos", "notes ilegiveis"));
    let mut rs = todos_ok();
    rs.retain(|x| x.id != "arquivos-proibidos" && x.id != "segredos");
    rs.push(ap);
    rs.push(sg);
    let mut cfg = ConfigProjeto::default();
    cfg.waivers.push(waiver_validador("segredos"));
    let r = montar(rs, Perfil::Padrao, Visibilidade::Publica, cfg, vec![]);
    assert_eq!(r.avaliacao.nao_verificados.len(), 1);
    assert_eq!(r.avaliacao.nao_verificados_aceitos.len(), 1);

    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&r, f);
        for p in [
            "historico raso",
            "resolva historico raso",
            "notes ilegiveis",
            "resolva notes ilegiveis",
        ] {
            assert!(t.contains(p), "{f:?} sem {p}:\n{t}");
        }
        let linha_aceita = t.lines().find(|l| l.contains("notes ilegiveis")).unwrap();
        assert!(linha_aceita.contains("aceito por waiver"), "{linha_aceita}");
        let linha_ativa = t.lines().find(|l| l.contains("historico raso")).unwrap();
        assert!(!linha_ativa.contains("aceito"), "{linha_ativa}");
    }
    let v = json_de(&r);
    let lista = v["nao_verificado"].as_array().unwrap();
    assert_eq!(lista.len(), 2);
    assert_eq!(lista[0]["o_que"], "historico raso");
    assert_eq!(lista[0]["aceito"], false);
    assert_eq!(lista[1]["o_que"], "notes ilegiveis");
    assert_eq!(lista[1]["aceito"], true);
}

#[test]
fn criticas_saem_ordenadas() {
    let casos: [(&str, &str, u32); 7] = [
        ("higiene.sem-readme", "README.md", 1),
        ("dados-pessoais.documento", "a.md", 1),
        ("arquivos-proibidos.env-versionado", ".env", 1),
        ("segredos.segredo-no-codigo", "z.txt", 9),
        ("segredos.segredo-no-codigo", "z.txt", 2),
        ("segredos.segredo-no-codigo", "a.txt", 7),
        ("arquivos-proibidos.chave-de-assinatura", "k.pem", 1),
    ];
    let criticas: Vec<Critica> = casos
        .iter()
        .map(|(rg, a, l)| critica(rg, Evidencia::texto("x"), a, *l))
        .collect();
    let r = montar(
        vec![res("segredos", EstadoValidador::ComCriticas, criticas)],
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    let v = json_de(&r);
    let obtido: Vec<(String, String, u64)> = v["criticas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["regra"].as_str().unwrap().to_string(),
                c["arquivo"].as_str().unwrap().to_string(),
                c["linha"].as_u64().unwrap(),
            )
        })
        .collect();
    let esperado: Vec<(String, String, u64)> = [
        ("arquivos-proibidos.chave-de-assinatura", "k.pem", 1),
        ("segredos.segredo-no-codigo", "a.txt", 7),
        ("segredos.segredo-no-codigo", "z.txt", 2),
        ("segredos.segredo-no-codigo", "z.txt", 9),
        ("arquivos-proibidos.env-versionado", ".env", 1),
        ("dados-pessoais.documento", "a.md", 1),
        ("higiene.sem-readme", "README.md", 1),
    ]
    .iter()
    .map(|(a, b, c)| (a.to_string(), b.to_string(), *c))
    .collect();
    assert_eq!(obtido, esperado);
    let cats: Vec<&str> = v["criticas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["categoria"].as_str().unwrap())
        .collect();
    assert_eq!(cats[0], "seguranca");
    assert_eq!(cats[5], "publicacao");
    assert_eq!(cats[6], "administrativa");
}

#[test]
fn caracteres_de_controle_sao_neutralizados() {
    let c = critica(
        "dados-pessoais.documento",
        Evidencia::texto("ev\x1b[31m\nlinha2"),
        "pasta/arq\x1b[31m\nnome`x.md",
        1,
    );
    let mut r = montar(
        vec![res("dados-pessoais", EstadoValidador::ComCriticas, vec![c])],
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![Ignorado {
            glob: "g\x1b[1m**".to_string(),
            caminhos: vec!["c\x1bd\r\ne".to_string()],
            nao_ignoraveis: vec![],
        }],
    );
    r.observacoes.push("obs\x1b]0;titulo\x07fim".to_string());
    r.conferir_a_mao.push(mao("mao\r\nlinha"));
    r.cobertura.fora.push(ItemFora {
        o_que: "fora\x1b[2J".to_string(),
        motivo: "m\nm".to_string(),
    });
    r.resultados[0].cobertura.fora.push(ItemFora {
        o_que: "vfora\x1b[2J".to_string(),
        motivo: "vm\x07\nvm".to_string(),
    });
    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&r, f);
        assert!(!t.contains('\x1b'), "ESC em {f:?}");
        assert!(!t.contains('\r'), "CR em {f:?}");
        assert!(!t.contains('\x07'), "BEL em {f:?}");
        assert!(t.contains("pasta/arq"), "{t}");
        assert!(!t.contains("arq\u{FFFD}[31m\nnome"), "LF mantido");
        // Cada campo de uma linha continua em uma linha.
        assert!(
            t.lines()
                .any(|l| l.contains("pasta/arq") && l.contains("nome"))
        );
    }
    let md = renderizar(&r, Formato::Markdown);
    assert!(!md.contains("nome`x"), "crase do arquivo escapou");
    // JSON preserva o dado, escapado pelo serde.
    let bruto = renderizar(&r, Formato::Json);
    assert!(!bruto.contains('\x1b'));
    assert_eq!(
        json_de(&r)["criticas"][0]["arquivo"],
        "pasta/arq\x1b[31m\nnome`x.md"
    );
}

#[test]
fn caminho_local_troca_home_por_til() {
    use repoguard::relatorio::caminho_com_til;
    use std::path::Path;
    let (home, dentro, fora, parecido) = if cfg!(windows) {
        (
            Path::new(r"C:\Users\fulano"),
            Path::new(r"C:\Users\fulano\projetos\x"),
            Path::new(r"D:\projetos\x"),
            Path::new(r"C:\Users\fulano2\x"),
        )
    } else {
        (
            Path::new("/home/fulano"),
            Path::new("/home/fulano/projetos/x"),
            Path::new("/srv/projetos/x"),
            Path::new("/home/fulano2/x"),
        )
    };
    assert_eq!(caminho_com_til(dentro, Some(home)), "~/projetos/x");
    assert_eq!(caminho_com_til(home, Some(home)), "~");
    assert!(!caminho_com_til(fora, Some(home)).contains('~'));
    assert!(!caminho_com_til(parecido, Some(home)).starts_with('~'));
    assert!(!caminho_com_til(fora, None).contains('\\'));
}

#[test]
fn json_da_critica_traz_commit() {
    let mut com = critica(
        "dados-pessoais.documento",
        Evidencia::mascarada("cpf"),
        "a.md",
        1,
    );
    com.local.commit = Some("0123456789abcdef".to_string());
    let sem = critica(
        "dados-pessoais.documento",
        Evidencia::mascarada("cpf"),
        "b.md",
        1,
    );
    let r = montar(
        vec![res(
            "dados-pessoais",
            EstadoValidador::ComCriticas,
            vec![com, sem],
        )],
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    let v = json_de(&r);
    let cs = v["criticas"].as_array().unwrap();
    let a = cs.iter().find(|c| c["arquivo"] == "a.md").unwrap();
    let b = cs.iter().find(|c| c["arquivo"] == "b.md").unwrap();
    assert_eq!(a["commit"], "0123456789abcdef");
    assert!(b.as_object().unwrap().contains_key("commit"));
    assert!(b["commit"].is_null());
}

#[test]
fn desligados_aparecem_no_topo() {
    let mut r = limpo(Perfil::Padrao);
    r.config = ConfigProjeto {
        desligados: vec!["sast".to_string()],
        ..ConfigProjeto::default()
    };
    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&r, f);
        let topo = &t[..t.find("valiação parcial").unwrap()];
        assert!(topo.contains("desligados"), "{f:?}: {topo}");
        assert!(topo.contains("sast"), "{f:?}: {topo}");
    }
    assert_eq!(json_de(&r)["desligados"], serde_json::json!(["sast"]));

    let r = limpo(Perfil::Padrao);
    assert_eq!(json_de(&r)["desligados"], serde_json::json!([]));
}

#[test]
fn markdown_escapa_html_fora_de_codigo() {
    let mut cfg = ConfigProjeto::default();
    cfg.waivers.push(Waiver {
        id: "dependencias".to_string(),
        alcance: AlcanceWaiver::Repositorio,
        motivo: Some("<script>m</script>".to_string()),
        autor: Some("<img src=x>".to_string()),
        expira_em: Some(NaiveDate::from_ymd_opt(2027, 1, 10).unwrap()),
    });
    let mut res_nv = res(
        "dependencias",
        EstadoValidador::NaoVerificado(nv_texto("dependencias", "<b>o</b>")),
        vec![],
    );
    res_nv.cobertura.fora.push(ItemFora {
        o_que: "x".to_string(),
        motivo: "<i>v</i>".to_string(),
    });
    let mut r = montar(
        vec![res_nv],
        Perfil::Padrao,
        Visibilidade::Publica,
        cfg,
        vec![],
    );
    r.cobertura.fora.push(ItemFora {
        o_que: "y".to_string(),
        motivo: "<u>e</u>".to_string(),
    });
    let md = renderizar(&r, Formato::Markdown);
    for tag in ["<script>", "<img", "<b>", "<i>", "<u>"] {
        assert!(!md.contains(tag), "{tag} cru no Markdown: {md}");
    }
    assert!(md.contains("&lt;script&gt;"), "{md}");
    // O texto não muda no terminal nem no JSON.
    assert!(renderizar(&r, Formato::Texto).contains("<script>m</script>"));
}

fn com_caminhos(
    raiz: &std::path::Path,
    home: &std::path::Path,
    usar: &dyn Fn(&str) -> String,
) -> Relatorio {
    let mut r = limpo(Perfil::Padrao);
    r.cobertura.raiz = "repo-alvo".to_string();
    r.cobertura.raiz_absoluta = raiz.to_path_buf();
    r.cobertura.home = Some(home.to_path_buf());
    let r_str = raiz.display().to_string();
    let h_str = home.display().to_string();
    let nv = NaoVerificado {
        validador: "higiene".to_string(),
        o_que: "historico".to_string(),
        motivo: usar(&format!(
            "falha ao abrir {r_str}/.git/objects/pack: acesso negado"
        )),
        como_resolver: "rode de novo".to_string(),
    };
    r.avaliacao.nao_verificados.push(nv.clone());
    r.resultados[0].nao_verificados.push(nv);
    r.cobertura.fora.push(ItemFora {
        o_que: "x".to_string(),
        motivo: usar(&format!("sem permissao em {h_str}/outra/pasta")),
    });
    r.observacoes
        .push(usar(&format!("config em {r_str}\\.repoguard.yml")));
    r.conferir_a_mao
        .push(mao(&usar(&format!("veja \\\\?\\{r_str}"))));
    r
}

#[test]
fn caminho_absoluto_de_erro_do_git_nao_aparece_em_nenhum_formato() {
    let d = tempfile::tempdir().unwrap();
    let raiz = d.path().join("repo-alvo");
    std::fs::create_dir(&raiz).unwrap();
    let home = d.path().join("casa-do-usuario");
    std::fs::create_dir(&home).unwrap();
    let rel = com_caminhos(&raiz, &home, &|s| s.to_string());
    let raiz_s = raiz.display().to_string();
    let home_s = home.display().to_string();
    let raiz_barras = raiz_s.replace('\\', "/");
    let home_barras = home_s.replace('\\', "/");
    for f in [Formato::Texto, Formato::Json, Formato::Markdown] {
        let s = renderizar(&rel, f);
        for proibido in [&raiz_s, &home_s, &raiz_barras, &home_barras] {
            let json_escapado = proibido.replace('\\', "\\\\");
            assert!(!s.contains(proibido.as_str()), "{f:?}: {proibido}\n{s}");
            assert!(!s.contains(&json_escapado), "{f:?}: {json_escapado}");
        }
        assert!(s.contains("repo-alvo/.git/objects/pack"), "{f:?}\n{s}");
        assert!(s.contains("~/outra/pasta"), "{f:?}\n{s}");
    }
}

#[test]
fn neutralizar_caminhos_cobre_barras_prefixo_verbatim_e_nao_toca_irmaos() {
    use repoguard::relatorio::neutralizar_caminhos;
    let d = tempfile::tempdir().unwrap();
    let raiz = d.path().join("repo");
    std::fs::create_dir(&raiz).unwrap();
    let r = raiz.display().to_string();
    let barras = r.replace('\\', "/");
    let inv = r.replace('/', "\\");
    let canon = std::fs::canonicalize(&raiz).unwrap().display().to_string();
    for forma in [r.clone(), barras, inv, canon] {
        let t = format!("erro em {forma}/.git e {forma}: fim e {forma}.");
        let n = neutralizar_caminhos(&t, &raiz, None);
        assert_eq!(n, "erro em repo/.git e repo: fim e repo.", "{forma}");
    }
    // Pasta irma cujo nome começa com o da raiz: não pode ser reescrita.
    let irma = format!("abrindo {r}-outro/.git e {r}_x e {r}.d");
    assert_eq!(neutralizar_caminhos(&irma, &raiz, None), irma);
    // Home vira til; irma da home também fica intacta.
    let home = d.path().join("h");
    let h = home.display().to_string();
    let t = format!("{h}/a e {h}2/b");
    assert_eq!(
        neutralizar_caminhos(&t, &raiz, Some(&home)),
        format!("~/a e {h}2/b")
    );
}

fn mao_completa(arquivo: &str, motivo: &str) -> ConferirAMao {
    ConferirAMao {
        validador: "tls".to_string(),
        o_que: "valor externo".to_string(),
        motivo: motivo.to_string(),
        arquivo: Some(arquivo.to_string()),
        linha: Some(12),
    }
}

#[test]
fn json_v2_conferir_a_mao_e_objeto() {
    let mut r = limpo(Perfil::Padrao);
    r.conferir_a_mao = vec![mao_completa("cfg/app.yml", "vem de $TLS_CA")];
    let v: serde_json::Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    assert_eq!(v["schema_version"], 2);
    let o = &v["conferir_a_mao"][0];
    assert_eq!(o["validador"], "tls");
    assert_eq!(o["o_que"], "valor externo");
    assert_eq!(o["motivo"], "vem de $TLS_CA");
    assert_eq!(o["arquivo"], "cfg/app.yml");
    assert_eq!(o["linha"], 12);
    assert_eq!(o.as_object().unwrap().len(), 5);
    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&r, f);
        assert!(
            t.contains("cfg/app.yml:12 — valor externo (vem de $TLS_CA)"),
            "{f:?}\n{t}"
        );
    }
}

#[test]
fn conferir_a_mao_neutraliza_todos_os_campos() {
    let d = tempfile::tempdir().unwrap();
    let raiz = d.path().join("repo-alvo");
    std::fs::create_dir(&raiz).unwrap();
    let raiz_s = raiz.display().to_string();
    let mut r = limpo(Perfil::Padrao);
    r.cobertura.raiz = "repo-alvo".to_string();
    r.cobertura.raiz_absoluta = raiz.clone();
    r.conferir_a_mao = vec![ConferirAMao {
        validador: format!("v\x1b[31m{raiz_s}"),
        o_que: format!("o\x1b[2J{raiz_s}/x"),
        motivo: format!("mot\r\nivo `{raiz_s}/y`"),
        arquivo: Some(format!("{raiz_s}/a\x07b.yml")),
        linha: Some(1),
    }];
    for f in [Formato::Texto, Formato::Json, Formato::Markdown] {
        let s = renderizar(&r, f);
        assert!(!s.contains(&raiz_s), "{f:?}: caminho absoluto\n{s}");
        assert!(!s.contains(&raiz_s.replace('\\', "\\\\")), "{f:?}");
        if f != Formato::Json {
            assert!(
                !s.contains('\x1b') && !s.contains('\r') && !s.contains('\x07'),
                "{f:?}"
            );
        }
    }
    let md = renderizar(&r, Formato::Markdown);
    assert!(
        !md.contains("`repo-alvo/y`"),
        "crase não neutralizada\n{md}"
    );
}
