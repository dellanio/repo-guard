mod comum;

use chrono::NaiveDate;
use repoguard::config::{AgentePermitido, AlcanceWaiver, ConfigProjeto, Waiver};
use repoguard::escopo::{Ignorado, montar_escopo};
use repoguard::i18n::{Idioma, msg};
use repoguard::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Nivel,
    Perfil, Texto, Visibilidade,
};
use repoguard::politica::avaliar;
use repoguard::relatorio::{CoberturaEscopo, Formato, Relatorio, renderizar};
use repoguard::stack::Stack;
use repoguard::validador::{EstadoValidador, ResultadoValidador, VALIDADORES_ESPERADOS};

/// Montado em tempo de execução: a auto-varredura não deve acusar este arquivo.
fn cpf() -> String {
    ["123", ".456", ".789-09"].concat()
}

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
        validador: "scope".to_string(),
        o_que: Texto::literal(o_que),
        motivo: msg::scope_history_keeps_removed_files(),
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
        ajuste: Default::default(),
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
        historico: "complete",
        raiz: "repo".to_string(),
        pedido: None,
        raiz_local: "~/tmp/repo".to_string(),
        raiz_absoluta: std::path::PathBuf::from("/tmp/repo"),
        home: None,
        fora: vec![ItemFora {
            o_que: Texto::literal("big.bin"),
            motivo: msg::coverage_too_large(),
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
        nota_github: msg::report_github_not_validated(),
        conferir_a_mao: vec![mao("Restrição de chaves no console do Firebase")],
        observacoes: vec![],
        ferramentas_ausentes: vec![],
        bases_ausentes: vec![],
        lacuna_do_comando: None,
        config,
        idioma: Idioma::default(),
        waivers_propostos: None,
    }
}

fn com_cpf() -> Relatorio {
    let c = critica(
        "personal-data.tax-id",
        Evidencia::mascarada("cpf"),
        "docs/a.md",
        3,
    );
    let mut r = todos_ok();
    r.retain(|x| x.id != "personal-data");
    r.push(res("personal-data", EstadoValidador::ComCriticas, vec![c]));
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
        id: "personal-data.tax-id".to_string(),
        alcance: AlcanceWaiver::Arquivo {
            arquivo: "docs/a.md".to_string(),
            linha: Some(3),
            hash_linha: None,
        },
        motivo: Some("fixture".to_string()),
        autor: Some("fulano".to_string()),
        expira_em: Some(NaiveDate::from_ymd_opt(2027, 1, 10).unwrap()),
        pacote: None,
        vulnerabilidade: None,
        host: None,
        achado: None,
        aprovado_em: None,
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
        "language",
        "repoguard_version",
        "outcome",
        "exit_code",
        "verdict",
        "profile",
        "visibility",
        "stacks",
        "partial_evaluation",
        "summary",
        "remarks",
        "missing_tools",
        "coverage",
        "validators",
        "findings",
        "active_waivers",
        "policy",
        "proposed_waivers",
        "allowed_agents",
        "disabled",
        "ignored",
        "github",
        "not_verified",
        "manual_review",
        "coverage_status",
        "coverage_gaps",
        "missing_databases",
    ];
    for k in esperadas {
        assert!(o.contains_key(k), "falta a chave {k}");
    }
    assert_eq!(o.len(), esperadas.len(), "chaves extras: {:?}", o.keys());
    assert_eq!(v["schema_version"], 3);
    for k in [
        "security",
        "caveat",
        "can_publish",
        "administrative",
        "administrative_errors",
        "administrative_warnings",
    ] {
        assert!(v["summary"].get(k).is_some(), "falta summary.{k}");
    }
    assert_eq!(v["summary"]["can_publish"], "yes");
    let c = &v["findings"][0];
    for k in [
        "id",
        "rule",
        "category",
        "level",
        "type",
        "would_be_type",
        "file",
        "line",
        "commit",
        "group",
        "evidence",
        "evidence_code",
        "title",
        "why",
        "how_to_fix",
        "how_to_verify",
        "tool",
        "waiver",
    ] {
        assert!(c.get(k).is_some(), "falta findings[].{k}");
    }
    assert_eq!(c["type"], "accepted");
    assert_eq!(c["would_be_type"], "error");
    assert_eq!(c["waiver"]["author"], "fulano");
    assert_eq!(c["evidence"], "[REDACTED:cpf]");
    assert_eq!(v["active_waivers"][0]["scope"], "file:docs/a.md:3");
    assert_eq!(v["allowed_agents"].as_array().unwrap().len(), 0);
    assert_eq!(v["github"]["validated"], false);
    assert_eq!(v["github"]["note"], "GitHub not validated: not provided");
    assert_eq!(v["ignored"][0]["count"], 3);
    assert_eq!(v["coverage"]["history"], "complete");
    assert!(v["validators"][0]["status"].is_string());
    assert_eq!(v["partial_evaluation"][0], "go");
}

#[test]
fn seguro_traz_ressalva_de_regua() {
    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&limpo(Perfil::Padrao), f);
        assert!(
            t.contains(
                "according to the `standard` scale and the validators listed; not a guarantee of security"
            ),
            "{t}"
        );
        assert!(!t.contains("not for production"));
        let p = renderizar(&limpo(Perfil::Poc), f);
        assert!(p.contains("poc profile: not for production"), "{p}");
    }
    let v: serde_json::Value =
        serde_json::from_str(&renderizar(&limpo(Perfil::Poc), Formato::Json)).unwrap();
    assert_eq!(v["verdict"], "safe");
    assert!(
        v["summary"]["caveat"]
            .as_str()
            .unwrap()
            .contains("not a guarantee of security")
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
        "ai-traces",
        EstadoValidador::NaoVerificado(NaoVerificado {
            validador: "ai-traces".to_string(),
            o_que: Texto::Msg(msg::validator_whole()),
            motivo: msg::history_err_read_commit("teste"),
            como_resolver: msg::validator_fix_cause(),
        }),
        vec![],
    );
    res_nv.nao_verificados.clear();
    r.resultados.retain(|x| x.id != "ai-traces");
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
            "Security:",
            "Paths ignored",
            "Partial evaluation",
            "Findings — Security",
            "Not verified",
            "Coverage",
            "Check by hand",
            "GitHub not validated",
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
        assert!(!t.contains(&cpf()), "vazou em {f:?}");
        assert!(t.contains("[REDACTED:cpf]"), "sem máscara em {f:?}");
    }
}

#[test]
fn markdown_e_tabela_valida() {
    let t = renderizar(&com_cpf(), Formato::Markdown);
    let linhas: Vec<&str> = t
        .lines()
        .filter(|l| l.contains("personal-data.tax-id"))
        .collect();
    assert!(!linhas.is_empty(), "{t}");
    for l in &linhas {
        assert!(l.starts_with('|'), "{l}");
    }
    assert!(t.contains("| Level | Type | Rule | Location | Evidence | How to fix |"));
    assert!(t.contains("|---|---|---|---|---|---|"));
}

#[test]
fn markdown_escapa_barra_vertical() {
    let c = critica("personal-data.tax-id", Evidencia::texto("a|b"), "x|y.md", 1);
    let r = montar(
        vec![res("personal-data", EstadoValidador::ComCriticas, vec![c])],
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
        assert!(t.contains("3 paths ignored"), "{f:?}: {t}");
        assert!(t.contains("fixtures/.env"), "{f:?}: {t}");
    }
    let v: serde_json::Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    assert_eq!(v["ignored"][0]["glob"], "fixtures/**");
    assert_eq!(v["ignored"][0]["count"], 3);
    assert_eq!(v["ignored"][0]["paths"].as_array().unwrap().len(), 3);
    assert_eq!(v["ignored"][0]["non_ignorable"][0], "fixtures/.env");
}

#[test]
fn visibilidade_nao_informada_gera_observacao() {
    let mut r = limpo(Perfil::Padrao);
    r.visibilidade_informada = false;
    r.observacoes
        .push(msg::scan_profile_downgraded("standard", "poc"));
    let t = renderizar(&r, Formato::Texto);
    assert!(
        t.contains("visibility not provided: assumed private"),
        "{t}"
    );
    assert!(t.contains("profile downgraded from standard to poc"), "{t}");
    let v: serde_json::Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    let obs = v["remarks"].as_array().unwrap();
    assert_eq!(obs.len(), 2);
    assert!(
        obs[0]["text"]
            .as_str()
            .unwrap()
            .contains("visibility not provided")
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
    assert_eq!(c.historico, "complete");
    assert_eq!(c.rastreados, 1);
    assert_eq!(c.nao_rastreados, 1);
    assert_eq!(c.commits, 1);
    assert!(!c.raiz.contains('\\'));

    let sem = tempfile::tempdir().unwrap();
    std::fs::write(sem.path().join("x"), "1").unwrap();
    let e = montar_escopo(sem.path(), &[]).unwrap();
    let c = CoberturaEscopo::de(&e);
    assert_eq!(c.historico, "no_git");
    assert_eq!(c.commits, 0);
}

/// Item com textos conhecidos: `history.err_read_commit` prefixa o argumento.
fn nv_texto(validador: &str, o_que: &str) -> NaoVerificado {
    NaoVerificado {
        validador: validador.to_string(),
        o_que: Texto::literal(o_que),
        motivo: msg::history_err_read_commit(format!("motivo de {o_que}")),
        como_resolver: msg::history_err_read_commit(format!("resolva {o_que}")),
    }
}

fn waiver_validador(id: &str) -> Waiver {
    Waiver {
        id: id.to_string(),
        alcance: AlcanceWaiver::Repositorio,
        motivo: Some("aceito".to_string()),
        autor: Some("fulano".to_string()),
        expira_em: Some(NaiveDate::from_ymd_opt(2027, 1, 10).unwrap()),
        pacote: None,
        vulnerabilidade: None,
        host: None,
        achado: None,
        aprovado_em: None,
    }
}

fn json_de(r: &Relatorio) -> serde_json::Value {
    serde_json::from_str(&renderizar(r, Formato::Json)).unwrap()
}

#[test]
fn nao_verificado_inteiro_aparece_nas_tres_saidas() {
    let nv = nv_texto("ai-traces", "o_que inteiro");
    let mut rs = todos_ok();
    rs.retain(|x| x.id != "ai-traces");
    rs.push(res("ai-traces", EstadoValidador::NaoVerificado(nv), vec![]));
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
        assert!(!t.contains("accepted by waiver"));
    }
    let v = json_de(&r);
    let n = &v["not_verified"][0];
    assert_eq!(n["validator"], "ai-traces");
    assert_eq!(n["what"], "o_que inteiro");
    assert_eq!(
        n["reason"],
        "could not read a commit: motivo de o_que inteiro"
    );
    assert_eq!(
        n["how_to_resolve"],
        "could not read a commit: resolva o_que inteiro"
    );
    assert_eq!(n["accepted"], false);
}

#[test]
fn nao_verificado_parcial_e_aceito_aparecem() {
    // Parcial: validador Ok, mas com item não verificado.
    let mut ap = res("forbidden-files", EstadoValidador::Ok, vec![]);
    ap.nao_verificados
        .push(nv_texto("forbidden-files", "historico raso"));
    // Parcial aceito por waiver de validador.
    let mut sg = res("secrets", EstadoValidador::Ok, vec![]);
    sg.nao_verificados
        .push(nv_texto("secrets", "notes ilegiveis"));
    let mut rs = todos_ok();
    rs.retain(|x| x.id != "forbidden-files" && x.id != "secrets");
    rs.push(ap);
    rs.push(sg);
    let mut cfg = ConfigProjeto::default();
    cfg.waivers.push(waiver_validador("secrets"));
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
        assert!(
            linha_aceita.contains("accepted by waiver"),
            "{linha_aceita}"
        );
        let linha_ativa = t.lines().find(|l| l.contains("historico raso")).unwrap();
        assert!(!linha_ativa.contains("accepted"), "{linha_ativa}");
    }
    let v = json_de(&r);
    let lista = v["not_verified"].as_array().unwrap();
    assert_eq!(lista.len(), 2);
    assert_eq!(lista[0]["what"], "historico raso");
    assert_eq!(lista[0]["accepted"], false);
    assert_eq!(lista[1]["what"], "notes ilegiveis");
    assert_eq!(lista[1]["accepted"], true);
}

#[test]
fn criticas_saem_ordenadas() {
    let casos: [(&str, &str, u32); 7] = [
        ("hygiene.missing-readme", "README.md", 1),
        ("personal-data.tax-id", "a.md", 1),
        ("forbidden-files.committed-env", ".env", 1),
        ("secrets.secret-in-code", "z.txt", 9),
        ("secrets.secret-in-code", "z.txt", 2),
        ("secrets.secret-in-code", "a.txt", 7),
        ("forbidden-files.signing-key", "k.pem", 1),
    ];
    let criticas: Vec<Critica> = casos
        .iter()
        .map(|(rg, a, l)| critica(rg, Evidencia::texto("x"), a, *l))
        .collect();
    let r = montar(
        vec![res("secrets", EstadoValidador::ComCriticas, criticas)],
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    let v = json_de(&r);
    let obtido: Vec<(String, String, u64)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["rule"].as_str().unwrap().to_string(),
                c["file"].as_str().unwrap().to_string(),
                c["line"].as_u64().unwrap(),
            )
        })
        .collect();
    let esperado: Vec<(String, String, u64)> = [
        ("forbidden-files.signing-key", "k.pem", 1),
        ("secrets.secret-in-code", "a.txt", 7),
        ("secrets.secret-in-code", "z.txt", 2),
        ("secrets.secret-in-code", "z.txt", 9),
        ("forbidden-files.committed-env", ".env", 1),
        ("personal-data.tax-id", "a.md", 1),
        ("hygiene.missing-readme", "README.md", 1),
    ]
    .iter()
    .map(|(a, b, c)| (a.to_string(), b.to_string(), *c))
    .collect();
    assert_eq!(obtido, esperado);
    let cats: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["category"].as_str().unwrap())
        .collect();
    assert_eq!(cats[0], "security");
    assert_eq!(cats[5], "publication");
    assert_eq!(cats[6], "administrative");
}

#[test]
fn caracteres_de_controle_sao_neutralizados() {
    let c = critica(
        "personal-data.tax-id",
        Evidencia::texto("ev\x1b[31m\nlinha2"),
        "pasta/arq\x1b[31m\nnome`x.md",
        1,
    );
    let mut r = montar(
        vec![res("personal-data", EstadoValidador::ComCriticas, vec![c])],
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![Ignorado {
            glob: "g\x1b[1m**".to_string(),
            caminhos: vec!["c\x1bd\r\ne".to_string()],
            nao_ignoraveis: vec![],
        }],
    );
    r.observacoes.push(msg::scan_profile_downgraded(
        "obs\x1b]0;titulo\x07fim",
        "poc",
    ));
    r.conferir_a_mao.push(mao("mao\r\nlinha"));
    r.cobertura.fora.push(ItemFora {
        o_que: Texto::literal("fora\x1b[2J"),
        motivo: msg::history_err_read_commit("m\nm"),
    });
    r.resultados[0].cobertura.fora.push(ItemFora {
        o_que: Texto::literal("vfora\x1b[2J"),
        motivo: msg::history_err_read_commit("vm\x07\nvm"),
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
        json_de(&r)["findings"][0]["file"],
        "pasta/arq\x1b[31m\nnome`x.md"
    );
}

#[test]
fn caminho_local_troca_home_por_til() {
    use repoguard::relatorio::caminho_com_til;
    use std::path::Path;
    // Montados em tempo de execução: a auto-varredura não deve acusar um caminho de usuário literal.
    let (home, dentro, fora, parecido) = if cfg!(windows) {
        let h = [r"C:\Us", r"ers\fulano"].concat();
        (
            h.clone(),
            format!(r"{h}\projetos\x"),
            [r"D:\proj", r"etos\x"].concat(),
            [r"C:\Us", r"ers\fulano2\x"].concat(),
        )
    } else {
        let h = ["/ho", "me/fulano"].concat();
        (
            h.clone(),
            format!("{h}/projetos/x"),
            "/srv/projetos/x".to_string(),
            ["/ho", "me/fulano2/x"].concat(),
        )
    };
    let (home, dentro, fora, parecido) = (
        Path::new(&home),
        Path::new(&dentro),
        Path::new(&fora),
        Path::new(&parecido),
    );
    assert_eq!(caminho_com_til(dentro, Some(home)), "~/projetos/x");
    assert_eq!(caminho_com_til(home, Some(home)), "~");
    assert!(!caminho_com_til(fora, Some(home)).contains('~'));
    assert!(!caminho_com_til(parecido, Some(home)).starts_with('~'));
    assert!(!caminho_com_til(fora, None).contains('\\'));
}

#[test]
fn json_da_critica_traz_commit() {
    let mut com = critica(
        "personal-data.tax-id",
        Evidencia::mascarada("cpf"),
        "a.md",
        1,
    );
    com.local.commit = Some("0123456789abcdef".to_string());
    let sem = critica(
        "personal-data.tax-id",
        Evidencia::mascarada("cpf"),
        "b.md",
        1,
    );
    let r = montar(
        vec![res(
            "personal-data",
            EstadoValidador::ComCriticas,
            vec![com, sem],
        )],
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    let v = json_de(&r);
    let cs = v["findings"].as_array().unwrap();
    let a = cs.iter().find(|c| c["file"] == "a.md").unwrap();
    let b = cs.iter().find(|c| c["file"] == "b.md").unwrap();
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
        let topo = &t[..t.find("artial evaluation").unwrap()];
        assert!(topo.contains("turned off"), "{f:?}: {topo}");
        assert!(topo.contains("sast"), "{f:?}: {topo}");
    }
    assert_eq!(json_de(&r)["disabled"], serde_json::json!(["sast"]));

    let r = limpo(Perfil::Padrao);
    assert_eq!(json_de(&r)["disabled"], serde_json::json!([]));
}

#[test]
fn markdown_escapa_html_fora_de_codigo() {
    let mut cfg = ConfigProjeto::default();
    cfg.waivers.push(Waiver {
        id: "dependencies".to_string(),
        alcance: AlcanceWaiver::Repositorio,
        motivo: Some("<script>m</script>".to_string()),
        autor: Some("<img src=x>".to_string()),
        expira_em: Some(NaiveDate::from_ymd_opt(2027, 1, 10).unwrap()),
        pacote: None,
        vulnerabilidade: None,
        host: None,
        achado: None,
        aprovado_em: None,
    });
    let mut res_nv = res(
        "dependencies",
        EstadoValidador::NaoVerificado(nv_texto("dependencies", "<b>o</b>")),
        vec![],
    );
    res_nv.cobertura.fora.push(ItemFora {
        o_que: Texto::literal("x"),
        motivo: msg::history_err_read_commit("<i>v</i>"),
    });
    let mut r = montar(
        vec![res_nv],
        Perfil::Padrao,
        Visibilidade::Publica,
        cfg,
        vec![],
    );
    r.cobertura.fora.push(ItemFora {
        o_que: Texto::literal("y"),
        motivo: msg::history_err_read_commit("<u>e</u>"),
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
        validador: "hygiene".to_string(),
        o_que: Texto::literal("historico"),
        motivo: msg::history_err_read_commit(usar(&format!(
            "falha ao abrir {r_str}/.git/objects/pack: acesso negado"
        ))),
        como_resolver: msg::history_fix_cause(),
    };
    r.avaliacao.nao_verificados.push(nv.clone());
    r.resultados[0].nao_verificados.push(nv);
    r.cobertura.fora.push(ItemFora {
        o_que: Texto::literal("x"),
        motivo: msg::history_err_read_commit(usar(&format!(
            "sem permissao em {h_str}/outra/pasta"
        ))),
    });
    r.observacoes.push(msg::scan_profile_downgraded(
        usar(&format!("config em {r_str}\\.repoguard.yml")),
        "poc",
    ));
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

fn mao_completa(arquivo: &str) -> ConferirAMao {
    ConferirAMao {
        validador: "tls".to_string(),
        o_que: Texto::literal("valor externo"),
        motivo: msg::secure_defaults_value_resolved_at_runtime(),
        arquivo: Some(arquivo.to_string()),
        linha: Some(12),
    }
}

#[test]
fn json_v3_conferir_a_mao_e_objeto() {
    let mut r = limpo(Perfil::Padrao);
    r.conferir_a_mao = vec![mao_completa("cfg/app.yml")];
    let v: serde_json::Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    assert_eq!(v["schema_version"], 3);
    let o = &v["manual_review"][0];
    let motivo =
        "the value depends on an environment variable or a template, resolved only at run time";
    assert_eq!(o["code"], "secure-defaults.value_resolved_at_runtime");
    assert_eq!(o["validator"], "tls");
    assert_eq!(o["what"], "valor externo");
    assert_eq!(o["reason"], motivo);
    assert_eq!(o["file"], "cfg/app.yml");
    assert_eq!(o["line"], 12);
    assert_eq!(o.as_object().unwrap().len(), 6);
    for f in [Formato::Texto, Formato::Markdown] {
        let t = renderizar(&r, f);
        assert!(
            t.contains(&format!("cfg/app.yml:12 — valor externo ({motivo})")),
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
        o_que: Texto::Literal(format!("o\x1b[2J{raiz_s}/x")),
        motivo: msg::history_err_read_commit(format!("mot\r\nivo `{raiz_s}/y`")),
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

#[test]
fn json_v3_chaves_em_ingles() {
    let r = comum::RepoTeste::novo();
    r.escrever("README.md", "# P\n");
    r.escrever(".env", "A=1\n");
    r.commit("base");
    r.escrever("velho.bin", "x");
    r.commit("velho");
    r.remover("velho.bin");
    r.commit("remove");
    r.escrever("solto.bin", b"abc\0def");
    let saida = comum::repoguard()
        .current_dir(r.caminho())
        .env(
            "REPOGUARD_DENYLIST",
            r.caminho().join("nao-existe-denylist.yml"),
        )
        .args(["scan", "--public", "--format", "json", "--fail-on", "never"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&saida.stdout).unwrap();
    assert_eq!(v["schema_version"], 3);
    for k in [
        "repoguard_version",
        "verdict",
        "profile",
        "visibility",
        "summary",
        "findings",
        "manual_review",
        "not_verified",
        "validators",
        "coverage",
        "missing_tools",
        "remarks",
        "partial_evaluation",
        "allowed_agents",
        "disabled",
        "ignored",
        "active_waivers",
    ] {
        assert!(v.get(k).is_some(), "falta a chave {k}");
    }
    for k in [
        "veredito",
        "criticas",
        "conferir_a_mao",
        "resumo",
        "cobertura",
        "validadores",
    ] {
        assert!(v.get(k).is_none(), "chave antiga {k} ainda presente");
    }
    assert!(
        ["safe", "safe_with_remarks", "not_verified", "unsafe"]
            .contains(&v["verdict"].as_str().unwrap())
    );
    assert!(["yes", "no", "not_verified"].contains(&v["summary"]["can_publish"].as_str().unwrap()));
    assert!(!v["manual_review"].as_array().unwrap().is_empty(), "{v}");
    let validadores = v["validators"].as_array().unwrap();
    assert!(
        validadores
            .iter()
            .any(|x| !x["coverage"]["excluded"].as_array().unwrap().is_empty()),
        "{v}"
    );
    let f = &v["findings"][0];
    for k in [
        "id",
        "rule",
        "level",
        "category",
        "type",
        "title",
        "why",
        "how_to_fix",
        "how_to_verify",
        "evidence",
        "tool",
        "group",
    ] {
        assert!(f.get(k).is_some(), "finding sem {k}");
    }
}

// ---- Itens dinâmicos com chave e argumentos (Plano 3b, Tarefa 5) ----

/// Relatório com um item de cada tipo dinâmico, montado à mão.
fn com_itens_dinamicos() -> Relatorio {
    let nv = NaoVerificado {
        validador: "hygiene".to_string(),
        o_que: Texto::literal("a.bin"),
        motivo: msg::hygiene_file_not_read_binary(),
        como_resolver: msg::hygiene_make_file_readable(),
    };
    let mut hy = res("hygiene", EstadoValidador::Ok, vec![]);
    hy.nao_verificados.push(nv);
    let mut ls = res("loose-suppressions", EstadoValidador::Ok, vec![]);
    ls.cobertura.fora.push(ItemFora {
        o_que: Texto::Msg(msg::loose_suppressions_binary_files(3)),
        motivo: msg::loose_suppressions_binary_not_read(),
    });
    let ai = res(
        "ai-traces",
        EstadoValidador::NaoVerificado(NaoVerificado {
            validador: "ai-traces".to_string(),
            o_que: Texto::Msg(msg::validator_whole()),
            motivo: msg::validator_not_available(),
            como_resolver: msg::validator_update_when_released(),
        }),
        vec![],
    );
    let sast = res(
        "sast",
        EstadoValidador::Pulado(msg::validator_disabled()),
        vec![],
    );
    let mut rs = todos_ok();
    rs.retain(|x| !["hygiene", "loose-suppressions", "ai-traces", "sast"].contains(&x.id.as_str()));
    rs.extend([hy, ls, ai, sast]);
    let mut r = montar(
        rs,
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    r.conferir_a_mao = vec![ConferirAMao {
        validador: "secure-defaults".to_string(),
        o_que: Texto::Msg(msg::secure_defaults_external_value("ssl_ecdh_curve")),
        motivo: msg::secure_defaults_value_resolved_at_runtime(),
        arquivo: Some("nginx.conf".to_string()),
        linha: Some(4),
    }];
    r
}

#[test]
fn json_itens_dinamicos_tem_code() {
    let r = com_itens_dinamicos();
    let v = json_de(&r);

    let nv = v["not_verified"].as_array().unwrap();
    let parcial = nv.iter().find(|n| n["validator"] == "hygiene").unwrap();
    assert_eq!(parcial["code"], "hygiene.file_not_read.binary");
    assert_eq!(parcial["what"], "a.bin");
    assert_eq!(parcial["reason"], "file not read: binary");
    assert_eq!(
        parcial
            .as_object()
            .unwrap()
            .keys()
            .next()
            .map(String::as_str),
        Some("code"),
        "code vem primeiro: {parcial}"
    );
    let inteiro = nv.iter().find(|n| n["validator"] == "ai-traces").unwrap();
    assert_eq!(inteiro["code"], "validator.not_available");
    assert_eq!(inteiro["what"], "whole validator");

    let mao = &v["manual_review"][0];
    assert_eq!(mao["code"], "secure-defaults.value_resolved_at_runtime");
    assert_eq!(
        mao["what"],
        "value of `ssl_ecdh_curve` coming from outside the repository"
    );
    assert_eq!(mao["file"], "nginx.conf");
    assert_eq!(
        mao.as_object().unwrap().keys().next().map(String::as_str),
        Some("code")
    );

    let fora = &v["coverage"]["excluded"][0];
    assert_eq!(fora["code"], "coverage.too_large");
    assert_eq!(fora["what"], "big.bin");
    assert_eq!(fora["reason"], "above the size limit");

    let validadores = v["validators"].as_array().unwrap();
    let achar = |id: &str| validadores.iter().find(|x| x["id"] == id).unwrap();
    let vfora = &achar("loose-suppressions")["coverage"]["excluded"][0];
    assert_eq!(vfora["code"], "loose-suppressions.binary_not_read");
    assert_eq!(vfora["what"], "3 binary files");
    assert_eq!(achar("sast")["reason_code"], "validator.disabled");
    assert_eq!(achar("sast")["reason"], "disabled in the configuration");
    assert_eq!(achar("ai-traces")["reason_code"], "validator.not_available");
    assert!(achar("secrets")["reason_code"].is_null());
    let chaves: Vec<&str> = achar("sast")
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let i = chaves.iter().position(|k| *k == "reason").unwrap();
    assert_eq!(chaves[i + 1], "reason_code", "{chaves:?}");

    // O code não depende do idioma; o texto, sim.
    let mut pt = r.clone();
    pt.idioma = Idioma::PtBr;
    let vp = json_de(&pt);
    let parcial = vp["not_verified"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["validator"] == "hygiene")
        .unwrap()
        .clone();
    assert_eq!(parcial["code"], "hygiene.file_not_read.binary");
    assert_eq!(parcial["reason"], "arquivo não lido: binário");
    assert_eq!(
        vp["coverage"]["excluded"][0]["reason"],
        "acima do limite de tamanho"
    );
}

#[test]
fn remarks_tem_code_e_texto() {
    let mut r = limpo(Perfil::Padrao);
    r.visibilidade_informada = false;
    r.observacoes
        .push(msg::scan_profile_downgraded("standard", "poc"));
    let v = json_de(&r);
    assert_eq!(
        v["remarks"],
        serde_json::json!([
            {
                "code": "report.visibility_assumed_private",
                "text": "visibility not provided: assumed private"
            },
            {
                "code": "scan.profile_downgraded",
                "text": "profile downgraded from standard to poc"
            },
        ])
    );
    // A observação da visibilidade não se repete se já estiver na lista (compara a chave).
    let mut r2 = r.clone();
    r2.observacoes
        .insert(0, msg::report_visibility_assumed_private());
    assert_eq!(json_de(&r2)["remarks"].as_array().unwrap().len(), 2);
    // Ressalva e nota do GitHub não ganham code.
    assert!(v["summary"]["caveat"].is_string());
    assert_eq!(v["github"]["note"], "GitHub not validated: not provided");
    let mut pt = r.clone();
    pt.idioma = Idioma::PtBr;
    let t = renderizar(&pt, Formato::Texto);
    assert!(
        t.contains("visibilidade não informada: assumida privada"),
        "{t}"
    );
    assert!(t.contains("perfil rebaixado de standard para poc"), "{t}");
}

#[test]
fn evidencia_msg_tem_evidence_code() {
    let crits = vec![
        critica(
            "hygiene.missing-readme",
            Evidencia::msg(msg::hygiene_no_readme()),
            "README.md",
            1,
        ),
        critica(
            "hygiene.hardcoded-path-in-build",
            Evidencia::mascarada("path"),
            "build.gradle",
            2,
        ),
        critica(
            "hygiene.agent-folder-not-ignored",
            Evidencia::texto("CLAUDE.md"),
            "CLAUDE.md",
            3,
        ),
    ];
    let mut rs = todos_ok();
    rs.retain(|x| x.id != "hygiene");
    rs.push(res("hygiene", EstadoValidador::ComCriticas, crits));
    let mut r = montar(
        rs,
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    let v = json_de(&r);
    let achar = |v: &serde_json::Value, arq: &str| {
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["file"] == arq)
            .unwrap()
            .clone()
    };
    let readme = achar(&v, "README.md");
    assert_eq!(readme["evidence"], "no README at the root");
    assert_eq!(readme["evidence_code"], "hygiene.no_readme");
    let chaves: Vec<String> = readme.as_object().unwrap().keys().cloned().collect();
    let i = chaves.iter().position(|k| k == "evidence").unwrap();
    assert_eq!(chaves[i + 1], "evidence_code", "{chaves:?}");
    assert!(achar(&v, "build.gradle")["evidence_code"].is_null());
    assert_eq!(achar(&v, "build.gradle")["evidence"], "[REDACTED:path]");
    assert!(achar(&v, "CLAUDE.md")["evidence_code"].is_null());

    r.idioma = Idioma::PtBr;
    let vp = json_de(&r);
    assert_eq!(achar(&vp, "README.md")["evidence"], "nenhum README na raiz");
    assert_eq!(
        achar(&vp, "README.md")["evidence_code"],
        "hygiene.no_readme"
    );
    assert_eq!(achar(&vp, "README.md")["id"], readme["id"]);
    assert!(renderizar(&r, Formato::Texto).contains("nenhum README na raiz"));
    assert!(renderizar(&r, Formato::Markdown).contains("nenhum README na raiz"));
}

#[test]
fn argumento_com_controle_e_neutralizado() {
    let arquivo = "a\u{1b}[31m`b`.txt";
    let nv = NaoVerificado {
        validador: "forbidden-files".to_string(),
        o_que: Texto::literal(arquivo),
        motivo: msg::forbidden_files_server_key_in_history(arquivo),
        // Texto do catálogo com crase de propósito: não pode ser neutralizado.
        como_resolver: msg::secrets_gitleaks_missing("8.0.0"),
    };
    let mut ff = res("forbidden-files", EstadoValidador::Ok, vec![]);
    ff.nao_verificados.push(nv);
    let mut rs = todos_ok();
    rs.retain(|x| x.id != "forbidden-files");
    rs.push(ff);
    let base = montar(
        rs,
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    for idioma in [Idioma::En, Idioma::PtBr] {
        let mut r = base.clone();
        r.idioma = idioma;
        let t = renderizar(&r, Formato::Texto);
        assert!(!t.contains('\u{1b}'), "{idioma:?}: ESC no texto\n{t}");
        assert!(t.contains("a\u{FFFD}[31m`b`.txt"), "{idioma:?}\n{t}");
        let md = renderizar(&r, Formato::Markdown);
        assert!(!md.contains('\u{1b}'), "{idioma:?}: ESC no Markdown");
        assert!(!md.contains("`b`"), "{idioma:?}: crase do argumento\n{md}");
        assert!(md.contains("a\u{FFFD}[31m'b'.txt"), "{idioma:?}\n{md}");
        assert!(
            md.contains("`repoguard doctor --install`"),
            "{idioma:?}: crase do catálogo sumiu\n{md}"
        );
        // O JSON guarda o dado como está (o serde escapa).
        let v = json_de(&r);
        let n = &v["not_verified"][0];
        assert_eq!(n["what"], arquivo);
        assert_eq!(n["code"], "forbidden-files.server_key_in_history");
    }
}

#[test]
fn caminho_absoluto_em_argumento_some() {
    let d = tempfile::tempdir().unwrap();
    let raiz = d.path().join("repo-alvo");
    std::fs::create_dir(&raiz).unwrap();
    let raiz_s = raiz.display().to_string();
    let mut r = limpo(Perfil::Padrao);
    r.cobertura.raiz = "repo-alvo".to_string();
    r.cobertura.raiz_absoluta = raiz.clone();
    let nv = NaoVerificado {
        validador: "secrets".to_string(),
        o_que: Texto::Msg(msg::scope_history()),
        motivo: msg::history_err_read_commit(format!(
            "falha ao abrir {raiz_s}/.git/objects: negado"
        )),
        como_resolver: msg::history_fix_cause(),
    };
    r.avaliacao.nao_verificados.push(nv);
    for idioma in [Idioma::En, Idioma::PtBr] {
        r.idioma = idioma;
        for f in [Formato::Texto, Formato::Json, Formato::Markdown] {
            let s = renderizar(&r, f);
            for proibido in [raiz_s.clone(), raiz_s.replace('\\', "/")] {
                assert!(!s.contains(&proibido), "{f:?}: {proibido}\n{s}");
                assert!(!s.contains(&proibido.replace('\\', "\\\\")), "{f:?}");
            }
            assert!(s.contains("repo-alvo/.git/objects"), "{f:?}\n{s}");
        }
    }
}

// ---- Rótulos, títulos e textos de regra no idioma do relatório (Plano 3b, Tarefa 6) ----

/// Relatório com crítica ativa, crítica aceita por waiver, item não verificado, item fora da
/// varredura, caminho ignorado, observação e ferramenta ausente. Só caminhos e textos sem acento.
fn exemplo_completo(idioma: Idioma) -> Relatorio {
    let mut r = com_itens_dinamicos();
    let ativa = critica(
        "personal-data.tax-id",
        Evidencia::mascarada("cpf"),
        "docs/b.md",
        5,
    );
    let aceita = critica(
        "personal-data.tax-id",
        Evidencia::mascarada("cpf"),
        "docs/a.md",
        3,
    );
    r.resultados.retain(|x| x.id != "personal-data");
    r.resultados.push(res(
        "personal-data",
        EstadoValidador::ComCriticas,
        vec![ativa, aceita],
    ));
    r.config.waivers.push(Waiver {
        id: "personal-data.tax-id".to_string(),
        alcance: AlcanceWaiver::Arquivo {
            arquivo: "docs/a.md".to_string(),
            linha: Some(3),
            hash_linha: None,
        },
        motivo: Some("fixture".to_string()),
        autor: Some("fulano".to_string()),
        expira_em: Some(NaiveDate::from_ymd_opt(2027, 1, 10).unwrap()),
        pacote: None,
        vulnerabilidade: None,
        host: None,
        achado: None,
        aprovado_em: None,
    });
    r.config.waivers.push(waiver_validador("secrets"));
    r.config.agentes_permitidos.push(AgentePermitido {
        caminho: "AGENTS.md".to_string(),
        motivo: "guia".to_string(),
    });
    r.ignorados = vec![ignorado()];
    r.observacoes
        .push(msg::scan_profile_downgraded("standard", "poc"));
    r.ferramentas_ausentes = vec![repoguard::ferramentas::checagem::FerramentaAusente {
        ferramenta: "gitleaks".to_string(),
        versao: "8.0.0".to_string(),
        conectores: vec!["secrets".to_string()],
    }];
    let mut sg = res("secrets", EstadoValidador::Ok, vec![]);
    sg.nao_verificados
        .push(nv_texto("secrets", "notes ilegiveis"));
    r.resultados.retain(|x| x.id != "secrets");
    r.resultados.push(sg);
    r.avaliacao = avaliar(
        &r.resultados,
        r.perfil,
        r.visibilidade,
        &r.config,
        None,
        hoje(),
    );
    r.idioma = idioma;
    r
}

#[test]
fn relatorio_en_sem_portugues() {
    let r = exemplo_completo(Idioma::En);
    for f in [Formato::Texto, Formato::Markdown] {
        let s = renderizar(&r, f);
        assert!(s.contains("Security:"), "{f:?}: {s}");
        for c in "ãõçáéíóúâêôà".chars() {
            assert!(!s.contains(c), "{f:?}: tem {c:?}:\n{s}");
        }
        assert!(!s.contains(" não "), "{f:?}:\n{s}");
    }
}

#[test]
fn relatorio_pt_br_em_portugues() {
    let r = exemplo_completo(Idioma::PtBr);
    let titulo_pt = repoguard::catalogo::textos(Idioma::PtBr, "personal-data.tax-id").titulo;
    let titulo_en = repoguard::catalogo::textos(Idioma::En, "personal-data.tax-id").titulo;
    assert_ne!(titulo_pt, titulo_en);
    let texto = renderizar(&r, Formato::Texto);
    assert!(texto.contains("Segurança:"), "{texto}");
    assert!(texto.contains(&titulo_pt), "{texto}");
    assert!(texto.contains("== Críticas — Publicação (2) =="), "{texto}");
    assert!(texto.contains("3 caminhos ignorados"), "{texto}");
    assert!(texto.contains("Ferramentas ausentes:"), "{texto}");
    let md = renderizar(&r, Formato::Markdown);
    assert!(md.contains("- **Segurança:**"), "{md}");
    assert!(md.contains("| Nível | Tipo | Regra | Local | Evidência | Como corrigir |"));
    assert!(md.contains("- Raiz: `repo`"), "{md}");
    // O contrato não muda com o idioma.
    assert!(md.contains("can_publish = no"), "{md}");
    let v = json_de(&r);
    assert_eq!(
        v["verdict"],
        json_de(&exemplo_completo(Idioma::En))["verdict"]
    );
    assert_eq!(v["findings"][0]["title"], titulo_pt);
    assert_eq!(
        v["findings"][0]["level"],
        json_de(&exemplo_completo(Idioma::En))["findings"][0]["level"]
    );
}

#[test]
fn plural_de_contagens_no_texto() {
    let mut r = exemplo_completo(Idioma::En);
    r.ignorados[0].caminhos = vec!["fixtures/a".to_string()];
    let s = renderizar(&r, Formato::Texto);
    assert!(s.contains("1 path ignored"), "{s}");
    r.idioma = Idioma::PtBr;
    let s = renderizar(&r, Formato::Texto);
    assert!(s.contains("1 caminho ignorado"), "{s}");
    assert!(!s.contains("1 caminhos"), "{s}");
}

#[test]
fn waiver_de_dependencia_mostra_pacote_e_vulnerabilidade_nas_tres_saidas() {
    let mut cfg = ConfigProjeto::default();
    cfg.waivers.push(Waiver {
        id: "dependencies.cve".to_string(),
        alcance: AlcanceWaiver::Arquivo {
            arquivo: "package-lock.json".to_string(),
            linha: None,
            hash_linha: None,
        },
        motivo: Some("sem uso do trecho afetado".to_string()),
        autor: Some("fulano".to_string()),
        expira_em: Some(NaiveDate::from_ymd_opt(2027, 1, 10).unwrap()),
        pacote: Some("lodash".to_string()),
        vulnerabilidade: Some("CVE-2020-8203".to_string()),
        host: None,
        achado: None,
        aprovado_em: None,
    });
    let r = montar(
        todos_ok(),
        Perfil::Padrao,
        Visibilidade::Privada,
        cfg,
        vec![],
    );
    for f in [Formato::Texto, Formato::Markdown] {
        let s = renderizar(&r, f);
        let linha = s
            .lines()
            .find(|l| l.contains("dependencies.cve"))
            .unwrap_or_else(|| panic!("{f:?}: {s}"));
        assert!(linha.contains("lodash"), "{f:?}: {linha}");
        assert!(linha.contains("CVE-2020-8203"), "{f:?}: {linha}");
    }
    let v = json_de(&r);
    let w = &v["active_waivers"][0];
    assert_eq!(w["package"], "lodash");
    assert_eq!(w["vulnerability"], "CVE-2020-8203");
}

#[test]
fn waiver_sem_pacote_traz_package_e_vulnerability_nulos_no_json() {
    let mut cfg = ConfigProjeto::default();
    cfg.waivers.push(waiver_validador("dependencies"));
    let r = montar(
        todos_ok(),
        Perfil::Padrao,
        Visibilidade::Privada,
        cfg,
        vec![],
    );
    let w = &json_de(&r)["active_waivers"][0];
    assert!(w.as_object().unwrap().contains_key("package"));
    assert!(w["package"].is_null());
    assert!(w["vulnerability"].is_null());
}

#[test]
fn pacote_e_vulnerabilidade_do_waiver_passam_pela_neutralizacao() {
    let mut cfg = ConfigProjeto::default();
    cfg.waivers.push(Waiver {
        pacote: Some("lod\u{1b}[31mash\nlinha2".to_string()),
        vulnerabilidade: Some("CVE-1\r\n`x`".to_string()),
        host: None,
        ..waiver_validador("dependencies.cve")
    });
    let r = montar(
        todos_ok(),
        Perfil::Padrao,
        Visibilidade::Privada,
        cfg,
        vec![],
    );
    for f in [Formato::Texto, Formato::Markdown] {
        let s = renderizar(&r, f);
        assert!(!s.contains('\u{1b}'), "{f:?}: ESC cru: {s:?}");
        assert!(!s.contains("lod\u{1b}"), "{f:?}");
    }
    let md = renderizar(&r, Formato::Markdown);
    assert!(
        !md.contains("`x`"),
        "crase do valor fecharia o trecho: {md}"
    );
}

#[test]
fn nao_verificado_de_arquivos_ignorados_aparece_nas_tres_saidas() {
    let nv = NaoVerificado {
        validador: "scope".to_string(),
        o_que: Texto::Msg(msg::scope_ignored_glob(3, "fixtures/**")),
        motivo: msg::scope_ignored_hides_files(),
        como_resolver: msg::scope_fix_ignored(),
    };
    let mut r = limpo(Perfil::Padrao);
    r.avaliacao.nao_verificados.push(nv);
    for f in [Formato::Texto, Formato::Markdown] {
        let s = renderizar(&r, f);
        assert!(s.contains("fixtures/**"), "{f:?}: {s}");
        assert!(s.contains("hidden"), "{f:?}: {s}");
    }
    let v = json_de(&r);
    let item = v["not_verified"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["validator"] == "scope")
        .expect("item scope");
    assert_eq!(item["code"], "scope.ignored_hides_files");
}

/// Um SQL em teste (não bloqueia) e o mesmo em código do app (bloqueia).
fn com_sql(arquivo: &str) -> Relatorio {
    let mut c = critica(
        "patterns.code.sql-injection",
        Evidencia::texto("query"),
        arquivo,
        3,
    );
    c.nivel_origem = Some(Nivel::Alto);
    let mut r = todos_ok();
    r.retain(|x| x.id != "patterns");
    r.push(res("patterns", EstadoValidador::ComCriticas, vec![c]));
    montar(
        r,
        Perfil::Producao,
        Visibilidade::Privada,
        ConfigProjeto::default(),
        vec![],
    )
}

#[test]
fn achado_que_nao_bloqueia_e_dito_no_resumo_e_no_json() {
    let teste = com_sql("tests/a.js");
    for f in [Formato::Texto, Formato::Markdown] {
        let s = renderizar(&teste, f);
        assert!(s.contains("does not block"), "{f:?}: {s}");
        assert!(s.contains("test or fixture code"), "{f:?}: {s}");
    }
    assert!(repoguard::relatorio::resumo(&teste).contains("does not block"));
    let v = json_de(&teste);
    assert_eq!(v["schema_version"], 3);
    let a = &v["findings"][0];
    assert_eq!(a["type"], "error");
    assert_eq!(a["level"], "high");
    assert_eq!(a["context"], "test");
    assert_eq!(a["confidence"], "medium");
    assert_eq!(a["reason_code"], "test_context");
    assert_eq!(a["occurrences"], 1);
    assert_eq!(a["blocking"], false);
    assert_eq!(a["needs_review"], false);

    let app = com_sql("src/a.js");
    for f in [Formato::Texto, Formato::Markdown] {
        let s = renderizar(&app, f);
        assert!(!s.contains("does not block"), "{f:?}: {s}");
    }
    let a = &json_de(&app)["findings"][0];
    assert_eq!(a["context"], "production");
    assert_eq!(a["reason_code"], serde_json::Value::Null);
    assert_eq!(a["blocking"], true);
}

#[test]
fn ocorrencias_aparecem_no_texto_e_no_markdown_quando_mais_de_uma() {
    let com = |n| {
        let mut c = critica(
            "personal-data.user-path",
            Evidencia::mascarada("user-path"),
            "docs/a.md",
            3,
        );
        c.ajuste.ocorrencias = n;
        let mut r = todos_ok();
        r.retain(|x| x.id != "personal-data");
        r.push(res("personal-data", EstadoValidador::ComCriticas, vec![c]));
        montar(
            r,
            Perfil::Padrao,
            Visibilidade::Privada,
            ConfigProjeto::default(),
            vec![],
        )
    };
    for f in [Formato::Texto, Formato::Markdown] {
        let s = renderizar(&com(250), f);
        assert!(s.contains("occurrences: 250"), "{f:?}: {s}");
        let s = renderizar(&com(1), f);
        assert!(!s.contains("occurrences:"), "{f:?}: {s}");
    }
    assert_eq!(json_de(&com(250))["findings"][0]["occurrences"], 250);
}

// ---- Resultado único: `outcome` e `exit_code` ----

use repoguard::modelo::{MotivoAjuste, Nivel as NivelDoAchado};
use repoguard::politica::LimiteFalha;

/// Um validador universal não verificado.
fn sem_verificar(mut base: Vec<ResultadoValidador>, id: &str) -> Vec<ResultadoValidador> {
    base.retain(|r| r.id != id);
    base.push(res(
        id,
        EstadoValidador::NaoVerificado(nv_texto(id, "tudo")),
        vec![],
    ));
    base
}

fn com_achado(
    mut base: Vec<ResultadoValidador>,
    dono: &str,
    c: Critica,
) -> Vec<ResultadoValidador> {
    base.retain(|r| r.id != dono);
    base.push(res(dono, EstadoValidador::ComCriticas, vec![c]));
    base
}

/// Segredo no código: erro que reprova.
fn reprova() -> Vec<ResultadoValidador> {
    let c = critica("secrets.secret-in-code", Evidencia::texto("x"), "a.py", 1);
    com_achado(todos_ok(), "secrets", c)
}

/// Segredo só no histórico, em nível baixo: não reprova, mas pede uma pessoa.
fn pede_revisao() -> Vec<ResultadoValidador> {
    let mut c = critica("secrets.secret-in-code", Evidencia::texto("x"), "a.py", 1);
    c.ajuste.nivel = Some(NivelDoAchado::Baixo);
    c.ajuste.motivo = Some(MotivoAjuste::HistoricoArquivoRemovido);
    com_achado(todos_ok(), "secrets", c)
}

/// Lacuna obrigatória que, em repositório privado, não entra no resumo de segurança.
fn com_lacuna_de_publicacao(base: Vec<ResultadoValidador>) -> Vec<ResultadoValidador> {
    sem_verificar(base, "personal-data")
}

fn privado_com(resultados: Vec<ResultadoValidador>, fail_on: Option<LimiteFalha>) -> Relatorio {
    let mut r = montar(
        resultados,
        Perfil::Padrao,
        Visibilidade::Privada,
        ConfigProjeto::default(),
        vec![],
    );
    r.avaliacao = avaliar(
        &r.resultados,
        r.perfil,
        r.visibilidade,
        &r.config,
        fail_on,
        hoje(),
    );
    r
}

#[test]
fn json_outcome_por_cobertura() {
    // `not_verified` não tem linha `complete`: o que deixa um resumo sem verificar é sempre lacuna
    // obrigatória. `error` não tem cobertura (não há relatório): ver `tests/json_resultado.rs`.
    let casos = [
        ("pass", "complete", todos_ok()),
        ("pass", "partial", com_lacuna_de_publicacao(todos_ok())),
        ("fail", "complete", reprova()),
        ("fail", "partial", com_lacuna_de_publicacao(reprova())),
        (
            "not_verified",
            "partial",
            sem_verificar(todos_ok(), "secrets"),
        ),
        ("review_required", "complete", pede_revisao()),
        (
            "review_required",
            "partial",
            com_lacuna_de_publicacao(pede_revisao()),
        ),
    ];
    for (outcome, cobertura, resultados) in casos {
        let v = json_de(&privado_com(resultados, None));
        assert_eq!(v["outcome"], outcome, "{outcome}/{cobertura}: {v}");
        assert_eq!(
            v["coverage_status"], cobertura,
            "{outcome}/{cobertura}: {v}"
        );
    }
}

#[test]
fn json_fail_on_muda_exit_code_e_nao_outcome() {
    let never = Some(LimiteFalha::Nunca);
    let critical = Some(LimiteFalha::Nivel(NivelDoAchado::Critico));
    for (outcome, resultados, codigos) in [
        ("pass", todos_ok(), [0, 0, 0]),
        ("fail", reprova(), [1, 0, 1]),
        (
            "not_verified",
            sem_verificar(todos_ok(), "secrets"),
            [2, 0, 2],
        ),
        ("review_required", pede_revisao(), [0, 0, 0]),
    ] {
        for (limite, codigo) in [None, never, critical].into_iter().zip(codigos) {
            let r = privado_com(resultados.clone(), limite);
            let v = json_de(&r);
            assert_eq!(v["outcome"], outcome, "{limite:?}: {v}");
            assert_eq!(v["exit_code"], r.avaliacao.codigo_saida, "{limite:?}");
            if outcome != "fail" || limite != critical {
                assert_eq!(v["exit_code"], codigo, "{outcome} {limite:?}: {v}");
            }
        }
    }
}

#[test]
fn json_outcome_tem_precedencia() {
    let tudo = sem_verificar(
        com_achado(
            pede_revisao(),
            "forbidden-files",
            critica(
                "forbidden-files.agent-trace",
                Evidencia::texto("x"),
                "AGENTS.md",
                1,
            ),
        ),
        "ai-traces",
    );
    let sem_revisao = sem_verificar(tudo.clone(), "secrets");
    // Em público o rastro de agente impede publicar: `fail` vence o não verificado.
    let r = montar(
        tudo,
        Perfil::Padrao,
        Visibilidade::Publica,
        ConfigProjeto::default(),
        vec![],
    );
    assert_eq!(json_de(&r)["outcome"], "fail");
    // Não verificado vence a revisão.
    let revisar_e_sem_verificar = sem_verificar(pede_revisao(), "dependencies");
    let r = privado_com(revisar_e_sem_verificar, None);
    let v = json_de(&r);
    assert_eq!(v["outcome"], "not_verified", "{v}");
    assert_eq!(json_de(&privado_com(sem_revisao, None))["outcome"], "fail");
}

#[test]
fn json_conferir_de_seguranca_pede_revisao() {
    let mut r = todos_ok();
    r.iter_mut()
        .find(|x| x.id == "secrets")
        .unwrap()
        .conferir_a_mao
        .push(ConferirAMao {
            validador: "secrets".to_string(),
            ..mao("chave no console")
        });
    let v = json_de(&privado_com(r, None));
    assert_eq!(v["outcome"], "review_required", "{v}");
}

/// Os campos da 1.1.2 continuam, com o mesmo tipo.
#[test]
fn json_mantem_os_campos_da_1_1_2() {
    let v = json_de(&com_cpf());
    let topo = [
        ("schema_version", "number"),
        ("language", "string"),
        ("repoguard_version", "string"),
        ("verdict", "string"),
        ("profile", "string"),
        ("visibility", "string"),
        ("stacks", "array"),
        ("partial_evaluation", "array"),
        ("summary", "object"),
        ("remarks", "array"),
        ("missing_tools", "array"),
        ("coverage", "object"),
        ("validators", "array"),
        ("findings", "array"),
        ("active_waivers", "array"),
        ("allowed_agents", "array"),
        ("disabled", "array"),
        ("ignored", "array"),
        ("github", "object"),
        ("not_verified", "array"),
        ("manual_review", "array"),
    ];
    let achado = [
        ("id", "string"),
        ("rule", "string"),
        ("category", "string"),
        ("level", "string"),
        ("type", "string"),
        ("would_be_type", "null"),
        ("file", "string"),
        ("line", "number"),
        ("commit", "null"),
        ("group", "string"),
        ("evidence", "string"),
        ("evidence_code", "null"),
        ("title", "string"),
        ("why", "string"),
        ("how_to_fix", "string"),
        ("how_to_verify", "string"),
        ("tool", "string"),
        ("waiver", "null"),
    ];
    let tipo = |x: &serde_json::Value| match x {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    };
    for (objeto, campos) in [(&v, &topo[..]), (&v["findings"][0], &achado[..])] {
        for (campo, esperado) in campos {
            let x = objeto.get(campo).unwrap_or_else(|| panic!("falta {campo}"));
            assert_eq!(tipo(x), *esperado, "{campo}");
        }
    }
}
