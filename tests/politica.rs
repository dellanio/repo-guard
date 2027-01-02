use chrono::{Days, NaiveDate};
use repoguard::config::{AgentePermitido, AlcanceWaiver, ConfigProjeto, Waiver};
use repoguard::contexto::ContextoArquivo;
use repoguard::escopo::Ignorado;
use repoguard::i18n::msg;
use repoguard::modelo::{
    Categoria, Cobertura, Confianca, Critica, Evidencia, Grupo, Local, MotivoAjuste, NaoVerificado,
    Nivel, Perfil, Texto, Visibilidade,
};
use repoguard::politica::*;
use repoguard::validador::{EstadoValidador, ResultadoValidador, VALIDADORES_ESPERADOS};

fn hoje() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 10).unwrap()
}

fn res(id: &str, estado: EstadoValidador, criticas: Vec<Critica>) -> ResultadoValidador {
    ResultadoValidador {
        id: id.to_string(),
        ferramenta: "repo-guard".to_string(),
        versao: None,
        estado,
        duracao_ms: 0,
        cobertura: Cobertura::default(),
        nao_verificados: vec![],
        criticas,
        conferir_a_mao: vec![],
    }
}

fn nv(id: &str) -> NaoVerificado {
    NaoVerificado {
        validador: id.to_string(),
        o_que: Texto::Msg(msg::validator_whole()),
        motivo: msg::history_err_read_commit("teste"),
        como_resolver: msg::validator_fix_cause(),
    }
}

fn critica(regra: &str, origem: Option<Nivel>, grupo: Grupo, arquivo: Option<&str>) -> Critica {
    Critica {
        regra: regra.to_string(),
        nivel_origem: origem,
        local: Local {
            grupo,
            arquivo: arquivo.map(str::to_string),
            linha: None,
            commit: None,
        },
        evidencia: Evidencia::texto("x"),
        ferramenta: "repo-guard".to_string(),
        ajuste: Default::default(),
    }
}

fn crit(regra: &str) -> Critica {
    critica(regra, None, Grupo::Rastreado, Some("a.txt"))
}

/// Todos os validadores sem stack, em `Ok`.
fn todos_ok() -> Vec<ResultadoValidador> {
    VALIDADORES_ESPERADOS
        .iter()
        .filter(|e| e.stack.is_none())
        .map(|e| res(e.id, EstadoValidador::Ok, vec![]))
        .collect()
}

/// Troca o resultado de um validador (ou o acrescenta).
fn com(mut base: Vec<ResultadoValidador>, novo: ResultadoValidador) -> Vec<ResultadoValidador> {
    base.retain(|r| r.id != novo.id);
    base.push(novo);
    base
}

fn com_critica(dono: &str, c: Critica) -> Vec<ResultadoValidador> {
    com(todos_ok(), res(dono, EstadoValidador::ComCriticas, vec![c]))
}

fn sem_nv(id: &str) -> ResultadoValidador {
    res(id, EstadoValidador::NaoVerificado(nv(id)), vec![])
}

fn cfg() -> ConfigProjeto {
    ConfigProjeto::default()
}

fn aval(r: &[ResultadoValidador], p: Perfil, v: Visibilidade, c: &ConfigProjeto) -> Avaliacao {
    avaliar(r, p, v, c, None, hoje())
}

fn waiver_repo(id: &str, expira: Option<NaiveDate>) -> Waiver {
    Waiver {
        id: id.to_string(),
        alcance: AlcanceWaiver::Repositorio,
        motivo: Some("motivo".into()),
        autor: Some("autor".into()),
        expira_em: expira,
        pacote: None,
        vulnerabilidade: None,
        host: None,
        achado: None,
        aprovado_em: None,
    }
}

fn tipo_de(a: &Avaliacao, regra: &str) -> Option<Tipo> {
    a.criticas
        .iter()
        .find(|c| c.critica.regra == regra)
        .map(|c| match c.estado {
            EstadoCritica::Ativa(t) => t,
            EstadoCritica::Aceita { tipo_que_teria, .. } => tipo_que_teria,
            EstadoCritica::Permitida { tipo_que_teria } => tipo_que_teria,
        })
}

#[test]
fn limite_por_perfil() {
    let r = com_critica("forbidden-files", crit("forbidden-files.committed-env"));
    let regra = "forbidden-files.committed-env";
    let t = |p| tipo_de(&aval(&r, p, Visibilidade::Publica, &cfg()), regra);
    assert_eq!(t(Perfil::Poc), Some(Tipo::Aviso));
    assert_eq!(t(Perfil::Padrao), Some(Tipo::Erro));
    assert_eq!(t(Perfil::Producao), Some(Tipo::Erro));
}

#[test]
fn nivel_da_origem_e_info() {
    let c = critica(
        "patterns.code.x",
        Some(Nivel::Critico),
        Grupo::Rastreado,
        Some("a.rs"),
    );
    let r = com_critica("patterns", c);
    let a = aval(&r, Perfil::Poc, Visibilidade::Publica, &cfg());
    assert_eq!(a.criticas[0].nivel, Nivel::Critico);
    assert_eq!(a.criticas[0].estado, EstadoCritica::Ativa(Tipo::Erro));
    let c = critica(
        "patterns.code.x",
        Some(Nivel::Info),
        Grupo::Rastreado,
        Some("a.rs"),
    );
    let a = aval(
        &com_critica("patterns", c),
        Perfil::Producao,
        Visibilidade::Publica,
        &cfg(),
    );
    assert_eq!(a.criticas[0].estado, EstadoCritica::Ativa(Tipo::Info));
}

#[test]
fn publicacao_em_privado_e_aviso() {
    let r = com_critica("personal-data", crit("personal-data.tax-id"));
    let priv_ = aval(&r, Perfil::Producao, Visibilidade::Privada, &cfg());
    assert_eq!(tipo_de(&priv_, "personal-data.tax-id"), Some(Tipo::Aviso));
    let pub_ = aval(&r, Perfil::Producao, Visibilidade::Publica, &cfg());
    assert_eq!(tipo_de(&pub_, "personal-data.tax-id"), Some(Tipo::Erro));
}

#[test]
fn regra_pub_some_em_privado() {
    let r = com_critica("actions", crit("actions.self-hosted-runner"));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert!(a.criticas.is_empty());
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &cfg());
    assert_eq!(a.criticas.len(), 1);
}

#[test]
fn regra_pub_pesa_na_publicacao() {
    let r = com_critica(
        "actions",
        critica("github.pvr-disabled", None, Grupo::Github, None),
    );
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &cfg());
    assert_eq!(a.pode_publicar, Some(PodePublicar::Nao));
    assert_ne!(a.veredito, Veredito::Inseguro);
}

#[test]
fn critico_de_seguranca_impede_publicar() {
    let r = com_critica("secrets", crit("secrets.secret-in-code"));
    let a = aval(&r, Perfil::Poc, Visibilidade::Publica, &cfg());
    assert_eq!(a.pode_publicar, Some(PodePublicar::Nao));
    assert_eq!(a.veredito, Veredito::Inseguro);
}

#[test]
fn administrativo_alto_e_erro_em_padrao_e_aviso_em_poc() {
    let r = com_critica("ai-traces", crit("ai-traces.dialogue"));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert_eq!(a.codigo_saida, 1);
    assert_eq!(a.administrativo, EstadoAdministrativo::ComCriticas);
    assert_eq!((a.administrativo_erros, a.administrativo_avisos), (1, 0));
    let a = aval(&r, Perfil::Poc, Visibilidade::Privada, &cfg());
    assert_eq!(a.codigo_saida, 0);
    assert_eq!(a.administrativo, EstadoAdministrativo::Ok);
    assert_eq!((a.administrativo_erros, a.administrativo_avisos), (0, 1));
}

#[test]
fn waiver_valido_aceita_e_aparece() {
    let r = com_critica("secrets", crit("secrets.secret-in-code"));
    let mut c = cfg();
    c.waivers.push(waiver_repo(
        "secrets.secret-in-code",
        Some(hoje() + Days::new(30)),
    ));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &c);
    assert_eq!(a.waivers_ativos, vec![0]);
    assert_eq!(a.criticas.len(), 1);
    assert_eq!(
        a.criticas[0].estado,
        EstadoCritica::Aceita {
            waiver: 0,
            tipo_que_teria: Tipo::Erro
        }
    );
    assert_eq!(a.veredito, Veredito::ComRessalvas);
    assert_eq!(a.codigo_saida, 0);
    assert_eq!(a.pode_publicar, Some(PodePublicar::Sim));
}

#[test]
fn waiver_expirando_hoje_ou_em_90_dias_vale() {
    let r = com_critica("secrets", crit("secrets.secret-in-code"));
    for d in [hoje(), hoje() + Days::new(90)] {
        let mut c = cfg();
        c.waivers
            .push(waiver_repo("secrets.secret-in-code", Some(d)));
        let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
        assert_eq!(a.waivers_ativos, vec![0]);
        assert_eq!(a.criticas.len(), 1);
    }
}

#[test]
fn waiver_com_91_dias_e_invalido() {
    let r = com_critica("secrets", crit("secrets.secret-in-code"));
    let mut c = cfg();
    c.waivers.push(waiver_repo(
        "secrets.secret-in-code",
        Some(hoje() + Days::new(91)),
    ));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert!(a.waivers_ativos.is_empty());
    assert_eq!(tipo_de(&a, "secrets.secret-in-code"), Some(Tipo::Erro));
    let orig = a
        .criticas
        .iter()
        .find(|c| c.critica.regra == "secrets.secret-in-code")
        .unwrap();
    assert!(matches!(orig.estado, EstadoCritica::Ativa(_)));
    let inv: Vec<_> = a
        .criticas
        .iter()
        .filter(|c| c.critica.regra == "waivers.invalid")
        .collect();
    assert_eq!(inv.len(), 1);
    assert_eq!(
        inv[0].critica.local.arquivo.as_deref(),
        Some(".repoguard.yml")
    );
    assert_eq!(
        inv[0].critica.evidencia.em(repoguard::i18n::Idioma::En),
        "secrets.secret-in-code"
    );
    assert_eq!(inv[0].categoria, Categoria::Administrativa);
}

#[test]
fn waiver_sem_motivo_e_invalido() {
    let r = com_critica("secrets", crit("secrets.secret-in-code"));
    for mexer in 0..3 {
        let mut w = waiver_repo("secrets.secret-in-code", Some(hoje() + Days::new(10)));
        match mexer {
            0 => w.motivo = Some("   ".into()),
            1 => w.autor = None,
            _ => w.expira_em = None,
        }
        let mut c = cfg();
        c.waivers.push(w);
        let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
        assert!(a.waivers_ativos.is_empty());
        assert!(
            a.criticas
                .iter()
                .any(|c| c.critica.regra == "waivers.invalid")
        );
        assert!(
            a.criticas
                .iter()
                .any(|c| c.critica.regra == "secrets.secret-in-code"
                    && matches!(c.estado, EstadoCritica::Ativa(Tipo::Erro)))
        );
    }
}

#[test]
fn waiver_vencido_volta_a_critica() {
    let r = com_critica("secrets", crit("secrets.secret-in-code"));
    let mut c = cfg();
    c.waivers.push(waiver_repo(
        "secrets.secret-in-code",
        Some(hoje() - Days::new(1)),
    ));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert!(a.waivers_ativos.is_empty());
    assert!(
        a.criticas
            .iter()
            .any(|c| c.critica.regra == "secrets.secret-in-code"
                && matches!(c.estado, EstadoCritica::Ativa(Tipo::Erro)))
    );
    assert_eq!(
        a.criticas
            .iter()
            .filter(|c| c.critica.regra == "waivers.expired")
            .count(),
        1
    );
}

#[test]
fn waiver_github_casa_so_grupo_github() {
    let gh = critica("github.pvr-disabled", None, Grupo::Github, None);
    let arq = critica("github.pvr-disabled", None, Grupo::Rastreado, Some("x"));
    let r = com(
        todos_ok(),
        res("actions", EstadoValidador::ComCriticas, vec![gh, arq]),
    );
    let mut c = cfg();
    c.waivers.push(Waiver {
        alcance: AlcanceWaiver::Github,
        ..waiver_repo("github.pvr-disabled", Some(hoje() + Days::new(5)))
    });
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &c);
    assert!(matches!(
        a.criticas[0].estado,
        EstadoCritica::Aceita { waiver: 0, .. }
    ));
    assert!(matches!(a.criticas[1].estado, EstadoCritica::Ativa(_)));
}

#[test]
fn waiver_arquivo_e_pasta() {
    let c1 = critica(
        "ai-traces.dialogue",
        None,
        Grupo::Rastreado,
        Some("fixtures/a.md"),
    );
    let c2 = critica(
        "ai-traces.dialogue",
        None,
        Grupo::Rastreado,
        Some("fixturesx/b.md"),
    );
    let c3 = critica(
        "ai-traces.dialogue",
        None,
        Grupo::Rastreado,
        Some("src/c.md"),
    );
    let r = com(
        todos_ok(),
        res("ai-traces", EstadoValidador::ComCriticas, vec![c1, c2, c3]),
    );
    let mut c = cfg();
    c.waivers.push(Waiver {
        alcance: AlcanceWaiver::Pasta("fixtures".into()),
        ..waiver_repo("ai-traces.dialogue", Some(hoje() + Days::new(5)))
    });
    c.waivers.push(Waiver {
        alcance: AlcanceWaiver::Arquivo {
            arquivo: "src/c.md".into(),
            linha: Some(3),
            hash_linha: None,
        },
        ..waiver_repo("ai-traces.dialogue", Some(hoje() + Days::new(5)))
    });
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert!(matches!(
        a.criticas[0].estado,
        EstadoCritica::Aceita { waiver: 0, .. }
    ));
    assert!(matches!(a.criticas[1].estado, EstadoCritica::Ativa(_)));
    // linha do waiver é 3, a crítica não tem linha
    assert!(matches!(a.criticas[2].estado, EstadoCritica::Ativa(_)));
}

#[test]
fn waiver_aceita_nao_verificado() {
    let r = com(todos_ok(), sem_nv("secrets"));
    let mut c = cfg();
    c.waivers
        .push(waiver_repo("secrets", Some(hoje() + Days::new(5))));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert!(a.nao_verificados.is_empty());
    assert_eq!(a.nao_verificados_aceitos.len(), 1);
    assert_eq!(a.veredito, Veredito::ComRessalvas);
    assert_eq!(a.codigo_saida, 0);
}

#[test]
fn waiver_de_validador_aceita_parcial() {
    let mut ap = res("forbidden-files", EstadoValidador::Ok, vec![]);
    ap.nao_verificados.push(NaoVerificado {
        o_que: Texto::literal("histórico raso"),
        ..nv("forbidden-files")
    });
    let r = com(todos_ok(), ap);
    let mut c = cfg();
    c.waivers
        .push(waiver_repo("forbidden-files", Some(hoje() + Days::new(5))));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &c);
    assert!(a.nao_verificados.is_empty());
    assert_eq!(a.nao_verificados_aceitos.len(), 1);
    assert_eq!(
        a.nao_verificados_aceitos[0].o_que,
        Texto::literal("histórico raso")
    );
    assert_eq!(a.veredito, Veredito::ComRessalvas);
    assert_eq!(a.codigo_saida, 0);
}

#[test]
fn permitido_so_em_privado() {
    let c1 = critica(
        "forbidden-files.agent-trace",
        None,
        Grupo::Rastreado,
        Some("AGENTS.md"),
    );
    let r = com_critica("forbidden-files", c1);
    let mut c = cfg();
    c.agentes_permitidos.push(AgentePermitido {
        caminho: "AGENTS.md".into(),
        motivo: "faz parte".into(),
    });
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert_eq!(
        a.criticas[0].estado,
        EstadoCritica::Permitida {
            tipo_que_teria: Tipo::Erro
        }
    );
    assert_eq!(a.permitidos, vec![0]);
    assert_eq!(a.codigo_saida, 0);
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &c);
    assert_eq!(a.criticas[0].estado, EstadoCritica::Ativa(Tipo::Erro));
    assert_eq!(a.pode_publicar, Some(PodePublicar::Nao));
    assert!(a.permitidos.is_empty());
}

#[test]
fn nao_verificado_obrigatorio_em_padrao() {
    let r = com(todos_ok(), sem_nv("secrets"));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert_eq!(a.veredito, Veredito::NaoVerificado);
    assert_eq!(a.codigo_saida, 2);
}

#[test]
fn nao_obrigatorio_so_aparece() {
    // poc: só secrets e forbidden-files são obrigatórios
    let r = com(todos_ok(), sem_nv("sast"));
    let a = aval(&r, Perfil::Poc, Visibilidade::Privada, &cfg());
    assert_eq!(a.nao_verificados.len(), 1);
    assert_eq!(a.veredito, Veredito::Seguro);
    assert_eq!(a.codigo_saida, 0);
    // padrao: android-artifact não é obrigatório
    let r = com(todos_ok(), sem_nv("android-artifact"));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert_eq!(a.veredito, Veredito::Seguro);
    assert_eq!(a.codigo_saida, 0);
    let a = aval(&r, Perfil::Producao, Visibilidade::Privada, &cfg());
    assert_eq!(a.veredito, Veredito::NaoVerificado);
}

#[test]
fn um_vence_dois() {
    let r = com(
        com_critica("secrets", crit("secrets.secret-in-code")),
        sem_nv("sast"),
    );
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert_eq!(a.veredito, Veredito::Inseguro);
    assert_eq!(a.codigo_saida, 1);
}

#[test]
fn fail_on_nunca_zera_codigo_sem_mascarar() {
    let r = com(
        com_critica("forbidden-files", crit("forbidden-files.committed-env")),
        sem_nv("secrets"),
    );
    let base = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg());
    let nunca = avaliar(
        &r,
        Perfil::Padrao,
        Visibilidade::Privada,
        &cfg(),
        Some(LimiteFalha::Nunca),
        hoje(),
    );
    assert_eq!(nunca.codigo_saida, 0);
    assert_eq!(nunca.veredito, base.veredito);
    assert_eq!(base.veredito, Veredito::Inseguro);
    assert_eq!(nunca.criticas, base.criticas);

    let r = com(todos_ok(), sem_nv("secrets"));
    let nunca = avaliar(
        &r,
        Perfil::Padrao,
        Visibilidade::Privada,
        &cfg(),
        Some(LimiteFalha::Nunca),
        hoje(),
    );
    assert_eq!(nunca.veredito, Veredito::NaoVerificado);
    assert_eq!(nunca.codigo_saida, 0);
}

#[test]
fn fail_on_nivel_muda_so_o_codigo() {
    let r = com_critica("forbidden-files", crit("forbidden-files.committed-env"));
    let f = |p, n| {
        avaliar(
            &r,
            p,
            Visibilidade::Privada,
            &cfg(),
            Some(LimiteFalha::Nivel(n)),
            hoje(),
        )
    };
    // poc: Tipo = Aviso, código normal 0; com fail_on alto passa a 1
    let a = f(Perfil::Poc, Nivel::Alto);
    assert_eq!(a.criticas[0].estado, EstadoCritica::Ativa(Tipo::Aviso));
    assert_eq!(a.codigo_saida, 1);
    assert_eq!(a.veredito, Veredito::ComRessalvas);
    // fail_on critico em padrao: Tipo continua Erro, código cai para 0
    let a = f(Perfil::Padrao, Nivel::Critico);
    assert_eq!(a.criticas[0].estado, EstadoCritica::Ativa(Tipo::Erro));
    assert_eq!(a.veredito, Veredito::Inseguro);
    assert_eq!(a.codigo_saida, 0);
}

#[test]
fn pode_publicar_em_poc_usa_nivel() {
    let r = com_critica("personal-data", crit("personal-data.email"));
    let a = aval(&r, Perfil::Poc, Visibilidade::Publica, &cfg());
    assert_eq!(a.criticas[0].estado, EstadoCritica::Ativa(Tipo::Aviso));
    assert_eq!(a.pode_publicar, Some(PodePublicar::Nao));
}

#[test]
fn pode_publicar_e_none_em_privado() {
    let a = aval(&todos_ok(), Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert_eq!(a.pode_publicar, None);
    let a = aval(&todos_ok(), Perfil::Padrao, Visibilidade::Publica, &cfg());
    assert_eq!(a.pode_publicar, Some(PodePublicar::Sim));
    assert_eq!(a.codigo_saida, 0);
}

#[test]
fn denylist_ausente_nao_muda_veredito() {
    let r = com(todos_ok(), sem_nv("personal-data"));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &cfg());
    assert_eq!(a.veredito, Veredito::Seguro);
    assert_eq!(a.pode_publicar, Some(PodePublicar::NaoVerificado));
    assert_eq!(a.codigo_saida, 2);
}

#[test]
fn rastro_ia_nao_verificado_e_administrativo() {
    let r = com(todos_ok(), sem_nv("ai-traces"));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert_eq!(a.veredito, Veredito::Seguro);
    assert_eq!(a.administrativo, EstadoAdministrativo::NaoVerificado);
    assert_eq!(a.codigo_saida, 2);
}

#[test]
fn parcial_raso_pesa() {
    let mut ap = res("forbidden-files", EstadoValidador::ComCriticas, vec![]);
    ap.nao_verificados.push(NaoVerificado {
        o_que: Texto::literal("histórico raso"),
        ..nv("forbidden-files")
    });
    let r = com(todos_ok(), ap);
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &cfg());
    assert_eq!(a.veredito, Veredito::NaoVerificado);
    assert_eq!(a.pode_publicar, Some(PodePublicar::NaoVerificado));
    assert_eq!(a.codigo_saida, 2);
}

#[test]
fn id_estavel_e_deterministico() {
    let r = com_critica("secrets", crit("secrets.secret-in-code"));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg());
    let b = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert_eq!(a.criticas[0].id_estavel, b.criticas[0].id_estavel);
    assert_eq!(a.criticas[0].id_estavel.len(), 12);
    assert!(
        a.criticas[0]
            .id_estavel
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    );
    let outra = critica(
        "secrets.secret-in-code",
        None,
        Grupo::Rastreado,
        Some("b.txt"),
    );
    let r2 = com_critica("secrets", outra);
    let c = aval(&r2, Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert_ne!(a.criticas[0].id_estavel, c.criticas[0].id_estavel);
}

#[test]
fn waiver_de_validador_com_arquivo_ou_pasta_nao_aceita_nada() {
    let r = com(todos_ok(), sem_nv("secrets"));
    for alcance in [
        AlcanceWaiver::Arquivo {
            arquivo: "x.txt".into(),
            linha: None,
            hash_linha: None,
        },
        AlcanceWaiver::Pasta("src".into()),
    ] {
        let mut c = cfg();
        c.waivers.push(Waiver {
            alcance,
            ..waiver_repo("secrets", Some(hoje() + Days::new(5)))
        });
        let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
        assert_eq!(a.nao_verificados.len(), 1);
        assert!(a.nao_verificados_aceitos.is_empty());
        assert_eq!(a.veredito, Veredito::NaoVerificado);
        assert_eq!(a.codigo_saida, 2);
    }
}

#[test]
fn waiver_github_so_aceita_nao_verificado_do_github() {
    let r = com(todos_ok(), sem_nv("secrets"));
    let mut c = cfg();
    c.waivers.push(Waiver {
        alcance: AlcanceWaiver::Github,
        ..waiver_repo("secrets", Some(hoje() + Days::new(5)))
    });
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert_eq!(a.codigo_saida, 2);
}

#[test]
fn waiver_de_validador_invalido_ou_vencido_gera_critica() {
    let r = com(todos_ok(), sem_nv("secrets"));
    for (exp, regra) in [
        (Some(hoje() + Days::new(91)), "waivers.invalid"),
        (Some(hoje() - Days::new(1)), "waivers.expired"),
    ] {
        let mut c = cfg();
        c.waivers.push(waiver_repo("secrets", exp));
        let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
        assert!(a.nao_verificados_aceitos.is_empty());
        assert_eq!(a.veredito, Veredito::NaoVerificado);
        assert_eq!(
            a.criticas
                .iter()
                .filter(|c| c.critica.regra == regra)
                .count(),
            1
        );
    }
}

#[test]
fn waiver_arquivo_com_hash_sem_linha_nao_casa_nada() {
    let r = com_critica(
        "secrets",
        critica(
            "secrets.secret-in-code",
            None,
            Grupo::Rastreado,
            Some("a.txt"),
        ),
    );
    let mut c = cfg();
    c.waivers.push(Waiver {
        alcance: AlcanceWaiver::Arquivo {
            arquivo: "a.txt".into(),
            linha: None,
            hash_linha: Some("abcdef123456".into()),
        },
        ..waiver_repo("secrets.secret-in-code", Some(hoje() + Days::new(5)))
    });
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert!(matches!(
        a.criticas[0].estado,
        EstadoCritica::Ativa(Tipo::Erro)
    ));
}

#[test]
fn waiver_arquivo_com_linha_casa_na_linha_certa() {
    let mut c1 = critica(
        "secrets.secret-in-code",
        None,
        Grupo::Rastreado,
        Some("a.txt"),
    );
    c1.local.linha = Some(3);
    let mut c2 = c1.clone();
    c2.local.linha = Some(4);
    let r = com(
        todos_ok(),
        res("secrets", EstadoValidador::ComCriticas, vec![c1, c2]),
    );
    let mut c = cfg();
    c.waivers.push(Waiver {
        alcance: AlcanceWaiver::Arquivo {
            arquivo: "a.txt".into(),
            linha: Some(3),
            hash_linha: None,
        },
        ..waiver_repo("secrets.secret-in-code", Some(hoje() + Days::new(5)))
    });
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert!(matches!(
        a.criticas[0].estado,
        EstadoCritica::Aceita { waiver: 0, .. }
    ));
    assert!(matches!(a.criticas[1].estado, EstadoCritica::Ativa(_)));
}

#[test]
fn fail_on_conta_publicacao_em_repositorio_publico() {
    let r = com_critica("personal-data", crit("personal-data.private-ip"));
    let f = |v| {
        avaliar(
            &r,
            Perfil::Padrao,
            v,
            &cfg(),
            Some(LimiteFalha::Nivel(Nivel::Baixo)),
            hoje(),
        )
    };
    // Público: a crítica de publicação `baixo` atinge o limite `baixo`.
    let a = f(Visibilidade::Publica);
    assert_eq!(a.pode_publicar, Some(PodePublicar::Sim));
    assert_eq!(a.codigo_saida, 1);
    // Privado: publicação é só aviso e não conta.
    assert_eq!(f(Visibilidade::Privada).codigo_saida, 0);
    // Sem a flag, nada muda.
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &cfg());
    assert_eq!(a.codigo_saida, 0);
}

fn mao_de(validador: &str) -> repoguard::modelo::ConferirAMao {
    repoguard::modelo::ConferirAMao {
        validador: validador.to_string(),
        o_que: Texto::Msg(msg::secure_defaults_external_value("ssl_ciphers")),
        motivo: msg::secure_defaults_value_resolved_at_runtime(),
        arquivo: Some("config.yml".to_string()),
        linha: Some(3),
    }
}

fn com_mao(id: &str, item: repoguard::modelo::ConferirAMao) -> Vec<ResultadoValidador> {
    let mut r = res(id, EstadoValidador::Ok, vec![]);
    r.conferir_a_mao.push(item);
    com(todos_ok(), r)
}

#[test]
fn conferir_de_seguranca_impede_seguro() {
    let id = VALIDADORES_ESPERADOS
        .iter()
        .find(|e| e.stack.is_none() && e.categoria == Categoria::Seguranca)
        .expect("há validador universal de segurança")
        .id;
    let a = aval(
        &com_mao(id, mao_de(id)),
        Perfil::Padrao,
        Visibilidade::Privada,
        &cfg(),
    );
    assert_eq!(a.veredito, Veredito::ComRessalvas);
    let sem = aval(&todos_ok(), Perfil::Padrao, Visibilidade::Privada, &cfg());
    assert_eq!(sem.veredito, Veredito::Seguro);
}

#[test]
fn conferir_do_escopo_nao_muda_veredito() {
    let a = aval(
        &com_mao("hygiene", mao_de("scope")),
        Perfil::Padrao,
        Visibilidade::Privada,
        &cfg(),
    );
    assert_eq!(a.veredito, Veredito::Seguro);
}

#[test]
fn conferir_de_validador_desconhecido_impede_seguro() {
    // Validador fora da lista: falha fechada, conta como segurança.
    let a = aval(
        &com_mao("hygiene", mao_de("validador-que-nao-existe")),
        Perfil::Padrao,
        Visibilidade::Privada,
        &cfg(),
    );
    assert_eq!(a.veredito, Veredito::ComRessalvas);
}

#[test]
fn conferir_de_validador_que_nao_e_de_seguranca_mantem_seguro() {
    let id = VALIDADORES_ESPERADOS
        .iter()
        .find(|e| e.stack.is_none() && e.categoria != Categoria::Seguranca)
        .expect("há validador universal que não é de segurança")
        .id;
    let a = aval(
        &com_mao(id, mao_de(id)),
        Perfil::Padrao,
        Visibilidade::Privada,
        &cfg(),
    );
    assert_eq!(a.veredito, Veredito::Seguro);
}

#[test]
fn waiver_de_conector_de_nucleo_continua_valido() {
    use repoguard::politica::{SituacaoWaiver, situacao_waiver};
    for id in ["github", "waivers"] {
        let w = waiver_repo(id, Some(hoje() + Days::new(5)));
        assert!(
            situacao_waiver(&w, hoje()) == SituacaoWaiver::Valido,
            "{id}"
        );
    }
    let w = waiver_repo("segredos.segredo-no-codigo", Some(hoje() + Days::new(5)));
    assert!(situacao_waiver(&w, hoje()) == SituacaoWaiver::Invalido);
}

#[test]
fn id_igual_em_qualquer_idioma() {
    use repoguard::i18n::Idioma;
    use repoguard::relatorio::{CoberturaEscopo, Formato, Relatorio, renderizar};
    use sha2::{Digest, Sha256};

    let mut c = crit("hygiene.incomplete-readme");
    c.local.arquivo = Some("README.md".to_string());
    c.evidencia = Evidencia::msg(msg::hygiene_missing_sections("tests, limitations"));
    let r = com_critica("hygiene", c);
    let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &cfg());
    let id = a.criticas[0].id_estavel.clone();

    // A entrada do hash é a chave com os argumentos em ordem, não o texto montado.
    let entrada = "hygiene.incomplete-readme|README.md||hygiene.missing_sections(sections=tests, limitations)";
    let esperado = hex::encode(Sha256::digest(entrada.as_bytes()))[..12].to_string();
    assert_eq!(id, esperado);

    let relatorio = |idioma: Idioma| Relatorio {
        versao_repoguard: "0.1.0".to_string(),
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        visibilidade_informada: true,
        stacks: vec![],
        avaliacao_parcial: vec![],
        cobertura: CoberturaEscopo {
            rastreados: 1,
            nao_rastreados: 0,
            commits: 0,
            refs: 0,
            notas: 0,
            historico: "no_git",
            raiz: "repo".to_string(),
            pedido: None,
            raiz_local: "repo".to_string(),
            raiz_absoluta: std::path::PathBuf::from("/tmp/repo"),
            home: None,
            fora: vec![],
        },
        ignorados: vec![],
        resultados: r.clone(),
        avaliacao: a.clone(),
        nota_github: msg::report_github_not_validated(),
        conferir_a_mao: vec![],
        observacoes: vec![],
        ferramentas_ausentes: vec![],
        bases_ausentes: vec![],
        lacuna_do_comando: None,
        config: cfg(),
        idioma,
        waivers_propostos: None,
    };
    let json = |idioma| -> serde_json::Value {
        serde_json::from_str(&renderizar(&relatorio(idioma), Formato::Json)).unwrap()
    };
    let (en, pt) = (json(Idioma::En), json(Idioma::PtBr));
    assert_eq!(en["findings"][0]["id"], id);
    assert_eq!(pt["findings"][0]["id"], id);
    assert_eq!(
        en["findings"][0]["evidence"],
        "missing sections: tests, limitations"
    );
    assert_eq!(
        pt["findings"][0]["evidence"],
        "faltam seções: tests, limitations"
    );
}

// ---- waiver de dependência: vale para o pacote e a vulnerabilidade indicados ----

fn cve(arquivo: &str, pacote: &str, ids: &[&str]) -> Critica {
    let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
    Critica {
        regra: "dependencies.cve".to_string(),
        nivel_origem: Some(Nivel::Alto),
        local: Local {
            grupo: Grupo::Rastreado,
            arquivo: Some(arquivo.to_string()),
            linha: None,
            commit: None,
        },
        evidencia: Evidencia::dependencia(
            format!("{pacote} 1.0.0 (npm): {}", ids.join(", ")),
            pacote,
            ids,
        ),
        ferramenta: "osv-scanner".to_string(),
        ajuste: Default::default(),
    }
}

fn waiver_cve(arquivo: &str, pacote: Option<&str>, vuln: Option<&str>) -> Waiver {
    Waiver {
        alcance: AlcanceWaiver::Arquivo {
            arquivo: arquivo.to_string(),
            linha: None,
            hash_linha: None,
        },
        pacote: pacote.map(str::to_string),
        vulnerabilidade: vuln.map(str::to_string),
        host: None,
        ..waiver_repo("dependencies.cve", Some(hoje() + Days::new(5)))
    }
}

fn com_cves(criticas: Vec<Critica>) -> Vec<ResultadoValidador> {
    com(
        todos_ok(),
        res("dependencies", EstadoValidador::ComCriticas, criticas),
    )
}

fn estado_da(a: &Avaliacao, trecho: &str) -> EstadoCritica {
    a.criticas
        .iter()
        .find(|c| {
            c.critica
                .evidencia
                .em(repoguard::i18n::Idioma::En)
                .contains(trecho)
        })
        .unwrap_or_else(|| panic!("sem crítica com {trecho}"))
        .estado
}

#[test]
fn waiver_de_um_pacote_aceita_so_ele() {
    let r = com_cves(vec![
        cve("package-lock.json", "lodash", &["CVE-2020-8203"]),
        cve("package-lock.json", "lodash", &["CVE-2021-23337"]),
        cve("package-lock.json", "minimist", &["CVE-2020-8203"]),
    ]);
    let mut c = cfg();
    c.waivers.push(waiver_cve(
        "package-lock.json",
        Some("lodash"),
        Some("CVE-2020-8203"),
    ));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert_eq!(a.criticas.len(), 3);
    assert!(matches!(
        estado_da(&a, "lodash 1.0.0 (npm): CVE-2020-8203"),
        EstadoCritica::Aceita { waiver: 0, .. }
    ));
    // Outro CVE do mesmo pacote e o mesmo CVE em outro pacote continuam ativos.
    assert_eq!(
        estado_da(&a, "CVE-2021-23337"),
        EstadoCritica::Ativa(Tipo::Erro)
    );
    assert_eq!(estado_da(&a, "minimist"), EstadoCritica::Ativa(Tipo::Erro));
    assert_eq!(a.veredito, Veredito::Inseguro);
    assert_eq!(a.codigo_saida, 1);
}

#[test]
fn alias_fora_do_texto_casa_com_o_waiver() {
    // O texto da evidência mostra só os cinco primeiros ids; o sexto só existe na lista da evidência.
    let ids = [
        "CVE-2020-0001",
        "CVE-2020-0002",
        "CVE-2020-0003",
        "CVE-2020-0004",
        "CVE-2020-0005",
        "CVE-2020-0006",
    ];
    let mut critica = cve("package-lock.json", "lodash", &ids);
    critica.evidencia = Evidencia::dependencia(
        "lodash 1.0.0 (npm): CVE-2020-0001, CVE-2020-0002, CVE-2020-0003, CVE-2020-0004, CVE-2020-0005",
        "lodash",
        ids.iter().map(|s| s.to_string()).collect(),
    );
    let r = com_cves(vec![critica]);
    let mut c = cfg();
    c.waivers.push(waiver_cve(
        "package-lock.json",
        Some("lodash"),
        Some("CVE-2020-0006"),
    ));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert!(matches!(
        estado_da(&a, "lodash"),
        EstadoCritica::Aceita { .. }
    ));
    assert_eq!(a.codigo_saida, 0);
}

#[test]
fn waiver_com_espacos_nas_pontas_ainda_casa_mas_o_nome_e_exato() {
    let r = com_cves(vec![cve("package-lock.json", "lodash", &["CVE-2020-8203"])]);
    let mut c = cfg();
    c.waivers.push(waiver_cve(
        "package-lock.json",
        Some(" lodash "),
        Some(" CVE-2020-8203 "),
    ));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert!(matches!(
        estado_da(&a, "lodash"),
        EstadoCritica::Aceita { .. }
    ));
    let mut c = cfg();
    c.waivers.push(waiver_cve(
        "package-lock.json",
        Some("Lodash"),
        Some("CVE-2020-8203"),
    ));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert_eq!(estado_da(&a, "lodash"), EstadoCritica::Ativa(Tipo::Erro));
}

#[test]
fn waiver_de_cve_sem_pacote_ou_sem_vulnerabilidade_e_invalido() {
    let r = com_cves(vec![cve("package-lock.json", "lodash", &["CVE-2020-8203"])]);
    for (pacote, vuln) in [
        (None, None),
        (Some("lodash"), None),
        (None, Some("CVE-2020-8203")),
        (Some("  "), Some("CVE-2020-8203")),
        (Some("lodash"), Some("")),
    ] {
        let w = waiver_cve("package-lock.json", pacote, vuln);
        assert!(
            situacao_waiver(&w, hoje()) == SituacaoWaiver::Invalido,
            "{pacote:?} {vuln:?}"
        );
        let mut c = cfg();
        c.waivers.push(w);
        let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
        // Nada é aceito, o waiver não está ativo e sai `waivers.invalid` dizendo o que falta.
        assert_eq!(
            estado_da(&a, "lodash"),
            EstadoCritica::Ativa(Tipo::Erro),
            "{pacote:?} {vuln:?}"
        );
        assert!(a.waivers_ativos.is_empty());
        let invalida = a
            .criticas
            .iter()
            .find(|x| x.critica.regra == "waivers.invalid")
            .unwrap_or_else(|| panic!("sem waivers.invalid: {pacote:?} {vuln:?}"));
        assert_eq!(
            invalida.critica.evidencia.codigo(),
            Some("waiver.dependency_needs_both")
        );
        assert_eq!(a.codigo_saida, 1);
    }
}

#[test]
fn package_ou_vulnerability_em_outra_regra_e_invalido() {
    let mut w = waiver_repo("secrets.secret-in-code", Some(hoje() + Days::new(5)));
    w.pacote = Some("lodash".into());
    assert!(situacao_waiver(&w, hoje()) == SituacaoWaiver::Invalido);
    let mut w = waiver_repo("secrets.secret-in-code", Some(hoje() + Days::new(5)));
    w.vulnerabilidade = Some("CVE-2020-8203".into());
    assert!(situacao_waiver(&w, hoje()) == SituacaoWaiver::Invalido);
    let mut c = cfg();
    c.waivers.push(w);
    let r = com_critica("secrets", crit("secrets.secret-in-code"));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert_eq!(a.criticas[0].estado, EstadoCritica::Ativa(Tipo::Erro));
    let invalida = a
        .criticas
        .iter()
        .find(|x| x.critica.regra == "waivers.invalid")
        .expect("waivers.invalid");
    assert_eq!(
        invalida.critica.evidencia.codigo(),
        Some("waiver.dependency_fields_only_for_cve")
    );
}

#[test]
fn evidencia_sem_dependencia_nao_casa_com_waiver_de_pacote() {
    let mut texto = cve("package-lock.json", "lodash", &["CVE-2020-8203"]);
    texto.evidencia = Evidencia::texto("lodash 1.0.0 (npm): CVE-2020-8203");
    let r = com_cves(vec![texto]);
    let mut c = cfg();
    c.waivers.push(waiver_cve(
        "package-lock.json",
        Some("lodash"),
        Some("CVE-2020-8203"),
    ));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert_eq!(a.criticas[0].estado, EstadoCritica::Ativa(Tipo::Erro));
}

// ---- checagem desligada: nunca vira "tudo certo" ----

fn nv_desligado(id: &str) -> ResultadoValidador {
    let nv = NaoVerificado {
        validador: id.to_string(),
        o_que: Texto::Msg(msg::validator_whole()),
        motivo: msg::validator_disabled(),
        como_resolver: msg::validator_fix_disabled(),
    };
    res(id, EstadoValidador::NaoVerificado(nv), vec![])
}

#[test]
fn desligado_pesa_em_qualquer_perfil() {
    // `dependencies` e `sast` não são obrigatórios na `poc`; `android-artifact` não é no `standard`.
    for (id, perfil) in [
        ("secrets", Perfil::Poc),
        ("secrets", Perfil::Padrao),
        ("secrets", Perfil::Producao),
        ("dependencies", Perfil::Poc),
        ("dependencies", Perfil::Padrao),
        ("android-artifact", Perfil::Poc),
        ("android-artifact", Perfil::Padrao),
        ("github", Perfil::Poc),
        ("github", Perfil::Padrao),
    ] {
        let r = com(todos_ok(), nv_desligado(id));
        let a = aval(&r, perfil, Visibilidade::Privada, &cfg());
        assert_eq!(a.veredito, Veredito::NaoVerificado, "{id} {perfil:?}");
        assert_eq!(a.codigo_saida, 2, "{id} {perfil:?}");
    }
}

#[test]
fn desligado_com_waiver_de_validador_vira_ressalva() {
    let r = com(todos_ok(), nv_desligado("secrets"));
    for perfil in [Perfil::Poc, Perfil::Padrao, Perfil::Producao] {
        let mut c = cfg();
        c.waivers
            .push(waiver_repo("secrets", Some(hoje() + Days::new(5))));
        let a = aval(&r, perfil, Visibilidade::Privada, &c);
        assert_eq!(a.veredito, Veredito::ComRessalvas, "{perfil:?}");
        assert_eq!(a.codigo_saida, 0, "{perfil:?}");
        assert_eq!(a.nao_verificados_aceitos.len(), 1);
        assert!(a.nao_verificados.is_empty());
    }
}

#[test]
fn desligado_com_waiver_vencido_continua_nao_verificado() {
    let r = com(todos_ok(), nv_desligado("secrets"));
    let mut c = cfg();
    c.waivers
        .push(waiver_repo("secrets", Some(hoje() - Days::new(1))));
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &c);
    assert_eq!(a.veredito, Veredito::NaoVerificado);
    assert_eq!(a.codigo_saida, 2);
}

// ---- arquivos ignorados: o que `ignored` esconde não passa por "tudo certo" ----

fn ignorado(glob: &str, caminhos: &[&str], nao_ignoraveis: &[&str]) -> Ignorado {
    Ignorado {
        glob: glob.to_string(),
        caminhos: caminhos.iter().map(|s| s.to_string()).collect(),
        nao_ignoraveis: nao_ignoraveis.iter().map(|s| s.to_string()).collect(),
    }
}

fn aval_ign(perfil: Perfil, vis: Visibilidade, c: &ConfigProjeto, ig: &[Ignorado]) -> Avaliacao {
    avaliar_com_ignorados(&todos_ok(), perfil, vis, c, None, hoje(), ig)
}

fn waiver_escopo(alcance: AlcanceWaiver) -> Waiver {
    Waiver {
        alcance,
        ..waiver_repo("scope", Some(hoje() + Days::new(5)))
    }
}

#[test]
fn ignorado_com_caminhos_e_nao_verificado_em_qualquer_perfil() {
    let ig = [ignorado("vendor/**", &["vendor/a.rs", "vendor/b.rs"], &[])];
    for perfil in [Perfil::Poc, Perfil::Padrao, Perfil::Producao] {
        let a = aval_ign(perfil, Visibilidade::Privada, &cfg(), &ig);
        assert_eq!(a.veredito, Veredito::NaoVerificado, "{perfil:?}");
        assert_eq!(a.codigo_saida, 2, "{perfil:?}");
        assert_eq!(a.nao_verificados.len(), 1);
        let nv = &a.nao_verificados[0];
        assert_eq!(nv.validador, "scope");
        assert_eq!(nv.motivo.chave(), "scope.ignored_hides_files");
        assert_eq!(nv.como_resolver.chave(), "scope.fix_ignored");
        let o_que = nv.o_que.em(repoguard::i18n::Idioma::En);
        assert!(
            o_que.contains("vendor/**") && o_que.contains('2'),
            "{o_que}"
        );
    }
}

#[test]
fn ignorado_em_repositorio_publico_tira_o_pode_publicar() {
    let ig = [ignorado("vendor/**", &["vendor/a.rs"], &[])];
    let a = aval_ign(Perfil::Padrao, Visibilidade::Publica, &cfg(), &ig);
    assert_eq!(a.pode_publicar, Some(PodePublicar::NaoVerificado));
}

#[test]
fn glob_sem_caminho_nao_gera_item() {
    let ig = [ignorado("vendor/**", &[], &[])];
    let a = aval_ign(Perfil::Padrao, Visibilidade::Privada, &cfg(), &ig);
    assert!(a.nao_verificados.is_empty());
    assert_eq!(a.veredito, Veredito::Seguro);
    assert_eq!(a.codigo_saida, 0);
}

#[test]
fn caminho_que_nao_pode_ser_ignorado_nao_conta_como_escondido() {
    let ig = [ignorado(
        ".claude/**",
        &[".claude/settings.json"],
        &[".claude/settings.json"],
    )];
    let a = aval_ign(Perfil::Padrao, Visibilidade::Privada, &cfg(), &ig);
    assert!(a.nao_verificados.is_empty());
    assert_eq!(a.codigo_saida, 0);
}

#[test]
fn waiver_de_pasta_que_cobre_tudo_aceita_o_ignorado() {
    let ig = [ignorado(
        "vendor/**",
        &["vendor/a.rs", "vendor/x/b.rs"],
        &[],
    )];
    let mut c = cfg();
    c.waivers
        .push(waiver_escopo(AlcanceWaiver::Pasta("vendor".into())));
    let a = aval_ign(Perfil::Padrao, Visibilidade::Privada, &c, &ig);
    assert!(a.nao_verificados.is_empty());
    assert_eq!(a.nao_verificados_aceitos.len(), 1);
    assert_eq!(a.veredito, Veredito::ComRessalvas);
    assert_eq!(a.codigo_saida, 0);
}

#[test]
fn waiver_que_cobre_so_parte_mantem_nao_verificado() {
    let ig = [ignorado("**/*.rs", &["vendor/a.rs", "src/b.rs"], &[])];
    let mut c = cfg();
    c.waivers
        .push(waiver_escopo(AlcanceWaiver::Pasta("vendor".into())));
    let a = aval_ign(Perfil::Padrao, Visibilidade::Privada, &c, &ig);
    assert_eq!(a.nao_verificados.len(), 1);
    assert!(a.nao_verificados_aceitos.is_empty());
    assert_eq!(a.veredito, Veredito::NaoVerificado);
    assert_eq!(a.codigo_saida, 2);
}

#[test]
fn waivers_de_arquivo_sem_linha_somam_para_cobrir() {
    let ig = [ignorado("vendor/**", &["vendor/a.rs", "vendor/b.rs"], &[])];
    let arquivo = |p: &str, linha| {
        waiver_escopo(AlcanceWaiver::Arquivo {
            arquivo: p.into(),
            linha,
            hash_linha: None,
        })
    };
    let mut c = cfg();
    c.waivers.push(arquivo("vendor/a.rs", None));
    let a = aval_ign(Perfil::Padrao, Visibilidade::Privada, &c, &ig);
    assert_eq!(a.codigo_saida, 2, "só um dos dois caminhos coberto");
    c.waivers.push(arquivo("vendor/b.rs", None));
    let a = aval_ign(Perfil::Padrao, Visibilidade::Privada, &c, &ig);
    assert_eq!(a.codigo_saida, 0);
    assert_eq!(a.veredito, Veredito::ComRessalvas);
    // Waiver de arquivo com linha não cobre o arquivo.
    let mut c = cfg();
    c.waivers.push(arquivo("vendor/a.rs", Some(3)));
    c.waivers.push(arquivo("vendor/b.rs", Some(1)));
    let a = aval_ign(Perfil::Padrao, Visibilidade::Privada, &c, &ig);
    assert_eq!(a.codigo_saida, 2);
}

#[test]
fn waiver_de_repositorio_cobre_tudo_e_waiver_vencido_nao_cobre() {
    let ig = [ignorado("vendor/**", &["vendor/a.rs"], &[])];
    let mut c = cfg();
    c.waivers.push(waiver_escopo(AlcanceWaiver::Repositorio));
    let a = aval_ign(Perfil::Padrao, Visibilidade::Privada, &c, &ig);
    assert_eq!(a.codigo_saida, 0);
    let mut c = cfg();
    c.waivers.push(Waiver {
        expira_em: Some(hoje() - Days::new(1)),
        ..waiver_escopo(AlcanceWaiver::Repositorio)
    });
    let a = aval_ign(Perfil::Padrao, Visibilidade::Privada, &c, &ig);
    assert_eq!(a.codigo_saida, 2);
}

#[test]
fn waiver_com_id_scope_e_valido() {
    let w = waiver_escopo(AlcanceWaiver::Repositorio);
    assert!(situacao_waiver(&w, hoje()) == SituacaoWaiver::Valido);
}

#[test]
fn so_o_lembrete_do_email_nao_impede_seguro() {
    let veredito = |validador: &str, motivo: repoguard::i18n::Msg| {
        let item = repoguard::modelo::ConferirAMao {
            validador: validador.to_string(),
            o_que: Texto::Msg(msg::github_area_commit_email()),
            motivo,
            arquivo: None,
            linha: None,
        };
        let r = com_mao(validador, item);
        aval(&r, Perfil::Padrao, Visibilidade::Publica, &cfg()).veredito
    };
    assert_eq!(
        veredito("github", msg::github_commit_email_public()),
        Veredito::Seguro
    );
    for motivo in [
        msg::github_immutable_unknown(),
        msg::github_org_runners_unlisted(),
    ] {
        assert_eq!(veredito("github", motivo), Veredito::ComRessalvas);
    }
    for validador in ["secrets", "supply-chain"] {
        assert_eq!(
            veredito(validador, msg::github_immutable_unknown()),
            Veredito::ComRessalvas
        );
    }
}

#[test]
fn resumo_nao_verificado_sempre_tem_lacuna_obrigatoria() {
    let mut ids: Vec<&str> = VALIDADORES_ESPERADOS.iter().map(|e| e.id).collect();
    ids.extend(["github", "github-content", "scope"]);
    ids.sort_unstable();
    ids.dedup();
    for perfil in [Perfil::Poc, Perfil::Padrao, Perfil::Producao] {
        for vis in [Visibilidade::Privada, Visibilidade::Publica] {
            for id in &ids {
                // O validador inteiro não verificado e, à parte, só um item dele.
                let mut parcial = res(id, EstadoValidador::Ok, vec![]);
                let mut item = nv(id);
                item.o_que = Texto::literal("parte");
                parcial.nao_verificados = vec![item];
                for r in [sem_nv(id), parcial] {
                    let resultados = com(todos_ok(), r);
                    let a = aval(&resultados, perfil, vis, &cfg());
                    let algum_resumo = a.veredito == Veredito::NaoVerificado
                        || a.pode_publicar == Some(PodePublicar::NaoVerificado)
                        || a.administrativo == EstadoAdministrativo::NaoVerificado;
                    let parcial = lacunas(&a, perfil, vis, &resultados)
                        .iter()
                        .any(|l| l.obrigatoria && !l.aceita);
                    assert!(!algum_resumo || parcial, "{id} {perfil:?} {vis:?}: {a:?}");
                }
            }
        }
    }
}

// ---- contexto: só a lista fechada deixa de bloquear em teste e fixture ----

fn em(regra: &str, origem: Option<Nivel>, arquivo: &str) -> Critica {
    critica(regra, origem, Grupo::Rastreado, Some(arquivo))
}

fn so(dono: &str, c: Critica, vis: Visibilidade, fail_on: Option<LimiteFalha>) -> Avaliacao {
    avaliar(
        &com_critica(dono, c),
        Perfil::Producao,
        vis,
        &cfg(),
        fail_on,
        hoje(),
    )
}

fn dono_de(regra: &str) -> &str {
    regra.split('.').next().unwrap()
}

const DA_LISTA: [(&str, Option<Nivel>); 4] = [
    ("patterns.code.sql-injection", Some(Nivel::Alto)),
    ("patterns.code.xss-innerhtml", Some(Nivel::Medio)),
    ("patterns.code.xss-innerhtml", Some(Nivel::Critico)),
    ("sast.weak-hash", None),
];

#[test]
fn regra_da_lista_em_teste_fica_visivel_e_nao_muda_o_codigo_de_saida() {
    for (regra, origem) in DA_LISTA {
        for arquivo in ["tests/a.py", "src/fixtures/a.py", "src/a.test.ts"] {
            for vis in [Visibilidade::Privada, Visibilidade::Publica] {
                for fail_on in [None, Some(LimiteFalha::Nivel(Nivel::Baixo))] {
                    let a = so(dono_de(regra), em(regra, origem, arquivo), vis, fail_on);
                    let c = &a.criticas[0];
                    let caso = format!("{regra} {arquivo} {vis:?} {fail_on:?}");
                    assert_eq!(c.estado, EstadoCritica::Ativa(Tipo::Erro), "{caso}");
                    assert_eq!(c.nivel, origem.unwrap_or(Nivel::Medio), "{caso}");
                    assert!(!c.bloqueia && c.liberada_pelo_contexto, "{caso}");
                    assert_eq!(c.motivo, Some(MotivoAjuste::ContextoDeTeste), "{caso}");
                    assert_eq!(a.veredito, Veredito::ComRessalvas, "{caso}");
                    assert_ne!(a.pode_publicar, Some(PodePublicar::Nao), "{caso}");
                    assert_eq!(a.codigo_saida, 0, "{caso}");
                }
            }
        }
    }
}

#[test]
fn regra_da_lista_fora_de_teste_bloqueia_como_antes() {
    for (regra, origem) in DA_LISTA {
        for arquivo in [
            "src/a.py",
            "contest.py",
            "docs/a.py",
            "examples/a.py",
            "vendor/a.py",
        ] {
            let a = so(
                dono_de(regra),
                em(regra, origem, arquivo),
                Visibilidade::Privada,
                None,
            );
            let c = &a.criticas[0];
            assert!(c.bloqueia && !c.liberada_pelo_contexto, "{regra} {arquivo}");
            assert_eq!(c.motivo, None, "{regra} {arquivo}");
            assert_eq!(a.codigo_saida, 1, "{regra} {arquivo}");
        }
    }
}

#[test]
fn regra_fora_da_lista_em_teste_bloqueia() {
    for (regra, origem) in [
        ("secrets.secret-in-code", None),
        ("dependencies.cve", Some(Nivel::Alto)),
        ("personal-data.real-data-in-fixture", None),
        ("sast.weak-cipher", None),
        ("patterns.code.command-injection", Some(Nivel::Alto)),
        ("patterns.code.sql-injection-x", Some(Nivel::Alto)),
        ("patterns.code.weak-hash", Some(Nivel::Alto)),
    ] {
        let a = so(
            dono_de(regra),
            em(regra, origem, "tests/fixtures/a.py"),
            Visibilidade::Publica,
            None,
        );
        assert!(a.criticas[0].bloqueia, "{regra}");
        assert_eq!(a.codigo_saida, 1, "{regra}");
    }
}

#[test]
fn a_lista_de_contexto_nunca_tem_segredo_dependencia_nem_dado_pessoal() {
    assert_eq!(
        REGRAS_SEM_BLOQUEIO_EM_TESTE,
        [
            "patterns.code.sql-injection",
            "patterns.code.xss-*",
            "sast.weak-hash"
        ]
    );
    let proibidas = ["secrets", "dependencies", "personal-data"];
    for entrada in REGRAS_SEM_BLOQUEIO_EM_TESTE {
        assert!(!proibidas.contains(&dono_de(entrada)), "{entrada}");
        assert!(!entrada.starts_with("patterns.secret"), "{entrada}");
    }
    for r in repoguard::catalogo::todas() {
        if proibidas.contains(&r.dono) {
            assert!(!libera_em_teste(r.id), "{}", r.id);
        }
    }
    assert!(!libera_em_teste("patterns.secret.generic"));
}

#[test]
fn confianca_revisao_humana_e_nivel_ajustado() {
    let base = || em("secrets.secret-in-code", None, "src/a.py");
    let a = so("secrets", base(), Visibilidade::Privada, None);
    let c = &a.criticas[0];
    assert_eq!(c.confianca, Confianca::Media);
    assert!(!c.revisao_humana);
    assert_eq!(c.contexto, ContextoArquivo::Producao);
    assert_eq!(c.critica.ajuste.ocorrencias, 1);

    let mut baixa = base();
    baixa.ajuste.confianca = Some(Confianca::Baixa);
    let a = so("secrets", baixa.clone(), Visibilidade::Privada, None);
    assert!(a.criticas[0].revisao_humana);
    assert!(a.criticas[0].bloqueia, "confiança não muda o bloqueio");

    baixa.ajuste.nivel = Some(Nivel::Info);
    let a = so("secrets", baixa, Visibilidade::Privada, None);
    let c = &a.criticas[0];
    assert_eq!(c.nivel, Nivel::Info);
    assert_eq!(c.estado, EstadoCritica::Ativa(Tipo::Info));
    assert!(!c.revisao_humana && !c.bloqueia);
}

#[test]
fn aviso_e_achado_aceito_nao_bloqueiam() {
    let a = so(
        "personal-data",
        em("personal-data.user-path", None, "src/a.py"),
        Visibilidade::Privada,
        None,
    );
    assert!(!a.criticas[0].bloqueia);
    let mut c = cfg();
    c.waivers
        .push(waiver_repo("sast.weak-hash", Some(hoje() + Days::new(5))));
    let a = aval(
        &com_critica("sast", em("sast.weak-hash", None, "tests/a.py")),
        Perfil::Producao,
        Visibilidade::Privada,
        &c,
    );
    let x = &a.criticas[0];
    assert!(!x.bloqueia && !x.liberada_pelo_contexto);
}

#[test]
fn waiver_de_linha_nao_aceita_grupo_de_ocorrencias() {
    let waiver = |linha| {
        let mut c = cfg();
        c.waivers.push(Waiver {
            alcance: AlcanceWaiver::Arquivo {
                arquivo: "a.txt".into(),
                linha,
                hash_linha: None,
            },
            ..waiver_repo("secrets.secret-in-code", Some(hoje() + Days::new(5)))
        });
        c
    };
    let achado = |ocorrencias| {
        let mut c = crit("secrets.secret-in-code");
        c.local.linha = Some(3);
        c.ajuste.ocorrencias = ocorrencias;
        com_critica("secrets", c)
    };
    let aceito = |r: &[ResultadoValidador], c: &ConfigProjeto| {
        let a = aval(r, Perfil::Padrao, Visibilidade::Privada, c);
        matches!(a.criticas[0].estado, EstadoCritica::Aceita { .. })
    };
    assert!(aceito(&achado(1), &waiver(Some(3))));
    assert!(!aceito(&achado(2), &waiver(Some(3))));
    assert!(aceito(&achado(2), &waiver(None)), "o de arquivo aceita");
}

fn cfg_privado() -> ConfigProjeto {
    ConfigProjeto {
        visibilidade: Some(Visibilidade::Privada),
        ..cfg()
    }
}

#[test]
fn agente_em_repositorio_privado_e_aviso_em_qualquer_perfil() {
    for arquivo in ["AGENTS.md", ".claude/", "docs/superpowers/"] {
        let r = com_critica(
            "forbidden-files",
            critica(
                "forbidden-files.agent-trace",
                None,
                Grupo::Rastreado,
                Some(arquivo),
            ),
        );
        for p in [Perfil::Poc, Perfil::Padrao, Perfil::Producao] {
            for fail_on in [None, Some(LimiteFalha::Nivel(Nivel::Baixo))] {
                let a = avaliar(
                    &r,
                    p,
                    Visibilidade::Privada,
                    &cfg_privado(),
                    fail_on,
                    hoje(),
                );
                let c = &a.criticas[0];
                let caso = format!("{arquivo} {p:?} {fail_on:?}");
                assert_eq!(c.estado, EstadoCritica::Ativa(Tipo::Aviso), "{caso}");
                assert_eq!(c.nivel, Nivel::Alto, "{caso}");
                assert_eq!(c.motivo, Some(MotivoAjuste::RepositorioPrivado), "{caso}");
                assert!(!c.bloqueia, "{caso}");
                assert_eq!(a.codigo_saida, 0, "{caso}");
            }
        }
    }
}

#[test]
fn agente_em_publico_ou_sem_visibilidade_informada_continua_erro() {
    let r = com_critica("forbidden-files", crit("forbidden-files.agent-trace"));
    // Sem visibilidade informada a privada é só presumida: fica o tratamento de sempre.
    for (vis, c) in [
        (Visibilidade::Publica, cfg()),
        (Visibilidade::Privada, cfg()),
        // A flag `--public` vence o `private` do arquivo.
        (Visibilidade::Publica, cfg_privado()),
    ] {
        let a = aval(&r, Perfil::Padrao, vis, &c);
        assert_eq!(a.criticas[0].estado, EstadoCritica::Ativa(Tipo::Erro));
        assert_eq!(a.criticas[0].motivo, None);
        assert_eq!(a.codigo_saida, 1);
    }
}

#[test]
fn segredo_em_pasta_de_agente_em_privado_continua_reprovando() {
    let r = com_critica(
        "secrets",
        critica(
            "secrets.secret-in-code",
            None,
            Grupo::Rastreado,
            Some(".claude/settings.json"),
        ),
    );
    let a = aval(&r, Perfil::Padrao, Visibilidade::Privada, &cfg_privado());
    assert_eq!(a.veredito, Veredito::Inseguro);
    assert_eq!(a.codigo_saida, 1);
}

#[test]
fn finding_so_aceita_o_achado_com_aquele_id() {
    let regra = "forbidden-files.committed-env";
    let r = com_critica("forbidden-files", crit(regra));
    let id = aval(&r, Perfil::Padrao, Visibilidade::Publica, &cfg())
        .criticas
        .iter()
        .find(|c| c.critica.regra == regra)
        .unwrap()
        .id_estavel
        .clone();
    for (finding, aceita) in [(id.as_str(), true), ("000000000000", false)] {
        let mut c = cfg();
        let mut w = waiver_repo(regra, Some(hoje()));
        w.achado = Some(finding.to_string());
        c.waivers.push(w);
        let a = aval(&r, Perfil::Padrao, Visibilidade::Publica, &c);
        let estado = a
            .criticas
            .iter()
            .find(|x| x.critica.regra == regra)
            .unwrap()
            .estado;
        assert_eq!(
            matches!(estado, EstadoCritica::Aceita { .. }),
            aceita,
            "{finding}"
        );
    }
}

#[test]
fn campos_novos_invalidos() {
    let regra = "forbidden-files.committed-env";
    let com = |id: &str, achado: Option<&str>, aprovado: Option<NaiveDate>| {
        let mut w = waiver_repo(id, Some(hoje()));
        w.achado = achado.map(str::to_string);
        w.aprovado_em = aprovado;
        situacao_waiver(&w, hoje()) == SituacaoWaiver::Invalido
    };
    let bom = Some("0123456789ab");
    assert!(!com(regra, bom, Some(hoje())));
    assert!(!com(regra, None, hoje().pred_opt()));
    assert!(com(regra, None, hoje().succ_opt()));
    for ruim in [
        "",
        "0123456789A0",
        "0123456789a",
        "0123456789abc",
        " 0123456789ab",
    ] {
        assert!(com(regra, Some(ruim), None), "{ruim}");
    }
    for id in ["scope", "forbidden-files", "github", "github-content"] {
        assert!(com(id, bom, None), "{id}");
    }
}
