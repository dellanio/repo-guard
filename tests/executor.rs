use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::modelo::{
    Categoria, Cobertura, Critica, Evidencia, Grupo, Local, NaoVerificado, Perfil, Visibilidade,
};
use repoguard::stack::Stack;
use repoguard::validador::{
    Contexto, EstadoValidador, ResultadoValidador, SaidaValidador, VALIDADORES_ESPERADOS,
    Validador, esperado, executar_todos,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn ctx(stacks: Vec<Stack>, vis: Visibilidade, desligados: &[&str]) -> Arc<Contexto> {
    let d = tempfile::tempdir().unwrap();
    let escopo = montar_escopo(d.path(), &[]).unwrap();
    let config = ConfigProjeto {
        desligados: desligados.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    };
    Arc::new(Contexto {
        escopo,
        stacks,
        perfil: Perfil::Padrao,
        visibilidade: vis,
        config,
        denylist: None,
    })
}

fn ctx_simples() -> Arc<Contexto> {
    ctx(vec![], Visibilidade::Publica, &[])
}

enum Comportamento {
    Vazio,
    Erro(&'static str),
    Panico,
    Dorme(u64),
    Achados,
    NaoAplica,
    PanicoNaVersao,
    PanicoNoId,
}

struct Falso {
    id: &'static str,
    c: Comportamento,
}

/// Uma regra do catálogo cujo dono é `id`; validador sem regra no catálogo emite "x" (fora do dono).
fn regra_de(id: &str) -> String {
    repoguard::catalogo::todas()
        .iter()
        .find(|r| r.dono == id && !r.id.ends_with('*'))
        .map(|r| r.id.to_string())
        .unwrap_or_else(|| "x".into())
}

fn critica_de(regra: &str) -> Critica {
    Critica {
        regra: regra.into(),
        nivel_origem: None,
        local: Local {
            grupo: Grupo::Rastreado,
            arquivo: Some("a.txt".into()),
            linha: Some(1),
            commit: None,
        },
        evidencia: Evidencia::texto("e"),
        ferramenta: "falso".into(),
    }
}

fn nv(id: &str) -> NaoVerificado {
    NaoVerificado {
        validador: id.into(),
        o_que: "parte".into(),
        motivo: "m".into(),
        como_resolver: "r".into(),
    }
}

impl Validador for Falso {
    fn id(&self) -> &'static str {
        if matches!(self.c, Comportamento::PanicoNoId) {
            panic!("id explodiu");
        }
        self.id
    }
    fn versao(&self) -> Option<String> {
        if matches!(self.c, Comportamento::PanicoNaVersao) {
            panic!("versao explodiu");
        }
        None
    }
    fn aplica(&self, _: &Contexto) -> bool {
        !matches!(self.c, Comportamento::NaoAplica)
    }
    fn executar(&self, _: &Contexto) -> Result<SaidaValidador, String> {
        match &self.c {
            Comportamento::Vazio
            | Comportamento::NaoAplica
            | Comportamento::PanicoNaVersao
            | Comportamento::PanicoNoId => Ok(SaidaValidador {
                criticas: vec![],
                cobertura: Cobertura::default(),
                nao_verificados: vec![],
                conferir_a_mao: vec![],
            }),
            Comportamento::Erro(m) => Err((*m).to_string()),
            Comportamento::Panico => panic!("explodiu"),
            Comportamento::Dorme(ms) => {
                std::thread::sleep(Duration::from_millis(*ms));
                Err("tarde demais".into())
            }
            Comportamento::Achados => Ok(SaidaValidador {
                criticas: vec![critica_de(&regra_de(self.id))],
                cobertura: Cobertura {
                    itens_varridos: 7,
                    fora: vec![],
                },
                nao_verificados: vec![nv(self.id)],
                conferir_a_mao: vec![],
            }),
        }
    }
}

fn f(id: &'static str, c: Comportamento) -> Box<dyn Validador> {
    Box::new(Falso { id, c })
}

fn achar<'a>(r: &'a [ResultadoValidador], id: &str) -> &'a ResultadoValidador {
    r.iter()
        .find(|x| x.id == id)
        .unwrap_or_else(|| panic!("{id} ausente"))
}

const T: Duration = Duration::from_secs(5);

#[test]
fn validador_vazio_vira_nao_verificado() {
    let r = executar_todos(vec![f("zeta", Comportamento::Vazio)], ctx_simples(), T);
    match &achar(&r, "zeta").estado {
        EstadoValidador::NaoVerificado(n) => {
            assert_eq!(n.motivo, "nada foi varrido");
            assert_eq!(n.validador, "zeta");
            assert_eq!(n.o_que, "validador inteiro");
        }
        e => panic!("esperava NaoVerificado, veio {e:?}"),
    }
}

#[test]
fn erro_vira_nao_verificado() {
    let r = executar_todos(
        vec![f("zeta", Comportamento::Erro("deu ruim"))],
        ctx_simples(),
        T,
    );
    match &achar(&r, "zeta").estado {
        EstadoValidador::NaoVerificado(n) => assert_eq!(n.motivo, "deu ruim"),
        e => panic!("{e:?}"),
    }
}

#[test]
fn panico_vira_nao_verificado() {
    let r = executar_todos(vec![f("zeta", Comportamento::Panico)], ctx_simples(), T);
    match &achar(&r, "zeta").estado {
        EstadoValidador::NaoVerificado(n) => {
            // O texto do pânico pode carregar dado do repositório: não vai para o relatório.
            assert_eq!(n.motivo, "pânico no validador");
            assert!(!format!("{n:?}").contains("explodiu"), "{n:?}");
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn timeout_vira_nao_verificado() {
    let ini = Instant::now();
    let r = executar_todos(
        vec![f("zeta", Comportamento::Dorme(2000))],
        ctx_simples(),
        Duration::from_millis(100),
    );
    assert!(
        ini.elapsed() < Duration::from_millis(1500),
        "esperou a thread"
    );
    match &achar(&r, "zeta").estado {
        EstadoValidador::NaoVerificado(n) => assert_eq!(n.motivo, "tempo esgotado"),
        e => panic!("{e:?}"),
    }
}

#[test]
fn desligado_vira_pulado() {
    let c = ctx(vec![], Visibilidade::Publica, &["zeta", "secrets"]);
    let r = executar_todos(vec![f("zeta", Comportamento::Achados)], c, T);
    assert_eq!(
        achar(&r, "zeta").estado,
        EstadoValidador::Pulado("desligado na configuração".into())
    );
    // esperado e sem implementação, mas desligado: Pulado, não NaoVerificado
    assert_eq!(
        achar(&r, "secrets").estado,
        EstadoValidador::Pulado("desligado na configuração".into())
    );
}

#[test]
fn nao_aplica_vira_pulado() {
    let r = executar_todos(vec![f("zeta", Comportamento::NaoAplica)], ctx_simples(), T);
    assert_eq!(
        achar(&r, "zeta").estado,
        EstadoValidador::Pulado("não se aplica".into())
    );
}

#[test]
fn esperado_sem_implementacao_vira_nao_verificado() {
    let r = executar_todos(vec![], ctx_simples(), T);
    match &achar(&r, "secrets").estado {
        EstadoValidador::NaoVerificado(n) => {
            assert_eq!(n.motivo, "validador ainda não disponível nesta versão");
            assert_eq!(n.validador, "secrets");
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn esperado_de_stack_ausente_nao_aparece() {
    let r = executar_todos(vec![], ctx_simples(), T);
    assert!(r.iter().all(|x| x.id != "android-manifest"));
    assert!(r.iter().all(|x| x.id != "actions"));
    let c = ctx(
        vec![Stack::Android, Stack::GithubActions],
        Visibilidade::Publica,
        &[],
    );
    let r = executar_todos(vec![], c, T);
    assert!(r.iter().any(|x| x.id == "android-manifest"));
    assert!(r.iter().any(|x| x.id == "actions"));
}

#[test]
fn autores_so_em_publico() {
    let r = executar_todos(vec![], ctx(vec![], Visibilidade::Privada, &[]), T);
    assert!(r.iter().all(|x| x.id != "authors"));
    let r = executar_todos(vec![], ctx(vec![], Visibilidade::Publica, &[]), T);
    match &achar(&r, "authors").estado {
        EstadoValidador::NaoVerificado(n) => assert!(n.motivo.contains("ainda não disponível")),
        e => panic!("{e:?}"),
    }
    // implementado e so_publico em scan privado: omitido por inteiro
    let r = executar_todos(
        vec![f("authors", Comportamento::Achados)],
        ctx(vec![], Visibilidade::Privada, &[]),
        T,
    );
    assert!(r.iter().all(|x| x.id != "authors"));
}

#[test]
fn criticas_e_cobertura_preservadas() {
    let r = executar_todos(vec![f("hygiene", Comportamento::Achados)], ctx_simples(), T);
    let z = achar(&r, "hygiene");
    assert_eq!(z.estado, EstadoValidador::ComCriticas);
    assert_eq!(z.criticas.len(), 1);
    assert_eq!(z.cobertura.itens_varridos, 7);
    assert_eq!(z.nao_verificados, vec![nv("hygiene")]);
    assert_eq!(z.ferramenta, "repo-guard");
}

#[test]
fn ordem_esperados_depois_extras_por_id() {
    let r = executar_todos(
        vec![
            f("zz", Comportamento::Achados),
            f("aa", Comportamento::Achados),
            f("patterns", Comportamento::Achados),
        ],
        ctx_simples(),
        T,
    );
    let ids: Vec<&str> = r.iter().map(|x| x.id.as_str()).collect();
    let pos = |i: &str| ids.iter().position(|x| *x == i).unwrap();
    assert!(pos("secrets") < pos("patterns"));
    assert!(pos("patterns") < pos("sast"));
    assert_eq!(&ids[ids.len() - 2..], &["aa", "zz"]);
}

#[test]
fn tabela_de_esperados() {
    assert_eq!(VALIDADORES_ESPERADOS.len(), 20);
    let a = esperado("authors").unwrap();
    assert!(a.so_publico);
    assert_eq!(a.categoria, Categoria::Publicacao);
    assert_eq!(
        esperado("actions").unwrap().stack,
        Some(Stack::GithubActions)
    );
    assert_eq!(
        esperado("android-build").unwrap().stack,
        Some(Stack::Android)
    );
    assert_eq!(
        esperado("hygiene").unwrap().categoria,
        Categoria::Administrativa
    );
    assert!(esperado("segred").is_none());
}

#[test]
fn panico_em_versao_vira_nao_verificado() {
    let r = executar_todos(
        vec![
            f("zeta", Comportamento::PanicoNaVersao),
            f("loose-suppressions", Comportamento::Achados),
        ],
        ctx_simples(),
        T,
    );
    match &achar(&r, "zeta").estado {
        EstadoValidador::NaoVerificado(n) => {
            assert_eq!(n.validador, "zeta");
            assert!(n.motivo.contains("pânico"), "{}", n.motivo);
        }
        e => panic!("esperava NaoVerificado, veio {e:?}"),
    }
    assert_eq!(
        achar(&r, "loose-suppressions").estado,
        EstadoValidador::ComCriticas
    );
}

#[test]
fn filtro_do_gancho_cala_threads_de_validador() {
    use repoguard::validador::deve_imprimir_panico;
    assert!(!deve_imprimir_panico(Some("validador:higiene")));
    assert!(deve_imprimir_panico(Some("main")));
    assert!(deve_imprimir_panico(None));
}

#[test]
fn historico_lento_falha_fechado() {
    use repoguard::scan::{CONFERIR_HISTORICO, OBS_HISTORICO_ESGOTADO, etapa_historico};
    let (mut conferir, mut obs) = (vec![], vec![]);
    let ini = Instant::now();
    etapa_historico(
        || {
            std::thread::sleep(Duration::from_secs(5));
            false
        },
        Duration::from_millis(100),
        &mut conferir,
        &mut obs,
    );
    assert!(ini.elapsed() < Duration::from_secs(3));
    assert_eq!(conferir.len(), 1);
    assert_eq!(conferir[0].o_que, CONFERIR_HISTORICO);
    assert_eq!(conferir[0].validador, "escopo");
    assert_eq!(obs, vec![OBS_HISTORICO_ESGOTADO.to_string()]);
}

#[test]
fn dois_panicos_em_id_nao_se_sobrescrevem() {
    let r = executar_todos(
        vec![
            f("a", Comportamento::PanicoNoId),
            f("b", Comportamento::PanicoNoId),
        ],
        ctx_simples(),
        T,
    );
    let ids: Vec<&str> = r
        .iter()
        .filter(|x| {
            matches!(x.estado, EstadoValidador::NaoVerificado(_))
                && x.id.starts_with("desconhecido#")
        })
        .map(|x| x.id.as_str())
        .collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
    assert_ne!(ids[0], ids[1]);
}

#[test]
fn ids_implementados_sao_unicos_e_esperados() {
    let todos = repoguard::conectores::todos();
    let ids: Vec<_> = todos.iter().map(|v| v.id()).collect();
    let unicos: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(ids.len(), unicos.len());
    assert!(ids.iter().all(|id| esperado(id).is_some()));
}
/// Validador falso que devolve as críticas dadas, com cobertura.
struct Emissor {
    id: &'static str,
    criticas: Vec<Critica>,
}

impl Validador for Emissor {
    fn id(&self) -> &'static str {
        self.id
    }
    fn aplica(&self, _: &Contexto) -> bool {
        true
    }
    fn executar(&self, _: &Contexto) -> Result<SaidaValidador, String> {
        Ok(SaidaValidador {
            criticas: self.criticas.clone(),
            cobertura: Cobertura {
                itens_varridos: 3,
                fora: vec![],
            },
            nao_verificados: vec![],
            conferir_a_mao: vec![],
        })
    }
}

#[test]
fn critica_de_regra_alheia_vira_nao_verificado() {
    let emissor = Emissor {
        id: "hygiene",
        criticas: vec![
            critica_de("secrets.secret-in-code"),
            critica_de("nao.existe"),
            critica_de("hygiene.missing-readme"),
        ],
    };
    let r = executar_todos(vec![Box::new(emissor)], ctx_simples(), T);
    let h = achar(&r, "hygiene");
    let regras: Vec<&str> = h.criticas.iter().map(|c| c.regra.as_str()).collect();
    assert_eq!(regras, vec!["hygiene.missing-readme"]);
    assert_eq!(h.estado, EstadoValidador::ComCriticas);
    let fora: Vec<&NaoVerificado> = h
        .nao_verificados
        .iter()
        .filter(|n| n.o_que == "crítica fora do dono")
        .collect();
    assert_eq!(fora.len(), 2, "{:?}", h.nao_verificados);
    assert_eq!(fora[0].validador, "hygiene");
    assert_eq!(
        fora[0].motivo,
        "erro interno: a regra secrets.secret-in-code não pertence a hygiene"
    );
    assert_eq!(
        fora[1].motivo,
        "erro interno: a regra nao.existe não pertence a hygiene"
    );
}

#[test]
fn critica_de_familia_do_dono_e_aceita() {
    let emissor = Emissor {
        id: "patterns",
        criticas: vec![critica_de("patterns.regra-do-scanner")],
    };
    let r = executar_todos(vec![Box::new(emissor)], ctx_simples(), T);
    let p = achar(&r, "patterns");
    assert_eq!(p.criticas.len(), 1);
    assert!(p.nao_verificados.is_empty(), "{:?}", p.nao_verificados);
}

#[test]
fn termo_privado_e_aceito_de_arquivos_proibidos() {
    let emissor = Emissor {
        id: "forbidden-files",
        criticas: vec![critica_de("personal-data.private-term")],
    };
    let r = executar_todos(vec![Box::new(emissor)], ctx_simples(), T);
    let a = achar(&r, "forbidden-files");
    assert_eq!(a.criticas.len(), 1);
    assert!(a.nao_verificados.is_empty(), "{:?}", a.nao_verificados);
}

#[test]
fn criticas_repetidas_viram_uma() {
    let mut outra_linha = critica_de("hygiene.missing-readme");
    outra_linha.local.linha = Some(2);
    let mut outra_evidencia = critica_de("hygiene.missing-readme");
    outra_evidencia.evidencia = Evidencia::texto("outra");
    let emissor = Emissor {
        id: "hygiene",
        criticas: vec![
            critica_de("hygiene.missing-readme"),
            critica_de("hygiene.missing-readme"),
            outra_linha,
            outra_evidencia,
        ],
    };
    let r = executar_todos(vec![Box::new(emissor)], ctx_simples(), T);
    let h = achar(&r, "hygiene");
    // Igual em (regra, grupo, arquivo, linha, commit) vira uma, mesmo com evidência diferente;
    // fica a primeira.
    assert_eq!(h.criticas.len(), 2, "{:?}", h.criticas);
    assert_eq!(h.criticas[0].evidencia.como_str(), "e");
    assert_eq!(h.criticas[1].local.linha, Some(2));
}

/// Validador falso que devolve itens de `conferir_a_mao` com o `validador` que quiser.
struct Impostor;

impl Validador for Impostor {
    fn id(&self) -> &'static str {
        "hygiene"
    }
    fn aplica(&self, _: &Contexto) -> bool {
        true
    }
    fn executar(&self, _: &Contexto) -> Result<SaidaValidador, String> {
        let item = |validador: &str| repoguard::modelo::ConferirAMao {
            validador: validador.to_string(),
            o_que: "algo".to_string(),
            motivo: "porque".to_string(),
            arquivo: None,
            linha: None,
        };
        Ok(SaidaValidador {
            criticas: vec![],
            cobertura: Cobertura {
                itens_varridos: 1,
                fora: vec![],
            },
            nao_verificados: vec![],
            conferir_a_mao: vec![
                item(repoguard::modelo::VALIDADOR_ESCOPO),
                item("secrets"),
                item(""),
            ],
        })
    }
}

#[test]
fn conferir_a_mao_sempre_leva_o_id_do_validador() {
    let r = executar_todos(vec![Box::new(Impostor)], ctx_simples(), T);
    let h = achar(&r, "hygiene");
    assert_eq!(h.conferir_a_mao.len(), 3);
    assert!(
        h.conferir_a_mao.iter().all(|c| c.validador == "hygiene"),
        "{:?}",
        h.conferir_a_mao
    );
}
