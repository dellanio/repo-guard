use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::i18n::{Idioma, Msg, msg};
use repoguard::modelo::{
    Categoria, Cobertura, Critica, Evidencia, Grupo, Local, NaoVerificado, Nivel, Perfil, Texto,
    Visibilidade,
};
use repoguard::stack::Stack;
use repoguard::validador::{
    Contexto, EstadoValidador, ResultadoValidador, SaidaValidador, VALIDADORES_ESPERADOS,
    Validador, esperado, executar_todos, pedir_mais_tempo,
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
    ParcialSemVarrer,
    NaoAplica,
    PanicoNaVersao,
    PanicoNoId,
    /// Três vulnerabilidades de pacotes diferentes no mesmo lockfile (sem linha).
    TresCves,
    /// O mesmo achado, idêntico e sem linha, emitido duas vezes.
    AchadoRepetidoSemLinha,
    /// Dois achados do mesmo arquivo e da mesma linha, com evidências diferentes.
    DoisNaMesmaLinha,
    /// Pede `0` ms de tempo a mais e só responde depois de `1` ms.
    PedeMaisTempo(u64, u64),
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
        ajuste: Default::default(),
    }
}

/// Uma vulnerabilidade no `Cargo.lock`, sem linha, como o `dependencies` a emite.
fn cve(pacote: &str, ids: &[&str]) -> Critica {
    let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
    Critica {
        regra: "dependencies.cve".into(),
        nivel_origem: Some(Nivel::Alto),
        local: Local {
            grupo: Grupo::Rastreado,
            arquivo: Some("Cargo.lock".into()),
            linha: None,
            commit: None,
        },
        evidencia: Evidencia::dependencia(
            format!("{pacote} 1.0.0 (crates.io): {}", ids.join(", ")),
            pacote,
            ids,
        ),
        ferramenta: "osv-scanner".into(),
        ajuste: Default::default(),
    }
}

fn nv(id: &str) -> NaoVerificado {
    NaoVerificado {
        validador: id.into(),
        o_que: Texto::literal("parte"),
        motivo: msg::history_err_read_commit("m"),
        como_resolver: msg::validator_fix_cause(),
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
    fn executar(&self, _: &Contexto) -> Result<SaidaValidador, Msg> {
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
            Comportamento::ParcialSemVarrer => Ok(SaidaValidador {
                criticas: vec![],
                cobertura: Cobertura::default(),
                nao_verificados: vec![NaoVerificado {
                    validador: self.id.into(),
                    o_que: Texto::literal("build.gradle.kts"),
                    motivo: msg::dependencies_lockfile_missing(),
                    como_resolver: msg::dependencies_fix_lockfile_gradle(),
                }],
                conferir_a_mao: vec![],
            }),
            Comportamento::TresCves => Ok(SaidaValidador {
                criticas: vec![
                    cve("lodash", &["CVE-2020-8203", "GHSA-p6mc-m468-83gw"]),
                    cve("minimist", &["CVE-2021-44906"]),
                    cve("lodash", &["CVE-2021-23337"]),
                ],
                cobertura: Cobertura {
                    itens_varridos: 1,
                    fora: vec![],
                },
                nao_verificados: vec![],
                conferir_a_mao: vec![],
            }),
            Comportamento::AchadoRepetidoSemLinha => Ok(SaidaValidador {
                criticas: vec![cve("lodash", &["CVE-2020-8203"]); 2],
                cobertura: Cobertura {
                    itens_varridos: 1,
                    fora: vec![],
                },
                nao_verificados: vec![],
                conferir_a_mao: vec![],
            }),
            Comportamento::DoisNaMesmaLinha => {
                let mut a = critica_de(&regra_de(self.id));
                let mut b = a.clone();
                a.evidencia = Evidencia::texto("primeiro");
                b.evidencia = Evidencia::texto("segundo");
                Ok(SaidaValidador {
                    criticas: vec![a, b],
                    cobertura: Cobertura {
                        itens_varridos: 1,
                        fora: vec![],
                    },
                    nao_verificados: vec![],
                    conferir_a_mao: vec![],
                })
            }
            Comportamento::Erro(m) => Err(msg::history_err_read_commit(m)),
            Comportamento::Panico => panic!("explodiu"),
            Comportamento::Dorme(ms) => {
                std::thread::sleep(Duration::from_millis(*ms));
                Err(msg::history_err_read_commit("tarde demais"))
            }
            Comportamento::PedeMaisTempo(pede, dorme) => {
                pedir_mais_tempo(Duration::from_millis(*pede));
                std::thread::sleep(Duration::from_millis(*dorme));
                Err(msg::history_err_read_commit("respondeu"))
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
            assert_eq!(n.motivo.chave(), "validator.nothing_scanned");
            assert_eq!(n.validador, "zeta");
            assert_eq!(n.o_que, Texto::Msg(msg::validator_whole()));
        }
        e => panic!("esperava NaoVerificado, veio {e:?}"),
    }
}

#[test]
fn nada_varrido_com_parcial_traz_o_motivo_do_proprio_validador() {
    let r = executar_todos(
        vec![f("zeta", Comportamento::ParcialSemVarrer)],
        ctx_simples(),
        T,
    );
    let v = achar(&r, "zeta");
    match &v.estado {
        EstadoValidador::NaoVerificado(n) => {
            assert_eq!(n.motivo.chave(), "dependencies.lockfile_missing");
            assert_eq!(n.como_resolver.chave(), "dependencies.fix_lockfile_gradle");
            assert_eq!(n.o_que, Texto::Msg(msg::validator_whole()));
        }
        e => panic!("esperava NaoVerificado, veio {e:?}"),
    }
    // A lista parcial continua como está.
    assert_eq!(v.nao_verificados.len(), 1);
    assert_eq!(
        v.nao_verificados[0].motivo.chave(),
        "dependencies.lockfile_missing"
    );
}

#[test]
fn erro_vira_nao_verificado() {
    let r = executar_todos(
        vec![f("zeta", Comportamento::Erro("deu ruim"))],
        ctx_simples(),
        T,
    );
    match &achar(&r, "zeta").estado {
        EstadoValidador::NaoVerificado(n) => {
            assert_eq!(n.motivo, msg::history_err_read_commit("deu ruim"))
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn panico_vira_nao_verificado() {
    let r = executar_todos(vec![f("zeta", Comportamento::Panico)], ctx_simples(), T);
    match &achar(&r, "zeta").estado {
        EstadoValidador::NaoVerificado(n) => {
            // O texto do pânico pode carregar dado do repositório: não vai para o relatório.
            assert_eq!(n.motivo, msg::validator_panic());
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
        EstadoValidador::NaoVerificado(n) => assert_eq!(n.motivo.chave(), "validator.timeout"),
        e => panic!("{e:?}"),
    }
}

/// Desligar uma checagem que se aplicaria não a apaga: ela vira `nao_verificado` inteiro e não roda.
#[test]
fn desligado_vira_nao_verificado_inteiro() {
    let c = ctx(vec![], Visibilidade::Publica, &["zeta", "secrets"]);
    let r = executar_todos(vec![f("zeta", Comportamento::Achados)], c, T);
    for id in ["zeta", "secrets"] {
        let v = achar(&r, id);
        match &v.estado {
            EstadoValidador::NaoVerificado(n) => {
                assert_eq!(n.validador, id);
                assert_eq!(n.o_que, Texto::Msg(msg::validator_whole()));
                assert_eq!(n.motivo.chave(), "validator.disabled");
                assert_eq!(n.como_resolver.chave(), "validator.fix_disabled");
            }
            e => panic!("{id}: esperava NaoVerificado, veio {e:?}"),
        }
        // Desligado não roda: nenhuma crítica nem cobertura do validador falso.
        assert!(v.criticas.is_empty(), "{id}");
        assert_eq!(v.cobertura.itens_varridos, 0, "{id}");
    }
}

/// O que nunca se aplicaria continua `pulado`: só público em repositório privado, stack ausente.
#[test]
fn desligado_que_nao_se_aplicaria_continua_pulado_ou_omitido() {
    // Só público, em repositório privado: omitido por inteiro, desligado ou não.
    let c = ctx(vec![], Visibilidade::Privada, &["authors"]);
    let r = executar_todos(vec![f("authors", Comportamento::Achados)], c, T);
    assert!(r.iter().all(|x| x.id != "authors"));
    // Stack ausente, com o validador implementado: pulado.
    let c = ctx(vec![], Visibilidade::Publica, &["android-manifest"]);
    let r = executar_todos(vec![f("android-manifest", Comportamento::Achados)], c, T);
    assert_eq!(
        achar(&r, "android-manifest").estado,
        EstadoValidador::Pulado(msg::validator_disabled())
    );
    // Stack ausente, sem implementação: nem aparece.
    let c = ctx(vec![], Visibilidade::Publica, &["android-manifest"]);
    let r = executar_todos(vec![], c, T);
    assert!(r.iter().all(|x| x.id != "android-manifest"));
}

/// A deduplicação não junta achados diferentes: três CVEs no mesmo lockfile saem as três.
#[test]
fn tres_cves_no_mesmo_lockfile_saem_as_tres() {
    let r = executar_todos(
        vec![f("dependencies", Comportamento::TresCves)],
        ctx_simples(),
        T,
    );
    let d = achar(&r, "dependencies");
    assert_eq!(d.estado, EstadoValidador::ComCriticas);
    let ev: Vec<String> = d
        .criticas
        .iter()
        .map(|c| c.evidencia.em(Idioma::En))
        .collect();
    assert_eq!(ev.len(), 3, "{ev:?}");
    assert!(ev.iter().any(|e| e.contains("CVE-2020-8203")), "{ev:?}");
    assert!(ev.iter().any(|e| e.contains("CVE-2021-44906")), "{ev:?}");
    assert!(ev.iter().any(|e| e.contains("CVE-2021-23337")), "{ev:?}");
}

/// O achado idêntico e sem linha continua saindo uma vez só.
#[test]
fn achado_igual_sem_linha_sai_uma_vez() {
    let r = executar_todos(
        vec![f("dependencies", Comportamento::AchadoRepetidoSemLinha)],
        ctx_simples(),
        T,
    );
    assert_eq!(achar(&r, "dependencies").criticas.len(), 1);
}

/// Com linha, a chave da deduplicação não muda: mesma regra, arquivo e linha viram uma só.
#[test]
fn com_linha_a_deduplicacao_continua_a_mesma() {
    let r = executar_todos(
        vec![f("hygiene", Comportamento::DoisNaMesmaLinha)],
        ctx_simples(),
        T,
    );
    assert_eq!(achar(&r, "hygiene").criticas.len(), 1);
}

#[test]
fn nao_aplica_vira_pulado() {
    let r = executar_todos(vec![f("zeta", Comportamento::NaoAplica)], ctx_simples(), T);
    assert_eq!(
        achar(&r, "zeta").estado,
        EstadoValidador::Pulado(msg::validator_not_applicable())
    );
}

#[test]
fn esperado_sem_implementacao_vira_nao_verificado() {
    let r = executar_todos(vec![], ctx_simples(), T);
    match &achar(&r, "secrets").estado {
        EstadoValidador::NaoVerificado(n) => {
            assert_eq!(n.motivo.chave(), "validator.not_available");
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
        EstadoValidador::NaoVerificado(n) => {
            assert_eq!(n.motivo.chave(), "validator.not_available")
        }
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
    assert_eq!(VALIDADORES_ESPERADOS.len(), 22);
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
            assert_eq!(n.motivo.chave(), "validator.panic", "{:?}", n.motivo);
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
    use repoguard::scan::etapa_historico;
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
    assert_eq!(
        conferir[0].o_que.codigo(),
        Some("scope.history_only_content")
    );
    assert_eq!(conferir[0].validador, "scope");
    assert_eq!(obs, vec![msg::scan_history_check_timeout()]);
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
    fn executar(&self, _: &Contexto) -> Result<SaidaValidador, Msg> {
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
        .filter(|n| n.o_que.codigo() == Some("validator.foreign_finding"))
        .collect();
    assert_eq!(fora.len(), 2, "{:?}", h.nao_verificados);
    assert_eq!(fora[0].validador, "hygiene");
    assert_eq!(
        fora[0].motivo,
        msg::validator_foreign_rule("secrets.secret-in-code", "hygiene")
    );
    assert_eq!(
        fora[1].motivo,
        msg::validator_foreign_rule("nao.existe", "hygiene")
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
fn owner_denylist_e_aceita_de_arquivos_proibidos() {
    let emissor = Emissor {
        id: "forbidden-files",
        criticas: vec![critica_de("forbidden-files.owner-denylist")],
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
    assert_eq!(h.criticas[0].evidencia.em(Idioma::En), "e");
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
    fn executar(&self, _: &Contexto) -> Result<SaidaValidador, Msg> {
        let item = |validador: &str| repoguard::modelo::ConferirAMao {
            validador: validador.to_string(),
            o_que: Texto::literal("algo"),
            motivo: msg::history_err_read_commit("porque"),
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

/// O validador que sabe que tem mais trabalho pede mais tempo ao executor, e só ele ganha: o outro, que
/// não pede, é cortado no tempo-limite.
#[test]
fn tempo_a_mais_pedido_estende_so_o_limite_de_quem_pede() {
    let r = executar_todos(
        vec![
            f("alfa", Comportamento::PedeMaisTempo(30_000, 600)),
            f("beta", Comportamento::PedeMaisTempo(0, 3_000)),
            f("gama", Comportamento::PedeMaisTempo(100, 3_000)),
        ],
        ctx_simples(),
        Duration::from_millis(200),
    );
    let motivo = |id| match &achar(&r, id).estado {
        EstadoValidador::NaoVerificado(n) => n.motivo.chave(),
        e => panic!("{id}: {e:?}"),
    };
    assert_eq!(motivo("alfa"), "history.err_read_commit");
    assert_eq!(motivo("beta"), "validator.timeout");
    assert_eq!(motivo("gama"), "validator.timeout");
}
