//! Contrato dos validadores e o executor que aplica a regra de cobertura: um validador que não
//! varreu nada, falhou, entrou em pânico ou estourou o tempo é `nao_verificado`, nunca `ok`.

use crate::catalogo;
use crate::config::{ConfigProjeto, Denylist};
use crate::escopo::{Escopo, EstadoHistorico};
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Categoria, Cobertura, ConferirAMao, Critica, NaoVerificado, Perfil, Texto, Visibilidade,
};
use crate::stack::Stack;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Tudo o que um validador pode consultar. Compartilhado como `Arc<Contexto>` entre threads.
pub struct Contexto {
    pub escopo: Escopo,
    pub stacks: Vec<Stack>,
    pub perfil: Perfil,
    pub visibilidade: Visibilidade,
    pub config: ConfigProjeto,
    pub denylist: Option<Denylist>,
}

/// O que um validador devolve quando termina sem falhar.
#[derive(Debug, Default)]
pub struct SaidaValidador {
    pub criticas: Vec<Critica>,
    pub cobertura: Cobertura,
    pub nao_verificados: Vec<NaoVerificado>,
    pub conferir_a_mao: Vec<ConferirAMao>,
}

pub trait Validador: Send + Sync {
    fn id(&self) -> &'static str;
    fn ferramenta(&self) -> &'static str {
        "repo-guard"
    }
    fn versao(&self) -> Option<String> {
        None
    }
    fn aplica(&self, ctx: &Contexto) -> bool;
    /// Motivo do estado `pulado` quando `aplica` devolve `false`.
    fn motivo_nao_aplica(&self) -> Msg {
        msg::validator_not_applicable()
    }
    /// `Err` com o motivo vira `nao_verificado` do validador inteiro.
    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg>;
    /// O que `doctor --check` sabe sem rodar o conector: `Err` se `executar` falharia de saída
    /// (ferramenta, base ou configuração que falta) e, em `nao_verificados`, o que ficaria sem verificar.
    /// Não roda ferramenta, não usa rede e não lê o conteúdo para procurar achados.
    fn conferir_requisitos(&self, _ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        Ok(requisitos_com(Vec::new()))
    }
    /// O "como resolver" de um `Err` de `executar` com este motivo.
    fn como_resolver_falha(&self, _motivo: &Msg) -> Msg {
        msg::validator_fix_cause()
    }
}

/// A saída de `conferir_requisitos` de um conector que roda, com as lacunas já sabidas.
pub fn requisitos_com(nao_verificados: Vec<NaoVerificado>) -> SaidaValidador {
    let mut saida = SaidaValidador {
        nao_verificados,
        ..Default::default()
    };
    // Um item simbólico: sem nenhum, o executor daria o conector por não verificado.
    saida.cobertura.itens_varridos = 1;
    saida
}

/// O item de histórico que um conector que lê o histórico deixa sem verificar neste escopo.
/// `com_notas` é o dos que também leem as Git Notes, cujo motivo no clone raso as cita.
pub fn lacunas_de_historico(id: &str, escopo: &Escopo, com_notas: bool) -> Vec<NaoVerificado> {
    let (motivo, como_resolver) = match &escopo.historico {
        EstadoHistorico::Completo(_) => return Vec::new(),
        EstadoHistorico::Raso if com_notas => (
            msg::history_shallow_with_notes(),
            msg::history_fix_shallow(),
        ),
        EstadoHistorico::Raso => (msg::history_shallow(), msg::history_fix_shallow()),
        EstadoHistorico::SemGit => (msg::history_no_git(), msg::history_fix_no_git()),
    };
    vec![NaoVerificado {
        validador: id.to_string(),
        o_que: Texto::Msg(msg::scope_history()),
        motivo,
        como_resolver,
    }]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EstadoValidador {
    Ok,
    ComCriticas,
    NaoVerificado(NaoVerificado),
    Pulado(Msg),
}

#[derive(Clone, Debug)]
pub struct ResultadoValidador {
    pub id: String,
    pub ferramenta: String,
    pub versao: Option<String>,
    pub estado: EstadoValidador,
    pub duracao_ms: u64,
    pub cobertura: Cobertura,
    pub nao_verificados: Vec<NaoVerificado>,
    pub criticas: Vec<Critica>,
    pub conferir_a_mao: Vec<ConferirAMao>,
}

/// Estado de um conector no `conector.yml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Estado {
    Ativo,
    /// Previsto e ainda não construído: aparece como `nao_verificado` "ainda não disponível".
    Planejado,
}

/// Um validador que a versão final do produto deve ter. A lista é gerada no build a partir dos
/// `conector.yml` (§4.2).
#[derive(Debug)]
pub struct Esperado {
    pub id: &'static str,
    /// `None` = universal.
    pub stack: Option<Stack>,
    pub so_publico: bool,
    /// A que resumo pesa um `nao_verificado` deste validador.
    pub categoria: Categoria,
    pub estado: Estado,
    /// Ferramentas externas do manifesto de que o conector precisa.
    pub ferramentas: &'static [&'static str],
}

/// Validadores esperados, na ordem do relatório (campo `ordem` do `conector.yml`).
pub use crate::conectores::gerado::ESPERADOS as VALIDADORES_ESPERADOS;

/// Por que um validador esperado roda ou não. Única fonte da decisão, usada pelo executor e pelo `detect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aplicabilidade {
    /// Só vale em repositório público e a visibilidade efetiva não é pública.
    SoPublico,
    /// A stack do validador não foi detectada.
    StackAusente,
    /// Está em `desligados` na configuração.
    Desligado,
    /// Aplicável, mas a versão atual não traz o validador (ou o conector está `planejado`).
    NaoImplementado,
    Roda,
}

/// Decide a aplicabilidade nesta ordem: só público, stack ausente, desligado, não implementado, roda.
pub fn aplicabilidade(
    e: &Esperado,
    stacks: &[Stack],
    visibilidade: Visibilidade,
    cfg: &ConfigProjeto,
    implementado: bool,
) -> Aplicabilidade {
    if e.so_publico && visibilidade != Visibilidade::Publica {
        Aplicabilidade::SoPublico
    } else if e.stack.is_some_and(|s| !stacks.contains(&s)) {
        Aplicabilidade::StackAusente
    } else if desligado(cfg, e.id) {
        Aplicabilidade::Desligado
    } else if !implementado || e.estado == Estado::Planejado {
        Aplicabilidade::NaoImplementado
    } else {
        Aplicabilidade::Roda
    }
}

fn desligado(cfg: &ConfigProjeto, id: &str) -> bool {
    cfg.desligados.iter().any(|d| d == id)
}

pub fn esperado(id: &str) -> Option<&'static Esperado> {
    VALIDADORES_ESPERADOS.iter().find(|x| x.id == id)
}

/// O validador desligado que se aplicaria: não roda e não vira `ok` nem `pulado`. Sair da configuração
/// não é prova de que a checagem foi feita (um pull request pode trazer o `disabled:`).
fn desligado_nao_verificado(id: &str) -> ResultadoValidador {
    let nv = nao_verificado_inteiro(id, msg::validator_disabled(), msg::validator_fix_disabled());
    resultado_base(
        (id.to_string(), "repo-guard".to_string(), None),
        EstadoValidador::NaoVerificado(nv),
        Instant::now(),
    )
}

fn nao_verificado_inteiro(id: &str, motivo: Msg, como_resolver: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: id.to_string(),
        o_que: Texto::Msg(msg::validator_whole()),
        motivo,
        como_resolver,
    }
}

/// Tira da lista as críticas cuja regra não está no catálogo ou tem outro dono (§4.2, "Dono único").
/// Nada some calado: cada regra alheia vira um `nao_verificado` do validador, um por regra.
fn separar_criticas_alheias(id: &str, criticas: &mut Vec<Critica>) -> Vec<NaoVerificado> {
    let mut alheias: Vec<String> = Vec::new();
    criticas.retain(|c| {
        let do_dono = catalogo::buscar(&c.regra).is_some_and(|r| r.dono == id);
        if !do_dono && !alheias.contains(&c.regra) {
            alheias.push(c.regra.clone());
        }
        do_dono
    });
    alheias
        .into_iter()
        .map(|regra| NaoVerificado {
            validador: id.to_string(),
            o_que: Texto::Msg(msg::validator_foreign_finding()),
            motivo: msg::validator_foreign_rule(regra, id),
            como_resolver: msg::validator_report_foreign_rule(),
        })
        .collect()
}

/// Críticas iguais em `(regra, grupo, arquivo, linha, commit)` viram uma só; fica a primeira. Sem linha,
/// a evidência (e, numa dependência, o pacote e os ids) também entra na chave: sem ela, duas
/// vulnerabilidades diferentes no mesmo lockfile (ou dois achados diferentes no mesmo arquivo) virariam
/// uma só e o resto sumiria do relatório.
fn deduplicar(criticas: &mut Vec<Critica>) {
    type Dependencia = (String, Vec<String>);
    let mut vistas = HashSet::new();
    criticas.retain(|c| {
        let (evidencia, dependencia): (Option<String>, Option<Dependencia>) =
            if c.local.linha.is_none() {
                (
                    Some(c.evidencia.para_id()),
                    c.evidencia
                        .da_dependencia()
                        .map(|(pacote, ids)| (pacote.to_string(), ids.to_vec())),
                )
            } else {
                (None, None)
            };
        // Dois hosts na mesma linha são dois achados: um waiver aceita um só.
        vistas.insert((
            c.evidencia.do_host().map(str::to_string),
            c.regra.clone(),
            c.local.grupo,
            c.local.arquivo.clone(),
            c.local.linha,
            c.local.commit.clone(),
            evidencia,
            dependencia,
        ))
    });
}

/// Identidade lida do validador: id, ferramenta e versão.
type Ident = (String, String, Option<String>);

enum Mensagem {
    NaoAplica(Msg),
    /// O erro vem com o motivo e o "como resolver".
    Saida(Result<SaidaValidador, (Msg, Msg)>),
    Panico(String),
}

/// Lê id, ferramenta e versão um a um, cada leitura com seu `catch_unwind`. O que entrar em pânico fica
/// com o valor padrão (o id do `Esperado` que o executor está processando) e o primeiro pânico é devolvido.
fn ler_identidade(v: &dyn Validador, id_esperado: &str) -> (Ident, Option<String>) {
    let mut primeiro = None;
    let mut anota = |p: Box<dyn std::any::Any + Send>| {
        primeiro.get_or_insert_with(|| texto_do_panico(p));
    };
    let id = catch_unwind(AssertUnwindSafe(|| v.id().to_string())).unwrap_or_else(|p| {
        anota(p);
        id_esperado.to_string()
    });
    let ferramenta =
        catch_unwind(AssertUnwindSafe(|| v.ferramenta().to_string())).unwrap_or_else(|p| {
            anota(p);
            "repo-guard".to_string()
        });
    let versao = catch_unwind(AssertUnwindSafe(|| v.versao())).unwrap_or_else(|p| {
        anota(p);
        None
    });
    ((id, ferramenta, versao), primeiro)
}

/// Decide se o gancho de pânico imprime a linha genérica. Pânico em thread de validador não imprime:
/// o executor já o captura e o transforma em `nao_verificado`.
pub fn deve_imprimir_panico(nome_da_thread: Option<&str>) -> bool {
    !nome_da_thread.is_some_and(|n| n.starts_with("validador:"))
}

fn texto_do_panico(p: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "no message".to_string()
    }
}

/// `true` com a variável `REPOGUARD_DEBUG` preenchida: só então o texto de um pânico é mostrado.
pub fn depuracao() -> bool {
    std::env::var_os("REPOGUARD_DEBUG").is_some_and(|v| !v.is_empty())
}

/// Motivo do não verificado de um validador que entrou em pânico. O texto do pânico pode carregar dado
/// do repositório (um trecho lido, um caminho), então só entra com `REPOGUARD_DEBUG`.
fn motivo_do_panico(texto: &str) -> Msg {
    if depuracao() {
        msg::validator_panic_with_text(texto)
    } else {
        msg::validator_panic()
    }
}

fn resultado_base(ident: Ident, estado: EstadoValidador, ini: Instant) -> ResultadoValidador {
    let (id, ferramenta, versao) = ident;
    ResultadoValidador {
        id,
        ferramenta,
        versao,
        estado,
        duracao_ms: ini.elapsed().as_millis() as u64,
        cobertura: Cobertura::default(),
        nao_verificados: vec![],
        criticas: vec![],
        conferir_a_mao: vec![],
    }
}

fn pulado(id: &str, motivo: Msg) -> ResultadoValidador {
    ResultadoValidador {
        id: id.to_string(),
        ferramenta: "repo-guard".to_string(),
        versao: None,
        estado: EstadoValidador::Pulado(motivo),
        duracao_ms: 0,
        cobertura: Cobertura::default(),
        nao_verificados: vec![],
        criticas: vec![],
        conferir_a_mao: vec![],
    }
}

fn aplicar_mensagem(ident: Ident, msg: Mensagem, ini: Instant) -> ResultadoValidador {
    let id = ident.0.clone();
    let id = id.as_str();
    match msg {
        Mensagem::NaoAplica(motivo) => resultado_base(ident, EstadoValidador::Pulado(motivo), ini),
        Mensagem::Panico(m) => resultado_base(
            ident,
            EstadoValidador::NaoVerificado(nao_verificado_inteiro(
                id,
                motivo_do_panico(&m),
                msg::validator_report_incomplete(),
            )),
            ini,
        ),
        Mensagem::Saida(Err((motivo, como_resolver))) => resultado_base(
            ident,
            EstadoValidador::NaoVerificado(nao_verificado_inteiro(id, motivo, como_resolver)),
            ini,
        ),
        Mensagem::Saida(Ok(mut s)) => {
            // O item de `conferir_a_mao` é sempre do validador que o emitiu: nenhum conector pode se
            // passar pelo núcleo (`"scope"`) e escapar do teto do veredito.
            for c in &mut s.conferir_a_mao {
                c.validador = id.to_string();
            }
            let fora_do_dono = separar_criticas_alheias(id, &mut s.criticas);
            deduplicar(&mut s.criticas);
            let estado = if !s.criticas.is_empty() {
                EstadoValidador::ComCriticas
            } else if s.cobertura.itens_varridos == 0 {
                // Nada varrido e o próprio validador já disse por quê (itens parciais, antes de somar os
                // `fora_do_dono`): o título do validador inteiro herda o motivo e a instrução do primeiro
                // item, em vez do genérico "nada foi varrido". A lista parcial segue intacta.
                let (motivo, como_resolver) = match s.nao_verificados.first() {
                    Some(primeiro) => (primeiro.motivo.clone(), primeiro.como_resolver.clone()),
                    None => (
                        msg::validator_nothing_scanned(),
                        msg::validator_check_covered_files(),
                    ),
                };
                EstadoValidador::NaoVerificado(nao_verificado_inteiro(id, motivo, como_resolver))
            } else {
                EstadoValidador::Ok
            };
            let mut r = resultado_base(ident, estado, ini);
            r.cobertura = s.cobertura;
            r.nao_verificados = s.nao_verificados;
            r.nao_verificados.extend(fora_do_dono);
            r.criticas = s.criticas;
            r.conferir_a_mao = s.conferir_a_mao;
            r
        }
    }
}

thread_local! {
    /// Onde a thread de um validador deixa o tempo a mais que pede, em milissegundos.
    static PEDIDOS_DE_TEMPO: RefCell<Option<Arc<AtomicU64>>> = const { RefCell::new(None) };
}

/// Os pedidos de [`pedir_mais_tempo`] desta thread passam a ser somados em `em`, em milissegundos.
pub fn receber_pedidos_de_tempo(em: Arc<AtomicU64>) {
    PEDIDOS_DE_TEMPO.with(|p| *p.borrow_mut() = Some(em));
}

/// O validador que descobre, já rodando, que o trabalho é maior pede tempo além do tempo-limite do
/// executor. Vale só para ele, e quanto pedir é dele limitar. Fora de um executor, não faz nada.
pub fn pedir_mais_tempo(quanto: Duration) {
    PEDIDOS_DE_TEMPO.with(|p| {
        if let Some(em) = p.borrow().as_ref() {
            em.fetch_add(quanto.as_millis() as u64, Ordering::SeqCst);
        }
    });
}

/// Roda os validadores em paralelo (uma thread cada) e aplica a regra de cobertura.
/// A ordem do resultado é a de `VALIDADORES_ESPERADOS`, depois os demais por id.
pub fn executar_todos(
    impls: Vec<Box<dyn Validador>>,
    ctx: Arc<Contexto>,
    timeout: Duration,
) -> Vec<ResultadoValidador> {
    let mut resultados: HashMap<String, ResultadoValidador> = HashMap::new();
    let mut implementados: Vec<String> = Vec::new();
    let mut pendentes = Vec::new();

    for (indice, v) in impls.into_iter().enumerate() {
        // Falha ao ler o id aqui (fora da thread) é rara; o id de reserva é único por posição para que
        // nenhum resultado sobrescreva outro.
        let id = catch_unwind(AssertUnwindSafe(|| v.id().to_string()))
            .unwrap_or_else(|_| format!("desconhecido#{indice}"));
        let id = id.as_str();
        implementados.push(id.to_string());
        // Implementado: "só público", stack ausente e "desligado" decidem aqui; o resto fica a cargo do
        // `aplica`.
        let aplicab = esperado(id)
            .map(|x| aplicabilidade(x, &ctx.stacks, ctx.visibilidade, &ctx.config, true));
        if aplicab == Some(Aplicabilidade::SoPublico) {
            continue;
        }
        if desligado(&ctx.config, id) {
            // Stack ausente continua `pulado`; o que se aplicaria e foi desligado é `nao_verificado`.
            let r = if aplicab == Some(Aplicabilidade::StackAusente) {
                pulado(id, msg::validator_disabled())
            } else {
                desligado_nao_verificado(id)
            };
            resultados.insert(id.to_string(), r);
            continue;
        }
        let v: Arc<dyn Validador> = Arc::from(v);
        let (tx, rx) = mpsc::channel();
        let ini = Instant::now();
        let (vt, ct) = (Arc::clone(&v), Arc::clone(&ctx));
        let id_esperado = id.to_string();
        let ident_pronta: Arc<Mutex<Option<Ident>>> = Arc::new(Mutex::new(None));
        let (ident_t, id_t) = (Arc::clone(&ident_pronta), id_esperado.clone());
        let a_mais = Arc::new(AtomicU64::new(0));
        let a_mais_t = Arc::clone(&a_mais);
        let spawn = std::thread::Builder::new()
            .name(format!("validador:{id}"))
            .spawn(move || {
                receber_pedidos_de_tempo(a_mais_t);
                // id, ferramenta e versão são lidos aqui dentro: pânico neles vira `nao_verificado`.
                let (ident, panico_ident) = ler_identidade(vt.as_ref(), &id_t);
                if let Ok(mut g) = ident_t.lock() {
                    *g = Some(ident);
                }
                let msg = match panico_ident {
                    Some(m) => Mensagem::Panico(m),
                    None => {
                        let r = catch_unwind(AssertUnwindSafe(|| {
                            if vt.aplica(&ct) {
                                Mensagem::Saida(vt.executar(&ct).map_err(|m| {
                                    let como = vt.como_resolver_falha(&m);
                                    (m, como)
                                }))
                            } else {
                                Mensagem::NaoAplica(vt.motivo_nao_aplica())
                            }
                        }));
                        r.unwrap_or_else(|p| Mensagem::Panico(texto_do_panico(p)))
                    }
                };
                let _ = tx.send(msg);
            });
        if let Err(e) = spawn {
            let ident = (id_esperado.clone(), "repo-guard".to_string(), None);
            resultados.insert(
                id_esperado.clone(),
                resultado_base(
                    ident,
                    EstadoValidador::NaoVerificado(nao_verificado_inteiro(
                        &id_esperado,
                        msg::validator_thread_failed(e),
                        msg::validator_report_incomplete(),
                    )),
                    ini,
                ),
            );
            continue;
        }
        pendentes.push((id_esperado, ident_pronta, rx, ini, a_mais));
    }

    for (id_esperado, ident_pronta, rx, ini, a_mais) in pendentes {
        // O tempo a mais é lido de novo a cada vez que o prazo vence: o validador pode tê-lo pedido
        // enquanto se esperava.
        let recebido = loop {
            let limite = timeout + Duration::from_millis(a_mais.load(Ordering::SeqCst));
            match rx.recv_timeout(limite.saturating_sub(ini.elapsed())) {
                Err(mpsc::RecvTimeoutError::Timeout)
                    if ini.elapsed()
                        < timeout + Duration::from_millis(a_mais.load(Ordering::SeqCst)) => {}
                r => break r,
            }
        };
        let ident = ident_pronta
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| (id_esperado.clone(), "repo-guard".to_string(), None));
        let r = match recebido {
            Ok(msg) => aplicar_mensagem(ident, msg, ini),
            Err(mpsc::RecvTimeoutError::Timeout) => resultado_base(
                ident,
                EstadoValidador::NaoVerificado(nao_verificado_inteiro(
                    &id_esperado,
                    msg::validator_timeout(),
                    msg::validator_rerun_with_more_time(),
                )),
                ini,
            ),
            Err(mpsc::RecvTimeoutError::Disconnected) => resultado_base(
                ident,
                EstadoValidador::NaoVerificado(nao_verificado_inteiro(
                    &id_esperado,
                    motivo_do_panico("thread ended without a result"),
                    msg::validator_report_incomplete(),
                )),
                ini,
            ),
        };
        resultados.insert(r.id.clone(), r);
    }

    let mut saida = Vec::new();
    for esp in VALIDADORES_ESPERADOS {
        if let Some(r) = resultados.remove(esp.id) {
            saida.push(r);
            continue;
        }
        if implementados.iter().any(|i| i == esp.id) {
            continue; // implementado mas omitido (so_publico em scan privado)
        }
        match aplicabilidade(esp, &ctx.stacks, ctx.visibilidade, &ctx.config, false) {
            Aplicabilidade::StackAusente | Aplicabilidade::SoPublico => continue,
            Aplicabilidade::Desligado => {
                saida.push(desligado_nao_verificado(esp.id));
                continue;
            }
            Aplicabilidade::NaoImplementado | Aplicabilidade::Roda => {}
        }
        let mut r = pulado(esp.id, msg::validator_not_available());
        r.estado = EstadoValidador::NaoVerificado(nao_verificado_inteiro(
            esp.id,
            msg::validator_not_available(),
            msg::validator_update_when_released(),
        ));
        saida.push(r);
    }
    let mut extras: Vec<ResultadoValidador> = resultados.into_values().collect();
    extras.sort_by(|a, b| a.id.cmp(&b.id));
    saida.extend(extras);
    saida
}
