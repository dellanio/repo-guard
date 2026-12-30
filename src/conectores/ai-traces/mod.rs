//! Validador `ai-traces` (§4.4, `rastro-ia`): conversas com IA e marcas de sessão de agente na árvore,
//! nos blobs do histórico, nas mensagens de commit e de tag anotada e nas Git Notes.
//!
//! A evidência é só o marcador, com a parte variável mascarada: a conversa nunca sai daqui. O SHA-256
//! da linha serve só para deduplicar em memória.

pub mod detectores;

use crate::escopo::{Escopo, EstadoHistorico};
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto,
    Visibilidade,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use crate::validador::{lacunas_de_historico, requisitos_com};
use detectores::{Achado, NOTE, TRAILER, detectar_arquivo, detectar_conteudo, detectar_mensagem};
use std::collections::{BTreeMap, HashSet};
use std::ops::ControlFlow;

const ID: &str = "ai-traces";
const LIMITE_POR_REGRA: usize = 200;
const REGRA_NOTES: &str = "ai-traces.git-notes";
const REGRA_MENSAGEM: &str = "ai-traces.commit-message";

pub struct RastroIa;

/// Onde o texto varrido está e como os achados de conteúdo são renomeados ali.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fonte {
    Arvore,
    Blob,
    Mensagem,
    Nota,
}

impl Fonte {
    /// Regra final de um achado: nas notas vira `git-notes`, nas mensagens `commit-message`. Trailer e
    /// nota de conversa ficam como estão, porque são só públicas.
    fn regra(self, a: &Achado) -> &'static str {
        if a.regra == TRAILER || a.regra == NOTE {
            return a.regra;
        }
        match self {
            Fonte::Nota => REGRA_NOTES,
            Fonte::Mensagem => REGRA_MENSAGEM,
            Fonte::Arvore | Fonte::Blob => a.regra,
        }
    }
}

#[derive(Default)]
struct Acumulador {
    publico: bool,
    criticas: Vec<Critica>,
    por_regra: BTreeMap<&'static str, usize>,
    excedente: BTreeMap<&'static str, u64>,
    /// (regra, SHA-256 da linha) já vistos.
    vistos: HashSet<(&'static str, [u8; 32])>,
    /// (regra, arquivo, linha) já vistos na árvore.
    linhas_da_arvore: HashSet<(&'static str, String, u32)>,
    itens_varridos: u64,
    fora: Vec<ItemFora>,
}

impl Acumulador {
    fn registrar(&mut self, achados: Vec<Achado>, fonte: Fonte, local: &Local) {
        for a in achados {
            if !self.publico && (a.regra == TRAILER || a.regra == NOTE) {
                continue;
            }
            let regra = fonte.regra(&a);
            if fonte == Fonte::Arvore {
                let chave = (regra, local.arquivo.clone().unwrap_or_default(), a.linha);
                if !self.linhas_da_arvore.insert(chave) {
                    continue;
                }
                self.vistos.insert((regra, a.chave));
            } else if !self.vistos.insert((regra, a.chave)) {
                continue;
            }
            let n = self.por_regra.entry(regra).or_default();
            if *n >= LIMITE_POR_REGRA {
                *self.excedente.entry(regra).or_default() += 1;
                continue;
            }
            *n += 1;
            self.criticas.push(Critica {
                regra: regra.to_string(),
                nivel_origem: None,
                local: Local {
                    linha: Some(a.linha),
                    ..local.clone()
                },
                evidencia: Evidencia::texto(a.evidencia),
                ferramenta: "repo-guard".to_string(),
                ajuste: Default::default(),
            });
        }
    }

    fn conteudo(&mut self, bytes: &[u8], fonte: Fonte, local: Local) {
        self.itens_varridos += 1;
        let achados = detectar_arquivo(local.arquivo.as_deref(), bytes);
        self.registrar(achados, fonte, &local);
    }

    fn mensagem(&mut self, texto: &str, commit: String) {
        self.itens_varridos += 1;
        let local = Local {
            grupo: Grupo::Historico,
            arquivo: None,
            linha: None,
            commit: Some(commit),
        };
        self.registrar(detectar_mensagem(texto.as_bytes()), Fonte::Mensagem, &local);
    }
}

fn nv_historico(motivo: Msg, como_resolver: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::Msg(msg::scope_history()),
        motivo,
        como_resolver,
    }
}

fn varrer_arvore(escopo: &Escopo, acc: &mut Acumulador) {
    let grupos = [
        (Grupo::Rastreado, &escopo.rastreados),
        (Grupo::NaoRastreado, &escopo.nao_rastreados),
    ];
    for (grupo, caminhos) in grupos {
        for caminho in caminhos {
            let Some(bytes) = escopo.ler(caminho) else {
                acc.fora.push(ItemFora {
                    o_que: Texto::literal(caminho.clone()),
                    motivo: msg::coverage_unreadable(),
                });
                continue;
            };
            let local = Local {
                grupo,
                arquivo: Some(caminho.clone()),
                linha: None,
                commit: None,
            };
            acc.conteudo(&bytes, Fonte::Arvore, local);
        }
    }
}

fn varrer_historico(escopo: &Escopo, acc: &mut Acumulador, saida: &mut SaidaValidador) {
    let h = match &escopo.historico {
        EstadoHistorico::Raso => {
            saida.nao_verificados.push(nv_historico(
                msg::history_shallow(),
                msg::history_fix_shallow(),
            ));
            return;
        }
        EstadoHistorico::SemGit => {
            saida.nao_verificados.push(nv_historico(
                msg::history_no_git(),
                msg::history_fix_no_git(),
            ));
            return;
        }
        EstadoHistorico::Completo(h) => h,
    };

    acc.fora.extend(h.fora().iter().cloned());
    let blobs = h.blobs_introduzidos(&mut |b| {
        let local = Local {
            grupo: Grupo::Historico,
            arquivo: Some(b.caminho),
            linha: None,
            commit: Some(b.commit),
        };
        acc.conteudo(&b.conteudo, Fonte::Blob, local);
        ControlFlow::Continue(())
    });
    match blobs {
        Ok(fora) => acc.fora.extend(fora),
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }

    match h.commits() {
        Ok(commits) => {
            for c in commits {
                acc.mensagem(&c.mensagem, c.id);
            }
        }
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }

    match h.tags_anotadas() {
        Ok(tags) => {
            for t in tags {
                acc.mensagem(&t.mensagem, t.nome);
            }
        }
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }

    match h.notas() {
        Ok(notas) => {
            for n in notas {
                let local = Local {
                    grupo: Grupo::Notes,
                    arquivo: Some(n.referencia),
                    linha: None,
                    commit: Some(n.alvo),
                };
                acc.itens_varridos += 1;
                let achados = detectar_conteudo(None, n.texto.as_bytes());
                acc.registrar(achados, Fonte::Nota, &local);
            }
        }
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }
}

impl Validador for RastroIa {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn conferir_requisitos(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        Ok(requisitos_com(lacunas_de_historico(ID, &ctx.escopo, false)))
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let mut saida = SaidaValidador::default();
        let mut acc = Acumulador {
            publico: ctx.visibilidade == Visibilidade::Publica,
            ..Default::default()
        };

        varrer_arvore(&ctx.escopo, &mut acc);
        varrer_historico(&ctx.escopo, &mut acc, &mut saida);

        for (regra, n) in &acc.excedente {
            saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::literal(*regra),
                motivo: msg::ai_traces_too_many_findings(*n),
                arquivo: None,
                linha: None,
            });
        }

        if !acc.fora.is_empty() {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::Msg(msg::ai_traces_unread_items(acc.fora.len() as u64)),
                motivo: msg::coverage_unreadable(),
                como_resolver: msg::ai_traces_fix_unread_items(),
            });
        }

        saida.cobertura = Cobertura {
            itens_varridos: acc.itens_varridos,
            fora: acc.fora,
        };
        saida.criticas = acc.criticas;
        Ok(saida)
    }
}
