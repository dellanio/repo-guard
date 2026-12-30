//! Validador `hidden-text`: caracteres invisíveis e bidirecionais na árvore, no conteúdo preparado no
//! índice e nas mensagens de commit e de tag anotada. Os blobs do histórico e as Git Notes não são lidos.
//!
//! A evidência é o nome do caractere e a quantidade: o texto da linha nunca sai daqui.

pub mod detector;

use crate::conectores::rastro_ia::detectores::eh_binario;
use crate::escopo::{Escopo, EstadoHistorico, Historico};
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto,
};
use crate::texto_utf16::para_utf8;
use crate::validador::{Contexto, SaidaValidador, Validador};
use crate::validador::{lacunas_de_historico, requisitos_com};
use detector::{Regra, detectar};
use std::collections::{BTreeMap, HashSet};
use std::ops::ControlFlow;

const ID: &str = "hidden-text";
const LIMITE_POR_REGRA: usize = 200;

pub struct TextoInvisivel;

fn id_da_regra(regra: Regra) -> &'static str {
    match regra {
        Regra::Bidi => "hidden-text.bidi-control",
        Regra::Invisivel => "hidden-text.invisible-payload",
        Regra::LarguraZero => "hidden-text.zero-width",
    }
}

/// (regra, arquivo, linha, caractere, quantidade) de um achado.
type Chave = (&'static str, String, u32, &'static str, u32);

#[derive(Default)]
struct Acumulador {
    /// Achados da árvore, inclusive os que passaram do limite da regra.
    da_arvore: HashSet<Chave>,
    criticas: Vec<Critica>,
    por_regra: BTreeMap<&'static str, usize>,
    excedente: BTreeMap<&'static str, u64>,
    itens_varridos: u64,
    fora: Vec<ItemFora>,
}

impl Acumulador {
    fn texto(&mut self, texto: &str, local: &Local) {
        for a in detectar(texto) {
            let regra = id_da_regra(a.regra);
            // Com `core.autocrlf`, o índice (LF) e o disco (CRLF) diferem nos bytes e não no achado.
            if let Some(arquivo) = &local.arquivo {
                let chave = (regra, arquivo.clone(), a.linha, a.caractere, a.quantidade);
                if local.grupo != Grupo::Historico {
                    self.da_arvore.insert(chave);
                } else if self.da_arvore.contains(&chave) {
                    continue;
                }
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
                evidencia: Evidencia::texto(format!("{} ×{}", a.caractere, a.quantidade)),
                ferramenta: "repo-guard".to_string(),
                ajuste: Default::default(),
            });
        }
    }

    /// UTF-16 com BOM é convertido; binário conta como lido, sem achado.
    fn arquivo(&mut self, bytes: &[u8], local: &Local) {
        self.itens_varridos += 1;
        if let Some(t) = para_utf8(bytes) {
            self.texto(&String::from_utf8_lossy(&t), local);
            return;
        }
        let utf8 = std::str::from_utf8(bytes);
        // Binário: byte nulo no começo, ou em qualquer lugar de um arquivo que não é UTF-8. Um nulo no
        // fim de um arquivo de texto não o tira da checagem.
        if eh_binario(bytes) || (utf8.is_err() && bytes.contains(&0)) {
            return;
        }
        match utf8 {
            Ok(t) => self.texto(t, local),
            Err(_) => self.texto(&String::from_utf8_lossy(bytes), local),
        }
    }

    fn mensagem(&mut self, texto: &str, commit: String) {
        self.itens_varridos += 1;
        let local = Local {
            grupo: Grupo::Historico,
            arquivo: None,
            linha: None,
            commit: Some(commit),
        };
        self.texto(texto, &local);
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
            acc.arquivo(&bytes, &local);
        }
    }
}

/// O que o próximo commit vai publicar e o disco já não tem (`git add` seguido de edição).
fn varrer_indice(h: &Historico, acc: &mut Acumulador, saida: &mut SaidaValidador) {
    let preparados = h.blobs_preparados(&mut |b| {
        let local = Local {
            grupo: Grupo::Historico,
            arquivo: Some(b.caminho),
            linha: None,
            commit: Some(b.commit),
        };
        acc.arquivo(&b.conteudo, &local);
        ControlFlow::Continue(())
    });
    match preparados {
        // Um arquivo que a árvore não leu também volta do índice (não há como compará-lo com o disco):
        // cada caminho entra uma vez.
        Ok(fora) => {
            let vistos: HashSet<String> = acc
                .fora
                .iter()
                .filter_map(|f| match &f.o_que {
                    Texto::Literal(caminho) => Some(caminho.clone()),
                    _ => None,
                })
                .collect();
            acc.fora
                .extend(fora.into_iter().filter(
                    |item| !matches!(&item.o_que, Texto::Literal(c) if vistos.contains(c)),
                ));
        }
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }
}

/// Do histórico: o que está preparado no índice e as mensagens de commit e de tag.
fn varrer_git(escopo: &Escopo, acc: &mut Acumulador, saida: &mut SaidaValidador) {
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
    varrer_indice(h, acc, saida);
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
}

impl Validador for TextoInvisivel {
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
        let mut acc = Acumulador::default();

        varrer_arvore(&ctx.escopo, &mut acc);
        varrer_git(&ctx.escopo, &mut acc, &mut saida);

        for (regra, n) in &acc.excedente {
            saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::literal(*regra),
                motivo: msg::hidden_text_too_many_findings(*n),
                arquivo: None,
                linha: None,
            });
        }

        if !acc.fora.is_empty() {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::Msg(msg::hidden_text_unread_items(acc.fora.len() as u64)),
                motivo: msg::coverage_unreadable(),
                como_resolver: msg::hidden_text_fix_unread_items(),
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
