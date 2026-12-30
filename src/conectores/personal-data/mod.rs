//! Validador `personal-data` (§4.12): dados pessoais e pegada de infraestrutura na árvore, nos blobs do
//! histórico, nas mensagens de commit e de tag anotada e nas Git Notes.
//!
//! Nenhum valor encontrado sai daqui: a evidência é sempre mascarada pelo tipo. O SHA-256 do valor
//! serve só para deduplicar em memória e nunca é gravado nem exibido.

pub mod detectores;

use crate::conectores::metadados::formatos::caminhos_sao_do_metadata;
use crate::denylist::{DenylistCompilada, compilar, sem_cr};
use crate::escopo::{Escopo, EstadoHistorico};
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Ajuste, Cobertura, ConferirAMao, Confianca, Critica, Evidencia, Grupo, ItemFora, Local,
    MotivoAjuste, NaoVerificado, Nivel, Texto, Visibilidade,
};
use crate::texto_utf16::para_utf8;
use crate::validador::{Contexto, SaidaValidador, Validador};
use crate::validador::{lacunas_de_historico, requisitos_com};
use detectores::{
    Achado, detectar_binario, detectar_linha_em, eh_binario, eh_fixture, eh_lockfile,
    email_descartavel, tipo_da_regra,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::ControlFlow;

const ID: &str = "personal-data";
const LIMITE_POR_REGRA: usize = 200;
const REGRA_FIXTURE: &str = "personal-data.real-data-in-fixture";
const REGRA_CAMINHO: &str = "personal-data.user-path";
const ARQUIVO_DENYLIST: &str = "owner-denylist.yml";

pub struct DadosPessoais;

/// De onde veio o texto varrido.
#[derive(Clone)]
struct Origem {
    grupo: Grupo,
    arquivo: Option<String>,
    commit: Option<String>,
    /// Arquivo de fixture de teste (só vale para árvore e blobs).
    fixture: bool,
    /// Lockfile: o e-mail não é detectado.
    lockfile: bool,
    /// PNG, JPEG ou WebP lido pelo `metadata`: o caminho de usuário ali é dele, não deste validador.
    metadados: bool,
}

#[derive(Default)]
struct Acumulador {
    criticas: Vec<Critica>,
    /// Listadas por (regra, rebaixada): o que é `info` não ocupa a vaga do que não é.
    por_regra: BTreeMap<(String, bool), usize>,
    excedente: BTreeMap<String, u64>,
    /// (regra, SHA-256 do valor) já vistos na árvore.
    da_arvore: HashSet<(String, [u8; 32])>,
    /// (regra, SHA-256 do valor) já vistos no histórico, nas mensagens e nas notas.
    do_historico: HashSet<(String, [u8; 32])>,
    /// (regra, arquivo, linha, rebaixada) já vistos na árvore.
    linhas_da_arvore: HashSet<(String, String, Option<u32>, bool)>,
    /// Caminhos agrupados por arquivo: (grupo, arquivo, commit da nota, sem usuário) e o índice em
    /// `criticas`, ou `None` se o grupo ficou acima do teto.
    caminhos: HashMap<(Grupo, String, Option<String>, bool), Option<usize>>,
    itens_varridos: u64,
    fora: Vec<ItemFora>,
}

fn hash(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Motivo para um achado sair como `info`, com confiança baixa. A máscara própria dá a ele um `id`
/// diferente do achado comum da mesma linha.
fn rebaixamento(a: &Achado, valor: &[u8], fixture: bool) -> Option<(MotivoAjuste, &'static str)> {
    if a.sem_usuario {
        Some((MotivoAjuste::CaminhoSemUsuario, "drive-path"))
    } else if fixture && tipo_da_regra(a.regra) == "email" && email_descartavel(valor) {
        Some((MotivoAjuste::EmailDescartavelEmTeste, "disposable-email"))
    } else {
        None
    }
}

fn regra_final(a: &Achado, fixture: bool) -> &'static str {
    if fixture
        && matches!(
            tipo_da_regra(a.regra),
            "tax-id" | "pix-key" | "phone" | "email"
        )
    {
        REGRA_FIXTURE
    } else {
        a.regra
    }
}

impl Acumulador {
    /// Devolve o índice em `criticas`, ou `None` se a regra já está no teto.
    fn registrar(
        &mut self,
        regra: &str,
        tipo: &str,
        local: Local,
        motivo: Option<MotivoAjuste>,
    ) -> Option<usize> {
        let n = self
            .por_regra
            .entry((regra.to_string(), motivo.is_some()))
            .or_default();
        if *n >= LIMITE_POR_REGRA {
            *self.excedente.entry(regra.to_string()).or_default() += 1;
            return None;
        }
        *n += 1;
        self.criticas.push(Critica {
            regra: regra.to_string(),
            nivel_origem: None,
            local,
            evidencia: Evidencia::mascarada(tipo),
            ferramenta: "repo-guard".to_string(),
            ajuste: motivo.map_or_else(Ajuste::default, |m| Ajuste {
                nivel: Some(Nivel::Info),
                confianca: Some(Confianca::Baixa),
                motivo: Some(m),
                ..Ajuste::default()
            }),
        });
        Some(self.criticas.len() - 1)
    }

    /// Varre um texto linha a linha. `na_arvore` escolhe a regra de deduplicação.
    fn varrer_texto(
        &mut self,
        bytes: &[u8],
        origem: &Origem,
        denylist: Option<&DenylistCompilada>,
        na_arvore: bool,
    ) {
        for (i, linha) in bytes.split(|&b| b == b'\n').enumerate() {
            let linha = sem_cr(linha);
            let numero = u32::try_from(i + 1).ok();
            for a in detectar_linha_em(linha, denylist, !origem.lockfile) {
                self.achado(&a, &linha[a.inicio..a.fim], numero, origem, na_arvore);
            }
        }
    }

    fn achado(
        &mut self,
        a: &Achado,
        valor: &[u8],
        linha: Option<u32>,
        origem: &Origem,
        na_arvore: bool,
    ) {
        if origem.metadados && a.regra == REGRA_CAMINHO {
            return;
        }
        let regra = regra_final(a, origem.fixture);
        let rebaixado = rebaixamento(a, valor, origem.fixture);
        // Caminhos de um arquivo viram um achado só, com o total; o resto é um por linha.
        let grupo = (regra == REGRA_CAMINHO)
            .then(|| origem.arquivo.clone())
            .flatten()
            .map(|arquivo| {
                let commit = origem
                    .commit
                    .clone()
                    .filter(|_| origem.grupo == Grupo::Notes);
                (origem.grupo, arquivo, commit, a.sem_usuario)
            });
        if na_arvore {
            let chave = (
                regra.to_string(),
                origem.arquivo.clone().unwrap_or_default(),
                linha,
                rebaixado.is_some(),
            );
            self.da_arvore.insert((regra.to_string(), hash(valor)));
            if grupo.is_none() && !self.linhas_da_arvore.insert(chave) {
                return;
            }
        } else {
            let chave = (regra.to_string(), hash(valor));
            if self.da_arvore.contains(&chave) || !self.do_historico.insert(chave) {
                return;
            }
        }
        if let Some(g) = grupo.as_ref().and_then(|g| self.caminhos.get(g)) {
            match *g {
                Some(i) => self.criticas[i].ajuste.ocorrencias += 1,
                None => *self.excedente.entry(regra.to_string()).or_default() += 1,
            }
            return;
        }
        let indice = self.registrar(
            regra,
            rebaixado.map_or_else(|| tipo_da_regra(a.regra), |(_, tipo)| tipo),
            Local {
                grupo: origem.grupo,
                arquivo: origem.arquivo.clone(),
                linha,
                commit: origem.commit.clone(),
            },
            rebaixado.map(|(motivo, _)| motivo),
        );
        if let Some(g) = grupo {
            self.caminhos.insert(g, indice);
        }
    }

    /// Conteúdo de arquivo ou blob: UTF-16 com BOM é convertido; binário só procura caminho de usuário e
    /// não tem linha.
    fn varrer_conteudo(
        &mut self,
        bytes: &[u8],
        origem: &Origem,
        denylist: Option<&DenylistCompilada>,
        na_arvore: bool,
    ) {
        if let Some(texto) = para_utf8(bytes) {
            self.varrer_texto(&texto, origem, denylist, na_arvore);
        } else if eh_binario(bytes) {
            for a in detectar_binario(bytes) {
                self.achado(&a, &bytes[a.inicio..a.fim], None, origem, na_arvore);
            }
        } else {
            self.varrer_texto(bytes, origem, denylist, na_arvore);
        }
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

fn varrer_arvore(escopo: &Escopo, denylist: Option<&DenylistCompilada>, acc: &mut Acumulador) {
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
            acc.itens_varridos += 1;
            let origem = Origem {
                grupo,
                arquivo: Some(caminho.clone()),
                commit: None,
                fixture: eh_fixture(caminho),
                lockfile: eh_lockfile(caminho),
                metadados: caminhos_sao_do_metadata(caminho),
            };
            acc.varrer_conteudo(&bytes, &origem, denylist, true);
        }
    }
}

fn varrer_historico(
    escopo: &Escopo,
    denylist: Option<&DenylistCompilada>,
    acc: &mut Acumulador,
    saida: &mut SaidaValidador,
) {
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
    let mut lidos = 0u64;
    let blobs = h.blobs_introduzidos(&mut |b| {
        lidos += 1;
        let origem = Origem {
            grupo: Grupo::Historico,
            fixture: eh_fixture(&b.caminho),
            lockfile: eh_lockfile(&b.caminho),
            metadados: caminhos_sao_do_metadata(&b.caminho),
            arquivo: Some(b.caminho),
            commit: Some(b.commit),
        };
        acc.varrer_conteudo(&b.conteudo, &origem, denylist, false);
        ControlFlow::Continue(())
    });
    acc.itens_varridos += lidos;
    match blobs {
        Ok(fora) => acc.fora.extend(fora),
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }

    match h.commits() {
        Ok(commits) => {
            for c in commits {
                acc.itens_varridos += 1;
                let origem = Origem {
                    grupo: Grupo::Historico,
                    arquivo: None,
                    commit: Some(c.id),
                    fixture: false,
                    lockfile: false,
                    metadados: false,
                };
                acc.varrer_texto(c.mensagem.as_bytes(), &origem, denylist, false);
            }
        }
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }

    match h.tags_anotadas() {
        Ok(tags) => {
            for t in tags {
                acc.itens_varridos += 1;
                let origem = Origem {
                    grupo: Grupo::Historico,
                    arquivo: None,
                    commit: Some(t.nome),
                    fixture: false,
                    lockfile: false,
                    metadados: false,
                };
                acc.varrer_texto(t.mensagem.as_bytes(), &origem, denylist, false);
            }
        }
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }

    match h.notas() {
        Ok(notas) => {
            for n in notas {
                acc.itens_varridos += 1;
                let origem = Origem {
                    grupo: Grupo::Notes,
                    arquivo: Some(n.referencia),
                    commit: Some(n.alvo),
                    fixture: false,
                    lockfile: false,
                    metadados: false,
                };
                acc.varrer_texto(n.texto.as_bytes(), &origem, denylist, false);
            }
        }
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }
}

/// Em repositório público, a falta de termos na lista privada deixa a verificação incompleta.
fn falta_a_denylist(
    visibilidade: Visibilidade,
    denylist: Option<&DenylistCompilada>,
) -> Option<NaoVerificado> {
    let sem_termos = denylist.is_none_or(|d| !d.tem_termos());
    (visibilidade == Visibilidade::Publica && sem_termos).then(|| NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::literal(ARQUIVO_DENYLIST),
        motivo: msg::personal_data_denylist_missing(),
        como_resolver: msg::personal_data_fix_denylist(),
    })
}

impl Validador for DadosPessoais {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn conferir_requisitos(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let denylist = match &ctx.denylist {
            Some(d) => Some(compilar(d).map_err(|e| e.mensagem())?),
            None => None,
        };
        let mut lacunas = lacunas_de_historico(ID, &ctx.escopo, false);
        lacunas.extend(falta_a_denylist(ctx.visibilidade, denylist.as_ref()));
        Ok(requisitos_com(lacunas))
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let denylist = match &ctx.denylist {
            Some(d) => Some(compilar(d).map_err(|e| e.mensagem())?),
            None => None,
        };
        let denylist = denylist.as_ref();
        let mut saida = SaidaValidador::default();
        let mut acc = Acumulador::default();

        varrer_arvore(&ctx.escopo, denylist, &mut acc);
        varrer_historico(&ctx.escopo, denylist, &mut acc, &mut saida);

        for (regra, n) in &acc.excedente {
            // Em ocorrências, dos dois lados: um achado agrupado vale todas as suas.
            let listadas: u64 = acc
                .criticas
                .iter()
                .filter(|c| &c.regra == regra)
                .map(|c| u64::from(c.ajuste.ocorrencias))
                .sum();
            saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::literal(regra.clone()),
                motivo: msg::personal_data_too_many_findings(*n, listadas + *n),
                arquivo: None,
                linha: None,
            });
        }

        if !acc.fora.is_empty() {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::Msg(msg::personal_data_unread_items(acc.fora.len() as u64)),
                motivo: msg::coverage_unreadable(),
                como_resolver: msg::personal_data_fix_unread_items(),
            });
        }

        saida
            .nao_verificados
            .extend(falta_a_denylist(ctx.visibilidade, denylist));
        if ctx.visibilidade == Visibilidade::Privada && denylist.is_none() {
            saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::literal(ARQUIVO_DENYLIST),
                motivo: msg::personal_data_denylist_missing(),
                arquivo: None,
                linha: None,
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
