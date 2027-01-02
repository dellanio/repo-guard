//! Waiver com `line` e `line_hash`: confere, para cada achado que ele cobriria, se a linha onde o achado
//! está ainda é a que foi aceita. A linha vem do arquivo da árvore ou, no histórico e no índice, do blob
//! daquele commit. O que não dá para conferir não é aceito.

use crate::config::{AlcanceWaiver, ConfigProjeto, Waiver, ler_arquivo_do_repo};
use crate::escopo::{Historico, LIMITE_BLOB_BYTES, ROTULO_INDICE};
use crate::i18n::{Msg, msg};
use crate::modelo::{Grupo, Local, Texto};
use crate::politica::{SituacaoWaiver, id_estavel, situacao_waiver, waiver_casa};
use crate::validador::ResultadoValidador;
use chrono::NaiveDate;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::path::Path;

/// Os 12 primeiros hex do sha256 da linha sem os espaços das pontas.
fn hash_da_linha(linha: &str) -> String {
    hex::encode(Sha256::digest(linha.trim().as_bytes()))[..12].to_string()
}

/// O `line_hash` da linha `n` (a partir de 1) de um conteúdo, ou `None` se ele não tem essa linha. É a
/// mesma conta no `waiver add` e na conferência do relatório.
pub fn hash_da_linha_n(conteudo: &[u8], n: u32) -> Option<String> {
    let i = (n as usize).checked_sub(1)?;
    String::from_utf8_lossy(conteudo)
        .lines()
        .nth(i)
        .map(hash_da_linha)
}

/// O resultado da conferência. O vazio não confirma nada: waiver com `line_hash` não casa.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinhasConferidas {
    /// Pares (índice em `cfg.waivers`, onde o achado está) em que a linha é a do waiver.
    confirmadas: Vec<(usize, Local)>,
    /// Waivers válidos que teriam aceitado um achado se não fosse o conteúdo da linha.
    desatualizados: Vec<usize>,
}

impl LinhasConferidas {
    /// `true` se o waiver `i` não exige conferência ou se a linha do achado em `local` foi confirmada.
    pub(crate) fn permite(&self, i: usize, w: &Waiver, local: &Local) -> bool {
        exigido(w).is_none() || self.confirmadas.iter().any(|(j, l)| *j == i && l == local)
    }

    pub(crate) fn desatualizado(&self, i: usize) -> bool {
        self.desatualizados.contains(&i)
    }

    /// Uma observação por waiver desatualizado. Não leva o conteúdo da linha nem o hash.
    pub fn observacoes(&self, cfg: &ConfigProjeto) -> Vec<Msg> {
        self.desatualizados
            .iter()
            .filter_map(|&i| {
                let w = &cfg.waivers[i];
                let (arquivo, linha, _) = exigido(w)?;
                Some(msg::waiver_line_changed(&w.id, arquivo, linha))
            })
            .collect()
    }
}

/// Uma observação por waiver de linha válido que não aceita nada porque, no arquivo dele, os achados da
/// regra viraram um só, com várias ocorrências.
pub fn observacoes_de_grupo(
    resultados: &[ResultadoValidador],
    cfg: &ConfigProjeto,
    hoje: NaiveDate,
) -> Vec<Msg> {
    let criticas = || resultados.iter().flat_map(|r| r.criticas.iter());
    cfg.waivers
        .iter()
        .filter_map(|w| {
            let AlcanceWaiver::Arquivo {
                arquivo,
                linha: Some(linha),
                ..
            } = &w.alcance
            else {
                return None;
            };
            if situacao_waiver(w, hoje) != SituacaoWaiver::Valido
                || criticas().any(|c| waiver_casa(w, c))
            {
                return None;
            }
            let grupo = criticas().find(|c| {
                c.regra == w.id
                    && c.ajuste.ocorrencias > 1
                    && c.local.arquivo.as_deref() == Some(arquivo.as_str())
                    && w.achado.as_deref().is_none_or(|f| f == id_estavel(c))
            })?;
            Some(msg::waiver_line_group(
                &w.id,
                arquivo,
                *linha,
                grupo.ajuste.ocorrencias,
            ))
        })
        .collect()
}

/// `(arquivo, linha, hash)` de um waiver preso ao conteúdo de uma linha.
fn exigido(w: &Waiver) -> Option<(&str, u32, &str)> {
    match &w.alcance {
        AlcanceWaiver::Arquivo {
            arquivo,
            linha: Some(linha),
            hash_linha: Some(hash),
        } => Some((arquivo, *linha, hash)),
        _ => None,
    }
}

/// `(commit, caminho)` de um blob do histórico ou do índice.
type ChaveBlob = (String, String);

/// Os blobs pedidos, todos os conteúdos de cada um. Sem histórico, ou se a leitura falhar, nenhum.
fn ler_blobs(
    historico: Option<&Historico>,
    pedidos: &[ChaveBlob],
) -> HashMap<ChaveBlob, Vec<Vec<u8>>> {
    let mut lidos: HashMap<ChaveBlob, Vec<Vec<u8>>> = HashMap::new();
    let Some(h) = historico.filter(|_| !pedidos.is_empty()) else {
        return lidos;
    };
    // O índice vem por último e pode ter mais de um conteúdo por caminho (conflito): com ele, lê tudo.
    let ha_indice = pedidos.iter().any(|(c, _)| c == ROTULO_INDICE);
    let resultado = h.blobs_introduzidos_ate(&|_| LIMITE_BLOB_BYTES, &mut |b| {
        let chave = (b.commit, b.caminho);
        if pedidos.contains(&chave) {
            lidos.entry(chave).or_default().push(b.conteudo);
        }
        if !ha_indice && pedidos.iter().all(|p| lidos.contains_key(p)) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    match resultado {
        // Um conteúdo do índice que ficou de fora pode ser o do achado.
        Ok(fora) => lidos.retain(|(commit, caminho), _| {
            commit != ROTULO_INDICE
                || !fora
                    .iter()
                    .any(|f| f.o_que == Texto::Literal(caminho.clone()))
        }),
        Err(_) => lidos.clear(),
    }
    lidos
}

/// Confere os waivers válidos em `hoje` que têm `line_hash` contra os achados que eles cobririam.
pub fn conferir_linhas(
    resultados: &[ResultadoValidador],
    cfg: &ConfigProjeto,
    hoje: NaiveDate,
    raiz: &Path,
    historico: Option<&Historico>,
) -> LinhasConferidas {
    let mut candidatos = Vec::new();
    for (i, w) in cfg.waivers.iter().enumerate() {
        let Some((arquivo, linha, hash)) = exigido(w) else {
            continue;
        };
        if situacao_waiver(w, hoje) != SituacaoWaiver::Valido {
            continue;
        }
        candidatos.extend(
            resultados
                .iter()
                .flat_map(|r| r.criticas.iter())
                .filter(|c| waiver_casa(w, c))
                .map(|c| (i, arquivo, linha, hash, &c.local)),
        );
    }

    let mut pedidos: Vec<ChaveBlob> = candidatos
        .iter()
        .filter(|c| c.4.grupo == Grupo::Historico)
        .filter_map(|c| Some((c.4.commit.clone()?, c.1.to_string())))
        .collect();
    pedidos.sort();
    pedidos.dedup();
    let blobs = ler_blobs(historico, &pedidos);

    let mut arvore: HashMap<&str, Option<Vec<u8>>> = HashMap::new();
    let mut saida = LinhasConferidas::default();
    for (i, arquivo, linha, hash, local) in candidatos {
        let confere = |b: &[u8]| hash_da_linha_n(b, linha).is_some_and(|h| h == hash);
        let igual = match (&local.commit, local.grupo) {
            (None, Grupo::Rastreado | Grupo::NaoRastreado) => arvore
                .entry(arquivo)
                .or_insert_with(|| ler_arquivo_do_repo(raiz, arquivo).ok().flatten())
                .as_deref()
                .is_some_and(confere),
            (Some(commit), Grupo::Historico) => blobs
                .get(&(commit.clone(), arquivo.to_string()))
                .is_some_and(|v| v.iter().all(|b| confere(b))),
            _ => false,
        };
        if igual {
            saida.confirmadas.push((i, local.clone()));
        } else if !saida.desatualizados.contains(&i) {
            saida.desatualizados.push(i);
        }
    }
    saida
}
