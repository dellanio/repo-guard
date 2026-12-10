//! Leitura do histórico Git com `gix`: commits de todas as refs, tags anotadas, caminhos que já
//! existiram, blobs introduzidos e Git Notes. Nada é executado e nenhum filtro é aplicado.

use super::{FiltroIgnorados, LIMITE_BLOB_BYTES, MOTIVO_GRANDE, texto_erro};
use crate::modelo::ItemFora;
use gix::ObjectId;
use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::ops::ControlFlow;
use std::sync::OnceLock;

const PREFIXO_NOTAS: &str = "refs/notes/";
const MOTIVO_AUSENTE: &str = "objeto ausente no repositório";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitInfo {
    pub id: String,
    pub autor_email: String,
    pub committer_email: String,
    pub mensagem: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagInfo {
    pub nome: String,
    pub tagger_email: Option<String>,
    pub mensagem: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobIntroduzido {
    pub commit: String,
    pub caminho: String,
    pub conteudo: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nota {
    pub referencia: String,
    pub alvo: String,
    pub texto: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContagemHistorico {
    pub commits: u64,
    pub refs: u64,
    pub notas: u64,
}

/// Histórico completo de um repositório. Pode ser compartilhado entre threads (`Send + Sync`).
pub struct Historico {
    /// Em caixa: o repositório ocupa mais de 1 KiB e deixaria `EstadoHistorico` desbalanceado.
    repo: Box<gix::ThreadSafeRepository>,
    filtro: FiltroIgnorados,
    /// Commits alcançáveis por todas as refs (menos `refs/notes/*`) e pelo HEAD, pais antes dos filhos.
    ordem: Vec<ObjectId>,
    contagem: ContagemHistorico,
    /// Todos os caminhos que já existiram, sem aplicar `ignorados`; calculado na primeira necessidade.
    caminhos: OnceLock<Result<BTreeSet<String>, String>>,
}

impl fmt::Debug for Historico {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Historico")
            .field("git_dir", &self.repo.git_dir())
            .field("contagem", &self.contagem)
            .finish()
    }
}

/// Uma entrada de árvore já copiada (sem empréstimo do buffer do objeto).
struct EntradaArvore {
    modo: gix::objs::tree::EntryMode,
    nome: String,
    id: ObjectId,
}

fn juntar(prefixo: &str, nome: &str) -> String {
    if prefixo.is_empty() {
        nome.to_string()
    } else {
        format!("{prefixo}/{nome}")
    }
}

fn texto(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl Historico {
    pub(crate) fn novo(
        repo: gix::ThreadSafeRepository,
        filtro: FiltroIgnorados,
    ) -> Result<Self, String> {
        let local = repo.to_thread_local();
        let mut pontas = Vec::new();
        let mut refs = 0u64;
        let plataforma = local
            .references()
            .map_err(texto_erro("não foi possível ler as refs"))?;
        for r in plataforma
            .all()
            .map_err(texto_erro("não foi possível ler as refs"))?
        {
            let mut r = r.map_err(texto_erro("ref ilegível"))?;
            refs += 1;
            if r.name().as_bstr().starts_with(PREFIXO_NOTAS.as_bytes()) {
                continue;
            }
            let id = r
                .peel_to_id()
                .map_err(|e| {
                    format!(
                        "não foi possível resolver a ref {}: {e}",
                        r.name().as_bstr()
                    )
                })?
                .detach();
            pontas.push(id);
        }
        if let Ok(id) = local.head_id() {
            pontas.push(id.detach());
        }
        let ordem = ordenar_commits(&local, pontas)?;
        let mut h = Self {
            repo: Box::new(repo),
            filtro,
            contagem: ContagemHistorico {
                commits: ordem.len() as u64,
                refs,
                notas: 0,
            },
            ordem,
            caminhos: OnceLock::new(),
        };
        h.contagem.notas = h.notas()?.len() as u64;
        Ok(h)
    }

    /// Todos os commits de todas as refs (inclui tags, remotos, stash; exclui `refs/notes/*`), sem repetir.
    /// Ordem: do mais novo para o mais antigo (filhos antes dos pais).
    pub fn commits(&self) -> Result<Vec<CommitInfo>, String> {
        let repo = self.repo.to_thread_local();
        let mut v = Vec::with_capacity(self.ordem.len());
        for id in self.ordem.iter().rev() {
            let c = repo
                .find_commit(*id)
                .map_err(texto_erro("não foi possível ler um commit"))?;
            let autor = c.author().map_err(texto_erro("autor ilegível"))?;
            let autor_email = texto(autor.email).trim().to_string();
            let committer = c.committer().map_err(texto_erro("committer ilegível"))?;
            let committer_email = texto(committer.email).trim().to_string();
            let mensagem = texto(c.message_raw_sloppy());
            v.push(CommitInfo {
                id: id.to_string(),
                autor_email,
                committer_email,
                mensagem,
            });
        }
        Ok(v)
    }

    /// Tags anotadas apontadas por qualquer ref (menos notas), seguindo cadeias de tags, sem repetir.
    pub fn tags_anotadas(&self) -> Result<Vec<TagInfo>, String> {
        let repo = self.repo.to_thread_local();
        let mut vistos = HashSet::new();
        let mut v = Vec::new();
        let plataforma = repo
            .references()
            .map_err(texto_erro("não foi possível ler as refs"))?;
        for r in plataforma
            .all()
            .map_err(texto_erro("não foi possível ler as refs"))?
        {
            let mut r = r.map_err(texto_erro("ref ilegível"))?;
            if r.name().as_bstr().starts_with(PREFIXO_NOTAS.as_bytes()) {
                continue;
            }
            let mut id = r
                .follow_to_object()
                .map_err(texto_erro("não foi possível resolver uma ref"))?
                .detach();
            loop {
                let cabecalho = repo
                    .find_header(id)
                    .map_err(texto_erro("objeto de ref ausente"))?;
                if cabecalho.kind() != gix::object::Kind::Tag || !vistos.insert(id) {
                    break;
                }
                let tag = repo
                    .find_tag(id)
                    .map_err(texto_erro("não foi possível ler uma tag"))?;
                let dec = tag.decode().map_err(texto_erro("tag ilegível"))?;
                let tagger_email = match dec.tagger() {
                    Ok(Some(s)) => Some(texto(s.email).trim().to_string()),
                    _ => None,
                };
                v.push(TagInfo {
                    nome: texto(dec.name),
                    tagger_email,
                    mensagem: texto(dec.message),
                });
                id = dec.target();
            }
        }
        Ok(v)
    }

    /// Todo caminho que já existiu em algum commit, menos os ignorados (exceto os nunca ignoráveis).
    pub fn caminhos_historicos(&self) -> Result<BTreeSet<String>, String> {
        Ok(self
            .caminhos_brutos()?
            .iter()
            .filter(|c| !self.filtro.remove(c))
            .cloned()
            .collect())
    }

    pub(crate) fn caminhos_brutos(&self) -> Result<&BTreeSet<String>, String> {
        self.caminhos
            .get_or_init(|| self.calcular_caminhos())
            .as_ref()
            .map_err(Clone::clone)
    }

    fn calcular_caminhos(&self) -> Result<BTreeSet<String>, String> {
        let repo = self.repo.to_thread_local();
        let mut caminhos = BTreeSet::new();
        let mut arvores_vistas: HashSet<(ObjectId, String)> = HashSet::new();
        for id in &self.ordem {
            let arvore = arvore_do_commit(&repo, *id)?;
            let mut pilha = vec![(arvore, String::new())];
            while let Some((arvore, prefixo)) = pilha.pop() {
                if !arvores_vistas.insert((arvore, prefixo.clone())) {
                    continue;
                }
                for e in ler_arvore(&repo, arvore)? {
                    let caminho = juntar(&prefixo, &e.nome);
                    if e.modo.is_tree() {
                        pilha.push((e.id, caminho));
                    } else {
                        caminhos.insert(caminho);
                    }
                }
            }
        }
        Ok(caminhos)
    }

    /// Entrega cada blob novo de cada commit (em relação aos commits já vistos, pais antes dos filhos),
    /// uma vez por par (blob, caminho). Links simbólicos e submódulos não são entregues. Blobs acima de
    /// `LIMITE_BLOB_BYTES` não são lidos e voltam como `ItemFora`. `ControlFlow::Break` para a leitura.
    pub fn blobs_introduzidos(
        &self,
        f: &mut dyn FnMut(BlobIntroduzido) -> ControlFlow<()>,
    ) -> Result<Vec<ItemFora>, String> {
        let repo = self.repo.to_thread_local();
        let mut fora = Vec::new();
        let mut fora_vistos: HashSet<String> = HashSet::new();
        let mut arvores_vistas: HashSet<(ObjectId, String)> = HashSet::new();
        let mut pares_vistos: HashSet<(ObjectId, String)> = HashSet::new();
        for commit in &self.ordem {
            let arvore = arvore_do_commit(&repo, *commit)?;
            let mut pilha = vec![(arvore, String::new())];
            while let Some((arvore, prefixo)) = pilha.pop() {
                if !arvores_vistas.insert((arvore, prefixo.clone())) {
                    continue;
                }
                for e in ler_arvore(&repo, arvore)? {
                    let caminho = juntar(&prefixo, &e.nome);
                    if e.modo.is_tree() {
                        pilha.push((e.id, caminho));
                        continue;
                    }
                    if !e.modo.is_blob() || self.filtro.remove(&caminho) {
                        continue;
                    }
                    if !pares_vistos.insert((e.id, caminho.clone())) {
                        continue;
                    }
                    let cabecalho = repo
                        .try_find_header(e.id)
                        .map_err(texto_erro("não foi possível ler um blob"))?;
                    let Some(cabecalho) = cabecalho else {
                        if fora_vistos.insert(caminho.clone()) {
                            fora.push(ItemFora {
                                o_que: caminho,
                                motivo: MOTIVO_AUSENTE.to_string(),
                            });
                        }
                        continue;
                    };
                    if cabecalho.size() > LIMITE_BLOB_BYTES {
                        if fora_vistos.insert(caminho.clone()) {
                            fora.push(ItemFora {
                                o_que: caminho,
                                motivo: MOTIVO_GRANDE.to_string(),
                            });
                        }
                        continue;
                    }
                    let conteudo = repo
                        .find_blob(e.id)
                        .map_err(texto_erro("não foi possível ler um blob"))?
                        .detach()
                        .data;
                    let b = BlobIntroduzido {
                        commit: commit.to_string(),
                        caminho,
                        conteudo,
                    };
                    if f(b).is_break() {
                        return Ok(fora);
                    }
                }
            }
        }
        Ok(fora)
    }

    /// Notas de todas as refs `refs/notes/*`, inclusive versões antigas guardadas no histórico das
    /// notas, uma vez por (ref, objeto anotado, conteúdo). As versões mais recentes vêm primeiro.
    pub fn notas(&self) -> Result<Vec<Nota>, String> {
        let repo = self.repo.to_thread_local();
        let mut v = Vec::new();
        let plataforma = repo
            .references()
            .map_err(texto_erro("não foi possível ler as refs"))?;
        let prefixadas = plataforma
            .prefixed(PREFIXO_NOTAS)
            .map_err(texto_erro("não foi possível ler as refs de notas"))?;
        for r in prefixadas {
            let mut r = r.map_err(texto_erro("ref de notas ilegível"))?;
            let referencia = r.name().as_bstr().to_string();
            let ponta = r
                .peel_to_id()
                .map_err(texto_erro("não foi possível resolver uma ref de notas"))?
                .detach();
            let mut vistos: HashSet<(String, ObjectId)> = HashSet::new();
            let mut commits_vistos = HashSet::new();
            let mut fila = std::collections::VecDeque::from([ponta]);
            while let Some(c) = fila.pop_front() {
                if !commits_vistos.insert(c) {
                    continue;
                }
                let commit = repo
                    .find_commit(c)
                    .map_err(texto_erro("não foi possível ler um commit de notas"))?;
                fila.extend(commit.parent_ids().map(|p| p.detach()));
                let arvore = commit
                    .tree_id()
                    .map_err(texto_erro("commit de notas sem árvore"))?
                    .detach();
                let mut pilha = vec![(arvore, String::new())];
                while let Some((arvore, prefixo)) = pilha.pop() {
                    for e in ler_arvore(&repo, arvore)? {
                        // Notas ficam em leques: "ab/cdef…"; o alvo é o caminho sem as barras.
                        let alvo = format!("{prefixo}{}", e.nome);
                        if e.modo.is_tree() {
                            pilha.push((e.id, alvo));
                            continue;
                        }
                        if !e.modo.is_blob() || !vistos.insert((alvo.clone(), e.id)) {
                            continue;
                        }
                        let Some(cab) = repo
                            .try_find_header(e.id)
                            .map_err(texto_erro("não foi possível ler uma nota"))?
                        else {
                            continue;
                        };
                        if cab.size() > LIMITE_BLOB_BYTES {
                            continue;
                        }
                        let dados = repo
                            .find_blob(e.id)
                            .map_err(texto_erro("não foi possível ler uma nota"))?
                            .detach()
                            .data;
                        v.push(Nota {
                            referencia: referencia.clone(),
                            alvo,
                            texto: texto(&dados),
                        });
                    }
                }
            }
        }
        Ok(v)
    }

    pub fn contagem(&self) -> ContagemHistorico {
        self.contagem
    }
}

fn arvore_do_commit(repo: &gix::Repository, id: ObjectId) -> Result<ObjectId, String> {
    Ok(repo
        .find_commit(id)
        .map_err(texto_erro("não foi possível ler um commit"))?
        .tree_id()
        .map_err(texto_erro("commit sem árvore"))?
        .detach())
}

fn ler_arvore(repo: &gix::Repository, id: ObjectId) -> Result<Vec<EntradaArvore>, String> {
    let arvore = repo
        .find_tree(id)
        .map_err(texto_erro("não foi possível ler uma árvore"))?;
    let dec = arvore.decode().map_err(texto_erro("árvore ilegível"))?;
    Ok(dec
        .entries
        .iter()
        .map(|e| EntradaArvore {
            modo: e.mode,
            nome: texto(e.filename),
            id: e.oid.to_owned(),
        })
        .collect())
}

/// Percorre os commits a partir das pontas e devolve todos, sem repetir, com os pais antes dos filhos
/// (pós-ordem iterativa, sem recursão). Pontas que não são commits (tag para árvore ou blob) são puladas.
fn ordenar_commits(repo: &gix::Repository, pontas: Vec<ObjectId>) -> Result<Vec<ObjectId>, String> {
    let pais_de = |id: ObjectId| -> Result<Vec<ObjectId>, String> {
        let c = repo
            .find_commit(id)
            .map_err(texto_erro("não foi possível ler um commit"))?;
        Ok(c.parent_ids().map(|p| p.detach()).collect())
    };
    let mut vistos: HashSet<ObjectId> = HashSet::new();
    let mut ordem = Vec::new();
    for ponta in pontas {
        let cab = repo
            .find_header(ponta)
            .map_err(texto_erro("objeto de ref ausente"))?;
        if cab.kind() != gix::object::Kind::Commit || !vistos.insert(ponta) {
            continue;
        }
        let mut pilha: Vec<(ObjectId, Vec<ObjectId>, usize)> = vec![(ponta, pais_de(ponta)?, 0)];
        while let Some(topo) = pilha.last_mut() {
            if topo.2 < topo.1.len() {
                let pai = topo.1[topo.2];
                topo.2 += 1;
                if vistos.insert(pai) {
                    let pais = pais_de(pai)?;
                    pilha.push((pai, pais, 0));
                }
            } else {
                ordem.push(topo.0);
                pilha.pop();
            }
        }
    }
    Ok(ordem)
}
