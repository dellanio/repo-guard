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
const MOTIVO_REF_QUEBRADA: &str = "ref quebrada";
const MOTIVO_NOTA_GRANDE: &str = "nota acima do limite de tamanho";
const MOTIVO_NOTA_AUSENTE: &str = "nota ausente";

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
    /// Em caixa pelo mesmo motivo de `repo`.
    filtro: Box<FiltroIgnorados>,
    /// Commits alcançáveis por todas as refs (menos `refs/notes/*`) e pelo HEAD, pais antes dos filhos.
    ordem: Vec<ObjectId>,
    contagem: ContagemHistorico,
    /// Árvores apontadas diretamente por refs (tag de árvore), com o nome da ref. São varridas como
    /// mais uma raiz, depois dos commits.
    arvores_soltas: Vec<(String, ObjectId)>,
    /// Blobs apontados diretamente por refs, com o nome da ref. São entregues por `blobs_introduzidos`
    /// com `commit` e `caminho` iguais ao nome da ref.
    blobs_soltos: Vec<(String, ObjectId)>,
    /// Lacunas encontradas ao montar o histórico (refs quebradas, notas não lidas).
    fora: Vec<ItemFora>,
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

/// Visita de uma raiz de travessia: `(origem, id da árvore)`.
type VisitaRaiz<'a> = dyn FnMut(&str, ObjectId) -> Result<ControlFlow<()>, String> + 'a;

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
        let mut pontas = Pontas::default();
        let mut fora = Vec::new();
        let mut refs = 0u64;
        let plataforma = local
            .references()
            .map_err(texto_erro("não foi possível ler as refs"))?;
        for r in plataforma
            .all()
            .map_err(texto_erro("não foi possível ler as refs"))?
        {
            refs += 1;
            // Ref ilegível ou pendurada (ex.: `refs/remotes/origin/HEAD` simbólica para ref apagada):
            // registra a lacuna e segue, em vez de perder a varredura inteira.
            let mut r = match r {
                Ok(r) => r,
                Err(e) => {
                    fora.push(ItemFora {
                        o_que: format!("ref ilegível ({e})"),
                        motivo: MOTIVO_REF_QUEBRADA.to_string(),
                    });
                    continue;
                }
            };
            let nome = r.name().as_bstr().to_string();
            if nome.starts_with(PREFIXO_NOTAS) {
                continue;
            }
            match r.peel_to_id() {
                Ok(id) => pontas.classificar(&local, nome, id.detach(), &mut fora),
                Err(_) => fora.push(ItemFora {
                    o_que: nome,
                    motivo: MOTIVO_REF_QUEBRADA.to_string(),
                }),
            }
        }
        // HEAD destacado pode apontar para commit fora de qualquer ref. Só o HEAD sem nascer (repositório
        // sem commits) é normal; outro erro é lacuna.
        match local.head() {
            Ok(head) if head.is_unborn() => {}
            Ok(head) => match head.into_peeled_id() {
                Ok(id) => pontas.classificar(&local, "HEAD".to_string(), id.detach(), &mut fora),
                Err(_) => fora.push(ItemFora {
                    o_que: "HEAD".to_string(),
                    motivo: MOTIVO_REF_QUEBRADA.to_string(),
                }),
            },
            Err(_) => fora.push(ItemFora {
                o_que: "HEAD".to_string(),
                motivo: MOTIVO_REF_QUEBRADA.to_string(),
            }),
        }
        let ordem = ordenar_commits(&local, pontas.commits)?;
        let mut h = Self {
            repo: Box::new(repo),
            filtro: Box::new(filtro),
            contagem: ContagemHistorico {
                commits: ordem.len() as u64,
                refs,
                notas: 0,
            },
            ordem,
            arvores_soltas: pontas.arvores,
            blobs_soltos: pontas.blobs,
            fora,
            caminhos: OnceLock::new(),
        };
        let (notas, fora_notas) = h.ler_notas()?;
        h.contagem.notas = notas.len() as u64;
        h.fora.extend(fora_notas);
        Ok(h)
    }

    /// Lacunas do histórico encontradas ao montar o escopo (vão para `Escopo.fora`).
    pub(crate) fn fora(&self) -> &[ItemFora] {
        &self.fora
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
            // Refs quebradas já viraram `ItemFora` em `novo`.
            let Ok(mut r) = r else { continue };
            if r.name().as_bstr().starts_with(PREFIXO_NOTAS.as_bytes()) {
                continue;
            }
            let Ok(id) = r.follow_to_object() else {
                continue;
            };
            let mut id = id.detach();
            loop {
                let Ok(cabecalho) = repo.find_header(id) else {
                    break;
                };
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
        // A visita nunca pede parada, então o `ControlFlow` devolvido não interessa.
        let _ = self.para_cada_raiz(&repo, &mut |_, arvore| {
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
            Ok(ControlFlow::Continue(()))
        })?;
        Ok(caminhos)
    }

    /// Chama `f(origem, árvore)` para cada commit (pais antes dos filhos, `origem` = id do commit) e
    /// depois para cada árvore apontada direto por uma ref (`origem` = nome da ref).
    fn para_cada_raiz(
        &self,
        repo: &gix::Repository,
        f: &mut VisitaRaiz<'_>,
    ) -> Result<ControlFlow<()>, String> {
        for id in &self.ordem {
            let arvore = arvore_do_commit(repo, *id)?;
            if f(&id.to_string(), arvore)?.is_break() {
                return Ok(ControlFlow::Break(()));
            }
        }
        for (nome, arvore) in &self.arvores_soltas {
            if f(nome, *arvore)?.is_break() {
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Entrega cada blob novo de cada commit (em relação aos commits já vistos, pais antes dos filhos),
    /// uma vez por par (blob, caminho). Links simbólicos e submódulos não são entregues. Blobs acima de
    /// `LIMITE_BLOB_BYTES` não são lidos e voltam como `ItemFora`. `ControlFlow::Break` para a leitura.
    ///
    /// Árvores apontadas direto por refs entram depois dos commits, com `commit` = nome da ref. Blobs
    /// apontados direto por refs vêm por último, com `commit` e `caminho` = nome da ref.
    pub fn blobs_introduzidos(
        &self,
        f: &mut dyn FnMut(BlobIntroduzido) -> ControlFlow<()>,
    ) -> Result<Vec<ItemFora>, String> {
        let repo = self.repo.to_thread_local();
        let mut fora = Vec::new();
        let mut fora_vistos: HashSet<String> = HashSet::new();
        let mut arvores_vistas: HashSet<(ObjectId, String)> = HashSet::new();
        let mut pares_vistos: HashSet<(ObjectId, String)> = HashSet::new();
        let fluxo = self.para_cada_raiz(&repo, &mut |origem, arvore| {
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
                    let fluxo =
                        entregar(&repo, e.id, origem, caminho, &mut fora, &mut fora_vistos, f)?;
                    if fluxo.is_break() {
                        return Ok(ControlFlow::Break(()));
                    }
                }
            }
            Ok(ControlFlow::Continue(()))
        })?;
        if fluxo.is_break() {
            return Ok(fora);
        }
        for (nome, blob) in &self.blobs_soltos {
            if !pares_vistos.insert((*blob, nome.clone())) {
                continue;
            }
            let fluxo = entregar(
                &repo,
                *blob,
                nome,
                nome.clone(),
                &mut fora,
                &mut fora_vistos,
                f,
            )?;
            if fluxo.is_break() {
                break;
            }
        }
        Ok(fora)
    }

    /// Notas de todas as refs `refs/notes/*`, inclusive versões antigas guardadas no histórico das
    /// notas, uma vez por (ref, objeto anotado, conteúdo). As versões mais recentes vêm primeiro.
    pub fn notas(&self) -> Result<Vec<Nota>, String> {
        Ok(self.ler_notas()?.0)
    }

    /// Lê as notas e devolve também as lacunas: ref de notas quebrada, nota ausente ou grande demais.
    fn ler_notas(&self) -> Result<(Vec<Nota>, Vec<ItemFora>), String> {
        let repo = self.repo.to_thread_local();
        let mut v = Vec::new();
        let mut fora = Vec::new();
        let plataforma = repo
            .references()
            .map_err(texto_erro("não foi possível ler as refs"))?;
        let prefixadas = plataforma
            .prefixed(PREFIXO_NOTAS)
            .map_err(texto_erro("não foi possível ler as refs de notas"))?;
        for r in prefixadas {
            let mut r = match r {
                Ok(r) => r,
                Err(e) => {
                    fora.push(ItemFora {
                        o_que: format!("ref de notas ilegível ({e})"),
                        motivo: MOTIVO_REF_QUEBRADA.to_string(),
                    });
                    continue;
                }
            };
            let referencia = r.name().as_bstr().to_string();
            let Ok(ponta) = r.peel_to_id() else {
                fora.push(ItemFora {
                    o_que: referencia,
                    motivo: MOTIVO_REF_QUEBRADA.to_string(),
                });
                continue;
            };
            let ponta = ponta.detach();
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
                            fora.push(ItemFora {
                                o_que: format!("{referencia}:{alvo}"),
                                motivo: MOTIVO_NOTA_AUSENTE.to_string(),
                            });
                            continue;
                        };
                        if cab.size() > LIMITE_BLOB_BYTES {
                            fora.push(ItemFora {
                                o_que: format!("{referencia}:{alvo}"),
                                motivo: MOTIVO_NOTA_GRANDE.to_string(),
                            });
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
        Ok((v, fora))
    }

    pub fn contagem(&self) -> ContagemHistorico {
        self.contagem
    }
}

/// Pontas do histórico separadas pelo tipo do objeto apontado (tags já descascadas).
#[derive(Default)]
struct Pontas {
    commits: Vec<ObjectId>,
    arvores: Vec<(String, ObjectId)>,
    blobs: Vec<(String, ObjectId)>,
}

impl Pontas {
    fn classificar(
        &mut self,
        repo: &gix::Repository,
        nome: String,
        id: ObjectId,
        fora: &mut Vec<ItemFora>,
    ) {
        match repo.find_header(id).map(|c| c.kind()) {
            Ok(gix::object::Kind::Commit) => self.commits.push(id),
            Ok(gix::object::Kind::Tree) => {
                if !self.arvores.iter().any(|(_, a)| *a == id) {
                    self.arvores.push((nome, id));
                }
            }
            Ok(gix::object::Kind::Blob) => {
                if !self.blobs.iter().any(|(_, b)| *b == id) {
                    self.blobs.push((nome, id));
                }
            }
            // Tag já foi descascada por `peel_to_id`; não sobra nada a varrer.
            Ok(gix::object::Kind::Tag) => {}
            Err(_) => fora.push(ItemFora {
                o_que: nome,
                motivo: MOTIVO_REF_QUEBRADA.to_string(),
            }),
        }
    }
}

/// Lê e entrega um blob, ou registra em `fora` (uma vez por caminho) se ausente ou grande demais.
fn entregar(
    repo: &gix::Repository,
    id: ObjectId,
    commit: &str,
    caminho: String,
    fora: &mut Vec<ItemFora>,
    fora_vistos: &mut HashSet<String>,
    f: &mut dyn FnMut(BlobIntroduzido) -> ControlFlow<()>,
) -> Result<ControlFlow<()>, String> {
    let cabecalho = repo
        .try_find_header(id)
        .map_err(texto_erro("não foi possível ler um blob"))?;
    let motivo = match cabecalho {
        None => Some(MOTIVO_AUSENTE),
        Some(c) if c.size() > LIMITE_BLOB_BYTES => Some(MOTIVO_GRANDE),
        Some(_) => None,
    };
    if let Some(motivo) = motivo {
        if fora_vistos.insert(caminho.clone()) {
            fora.push(ItemFora {
                o_que: caminho,
                motivo: motivo.to_string(),
            });
        }
        return Ok(ControlFlow::Continue(()));
    }
    let conteudo = repo
        .find_blob(id)
        .map_err(texto_erro("não foi possível ler um blob"))?
        .detach()
        .data;
    Ok(f(BlobIntroduzido {
        commit: commit.to_string(),
        caminho,
        conteudo,
    }))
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
/// (pós-ordem iterativa, sem recursão). As pontas já foram classificadas como commits.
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
        if !vistos.insert(ponta) {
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
