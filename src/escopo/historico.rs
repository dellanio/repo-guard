//! Leitura do histórico Git com `gix`: commits de todas as refs, tags anotadas, caminhos que já
//! existiram, blobs introduzidos e Git Notes. Nada é executado e nenhum filtro é aplicado.

use super::{FiltroIgnorados, LIMITE_BLOB_BYTES};
use crate::i18n::{Msg, msg};
use crate::modelo::{ItemFora, Texto};
use gix::ObjectId;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::ops::ControlFlow;
use std::rc::Rc;
use std::sync::OnceLock;

const PREFIXO_NOTAS: &str = "refs/notes/";

/// O `commit` dos blobs preparados no índice (`git add`) que o disco já não tem.
pub const ROTULO_INDICE: &str = "index";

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
    ajustes: Box<Ajustes>,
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
    caminhos: OnceLock<Result<BTreeSet<String>, Msg>>,
}

impl fmt::Debug for Historico {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Historico")
            .field("git_dir", &self.repo.git_dir())
            .field("contagem", &self.contagem)
            .finish()
    }
}

/// Teto de um percurso das árvores do histórico. Árvores compartilhadas são expandidas uma vez por
/// caminho, então poucos KB de objetos (uma "bomba de árvores") podem descrever bilhões de caminhos.
#[derive(Clone, Copy, Debug)]
pub struct LimiteArvores {
    /// Entradas de árvore visitadas, somando cada par (árvore, caminho) uma vez.
    pub entradas: u64,
    /// Bytes guardados em memória (caminhos, com um custo fixo por item, e textos das notas).
    pub bytes: u64,
    /// Pastas aninhadas.
    pub profundidade: usize,
}

impl LimiteArvores {
    /// Folgado para monorepos reais com histórico longo; uma bomba o estoura em segundos, com memória
    /// abaixo de 1 GB.
    pub const PADRAO: LimiteArvores = LimiteArvores {
        entradas: 20_000_000,
        bytes: 512 << 20,
        profundidade: 512,
    };
}

/// Teto de entradas guardadas em `Orcamento::lidas` (alguns MB); cheio, recomeça vazio.
const MAX_ENTRADAS_LIDAS: usize = 50_000;
/// Custo fixo, em bytes, cobrado por caminho guardado, além do texto dele.
const CUSTO_POR_ITEM: u64 = 64;
/// Objeto árvore maior que isto (cerca de 400 mil entradas) não é nem descompactado.
const TAMANHO_MAXIMO_ARVORE: u64 = 16 << 20;

/// O que um percurso já gastou do `LimiteArvores`.
struct Orcamento {
    limite: LimiteArvores,
    entradas: u64,
    bytes: u64,
    /// Árvores lidas há pouco: numa bomba as mesmas poucas voltam milhões de vezes, e descompactar cada
    /// uma de novo seria quase todo o tempo do percurso.
    lidas: HashMap<ObjectId, Rc<Vec<EntradaArvore>>>,
    /// Entradas somadas em `lidas`.
    entradas_lidas: usize,
}

impl Orcamento {
    fn novo(limite: LimiteArvores) -> Self {
        Self {
            limite,
            entradas: 0,
            bytes: 0,
            lidas: HashMap::new(),
            entradas_lidas: 0,
        }
    }

    fn reter(&mut self, bytes: usize) -> Result<(), Msg> {
        self.bytes = self.bytes.saturating_add(bytes as u64 + CUSTO_POR_ITEM);
        if self.bytes > self.limite.bytes {
            return Err(msg::history_tree_limit());
        }
        Ok(())
    }

    /// Marca a subárvore como vista e a empilha, se ainda não foi vista neste caminho.
    fn empilhar(
        &mut self,
        pilha: &mut Vec<Pendente>,
        vistas: &mut HashSet<(ObjectId, String)>,
        id: ObjectId,
        caminho: String,
        nivel: usize,
    ) -> Result<(), Msg> {
        if !vistas.insert((id, caminho.clone())) {
            return Ok(());
        }
        if nivel > self.limite.profundidade {
            return Err(msg::history_tree_limit());
        }
        self.reter(caminho.len())?;
        pilha.push((id, caminho, nivel));
        Ok(())
    }

    fn ler_arvore(
        &mut self,
        repo: &gix::Repository,
        id: ObjectId,
    ) -> Result<Rc<Vec<EntradaArvore>>, Msg> {
        if let Some(entradas) = self.lidas.get(&id).cloned() {
            self.contar(entradas.len())?;
            return Ok(entradas);
        }
        // Árvore ausente segue para `find_tree`, que dá o erro de sempre.
        if let Ok(Some(c)) = repo.try_find_header(id)
            && c.size() > TAMANHO_MAXIMO_ARVORE
        {
            return Err(msg::history_tree_limit());
        }
        let entradas = Rc::new(ler_arvore(repo, id)?);
        self.contar(entradas.len())?;
        if self.entradas_lidas + entradas.len() > MAX_ENTRADAS_LIDAS {
            self.lidas.clear();
            self.entradas_lidas = 0;
        }
        if entradas.len() <= MAX_ENTRADAS_LIDAS {
            self.entradas_lidas += entradas.len();
            self.lidas.insert(id, Rc::clone(&entradas));
        }
        Ok(entradas)
    }

    fn contar(&mut self, entradas: usize) -> Result<(), Msg> {
        self.entradas = self.entradas.saturating_add(entradas as u64);
        if self.entradas > self.limite.entradas {
            return Err(msg::history_tree_limit());
        }
        Ok(())
    }
}

/// Árvore por percorrer: `(id, caminho, nível)`.
type Pendente = (ObjectId, String, usize);

/// O que quem monta o escopo escolhe para a leitura do histórico.
struct Ajustes {
    filtro: FiltroIgnorados,
    limite: LimiteArvores,
    /// Entradas do índice cujo conteúdo difere do disco: `(caminho, id)`, entregues por
    /// `blobs_introduzidos` com `commit` = `ROTULO_INDICE`.
    preparados: Vec<(String, ObjectId)>,
}

/// Visita de uma raiz de travessia: `(origem, id da árvore)`.
type VisitaRaiz<'a> = dyn FnMut(&str, ObjectId) -> Result<ControlFlow<()>, Msg> + 'a;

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
        preparados: Vec<(String, ObjectId)>,
        limite: LimiteArvores,
    ) -> Result<Self, Msg> {
        let local = repo.to_thread_local();
        let mut pontas = Pontas::default();
        let mut fora = Vec::new();
        let mut refs = 0u64;
        let plataforma = local.references().map_err(msg::history_err_read_refs)?;
        for r in plataforma.all().map_err(msg::history_err_read_refs)? {
            refs += 1;
            // Ref ilegível ou pendurada (ex.: `refs/remotes/origin/HEAD` simbólica para ref apagada):
            // registra a lacuna e segue, em vez de perder a varredura inteira.
            let mut r = match r {
                Ok(r) => r,
                Err(e) => {
                    fora.push(ItemFora {
                        o_que: Texto::Msg(msg::history_unreadable_ref(e)),
                        motivo: msg::history_broken_ref(),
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
                    o_que: Texto::Literal(nome),
                    motivo: msg::history_broken_ref(),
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
                    o_que: Texto::Literal("HEAD".to_string()),
                    motivo: msg::history_broken_ref(),
                }),
            },
            Err(_) => fora.push(ItemFora {
                o_que: Texto::Literal("HEAD".to_string()),
                motivo: msg::history_broken_ref(),
            }),
        }
        let ordem = ordenar_commits(&local, pontas.commits)?;
        let mut h = Self {
            repo: Box::new(repo),
            ajustes: Box::new(Ajustes {
                filtro,
                limite,
                preparados,
            }),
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
        // O teto das árvores é conferido já aqui: estourado, o histórico inteiro fica não verificado.
        let grande = msg::history_tree_limit();
        let mut estourou = false;
        match h.ler_notas() {
            Ok((notas, fora_notas)) => {
                h.contagem.notas = notas.len() as u64;
                h.fora.extend(fora_notas);
            }
            Err(e) if e == grande => estourou = true,
            Err(e) => return Err(e),
        }
        // Outros erros ficam guardados e voltam a quem pedir os caminhos.
        estourou |= h.caminhos_brutos().err() == Some(grande.clone());
        if estourou {
            h.fora.push(ItemFora {
                o_que: Texto::Msg(msg::scope_history()),
                motivo: grande,
            });
        }
        Ok(h)
    }

    /// Lacunas do histórico encontradas ao montar o escopo (vão para `Escopo.fora`).
    pub(crate) fn fora(&self) -> &[ItemFora] {
        &self.fora
    }

    /// Todos os commits de todas as refs (inclui tags, remotos, stash; exclui `refs/notes/*`), sem repetir.
    /// Ordem: do mais novo para o mais antigo (filhos antes dos pais).
    pub fn commits(&self) -> Result<Vec<CommitInfo>, Msg> {
        let repo = self.repo.to_thread_local();
        let mut v = Vec::with_capacity(self.ordem.len());
        for id in self.ordem.iter().rev() {
            let c = repo
                .find_commit(*id)
                .map_err(msg::history_err_read_commit)?;
            let autor = c.author().map_err(msg::history_err_unreadable_author)?;
            let autor_email = texto(autor.email).trim().to_string();
            let committer = c
                .committer()
                .map_err(msg::history_err_unreadable_committer)?;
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
    pub fn tags_anotadas(&self) -> Result<Vec<TagInfo>, Msg> {
        let repo = self.repo.to_thread_local();
        let mut vistos = HashSet::new();
        let mut v = Vec::new();
        let plataforma = repo.references().map_err(msg::history_err_read_refs)?;
        for r in plataforma.all().map_err(msg::history_err_read_refs)? {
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
                let tag = repo.find_tag(id).map_err(msg::history_err_read_tag)?;
                let dec = tag.decode().map_err(msg::history_err_unreadable_tag)?;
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
    pub fn caminhos_historicos(&self) -> Result<BTreeSet<String>, Msg> {
        Ok(self
            .caminhos_brutos()?
            .iter()
            .filter(|c| !self.ajustes.filtro.remove(c))
            .cloned()
            .collect())
    }

    pub(crate) fn caminhos_brutos(&self) -> Result<&BTreeSet<String>, Msg> {
        self.caminhos
            .get_or_init(|| self.calcular_caminhos())
            .as_ref()
            .map_err(Clone::clone)
    }

    fn calcular_caminhos(&self) -> Result<BTreeSet<String>, Msg> {
        let repo = self.repo.to_thread_local();
        let mut caminhos = BTreeSet::new();
        let mut arvores_vistas: HashSet<(ObjectId, String)> = HashSet::new();
        let mut orcamento = Orcamento::novo(self.ajustes.limite);
        // A visita nunca pede parada, então o `ControlFlow` devolvido não interessa.
        let _ = self.para_cada_raiz(&repo, &mut |_, arvore| {
            let mut pilha = Vec::new();
            orcamento.empilhar(&mut pilha, &mut arvores_vistas, arvore, String::new(), 0)?;
            while let Some((arvore, prefixo, nivel)) = pilha.pop() {
                for e in orcamento.ler_arvore(&repo, arvore)?.iter() {
                    let caminho = juntar(&prefixo, &e.nome);
                    if e.modo.is_tree() {
                        let vistas = &mut arvores_vistas;
                        orcamento.empilhar(&mut pilha, vistas, e.id, caminho, nivel + 1)?;
                    } else if !caminhos.contains(&caminho) {
                        orcamento.reter(caminho.len())?;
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
    ) -> Result<ControlFlow<()>, Msg> {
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
    /// apontados direto por refs vêm depois, com `commit` e `caminho` = nome da ref. Por último vêm os
    /// blobs preparados no índice que o disco já não tem (`commit` = `ROTULO_INDICE`).
    pub fn blobs_introduzidos(
        &self,
        f: &mut dyn FnMut(BlobIntroduzido) -> ControlFlow<()>,
    ) -> Result<Vec<ItemFora>, Msg> {
        self.blobs_introduzidos_ate(&|_| LIMITE_BLOB_BYTES, f)
    }

    /// Como `blobs_introduzidos`, com o limite de tamanho escolhido por caminho.
    pub fn blobs_introduzidos_ate(
        &self,
        limite: &dyn Fn(&str) -> u64,
        f: &mut dyn FnMut(BlobIntroduzido) -> ControlFlow<()>,
    ) -> Result<Vec<ItemFora>, Msg> {
        let repo = self.repo.to_thread_local();
        let mut fora = Vec::new();
        let mut fora_vistos: HashSet<String> = HashSet::new();
        let mut arvores_vistas: HashSet<(ObjectId, String)> = HashSet::new();
        let mut pares_vistos: HashSet<(ObjectId, String)> = HashSet::new();
        // Árvores acima do teto: nem começa (um percurso cortado no meio não diria o que faltou).
        let grande = msg::history_tree_limit();
        if self.caminhos_brutos().err() == Some(grande.clone()) {
            return Err(grande);
        }
        let mut orcamento = Orcamento::novo(self.ajustes.limite);
        let fluxo = self.para_cada_raiz(&repo, &mut |origem, arvore| {
            let mut pilha = Vec::new();
            orcamento.empilhar(&mut pilha, &mut arvores_vistas, arvore, String::new(), 0)?;
            while let Some((arvore, prefixo, nivel)) = pilha.pop() {
                for e in orcamento.ler_arvore(&repo, arvore)?.iter() {
                    let caminho = juntar(&prefixo, &e.nome);
                    if e.modo.is_tree() {
                        let vistas = &mut arvores_vistas;
                        orcamento.empilhar(&mut pilha, vistas, e.id, caminho, nivel + 1)?;
                        continue;
                    }
                    if !e.modo.is_blob() || self.ajustes.filtro.remove(&caminho) {
                        continue;
                    }
                    if !pares_vistos.insert((e.id, caminho.clone())) {
                        continue;
                    }
                    orcamento.reter(caminho.len())?;
                    let teto = limite(&caminho);
                    let fluxo = entregar(
                        &repo,
                        e.id,
                        origem,
                        caminho,
                        teto,
                        &mut fora,
                        &mut fora_vistos,
                        f,
                    )?;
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
                limite(nome),
                &mut fora,
                &mut fora_vistos,
                f,
            )?;
            if fluxo.is_break() {
                return Ok(fora);
            }
        }
        self.entregar_preparados(
            &repo,
            limite,
            &mut pares_vistos,
            &mut fora,
            &mut fora_vistos,
            f,
        )?;
        Ok(fora)
    }

    /// Só os blobs preparados no índice que o disco já não tem (`commit` = `ROTULO_INDICE`), com o mesmo
    /// filtro e o mesmo limite de `blobs_introduzidos`, para quem não lê o histórico.
    pub fn blobs_preparados(
        &self,
        f: &mut dyn FnMut(BlobIntroduzido) -> ControlFlow<()>,
    ) -> Result<Vec<ItemFora>, Msg> {
        self.blobs_preparados_ate(&|_| LIMITE_BLOB_BYTES, f)
    }

    /// Como `blobs_preparados`, com o limite de tamanho escolhido por caminho.
    pub fn blobs_preparados_ate(
        &self,
        limite: &dyn Fn(&str) -> u64,
        f: &mut dyn FnMut(BlobIntroduzido) -> ControlFlow<()>,
    ) -> Result<Vec<ItemFora>, Msg> {
        let repo = self.repo.to_thread_local();
        let mut fora = Vec::new();
        self.entregar_preparados(
            &repo,
            limite,
            &mut HashSet::new(),
            &mut fora,
            &mut HashSet::new(),
            f,
        )?;
        Ok(fora)
    }

    /// Entrega os preparados cujo par (blob, caminho) ainda não está em `pares_vistos`.
    fn entregar_preparados(
        &self,
        repo: &gix::Repository,
        limite: &dyn Fn(&str) -> u64,
        pares_vistos: &mut HashSet<(ObjectId, String)>,
        fora: &mut Vec<ItemFora>,
        fora_vistos: &mut HashSet<String>,
        f: &mut dyn FnMut(BlobIntroduzido) -> ControlFlow<()>,
    ) -> Result<(), Msg> {
        for (caminho, blob) in &self.ajustes.preparados {
            if self.ajustes.filtro.remove(caminho) || !pares_vistos.insert((*blob, caminho.clone()))
            {
                continue;
            }
            let fluxo = entregar(
                repo,
                *blob,
                ROTULO_INDICE,
                caminho.clone(),
                limite(caminho),
                fora,
                fora_vistos,
                f,
            )?;
            if fluxo.is_break() {
                break;
            }
        }
        Ok(())
    }

    /// Notas de todas as refs `refs/notes/*`, inclusive versões antigas guardadas no histórico das
    /// notas, uma vez por (ref, objeto anotado, conteúdo). As versões mais recentes vêm primeiro.
    pub fn notas(&self) -> Result<Vec<Nota>, Msg> {
        Ok(self.ler_notas()?.0)
    }

    /// Lê as notas e devolve também as lacunas: ref de notas quebrada, nota ausente ou grande demais.
    fn ler_notas(&self) -> Result<(Vec<Nota>, Vec<ItemFora>), Msg> {
        let repo = self.repo.to_thread_local();
        let mut v = Vec::new();
        let mut fora = Vec::new();
        let plataforma = repo.references().map_err(msg::history_err_read_refs)?;
        let prefixadas = plataforma
            .prefixed(PREFIXO_NOTAS)
            .map_err(msg::history_err_read_notes_refs)?;
        let mut orcamento = Orcamento::novo(self.ajustes.limite);
        for r in prefixadas {
            let mut r = match r {
                Ok(r) => r,
                Err(e) => {
                    fora.push(ItemFora {
                        o_que: Texto::Msg(msg::history_unreadable_notes_ref(e)),
                        motivo: msg::history_broken_ref(),
                    });
                    continue;
                }
            };
            let referencia = r.name().as_bstr().to_string();
            let Ok(ponta) = r.peel_to_id() else {
                fora.push(ItemFora {
                    o_que: Texto::Literal(referencia),
                    motivo: msg::history_broken_ref(),
                });
                continue;
            };
            let ponta = ponta.detach();
            let mut vistos: HashSet<(String, ObjectId)> = HashSet::new();
            let mut commits_vistos = HashSet::new();
            let mut arvores_vistas = HashSet::new();
            let mut fila = std::collections::VecDeque::from([ponta]);
            while let Some(c) = fila.pop_front() {
                if !commits_vistos.insert(c) {
                    continue;
                }
                let commit = repo
                    .find_commit(c)
                    .map_err(msg::history_err_read_notes_commit)?;
                fila.extend(commit.parent_ids().map(|p| p.detach()));
                let arvore = commit
                    .tree_id()
                    .map_err(msg::history_err_notes_commit_no_tree)?
                    .detach();
                let mut pilha = Vec::new();
                orcamento.empilhar(&mut pilha, &mut arvores_vistas, arvore, String::new(), 0)?;
                while let Some((arvore, prefixo, nivel)) = pilha.pop() {
                    for e in orcamento.ler_arvore(&repo, arvore)?.iter() {
                        // Notas ficam em leques: "ab/cdef…"; o alvo é o caminho sem as barras.
                        let alvo = format!("{prefixo}{}", e.nome);
                        if e.modo.is_tree() {
                            let vistas = &mut arvores_vistas;
                            orcamento.empilhar(&mut pilha, vistas, e.id, alvo, nivel + 1)?;
                            continue;
                        }
                        if !e.modo.is_blob() || !vistos.insert((alvo.clone(), e.id)) {
                            continue;
                        }
                        let Some(cab) = repo
                            .try_find_header(e.id)
                            .map_err(msg::history_err_read_note)?
                        else {
                            fora.push(ItemFora {
                                o_que: Texto::Literal(format!("{referencia}:{alvo}")),
                                motivo: msg::history_note_missing(),
                            });
                            continue;
                        };
                        if cab.size() > LIMITE_BLOB_BYTES {
                            fora.push(ItemFora {
                                o_que: Texto::Literal(format!("{referencia}:{alvo}")),
                                motivo: msg::history_note_too_large(),
                            });
                            continue;
                        }
                        let dados = repo
                            .find_blob(e.id)
                            .map_err(msg::history_err_read_note)?
                            .detach()
                            .data;
                        orcamento.reter(alvo.len() + referencia.len() + dados.len())?;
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
                o_que: Texto::Literal(nome),
                motivo: msg::history_broken_ref(),
            }),
        }
    }
}

/// Lê e entrega um blob, ou registra em `fora` (uma vez por caminho) se ausente ou grande demais.
#[allow(clippy::too_many_arguments)]
fn entregar(
    repo: &gix::Repository,
    id: ObjectId,
    commit: &str,
    caminho: String,
    limite: u64,
    fora: &mut Vec<ItemFora>,
    fora_vistos: &mut HashSet<String>,
    f: &mut dyn FnMut(BlobIntroduzido) -> ControlFlow<()>,
) -> Result<ControlFlow<()>, Msg> {
    let cabecalho = repo
        .try_find_header(id)
        .map_err(msg::history_err_read_blob)?;
    let motivo = match cabecalho {
        None => Some(msg::history_object_missing()),
        Some(c) if c.size() > limite => Some(msg::coverage_too_large()),
        Some(_) => None,
    };
    if let Some(motivo) = motivo {
        if fora_vistos.insert(caminho.clone()) {
            fora.push(ItemFora {
                o_que: Texto::Literal(caminho),
                motivo,
            });
        }
        return Ok(ControlFlow::Continue(()));
    }
    let conteudo = repo
        .find_blob(id)
        .map_err(msg::history_err_read_blob)?
        .detach()
        .data;
    Ok(f(BlobIntroduzido {
        commit: commit.to_string(),
        caminho,
        conteudo,
    }))
}

fn arvore_do_commit(repo: &gix::Repository, id: ObjectId) -> Result<ObjectId, Msg> {
    Ok(repo
        .find_commit(id)
        .map_err(msg::history_err_read_commit)?
        .tree_id()
        .map_err(msg::history_err_commit_no_tree)?
        .detach())
}

fn ler_arvore(repo: &gix::Repository, id: ObjectId) -> Result<Vec<EntradaArvore>, Msg> {
    let arvore = repo.find_tree(id).map_err(msg::history_err_read_tree)?;
    let dec = arvore.decode().map_err(msg::history_err_unreadable_tree)?;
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
fn ordenar_commits(repo: &gix::Repository, pontas: Vec<ObjectId>) -> Result<Vec<ObjectId>, Msg> {
    let pais_de = |id: ObjectId| -> Result<Vec<ObjectId>, Msg> {
        let c = repo.find_commit(id).map_err(msg::history_err_read_commit)?;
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
