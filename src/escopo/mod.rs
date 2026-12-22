//! O que entra na varredura: arquivos rastreados, não rastreados (não ignorados) e o histórico Git.
//!
//! Regra de segurança: nada do repositório avaliado é executado. O acesso ao Git é só por `gix`,
//! sem o binário `git`, sem hooks, sem fsmonitor e sem filtros (smudge/textconv): blobs são lidos crus
//! do banco de objetos. Links simbólicos nunca são seguidos.

pub mod historico;

pub use historico::{
    BlobIntroduzido, CommitInfo, ContagemHistorico, Historico, LimiteArvores, Nota, ROTULO_INDICE,
    TagInfo,
};

use crate::i18n::{Msg, msg};
use crate::modelo::{ItemFora, Texto};
use crate::padroes_proibidos::nunca_ignoravel;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;

/// Limite de leitura de conteúdo por arquivo ou blob. Acima dele o conteúdo não é lido e o caminho
/// entra em `fora`.
pub const LIMITE_BLOB_BYTES: u64 = 5 * 1024 * 1024;

/// Estado do histórico Git do escopo.
#[derive(Debug)]
pub enum EstadoHistorico {
    /// A pasta não está dentro de um repositório Git.
    SemGit,
    /// Clone raso: o histórico está incompleto e não pode ser verificado.
    Raso,
    /// Histórico completo (pode ter zero commits).
    Completo(Historico),
}

/// Um glob de `ignorados` do `.repoguard.yml` e os caminhos que ele casou.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ignorado {
    pub glob: String,
    /// Todos os caminhos casados (árvore atual e histórico), ordenados.
    pub caminhos: Vec<String>,
    /// Os caminhos casados que continuaram no escopo por serem de segurança ou rastro de agente.
    pub nao_ignoraveis: Vec<String>,
}

/// O que a varredura cobre.
#[derive(Debug)]
pub struct Escopo {
    /// Raiz do repositório (ou a própria pasta pedida, se não houver Git).
    pub raiz: PathBuf,
    /// Pasta pedida pelo usuário.
    pub pedido: PathBuf,
    /// Arquivos do índice, relativos à raiz, com `/`, ordenados.
    pub rastreados: Vec<String>,
    /// Arquivos fora do índice e não ignorados pelo Git, relativos à raiz, com `/`, ordenados.
    pub nao_rastreados: Vec<String>,
    pub historico: EstadoHistorico,
    pub fora: Vec<ItemFora>,
    pub ignorados: Vec<Ignorado>,
    /// Caminhos que são links simbólicos (no índice ou no disco): `ler` nunca os segue.
    links: HashSet<String>,
}

impl Escopo {
    /// Escopo sem nenhum arquivo, para relatórios que não varrem a pasta (`github check`).
    pub fn vazio(raiz: PathBuf) -> Escopo {
        Escopo::para_teste(raiz, vec![], vec![])
    }

    /// Monta um escopo sem Git (histórico `SemGit`, sem links, sem itens fora ou ignorados) para testes
    /// de validador. Os arquivos devem existir em `raiz`.
    #[doc(hidden)]
    pub fn para_teste(
        raiz: PathBuf,
        rastreados: Vec<String>,
        nao_rastreados: Vec<String>,
    ) -> Escopo {
        Escopo {
            pedido: raiz.clone(),
            raiz,
            rastreados,
            nao_rastreados,
            historico: EstadoHistorico::SemGit,
            fora: Vec::new(),
            ignorados: Vec::new(),
            links: HashSet::new(),
        }
    }

    /// Lê o conteúdo de um arquivo da árvore de trabalho. Devolve `None` se o caminho sair da raiz,
    /// passar por um link simbólico, não for arquivo comum ou passar de `LIMITE_BLOB_BYTES`.
    pub fn ler(&self, rel: &str) -> Option<Vec<u8>> {
        if self.links.contains(rel) {
            return None;
        }
        ler_sem_seguir(&self.raiz, rel, LIMITE_BLOB_BYTES)
            .ok()
            .flatten()
    }

    /// Abre um arquivo da árvore de trabalho, com o tamanho dele, para quem lê por saltos e escolhe o
    /// próprio limite. Recusa o mesmo que `ler`, menos o tamanho.
    pub fn abrir(&self, rel: &str) -> Option<(fs::File, u64)> {
        if self.links.contains(rel) {
            return None;
        }
        abrir_sem_seguir(&self.raiz, rel).ok().flatten()
    }

    /// Metadados de um caminho da árvore de trabalho sem seguir link simbólico em **nenhum** componente
    /// (`symlink_metadata` em cada um). Um link no último componente volta como link; um link no meio do
    /// caminho, caminho inválido ou metadado ilegível voltam como `Err` com o motivo.
    pub fn metadados(&self, rel: &str) -> Result<fs::Metadata, ErroMetadados> {
        metadados_sem_seguir(&self.raiz, rel)
    }
}

/// Por que `Escopo::metadados` não devolveu os metadados de um caminho.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErroMetadados {
    /// Caminho absoluto, com `..`, `.`, vazio ou inválido na plataforma.
    CaminhoInvalido,
    /// O sistema não deixou ler os metadados.
    Ilegiveis,
    /// Algum componente do meio do caminho é link simbólico.
    PaiLink,
    /// O arquivo (ou uma pasta do caminho) não existe na árvore de trabalho.
    Ausente,
}

impl ErroMetadados {
    /// O motivo, como item de `cobertura.fora`.
    pub fn motivo(self) -> Msg {
        match self {
            ErroMetadados::CaminhoInvalido => msg::coverage_invalid_path(),
            ErroMetadados::Ilegiveis => msg::coverage_unreadable_metadata(),
            ErroMetadados::PaiLink => msg::coverage_through_symlink(),
            ErroMetadados::Ausente => msg::coverage_missing_from_worktree(),
        }
    }
}

/// Por que `ler_sem_seguir` recusou ler um arquivo. Não carrega conteúdo do arquivo.
#[derive(Debug)]
pub enum ErroLeitura {
    /// Caminho absoluto, com `..`, `.`, vazio ou, no Windows, com `\` ou `:`.
    CaminhoInvalido,
    /// Algum componente é link simbólico, ou o último não é arquivo comum.
    Link,
    /// O arquivo passa de `limite` bytes.
    AcimaDoLimite,
    Io(std::io::Error),
}

/// Único leitor de arquivo cujo caminho é controlado pelo repositório avaliado. Confere cada componente
/// com `symlink_metadata` (nunca segue link), recusa o que não for arquivo comum e o que passar de
/// `limite` bytes. Ausente (o arquivo ou um diretório do caminho) devolve `Ok(None)`.
/// `rel` é relativo à raiz, com `/`.
pub fn ler_sem_seguir(raiz: &Path, rel: &str, limite: u64) -> Result<Option<Vec<u8>>, ErroLeitura> {
    let Some((arquivo, tamanho)) = abrir_sem_seguir(raiz, rel)? else {
        return Ok(None);
    };
    if tamanho > limite {
        return Err(ErroLeitura::AcimaDoLimite);
    }
    let mut buf = Vec::new();
    arquivo
        .take(limite.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(ErroLeitura::Io)?;
    if buf.len() as u64 > limite {
        return Err(ErroLeitura::AcimaDoLimite);
    }
    Ok(Some(buf))
}

/// Abre um arquivo comum sem seguir link em nenhum componente e devolve o tamanho dado pelo próprio
/// arquivo aberto.
fn abrir_sem_seguir(raiz: &Path, rel: &str) -> Result<Option<(fs::File, u64)>, ErroLeitura> {
    let componentes = componentes_seguros(rel).ok_or(ErroLeitura::CaminhoInvalido)?;
    let mut atual = raiz.to_path_buf();
    let total = componentes.len();
    for (i, c) in componentes.into_iter().enumerate() {
        atual.push(c);
        let meta = match fs::symlink_metadata(&atual) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ErroLeitura::Io(e)),
        };
        let ultimo = i + 1 == total;
        if meta.file_type().is_symlink() || (ultimo && !meta.is_file()) {
            return Err(ErroLeitura::Link);
        }
        if !ultimo && !meta.is_dir() {
            return Ok(None);
        }
    }
    let arquivo = fs::File::open(&atual).map_err(ErroLeitura::Io)?;
    let meta = arquivo.metadata().map_err(ErroLeitura::Io)?;
    if !meta.is_file() {
        return Err(ErroLeitura::Link);
    }
    Ok(Some((arquivo, meta.len())))
}

fn metadados_sem_seguir(raiz: &Path, rel: &str) -> Result<fs::Metadata, ErroMetadados> {
    let componentes = componentes_seguros(rel).ok_or(ErroMetadados::CaminhoInvalido)?;
    let mut atual = raiz.to_path_buf();
    let total = componentes.len();
    for (i, c) in componentes.into_iter().enumerate() {
        atual.push(c);
        let meta = match fs::symlink_metadata(&atual) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ErroMetadados::Ausente);
            }
            Err(_) => return Err(ErroMetadados::Ilegiveis),
        };
        if i + 1 == total {
            return Ok(meta);
        }
        if meta.file_type().is_symlink() {
            return Err(ErroMetadados::PaiLink);
        }
        if !meta.is_dir() {
            return Err(ErroMetadados::Ausente);
        }
    }
    Err(ErroMetadados::CaminhoInvalido)
}

/// Divide um caminho relativo com `/` em componentes, recusando absolutos, `.`, `..`, vazios e,
/// no Windows, `\` e `:` (que mudariam o sentido do caminho).
fn componentes_seguros(rel: &str) -> Option<Vec<&str>> {
    if rel.is_empty() {
        return None;
    }
    let mut v = Vec::new();
    for c in rel.split('/') {
        if c.is_empty() || c == "." || c == ".." || c.contains('\0') {
            return None;
        }
        if cfg!(windows) && (c.contains('\\') || c.contains(':')) {
            return None;
        }
        v.push(c);
    }
    Some(v)
}

/// Globs de `ignorados` compilados.
#[derive(Clone)]
pub(crate) struct FiltroIgnorados {
    globs: Vec<String>,
    conjunto: GlobSet,
}

impl fmt::Debug for FiltroIgnorados {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FiltroIgnorados")
            .field("globs", &self.globs)
            .finish()
    }
}

impl FiltroIgnorados {
    fn novo(globs: &[String]) -> Result<Self, Msg> {
        let mut b = GlobSetBuilder::new();
        for g in globs {
            let glob = Glob::new(g).map_err(|e| msg::config_glob_invalid(e, g))?;
            b.add(glob);
        }
        let conjunto = b.build().map_err(msg::scope_globs_compile_failed)?;
        Ok(Self {
            globs: globs.to_vec(),
            conjunto,
        })
    }

    fn vazio(&self) -> bool {
        self.globs.is_empty()
    }

    /// `true` se o caminho sai do escopo: casa com algum glob e não é nunca ignorável.
    pub(crate) fn remove(&self, caminho: &str) -> bool {
        !self.vazio() && self.conjunto.is_match(caminho) && !nunca_ignoravel(caminho)
    }

    /// Índices dos globs que casam com o caminho.
    fn casados(&self, caminho: &str) -> Vec<usize> {
        if self.vazio() {
            return Vec::new();
        }
        self.conjunto.matches(caminho)
    }
}

/// Raiz que `montar_escopo` usaria para `pedido`: a do repositório Git que contém a pasta
/// (descoberta só com `gix`, sem o binário `git`) ou a própria pasta, se não houver repositório.
pub fn descobrir_raiz(pedido: &Path) -> Result<PathBuf, Msg> {
    let pedido = std::path::absolute(pedido).map_err(msg::scope_path_invalid)?;
    let meta = fs::metadata(&pedido).map_err(|e| msg::scope_cannot_access(e, pedido.display()))?;
    if !meta.is_dir() {
        return Err(msg::scope_not_a_folder(pedido.display()));
    }
    match gix::discover::upwards(&pedido) {
        Ok(_) => {
            let seguro = abrir_repositorio(&pedido)?;
            let repo = seguro.to_thread_local();
            match repo.workdir() {
                Some(w) => std::path::absolute(w).map_err(msg::scope_root_invalid),
                None => Err(msg::scope_bare_unsupported()),
            }
        }
        Err(e) if sem_repositorio(&e) => Ok(pedido),
        Err(e) => Err(msg::scope_git_open_failed(e)),
    }
}

/// Monta o escopo a partir da pasta pedida. Se ela estiver dentro de um repositório Git, a raiz é a do
/// repositório (o `pedido` fica registrado). Sem repositório, lista todos os arquivos da pasta.
pub fn montar_escopo(pedido: &Path, ignorados: &[String]) -> Result<Escopo, Msg> {
    montar_escopo_com_limite(pedido, ignorados, LimiteArvores::PADRAO)
}

/// Como `montar_escopo`, com o teto das árvores do histórico escolhido por quem chama (testes).
#[doc(hidden)]
pub fn montar_escopo_com_limite(
    pedido: &Path,
    ignorados: &[String],
    limite: LimiteArvores,
) -> Result<Escopo, Msg> {
    let pedido = std::path::absolute(pedido).map_err(msg::scope_path_invalid)?;
    let meta = fs::metadata(&pedido).map_err(|e| msg::scope_cannot_access(e, pedido.display()))?;
    if !meta.is_dir() {
        return Err(msg::scope_not_a_folder(pedido.display()));
    }
    let filtro = FiltroIgnorados::novo(ignorados)?;

    match gix::discover::upwards(&pedido) {
        Ok(_) => montar_com_git(pedido, filtro, limite),
        Err(e) if sem_repositorio(&e) => montar_sem_git(pedido, filtro),
        Err(e) => Err(msg::scope_git_open_failed(e)),
    }
}

/// `true` se a busca para cima terminou sem achar repositório (e não por outro erro).
fn sem_repositorio(e: &gix::Error) -> bool {
    use gix::discover::upwards::Error as E;
    matches!(
        e.downcast_any_ref::<E>(),
        Some(
            E::NoGitRepository { .. }
                | E::NoGitRepositoryWithinCeiling { .. }
                | E::NoGitRepositoryWithinFs { .. }
        )
    )
}

fn abrir_repositorio(pedido: &Path) -> Result<gix::ThreadSafeRepository, Msg> {
    let mut repo = descobrir_com_gix(pedido, None)?;
    if let Some(excludes) = excludes_sem_o_do_repo(&repo.to_thread_local()) {
        repo = descobrir_com_gix(pedido, Some(excludes))?;
    }
    conferir_workdir(&repo.to_thread_local(), pedido)?;
    Ok(repo)
}

/// Um `core.excludesFile` da configuração do próprio repositório esconderia os arquivos não rastreados
/// sem rastro no relatório. Devolve então o valor que o substitui: o da configuração de quem roda ou, sem
/// ela, o arquivo padrão do Git. `None` se o repositório não define a chave.
fn excludes_sem_o_do_repo(repo: &gix::Repository) -> Option<String> {
    use gix::config::Source;
    let config = repo.config_snapshot();
    let mut do_repo = false;
    let mut de_quem_roda = None;
    for secao in config
        .plumbing()
        .sections_by_name("core")
        .into_iter()
        .flatten()
    {
        if secao.header().subsection_name().is_some() {
            continue;
        }
        let Some(valor) = secao.value("excludesFile") else {
            continue;
        };
        if matches!(secao.meta().source, Source::Local | Source::Worktree) {
            do_repo = true;
        } else {
            de_quem_roda = Some(valor.to_string());
        }
    }
    do_repo.then(|| de_quem_roda.unwrap_or_else(excludes_padrao))
}

/// `$XDG_CONFIG_HOME/git/ignore` ou `~/.config/git/ignore`; sem pasta pessoal, um arquivo vazio.
fn excludes_padrao() -> String {
    let variavel = |nome| {
        std::env::var_os(nome)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    variavel("XDG_CONFIG_HOME")
        .or_else(|| {
            variavel("HOME")
                .or_else(|| variavel("USERPROFILE"))
                .map(|casa| casa.join(".config"))
        })
        .map(|pasta| {
            pasta
                .join("git")
                .join("ignore")
                .to_string_lossy()
                .into_owned()
        })
        .unwrap_or_else(|| if cfg!(windows) { "NUL" } else { "/dev/null" }.to_string())
}

fn descobrir_com_gix(
    pedido: &Path,
    excludes: Option<String>,
) -> Result<gix::ThreadSafeRepository, Msg> {
    gix::ThreadSafeRepository::discover_opts(pedido, Default::default(), |opcoes, _confianca| {
        opcoes_de_abertura(opcoes, excludes.as_deref())
    })
    .map_err(msg::scope_git_open_failed)
}

/// Recusa um `core.worktree` que leve a varredura para outro lugar: a raiz tem de ser a pasta, da pedida
/// para cima, onde está o `.git`. Sem isso o repositório avaliado escolheria o que é lido no lugar dele
/// (outra pasta, com o `.repoguard.yml` dela, ou uma pasta acima, com o resto do disco).
fn conferir_workdir(repo: &gix::Repository, pedido: &Path) -> Result<(), Msg> {
    let Some(workdir) = repo.workdir() else {
        return Ok(());
    };
    let workdir = fs::canonicalize(workdir).map_err(msg::scope_root_invalid)?;
    let pedido = fs::canonicalize(pedido).map_err(msg::scope_path_invalid)?;
    let com_git = pedido
        .ancestors()
        .find(|p| fs::symlink_metadata(p.join(".git")).is_ok());
    if !pedido.starts_with(&workdir) || com_git.is_some_and(|p| p != workdir) {
        return Err(msg::scope_worktree_outside(workdir.display()));
    }
    Ok(())
}

/// Ajusta as opções de abertura do `gix` para que nada seja executado e nada fique mascarado.
///
/// - Configuração e atributos **do sistema** desligados. No Windows, o `gix-path` localiza o
///   `gitconfig` do sistema (e o prefixo da instalação, usado pelo `gitattributes` do sistema)
///   procurando o Git for Windows; quando não acha por `EXEPATH`/`PATH`, roda
///   `git config -lz --show-origin --no-includes` para descobrir. O produto nunca roda o binário
///   `git`, então essas fontes ficam de fora.
/// - `git_binary` continua `false` (é o padrão; fica explícito aqui).
/// - Ficam ligadas a configuração global (`~/.gitconfig`, `$XDG_CONFIG_HOME/git/config`) e a do
///   repositório. O `core.excludesFile` só vale o de quem roda (`excludes_sem_o_do_repo`, que passa o
///   valor em `excludes`); os excludes locais (`.git/info/exclude`) continuam valendo.
/// - Substituições (`refs/replace`) desligadas: o histórico é lido como foi gravado, sem máscara.
fn opcoes_de_abertura(
    mut opcoes: gix::open::Options,
    excludes: Option<&str>,
) -> gix::open::Options {
    opcoes.permissions.config.system = false;
    opcoes.permissions.config.git_binary = false;
    opcoes.permissions.attributes.system = false;
    opcoes.permissions.attributes.git_binary = false;
    let mut trocas = vec!["core.useReplaceRefs=false".to_string()];
    trocas.extend(excludes.map(|v| format!("core.excludesFile={v}")));
    opcoes.config_overrides(trocas)
}

fn montar_com_git(
    pedido: PathBuf,
    filtro: FiltroIgnorados,
    limite: LimiteArvores,
) -> Result<Escopo, Msg> {
    let seguro = abrir_repositorio(&pedido)?;
    let repo = seguro.to_thread_local();
    let raiz = match repo.workdir() {
        Some(w) => std::path::absolute(w).map_err(msg::scope_root_invalid)?,
        None => return Err(msg::scope_bare_unsupported()),
    };
    let mut fora = Vec::new();
    let mut links = HashSet::new();

    // Rastreados: entradas do índice.
    let indice = repo
        .index_or_empty()
        .map_err(msg::scope_index_read_failed)?;
    let mut estado: gix::index::State = (**indice).clone().into_parts().0;
    drop(indice);
    let mut rastreados = BTreeSet::new();
    let mut submodulos = BTreeSet::new();
    let mut links_indice = Vec::new();
    let mut esparsas = BTreeSet::new();
    let mut preparados = Vec::new();
    for entrada in estado.entries() {
        let caminho = String::from_utf8_lossy(entrada.path(&estado)).into_owned();
        let modo = entrada.mode;
        if modo.is_submodule() {
            submodulos.insert(caminho);
        } else if modo.is_sparse() {
            // Pasta inteira fora do checkout esparso: os arquivos dela não estão no disco.
            esparsas.insert(caminho);
        } else {
            if modo.contains(gix::index::entry::Mode::SYMLINK) {
                links.insert(caminho.clone());
                links_indice.push((caminho.clone(), entrada.id));
            } else if entrada
                .flags
                .contains(gix::index::entry::Flags::INTENT_TO_ADD)
            {
                // `git add -N`: não há conteúdo preparado. O id nulo nunca existe no banco de objetos,
                // então a entrada vira lacuna em vez de sumir.
                preparados.push((caminho.clone(), repo.object_hash().null()));
            } else if difere_do_disco(&repo, &raiz, &caminho, entrada.id) {
                preparados.push((caminho.clone(), entrada.id));
            }
            rastreados.insert(caminho);
        }
    }
    // O dirwalk só considera rastreada a entrada marcada como em dia; aqui só importa a classificação.
    for entrada in estado.entries_mut() {
        entrada.flags.insert(gix::index::entry::Flags::UPTODATE);
    }

    // Não rastreados: dirwalk do gix, respeitando .gitignore, .git/info/exclude e o excludes global.
    let opcoes = repo
        .dirwalk_options()
        .map_err(msg::scope_dirwalk_options_failed)?
        .emit_untracked(gix::dir::walk::EmissionMode::Matching)
        .emit_ignored(None)
        .emit_tracked(false)
        .emit_pruned(false)
        .recurse_repositories(false)
        .emit_empty_directories(false);
    let interromper = AtomicBool::new(false);
    let mut coleta = gix::dir::walk::delegate::Collect::default();
    let resultado = repo
        .dirwalk(
            &estado,
            std::iter::empty::<&gix::bstr::BStr>(),
            &interromper,
            opcoes,
            &mut coleta,
        )
        .map_err(msg::scope_worktree_walk_failed)?;
    let erros_leitura = resultado.dirwalk.read_dir_errors;
    drop(resultado);
    let mut nao_rastreados = BTreeSet::new();
    let mut aninhados = BTreeSet::new();
    // Não rastreados que não são arquivo, link nem repositório: entram em `fora` com o motivo.
    let mut outros: Vec<(String, Msg)> = Vec::new();
    for (entrada, _) in coleta.unorded_entries {
        if entrada.status != gix::dir::entry::Status::Untracked {
            continue;
        }
        let caminho = String::from_utf8_lossy(&entrada.rela_path).into_owned();
        use gix::dir::entry::Kind;
        match entrada.disk_kind {
            Some(Kind::File) | Some(Kind::Symlink) => {
                if !rastreados.contains(&caminho) {
                    nao_rastreados.insert(caminho);
                }
            }
            Some(Kind::Repository) => {
                aninhados.insert(caminho);
            }
            Some(Kind::Untrackable) => outros.push((caminho, msg::coverage_special_file())),
            Some(Kind::Directory) => outros.push((caminho, msg::coverage_folder_not_scanned())),
            None => outros.push((caminho, msg::coverage_unreadable_metadata())),
        }
    }
    if erros_leitura > 0 {
        fora.push(ItemFora {
            o_que: Texto::Msg(msg::scope_worktree()),
            motivo: msg::coverage_unreadable_folders(erros_leitura as u64),
        });
    }

    let historico = if repo.is_shallow().map_err(msg::scope_shallow_check_failed)? {
        // Sem histórico ninguém lê o que está preparado no índice: cada caminho vira lacuna.
        for (caminho, _) in preparados.iter().filter(|(c, _)| !filtro.remove(c)) {
            fora.push(ItemFora {
                o_que: Texto::Literal(caminho.clone()),
                motivo: msg::history_shallow(),
            });
        }
        EstadoHistorico::Raso
    } else {
        let h = Historico::novo(seguro, filtro.clone(), preparados, limite)?;
        EstadoHistorico::Completo(h)
    };

    let mut casados = vec![BTreeSet::new(); filtro.globs.len()];
    let rastreados = filtrar(rastreados, &filtro, &mut casados);
    let nao_rastreados = filtrar(nao_rastreados, &filtro, &mut casados);
    if !filtro.vazio()
        && let EstadoHistorico::Completo(h) = &historico
    {
        let caminhos = match h.caminhos_brutos() {
            Ok(c) => Some(c),
            // A lacuna já está em `h.fora()`.
            Err(e) if e == msg::history_tree_limit() => None,
            Err(e) => return Err(e),
        };
        for caminho in caminhos.into_iter().flatten() {
            for i in filtro.casados(caminho) {
                casados[i].insert(caminho.clone());
            }
        }
    }

    // Submódulos, repositórios aninhados e o resto que não é varrido: ignorados por um glob vão para a
    // lista de ignorados (nunca somem); os demais entram em `fora`.
    for s in filtrar(submodulos, &filtro, &mut casados) {
        fora.push(ItemFora {
            o_que: Texto::Literal(s),
            motivo: msg::coverage_submodule(),
        });
    }
    for a in filtrar(aninhados, &filtro, &mut casados) {
        fora.push(ItemFora {
            o_que: Texto::Literal(a),
            motivo: msg::coverage_nested_repository(),
        });
    }
    for e in esparsas {
        fora.push(ItemFora {
            o_que: Texto::Literal(e),
            motivo: msg::coverage_sparse_entry(),
        });
    }
    let motivo_de: std::collections::HashMap<String, Msg> = outros.iter().cloned().collect();
    let outros = filtrar(
        outros.into_iter().map(|(c, _)| c).collect(),
        &filtro,
        &mut casados,
    );
    for c in outros {
        let motivo = motivo_de
            .get(&c)
            .cloned()
            .unwrap_or_else(msg::coverage_special_file);
        fora.push(ItemFora {
            o_que: Texto::Literal(c),
            motivo,
        });
    }
    let todos: BTreeSet<&String> = rastreados.iter().chain(nao_rastreados.iter()).collect();
    inspecionar_disco(&raiz, todos, &mut links, &mut fora);
    let chaves_de_link = [
        msg::coverage_symlink_outside().chave(),
        msg::coverage_symlink_not_followed().chave(),
        msg::coverage_through_symlink().chave(),
    ];
    for (caminho, id) in links_indice {
        let deste = |f: &ItemFora| matches!(&f.o_que, Texto::Literal(c) if *c == caminho);
        // O disco já mostrou um link (ou um link no meio do caminho): vale o que o disco disse.
        let ja_e_link = fora
            .iter()
            .any(|f| deste(f) && chaves_de_link.contains(&f.motivo.chave()));
        if !rastreados.contains(&caminho) || ja_e_link {
            continue;
        }
        // Senão (arquivo comum com o texto do alvo, ausente…), o índice diz que é link: troca o motivo.
        fora.retain(|f| !deste(f));
        let alvo = repo.find_object(id).ok().map(|o| o.data.clone());
        let motivo = match alvo {
            Some(a) if !alvo_do_link_sai_da_raiz(&caminho, &String::from_utf8_lossy(&a)) => {
                msg::coverage_symlink_not_followed()
            }
            _ => msg::coverage_symlink_outside(),
        };
        fora.push(ItemFora {
            o_que: Texto::Literal(caminho),
            motivo,
        });
    }
    if let EstadoHistorico::Completo(h) = &historico {
        fora.extend(h.fora().iter().cloned());
    }
    let ignorados = montar_ignorados(&filtro, casados, &mut fora);

    Ok(Escopo {
        raiz,
        pedido,
        rastreados,
        nao_rastreados,
        historico,
        fora,
        ignorados,
        links,
    })
}

/// `true` se o que está no disco não é o conteúdo que o índice vai publicar no próximo commit (ou se não
/// dá para ler o disco): então o blob do índice precisa ser varrido também. Compara o id que os bytes do
/// disco teriam como blob, sem filtros (CRLF conta como diferença; o blob já commitado não se repete).
fn difere_do_disco(repo: &gix::Repository, raiz: &Path, caminho: &str, id: gix::ObjectId) -> bool {
    let Ok(Some(bytes)) = ler_sem_seguir(raiz, caminho, LIMITE_BLOB_BYTES) else {
        return true;
    };
    gix::objs::compute_hash(repo.object_hash(), gix::object::Kind::Blob, &bytes)
        .map_or(true, |do_disco| do_disco != id)
}

fn montar_sem_git(pedido: PathBuf, filtro: FiltroIgnorados) -> Result<Escopo, Msg> {
    let raiz = pedido.clone();
    let mut fora = Vec::new();
    let mut encontrados = BTreeSet::new();
    let mut pilha = vec![(raiz.clone(), String::new())];
    let mut erros = 0u32;
    let mut especiais = BTreeSet::new();
    while let Some((dir, prefixo)) = pilha.pop() {
        let Ok(leitura) = fs::read_dir(&dir) else {
            erros += 1;
            continue;
        };
        for e in leitura {
            let Ok(e) = e else {
                erros += 1;
                continue;
            };
            let nome = e.file_name().to_string_lossy().into_owned();
            let rel = if prefixo.is_empty() {
                nome.clone()
            } else {
                format!("{prefixo}/{nome}")
            };
            // `file_type` da entrada não segue links simbólicos.
            let Ok(tipo) = e.file_type() else {
                erros += 1;
                continue;
            };
            if nome == ".git" {
                fora.push(ItemFora {
                    o_que: Texto::Literal(rel),
                    motivo: msg::coverage_nested_repository(),
                });
            } else if tipo.is_dir() {
                pilha.push((e.path(), rel));
            } else if tipo.is_file() || tipo.is_symlink() {
                encontrados.insert(rel);
            } else {
                especiais.insert(rel);
            }
        }
    }
    if erros > 0 {
        fora.push(ItemFora {
            o_que: Texto::Msg(msg::scope_requested_folder()),
            motivo: msg::coverage_unreadable_entries(u64::from(erros)),
        });
    }
    let mut casados = vec![BTreeSet::new(); filtro.globs.len()];
    let nao_rastreados = filtrar(encontrados, &filtro, &mut casados);
    for c in filtrar(especiais, &filtro, &mut casados) {
        fora.push(ItemFora {
            o_que: Texto::Literal(c),
            motivo: msg::coverage_special_file(),
        });
    }
    let mut links = HashSet::new();
    inspecionar_disco(
        &raiz,
        nao_rastreados.iter().collect(),
        &mut links,
        &mut fora,
    );
    let ignorados = montar_ignorados(&filtro, casados, &mut fora);
    Ok(Escopo {
        raiz,
        pedido,
        rastreados: Vec::new(),
        nao_rastreados,
        historico: EstadoHistorico::SemGit,
        fora,
        ignorados,
        links,
    })
}

/// Tira os caminhos ignorados (exceto os nunca ignoráveis) e anota quais globs casaram com cada um.
fn filtrar(
    caminhos: BTreeSet<String>,
    filtro: &FiltroIgnorados,
    casados: &mut [BTreeSet<String>],
) -> Vec<String> {
    let mut v = Vec::with_capacity(caminhos.len());
    for c in caminhos {
        for i in filtro.casados(&c) {
            casados[i].insert(c.clone());
        }
        if !filtro.remove(&c) {
            v.push(c);
        }
    }
    v
}

fn montar_ignorados(
    filtro: &FiltroIgnorados,
    casados: Vec<BTreeSet<String>>,
    fora: &mut Vec<ItemFora>,
) -> Vec<Ignorado> {
    filtro
        .globs
        .iter()
        .zip(casados)
        .map(|(glob, caminhos)| {
            if !caminhos.is_empty() {
                fora.push(ItemFora {
                    o_que: Texto::Literal(glob.clone()),
                    motivo: msg::coverage_ignored(),
                });
            }
            let nao_ignoraveis = caminhos
                .iter()
                .filter(|c| nunca_ignoravel(c))
                .cloned()
                .collect();
            Ignorado {
                glob: glob.clone(),
                caminhos: caminhos.into_iter().collect(),
                nao_ignoraveis,
            }
        })
        .collect()
}

/// Olha cada caminho no disco sem seguir links em nenhum componente e registra em `fora` tudo o que
/// não vai ser lido: links simbólicos (para fora ou não), caminho que passa por link, arquivo acima do
/// limite, arquivo especial, caminho inválido na plataforma, metadado ilegível e arquivo ausente.
fn inspecionar_disco(
    raiz: &Path,
    caminhos: BTreeSet<&String>,
    links: &mut HashSet<String>,
    fora: &mut Vec<ItemFora>,
) {
    let raiz_real = fs::canonicalize(raiz).ok();
    for rel in caminhos {
        let motivo = match metadados_sem_seguir(raiz, rel) {
            Err(erro) => {
                if erro == ErroMetadados::PaiLink {
                    links.insert(rel.clone());
                }
                erro.motivo()
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                links.insert(rel.clone());
                let completo = rel.split('/').fold(raiz.to_path_buf(), |p, c| p.join(c));
                if link_sai_da_raiz(raiz, raiz_real.as_deref(), &completo) {
                    msg::coverage_symlink_outside()
                } else {
                    msg::coverage_symlink_not_followed()
                }
            }
            Ok(meta) if meta.is_file() => {
                if meta.len() <= LIMITE_BLOB_BYTES {
                    continue;
                }
                msg::coverage_too_large()
            }
            Ok(_) => msg::coverage_special_file(),
        };
        fora.push(ItemFora {
            o_que: Texto::Literal(rel.clone()),
            motivo,
        });
    }
}

/// Decide, só pelo texto do alvo (nunca tocando o disco), se um link do índice sai da raiz.
fn alvo_do_link_sai_da_raiz(link: &str, alvo: &str) -> bool {
    let alvo = alvo.trim_end_matches(['\n', '\r']);
    let bytes = alvo.as_bytes();
    if alvo.is_empty()
        || alvo.starts_with('/')
        || alvo.starts_with('\\')
        || (bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic())
    {
        return true;
    }
    let mut partes: Vec<&str> = link.split('/').collect();
    partes.pop();
    for c in alvo.split(['/', '\\']) {
        match c {
            "" | "." => {}
            ".." => {
                if partes.pop().is_none() {
                    return true;
                }
            }
            outro => partes.push(outro),
        }
    }
    false
}

/// `true` se o alvo do link (resolvido, ou normalizado lexicalmente se não existir) fica fora da raiz.
fn link_sai_da_raiz(raiz: &Path, raiz_real: Option<&Path>, link: &Path) -> bool {
    if let (Ok(alvo_real), Some(raiz_real)) = (fs::canonicalize(link), raiz_real) {
        return !alvo_real.starts_with(raiz_real);
    }
    let Ok(alvo) = fs::read_link(link) else {
        return true;
    };
    let base = link.parent().unwrap_or(raiz);
    let junto = if alvo.is_absolute() {
        alvo
    } else {
        base.join(alvo)
    };
    let mut normal = PathBuf::new();
    for c in junto.components() {
        match c {
            Component::ParentDir => {
                if !normal.pop() {
                    return true;
                }
            }
            Component::CurDir => {}
            outro => normal.push(outro.as_os_str()),
        }
    }
    !normal.starts_with(raiz)
}

/// Data (`AAAA-MM-DD`, UTC) do commit do HEAD do repositório em `raiz`, aberto com as mesmas opções do
/// escopo (nada executado). `None` sem Git, sem HEAD ou em erro. Usada pela defasagem do
/// `android-artifact`.
pub fn data_do_head(raiz: &Path) -> Option<String> {
    let repo = abrir_repositorio(raiz).ok()?.to_thread_local();
    let segundos = repo.head_commit().ok()?.time().ok()?.seconds;
    chrono::DateTime::from_timestamp(segundos, 0).map(|d| d.naive_utc().date().to_string())
}

#[cfg(test)]
mod testes {
    use super::opcoes_de_abertura;

    #[test]
    fn abertura_nao_usa_config_do_sistema_nem_binario_git() {
        let o = opcoes_de_abertura(gix::open::Options::default(), None);
        assert!(!o.permissions.config.system);
        assert!(!o.permissions.config.git_binary);
        assert!(!o.permissions.attributes.system);
        assert!(!o.permissions.attributes.git_binary);
        // Global e excludes continuam valendo.
        assert!(o.permissions.config.user);
        assert!(o.permissions.config.git);
    }
}
