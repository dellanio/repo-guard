//! Validador `metadata` (§4.4, `metadados`): GPS, autor, serial de aparelho e caminho local nos metadados
//! de imagens (`.png`, `.jpg`, `.jpeg`, `.webp`, `.heic`, `.heif`, `.avif`), vídeos e áudios (`.mp4`,
//! `.m4v`, `.mov`, `.m4a`), PDF, Office (`.docx`, `.xlsx`, `.pptx` e variantes), OpenDocument e notebooks
//! do Jupyter (`.ipynb`), na árvore e nos blobs do histórico. Ponteiro do Git LFS vale como lido quando o
//! conteúdo que ele descreve está na pasta e foi lido.
//!
//! O conector tem prazo próprio, menor que o do executor: ao vencer, ele para, guarda o que achou e diz o
//! que ficou de fora. Na árvore, os formatos mais baratos vêm primeiro.
//!
//! Só os metadados são lidos (`formatos`); nenhum valor sai daqui: a evidência é mascarada pelo tipo e
//! o SHA-256 do valor serve só para deduplicar em memória. Em público, imagens em `docs/` ou ligadas
//! pelo README da raiz geram um lembrete em `conferir_a_mao` para olhar o que aparece na tela.

mod bmff;
mod documentos;
pub mod formatos;
mod notebook;

use crate::escopo::{Escopo, EstadoHistorico, LIMITE_BLOB_BYTES, ROTULO_INDICE};
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto,
    Visibilidade,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use crate::validador::{lacunas_de_historico, requisitos_com};
use formatos::{Achado, Falha, Formato, Tipo, formato, ler_parcial};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const ID: &str = "metadata";
const REGRA_GPS: &str = "metadata.gps";
const REGRA_AUTOR: &str = "metadata.author-serial-or-path";
const LIMITE_POR_REGRA: usize = 200;
const LIMITE_LEMBRETES: usize = 50;
/// Prazo do conector, abaixo dos 120 s do executor, que descarta tudo o que um conector achou quando ele
/// não termina. A folga cobre o arquivo começado um pouco antes do prazo.
const ORCAMENTO: Duration = Duration::from_secs(100);
/// Maior blob aceito como ponteiro do Git LFS.
const LIMITE_PONTEIRO: u64 = 1024;

/// O que um leitor achou e, se o arquivo não foi lido inteiro, por quê.
type Leitura = (Vec<Achado>, Option<Falha>);

pub struct Metadados;

fn regra_e_tipo(t: Tipo) -> (&'static str, &'static str) {
    match t {
        Tipo::Gps => (REGRA_GPS, "gps"),
        Tipo::Autor => (REGRA_AUTOR, "author"),
        Tipo::Serial => (REGRA_AUTOR, "serial"),
        Tipo::Caminho => (REGRA_AUTOR, "user-path"),
        Tipo::Aparelho => (REGRA_AUTOR, "device"),
    }
}

#[derive(Default)]
struct Acumulador {
    criticas: Vec<Critica>,
    por_regra: BTreeMap<&'static str, usize>,
    excedente: BTreeMap<&'static str, u64>,
    /// (regra, SHA-256 do valor) já vistos.
    vistos: HashSet<(&'static str, [u8; 32])>,
    /// (regra, arquivo) já vistos na árvore.
    da_arvore: HashSet<(&'static str, String)>,
    itens_varridos: u64,
    fora: Vec<ItemFora>,
    /// Ponteiros do LFS cujo conteúdo não foi lido.
    ponteiros: Vec<ItemFora>,
    lfs: ConteudoLfs,
}

/// Um blob do Git, lido mas ainda sem dono: quem o registra diz de que commit ele é.
enum Blob {
    /// Extensão sem leitor.
    SemLeitor,
    /// Ponteiro do Git LFS: conferido só ao registrar, contra o que a pasta leu.
    Ponteiro(Formato, Ponteiro),
    Lido(Leitura),
}

/// Lê um blob, se a extensão for de um formato conhecido.
fn ler_blob(caminho: &str, bytes: &[u8]) -> Blob {
    let Some(f) = formato(caminho) else {
        return Blob::SemLeitor;
    };
    match ponteiro_lfs(bytes) {
        Some(p) => Blob::Ponteiro(f, p),
        None => Blob::Lido(protegido(|| {
            ler_parcial(f, Cursor::new(bytes), bytes.len() as u64)
        })),
    }
}

/// O que um ponteiro do Git LFS descreve.
struct Ponteiro {
    sha256: [u8; 32],
    tamanho: u64,
}

fn ponteiro_lfs(bytes: &[u8]) -> Option<Ponteiro> {
    if bytes.len() as u64 > LIMITE_PONTEIRO {
        return None;
    }
    let mut linhas = std::str::from_utf8(bytes).ok()?.lines();
    if linhas.next()? != "version https://git-lfs.github.com/spec/v1" {
        return None;
    }
    let (mut sha256, mut tamanho) = (None, None);
    for l in linhas {
        if let Some(h) = l.strip_prefix("oid sha256:") {
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let mut v = [0u8; 32];
            for (i, b) in v.iter_mut().enumerate() {
                *b = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
            }
            sha256 = Some(v);
        } else if let Some(n) = l.strip_prefix("size ") {
            tamanho = n.parse().ok();
        }
    }
    Some(Ponteiro {
        sha256: sha256?,
        tamanho: tamanho?,
    })
}

/// Arquivos da pasta lidos sem falha, por formato e tamanho. O SHA-256 só é calculado quando um
/// ponteiro tem o mesmo tamanho, uma vez por arquivo.
#[derive(Default)]
struct ConteudoLfs {
    por_calcular: HashMap<(Formato, u64), Vec<String>>,
    calculados: HashMap<(Formato, u64), HashSet<[u8; 32]>>,
}

impl ConteudoLfs {
    /// Se o conteúdo do ponteiro foi lido; `None` se o prazo venceu antes de dar para saber.
    fn cobre(
        &mut self,
        escopo: &Escopo,
        f: Formato,
        p: &Ponteiro,
        vencido: &dyn Fn() -> bool,
    ) -> Option<bool> {
        let chave = (f, p.tamanho);
        let calculados = self.calculados.entry(chave).or_default();
        for caminho in self.por_calcular.remove(&chave).unwrap_or_default() {
            if vencido() {
                return None;
            }
            calculados.extend(sha256_do_arquivo(escopo, &caminho, p.tamanho));
        }
        Some(calculados.contains(&p.sha256))
    }
}

fn sha256_do_arquivo(escopo: &Escopo, caminho: &str, tamanho: u64) -> Option<[u8; 32]> {
    let (mut arquivo, atual) = escopo.abrir(caminho)?;
    if atual != tamanho {
        return None;
    }
    let mut hash = Sha256::new();
    let mut bloco = vec![0; 64 << 10];
    loop {
        match arquivo.read(&mut bloco).ok()? {
            0 => return Some(hash.finalize().into()),
            n => hash.update(&bloco[..n]),
        }
    }
}

impl Acumulador {
    fn nao_lido(&mut self, o_que: String, motivo: Msg) {
        self.fora.push(ItemFora {
            o_que: Texto::literal(o_que),
            motivo,
        });
    }

    fn ponteiro_sem_conteudo(&mut self, o_que: String) {
        self.ponteiros.push(ItemFora {
            o_que: Texto::literal(o_que),
            motivo: msg::metadata_lfs_pointer(),
        });
    }

    /// Registra um blob já lido por `ler_blob`. `Break` se o prazo venceu no meio.
    fn blob(
        &mut self,
        escopo: &Escopo,
        lido: Blob,
        local: Local,
        o_que: String,
        vencido: &dyn Fn() -> bool,
    ) -> ControlFlow<()> {
        match lido {
            Blob::SemLeitor => {}
            Blob::Ponteiro(f, p) => match self.lfs.cobre(escopo, f, &p, vencido) {
                Some(true) => {}
                Some(false) => self.ponteiro_sem_conteudo(o_que),
                None => return ControlFlow::Break(()),
            },
            Blob::Lido(lido) => {
                let caminho = local.arquivo.clone().unwrap_or_default();
                self.registrar(&caminho, lido, local, o_que);
            }
        }
        self.itens_varridos += 1;
        ControlFlow::Continue(())
    }

    /// Lê um arquivo da pasta, de formato conhecido, sem carregar o vídeo inteiro.
    fn arquivo(&mut self, escopo: &Escopo, caminho: &str, f: Formato, local: Local) {
        let o_que = caminho.to_string();
        let Some((mut arquivo, tamanho)) = escopo.abrir(caminho) else {
            self.nao_lido(o_que, msg::coverage_unreadable());
            return;
        };
        if tamanho > f.limite() {
            self.nao_lido(o_que, msg::coverage_too_large());
            return;
        }
        self.itens_varridos += 1;
        if tamanho <= LIMITE_PONTEIRO {
            let mut bytes = Vec::new();
            if (&mut arquivo)
                .take(LIMITE_PONTEIRO)
                .read_to_end(&mut bytes)
                .and_then(|_| arquivo.seek(SeekFrom::Start(0)))
                .is_err()
            {
                self.nao_lido(o_que, msg::coverage_unreadable());
                return;
            }
            if ponteiro_lfs(&bytes).is_some() {
                self.ponteiro_sem_conteudo(o_que);
                return;
            }
            let lido = protegido(|| ler_parcial(f, Cursor::new(&bytes), tamanho));
            self.lido_da_pasta(caminho, f, tamanho, lido, local);
            return;
        }
        let lido = protegido(|| ler_parcial(f, &mut arquivo, tamanho));
        self.lido_da_pasta(caminho, f, tamanho, lido, local);
    }

    fn lido_da_pasta(
        &mut self,
        caminho: &str,
        f: Formato,
        tamanho: u64,
        lido: Leitura,
        local: Local,
    ) {
        if lido.1.is_none() {
            let mesmos = self.lfs.por_calcular.entry((f, tamanho)).or_default();
            mesmos.push(caminho.to_string());
        }
        self.registrar(caminho, lido, local, caminho.to_string());
    }

    fn registrar(&mut self, caminho: &str, lido: Leitura, local: Local, o_que: String) {
        let (achados, falha) = lido;
        if let Some(falha) = falha {
            let motivo = match falha {
                Falha::Malformado => msg::metadata_malformed(),
                Falha::NaoSuportado => msg::metadata_unsupported(),
            };
            self.nao_lido(o_que, motivo);
        }
        let na_arvore = local.commit.is_none();
        for a in achados {
            let (regra, tipo) = regra_e_tipo(a.tipo);
            let chave = (regra, Sha256::digest(&a.valor).into());
            if na_arvore {
                self.vistos.insert(chave);
                if !self.da_arvore.insert((regra, caminho.to_string())) {
                    continue;
                }
            } else if !self.vistos.insert(chave) {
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
                local: local.clone(),
                evidencia: Evidencia::mascarada(tipo),
                ferramenta: "repo-guard".to_string(),
                ajuste: Default::default(),
            });
        }
    }
}

/// Defesa extra: um pânico num leitor vira item não lido, não derruba o validador.
fn protegido(ler: impl FnOnce() -> Leitura) -> Leitura {
    catch_unwind(AssertUnwindSafe(ler)).unwrap_or((Vec::new(), Some(Falha::Malformado)))
}

fn nv_historico(motivo: Msg, como_resolver: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::Msg(msg::scope_history()),
        motivo,
        como_resolver,
    }
}

/// Lê os arquivos da pasta até o prazo vencer e devolve quantos ficaram sem ler.
fn varrer_arvore(escopo: &Escopo, acc: &mut Acumulador, vencido: &dyn Fn() -> bool) -> u64 {
    let grupos = [
        (Grupo::Rastreado, &escopo.rastreados),
        (Grupo::NaoRastreado, &escopo.nao_rastreados),
    ];
    let mut fila = Vec::new();
    for (grupo, caminhos) in grupos {
        for caminho in caminhos {
            match formato(caminho) {
                Some(f) => fila.push((grupo, caminho, f)),
                None => acc.itens_varridos += 1,
            }
        }
    }
    // Imagens e PDFs, que custam pouco, antes de vídeos, documentos e notebooks: se o prazo vencer, o
    // que sobra é o caro. A ordem do relatório não depende desta.
    fila.sort_by_key(|(_, _, f)| {
        !matches!(
            f,
            Formato::Png | Formato::Jpeg | Formato::Webp | Formato::Pdf
        )
    });
    for (i, &(grupo, caminho, f)) in fila.iter().enumerate() {
        if vencido() {
            return (fila.len() - i) as u64;
        }
        let local = Local {
            grupo,
            arquivo: Some(caminho.clone()),
            linha: None,
            commit: None,
        };
        acc.arquivo(escopo, caminho, f, local);
    }
    0
}

/// Lê os blobs do histórico até o prazo vencer; devolve se ele venceu antes do fim.
fn varrer_historico(
    escopo: &Escopo,
    acc: &mut Acumulador,
    saida: &mut SaidaValidador,
    vencido: &dyn Fn() -> bool,
) -> bool {
    let h = match &escopo.historico {
        EstadoHistorico::Raso => {
            saida.nao_verificados.push(nv_historico(
                msg::history_shallow(),
                msg::history_fix_shallow(),
            ));
            return false;
        }
        EstadoHistorico::SemGit => {
            saida.nao_verificados.push(nv_historico(
                msg::history_no_git(),
                msg::history_fix_no_git(),
            ));
            return false;
        }
        EstadoHistorico::Completo(h) => h,
    };
    acc.fora.extend(h.fora().iter().cloned());
    // Vencido aqui, nem o percurso começa.
    if vencido() {
        return true;
    }
    let limite = |c: &str| formato(c).map_or(LIMITE_BLOB_BYTES, Formato::limite);
    let local = |commit: String, caminho: String| Local {
        grupo: Grupo::Historico,
        arquivo: Some(caminho),
        linha: None,
        commit: Some(commit),
    };
    let mut parado = false;

    // O preparado no índice é o que o próximo commit publica, e o histórico o entrega por último: é
    // lido antes, para um histórico lento não o perder. Só é registrado depois, porque o que também
    // está num commit sai com esse commit.
    let mut preparados: Vec<Option<(String, Blob)>> = Vec::new();
    let mut por_conteudo: HashMap<(String, [u8; 32]), usize> = HashMap::new();
    let mut caminhos: HashSet<String> = HashSet::new();
    let dos_preparados = h.blobs_preparados_ate(&limite, &mut |b| {
        if vencido() {
            parado = true;
            return ControlFlow::Break(());
        }
        let chave = (b.caminho.clone(), Sha256::digest(&b.conteudo).into());
        por_conteudo.insert(chave, preparados.len());
        caminhos.insert(b.caminho.clone());
        let lido = ler_blob(&b.caminho, &b.conteudo);
        preparados.push(Some((b.caminho, lido)));
        ControlFlow::Continue(())
    });

    let blobs = h.blobs_introduzidos_ate(&limite, &mut |b| {
        if vencido() {
            parado = true;
            return ControlFlow::Break(());
        }
        let ja_lido = caminhos
            .contains(&b.caminho)
            .then(|| (b.caminho.clone(), Sha256::digest(&b.conteudo).into()))
            .and_then(|chave| por_conteudo.get(&chave))
            .and_then(|&i| preparados[i].take());
        let lido = match ja_lido {
            Some((_, lido)) => lido,
            None => ler_blob(&b.caminho, &b.conteudo),
        };
        let o_que = format!("{}:{}", b.commit, b.caminho);
        let fluxo = acc.blob(escopo, lido, local(b.commit, b.caminho), o_que, vencido);
        parado |= fluxo.is_break();
        fluxo
    });
    // O que sobrou não está em nenhum commit, ou o prazo venceu antes de o percurso chegar lá.
    for (caminho, lido) in preparados.into_iter().flatten() {
        let o_que = format!("{ROTULO_INDICE}:{caminho}");
        let onde = local(ROTULO_INDICE.to_string(), caminho);
        parado |= acc.blob(escopo, lido, onde, o_que, vencido).is_break();
    }
    // Um blob grande demais preparado e num commit é o mesmo nos dois percursos.
    let mut falhas = Vec::new();
    let mut vistos = HashSet::new();
    for percurso in [blobs, dos_preparados] {
        match percurso {
            Ok(fora) => acc.fora.extend(fora.into_iter().filter(|f| match &f.o_que {
                // Só os blobs de formato lido aqui.
                Texto::Literal(c) => formato(c).is_some() && vistos.insert(c.clone()),
                _ => true,
            })),
            Err(e) => falhas.push(e),
        }
    }
    falhas.dedup();
    saida.nao_verificados.extend(
        falhas
            .into_iter()
            .map(|e| nv_historico(e, msg::history_fix_cause())),
    );
    parado
}

// ---- lembrete de prints --------------------------------------------------------------------------

static LINK_MD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)").expect("regex fixa"));
static IMG_HTML: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<img\b[^>]*?\ssrc\s*=\s*["']([^"']+)["']"#).expect("regex fixa")
});

fn eh_imagem(caminho: &str) -> bool {
    let nome = caminho
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    nome.rsplit_once('.')
        .is_some_and(|(_, e)| matches!(e, "png" | "jpg" | "jpeg" | "webp" | "gif"))
}

fn eh_readme_da_raiz(caminho: &str) -> bool {
    if caminho.contains('/') {
        return false;
    }
    let l = caminho.to_ascii_lowercase();
    l == "readme"
        || l.strip_prefix("readme").is_some_and(|r| {
            r.starts_with('.')
                && [".md", ".markdown", ".txt", ".rst"]
                    .iter()
                    .any(|e| r.ends_with(e))
        })
}

/// Caminho relativo de um link de imagem, normalizado como no índice (`a/b.png`). Links externos,
/// `data:` e caminhos que saem da raiz voltam `None`.
fn normalizar_link(link: &str) -> Option<String> {
    let l = link.split(['#', '?']).next().unwrap_or("").trim();
    if l.is_empty() || l.contains("://") || l.starts_with("//") || l.starts_with("data:") {
        return None;
    }
    let l = l.replace("%20", " ").replace('\\', "/");
    let mut partes: Vec<&str> = Vec::new();
    for p in l.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                partes.pop()?;
            }
            _ => partes.push(p),
        }
    }
    (!partes.is_empty()).then(|| partes.join("/"))
}

fn lembretes(escopo: &Escopo, saida: &mut SaidaValidador) {
    let todos: BTreeSet<&String> = escopo
        .rastreados
        .iter()
        .chain(&escopo.nao_rastreados)
        .collect();
    let mut imagens: BTreeSet<String> = todos
        .iter()
        .filter(|c| {
            c.split('/')
                .next()
                .is_some_and(|p| p.eq_ignore_ascii_case("docs"))
                && c.contains('/')
                && eh_imagem(c)
        })
        .map(|c| (*c).clone())
        .collect();
    for readme in todos.iter().filter(|c| eh_readme_da_raiz(c)) {
        let Some(bytes) = escopo.ler(readme) else {
            continue;
        };
        let texto = String::from_utf8_lossy(&bytes);
        let links = LINK_MD
            .captures_iter(&texto)
            .chain(IMG_HTML.captures_iter(&texto))
            .filter_map(|c| c.get(1))
            .filter_map(|g| normalizar_link(g.as_str()));
        for l in links {
            if eh_imagem(&l) && todos.contains(&l) {
                imagens.insert(l);
            }
        }
    }
    let total = imagens.len();
    for img in imagens.into_iter().take(LIMITE_LEMBRETES) {
        saida.conferir_a_mao.push(ConferirAMao {
            validador: ID.to_string(),
            o_que: Texto::literal(img.clone()),
            motivo: msg::metadata_review_screenshot(),
            arquivo: Some(img),
            linha: None,
        });
    }
    if total > LIMITE_LEMBRETES {
        saida.conferir_a_mao.push(ConferirAMao {
            validador: ID.to_string(),
            o_que: Texto::literal("docs/, README"),
            motivo: msg::metadata_too_many_screenshots((total - LIMITE_LEMBRETES) as u64),
            arquivo: None,
            linha: None,
        });
    }
}

impl Validador for Metadados {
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
        let prazo = Instant::now() + ORCAMENTO;
        Ok(varrer_com_prazo(ctx, &|| Instant::now() >= prazo))
    }
}

/// A varredura, que para quando `vencido` responde que o prazo acabou. Ele é conferido antes de cada
/// arquivo da árvore, de cada blob do histórico e de cada SHA-256 de um conteúdo do Git LFS.
pub fn varrer_com_prazo(ctx: &Contexto, vencido: &dyn Fn() -> bool) -> SaidaValidador {
    let mut saida = SaidaValidador::default();
    let mut acc = Acumulador::default();

    let sem_ler = varrer_arvore(&ctx.escopo, &mut acc, vencido);
    let parado = varrer_historico(&ctx.escopo, &mut acc, &mut saida, vencido);
    let fora_do_prazo = if sem_ler > 0 {
        Some(msg::metadata_time_up(sem_ler))
    } else {
        parado.then(msg::scan_history_check_timeout)
    };
    if let Some(o_que) = fora_do_prazo {
        saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::Msg(o_que),
            motivo: msg::validator_timeout(),
            como_resolver: msg::scan_materialization_timeout_fix(),
        });
    }

    for (regra, n) in &acc.excedente {
        saida.conferir_a_mao.push(ConferirAMao {
            validador: ID.to_string(),
            o_que: Texto::literal(*regra),
            motivo: msg::metadata_too_many_findings(*n),
            arquivo: None,
            linha: None,
        });
    }
    if !acc.fora.is_empty() {
        saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::Msg(msg::metadata_unread_items(acc.fora.len() as u64)),
            motivo: msg::coverage_unreadable(),
            como_resolver: msg::metadata_fix_unread_items(),
        });
    }
    if !acc.ponteiros.is_empty() {
        saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::Msg(msg::metadata_unread_items(acc.ponteiros.len() as u64)),
            motivo: msg::metadata_lfs_pointer(),
            como_resolver: msg::metadata_fix_unread_items(),
        });
        acc.fora.append(&mut acc.ponteiros);
    }
    if ctx.visibilidade == Visibilidade::Publica {
        lembretes(&ctx.escopo, &mut saida);
    }

    saida.cobertura = Cobertura {
        itens_varridos: acc.itens_varridos,
        fora: acc.fora,
    };
    saida.criticas = acc.criticas;
    saida
}
