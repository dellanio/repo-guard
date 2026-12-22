//! A coleta: tudo o que o GitHub publica fora do Git, do mais barato ao mais caro, gravado em partes na
//! pasta temporária. O que não foi lido (limite, prazo, erro) é contado em `de_fora` ou vira uma falha:
//! nada some calado.
//!
//! O texto, os nomes e os logs são escritos por estranhos. Nenhum caminho (de arquivo ou de link) sai de
//! um nome deles: só de números e de SHAs conferidos, e de uma tag com caracteres restritos.

use super::ID;
use super::partes::{Codificacao, partir};
use crate::area_temporaria::AreaDeDownload;
use crate::conectores::github::alvo::Alvo;
use crate::conectores::github::api::{Api, Falha, Fim, Lido};
use crate::conectores::github::http::{ErroDownload, ErroHttp};
use crate::conectores::github::{
    ACTIONS, ISSUES, METADATA, PULLS, motivo_da_falha, motivo_da_recusa,
};
use crate::i18n::{Msg, msg};
use crate::modelo::{NaoVerificado, Texto};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{Read, Seek};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Instant;

/// Teto de páginas de cada lista.
pub const PAGINAS: u32 = 100;

/// O começo de um arquivo de Release que decide se ele é texto.
const AMOSTRA: usize = 8 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TipoItem {
    Issue,
    Pr,
    Comentario,
    Revisao,
    ComentarioDeCommit,
    Release,
    ArquivoDeRelease,
    Log,
}

impl TipoItem {
    /// O nome do tipo nas mensagens: um identificador, igual em todo idioma.
    pub fn nome(self) -> &'static str {
        match self {
            TipoItem::Issue => "issue",
            TipoItem::Pr => "pull-request",
            TipoItem::Comentario => "comment",
            TipoItem::Revisao => "review",
            TipoItem::ComentarioDeCommit => "commit-comment",
            TipoItem::Release => "release",
            TipoItem::ArquivoDeRelease => "release-file",
            TipoItem::Log => "actions-log",
        }
    }
}

/// O nome livre que uma parte carrega sozinho: um achado nela quer dizer que o nome não pode ser mostrado.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Nome {
    /// A tag do Release de id dado.
    Tag(u64),
    /// O nome do arquivo de Release de id dado.
    Arquivo(u64),
}

/// Uma parte gravada de um item.
pub struct Parte {
    pub arquivo: PathBuf,
    /// Quantas linhas do texto do item vêm antes desta parte.
    pub linha_base: u64,
    pub nome: Option<Nome>,
}

/// `local`: parte do link depois do repositório, como `issues/12#issuecomment-34`. Vai para `Local.arquivo`.
pub struct Item {
    pub tipo: TipoItem,
    pub local: String,
    pub link: String,
    pub partes: Vec<Parte>,
    /// Quando o `local` ou o `link` trazem a tag: o id do Release e o par sem ela, usado se a tag for um
    /// segredo ou um termo privado.
    pub sem_tag: Option<(u64, String, String)>,
}

/// A tag está no `local`, e ela é um nome livre: fora do `Debug`.
impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Item({}, {} parts)", self.tipo.nome(), self.partes.len())
    }
}

/// Um arquivo de Release compactado ou binário: não é lido.
pub struct Compactado {
    pub id: u64,
    pub nome: String,
    pub tamanho: u64,
}

impl fmt::Debug for Compactado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Compactado({}, {} bytes)", self.id, self.tamanho)
    }
}

pub struct Limites {
    /// Até quando há pedidos além da primeira página de cada lista.
    pub prazo: Instant,
    pub por_arquivo: u64,
    pub total: u64,
    pub runs: u32,
    pub releases: u32,
}

#[derive(Debug, Default)]
pub struct Coleta {
    pub itens: Vec<Item>,
    pub listas_lidas: u32,
    pub de_fora: BTreeMap<TipoItem, u64>,
    pub falhas: Vec<NaoVerificado>,
    pub compactados: Vec<Compactado>,
}

/// Um arquivo de Release anunciado, a baixar no fim.
struct Arquivo {
    id: u64,
    nome: String,
    tamanho: u64,
    link: String,
    sem_tag: Option<(u64, String, String)>,
}

struct Coletor<'a> {
    api: &'a Api<'a>,
    alvo: &'a Alvo,
    area: &'a AreaDeDownload,
    l: &'a Limites,
    c: Coleta,
    /// A rede parou (limite de taxa ou token recusado): o motivo.
    parada: Option<(Msg, Msg)>,
    baixado: u64,
    /// O próximo número de arquivo na pasta.
    n: u64,
    /// Números que são pull requests, do mais novo ao mais antigo.
    prs: Vec<u64>,
    e_pr: HashSet<u64>,
    arquivos: Vec<Arquivo>,
}

fn texto_de(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// O número no fim de uma URL da API (`.../issues/12`).
fn numero_no_fim(v: &Value) -> Option<u64> {
    let n = v.as_str()?.rsplit('/').next()?;
    n.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| n.parse().ok())?
}

/// A tag pode ir num link: só os caracteres de versões.
fn tag_simples(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 128
        && t != "."
        && t != ".."
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn deadline() -> (Msg, Msg) {
    (
        msg::github_content_deadline(),
        msg::github_content_fix_retry(),
    )
}

/// A falha de um download que não é 410, 404 de job sem log, nem limite da API.
fn falha_de_download(e: ErroDownload) -> (Msg, Msg) {
    let motivo = match e {
        ErroDownload::Redirecionamento => msg::github_content_redirect_refused(),
        ErroDownload::Rede(ErroHttp::TempoEsgotado) => msg::github_timeout(),
        ErroDownload::Rede(ErroHttp::Conexao) => msg::github_network_failed(),
        ErroDownload::Status(s) | ErroDownload::Limite(s) => msg::github_unexpected_status(s),
        ErroDownload::Gravacao => msg::github_content_download_failed("cannot write the file"),
        ErroDownload::AcimaDoLimite => msg::github_content_download_failed("over the size limit"),
        ErroDownload::Cancelado => msg::github_content_deadline(),
    };
    (motivo, msg::github_content_fix_retry())
}

/// Como um arquivo de Release é tratado, pelo começo do conteúdo (nunca só pelo nome).
fn e_binario(inicio: &[u8]) -> bool {
    const ASSINATURAS: &[&[u8]] = &[
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"\x1f\x8b",
        b"\xfd7zXZ\0",
        b"BZh",
        b"\x28\xb5\x2f\xfd",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!\x1a",
        b"%PDF-",
        b"\x7fELF",
        b"\x89PNG",
        b"\xff\xd8\xff",
        b"GIF8",
    ];
    ASSINATURAS.iter().any(|a| inicio.starts_with(a)) || inicio.contains(&0)
}

impl<'a> Coletor<'a> {
    /// Por que não se faz mais um pedido caro: a rede parou, ou o prazo acabou.
    fn parado(&self) -> Option<(Msg, Msg)> {
        self.parada
            .clone()
            .or_else(|| (self.area.cancelada() || Instant::now() >= self.l.prazo).then(deadline))
    }

    fn falha(&mut self, o_que: &str, (motivo, como_resolver): (Msg, Msg)) {
        let n = NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::Msg(msg::github_content_area(o_que)),
            motivo,
            como_resolver,
        };
        if !self.c.falhas.contains(&n) {
            self.c.falhas.push(n);
        }
    }

    fn fora(&mut self, tipo: TipoItem, n: u64) {
        if n > 0 {
            *self.c.de_fora.entry(tipo).or_default() += n;
        }
    }

    /// Uma falha da API: o limite de taxa e o token recusado param a rede.
    fn da_api(&mut self, f: &Falha) -> (Msg, Msg) {
        let m = motivo_da_falha(f);
        if matches!(f, Falha::Limite | Falha::TokenRecusado) {
            self.parada = Some(m.clone());
        }
        m
    }

    fn recusa(&self, l: &Lido, permissao: &str) -> (Msg, Msg) {
        motivo_da_recusa(l, permissao, self.api.tem_token())
    }

    /// Percorre a lista `resto` chamando `cada` para cada item do array (`chave`, ou o próprio corpo). O
    /// que impede ler a lista inteira vira falha com o nome `nome`.
    fn lista(
        &mut self,
        nome: &str,
        resto: &str,
        chave: Option<&str>,
        permissao: &str,
        cada: &mut dyn FnMut(&mut Self, &Value),
    ) {
        if let Some(p) = self.parada.clone() {
            self.falha(nome, p);
            return;
        }
        let api = self.api;
        let caminho = format!("/repos/{}{resto}", self.alvo);
        let mut paginas = 0u32;
        let fim = api.percorrer(&caminho, PAGINAS, &mut |json| {
            let lista = match chave {
                Some(k) => json.get(k),
                None => Some(json),
            };
            let itens = lista.and_then(Value::as_array).ok_or(Falha::JsonInvalido)?;
            paginas += 1;
            for i in itens {
                cada(self, i);
            }
            Ok(self.parado().is_none())
        });
        if paginas > 0 {
            self.c.listas_lidas += 1;
        }
        match fim {
            Ok(Fim::Completa) => {}
            Ok(Fim::Truncada) => self.falha(
                nome,
                (
                    msg::github_list_truncated(PAGINAS),
                    msg::github_content_fix_retry(),
                ),
            ),
            Ok(Fim::Interrompida) => {
                let p = self.parado().unwrap_or_else(deadline);
                self.falha(nome, p);
            }
            Ok(Fim::Recusada(l)) => {
                let m = self.recusa(&l, permissao);
                self.falha(nome, m);
            }
            Err(f) => {
                let m = self.da_api(&f);
                self.falha(nome, m);
            }
        }
    }

    fn novo_caminho(n: &mut u64, pasta: &std::path::Path, extensao: &str) -> PathBuf {
        *n += 1;
        pasta.join(format!("{:06}.{extensao}", *n))
    }

    /// Grava em partes o texto de `leitor`. `None` quando não há como gravar.
    fn partes(
        &mut self,
        leitor: &mut dyn Read,
        codificacao: Codificacao,
        nome: Option<Nome>,
    ) -> Option<(Vec<Parte>, bool)> {
        let pasta = self.area.pasta.join("txt");
        std::fs::create_dir_all(&pasta).ok()?;
        let n = &mut self.n;
        let area = self.area;
        let prazo = self.l.prazo;
        let (gravadas, completo) = partir(
            leitor,
            codificacao,
            &mut || Coletor::novo_caminho(n, &pasta, "txt"),
            // Um texto curto é sempre gravado inteiro; o prazo só corta o que é grande.
            &{
                let pedacos = std::cell::Cell::new(0u32);
                move || {
                    pedacos.set(pedacos.get() + 1);
                    pedacos.get() <= 4 || (!area.cancelada() && Instant::now() < prazo)
                }
            },
        )
        .ok()?;
        let partes = gravadas
            .into_iter()
            .map(|g| Parte {
                arquivo: g.arquivo,
                linha_base: g.linha_base,
                nome,
            })
            .collect();
        Some((partes, completo))
    }

    /// Um item cujo texto veio na resposta da API. `nomes` são gravados cada um na sua parte.
    fn texto(
        &mut self,
        tipo: TipoItem,
        local: String,
        link: String,
        sem_tag: Option<(u64, String, String)>,
        texto: &str,
        nomes: &[(Nome, &str)],
    ) {
        let tamanho = texto.len() as u64 + nomes.iter().map(|(_, n)| n.len() as u64).sum::<u64>();
        if tamanho > self.l.total.saturating_sub(self.baixado) {
            self.fora(tipo, 1);
            return;
        }
        self.baixado += tamanho;
        let mut partes = Vec::new();
        let mut inteiro = true;
        for (nome, t) in nomes
            .iter()
            .map(|(n, t)| (Some(*n), *t))
            .chain([(None, texto)])
        {
            match self.partes(&mut t.as_bytes(), Codificacao::Bytes, nome) {
                Some((p, completo)) => {
                    partes.extend(p);
                    inteiro &= completo;
                }
                None => inteiro = false,
            }
        }
        if !inteiro {
            self.fora(tipo, 1);
        }
        self.c.itens.push(Item {
            tipo,
            local,
            link,
            partes,
            sem_tag,
        });
    }

    fn link(&self, local: &str) -> String {
        format!("https://github.com/{}/{local}", self.alvo)
    }

    /// Um item cujo link é o próprio `local`.
    fn simples(&mut self, tipo: TipoItem, local: String, texto: &str) {
        let link = self.link(&local);
        self.texto(tipo, local, link, None, texto, &[]);
    }

    fn releases(&mut self) {
        let mut vistos = 0u32;
        let maximo = self.l.releases;
        self.lista(
            "releases",
            "/releases?per_page=100",
            None,
            METADATA,
            &mut |c, r| {
                vistos += 1;
                let assets = r["assets"].as_array().map(Vec::as_slice).unwrap_or(&[]);
                let id = r["id"].as_u64();
                let Some(id) = id.filter(|_| vistos <= maximo) else {
                    c.fora(TipoItem::Release, 1);
                    c.fora(TipoItem::ArquivoDeRelease, assets.len() as u64);
                    return;
                };
                c.release(id, r, assets);
            },
        );
    }

    fn release(&mut self, id: u64, r: &Value, assets: &[Value]) {
        let tag = texto_de(&r["tag_name"]);
        let rascunho = r["draft"].as_bool() == Some(true);
        let releases = self.link("releases");
        let por_id = format!("releases/{id}");
        let (local, link, sem_tag) = if !rascunho && tag_simples(tag) {
            let local = format!("releases/tag/{tag}");
            let link = self.link(&local);
            (local, link, Some((id, por_id, releases.clone())))
        } else {
            (por_id, releases, None)
        };
        let mut nomes: Vec<(Nome, &str)> = vec![(Nome::Tag(id), tag)];
        let mut corpo = format!("{}\n{}", texto_de(&r["name"]), texto_de(&r["body"]));
        for a in assets {
            let (Some(asset), Some(nome)) = (a["id"].as_u64(), a["name"].as_str()) else {
                self.fora(TipoItem::ArquivoDeRelease, 1);
                continue;
            };
            nomes.push((Nome::Arquivo(asset), nome));
            if let Some(rotulo) = a["label"].as_str() {
                corpo.push('\n');
                corpo.push_str(rotulo);
            }
            self.arquivos.push(Arquivo {
                id: asset,
                nome: nome.to_string(),
                // Sem tamanho anunciado, o limite do download decide.
                tamanho: a["size"].as_u64().unwrap_or(0),
                link: link.clone(),
                sem_tag: sem_tag.clone(),
            });
        }
        self.texto(TipoItem::Release, local, link, sem_tag, &corpo, &nomes);
    }

    fn issues(&mut self) {
        self.lista(
            "issues",
            "/issues?state=all&per_page=100&sort=created&direction=desc",
            None,
            ISSUES,
            &mut |c, i| {
                let pr = i.get("pull_request").is_some_and(|p| !p.is_null());
                let tipo = if pr { TipoItem::Pr } else { TipoItem::Issue };
                let Some(n) = i["number"].as_u64() else {
                    c.fora(tipo, 1);
                    return;
                };
                if pr && c.e_pr.insert(n) {
                    c.prs.push(n);
                }
                let area = if pr { "pull" } else { "issues" };
                let texto = format!("{}\n{}", texto_de(&i["title"]), texto_de(&i["body"]));
                c.simples(tipo, format!("{area}/{n}"), &texto);
            },
        );
    }

    /// Uma lista de comentários: os de corpo vazio não têm o que ler; `local` monta o caminho do item.
    fn comentarios(
        &mut self,
        nome: &str,
        resto: &str,
        permissao: &str,
        tipo: TipoItem,
        local: fn(&Coletor, u64, &Value) -> Option<String>,
    ) {
        self.lista(nome, resto, None, permissao, &mut |c, v| {
            let corpo = texto_de(&v["body"]);
            if corpo.is_empty() {
                return;
            }
            match v["id"].as_u64().and_then(|id| local(c, id, v)) {
                Some(l) => c.simples(tipo, l, corpo),
                None => c.fora(tipo, 1),
            }
        });
    }

    /// As revisões custam um pedido por PR.
    fn revisoes(&mut self) {
        let prs = std::mem::take(&mut self.prs);
        for (i, &pr) in prs.iter().enumerate() {
            let resto = (prs.len() - i) as u64;
            if let Some(p) = self.parado() {
                self.fora(TipoItem::Revisao, resto);
                self.falha("pulls/reviews", p);
                return;
            }
            let api = self.api;
            let caminho = format!("/repos/{}/pulls/{pr}/reviews?per_page=100", self.alvo);
            let fim = api.percorrer(&caminho, PAGINAS, &mut |json| {
                let itens = json.as_array().ok_or(Falha::JsonInvalido)?;
                for v in itens {
                    let corpo = texto_de(&v["body"]);
                    if corpo.is_empty() {
                        continue;
                    }
                    match v["id"].as_u64() {
                        Some(id) => self.simples(
                            TipoItem::Revisao,
                            format!("pull/{pr}#pullrequestreview-{id}"),
                            corpo,
                        ),
                        None => self.fora(TipoItem::Revisao, 1),
                    }
                }
                Ok(self.parado().is_none())
            });
            match fim {
                Ok(Fim::Completa) => self.c.listas_lidas += 1,
                Ok(Fim::Truncada | Fim::Interrompida) => self.fora(TipoItem::Revisao, 1),
                Ok(Fim::Recusada(l)) => {
                    // A recusa vale para todos os PRs: uma falha, e o resto contado.
                    let mut m = self.recusa(&l, PULLS);
                    if let Some(p) = self.parado() {
                        m = p;
                    }
                    self.falha("pulls/reviews", m);
                    self.fora(TipoItem::Revisao, resto);
                    return;
                }
                Err(f) => {
                    let m = self.da_api(&f);
                    self.falha("pulls/reviews", m);
                    self.fora(TipoItem::Revisao, 1);
                }
            }
        }
    }

    fn logs(&mut self) {
        let maximo = self.l.runs as usize;
        let por_pagina = if maximo == 0 { 1 } else { 100 };
        let mut runs: Vec<u64> = Vec::new();
        let mut total = None;
        if let Some(p) = self.parada.clone() {
            self.falha("actions/runs", p);
            return;
        }
        let api = self.api;
        let caminho = format!("/repos/{}/actions/runs?per_page={por_pagina}", self.alvo);
        let mut lidos = 0u64;
        let fim = api.percorrer(&caminho, PAGINAS, &mut |json| {
            let itens = json["workflow_runs"]
                .as_array()
                .ok_or(Falha::JsonInvalido)?;
            total = Some(json["total_count"].as_u64().ok_or(Falha::JsonInvalido)?);
            for r in itens {
                if runs.len() == maximo {
                    break;
                }
                lidos += 1;
                if let Some(id) = r["id"].as_u64() {
                    runs.push(id);
                }
            }
            Ok(runs.len() < maximo)
        });
        match fim {
            Ok(Fim::Recusada(l)) => {
                let m = self.recusa(&l, ACTIONS);
                self.falha("actions/runs", m);
            }
            Err(f) => {
                let m = self.da_api(&f);
                self.falha("actions/runs", m);
            }
            Ok(_) => {}
        }
        let Some(total) = total else {
            return;
        };
        self.c.listas_lidas += 1;
        // Os runs que ficaram de fora do pedido (ou cujo id não se lê).
        self.fora(
            TipoItem::Log,
            total.max(lidos).saturating_sub(runs.len() as u64),
        );
        if runs.is_empty() {
            return;
        }
        if !self.api.tem_token() {
            // Os logs exigem token até em repositório público.
            self.fora(TipoItem::Log, runs.len() as u64);
            self.falha(
                "actions/runs",
                (msg::github_needs_token(ACTIONS), msg::github_fix_token()),
            );
            return;
        }
        for (i, &run) in runs.iter().enumerate() {
            let resto = (runs.len() - i) as u64;
            if let Some(p) = self.parado() {
                self.fora(TipoItem::Log, resto);
                self.falha("actions/runs", p);
                return;
            }
            if !self.run(run) {
                self.fora(TipoItem::Log, resto - 1);
                return;
            }
        }
    }

    /// Os logs dos jobs de um run. `false`: os logs não são mais lidos (o resto é contado por quem chama).
    fn run(&mut self, run: u64) -> bool {
        let api = self.api;
        let caminho = format!(
            "/repos/{}/actions/runs/{run}/jobs?filter=all&per_page=100",
            self.alvo
        );
        let mut jobs: Vec<Value> = Vec::new();
        let fim = api.percorrer(&caminho, PAGINAS, &mut |json| {
            let itens = json["jobs"].as_array().ok_or(Falha::JsonInvalido)?;
            jobs.extend(itens.iter().map(|j| {
                serde_json::json!({
                    "id": j["id"], "status": j["status"],
                    "conclusion": j["conclusion"], "started_at": j["started_at"],
                })
            }));
            Ok(self.parado().is_none())
        });
        match fim {
            Ok(Fim::Completa) => self.c.listas_lidas += 1,
            Ok(Fim::Truncada | Fim::Interrompida) => self.fora(TipoItem::Log, 1),
            Ok(Fim::Recusada(l)) => {
                let m = self.recusa(&l, ACTIONS);
                self.falha("actions/jobs", m);
                self.fora(TipoItem::Log, 1);
                return false;
            }
            Err(f) => {
                let m = self.da_api(&f);
                self.falha("actions/jobs", m);
                self.fora(TipoItem::Log, 1);
                return true;
            }
        }
        for (i, j) in jobs.iter().enumerate() {
            let resto = (jobs.len() - i) as u64;
            if let Some(p) = self.parado() {
                self.fora(TipoItem::Log, resto);
                self.falha("actions/logs", p);
                return true;
            }
            if !self.job(run, j) {
                self.fora(TipoItem::Log, resto);
                return false;
            }
        }
        true
    }

    /// Baixa e lê o log de um job. `false`: os logs não são mais lidos, e este job não foi contado.
    fn job(&mut self, run: u64, j: &Value) -> bool {
        let Some(id) = j["id"].as_u64() else {
            self.fora(TipoItem::Log, 1);
            return true;
        };
        if j["status"].as_str() != Some("completed") {
            self.fora(TipoItem::Log, 1);
            return true;
        }
        let limite = self
            .l
            .por_arquivo
            .min(self.l.total - self.baixado.min(self.l.total));
        if limite == 0 {
            self.fora(TipoItem::Log, 1);
            return true;
        }
        let destino = Coletor::novo_caminho(&mut self.n, &self.area.pasta, "log");
        let caminho = format!("/repos/{}/actions/jobs/{id}/logs", self.alvo);
        match self
            .api
            .baixar_log(&caminho, &destino, limite, &self.area.cancelar)
        {
            Ok(n) => {
                self.baixado += n;
                let local = format!("actions/runs/{run}/job/{id}");
                let link = self.link(&local);
                match std::fs::File::open(&destino) {
                    Ok(f) => self.arquivo_de_texto(TipoItem::Log, local, link, None, f),
                    Err(_) => self.fora(TipoItem::Log, 1),
                }
            }
            // Expirado: já não está público.
            Err(ErroDownload::Status(410)) => {}
            // Um job pulado, ou que nunca começou, não tem log.
            Err(ErroDownload::Status(404))
                if j["conclusion"] == "skipped" || j["started_at"].is_null() => {}
            Err(ErroDownload::Status(403)) => {
                self.falha(
                    "actions/logs",
                    (
                        msg::github_content_log_forbidden(ACTIONS),
                        msg::github_fix_permission(ACTIONS),
                    ),
                );
                return false;
            }
            Err(ErroDownload::Limite(_)) => {
                self.parada = Some(motivo_da_falha(&Falha::Limite));
                let p = motivo_da_falha(&Falha::Limite);
                self.falha("actions/logs", p);
                return false;
            }
            Err(e) => {
                if matches!(e, ErroDownload::Redirecionamento) {
                    self.falha("actions/logs", falha_de_download(e));
                }
                self.fora(TipoItem::Log, 1);
            }
        }
        let _ = std::fs::remove_file(&destino);
        true
    }

    /// Lê um arquivo baixado como texto. UTF-16 com BOM vai convertido e também como está (um BOM na
    /// frente de texto comum não pode esconder um segredo).
    fn arquivo_de_texto(
        &mut self,
        tipo: TipoItem,
        local: String,
        link: String,
        sem_tag: Option<(u64, String, String)>,
        mut arquivo: std::fs::File,
    ) {
        let mut inicio = [0u8; 2];
        let utf16 = arquivo
            .read_exact(&mut inicio)
            .ok()
            .and_then(|()| Codificacao::utf16(&inicio));
        let mut partes = Vec::new();
        let mut inteiro = true;
        for codificacao in [Some(Codificacao::Bytes), utf16].into_iter().flatten() {
            let lido = arquivo
                .rewind()
                .ok()
                .and_then(|()| self.partes(&mut arquivo, codificacao, None));
            match lido {
                Some((p, completo)) => {
                    partes.extend(p);
                    inteiro &= completo;
                }
                None => inteiro = false,
            }
        }
        if !inteiro {
            self.fora(tipo, 1);
        }
        self.c.itens.push(Item {
            tipo,
            local,
            link,
            partes,
            sem_tag,
        });
    }

    fn arquivos_de_release(&mut self) {
        let arquivos = std::mem::take(&mut self.arquivos);
        for (i, a) in arquivos.iter().enumerate() {
            if let Some(p) = self.parado() {
                self.fora(TipoItem::ArquivoDeRelease, (arquivos.len() - i) as u64);
                self.falha("releases/assets", p);
                return;
            }
            let cabe = self.l.total.saturating_sub(self.baixado);
            let limite = self.l.por_arquivo.min(cabe);
            if a.tamanho > limite || limite == 0 {
                self.fora(TipoItem::ArquivoDeRelease, 1);
                continue;
            }
            let destino = Coletor::novo_caminho(&mut self.n, &self.area.pasta, "asset");
            let caminho = format!("/repos/{}/releases/assets/{}", self.alvo, a.id);
            match self
                .api
                .baixar(&caminho, &destino, limite, &self.area.cancelar)
            {
                Ok(n) => {
                    self.baixado += n;
                    self.arquivo_baixado(a, &destino);
                }
                Err(ErroDownload::Limite(_)) => {
                    let p = motivo_da_falha(&Falha::Limite);
                    self.parada = Some(p);
                    self.fora(TipoItem::ArquivoDeRelease, (arquivos.len() - i) as u64);
                    let p = motivo_da_falha(&Falha::Limite);
                    self.falha("releases/assets", p);
                    return;
                }
                Err(e) => {
                    if matches!(e, ErroDownload::Redirecionamento) {
                        self.falha("releases/assets", falha_de_download(e));
                    }
                    self.fora(TipoItem::ArquivoDeRelease, 1);
                }
            }
            let _ = std::fs::remove_file(&destino);
        }
    }

    fn arquivo_baixado(&mut self, a: &Arquivo, destino: &std::path::Path) {
        let mut inicio = Vec::new();
        let aberto = std::fs::File::open(destino).and_then(|mut f| {
            (&mut f).take(AMOSTRA as u64).read_to_end(&mut inicio)?;
            f.rewind()?;
            Ok(f)
        });
        let Ok(f) = aberto else {
            self.fora(TipoItem::ArquivoDeRelease, 1);
            return;
        };
        if Codificacao::utf16(&inicio).is_none() && e_binario(&inicio) {
            self.c.compactados.push(Compactado {
                id: a.id,
                nome: a.nome.clone(),
                tamanho: a.tamanho,
            });
            return;
        }
        let local = format!("releases/assets/{}", a.id);
        // Sem a tag, só o link muda: o `local` do arquivo já é o id dele.
        let sem_tag = a
            .sem_tag
            .clone()
            .map(|(release, _, link)| (release, local.clone(), link));
        self.arquivo_de_texto(
            TipoItem::ArquivoDeRelease,
            local,
            a.link.clone(),
            sem_tag,
            f,
        );
    }
}

/// Lê o que o repositório publica fora do Git e grava o texto em partes dentro de `area`.
pub fn coletar(api: &Api, alvo: &Alvo, area: &AreaDeDownload, l: &Limites) -> Coleta {
    // O vigia liga o sinal de parada no prazo: o download em andamento para no próximo pedaço.
    let (avisar, aviso) = mpsc::channel::<()>();
    let resta = l.prazo.saturating_duration_since(Instant::now());
    let cancelar = area.cancelar.clone();
    let vigia = std::thread::Builder::new().spawn(move || {
        if aviso.recv_timeout(resta) == Err(mpsc::RecvTimeoutError::Timeout) {
            cancelar.store(true, Ordering::Relaxed);
        }
    });
    let mut c = Coletor {
        api,
        alvo,
        area,
        l,
        c: Coleta::default(),
        parada: None,
        baixado: 0,
        n: 0,
        prs: Vec::new(),
        e_pr: HashSet::new(),
        arquivos: Vec::new(),
    };
    c.releases();
    c.issues();
    c.comentarios(
        "issues/comments",
        "/issues/comments?per_page=100&sort=created&direction=desc",
        ISSUES,
        TipoItem::Comentario,
        |c, id, v| {
            let n = numero_no_fim(&v["issue_url"])?;
            let area = if c.e_pr.contains(&n) {
                "pull"
            } else {
                "issues"
            };
            Some(format!("{area}/{n}#issuecomment-{id}"))
        },
    );
    c.comentarios(
        "pulls/comments",
        "/pulls/comments?per_page=100&sort=created&direction=desc",
        PULLS,
        TipoItem::Comentario,
        |_, id, v| {
            let n = numero_no_fim(&v["pull_request_url"])?;
            Some(format!("pull/{n}#discussion_r{id}"))
        },
    );
    c.comentarios(
        "comments",
        "/comments?per_page=100",
        METADATA,
        TipoItem::ComentarioDeCommit,
        |_, id, v| {
            let sha = v["commit_id"].as_str()?;
            (sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| format!("commit/{sha}#commitcomment-{id}"))
        },
    );
    c.revisoes();
    c.logs();
    c.arquivos_de_release();
    drop(avisar);
    if let Ok(v) = vigia {
        let _ = v.join();
    }
    c.c
}
