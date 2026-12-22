//! A borda de rede do conector `github`: o token, o trait `ClienteHttp` (que os testes implementam com
//! respostas montadas) e o cliente real sobre o `ureq`.
//!
//! O token nunca sai daqui como texto: `Token` não implementa `Display`, o `Debug` é redigido, e os erros
//! de rede viram categorias sem o texto do `ureq`. Só `api.github.com` recebe o cabeçalho de autorização:
//! um redirecionamento (de asset ou de log) é seguido uma vez, só para os hosts conferidos, sem o token.

use crate::ferramentas::executar::rodar_em;
use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// O único host que o conector chama.
pub const BASE_API: &str = "https://api.github.com";
/// A versão da REST API pedida em toda requisição (`X-GitHub-Api-Version`).
pub const VERSAO_API: &str = "2022-11-28";
/// Tempo máximo de cada requisição.
pub const TIMEOUT_REQUISICAO: Duration = Duration::from_secs(20);
/// Tempo máximo do `gh auth token`.
pub const TIMEOUT_GH: Duration = Duration::from_secs(10);
/// Maior corpo de resposta aceito.
pub const LIMITE_CORPO_BYTES: u64 = 32 << 20;

/// Token do GitHub. Só caracteres visíveis de ASCII, sem espaço (nada de quebra de linha que vire outro
/// cabeçalho). Sem `Display`; o `Debug` não mostra o valor.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    /// O token aparado; `None` se vazio ou com espaço ou caractere de controle.
    pub fn novo(s: &str) -> Option<Token> {
        let s = s.trim();
        let valido = !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
        valido.then(|| Token(s.to_string()))
    }

    /// O valor, só para montar o cabeçalho `Authorization` (e para os testes conferirem a ordem).
    pub fn valor(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// O primeiro token válido nesta ordem: `GH_TOKEN`, `GITHUB_TOKEN`, a saída de `gh` (só chamado se as
/// variáveis não deram token).
pub fn resolver_token(
    var: &dyn Fn(&str) -> Option<String>,
    gh: &dyn Fn() -> Option<String>,
) -> Option<Token> {
    ["GH_TOKEN", "GITHUB_TOKEN"]
        .iter()
        .find_map(|n| var(n).as_deref().and_then(Token::novo))
        .or_else(|| gh().as_deref().and_then(Token::novo))
}

/// O token do ambiente real: variáveis e, por último, `gh auth token`.
pub fn token_do_ambiente() -> Option<Token> {
    resolver_token(&|n| std::env::var(n).ok(), &token_do_gh)
}

/// O binário `gh` numa entrada **absoluta** do `PATH` (entrada relativa, como `.`, nunca conta: o `gh`
/// não pode vir da pasta do repositório).
pub fn procurar_gh(path: Option<OsString>) -> Option<PathBuf> {
    let nome = if cfg!(windows) { "gh.exe" } else { "gh" };
    std::env::split_paths(&path?)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(nome))
        .find(|c| c.is_file())
}

/// Variáveis que o `gh` usa para achar a própria configuração, somadas ao ambiente limpo do executor.
const VARIAVEIS_DO_GH: &[&str] = &[
    "GH_CONFIG_DIR",
    "GH_HOST",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "APPDATA",
    "LOCALAPPDATA",
    "HOME",
    "USERPROFILE",
];

/// `gh auth token --hostname github.com`, sem shell, com timeout e numa pasta temporária. Qualquer
/// falha vira `None` (o conector então diz que falta token).
fn token_do_gh() -> Option<String> {
    let gh = procurar_gh(std::env::var_os("PATH"))?;
    let ambiente: Vec<(&str, OsString)> = VARIAVEIS_DO_GH
        .iter()
        .filter_map(|n| std::env::var_os(n).map(|v| (*n, v)))
        .collect();
    let args: Vec<OsString> = ["auth", "token", "--hostname", "github.com"]
        .iter()
        .map(OsString::from)
        .collect();
    let pasta = std::env::temp_dir();
    let saida = rodar_em(&gh, &args, Path::new(&pasta), TIMEOUT_GH, &ambiente).ok()?;
    if saida.codigo != Some(0) {
        return None;
    }
    String::from_utf8(saida.stdout).ok()
}

/// Uma resposta HTTP, já lida.
#[derive(Clone, Debug, Default)]
pub struct Resposta {
    pub status: u16,
    pub corpo: String,
    /// O cabeçalho `Link` (paginação), se veio.
    pub link: Option<String>,
    /// `x-ratelimit-remaining: 0`.
    pub limite_esgotado: bool,
    /// O cabeçalho `X-OAuth-Scopes` (só token clássico/OAuth o manda; o fine-grained, não).
    pub escopos: Option<String>,
}

/// Falha de transporte, sem texto: o texto do `ureq` pode carregar a URL e nada mais útil ao relatório.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErroHttp {
    TempoEsgotado,
    Conexao,
}

/// Falha de um download de asset, sem texto do `ureq`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErroDownload {
    Rede(ErroHttp),
    /// Status que não é 200 nem redirecionamento.
    Status(u16),
    /// Limite de taxa da API (429, ou 403 com `x-ratelimit-remaining: 0` ou `retry-after`), com o status.
    Limite(u16),
    /// O armazenamento para onde a API redirecionou não respondeu 200, com o status dele.
    Armazenamento(u16),
    /// Redirecionamento para fora dos hosts de download do GitHub, ou sem `Location`.
    Redirecionamento,
    /// O corpo passou do limite pedido.
    AcimaDoLimite,
    /// Não foi possível gravar o arquivo de destino.
    Gravacao,
    /// O orquestrador pediu a parada (tempo-limite do validador).
    Cancelado,
}

/// Hosts para onde o download de asset pode ser redirecionado (sempre em HTTPS e sem o token).
pub const HOSTS_DE_DOWNLOAD: &[&str] = &[
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

/// Tempo máximo de um download de asset.
pub const TIMEOUT_DOWNLOAD: Duration = Duration::from_secs(300);

/// `true` para `https://<host de HOSTS_DE_DOWNLOAD>/...`, sem usuário, senha nem porta.
pub fn destino_permitido(url: &str) -> bool {
    let Some(resto) = url.strip_prefix("https://") else {
        return false;
    };
    let host = resto.split(['/', '?', '#']).next().unwrap_or("");
    HOSTS_DE_DOWNLOAD.contains(&host)
}

/// Tempo máximo do download de um log.
pub const TIMEOUT_LOG: Duration = Duration::from_secs(60);

/// `true` para `https://productionresultssa<dígitos>.blob.core.windows.net/...`, o armazenamento dos logs
/// do Actions: sem usuário, senha nem porta.
pub fn e_host_de_log(url: &str) -> bool {
    let Some(resto) = url.strip_prefix("https://") else {
        return false;
    };
    let host = resto.split(['/', '?', '#']).next().unwrap_or("");
    host.strip_prefix("productionresultssa")
        .and_then(|h| h.strip_suffix(".blob.core.windows.net"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Uma resposta de um GET de download, antes de o corpo ser lido.
pub struct RespostaDownload<C> {
    pub status: u16,
    /// O cabeçalho `Location`, se veio.
    pub destino: Option<String>,
    /// `x-ratelimit-remaining: 0` ou `retry-after`.
    pub limite_esgotado: bool,
    pub corpo: C,
}

/// O GET de um download: recebe a URL e o token que deve ir junto (ou nenhum).
pub type PedirDownload<'a, C> =
    dyn FnMut(&str, Option<&Token>) -> Result<RespostaDownload<C>, ErroDownload> + 'a;

/// O único lugar que decide para onde o token vai num download: `url` (da API) é pedida com o token; um
/// 3xx é seguido **uma** vez, só se `permitido` aceitar o destino, e sem o token. `pedir` faz o GET.
/// Devolve o corpo da resposta 200.
pub fn seguir_um_redirecionamento<C>(
    url: &str,
    token: Option<&Token>,
    permitido: fn(&str) -> bool,
    pedir: &mut PedirDownload<'_, C>,
) -> Result<C, ErroDownload> {
    let mut r = pedir(url, token)?;
    if r.status == 429 || (r.status == 403 && r.limite_esgotado) {
        return Err(ErroDownload::Limite(r.status));
    }
    if matches!(r.status, 301 | 302 | 303 | 307 | 308) {
        let destino = r
            .destino
            .filter(|d| permitido(d))
            .ok_or(ErroDownload::Redirecionamento)?;
        r = pedir(&destino, None)?;
        // Um segundo 3xx segue como status: não é resposta do armazenamento.
        if !matches!(r.status, 200 | 429 | 300..=399) {
            return Err(ErroDownload::Armazenamento(r.status));
        }
    }
    if r.status != 200 {
        return Err(ErroDownload::Status(r.status));
    }
    Ok(r.corpo)
}

/// Um GET na API do GitHub. `caminho` começa com `/` e é relativo a `BASE_API`.
pub trait ClienteHttp: Send + Sync {
    fn get(&self, caminho: &str, token: Option<&Token>) -> Result<Resposta, ErroHttp>;

    /// Baixa o corpo binário de `caminho` (um asset: `/repos/{o}/{r}/releases/assets/{id}`) para
    /// `destino`, com no máximo `limite` bytes. `cancelar` é conferido entre os pedaços do corpo: ligado,
    /// o arquivo parcial é apagado e o download volta com [`ErroDownload::Cancelado`]. O padrão falha:
    /// só o cliente real e os falsos dos testes que o implementam baixam algo.
    fn baixar(
        &self,
        caminho: &str,
        token: Option<&Token>,
        destino: &Path,
        limite: u64,
        cancelar: &AtomicBool,
    ) -> Result<u64, ErroDownload> {
        let _ = (caminho, token, destino, limite, cancelar);
        Err(ErroDownload::Rede(ErroHttp::Conexao))
    }

    /// Como [`ClienteHttp::baixar`], sem durar mais que `tempo`.
    fn baixar_ate(
        &self,
        caminho: &str,
        token: Option<&Token>,
        destino: &Path,
        limite: u64,
        cancelar: &AtomicBool,
        tempo: Duration,
    ) -> Result<u64, ErroDownload> {
        let _ = tempo;
        self.baixar(caminho, token, destino, limite, cancelar)
    }

    /// Como [`ClienteHttp::baixar`], para o log de um job (`/repos/{o}/{r}/actions/jobs/{id}/logs`): o
    /// redirecionamento só vale para o armazenamento de logs ([`e_host_de_log`]).
    fn baixar_log(
        &self,
        caminho: &str,
        token: Option<&Token>,
        destino: &Path,
        limite: u64,
        cancelar: &AtomicBool,
        tempo: Duration,
    ) -> Result<u64, ErroDownload> {
        let _ = (caminho, token, destino, limite, cancelar, tempo);
        Err(ErroDownload::Rede(ErroHttp::Conexao))
    }
}

/// O cliente real: só HTTPS, sem seguir redirecionamento (o 3xx volta como resposta), timeout por
/// requisição e corpo limitado.
pub struct ClienteUreq {
    agente: ureq::Agent,
}

impl Default for ClienteUreq {
    fn default() -> Self {
        let agente = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(TIMEOUT_REQUISICAO))
            .user_agent(concat!("repoguard/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Self { agente }
    }
}

impl ClienteHttp for ClienteUreq {
    fn get(&self, caminho: &str, token: Option<&Token>) -> Result<Resposta, ErroHttp> {
        if !caminho.starts_with('/') {
            return Err(ErroHttp::Conexao);
        }
        let mut req = self
            .agente
            .get(format!("{BASE_API}{caminho}"))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", VERSAO_API);
        if let Some(t) = token {
            req = req.header("Authorization", format!("Bearer {}", t.valor()));
        }
        let mut r = req.call().map_err(|e| match e {
            ureq::Error::Timeout(_) => ErroHttp::TempoEsgotado,
            _ => ErroHttp::Conexao,
        })?;
        let cabecalho = |n: &str| {
            r.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let link = cabecalho("link");
        let limite_esgotado = cabecalho("x-ratelimit-remaining").as_deref() == Some("0");
        let escopos = cabecalho("x-oauth-scopes");
        let status = r.status().as_u16();
        let corpo = r
            .body_mut()
            .with_config()
            .limit(LIMITE_CORPO_BYTES)
            .read_to_string()
            .map_err(|e| match e {
                ureq::Error::Timeout(_) => ErroHttp::TempoEsgotado,
                _ => ErroHttp::Conexao,
            })?;
        Ok(Resposta {
            status,
            corpo,
            link,
            limite_esgotado,
            escopos,
        })
    }

    /// O asset pela API (`Accept: application/octet-stream`, com o token) e, no máximo, um
    /// redirecionamento para um host de [`HOSTS_DE_DOWNLOAD`], sem o token.
    fn baixar(
        &self,
        caminho: &str,
        token: Option<&Token>,
        destino: &Path,
        limite: u64,
        cancelar: &AtomicBool,
    ) -> Result<u64, ErroDownload> {
        self.baixar_ate(caminho, token, destino, limite, cancelar, TIMEOUT_DOWNLOAD)
    }

    fn baixar_ate(
        &self,
        caminho: &str,
        token: Option<&Token>,
        destino: &Path,
        limite: u64,
        cancelar: &AtomicBool,
        tempo: Duration,
    ) -> Result<u64, ErroDownload> {
        let pedido = Pedido {
            aceita: "application/octet-stream",
            permitido: destino_permitido,
            tempo: tempo.min(TIMEOUT_DOWNLOAD),
        };
        gravar_download(&pedido, caminho, token, destino, limite, cancelar)
    }

    fn baixar_log(
        &self,
        caminho: &str,
        token: Option<&Token>,
        destino: &Path,
        limite: u64,
        cancelar: &AtomicBool,
        tempo: Duration,
    ) -> Result<u64, ErroDownload> {
        let pedido = Pedido {
            aceita: "application/vnd.github+json",
            permitido: e_host_de_log,
            tempo: tempo.min(TIMEOUT_LOG),
        };
        gravar_download(&pedido, caminho, token, destino, limite, cancelar)
    }
}

/// O que muda entre o download de um asset e o de um log.
struct Pedido {
    aceita: &'static str,
    permitido: fn(&str) -> bool,
    tempo: Duration,
}

/// GET de `caminho` na API, com o redirecionamento de [`seguir_um_redirecionamento`], e grava o corpo em
/// `destino` com no máximo `limite` bytes.
fn gravar_download(
    pedido: &Pedido,
    caminho: &str,
    token: Option<&Token>,
    destino: &Path,
    limite: u64,
    cancelar: &AtomicBool,
) -> Result<u64, ErroDownload> {
    if !caminho.starts_with('/') {
        return Err(ErroDownload::Rede(ErroHttp::Conexao));
    }
    let agente: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(concat!("repoguard/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let rede = |e: ureq::Error| {
        ErroDownload::Rede(match e {
            ureq::Error::Timeout(_) => ErroHttp::TempoEsgotado,
            _ => ErroHttp::Conexao,
        })
    };
    // Um prazo só para os dois pedidos e o corpo.
    let fim = Instant::now() + pedido.tempo;
    let mut corpo = seguir_um_redirecionamento(
        &format!("{BASE_API}{caminho}"),
        token,
        pedido.permitido,
        &mut |url, token| {
            let mut req = agente.get(url).header("Accept", pedido.aceita);
            if url.starts_with(BASE_API) {
                req = req.header("X-GitHub-Api-Version", VERSAO_API);
            }
            if let Some(t) = token {
                req = req.header("Authorization", format!("Bearer {}", t.valor()));
            }
            let r = req
                .config()
                .timeout_global(Some(fim.saturating_duration_since(Instant::now())))
                .build()
                .call()
                .map_err(rede)?;
            let cabecalho = |n: &str| {
                r.headers()
                    .get(n)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            Ok(RespostaDownload {
                status: r.status().as_u16(),
                destino: cabecalho("location"),
                limite_esgotado: cabecalho("x-ratelimit-remaining").as_deref() == Some("0")
                    || cabecalho("retry-after").is_some(),
                corpo: r.into_body(),
            })
        },
    )?;
    let mut arquivo = std::fs::File::create(destino).map_err(|_| ErroDownload::Gravacao)?;
    let mut leitor = corpo.as_reader();
    let mut pedaco = vec![0u8; 64 << 10];
    let mut n: u64 = 0;
    let resultado = loop {
        if cancelar.load(Ordering::Relaxed) {
            break Err(ErroDownload::Cancelado);
        }
        let lidos = match std::io::Read::read(&mut leitor, &mut pedaco) {
            Ok(0) => break Ok(n),
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break Err(ErroDownload::Rede(ErroHttp::Conexao)),
        };
        n += lidos as u64;
        if n > limite {
            break Err(ErroDownload::AcimaDoLimite);
        }
        if std::io::Write::write_all(&mut arquivo, &pedaco[..lidos]).is_err() {
            break Err(ErroDownload::Gravacao);
        }
    };
    if resultado.is_err() {
        drop(arquivo);
        let _ = std::fs::remove_file(destino);
    }
    resultado
}
