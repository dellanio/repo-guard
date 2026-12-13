//! A borda de rede do conector `github`: o token, o trait `ClienteHttp` (que os testes implementam com
//! respostas montadas) e o cliente real sobre o `ureq`.
//!
//! O token nunca sai daqui como texto: `Token` não implementa `Display`, o `Debug` é redigido, e os erros
//! de rede viram categorias sem o texto do `ureq`. Só `api.github.com` recebe o cabeçalho de autorização.

use crate::ferramentas::executar::rodar_em;
use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// O único host que o conector chama.
pub const BASE_API: &str = "https://api.github.com";
/// A versão da REST API pedida em toda requisição (`X-GitHub-Api-Version`).
pub const VERSAO_API: &str = "2022-11-28";
/// Tempo máximo de cada requisição.
pub const TIMEOUT_REQUISICAO: Duration = Duration::from_secs(20);
/// Tempo máximo do `gh auth token`.
pub const TIMEOUT_GH: Duration = Duration::from_secs(10);
/// Maior corpo de resposta aceito.
pub const LIMITE_CORPO_BYTES: u64 = 8 << 20;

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

/// Um GET na API do GitHub. `caminho` começa com `/` e é relativo a `BASE_API`.
pub trait ClienteHttp: Send + Sync {
    fn get(&self, caminho: &str, token: Option<&Token>) -> Result<Resposta, ErroHttp>;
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
}
