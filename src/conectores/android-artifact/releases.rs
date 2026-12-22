//! Releases do GitHub: o último publicado (`/releases/latest`) e, em público, os N mais recentes, com os
//! assets `.apk`/`.aab`. O download é do cliente HTTP do conector `github` (`ClienteHttp::baixar`), com
//! os limites de [`super::artefato`].

use super::artefato::Tipo;
use crate::conectores::github::alvo::Alvo;
use crate::conectores::github::api::{Api, Falha, Lido};
use crate::conectores::github::http::{ClienteHttp, ErroDownload, ErroHttp, Token};
use crate::i18n::{Msg, msg};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Teto de `public_releases`.
pub const MAX_RELEASES: u32 = 100;

/// O repositório e o acesso para ler os Releases.
#[derive(Clone)]
pub struct FonteGithub {
    pub alvo: Alvo,
    pub cliente: Arc<dyn ClienteHttp>,
    pub token: Option<Token>,
    /// Onde baixar: a pasta do orquestrador. Sem ela, nada é baixado.
    pub area: Option<AreaDeDownload>,
}

/// A pasta dos downloads e o sinal de parada, ambos do orquestrador (fora da thread do validador).
#[derive(Clone, Debug)]
pub struct AreaDeDownload {
    pub pasta: PathBuf,
    pub cancelar: Arc<AtomicBool>,
}

impl AreaDeDownload {
    pub fn cancelada(&self) -> bool {
        self.cancelar.load(Ordering::Relaxed)
    }
}

/// O dono da pasta dos downloads: o orquestrador cria antes de rodar os validadores e o solta depois
/// que eles voltam ou estouram o tempo. Ao ser solto, liga o sinal de parada (o download em andamento
/// para no próximo pedaço) e apaga a pasta, tentando de novo por alguns segundos enquanto um arquivo
/// ainda está aberto.
pub struct DonoDaArea {
    area: AreaDeDownload,
    _pasta: tempfile::TempDir,
    /// Tentativas de apagar (de 50 ms em 50 ms).
    tentativas: u32,
    encerrada: bool,
}

/// Apaga `p` (arquivo ou pasta), tentando de novo `tentativas` vezes, de 50 ms em 50 ms, enquanto um
/// processo ainda segura um arquivo (no Windows, o `apksigner` que acabou de ser morto, por exemplo).
/// `true` quando `p` não existe mais.
pub fn apagar_com_tentativas(p: &Path, tentativas: u32) -> bool {
    for i in 0..tentativas.max(1) {
        let r = if p.is_dir() {
            std::fs::remove_dir_all(p)
        } else {
            std::fs::remove_file(p)
        };
        match r {
            Ok(()) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) if i + 1 < tentativas => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => {}
        }
    }
    !p.exists()
}

impl DonoDaArea {
    pub fn criar() -> std::io::Result<DonoDaArea> {
        let pasta = tempfile::Builder::new()
            .prefix("repoguard-artefato")
            .tempdir()?;
        Ok(DonoDaArea {
            area: AreaDeDownload {
                pasta: pasta.path().to_path_buf(),
                cancelar: Arc::new(AtomicBool::new(false)),
            },
            _pasta: pasta,
            tentativas: 100,
            encerrada: false,
        })
    }

    /// Muda o número de tentativas de apagar (os testes usam poucas).
    pub fn com_tentativas(mut self, n: u32) -> DonoDaArea {
        self.tentativas = n;
        self
    }

    pub fn area(&self) -> AreaDeDownload {
        self.area.clone()
    }

    /// Liga o sinal de parada e apaga a pasta. Devolve a pasta quando ela não pôde ser apagada (um
    /// processo ainda segura um arquivo), para o orquestrador avisar no relatório.
    pub fn encerrar(mut self) -> Option<PathBuf> {
        self.encerrada = true;
        self.area.cancelar.store(true, Ordering::Relaxed);
        if apagar_com_tentativas(&self.area.pasta, self.tentativas) {
            None
        } else {
            Some(self.area.pasta.clone())
        }
    }
}

impl Drop for DonoDaArea {
    fn drop(&mut self) {
        if !self.encerrada {
            self.area.cancelar.store(true, Ordering::Relaxed);
            apagar_com_tentativas(&self.area.pasta, self.tentativas);
        }
    }
}

/// O aviso do relatório para a pasta que sobrou, quando houver. O caminho sai relativo à pasta
/// temporária do sistema (`<TEMP>/repoguard-artefatoXYZ/`): o caminho completo pode trazer o nome do
/// usuário para um relatório publicado.
pub fn encerrar_area(dono: Option<DonoDaArea>) -> Option<Msg> {
    dono.and_then(DonoDaArea::encerrar)
        .map(|p| msg::android_artifact_temp_folder_left(pasta_no_relatorio(&p)))
}

/// `<TEMP>/<nome>/`, só com o nome da pasta (nunca o caminho do sistema).
fn pasta_no_relatorio(p: &Path) -> String {
    let nome = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "repoguard-artefato".to_string());
    format!("<TEMP>/{nome}/")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub id: u64,
    pub nome: String,
    /// O tamanho que a API anuncia.
    pub tamanho: u64,
    pub tipo: Tipo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub id: u64,
    pub tag: String,
    /// `published_at` (RFC 3339).
    pub publicado_em: Option<String>,
    /// Só os `.apk` e `.aab`.
    pub assets: Vec<Asset>,
}

fn release_de_json(v: &Value) -> Option<Release> {
    if v["draft"].as_bool() == Some(true) {
        return None;
    }
    let assets = v["assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    let nome = x["name"].as_str()?.to_string();
                    Some(Asset {
                        id: x["id"].as_u64()?,
                        tipo: Tipo::do_nome(&nome)?,
                        tamanho: x["size"].as_u64().unwrap_or(0),
                        nome,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Release {
        id: v["id"].as_u64()?,
        tag: v["tag_name"].as_str().unwrap_or("?").to_string(),
        publicado_em: v["published_at"].as_str().map(str::to_string),
        assets,
    })
}

fn detalhe_da_falha(f: &Falha) -> String {
    match f {
        Falha::Rede(ErroHttp::TempoEsgotado) => "timeout".to_string(),
        Falha::Rede(ErroHttp::Conexao) => "network error".to_string(),
        Falha::TokenRecusado => "token rejected (401)".to_string(),
        Falha::Limite => "rate limit".to_string(),
        Falha::Movido(s) => format!("repository moved ({s})"),
        Falha::VersaoRecusada => "API version rejected".to_string(),
        Falha::Status(s) => format!("HTTP {s}"),
        Falha::JsonInvalido => "invalid response".to_string(),
    }
}

fn detalhe_da_recusa(l: &Lido) -> String {
    if l.detalhe.is_empty() {
        format!("HTTP {}", l.status)
    } else {
        format!("HTTP {}: {}", l.status, l.detalhe)
    }
}

/// Confere que o repositório pode ser lido (sem isso, um 404 em `/releases/latest` seria ambíguo).
pub fn conferir_repositorio(api: &Api, alvo: &Alvo) -> Result<(), Msg> {
    let erro = |d: String| msg::android_artifact_releases_unreadable(d, alvo);
    match api.get(&format!("/repos/{alvo}")) {
        Ok(l) if l.sucesso() => Ok(()),
        Ok(l) => Err(erro(detalhe_da_recusa(&l))),
        Err(f) => Err(erro(detalhe_da_falha(&f))),
    }
}

/// O último Release publicado; `None` quando o repositório não tem nenhum (404).
pub fn ler_ultimo(api: &Api, alvo: &Alvo) -> Result<Option<Release>, Msg> {
    let erro = |d: String| msg::android_artifact_releases_unreadable(d, alvo);
    match api.get(&format!("/repos/{alvo}/releases/latest")) {
        Ok(l) if l.status == 404 => Ok(None),
        Ok(l) if l.sucesso() => release_de_json(&l.json)
            .map(Some)
            .ok_or_else(|| erro("invalid response".to_string())),
        Ok(l) => Err(erro(detalhe_da_recusa(&l))),
        Err(f) => Err(erro(detalhe_da_falha(&f))),
    }
}

/// Os `n` Releases mais recentes (uma página, sem rascunhos).
pub fn ler_recentes(api: &Api, alvo: &Alvo, n: u32) -> Result<Vec<Release>, Msg> {
    let n = n.clamp(1, MAX_RELEASES);
    let erro = |d: String| msg::android_artifact_releases_unreadable(d, alvo);
    match api.get(&format!("/repos/{alvo}/releases?per_page={n}")) {
        Ok(l) if l.sucesso() => l
            .json
            .as_array()
            .map(|a| a.iter().filter_map(release_de_json).collect())
            .ok_or_else(|| erro("invalid response".to_string())),
        Ok(l) => Err(erro(detalhe_da_recusa(&l))),
        Err(f) => Err(erro(detalhe_da_falha(&f))),
    }
}

/// O motivo de um download que falhou, para o relatório.
pub fn motivo_do_download(e: ErroDownload, limite_mib: u64) -> Msg {
    match e {
        ErroDownload::AcimaDoLimite => msg::android_artifact_too_large(limite_mib),
        ErroDownload::Rede(ErroHttp::TempoEsgotado) => {
            msg::android_artifact_download_failed("timeout")
        }
        ErroDownload::Rede(ErroHttp::Conexao) => {
            msg::android_artifact_download_failed("network error")
        }
        ErroDownload::Status(s) | ErroDownload::Limite(s) => {
            msg::android_artifact_download_failed(format!("HTTP {s}"))
        }
        ErroDownload::Redirecionamento => {
            msg::android_artifact_download_failed("redirect outside GitHub download hosts")
        }
        ErroDownload::Gravacao => msg::android_artifact_download_failed("cannot write the file"),
        ErroDownload::Cancelado => {
            msg::android_artifact_download_failed("stopped at the validator time limit")
        }
    }
}
