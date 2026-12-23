//! Cliente falso do `github content`: respostas e downloads montados, sem rede.

use repoguard::conectores::github::http::{ClienteHttp, ErroDownload, ErroHttp, Resposta, Token};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const R: &str = "/repos/dono/repo";
pub const TOKEN_FALSO: &str = "TOKEN-FALSO-DE-TESTE-repoguard-0003";

pub const RELEASES: &str = "/releases?per_page=100";
pub const ISSUES: &str = "/issues?state=all&per_page=100&sort=created&direction=desc";
pub const COMENTARIOS: &str = "/issues/comments?per_page=100&sort=created&direction=desc";
pub const COMENTARIOS_DE_REVISAO: &str = "/pulls/comments?per_page=100&sort=created&direction=desc";
pub const COMENTARIOS_DE_COMMIT: &str = "/comments?per_page=100";
pub const RUNS: &str = "/actions/runs?per_page=100";

pub fn revisoes(pr: u64) -> String {
    format!("/pulls/{pr}/reviews?per_page=100")
}

pub fn jobs(run: u64) -> String {
    format!("/actions/runs/{run}/jobs?filter=all&per_page=100")
}

pub fn log(job: u64) -> String {
    format!("/actions/jobs/{job}/logs")
}

pub fn asset(id: u64) -> String {
    format!("/releases/assets/{id}")
}

pub type Pedidos = Vec<(String, Option<String>)>;

/// Pedidos e destinos gravados, compartilhados com quem ainda precisa deles depois do cliente.
#[derive(Clone, Default)]
pub struct Registro {
    pub pedidos: Arc<Mutex<Pedidos>>,
    pub destinos: Arc<Mutex<Vec<PathBuf>>>,
    /// Quanto cada download podia durar.
    pub tempos: Arc<Mutex<Vec<Duration>>>,
}

impl Registro {
    pub fn pediu(&self, resto: &str) -> bool {
        let c = format!("{R}{resto}");
        self.pedidos.lock().unwrap().iter().any(|(p, _)| *p == c)
    }
}

#[derive(Default)]
pub struct Falso {
    respostas: HashMap<String, Resposta>,
    downloads: HashMap<String, Result<Vec<u8>, ErroDownload>>,
    /// Pausa antes de um download.
    pausas: HashMap<String, Duration>,
    /// Caminho que derruba quem o pede.
    panico: Option<String>,
    /// Caminho que, pedido, liga o sinal de parada.
    cancela: Option<(String, Arc<AtomicBool>)>,
    pub registro: Registro,
}

impl Falso {
    /// Um repositório público sem nada publicado fora do Git.
    pub fn vazio() -> Falso {
        let repo = json!({
            "visibility": "public", "private": false, "default_branch": "main",
            "owner": {"login": "dono", "type": "User"},
        });
        let mut f = Falso::default().com("", 200, repo);
        for l in [
            RELEASES,
            ISSUES,
            COMENTARIOS,
            COMENTARIOS_DE_REVISAO,
            COMENTARIOS_DE_COMMIT,
        ] {
            f = f.com(l, 200, json!([]));
        }
        f.com(RUNS, 200, json!({"total_count": 0, "workflow_runs": []}))
    }

    pub fn com(mut self, resto: &str, status: u16, corpo: Value) -> Falso {
        self.respostas.insert(
            format!("{R}{resto}"),
            Resposta {
                status,
                corpo: corpo.to_string(),
                ..Default::default()
            },
        );
        self
    }

    pub fn com_resposta(mut self, resto: &str, r: Resposta) -> Falso {
        self.respostas.insert(format!("{R}{resto}"), r);
        self
    }

    pub fn baixa(mut self, resto: &str, bytes: impl Into<Vec<u8>>) -> Falso {
        self.downloads
            .insert(format!("{R}{resto}"), Ok(bytes.into()));
        self
    }

    pub fn falha(mut self, resto: &str, e: ErroDownload) -> Falso {
        self.downloads.insert(format!("{R}{resto}"), Err(e));
        self
    }

    pub fn pausa(mut self, resto: &str, d: Duration) -> Falso {
        self.pausas.insert(format!("{R}{resto}"), d);
        self
    }

    pub fn panico(mut self, resto: &str) -> Falso {
        self.panico = Some(format!("{R}{resto}"));
        self
    }

    pub fn cancela(mut self, resto: &str, sinal: Arc<AtomicBool>) -> Falso {
        self.cancela = Some((format!("{R}{resto}"), sinal));
        self
    }

    fn anotar(&self, caminho: &str, token: Option<&Token>) {
        if let Some((_, sinal)) = self.cancela.as_ref().filter(|c| c.0 == caminho) {
            sinal.store(true, Ordering::Relaxed);
        }
        self.registro
            .pedidos
            .lock()
            .unwrap()
            .push((caminho.to_string(), token.map(|t| t.valor().to_string())));
        assert!(
            self.panico.as_deref() != Some(caminho),
            "pânico pedido pelo teste"
        );
    }

    fn entregar(
        &self,
        caminho: &str,
        token: Option<&Token>,
        destino: &Path,
        limite: u64,
    ) -> Result<u64, ErroDownload> {
        self.anotar(caminho, token);
        if let Some(d) = self.pausas.get(caminho) {
            std::thread::sleep(*d);
        }
        let bytes = match self.downloads.get(caminho) {
            Some(Ok(b)) => b,
            Some(Err(e)) => return Err(*e),
            None => return Err(ErroDownload::Status(404)),
        };
        if bytes.len() as u64 > limite {
            return Err(ErroDownload::AcimaDoLimite);
        }
        std::fs::write(destino, bytes).map_err(|_| ErroDownload::Gravacao)?;
        self.registro
            .destinos
            .lock()
            .unwrap()
            .push(destino.to_path_buf());
        Ok(bytes.len() as u64)
    }
}

impl ClienteHttp for Falso {
    fn get(&self, caminho: &str, token: Option<&Token>) -> Result<Resposta, ErroHttp> {
        self.anotar(caminho, token);
        Ok(self.respostas.get(caminho).cloned().unwrap_or(Resposta {
            status: 404,
            corpo: r#"{"message":"Not Found"}"#.to_string(),
            ..Default::default()
        }))
    }

    fn baixar(
        &self,
        caminho: &str,
        token: Option<&Token>,
        destino: &Path,
        limite: u64,
        _: &AtomicBool,
    ) -> Result<u64, ErroDownload> {
        assert!(caminho.contains("/releases/assets/"), "{caminho}");
        self.entregar(caminho, token, destino, limite)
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
        self.registro.tempos.lock().unwrap().push(tempo);
        self.baixar(caminho, token, destino, limite, cancelar)
    }

    fn baixar_log(
        &self,
        caminho: &str,
        token: Option<&Token>,
        destino: &Path,
        limite: u64,
        _: &AtomicBool,
        tempo: Duration,
    ) -> Result<u64, ErroDownload> {
        assert!(caminho.contains("/actions/jobs/"), "{caminho}");
        self.registro.tempos.lock().unwrap().push(tempo);
        self.entregar(caminho, token, destino, limite)
    }
}

pub fn release(id: u64, tag: &str, corpo: &str, assets: Value) -> Value {
    json!({"id": id, "tag_name": tag, "name": "nome", "body": corpo, "draft": false,
           "html_url": "https://mal.example/x", "assets": assets})
}

pub fn arquivo(id: u64, nome: &str, tamanho: u64) -> Value {
    json!({"id": id, "name": nome, "size": tamanho})
}

pub fn issue(numero: u64, titulo: &str, corpo: &str, pr: bool) -> Value {
    let mut v = json!({"number": numero, "title": titulo, "body": corpo,
                       "html_url": "https://mal.example/issue"});
    if pr {
        v["pull_request"] = json!({});
    }
    v
}

pub fn comentario(id: u64, numero: u64, corpo: &str) -> Value {
    json!({"id": id, "body": corpo,
           "issue_url": format!("https://api.github.com{R}/issues/{numero}"),
           "html_url": "javascript:alert(1)"})
}

pub fn comentario_de_revisao(id: u64, pr: u64, corpo: &str) -> Value {
    json!({"id": id, "body": corpo,
           "pull_request_url": format!("https://api.github.com{R}/pulls/{pr}"),
           "html_url": "https://github.com/outro/repo/pull/1"})
}

pub const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

pub fn comentario_de_commit(id: u64, corpo: &str) -> Value {
    json!({"id": id, "body": corpo, "commit_id": SHA})
}

pub fn runs(ids: &[u64], total: u64) -> Value {
    json!({"total_count": total, "workflow_runs": ids.iter().map(|i| json!({"id": i})).collect::<Vec<_>>()})
}

pub fn job(id: u64, conclusion: &str) -> Value {
    json!({"id": id, "name": "build", "status": "completed", "conclusion": conclusion,
           "started_at": "2026-12-01T00:00:00Z"})
}

/// Um item de cada tipo, todos com o texto `marca`.
pub fn um_de_cada(marca: &str) -> Falso {
    Falso::vazio()
        .com(
            RELEASES,
            200,
            json!([release(
                5,
                "v1.0",
                marca,
                json!([arquivo(9, "SHA256SUMS", marca.len() as u64 + 1)])
            )]),
        )
        .com(
            ISSUES,
            200,
            json!([issue(12, "bug", marca, false), issue(13, marca, "", true)]),
        )
        .com(
            COMENTARIOS,
            200,
            json!([comentario(34, 12, marca), comentario(35, 13, marca)]),
        )
        .com(
            COMENTARIOS_DE_REVISAO,
            200,
            json!([comentario_de_revisao(36, 13, marca)]),
        )
        .com(
            COMENTARIOS_DE_COMMIT,
            200,
            json!([comentario_de_commit(37, marca)]),
        )
        .com(
            &revisoes(13),
            200,
            json!([{"id": 38, "body": marca}, {"id": 39, "body": ""}]),
        )
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(&log(80), format!("linha\n{marca}\n"))
        .baixa(&asset(9), format!("{marca}\n"))
}
