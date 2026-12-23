//! A pasta temporária dos downloads: quem orquestra cria, os validadores gravam nela e ela é apagada no
//! fim, com sucesso, erro, pânico ou tempo esgotado.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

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
        DonoDaArea::criar_com_prefixo("repoguard-artefato")
    }

    /// Como [`DonoDaArea::criar`], com o começo do nome da pasta temporária.
    pub fn criar_com_prefixo(prefixo: &str) -> std::io::Result<DonoDaArea> {
        let pasta = tempfile::Builder::new().prefix(prefixo).tempdir()?;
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

/// `<TEMP>/<nome>/`, só com o nome da pasta (nunca o caminho do sistema).
pub(crate) fn pasta_no_relatorio(p: &Path) -> String {
    let nome = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "repoguard".to_string());
    format!("<TEMP>/{nome}/")
}
