//! Execução de ferramenta externa com as regras de processo do Plano 2a: nunca por shell, ambiente limpo
//! (só `VARIAVEIS_PERMITIDAS`), timeout próprio com o processo morto ao estourar, e stdout e stderr lidos
//! ao mesmo tempo, cada um limitado a `64 MiB`.

use crate::i18n::{Idioma, Msg, msg, t};
use std::ffi::OsString;
use std::fmt;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Timeout próprio de cada execução: abaixo dos 120 s do executor de validadores.
pub const TIMEOUT_FERRAMENTA: Duration = Duration::from_secs(100);

/// Limite de stdout e de stderr, cada um.
pub const LIMITE_SAIDA_BYTES: usize = 64 << 20;

/// As únicas variáveis de ambiente que o processo filho recebe (quando definidas no repo-guard).
/// Nenhuma traz configuração de scanner: `GITLEAKS_CONFIG`, `GITLEAKS_CONFIG_TOML` e afins nunca passam.
///
/// - `PATH`: o processo pode precisar achar bibliotecas e utilitários do sistema; não carrega
///   configuração, e o binário da ferramenta em si nunca é procurado no `PATH` (`rodar` exige caminho
///   absoluto).
/// - `SystemRoot`: no Windows, sem ela o carregamento de DLLs do sistema (rede, criptografia) falha.
/// - `TEMP`/`TMP`: pasta temporária do sistema (o Go usa `TMP`/`TEMP` no Windows).
/// - `USERPROFILE` (Windows) ou `HOME` (Unix): pasta pessoal, que ferramentas usam para cache.
#[cfg(windows)]
pub const VARIAVEIS_PERMITIDAS: &[&str] = &["PATH", "SystemRoot", "TEMP", "TMP", "USERPROFILE"];
#[cfg(not(windows))]
pub const VARIAVEIS_PERMITIDAS: &[&str] = &["PATH", "TEMP", "TMP", "HOME"];

/// Intervalo entre as consultas ao processo filho.
const INTERVALO: Duration = Duration::from_millis(10);

#[derive(Debug)]
pub struct SaidaProcesso {
    /// `None` quando o processo terminou por sinal.
    pub codigo: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Debug)]
pub enum ErroProcesso {
    /// O binário precisa ser um caminho absoluto (nunca procurado no `PATH`).
    CaminhoNaoAbsoluto,
    /// `.bat`/`.cmd` passariam pelo `cmd.exe`; o repo-guard nunca usa shell.
    Interpretador,
    /// O texto do erro do sistema operacional.
    NaoIniciou(String),
    /// Passou do timeout; o processo foi morto.
    TempoEsgotado,
    /// stdout ou stderr passou do limite; o processo foi morto.
    SaidaAcimaDoLimite { limite: usize },
    /// Os leitores de saída terminaram sem entregar os dados.
    LeitorSemDados,
    /// O texto do erro do sistema operacional ao esperar o processo.
    Io(String),
}

impl ErroProcesso {
    /// O erro como a pessoa o lê, no idioma pedido.
    pub fn texto(&self, idioma: Idioma) -> String {
        t(idioma, &self.mensagem())
    }

    fn mensagem(&self) -> Msg {
        match self {
            ErroProcesso::CaminhoNaoAbsoluto => msg::tools_path_not_absolute(),
            ErroProcesso::Interpretador => msg::tools_shell_refused(),
            ErroProcesso::NaoIniciou(m) => msg::tools_not_started(m),
            ErroProcesso::TempoEsgotado => msg::tools_timed_out(),
            ErroProcesso::SaidaAcimaDoLimite { limite } => {
                msg::tools_output_over_limit(limite / (1 << 20))
            }
            ErroProcesso::LeitorSemDados => msg::tools_reader_no_data(),
            ErroProcesso::Io(m) => msg::tools_follow_failed(m),
        }
    }
}

/// O texto em inglês, para depuração e para o trait `Error`. O argumento `{error}` do relatório do
/// Gitleaks também o usa: é diagnóstico de processo, como o texto do sistema operacional.
impl fmt::Display for ErroProcesso {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.texto(Idioma::En))
    }
}

impl std::error::Error for ErroProcesso {}

/// Roda `bin` com `args` em `cwd`, com `LIMITE_SAIDA_BYTES` por fluxo.
pub fn rodar(
    bin: &Path,
    args: &[OsString],
    cwd: &Path,
    timeout: Duration,
) -> Result<SaidaProcesso, ErroProcesso> {
    rodar_com_limite(bin, args, cwd, timeout, LIMITE_SAIDA_BYTES)
}

/// Como `rodar`, com o limite de saída explícito (os testes usam um limite pequeno).
pub fn rodar_com_limite(
    bin: &Path,
    args: &[OsString],
    cwd: &Path,
    timeout: Duration,
    limite_saida: usize,
) -> Result<SaidaProcesso, ErroProcesso> {
    if !bin.is_absolute() {
        return Err(ErroProcesso::CaminhoNaoAbsoluto);
    }
    // O `Command` do Rust no Windows executa `.bat`/`.cmd` pelo `cmd.exe`.
    if cfg!(windows)
        && bin
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd"))
    {
        return Err(ErroProcesso::Interpretador);
    }

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for chave in VARIAVEIS_PERMITIDAS {
        if let Some(valor) = std::env::var_os(chave) {
            cmd.env(chave, valor);
        }
    }
    let mut filho = cmd
        .spawn()
        .map_err(|e| ErroProcesso::NaoIniciou(e.to_string()))?;
    let prazo = Instant::now() + timeout;

    // Um leitor por fluxo, ao mesmo tempo: ler um depois do outro trava quando o pipe do outro enche.
    let estourou = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
    let saida = filho.stdout.take().expect("stdout com pipe");
    let erro = filho.stderr.take().expect("stderr com pipe");
    for (e_stdout, leitor) in [
        (true, Box::new(saida) as Box<dyn Read + Send>),
        (false, Box::new(erro) as Box<dyn Read + Send>),
    ] {
        let tx = tx.clone();
        let estourou = Arc::clone(&estourou);
        std::thread::spawn(move || {
            let buf = ler_ate(leitor, limite_saida, &estourou);
            let _ = tx.send((e_stdout, buf));
        });
    }
    drop(tx);

    let matar = |filho: &mut std::process::Child| {
        let _ = filho.kill();
        let _ = filho.wait();
    };
    let status = loop {
        if estourou.load(Ordering::SeqCst) {
            matar(&mut filho);
            return Err(ErroProcesso::SaidaAcimaDoLimite {
                limite: limite_saida,
            });
        }
        match filho.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => {
                matar(&mut filho);
                return Err(ErroProcesso::Io(e.to_string()));
            }
        }
        if Instant::now() >= prazo {
            matar(&mut filho);
            return Err(ErroProcesso::TempoEsgotado);
        }
        std::thread::sleep(INTERVALO);
    };

    // O processo saiu; os leitores terminam quando os pipes fecham. Um neto que herdou o pipe pode
    // mantê-lo aberto: a espera respeita o mesmo prazo, e os leitores ficam soltos se ele estourar.
    let mut stdout = None;
    let mut stderr = None;
    while stdout.is_none() || stderr.is_none() {
        let resta = prazo.saturating_duration_since(Instant::now());
        match rx.recv_timeout(resta) {
            Ok((true, b)) => stdout = Some(b),
            Ok((false, b)) => stderr = Some(b),
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(ErroProcesso::TempoEsgotado),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(ErroProcesso::LeitorSemDados);
            }
        }
    }
    if estourou.load(Ordering::SeqCst) {
        return Err(ErroProcesso::SaidaAcimaDoLimite {
            limite: limite_saida,
        });
    }
    Ok(SaidaProcesso {
        codigo: status.code(),
        stdout: stdout.unwrap_or_default(),
        stderr: stderr.unwrap_or_default(),
    })
}

/// Lê até o fim ou até passar de `limite`; ao passar, marca `estourou` e para de ler (o chamador mata o
/// processo).
fn ler_ate(mut r: Box<dyn Read + Send>, limite: usize, estourou: &AtomicBool) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut bloco = vec![0u8; 64 * 1024];
    loop {
        match r.read(&mut bloco) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > limite {
                    estourou.store(true, Ordering::SeqCst);
                    break;
                }
                buf.extend_from_slice(&bloco[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    buf
}
