//! Execução de ferramenta externa com as regras de processo do Plano 2a: nunca por shell, ambiente limpo
//! (só `VARIAVEIS_PERMITIDAS`, mais as sobreposições de `rodar_em`), timeout próprio, e stdout e stderr
//! lidos ao mesmo tempo, cada um limitado a `64 MiB`.
//!
//! A árvore de processos inteira morre no timeout, no estouro de saída e também depois de uma saída
//! normal, para nenhum neto sobrar (os workers do Opengrep, por exemplo):
//! - Windows: o filho entra num Job Object com `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` logo depois do
//!   spawn, e os descendentes entram junto; `TerminateJobObject` encerra todos. Limitação: um neto criado
//!   antes da associação (uma janela de microssegundos) escapa do Job.
//! - Unix: o filho abre um grupo de processos próprio (`process_group(0)`), herdado pelos descendentes, e
//!   `killpg(SIGKILL)` encerra o grupo. Limitação: um descendente que abre sessão ou grupo próprio
//!   (`setsid`, `setpgid`) escapa.
//!
//! Limite de memória, opcional, da árvore inteira (`rodar_em_com_memoria`). Passou, a árvore morre e o
//! resultado é o erro `MemoriaAcimaDoLimite`, nunca o código de saída (um programa Go sem memória sai com
//! `2`):
//! - Linux: a cada `INTERVALO_MEMORIA` somam-se `RssAnon` e `VmSwap` dos processos do grupo, por `/proc`. É a
//!   memória que o processo de fato ocupa e o sistema não pode descartar: `VmSize` contaria o que o Go só
//!   reserva, e `VmRSS`, as páginas de arquivo. Entre duas leituras o processo pode passar um pouco do limite.
//!   Onde o `status` não tem `RssAnon`, conta o `VmRSS`; se `/proc` não puder ser lido, não há limite. O
//!   descendente que escapa do grupo (acima) também fica fora da soma.
//! - Windows: o Job Object limita a memória comprometida (`JOB_OBJECT_LIMIT_JOB_MEMORY`): o sistema recusa o
//!   que passar, e a porta de conclusão do Job avisa.
//! - Outro Unix, sem `/proc`: não há limite.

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

/// Intervalo entre as leituras da memória: cada uma percorre `/proc`, e em 50 ms um processo não aloca muito.
const INTERVALO_MEMORIA: Duration = Duration::from_millis(50);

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
    /// A árvore passou do limite de memória, em bytes; foi morta.
    MemoriaAcimaDoLimite { limite: u64 },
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
            ErroProcesso::MemoriaAcimaDoLimite { limite } => {
                msg::tools_memory_over_limit(limite >> 20)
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
    rodar_em(bin, args, cwd, timeout, &[])
}

/// Como `rodar`, com variáveis que se somam à lista permitida. Uma variável de `ambiente` com o nome
/// de uma da lista a substitui (no Windows, o nome é comparado sem diferenciar maiúsculas).
pub fn rodar_em(
    bin: &Path,
    args: &[OsString],
    cwd: &Path,
    timeout: Duration,
    ambiente: &[(&str, OsString)],
) -> Result<SaidaProcesso, ErroProcesso> {
    rodar_interno(bin, args, cwd, timeout, LIMITE_SAIDA_BYTES, ambiente, None)
}

/// Como `rodar_em`, com o limite de memória da árvore, em bytes (ver o topo do módulo).
pub fn rodar_em_com_memoria(
    bin: &Path,
    args: &[OsString],
    cwd: &Path,
    timeout: Duration,
    ambiente: &[(&str, OsString)],
    memoria: u64,
) -> Result<SaidaProcesso, ErroProcesso> {
    let memoria = Some(memoria);
    rodar_interno(
        bin,
        args,
        cwd,
        timeout,
        LIMITE_SAIDA_BYTES,
        ambiente,
        memoria,
    )
}

/// Como `rodar`, com o limite de saída explícito (os testes usam um limite pequeno).
pub fn rodar_com_limite(
    bin: &Path,
    args: &[OsString],
    cwd: &Path,
    timeout: Duration,
    limite_saida: usize,
) -> Result<SaidaProcesso, ErroProcesso> {
    rodar_interno(bin, args, cwd, timeout, limite_saida, &[], None)
}

/// As variáveis de pasta pessoal e de configuração que `pasta_pessoal_isolada` aponta para a pasta
/// isolada: assim a ferramenta não lê configuração nem cache da pessoa que roda o repo-guard.
pub const VARIAVEIS_PASTA_PESSOAL: [&str; 6] = [
    "HOME",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "APPDATA",
    "LOCALAPPDATA",
];

/// Cria `aux/home` e devolve as `VARIAVEIS_PASTA_PESSOAL` apontando para ela, prontas para `rodar_em`.
/// `aux` é a pasta auxiliar da execução, nova a cada vez; por isso `home` começa vazia.
pub fn pasta_pessoal_isolada(aux: &Path) -> std::io::Result<Vec<(&'static str, OsString)>> {
    let home = std::path::absolute(aux.join("home"))?;
    std::fs::create_dir_all(&home)?;
    Ok(VARIAVEIS_PASTA_PESSOAL
        .iter()
        .map(|k| (*k, home.clone().into_os_string()))
        .collect())
}

/// `pasta_pessoal_isolada(aux)` mais o teto do Git para uma ferramenta que pode chamar o `git` do `PATH`
/// sobre `copia`: `GIT_CEILING_DIRECTORIES` com a pasta pai da cópia (o `git` nunca sobe até um
/// repositório ao redor dela) e `GIT_CONFIG_NOSYSTEM=1` (não lê a configuração do sistema).
pub fn ambiente_isolado_com_git(
    aux: &Path,
    copia: &Path,
) -> std::io::Result<Vec<(&'static str, OsString)>> {
    let mut ambiente = pasta_pessoal_isolada(aux)?;
    let pai = copia.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a cópia não tem pasta pai",
        )
    })?;
    ambiente.push((
        "GIT_CEILING_DIRECTORIES",
        std::path::absolute(pai)?.into_os_string(),
    ));
    ambiente.push(("GIT_CONFIG_NOSYSTEM", "1".into()));
    Ok(ambiente)
}

fn rodar_interno(
    bin: &Path,
    args: &[OsString],
    cwd: &Path,
    timeout: Duration,
    limite_saida: usize,
    ambiente: &[(&str, OsString)],
    memoria: Option<u64>,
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
    for (chave, valor) in ambiente {
        cmd.env(chave, valor);
    }
    let mut arvore = arvore::Arvore::preparar(&mut cmd, memoria)
        .map_err(|e| ErroProcesso::NaoIniciou(e.to_string()))?;
    let mut filho = cmd
        .spawn()
        .map_err(|e| ErroProcesso::NaoIniciou(e.to_string()))?;
    if let Err(e) = arvore.associar(&filho) {
        let _ = filho.kill();
        let _ = filho.wait();
        return Err(ErroProcesso::NaoIniciou(e.to_string()));
    }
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

    let mut proxima_leitura = Instant::now() + INTERVALO_MEMORIA;
    // A árvore morre antes de o filho ser recolhido: no Unix, o id do grupo é o do filho.
    let matar = |arvore: &arvore::Arvore, filho: &mut std::process::Child| {
        arvore.encerrar();
        let _ = filho.kill();
        let _ = filho.wait();
    };
    let status = loop {
        if let Some(limite) = memoria
            && Instant::now() >= proxima_leitura
        {
            if arvore.passou_da_memoria() {
                matar(&arvore, &mut filho);
                return Err(ErroProcesso::MemoriaAcimaDoLimite { limite });
            }
            proxima_leitura = Instant::now() + INTERVALO_MEMORIA;
        }
        if estourou.load(Ordering::SeqCst) {
            matar(&arvore, &mut filho);
            return Err(ErroProcesso::SaidaAcimaDoLimite {
                limite: limite_saida,
            });
        }
        match filho.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => {
                matar(&arvore, &mut filho);
                return Err(ErroProcesso::Io(e.to_string()));
            }
        }
        if Instant::now() >= prazo {
            matar(&arvore, &mut filho);
            return Err(ErroProcesso::TempoEsgotado);
        }
        std::thread::sleep(INTERVALO);
    };

    // O processo saiu: os netos que ainda vivem morrem agora. Os leitores terminam quando os pipes
    // fecham. Um neto que escapou da árvore e herdou o pipe pode mantê-lo aberto: a espera respeita o
    // mesmo prazo, e os leitores ficam soltos se ele estourar.
    // O filho pode ter saído logo depois de o sistema lhe recusar memória (Windows).
    if let Some(limite) = memoria
        && arvore.recusou_memoria()
    {
        arvore.encerrar();
        return Err(ErroProcesso::MemoriaAcimaDoLimite { limite });
    }
    arvore.encerrar();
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

/// A árvore de processos do filho no Windows: um Job Object.
#[cfg(windows)]
mod arvore {
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Child, Command};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectAssociateCompletionPortInformation,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::SystemServices::JOB_OBJECT_MSG_JOB_MEMORY_LIMIT;

    /// Dono do handle do Job; o `Drop` o fecha, e com `KILL_ON_JOB_CLOSE` fechar mata o que restar.
    pub struct Arvore {
        job: HANDLE,
        /// A porta por onde o Job avisa que recusou memória; nula sem limite.
        avisos: HANDLE,
        recusou: std::cell::Cell<bool>,
    }

    impl Arvore {
        /// Cria o Job antes do spawn. O `Command` não muda: a associação vem depois, em `associar`.
        // `unsafe`: o Job Object só existe pela API do Windows, sem equivalente na `std`.
        #[allow(unsafe_code)]
        pub fn preparar(_cmd: &mut Command, memoria: Option<u64>) -> io::Result<Self> {
            // SAFETY: sem atributos de segurança e sem nome, os dois ponteiros nulos são aceitos pela API.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut arvore = Arvore {
                job,
                avisos: std::ptr::null_mut(),
                recusou: std::cell::Cell::new(false),
            };
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(memoria) = memoria {
                info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                info.JobMemoryLimit = usize::try_from(memoria).unwrap_or(usize::MAX);
                arvore.pedir_avisos()?;
            }
            let tamanho = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                .expect("a estrutura cabe em u32");
            // SAFETY: `job` é um handle válido (criado acima, fechado só no `Drop`), e `info` é a
            // estrutura que a classe `JobObjectExtendedLimitInformation` pede, viva durante a chamada e
            // com o tamanho informado.
            let ok = unsafe {
                SetInformationJobObject(
                    arvore.job,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    tamanho,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(arvore)
        }

        /// Liga o Job a uma porta de conclusão, onde ele avisa que recusou memória.
        // `unsafe`: a porta de conclusão só existe pela API do Windows.
        #[allow(unsafe_code)]
        fn pedir_avisos(&mut self) -> io::Result<()> {
            // SAFETY: sem arquivo associado, a API cria uma porta nova; os outros argumentos são nulos.
            let porta =
                unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1) };
            if porta.is_null() {
                return Err(io::Error::last_os_error());
            }
            self.avisos = porta;
            let ligacao = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
                CompletionKey: self.job,
                CompletionPort: porta,
            };
            let tamanho = u32::try_from(size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>())
                .expect("a estrutura cabe em u32");
            // SAFETY: os dois handles são válidos, e `ligacao` é a estrutura que a classe pede, viva
            // durante a chamada e com o tamanho informado.
            let ok = unsafe {
                SetInformationJobObject(
                    self.job,
                    JobObjectAssociateCompletionPortInformation,
                    (&raw const ligacao).cast(),
                    tamanho,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// `true` se o Job já recusou memória a um dos processos.
        // `unsafe`: os avisos só se leem pela API do Windows.
        #[allow(unsafe_code)]
        pub fn recusou_memoria(&self) -> bool {
            while !self.avisos.is_null() && !self.recusou.get() {
                let (mut aviso, mut chave) = (0u32, 0usize);
                let mut processo = std::ptr::null_mut();
                // SAFETY: a porta vale enquanto `self` vive, e os três ponteiros são de variáveis vivas.
                // Com espera zero, a chamada não bloqueia.
                let ok = unsafe {
                    GetQueuedCompletionStatus(self.avisos, &mut aviso, &mut chave, &mut processo, 0)
                };
                if ok == 0 {
                    break;
                }
                if aviso == JOB_OBJECT_MSG_JOB_MEMORY_LIMIT {
                    self.recusou.set(true);
                }
            }
            self.recusou.get()
        }

        /// No Windows o limite é do sistema: passar é ter um pedido recusado.
        pub fn passou_da_memoria(&self) -> bool {
            self.recusou_memoria()
        }

        /// Põe o filho no Job, logo depois do spawn; os processos que ele criar depois entram junto.
        // `unsafe`: o Job Object só existe pela API do Windows, sem equivalente na `std`.
        #[allow(unsafe_code)]
        pub fn associar(&mut self, filho: &Child) -> io::Result<()> {
            // SAFETY: o handle do Job vale enquanto `self` vive, e o do processo enquanto `filho` vive
            // (o `Child` só o fecha no próprio `Drop`).
            let ok = unsafe { AssignProcessToJobObject(self.job, filho.as_raw_handle()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// Mata todos os processos do Job. Encerrar um Job já vazio não é erro.
        // `unsafe`: o Job Object só existe pela API do Windows, sem equivalente na `std`.
        #[allow(unsafe_code)]
        pub fn encerrar(&self) {
            // SAFETY: o handle do Job vale enquanto `self` vive.
            unsafe {
                TerminateJobObject(self.job, 1);
            }
        }
    }

    impl Drop for Arvore {
        // `unsafe`: o Job Object só existe pela API do Windows, sem equivalente na `std`.
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: `job` e `avisos` são handles válidos, deste dono só, e não são usados depois daqui.
            unsafe {
                CloseHandle(self.job);
                if !self.avisos.is_null() {
                    CloseHandle(self.avisos);
                }
            }
        }
    }
}

/// A árvore de processos do filho no Unix: um grupo de processos próprio.
#[cfg(unix)]
mod arvore {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command};

    pub struct Arvore {
        grupo: Option<libc::pid_t>,
        #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
        memoria: Option<u64>,
    }

    impl Arvore {
        /// O filho abre um grupo com o próprio id; os descendentes o herdam.
        pub fn preparar(cmd: &mut Command, memoria: Option<u64>) -> io::Result<Self> {
            cmd.process_group(0);
            Ok(Arvore {
                grupo: None,
                memoria,
            })
        }

        /// `true` se os processos do grupo ocupam mais que o limite.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub fn passou_da_memoria(&self) -> bool {
            match (self.grupo, self.memoria) {
                (Some(grupo), Some(limite)) => memoria_do_grupo(grupo) > limite,
                _ => false,
            }
        }

        /// Sem `/proc`, não há como medir.
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        pub fn passou_da_memoria(&self) -> bool {
            false
        }

        /// No Unix, o sistema não recusa nada por este limite: nada a conferir depois da saída.
        pub fn recusou_memoria(&self) -> bool {
            false
        }

        pub fn associar(&mut self, filho: &Child) -> io::Result<()> {
            let id = libc::pid_t::try_from(filho.id())
                .map_err(|_| io::Error::other("id de processo fora do intervalo de pid_t"))?;
            self.grupo = Some(id);
            Ok(())
        }

        /// Manda `SIGKILL` ao grupo inteiro. `ESRCH` (grupo já vazio) é ignorado.
        // `unsafe`: a `std` não sinaliza um grupo de processos; `killpg` é chamada da libc.
        #[allow(unsafe_code)]
        pub fn encerrar(&self) {
            if let Some(grupo) = self.grupo {
                // SAFETY: `killpg` só envia um sinal; não lê nem escreve memória deste processo.
                unsafe {
                    libc::killpg(grupo, libc::SIGKILL);
                }
            }
        }
    }

    /// Os bytes que o `status` de um processo conta: `RssAnon` mais `VmSwap`. Sem a linha `RssAnon` (kernel
    /// antes do 4.5, gVisor), vale o `VmRSS`, que conta também as páginas de arquivo.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn memoria_do_status(status: &str) -> u64 {
        let campo = |nome: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(nome))
                .and_then(|v| v.split_ascii_whitespace().next())
                .and_then(|v| v.parse::<u64>().ok())
        };
        let residente = campo("RssAnon:").or_else(|| campo("VmRSS:")).unwrap_or(0);
        (residente + campo("VmSwap:").unwrap_or(0)) << 10
    }

    /// A soma de [`memoria_do_status`] dos processos do grupo. O que não se lê (um processo que acabou de
    /// sair) conta zero.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn memoria_do_grupo(grupo: libc::pid_t) -> u64 {
        let Ok(processos) = std::fs::read_dir("/proc") else {
            return 0;
        };
        let mut total = 0;
        for p in processos.flatten() {
            let pasta = p.path();
            if !p
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
            {
                continue;
            }
            // `stat`: id (nome) estado pai grupo. O nome pode ter espaço e parêntese.
            let do_grupo = std::fs::read(pasta.join("stat")).is_ok_and(|s| {
                s.rsplit(|&b| b == b')')
                    .next()
                    .and_then(|resto| {
                        std::str::from_utf8(resto)
                            .ok()?
                            .split_ascii_whitespace()
                            .nth(2)
                    })
                    .is_some_and(|g| g.parse() == Ok(grupo))
            });
            if !do_grupo {
                continue;
            }
            let Ok(estado) = std::fs::read(pasta.join("status")) else {
                continue;
            };
            total += memoria_do_status(&String::from_utf8_lossy(&estado));
        }
        total
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod testes {
    use super::arvore::memoria_do_status;

    #[test]
    fn a_memoria_sai_do_status_com_ou_sem_rssanon() {
        let novo =
            "Name:\tx\nVmRSS:\t  900 kB\nRssAnon:\t  100 kB\nRssFile:\t 800 kB\nVmSwap:\t 20 kB\n";
        assert_eq!(memoria_do_status(novo), 120 << 10);
        // Kernel antes do 4.5 e gVisor: sem `RssAnon`, vale o `VmRSS`.
        let antigo = "Name:\tx\nVmRSS:\t  900 kB\nVmSwap:\t 20 kB\n";
        assert_eq!(memoria_do_status(antigo), 920 << 10);
        assert_eq!(memoria_do_status("Name:\tx\nState:\tZ (zombie)\n"), 0);
    }
}
