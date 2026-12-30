//! Conector `patterns` (§4.4): padrões de risco em código e configuração, com o Safe Anything do manifesto.
//!
//! Isolamento (§4.14):
//! - o Safe Anything só vê a cópia da árvore de trabalho (`materializar_arvore`), no layout original, sem os
//!   arquivos que configuram ferramentas (`.gitignore`, `.safe-anything-ignore`): o repositório avaliado
//!   não esconde achado com eles;
//! - roda com ambiente limpo, pasta pessoal isolada (`pasta_pessoal_isolada`), `GIT_CEILING_DIRECTORIES`
//!   apontando para a pasta pai da cópia e `GIT_CONFIG_NOSYSTEM=1`. Ele chama o `git` do `PATH`
//!   (`git ls-files`) em toda varredura; assim o `git` nunca acha um repositório ao redor da cópia nem lê
//!   a configuração do sistema. O código do repo-guard nunca chama o `git`.
//!
//! Saída: JSON no stdout (`--fail-on never` faz o código ser 0 até com varredura incompleta). Só o
//! código 0 vale. A varredura incompleta aparece apenas nos campos do JSON (`unreadable`,
//! `lockfiles_too_large`, `lockfiles_binary`, `tracked_files_unlisted`).
//!
//! Limitação: o Safe Anything não tem flag para desligar a supressão inline no código; ela vale.
//!
//! Dono único: o achado de uma regra cujo problema tem dono **ativo** em outro conector é descartado
//! (`descartada`) só quando o dono cobre aquele arquivo (Ruling 21):
//! - `secret.*`: `secrets`, em qualquer arquivo;
//! - `code.weak-hash` e `code.weak-cipher`: `sast`, nos arquivos de `run.files` dele (lidos de
//!   `DECLARATIVOS`);
//! - `code.tls-verify-off`: `secure-defaults`, no código que a parte com o Opengrep confere;
//! - `config.weak-tls-version`: `secure-defaults`, nos arquivos que os leitores de configuração leem;
//! - `config.gha-*` da tabela: `actions`, nos workflows e actions;
//! - `mobile.android-debuggable`, `-allow-backup`, `-cleartext` e `-exported-provider`: `android-manifest`,
//!   nos `AndroidManifest.xml` e `res/xml/*.xml` fora das pastas geradas;
//! - `mobile.webview-js-bridge` e `mobile.webview-file-access`: `android-webview`, no Kotlin e no Java.
//!
//! Além disso, o descarte exige que a stack do dono tenha sido detectada (`descartada_com_stacks`): sem
//! ela o dono não roda, e o achado sairia de lugar nenhum.
//!
//! Prova de constante: ver `prova`. Ela só rebaixa achado de SQL Injection ou XSS, e só com o Opengrep.
//!
//! Fora disso (PHP com `CURLOPT_SSL_VERIFYPEER`, um `site.conf` com TLS antigo) o achado sai como
//! `patterns.<regra>`: um problema que nenhum outro conector vai relatar nunca some calado. Regra cujo
//! dono ainda é `planned` também continua saindo como `patterns.*`.

pub mod prova;

use crate::conectores::actions::workflow;
use crate::conectores::declarativo::{DECLARATIVOS, ORCAMENTO, conjunto_de_arquivos};
use crate::conectores::padrao_seguro;
use crate::conectores::{android_manifest, android_webview};
use crate::escopo::Escopo;
use crate::ferramentas::checagem::pronta;
use crate::ferramentas::executar::{TIMEOUT_FERRAMENTA, ambiente_isolado_com_git, rodar_em};
use crate::ferramentas::{self, Ferramenta};
use crate::i18n::{Msg, msg};
use crate::materializar::{
    LIMITE_MATERIALIZACAO_BYTES, Origem, agrupar_rotulos, caminho_da_ferramenta,
    materializar_arvore,
};
use crate::modelo::{Critica, Evidencia, ItemFora, NaoVerificado, Nivel, Texto};
use crate::stack::Stack;
use crate::validador::requisitos_com;
use crate::validador::{Contexto, Estado, SaidaValidador, Validador, esperado};
use globset::GlobSet;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const ID: &str = "patterns";
const FERRAMENTA: &str = "safe-anything";
/// Tempo mínimo que precisa sobrar para valer a pena iniciar a ferramenta.
const MINIMO_FERRAMENTA: Duration = Duration::from_secs(1);
/// Tamanho máximo de um id de regra e da mensagem levados ao relatório, em caracteres.
const MAX_REGRA: usize = 80;
const MAX_MENSAGEM: usize = 300;

/// Tamanho máximo de arquivo que o Safe Anything lê (`MAX_BYTES`); um byte a mais é pulado em silêncio.
const MAX_ARQUIVO_SA: u64 = 2 * 1024 * 1024;
/// Quantos bytes iniciais o Safe Anything olha para decidir que um arquivo é binário.
const BYTES_BINARIO: usize = 8192;
/// Pastas que o Safe Anything pula em qualquer nível (comparadas com maiúsculas e minúsculas).
const PASTAS_PULADAS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".next",
    ".venv",
    "venv",
    "__pycache__",
    "Pods",
    ".gradle",
];
/// Extensões que o Safe Anything pula sem abrir o arquivo (sem diferenciar maiúsculas): as de
/// `map`/`jsonl`/`log` e as de binário.
const EXTENSOES_PULADAS: &[&str] = &[
    "map", "jsonl", "log", "png", "jpg", "jpeg", "gif", "webp", "ico", "icns", "bmp", "tif",
    "tiff", "avif", "heic", "psd", "woff", "woff2", "ttf", "otf", "ttc", "zip", "jar", "gz", "tgz",
    "bz2", "xz", "zst", "7z", "rar", "mp3", "mp4", "m4a", "mov", "wav", "flac", "exe", "dll",
    "class", "wasm", "pyc",
];

pub struct Padroes;

fn safe_anything() -> Option<&'static Ferramenta> {
    ferramentas::buscar(FERRAMENTA)
}

impl Validador for Padroes {
    fn id(&self) -> &'static str {
        ID
    }

    fn ferramenta(&self) -> &'static str {
        FERRAMENTA
    }

    fn versao(&self) -> Option<String> {
        safe_anything().map(|f| f.versao.to_string())
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn conferir_requisitos(&self, _ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        pronta(safe_anything(), || {
            msg::validator_tool_missing(FERRAMENTA, safe_anything().map_or("", |f| f.versao))
        })?;
        Ok(requisitos_com(Vec::new()))
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let bin = safe_anything().and_then(ferramentas::localizar);
        varrer_ate(
            &ctx.escopo,
            bin.as_deref(),
            Instant::now() + ORCAMENTO,
            &ctx.stacks,
            &ctx.config.desligados,
        )
    }
}

/// O dono de uma regra do Safe Anything cujo problema outro conector cobre, ou `None`. A tabela vale
/// quer o dono esteja ativo ou não; `descartada` confere o estado.
pub fn dono_externo(regra_sa: &str) -> Option<&'static str> {
    if regra_sa.starts_with("secret.") {
        return Some("secrets");
    }
    match regra_sa {
        "code.weak-hash" | "code.weak-cipher" => Some("sast"),
        "code.tls-verify-off" | "config.weak-tls-version" => Some("secure-defaults"),
        "config.gha-pull-request-target"
        | "config.gha-script-injection"
        | "config.gha-unpinned-action"
        | "config.gha-write-all" => Some("actions"),
        "mobile.android-debuggable"
        | "mobile.android-allow-backup"
        | "mobile.android-cleartext"
        | "mobile.android-exported-provider" => Some("android-manifest"),
        "mobile.webview-js-bridge" | "mobile.webview-file-access" => Some("android-webview"),
        _ => None,
    }
}

/// Os arquivos que o `sast` recebe: os globs de `run.files` do `conector.yml` dele, como o build os gerou
/// em `DECLARATIVOS`. Sem o `sast` declarativo, nenhum (e nada é descartado em nome dele).
static ARQUIVOS_DO_SAST: LazyLock<GlobSet> = LazyLock::new(|| {
    DECLARATIVOS
        .iter()
        .find(|d| d.id == "sast")
        .map_or_else(GlobSet::empty, |d| conjunto_de_arquivos(d.arquivos))
});

/// `true` se o dono da regra (`dono_externo`) examina `caminho` (relativo, com `/`).
pub fn dono_cobre(regra_sa: &str, caminho: &str) -> bool {
    match dono_externo(regra_sa) {
        Some("secrets") => true,
        Some("sast") => ARQUIVOS_DO_SAST.is_match(caminho),
        Some("secure-defaults") if regra_sa == "code.tls-verify-off" => {
            padrao_seguro::codigo_conferido(caminho)
        }
        Some("secure-defaults") => padrao_seguro::configuracao_lida(caminho),
        Some("actions") => workflow::tipo(caminho).is_some(),
        Some("android-manifest") => android_manifest::arquivo_lido(caminho),
        Some("android-webview") => android_webview::codigo_lido(caminho),
        _ => false,
    }
}

/// `true` se o achado da regra em `caminho` sai pelo dono, não por aqui: o dono está **ativo** e cobre
/// o arquivo (`dono_cobre`). Senão o achado sai como `patterns.<regra>`.
pub fn descartada(regra_sa: &str, caminho: &str) -> bool {
    dono_externo(regra_sa)
        .and_then(esperado)
        .is_some_and(|e| e.estado == Estado::Ativo)
        && dono_cobre(regra_sa, caminho)
}

/// Como `descartada`, e também exige que a stack do dono (se ele tiver uma) esteja em `stacks`: sem a
/// stack o dono não roda, e o achado descartado sumiria calado.
pub fn descartada_com_stacks(regra_sa: &str, caminho: &str, stacks: &[Stack]) -> bool {
    descartada_no_contexto(regra_sa, caminho, stacks, &[])
}

/// Como `descartada_com_stacks`, e também exige que o dono não esteja desligado na configuração
/// (`disabled`): desligado, ele não roda, e o achado descartado sumiria calado.
pub fn descartada_no_contexto(
    regra_sa: &str,
    caminho: &str,
    stacks: &[Stack],
    desligados: &[String],
) -> bool {
    descartada(regra_sa, caminho)
        && dono_externo(regra_sa).is_some_and(|d| !desligados.iter().any(|x| x == d))
        && dono_externo(regra_sa)
            .and_then(esperado)
            .is_some_and(|e| e.stack.is_none_or(|s| stacks.contains(&s)))
}

/// Um achado do Safe Anything, sem o trecho do código (`snippet`) nem o resto: só o que o repo-guard usa.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AchadoSA {
    /// O id da regra do Safe Anything (`code.eval`), só com `[a-z0-9.-]`.
    pub regra: String,
    pub nivel: Nivel,
    /// Relativo à pasta varrida, como a ferramenta o escreveu.
    pub caminho: String,
    pub linha: Option<u32>,
    /// A `message` da ferramenta (evidência), primeira linha e curta.
    pub mensagem: String,
}

/// O que o repo-guard tira da saída do Safe Anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatorioSA {
    pub achados: Vec<AchadoSA>,
    /// `files_scanned`.
    pub arquivos_varridos: u64,
    /// `unreadable`: arquivos que a ferramenta não conseguiu ler.
    pub nao_lidos: Vec<String>,
    /// `tracked_files_unlisted`, `lockfiles_too_large` ou `lockfiles_binary` presentes e não vazios.
    pub incompleto: bool,
}

#[derive(Deserialize)]
struct SaidaSA {
    findings: Vec<ResultadoSA>,
    files_scanned: u64,
    #[serde(default)]
    unreadable: Option<Vec<String>>,
    #[serde(default)]
    tracked_files_unlisted: Option<Value>,
    #[serde(default)]
    lockfiles_too_large: Option<Value>,
    #[serde(default)]
    lockfiles_binary: Option<Value>,
}

#[derive(Deserialize)]
struct ResultadoSA {
    rule: String,
    severity: String,
    path: String,
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    message: Option<String>,
}

/// `true` se o campo existe e diz que há algo (lista, objeto ou texto não vazios, número diferente de
/// zero, `true`). Na dúvida sobre o formato, conta como presente: nunca esconde incompletude.
fn presente(v: &Option<Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
    }
}

/// Só `[a-z0-9.-]` (maiúsculas viram minúsculas), com até `MAX_REGRA` caracteres. Vai para o id público.
fn regra_segura(r: &str) -> String {
    r.chars()
        .take(MAX_REGRA)
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// A primeira linha da mensagem, sem caracteres de controle e com até `MAX_MENSAGEM` caracteres.
fn mensagem_segura(m: &str) -> String {
    m.lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MENSAGEM)
        .collect::<String>()
        .trim()
        .to_string()
}

fn nivel_da_severidade(s: &str) -> Option<Nivel> {
    match s {
        "critical" => Some(Nivel::Critico),
        "high" => Some(Nivel::Alto),
        "medium" => Some(Nivel::Medio),
        "low" => Some(Nivel::Baixo),
        _ => None,
    }
}

/// Confere o código de saída e lê o JSON do stdout.
///
/// - sinal (`None`) ou código diferente de 0: `Err` (com `--fail-on never` a ferramenta sai 0 até
///   incompleta; outro código é falha dela);
/// - stdout vazio, JSON ilegível ou sem `findings`/`files_scanned`: `Err`;
/// - severidade fora de `critical`, `high`, `medium` e `low`: `Err` (saída inesperada).
pub fn interpretar(codigo: Option<i32>, stdout: &[u8]) -> Result<RelatorioSA, Msg> {
    let codigo = codigo.ok_or_else(msg::patterns_no_exit_code)?;
    if codigo != 0 {
        return Err(msg::patterns_exit_code_failure(codigo));
    }
    if stdout.iter().all(u8::is_ascii_whitespace) {
        return Err(msg::patterns_output_empty());
    }
    let s: SaidaSA = serde_json::from_slice(stdout).map_err(|_| msg::patterns_output_invalid())?;
    let mut achados = Vec::with_capacity(s.findings.len());
    for r in s.findings {
        let regra = regra_segura(&r.rule);
        if regra.trim_matches(['.', '-']).is_empty() {
            return Err(msg::patterns_output_invalid());
        }
        let nivel = nivel_da_severidade(&r.severity)
            .ok_or_else(|| msg::patterns_unexpected_severity(&regra, regra_segura(&r.severity)))?;
        achados.push(AchadoSA {
            regra,
            nivel,
            caminho: r.path,
            linha: r.line,
            mensagem: mensagem_segura(r.message.as_deref().unwrap_or("")),
        });
    }
    Ok(RelatorioSA {
        achados,
        arquivos_varridos: s.files_scanned,
        nao_lidos: s.unreadable.unwrap_or_default(),
        incompleto: presente(&s.tracked_files_unlisted)
            || presente(&s.lockfiles_too_large)
            || presente(&s.lockfiles_binary),
    })
}

/// Limite de tamanho de um lockfile (`MAX_LOCK_BYTES`, Tarefa 0, Q7): acima de `MAX_ARQUIVO_SA` e até aqui
/// o Safe Anything o lê; mais que isso ele vai para `lockfiles_too_large`, que já derruba a completude.
const MAX_LOCKFILE_SA: u64 = 64 * 1024 * 1024;
/// Nomes (sem diferenciar maiúsculas) dos lockfiles que ganham o limite maior.
const LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "gemfile.lock",
    "poetry.lock",
    "pipfile.lock",
    "composer.lock",
    "go.sum",
    "packages.lock.json",
    "gradle.lockfile",
];

/// Por que o Safe Anything pula um arquivo em silêncio, e como o relatório o lista.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pulo {
    /// Pode esconder código: listado arquivo a arquivo (`*.min.js`, acima do limite de tamanho, byte zero
    /// numa extensão de texto).
    Individual,
    /// Sem código para analisar (binários, imagens, `.map`, `.jsonl`, `.log`) ou pasta de dependências:
    /// um item por grupo, com o rótulo e a contagem.
    Grupo(String),
}

/// Classifica o pulo de `rel` com `tamanho` bytes e os `inicio` bytes iniciais, ou `None` se o Safe Anything
/// o lê. Ordem: tamanho, `*.min.js`, pasta da lista, extensão da lista, byte zero.
pub fn classificar_pulo(rel: &str, tamanho: u64, inicio: &[u8]) -> Option<Pulo> {
    let partes: Vec<&str> = rel.split('/').collect();
    let (nome, pastas) = partes.split_last()?;
    let nome = nome.to_ascii_lowercase();
    let limite = if LOCKFILES.contains(&nome.as_str()) {
        MAX_LOCKFILE_SA
    } else {
        MAX_ARQUIVO_SA
    };
    if tamanho > limite || nome.ends_with(".min.js") {
        return Some(Pulo::Individual);
    }
    let pasta_pulada = pastas
        .iter()
        .position(|p| PASTAS_PULADAS.contains(p))
        .or_else(|| {
            pastas
                .windows(2)
                .position(|w| w[0] == ".claude" && w[1] == "worktrees")
                .map(|i| i + 1)
        });
    if let Some(i) = pasta_pulada {
        return Some(Pulo::Grupo(format!("{}/**", pastas[..=i].join("/"))));
    }
    if let Some((_, ext)) = nome.rsplit_once('.')
        && EXTENSOES_PULADAS.contains(&ext)
    {
        return Some(Pulo::Grupo(match pastas.first() {
            Some(topo) => format!("{topo}/*.{ext}"),
            None => format!("*.{ext}"),
        }));
    }
    tem_byte_zero(inicio).then_some(Pulo::Individual)
}

/// `true` se o Safe Anything pula o arquivo em silêncio por nome ou tamanho (Tarefa 0, Q7): pasta da
/// lista em qualquer nível (comparada com maiúsculas e minúsculas), `.claude/worktrees`, mais de
/// 2.097.152 bytes (64 MiB para lockfile), `*.min.js` e as extensões de `EXTENSOES_PULADAS` (sem
/// diferenciar maiúsculas). O byte zero nos 8 KB iniciais é outra regra: `tem_byte_zero`.
pub fn pulado_pelo_safe_anything(rel: &str, tamanho: u64) -> bool {
    classificar_pulo(rel, tamanho, &[]).is_some()
}

/// `true` se os primeiros 8.192 bytes de `inicio` têm um byte zero: o Safe Anything trata o arquivo como
/// binário e o pula. Exceção dele: UTF-16 com marca de ordem de bytes é decodificado.
pub fn tem_byte_zero(inicio: &[u8]) -> bool {
    let inicio = &inicio[..inicio.len().min(BYTES_BINARIO)];
    if inicio.starts_with(&[0xFF, 0xFE]) || inicio.starts_with(&[0xFE, 0xFF]) {
        return false;
    }
    inicio.contains(&0)
}

/// Como o Safe Anything pula o arquivo materializado `rel` (em `pasta`), ou `None`. Arquivo que não dá
/// para medir ou abrir não conta como pulado (a ferramenta mostra o que não leu em `unreadable`).
fn pulo_do_arquivo(pasta: &Path, rel: &str) -> Option<Pulo> {
    let caminho = rel.split('/').fold(pasta.to_path_buf(), |p, c| p.join(c));
    let tamanho = std::fs::metadata(&caminho).ok()?.len();
    let mut inicio = Vec::new();
    std::fs::File::open(&caminho)
        .and_then(|f| f.take(BYTES_BINARIO as u64).read_to_end(&mut inicio))
        .ok()?;
    classificar_pulo(rel, tamanho, &inicio)
}

/// O ambiente da execução, além da lista permitida: pasta pessoal isolada (`aux/home`),
/// `GIT_CEILING_DIRECTORIES` com a pasta pai da cópia (o `git` do Safe Anything nunca sobe até um
/// repositório ao redor) e `GIT_CONFIG_NOSYSTEM=1`.
pub fn ambiente_da_execucao(
    aux: &Path,
    copia: &Path,
) -> std::io::Result<Vec<(&'static str, OsString)>> {
    ambiente_isolado_com_git(aux, copia)
}

/// Roda o Safe Anything `bin` sobre `copia`, com a pasta atual `aux/cwd` (vazia) e o ambiente de
/// `ambiente_da_execucao`, e lê a saída.
pub fn executar_safe_anything(
    bin: &Path,
    copia: &Path,
    aux: &Path,
    timeout: Duration,
) -> Result<RelatorioSA, Msg> {
    let cwd = aux.join("cwd");
    std::fs::create_dir_all(&cwd).map_err(msg::engine_temp_folder_failed)?;
    let ambiente = ambiente_da_execucao(aux, copia).map_err(msg::engine_temp_folder_failed)?;
    let mut args: Vec<OsString> = [
        "--offline",
        "--include-tests",
        "--fail-on",
        "never",
        "--json",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    args.push(copia.as_os_str().to_os_string());
    let s = rodar_em(bin, &args, &cwd, timeout, &ambiente).map_err(msg::engine_run_failed)?;
    interpretar(s.codigo, &s.stdout)
}

/// Materializa a árvore de trabalho, roda o Safe Anything `bin` e mapeia os achados, dentro de `prazo`.
/// `None` (Safe Anything ausente) é `Err` com a instrução do `doctor --install`.
pub fn varrer_ate(
    escopo: &Escopo,
    bin: Option<&Path>,
    prazo: Instant,
    stacks: &[Stack],
    desligados: &[String],
) -> Result<SaidaValidador, Msg> {
    let bin = bin.ok_or_else(|| {
        msg::validator_tool_missing(FERRAMENTA, safe_anything().map_or("", |f| f.versao))
    })?;
    let aux = tempfile::Builder::new()
        .prefix(".repoguard-run-")
        .tempdir()
        .map_err(msg::engine_temp_folder_failed)?;
    let mut m = materializar_arvore(escopo, &|_| true, LIMITE_MATERIALIZACAO_BYTES, Some(prazo))?;
    if m.esgotado {
        return Err(msg::scan_materialization_timeout());
    }
    for nv in &mut m.nao_verificados {
        nv.validador = ID.to_string();
    }
    let mut base = SaidaValidador {
        cobertura: m.cobertura,
        nao_verificados: m.nao_verificados,
        ..Default::default()
    };
    if m.origens.is_empty() {
        // Nada a varrer: o núcleo transforma zero itens em `nao_verificado`.
        base.cobertura.itens_varridos = 0;
        return Ok(base);
    }
    let resta = prazo.saturating_duration_since(Instant::now());
    if resta < MINIMO_FERRAMENTA {
        return Err(msg::validator_timeout());
    }
    let rel = executar_safe_anything(
        bin,
        m.pasta.path(),
        aux.path(),
        resta.min(TIMEOUT_FERRAMENTA),
    )?;
    let mut saida = montar_com_stacks(
        rel,
        &m.origens,
        m.pasta.path(),
        base,
        Some((stacks, desligados)),
    )?;
    // Sem achado candidato, o Opengrep nem é conferido.
    if prova::ha_candidato(&saida.criticas) {
        let opengrep = prova::opengrep();
        prova::provar(
            &mut saida.criticas,
            bin,
            opengrep.as_deref(),
            m.pasta.path(),
            prazo,
        );
    }
    Ok(saida)
}

/// Junta o relatório da ferramenta à cobertura de `base` (a da materialização):
/// - cada achado de regra sem dono ativo vira `patterns.<regra>` no arquivo original, com a mensagem da
///   ferramenta como evidência e o nível dela como `nivel_origem`;
/// - `itens_varridos` é `files_scanned`; `unreadable` vira item fora (`coverage.tool_could_not_analyze`) e
///   o arquivo que a ferramenta pula calada (`pulado_pelo_safe_anything`, `tem_byte_zero`) vira item fora
///   (`coverage.tool_skipped`);
/// - campos de varredura incompleta entram como um `nao_verificado` parcial (`patterns.scan_incomplete`),
///   sem tirar os achados;
/// - caminho que não volta a uma origem é `Err` (a saída cita arquivos que ela não recebeu).
pub fn montar(
    rel: RelatorioSA,
    origens: &[Origem],
    pasta: &Path,
    base: SaidaValidador,
) -> Result<SaidaValidador, Msg> {
    montar_com_stacks(rel, origens, pasta, base, None)
}

/// `montar` com as stacks detectadas e os conectores desligados: com `Some`, o descarte também exige a
/// stack do dono e o dono ligado (`descartada_no_contexto`); com `None`, só o caminho decide
/// (`descartada`).
pub fn montar_com_stacks(
    rel: RelatorioSA,
    origens: &[Origem],
    pasta: &Path,
    base: SaidaValidador,
    contexto: Option<(&[Stack], &[String])>,
) -> Result<SaidaValidador, Msg> {
    let mut saida = base;
    let tabela: HashMap<&str, &Origem> = origens
        .iter()
        .map(|o| (o.relativo_na_pasta.as_str(), o))
        .collect();
    let mut sem_origem: u64 = 0;
    let mut achar = |informado: &str| -> Option<&Origem> {
        let o =
            caminho_da_ferramenta(pasta, informado).and_then(|c| tabela.get(c.as_str()).copied());
        if o.is_none() {
            sem_origem += 1;
        }
        o
    };

    let mut criticas = Vec::new();
    for a in &rel.achados {
        let Some(o) = achar(&a.caminho) else {
            continue;
        };
        let descarta = match contexto {
            Some((st, des)) => descartada_no_contexto(&a.regra, &o.relativo_na_pasta, st, des),
            None => descartada(&a.regra, &o.relativo_na_pasta),
        };
        if descarta {
            continue;
        }
        let mut local = o.local.clone();
        local.linha = a.linha.filter(|l| *l > 0);
        let evidencia = if a.mensagem.is_empty() {
            a.regra.clone()
        } else {
            a.mensagem.clone()
        };
        criticas.push(Critica {
            regra: format!("patterns.{}", a.regra),
            nivel_origem: Some(a.nivel),
            local,
            evidencia: Evidencia::texto(evidencia),
            ferramenta: FERRAMENTA.to_string(),
            ajuste: Default::default(),
        });
    }

    let mut nao_lidos: Vec<&Origem> = Vec::new();
    let mut vistos: HashSet<&str> = HashSet::new();
    for c in &rel.nao_lidos {
        if let Some(o) = achar(c)
            && vistos.insert(o.relativo_na_pasta.as_str())
        {
            nao_lidos.push(o);
        }
    }
    if sem_origem > 0 {
        return Err(msg::engine_path_outside_copy(sem_origem));
    }
    for o in nao_lidos {
        saida.cobertura.fora.push(ItemFora {
            o_que: Texto::literal(o.local.arquivo.clone().unwrap_or_default()),
            motivo: msg::coverage_tool_could_not_analyze(),
        });
    }
    let mut grupos: Vec<String> = Vec::new();
    for o in origens {
        if vistos.contains(o.relativo_na_pasta.as_str()) {
            continue;
        }
        match pulo_do_arquivo(pasta, &o.relativo_na_pasta) {
            Some(Pulo::Individual) => saida.cobertura.fora.push(ItemFora {
                o_que: Texto::literal(o.local.arquivo.clone().unwrap_or_default()),
                motivo: msg::coverage_tool_skipped(),
            }),
            Some(Pulo::Grupo(rotulo)) => grupos.push(rotulo),
            None => {}
        }
    }
    for (rotulo, n) in agrupar_rotulos(grupos) {
        saida.cobertura.fora.push(ItemFora {
            o_que: Texto::Msg(msg::patterns_skipped_group(n, rotulo)),
            motivo: msg::coverage_tool_skipped(),
        });
    }
    if rel.incompleto {
        saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::Msg(msg::patterns_scan_incomplete_what()),
            motivo: msg::patterns_scan_incomplete(),
            como_resolver: msg::patterns_scan_incomplete_fix(),
        });
    }
    saida.cobertura.itens_varridos = rel.arquivos_varridos;
    saida.criticas = criticas;
    Ok(saida)
}
