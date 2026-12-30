//! Sabor declarativo (§4.2): um conector sem código Rust, com um bloco `run:` no `conector.yml`, roda uma
//! ferramenta do manifesto com as regras embutidas no binário e lê a saída JSON do Opengrep
//! (`opengrep-json`). O mesmo motor (`Rodada` e `rodar_motor`) serve a conectores `rust` que rodam o
//! Opengrep com regras próprias (`regras_embutidas` vale para qualquer sabor).
//!
//! Cada execução:
//! - cria uma pasta auxiliar nova (`.repoguard-run-`), com as regras (`{config}`), o arquivo de saída
//!   (`{saida}`), uma pasta atual vazia e a pasta pessoal isolada (com `GIT_CEILING_DIRECTORIES` na pasta
//!   pai da cópia e `GIT_CONFIG_NOSYSTEM=1`, como no Safe Anything);
//! - materializa só os arquivos do escopo que casam com `files`, no layout original (`{pasta}`), sem os
//!   arquivos que configuram ferramentas;
//! - troca os marcadores, roda com ambiente limpo e lê `{saida}` com o limite de `LIMITE_SAIDA_BYTES`;
//! - leva cada caminho da saída de volta à origem com `caminho_da_ferramenta`.
//!
//! A evidência de cada achado é a mensagem da regra (`extra.message`), o texto fixo que o repo-guard
//! escreveu nas regras embutidas, nunca o trecho do código (`extra.lines`): o relatório mostra arquivo,
//! linha e tipo do achado, nunca o valor (§4.9).
//!
//! Regra de cobertura: código de saída fora de `exit_codes`, saída ausente ou ilegível, erro da ferramenta
//! sem arquivo, erro nas regras embutidas (`errors[].path` dentro de `{config}`), timeout e caminho que
//! não volta a nenhuma origem deixam o validador `not_verified`. Um arquivo que a ferramenta não
//! conseguiu analisar (`errors[].path`) ou que ela pulou calada (copiado, mas fora de `paths.scanned` e
//! de `errors[]`) sai de `itens_varridos` e entra em `cobertura.fora`.

use crate::escopo::Escopo;
use crate::ferramentas::checagem::pronta;
use crate::ferramentas::executar::{
    LIMITE_SAIDA_BYTES, TIMEOUT_FERRAMENTA, ambiente_isolado_com_git, rodar_em,
};
use crate::ferramentas::{self, Ferramenta};
use crate::i18n::{Msg, msg};
use crate::materializar::{
    LIMITE_MATERIALIZACAO_BYTES, Origem, caminho_da_ferramenta, materializar_arvore,
};
use crate::modelo::{Critica, Evidencia, ItemFora, Texto};
use crate::validador::requisitos_com;
use crate::validador::{Contexto, SaidaValidador, Validador, esperado};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

pub use crate::conectores::gerado::DECLARATIVOS;

/// Um conector `declarative` ativo, como o `build.rs` o gera a partir do `conector.yml`.
#[derive(Debug)]
pub struct Declarativo {
    pub id: &'static str,
    /// O nome da única ferramenta do manifesto (`tools`).
    pub ferramenta: &'static str,
    /// `run.args`, com os marcadores ainda por trocar.
    pub args: &'static [&'static str],
    /// `run.exit_codes`.
    pub codigos: &'static [i32],
    /// `run.files`.
    pub arquivos: &'static [&'static str],
}

/// As regras embutidas de um conector (`src/conectores/<id>/rules/*.yml`), como `(arquivo, conteúdo)`.
/// Vazio quando o conector não tem `rules/`. Vale para conectores `rust` e `declarative`.
pub fn regras_embutidas(conector: &str) -> &'static [(&'static str, &'static str)] {
    crate::conectores::gerado::REGRAS_EMBUTIDAS
        .iter()
        .find(|(id, _)| *id == conector)
        .map_or(&[], |(_, r)| *r)
}

/// Os globs de `files` compilados. O build já recusou glob inválido; aqui um inválido é só ignorado.
pub fn conjunto_de_arquivos(globs: &[&str]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for g in globs {
        if let Ok(g) = Glob::new(g) {
            b.add(g);
        }
    }
    b.build().unwrap_or_else(|_| GlobSet::empty())
}

/// Uma execução do motor: quem é o validador, que ferramenta roda, com que argumentos e regras.
pub struct Rodada<'a> {
    /// Id do validador (vai para os `nao_verificados`).
    pub validador: &'a str,
    /// Nome da ferramenta (vai para cada crítica).
    pub ferramenta: &'a str,
    /// Argumentos com os marcadores `{pasta}`, `{saida}` e `{config}`.
    pub args: &'a [&'a str],
    /// Códigos de saída que significam "rodou".
    pub codigos: &'a [i32],
    /// O que a ferramenta recebe e o que conta como varrido.
    pub arquivos: &'a GlobSet,
    /// Regras gravadas na pasta de `{config}`, como `(arquivo, conteúdo)`.
    pub regras: &'a [(&'a str, &'a str)],
}

/// Prazo do conector declarativo (e da parte de código do `secure-defaults`), abaixo dos 120 s do executor
/// de validadores.
pub const ORCAMENTO: Duration = Duration::from_secs(110);
/// Tempo mínimo que precisa sobrar para valer a pena iniciar a ferramenta.
const MINIMO_FERRAMENTA: Duration = Duration::from_secs(1);
/// Tamanho máximo da evidência (a primeira linha da mensagem da regra), em caracteres.
const MAX_EVIDENCIA: usize = 300;
/// Tamanho máximo de um `check_id` ou do tipo de um erro levado ao relatório.
const MAX_ID: usize = 80;

/// Roda a ferramenta `bin` sobre a árvore de trabalho filtrada por `r.arquivos`, dentro de `prazo`, e
/// leva os achados aos arquivos originais. `itens_varridos` conta os arquivos de `paths.scanned` que
/// voltam a uma origem, menos os que a ferramenta não conseguiu analisar.
pub fn rodar_motor(
    r: &Rodada,
    bin: &Path,
    escopo: &Escopo,
    prazo: Instant,
) -> Result<SaidaValidador, Msg> {
    let aux = tempfile::Builder::new()
        .prefix(".repoguard-run-")
        .tempdir()
        .map_err(msg::engine_temp_folder_failed)?;
    let mut m = materializar_arvore(
        escopo,
        &|rel| r.arquivos.is_match(rel),
        LIMITE_MATERIALIZACAO_BYTES,
        Some(prazo),
    )?;
    if m.esgotado {
        return Err(msg::scan_materialization_timeout());
    }
    for nv in &mut m.nao_verificados {
        nv.validador = r.validador.to_string();
    }
    let mut saida = SaidaValidador {
        cobertura: m.cobertura,
        nao_verificados: m.nao_verificados,
        ..Default::default()
    };
    if m.origens.is_empty() {
        // Nada a varrer: o núcleo transforma zero itens em `nao_verificado`.
        saida.cobertura.itens_varridos = 0;
        return Ok(saida);
    }

    let pasta = m.pasta.path();
    let rel = executar_motor(r.args, r.codigos, r.regras, bin, pasta, aux.path(), prazo)?;

    let origens: HashMap<&str, &Origem> = m
        .origens
        .iter()
        .map(|o| (o.relativo_na_pasta.as_str(), o))
        .collect();
    let mut sem_origem: u64 = 0;
    let mut achar = |informado: &str| -> Option<&Origem> {
        let o =
            caminho_da_ferramenta(pasta, informado).and_then(|c| origens.get(c.as_str()).copied());
        if o.is_none() {
            sem_origem += 1;
        }
        o
    };
    // Por `relativo_na_pasta`, na ordem em que a ferramenta os citou.
    let mut nao_lidos: Vec<&Origem> = Vec::new();
    let mut vistos: HashSet<&str> = HashSet::new();
    for c in &rel.nao_lidos {
        if let Some(o) = achar(c)
            && vistos.insert(o.relativo_na_pasta.as_str())
        {
            nao_lidos.push(o);
        }
    }
    // Um arquivo não analisado nunca conta como varrido.
    let mut varridos: u64 = 0;
    for c in &rel.varridos {
        if let Some(o) = achar(c)
            && vistos.insert(o.relativo_na_pasta.as_str())
        {
            varridos += 1;
        }
    }
    let mut criticas = Vec::new();
    for a in &rel.achados {
        let Some(o) = achar(&a.caminho) else {
            continue;
        };
        let mut local = o.local.clone();
        local.linha = a.linha.filter(|l| *l > 0);
        criticas.push(Critica {
            regra: texto_seguro(&a.regra),
            nivel_origem: None,
            local,
            // A mensagem da regra, nunca o trecho do código: o relatório não leva o valor (§4.9).
            evidencia: Evidencia::texto(a.mensagem.clone().unwrap_or_default()),
            ferramenta: r.ferramenta.to_string(),
            ajuste: Default::default(),
        });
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
    // Copiado e nem varrido nem citado num erro: a ferramenta o pulou calada (a lista de ignorados
    // padrão do Opengrep, por exemplo). Nunca some: vai para `cobertura.fora`.
    for o in &m.origens {
        if !vistos.contains(o.relativo_na_pasta.as_str()) {
            saida.cobertura.fora.push(ItemFora {
                o_que: Texto::literal(o.local.arquivo.clone().unwrap_or_default()),
                motivo: msg::coverage_tool_skipped(),
            });
        }
    }
    saida.cobertura.itens_varridos = varridos;
    saida.criticas = criticas;
    Ok(saida)
}

/// Roda a ferramenta `bin` sobre `pasta` com as `regras`, usando `aux` (uma pasta nova) para as regras,
/// a saída, a pasta atual vazia e a pasta pessoal isolada, e lê a saída. Um erro nas próprias regras é
/// `Err`.
pub(crate) fn executar_motor(
    args: &[&str],
    codigos: &[i32],
    regras: &[(&str, &str)],
    bin: &Path,
    pasta: &Path,
    aux: &Path,
    prazo: Instant,
) -> Result<RelatorioMotor, Msg> {
    let config = aux.join("regras");
    let cwd = aux.join("cwd");
    let saida_arq = aux.join("saida.json");
    std::fs::create_dir(&config).map_err(msg::engine_temp_folder_failed)?;
    std::fs::create_dir(&cwd).map_err(msg::engine_temp_folder_failed)?;
    for (nome, conteudo) in regras {
        std::fs::write(config.join(nome), conteudo).map_err(msg::engine_temp_folder_failed)?;
    }
    // Pasta pessoal isolada e o teto do Git, como no Safe Anything: o Opengrep sabe consultar o `git`
    // num projeto Git, e assim nunca acha um repositório ao redor da cópia.
    let ambiente = ambiente_isolado_com_git(aux, pasta).map_err(msg::engine_temp_folder_failed)?;
    let marcadores: [(&str, &Path); 3] = [
        ("{pasta}", pasta),
        ("{saida}", &saida_arq),
        ("{config}", &config),
    ];
    let args: Vec<OsString> = args
        .iter()
        .map(|a| trocar_marcadores(a, &marcadores))
        .collect();
    let resta = prazo.saturating_duration_since(Instant::now());
    if resta < MINIMO_FERRAMENTA {
        return Err(msg::validator_timeout());
    }
    let s = rodar_em(bin, &args, &cwd, resta.min(TIMEOUT_FERRAMENTA), &ambiente)
        .map_err(msg::engine_run_failed)?;
    let bytes = ler_saida(&saida_arq)?;
    let rel = interpretar_saida(s.codigo, codigos, bytes.as_deref())?;
    // Um erro num arquivo da pasta `{config}` é das regras embutidas, não de um arquivo do repositório.
    if rel.nao_lidos.iter().any(|c| dentro_da_pasta(&config, c)) {
        return Err(msg::engine_embedded_rules_failed());
    }
    Ok(rel)
}

/// `true` se `informado` é um caminho absoluto (ou URI `file://`) dentro de `pasta`. Um caminho relativo
/// nunca conta: a ferramenta escreve relativo à pasta varrida, não à de regras.
fn dentro_da_pasta(pasta: &Path, informado: &str) -> bool {
    let b = informado.as_bytes();
    let absoluto = informado.starts_with("file://")
        || informado.starts_with('/')
        || informado.starts_with('\\')
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':');
    absoluto && caminho_da_ferramenta(pasta, informado).is_some()
}

/// Troca cada marcador de `arg` pelo caminho correspondente, sem passar o caminho por `String` (um
/// caminho que não é UTF-8 continua inteiro).
fn trocar_marcadores(arg: &str, marcadores: &[(&str, &Path)]) -> OsString {
    let mut saida = OsString::new();
    let mut resto = arg;
    loop {
        let proximo = marcadores
            .iter()
            .filter_map(|(m, p)| resto.find(m).map(|i| (i, *m, *p)))
            .min_by_key(|(i, _, _)| *i);
        match proximo {
            Some((i, m, p)) => {
                saida.push(&resto[..i]);
                saida.push(p.as_os_str());
                resto = &resto[i + m.len()..];
            }
            None => {
                saida.push(resto);
                return saida;
            }
        }
    }
}

/// Lê o arquivo de saída, se existir, com o mesmo limite da saída do processo.
fn ler_saida(caminho: &Path) -> Result<Option<Vec<u8>>, Msg> {
    let arquivo = match std::fs::File::open(caminho) {
        Ok(a) => a,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(msg::engine_output_unreadable(e)),
    };
    let mut buf = Vec::new();
    arquivo
        .take(LIMITE_SAIDA_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(msg::engine_output_unreadable)?;
    if buf.len() > LIMITE_SAIDA_BYTES {
        return Err(msg::tools_output_over_limit(LIMITE_SAIDA_BYTES >> 20));
    }
    Ok(Some(buf))
}

/// O que o motor tira da saída da ferramenta, com os caminhos como ela os escreveu.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelatorioMotor {
    pub achados: Vec<AchadoMotor>,
    /// `paths.scanned`, sem os arquivos de `nao_lidos`.
    pub varridos: Vec<String>,
    /// Arquivos que a ferramenta não conseguiu analisar (`errors[].path`), sem repetição.
    pub nao_lidos: Vec<String>,
    /// Há um `errors[]` sem `path`, de qualquer nível.
    pub erro_sem_arquivo: bool,
}

/// Um resultado da ferramenta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AchadoMotor {
    /// `check_id`: com `--no-rewrite-rule-ids`, o id da regra no catálogo.
    pub regra: String,
    pub caminho: String,
    /// `start.line` (começa em 1).
    pub linha: Option<u32>,
    /// `start.offset` e `end.offset`, em bytes do arquivo.
    pub inicio: Option<u64>,
    pub fim: Option<u64>,
    /// A primeira linha de `extra.message` (a mensagem fixa da regra embutida), sem espaços nas pontas,
    /// sem caracteres de controle e com até 300 caracteres. `None` quando vazia. O trecho do código
    /// (`extra.lines`) nunca é lido: ele pode trazer um valor sensível.
    pub mensagem: Option<String>,
}

#[derive(Deserialize)]
struct SaidaOpengrep {
    results: Vec<ResultadoOpengrep>,
    #[serde(default)]
    errors: Vec<ErroOpengrep>,
    #[serde(default)]
    paths: CaminhosOpengrep,
}

#[derive(Deserialize)]
struct ResultadoOpengrep {
    check_id: String,
    path: String,
    #[serde(default)]
    start: Option<PosicaoOpengrep>,
    #[serde(default)]
    end: Option<PosicaoOpengrep>,
    #[serde(default)]
    extra: Option<ExtraOpengrep>,
}

#[derive(Deserialize)]
struct PosicaoOpengrep {
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    offset: Option<u64>,
}

#[derive(Deserialize)]
struct ExtraOpengrep {
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct ErroOpengrep {
    #[serde(default)]
    level: Option<String>,
    #[serde(default, rename = "type")]
    tipo: Option<serde_json::Value>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Default, Deserialize)]
struct CaminhosOpengrep {
    #[serde(default)]
    scanned: Vec<String>,
}

/// Lê a saída no formato `opengrep-json` (`--json --output {saida}`) e confere o código de saída.
///
/// - sinal (`None`) ou código fora de `codigos`: `Err`;
/// - saída ausente, JSON ilegível ou sem `results`: `Err`;
/// - um `errors[]` de nível `error` sem `path`: `Err` (a ferramenta falhou fora de um arquivo);
/// - um `errors[]` com `path`: o arquivo vai para `nao_lidos` e sai de `varridos`.
pub fn interpretar_saida(
    codigo: Option<i32>,
    codigos: &[i32],
    bytes: Option<&[u8]>,
) -> Result<RelatorioMotor, Msg> {
    let codigo = codigo.ok_or_else(msg::engine_no_exit_code)?;
    if !codigos.contains(&codigo) {
        return Err(msg::engine_exit_code_unexpected(codigo));
    }
    let bytes = bytes.ok_or_else(msg::engine_output_not_written)?;
    let s: SaidaOpengrep =
        serde_json::from_slice(bytes).map_err(|_| msg::engine_output_invalid())?;
    let mut nao_lidos: Vec<String> = Vec::new();
    for e in &s.errors {
        match &e.path {
            Some(p) => {
                if !nao_lidos.contains(p) {
                    nao_lidos.push(p.clone());
                }
            }
            None if e.level.as_deref() == Some("error") => {
                let tipo = match &e.tipo {
                    Some(serde_json::Value::String(t)) => t.clone(),
                    Some(v) => v.to_string(),
                    None => String::new(),
                };
                return Err(msg::engine_tool_error(texto_seguro(&tipo)));
            }
            None => {}
        }
    }
    let normal = |c: &str| c.replace('\\', "/");
    let lidos_normais: Vec<String> = nao_lidos.iter().map(|c| normal(c)).collect();
    let varridos = s
        .paths
        .scanned
        .into_iter()
        .filter(|c| !lidos_normais.contains(&normal(c)))
        .collect();
    let achados = s
        .results
        .into_iter()
        .map(|r| AchadoMotor {
            regra: r.check_id,
            caminho: r.path,
            linha: r.start.as_ref().and_then(|p| p.line),
            inicio: r.start.and_then(|p| p.offset),
            fim: r.end.and_then(|p| p.offset),
            mensagem: r
                .extra
                .and_then(|e| e.message)
                .and_then(|m| primeira_linha(&m)),
        })
        .collect();
    Ok(RelatorioMotor {
        achados,
        varridos,
        nao_lidos,
        erro_sem_arquivo: s.errors.iter().any(|e| e.path.is_none()),
    })
}

/// A primeira linha da mensagem, sem espaços nas pontas, sem caracteres de controle e com até
/// `MAX_EVIDENCIA` caracteres. `None` quando vazia.
fn primeira_linha(mensagem: &str) -> Option<String> {
    let l: String = mensagem
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_EVIDENCIA)
        .collect();
    (!l.is_empty()).then_some(l)
}

/// Só `[A-Za-z0-9._ -]`, com até `MAX_ID` caracteres: o que vem da ferramenta e vira id ou argumento
/// de mensagem.
fn texto_seguro(s: &str) -> String {
    let t: String = s
        .chars()
        .take(MAX_ID)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if t.is_empty() { "_".to_string() } else { t }
}

/// O validador de um conector `declarative` ativo.
pub struct ValidadorDeclarativo(pub &'static Declarativo);

impl ValidadorDeclarativo {
    fn ferramenta_do_manifesto(&self) -> Option<&'static Ferramenta> {
        ferramentas::buscar(self.0.ferramenta)
    }
}

impl Validador for ValidadorDeclarativo {
    fn id(&self) -> &'static str {
        self.0.id
    }

    fn ferramenta(&self) -> &'static str {
        self.0.ferramenta
    }

    fn versao(&self) -> Option<String> {
        self.ferramenta_do_manifesto().map(|f| f.versao.to_string())
    }

    /// Aplicável quando a stack do conector foi detectada (ou é universal) e algum arquivo do escopo
    /// casa com `files`.
    fn aplica(&self, ctx: &Contexto) -> bool {
        if esperado(self.0.id)
            .and_then(|e| e.stack)
            .is_some_and(|s| !ctx.stacks.contains(&s))
        {
            return false;
        }
        let arquivos = conjunto_de_arquivos(self.0.arquivos);
        ctx.escopo
            .rastreados
            .iter()
            .chain(ctx.escopo.nao_rastreados.iter())
            .any(|c| arquivos.is_match(c))
    }

    fn motivo_nao_aplica(&self) -> Msg {
        msg::validator_no_matching_files()
    }

    fn conferir_requisitos(&self, _ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let f = self.ferramenta_do_manifesto();
        pronta(f, || {
            msg::validator_tool_missing(self.0.ferramenta, f.map_or("", |f| f.versao))
        })?;
        Ok(requisitos_com(Vec::new()))
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let f = self.ferramenta_do_manifesto();
        let bin = f.and_then(ferramentas::localizar).ok_or_else(|| {
            msg::validator_tool_missing(self.0.ferramenta, f.map_or("", |f| f.versao))
        })?;
        let arquivos = conjunto_de_arquivos(self.0.arquivos);
        let r = Rodada {
            validador: self.0.id,
            ferramenta: self.0.ferramenta,
            args: self.0.args,
            codigos: self.0.codigos,
            arquivos: &arquivos,
            regras: regras_embutidas(self.0.id),
        };
        rodar_motor(&r, &bin, &ctx.escopo, Instant::now() + ORCAMENTO)
    }
}
