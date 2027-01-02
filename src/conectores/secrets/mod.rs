//! Conector `secrets` (§4.4): segredos nos três grupos do escopo, no histórico e nas Git Notes, com o
//! Gitleaks do manifesto.
//!
//! Isolamento (§4.14 e restrições do Plano 2a):
//! - o Gitleaks só vê a pasta materializada (`materializar`), nunca a raiz do repositório nem um `.git`;
//!   a raiz dessa pasta nunca tem `.gitleaks.toml` nem `.gitleaksignore`;
//! - roda com ambiente limpo (`ferramentas::executar::rodar_em`), então `GITLEAKS_CONFIG` e
//!   `GITLEAKS_CONFIG_TOML` não chegam a ele, com a pasta pessoal isolada (`pasta_pessoal_isolada`, como
//!   toda execução de scanner) e com a pasta atual na própria pasta materializada, varrida como `.`: o
//!   Gitleaks casa os caminhos que ignora contra o caminho que recebe, e a pasta temporária pode estar
//!   sob um `node_modules/` ou `vendor/`. A raiz dela só tem `arvore/`, `historico/` e `notes/`: nem o
//!   `./.gitleaksignore` que ele carrega da pasta atual nem uma DLL que o Windows ali procure podem vir
//!   do repositório avaliado. O executável é chamado pelo caminho absoluto;
//! - recebe um arquivo de ignore vazio e `--ignore-gitleaks-allow` (os comentários de supressão inline
//!   do Gitleaks não valem);
//! - o relatório sai de um modelo nosso ([`MODELO_DO_RELATORIO`]), só com a regra, o arquivo, as linhas
//!   e as colunas: o valor, o trecho e a linha nunca são escritos, e nunca entram numa estrutura do
//!   repo-guard. O stderr do Gitleaks não sai, nem na depuração. A evidência é
//!   `[REDACTED:gitleaks:<regra>]`;
//! - a memória dele cresce com os achados de uma chamada, e o que a limita é o limite do processo,
//!   `MEMORIA_GITLEAKS`: passou, ele é morto e a busca falha. A pasta é materializada em lotes de até
//!   `LOTE_BYTES`, e cada lote é uma chamada, com a pasta atual na pasta do lote: assim o conteúdo comum
//!   fica bem longe do limite.
//!
//! Códigos de saída (`--exit-code 2`): `0` = sem achados, `2` = achados; qualquer outro, sinal, timeout
//! ou relatório que não concorde com o código é falha (o núcleo transforma em `nao_verificado`).

mod referencia;

use crate::escopo::{ErroMetadados, Escopo};
use crate::ferramentas::checagem::pronta;
use crate::ferramentas::executar::{
    ErroProcesso, LIMITE_SAIDA_BYTES, TIMEOUT_FERRAMENTA, pasta_pessoal_isolada,
    rodar_em_com_memoria,
};
use crate::ferramentas::{self, Ferramenta};
use crate::i18n::{Idioma, Msg, msg, t};
use crate::materializar::{
    LIMITE_ARQUIVO_BYTES, LIMITE_MATERIALIZACAO_BYTES, Origem, Parte, limpar_pastas_velhas,
    materializar_em_lotes,
};
use crate::modelo::{
    Ajuste, Confianca, Critica, Evidencia, Grupo, MotivoAjuste, NaoVerificado, Nivel, Texto,
};
use crate::validador::{Contexto, SaidaValidador, Validador, depuracao, pedir_mais_tempo};
use crate::validador::{lacunas_de_historico, requisitos_com};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

const ID: &str = "secrets";
const FERRAMENTA: &str = "gitleaks";
const REGRA_CODIGO: &str = "secrets.secret-in-code";
const REGRA_HISTORICO: &str = "secrets.secret-in-history";

/// Código de saída pedido ao Gitleaks quando há achados (o padrão, `1`, também é o de erro).
const CODIGO_ACHADOS: i32 = 2;
/// Prazo do conector, abaixo dos 120 s do executor; com mais de um lote, os dois crescem juntos
/// (`folga_dos_lotes`). A materialização confere o prazo a cada arquivo,
/// blob e nota; o Gitleaks recebe só o tempo que sobra (e é morto ao fim dele); o agrupamento do
/// histórico deixa de ler arquivos quando o prazo vence. Assim, no caso comum, o conector termina antes
/// do executor e apaga as próprias pastas temporárias. Não é garantia absoluta: uma única leitura que
/// trave além do prazo ainda pode fazer o executor desistir e o processo sair com a pasta no disco;
/// por isso cada varredura começa apagando as pastas do repo-guard com mais de `IDADE_PASTA_VELHA`.
const ORCAMENTO: Duration = Duration::from_secs(110);
/// Tempo a mais por lote além do primeiro: cada chamada do Gitleaks gasta uns 0,4 s só para começar (o
/// dobro fica para máquina lenta). Somado ao `ORCAMENTO` e pedido também ao executor.
const FOLGA_POR_LOTE: Duration = Duration::from_secs(1);
/// Teto do que os lotes somam. Com o `MINIMO_FERRAMENTA` que cada chamada exige para começar, o conector
/// fica em no máximo 295 s (`ORCAMENTO` + 185 s), e o executor o espera por no máximo 305 s (120 s + 185 s).
const FOLGA_MAXIMA: Duration = Duration::from_secs(180);
/// Idade a partir da qual uma pasta temporária do repo-guard é considerada abandonada.
const IDADE_PASTA_VELHA: Duration = Duration::from_secs(3600);
/// Tempo mínimo que precisa sobrar para valer a pena iniciar o Gitleaks.
const MINIMO_FERRAMENTA: Duration = Duration::from_secs(5);
/// Quantos bytes materializados vão em cada chamada do Gitleaks. Não limita a memória dele (quem limita é
/// `MEMORIA_GITLEAKS`: conteúdo codificado em camadas multiplica os achados), mas deixa o conteúdo comum e
/// o denso bem longe dela: no pior denso sem codificação (um valor pego por 5 regras em cada linha curta),
/// 10 MB levam uns 1,3 GB. Cada chamada custa uns 0,4 s só para o Gitleaks começar, e por isso o lote não é
/// menor. Um repositório de até um lote é uma chamada só.
const LOTE_BYTES: u64 = 10_000_000;
/// Memória que o Gitleaks pode ocupar numa chamada, no `secrets` e no `github content`.
pub(crate) const MEMORIA_GITLEAKS: u64 = 3 << 30;
/// Tamanho máximo de um `RuleID` na evidência.
const MAX_REGRA: usize = 80;

pub struct Segredos;

pub(crate) fn gitleaks() -> Option<&'static Ferramenta> {
    ferramentas::buscar(FERRAMENTA)
}

pub(crate) fn msg_ausente() -> Msg {
    msg::secrets_gitleaks_missing(gitleaks().map_or("", |g| g.versao))
}

impl Validador for Segredos {
    fn id(&self) -> &'static str {
        ID
    }

    fn ferramenta(&self) -> &'static str {
        FERRAMENTA
    }

    fn versao(&self) -> Option<String> {
        gitleaks().map(|g| g.versao.to_string())
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn conferir_requisitos(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        pronta(gitleaks(), msg_ausente)?;
        Ok(requisitos_com(lacunas_de_historico(ID, &ctx.escopo, true)))
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let bin = gitleaks().and_then(ferramentas::localizar);
        varrer(&ctx.escopo, bin.as_deref())
    }
}

/// Materializa o escopo, roda o Gitleaks `bin` sobre a pasta e mapeia os achados, tudo dentro de
/// `ORCAMENTO`. `None` (Gitleaks ausente) é `Err` com a instrução do `doctor --install`.
pub fn varrer(escopo: &Escopo, bin: Option<&Path>) -> Result<SaidaValidador, Msg> {
    let prazo = Instant::now() + ORCAMENTO;
    varrer_com(escopo, bin, prazo, true, MEMORIA_GITLEAKS)
}

/// Como `varrer`, com outro limite de memória do Gitleaks (os testes usam um pequeno).
#[doc(hidden)]
pub fn varrer_com_memoria(
    escopo: &Escopo,
    bin: Option<&Path>,
    memoria: u64,
) -> Result<SaidaValidador, Msg> {
    let prazo = Instant::now() + ORCAMENTO;
    varrer_com(escopo, bin, prazo, true, memoria)
}

/// Como `varrer`, com o prazo explícito. Se o prazo vencer na materialização, a pasta parcial não é
/// varrida: é apagada e o resultado é `Err` de tempo esgotado (o núcleo transforma em
/// `nao_verificado`). Este prazo não é estendido pelos lotes.
pub fn varrer_ate(
    escopo: &Escopo,
    bin: Option<&Path>,
    prazo: Instant,
) -> Result<SaidaValidador, Msg> {
    varrer_com(escopo, bin, prazo, false, MEMORIA_GITLEAKS)
}

/// Quanto os lotes de uma materialização somam ao prazo: com mais de um, também o mínimo que a última
/// chamada precisa ter para começar.
fn folga_dos_lotes(lotes: usize) -> Duration {
    let a_mais = u32::try_from(lotes.saturating_sub(1)).unwrap_or(u32::MAX);
    if a_mais == 0 {
        return Duration::ZERO;
    }
    FOLGA_POR_LOTE.saturating_mul(a_mais).min(FOLGA_MAXIMA) + MINIMO_FERRAMENTA
}

fn varrer_com(
    escopo: &Escopo,
    bin: Option<&Path>,
    mut prazo: Instant,
    estender: bool,
    memoria: u64,
) -> Result<SaidaValidador, Msg> {
    let bin = bin.ok_or_else(msg_ausente)?;
    limpar_pastas_velhas(&std::env::temp_dir(), SystemTime::now(), IDADE_PASTA_VELHA);
    let esgotado = msg::secrets_materialization_timeout;
    let mut m =
        materializar_em_lotes(escopo, LIMITE_MATERIALIZACAO_BYTES, Some(prazo), LOTE_BYTES)?;
    if m.esgotado {
        return Err(esgotado());
    }
    for nv in &mut m.nao_verificados {
        nv.validador = ID.to_string();
    }
    let mut saida = SaidaValidador {
        cobertura: m.cobertura,
        nao_verificados: m.nao_verificados,
        ..Default::default()
    };
    if m.origens.is_empty() {
        // Nada a varrer: o núcleo transforma zero itens em `nao_verificado`.
        return Ok(saida);
    }

    let lotes = lotes(&m.origens);
    if estender {
        let folga = folga_dos_lotes(lotes.len());
        prazo += folga;
        pedir_mais_tempo(folga);
    }
    let achados = buscar_em_lotes(bin, &lotes, &m.origens, m.pasta.path(), prazo, memoria)?;
    let pasta = m.pasta.path();
    let (mut criticas, nao_verificados) =
        mapear_com(&achados, &m.origens, pasta, Some(prazo), MAXIMO_ACHADOS);
    if criticas.len() > MAXIMO_ACHADOS {
        return Err(achados_demais());
    }
    marcar_historico(escopo, &mut criticas);
    saida.criticas = criticas;
    saida.nao_verificados.extend(nao_verificados);
    Ok(saida)
}

/// Diz, no achado que só está no histórico, se o caminho ainda existe na árvore. Não muda nível nem
/// bloqueio, e na dúvida (não deu para conferir) não diz nada.
fn marcar_historico(escopo: &Escopo, criticas: &mut [Critica]) {
    let mut vistos: HashMap<String, Option<MotivoAjuste>> = HashMap::new();
    for c in criticas {
        if c.local.grupo != Grupo::Historico || c.ajuste.motivo.is_some() {
            continue;
        }
        let Some(arquivo) = c.local.arquivo.as_ref() else {
            continue;
        };
        c.ajuste.motivo =
            *vistos
                .entry(arquivo.clone())
                .or_insert_with(|| match escopo.metadados(arquivo) {
                    Ok(_) => Some(MotivoAjuste::HistoricoArquivoPresente),
                    Err(ErroMetadados::Ausente) => Some(MotivoAjuste::HistoricoArquivoRemovido),
                    Err(_) => None,
                });
    }
}

fn achados_demais() -> Msg {
    msg::secrets_report_too_large(LIMITE_SAIDA_BYTES >> 20)
}

/// Os lotes das origens, na ordem em que foram gravados.
fn lotes(origens: &[Origem]) -> Vec<&str> {
    let mut lotes: Vec<&str> = origens
        .iter()
        .filter_map(|o| o.relativo_na_pasta.split_once('/').map(|(lote, _)| lote))
        .collect();
    lotes.dedup();
    lotes
}

/// O caminho como o Gitleaks o vê, sem a pasta do lote na frente. O número do arquivo é único na
/// materialização inteira: dois lotes não se confundem.
fn sem_lote(relativo: &str) -> &str {
    match relativo.split_once('/') {
        Some((lote, resto)) if lote.bytes().all(|b| b.is_ascii_digit()) => resto,
        _ => relativo,
    }
}

/// Roda o Gitleaks sobre cada lote da pasta materializada e junta os achados. Um lote que falha é a falha
/// da busca inteira. Quando os achados já lidos bastam para a recusa por `MAXIMO_ACHADOS`, os lotes que
/// faltam não são lidos: os lotes seguem a ordem das origens, e o que vem depois só acrescenta críticas ao
/// que [`mapear_ate`] já deu.
fn buscar_em_lotes(
    bin: &Path,
    lotes: &[&str],
    origens: &[Origem],
    pasta: &Path,
    prazo: Instant,
    memoria: u64,
) -> Result<Vec<AchadoGitleaks>, Msg> {
    let mut achados = Vec::new();
    let mut bytes_do_relatorio = 0;
    // Quantos achados lidos pedem o próximo exame: cresce aos poucos, para o exame não custar caro.
    let mut examinar = MAXIMO_ACHADOS + 1;
    for (i, lote) in lotes.iter().enumerate() {
        let (lidos, bytes) =
            rodar_gitleaks(bin, &pasta.join(lote), prazo, TIMEOUT_FERRAMENTA, memoria)?;
        achados.extend(lidos);
        bytes_do_relatorio += bytes;
        if bytes_do_relatorio > LIMITE_RELATORIO_BYTES {
            return Err(msg::secrets_report_too_large(LIMITE_RELATORIO_BYTES >> 20));
        }
        if i + 1 < lotes.len() && achados.len() >= examinar {
            let (criticas, _) = mapear_com(&achados, origens, pasta, Some(prazo), MAXIMO_ACHADOS);
            if criticas.len() > MAXIMO_ACHADOS {
                return Err(achados_demais());
            }
            examinar = achados.len() + achados.len() / 4;
        }
    }
    Ok(achados)
}

/// O relatório pedido ao Gitleaks: os campos de [`AchadoGitleaks`], e mais nenhum. Com o relatório JSON
/// dele seria preciso `--redact`, que guarda uma cópia da linha inteira para cada achado (linha × achados:
/// gigabytes com uma linha longa cheia deles).
const MODELO_DO_RELATORIO: &str = concat!(
    r#"[{{ range $i, $f := . }}{{ if $i }},{{ end }}{"RuleID":{{ toJson $f.RuleID }},"File":{{ toJson $f.File }},"#,
    r#""StartLine":{{ $f.StartLine }},"StartColumn":{{ $f.StartColumn }},"#,
    r#""EndLine":{{ $f.EndLine }},"EndColumn":{{ $f.EndColumn }}}{{ end }}]"#,
);

/// Roda o Gitleaks `bin` sobre `pasta`, isolado como descrito acima, até `prazo` e por no máximo `teto`, e
/// devolve os achados do relatório e o tamanho dele. `pasta` é a pasta atual dele, varrida como `.`: a raiz
/// dela não pode ter configuração do Gitleaks. O maior arquivo que ele lê é o texto de 5 MB com a primeira
/// linha neutra, e por isso o teto de 6 MB.
pub(crate) fn rodar_gitleaks(
    bin: &Path,
    pasta: &Path,
    prazo: Instant,
    teto: Duration,
    memoria: u64,
) -> Result<(Vec<AchadoGitleaks>, usize), Msg> {
    // Pasta auxiliar irmã da materializada: pasta pessoal isolada, relatório e ignore vazio.
    let aux = tempfile::Builder::new()
        .prefix(".repoguard-gitleaks-")
        .tempdir()
        .map_err(msg::secrets_temp_folder_create_failed)?;
    // Caminhos absolutos: a pasta atual do Gitleaks é outra.
    let aux_absoluta = std::path::absolute(aux.path()).map_err(msg::secrets_temp_folder_failed)?;
    let relatorio = aux_absoluta.join("relatorio.json");
    let ignore = aux_absoluta.join("vazio.gitleaksignore");
    std::fs::write(&ignore, b"").map_err(msg::secrets_temp_folder_failed)?;
    let modelo = aux_absoluta.join("relatorio.tmpl");
    std::fs::write(&modelo, MODELO_DO_RELATORIO).map_err(msg::secrets_temp_folder_failed)?;
    let ambiente = pasta_pessoal_isolada(aux.path()).map_err(msg::secrets_temp_folder_failed)?;

    let args: Vec<OsString> = vec![
        "dir".into(),
        ".".into(),
        "--report-format".into(),
        "template".into(),
        "--report-path".into(),
        relatorio.clone().into(),
        "--no-banner".into(),
        "--exit-code".into(),
        CODIGO_ACHADOS.to_string().into(),
        "--gitleaks-ignore-path".into(),
        ignore.into(),
        "--ignore-gitleaks-allow".into(),
        "--max-target-megabytes".into(),
        "6".into(),
        "--report-template".into(),
        modelo.into(),
    ];
    let resta = prazo.saturating_duration_since(Instant::now());
    if resta < MINIMO_FERRAMENTA {
        return Err(msg::secrets_materialization_timeout());
    }
    let s = rodar_em_com_memoria(bin, &args, pasta, resta.min(teto), &ambiente, memoria).map_err(
        |e| match e {
            ErroProcesso::MemoriaAcimaDoLimite { limite } => {
                msg::secrets_memory_over_limit(limite >> 20)
            }
            e => msg::secrets_run_failed(e),
        },
    )?;
    let bytes = ler_relatorio(&relatorio)?;
    let tamanho = bytes.as_ref().map_or(0, Vec::len);
    let achados = interpretar_relatorio(s.codigo, bytes.as_deref()).map_err(|e| {
        if depuracao() {
            // Saída de depuração: o motivo vai em inglês. O stderr pode citar o que foi lido: não sai.
            let stderr = "left out: it may quote the content".to_string();
            msg::secrets_rejected_with_stderr(t(Idioma::En, &e), stderr)
        } else {
            e
        }
    })?;
    Ok((achados, tamanho))
}

/// Limite do relatório do Gitleaks, somados os lotes: três vezes o da saída de um processo. Cada achado
/// no modelo é menor que a metade do que ele ocupava no relatório JSON (que repetia o caminho e levava uns
/// 400 bytes de campos fixos), e o JSON era aceito até seis vezes aquele limite: o que era aceito continua
/// cabendo. O menor achado do modelo tem uns 70 bytes, o que dá no máximo uns 2,9 milhões deles na memória
/// do repo-guard.
const LIMITE_RELATORIO_BYTES: usize = 3 * LIMITE_SAIDA_BYTES;

/// Máximo de críticas: as que um relatório JSON do Gitleaks do tamanho do limite da saída de um processo
/// (64 MiB) comportava, com folga (o menor achado dele tem uns 410 bytes, o que dá 163 mil). O relatório
/// hoje é o do modelo, bem menor, e o teto fica: sem ele um repositório pequeno e cheio de tokens levaria
/// o repo-guard a gigabytes para montar o resultado.
const MAXIMO_ACHADOS: usize = 170_000;

/// Lê o relatório, se existir, até `LIMITE_RELATORIO_BYTES`.
fn ler_relatorio(caminho: &Path) -> Result<Option<Vec<u8>>, Msg> {
    let arquivo = match std::fs::File::open(caminho) {
        Ok(a) => a,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(msg::secrets_report_unreadable(e)),
    };
    let mut buf = Vec::new();
    arquivo
        .take(LIMITE_RELATORIO_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(msg::secrets_report_unreadable)?;
    if buf.len() > LIMITE_RELATORIO_BYTES {
        return Err(msg::secrets_report_too_large(LIMITE_RELATORIO_BYTES >> 20));
    }
    Ok(Some(buf))
}

/// Um achado do relatório do Gitleaks (em JSON), só com o que o repo-guard usa. Não há campo para `Secret`,
/// `Match`, `Fragment` nem nenhum outro texto do achado: esses valores nunca entram aqui.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct AchadoGitleaks {
    #[serde(rename = "RuleID")]
    pub rule_id: String,
    #[serde(rename = "File")]
    pub file: String,
    #[serde(rename = "StartLine", default)]
    pub start_line: Option<u32>,
    #[serde(rename = "StartColumn", default)]
    pub start_column: Option<u32>,
    #[serde(rename = "EndLine", default)]
    pub end_line: Option<u32>,
    #[serde(rename = "EndColumn", default)]
    pub end_column: Option<u32>,
}

/// Confere o código de saída contra o relatório e devolve os achados.
///
/// - `Some(0)`: o relatório precisa ser uma lista vazia;
/// - `Some(2)`: o relatório precisa ser uma lista com pelo menos um achado;
/// - qualquer outro código, sinal (`None`), relatório ausente ou ilegível: `Err`.
pub fn interpretar_relatorio(
    codigo: Option<i32>,
    relatorio: Option<&[u8]>,
) -> Result<Vec<AchadoGitleaks>, Msg> {
    let codigo = codigo.ok_or_else(msg::secrets_no_exit_code)?;
    if codigo != 0 && codigo != CODIGO_ACHADOS {
        return Err(msg::secrets_exit_code_failure(codigo));
    }
    let bytes = relatorio.ok_or_else(msg::secrets_report_not_written)?;
    let achados: Vec<AchadoGitleaks> =
        serde_json::from_slice(bytes).map_err(|_| msg::secrets_report_json_unreadable())?;
    match (codigo, achados.is_empty()) {
        (0, true) | (CODIGO_ACHADOS, false) => Ok(achados),
        (0, false) => Err(msg::secrets_code_zero_with_findings()),
        _ => Err(msg::secrets_findings_code_empty_report(CODIGO_ACHADOS)),
    }
}

/// `RuleID` só com `[A-Za-z0-9._-]` e no máximo `MAX_REGRA` caracteres (vai para a evidência).
pub(crate) fn regra_segura(r: &str) -> String {
    let s: String = r
        .chars()
        .take(MAX_REGRA)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "_".to_string() } else { s }
}

/// O arquivo materializado `relativo`, até `LIMITE_ARQUIVO_BYTES`. Quem lê descarta os bytes.
fn ler_materializado(pasta: &Path, relativo: &str) -> Option<Vec<u8>> {
    let caminho = relativo
        .split('/')
        .fold(pasta.to_path_buf(), |p, c| p.join(c));
    let mut bytes = Vec::new();
    std::fs::File::open(caminho)
        .and_then(|f| f.take(LIMITE_ARQUIVO_BYTES + 1).read_to_end(&mut bytes))
        .ok()?;
    Some(bytes)
}

/// SHA-256 das linhas `linhas` (1-based) do arquivo materializado `relativo`, só para a chave de
/// agrupamento: o arquivo é lido uma vez e os bytes de cada linha pedida são resumidos e descartados
/// aqui, nunca guardados nem mostrados. Linha inexistente (ou arquivo ilegível) fica fora do mapa.
fn hashes_das_linhas(
    pasta: &Path,
    relativo: &str,
    linhas: &BTreeSet<u32>,
) -> HashMap<u32, [u8; 32]> {
    let mut hashes = HashMap::new();
    let Some(bytes) = ler_materializado(pasta, relativo) else {
        return hashes;
    };
    for (i, l) in bytes.split(|&b| b == b'\n').enumerate() {
        let n = i as u64 + 1;
        if n > u64::from(linhas.last().copied().unwrap_or(0)) {
            break;
        }
        let n = n as u32;
        if linhas.contains(&n) {
            hashes.insert(n, Sha256::digest(l).into());
        }
    }
    drop(bytes);
    hashes
}

/// Acha a origem de um `File` do Gitleaks: separadores normalizados para `/` e o caminho aceito
/// absoluto (inclusive `\\?\` e nomes curtos do Windows) ou relativo à pasta varrida. Basta um sufixo,
/// a partir de uma fronteira de `/`, ser exatamente um `relativo_na_pasta` da tabela: cada um tem uma
/// pasta numerada única.
fn achar_origem<'a>(
    file: &str,
    tabela: &HashMap<&str, (usize, &'a Origem)>,
) -> Option<(usize, &'a Origem)> {
    let normal = file.replace('\\', "/");
    if let Some(o) = tabela.get(normal.as_str()) {
        return Some(*o);
    }
    normal
        .match_indices('/')
        .find_map(|(i, _)| tabela.get(&normal[i + 1..]).copied())
}

/// Linha e coluna de um achado no conteúdo de onde a parte saiu. A coluna é o byte na linha original,
/// a partir de 0 (o Gitleaks 8.30.1 conta de 1 na primeira linha do arquivo e de 2 nas demais).
fn no_original(a: &AchadoGitleaks, parte: &Parte) -> (u32, u64) {
    // Sem linha (regra que olha só o caminho): nenhuma se inventa, e a repetição sai como as demais.
    let Some(linha) = a.start_line.filter(|&l| l > 0) else {
        return (0, 0);
    };
    let coluna = a
        .start_column
        .map_or(0, u64::from)
        .saturating_sub(if linha == 1 { 1 } else { 2 });
    let da_parte = linha.saturating_sub(u32::from(parte.com_cabecalho));
    let antes = if da_parte == 1 {
        parte.bytes_antes_na_linha
    } else {
        0
    };
    (parte.linhas_antes + da_parte, coluna + antes)
}

/// `(origem, linha no arquivo dela)` da linha que representa um achado entre versões.
fn linha_comparada<'a>(
    inteiras: &HashMap<u64, (usize, &'a Origem)>,
    (i, na_pasta, o, linha): (usize, u32, &'a Origem, u32),
) -> (usize, u32, &'a str) {
    match o.parte.and_then(|p| inteiras.get(&p.conteudo)) {
        Some(&(j, inteira)) if linha > 0 => (j, linha, &inteira.relativo_na_pasta),
        _ => (i, na_pasta, &o.relativo_na_pasta),
    }
}

/// Leva os achados às origens. Achado sem origem conhecida nunca some: vira `nao_verificado`, um por
/// regra. No histórico, achados com o mesmo `(arquivo, regra, linha)` **e a mesma linha, byte a byte,**
/// em várias versões viram uma crítica só, no commit mais antigo (a materialização vai dos pais para os
/// filhos). Um segredo trocado na mesma linha (girado e commitado de novo) tem outra linha e aparece.
/// Se a linha não puder ser lida em `pasta` (a pasta materializada), o achado não é agrupado. O
/// resultado sai na ordem das origens, depois por linha e regra.
///
/// Nas partes de um conteúdo grande a linha é a do original, e um achado da sobreposição sai uma vez
/// só: para o mesmo conteúdo, regra, linha e coluna, vale a maior quantidade achada numa parte. A cópia
/// inteira do conteúdo (`Parte::inteiro`) não tem coluna comparável (o Gitleaks a recomeça em cada bloco
/// dele): para a mesma regra e linha, ela só soma o que passa do que as partes já deram. No histórico, a
/// linha que se compara entre versões é a dessa cópia, quando ela existe: a linha inteira.
pub fn mapear(
    achados: &[AchadoGitleaks],
    origens: &[Origem],
    pasta: &Path,
) -> (Vec<Critica>, Vec<NaoVerificado>) {
    mapear_ate(achados, origens, pasta, None)
}

/// Como `mapear`, com prazo: cada arquivo do histórico é lido uma vez só (as linhas pedidas são
/// resumidas juntas) e, depois do prazo, nenhum arquivo é lido e os achados restantes saem sem
/// agrupar (mais críticas, nunca menos).
pub fn mapear_ate(
    achados: &[AchadoGitleaks],
    origens: &[Origem],
    pasta: &Path,
    prazo: Option<Instant>,
) -> (Vec<Critica>, Vec<NaoVerificado>) {
    mapear_com(achados, origens, pasta, prazo, usize::MAX)
}

/// Como `mapear_ate`, parando na crítica que passa de `maximo`: o bastante para quem vai recusar o
/// resultado, sem montar as demais.
fn mapear_com(
    achados: &[AchadoGitleaks],
    origens: &[Origem],
    pasta: &Path,
    prazo: Option<Instant>,
    maximo: usize,
) -> (Vec<Critica>, Vec<NaoVerificado>) {
    let tabela: HashMap<&str, (usize, &Origem)> = origens
        .iter()
        .enumerate()
        .map(|(i, o)| (sem_lote(&o.relativo_na_pasta), (i, o)))
        .collect();
    // (origem, linha no arquivo da pasta, coluna no original, regra, origem, linha no original, e as
    // colunas do trecho, só quando ele pode ser uma referência)
    type Mapeado<'a> = (usize, u32, u64, String, &'a Origem, u32, Option<(u32, u32)>);
    let mut mapeados: Vec<Mapeado> = Vec::new();
    let mut sem_origem: Vec<(String, u64)> = Vec::new();
    for a in achados {
        let regra = regra_segura(&a.rule_id);
        match achar_origem(&a.file, &tabela) {
            Some((i, o)) => {
                let na_pasta = a.start_line.unwrap_or(0);
                let (linha, coluna) = o
                    .parte
                    .map_or((na_pasta, 0), |parte| no_original(a, &parte));
                // Numa parte de um conteúdo grande a linha pode estar cortada: fica como está.
                let trecho = (a.rule_id == referencia::REGRA_GENERICA
                    && o.parte.is_none()
                    && a.end_line == a.start_line)
                    .then_some(a.start_column.zip(a.end_column))
                    .flatten();
                mapeados.push((i, na_pasta, coluna, regra, o, linha, trecho));
            }
            None => match sem_origem.iter_mut().find(|(r, _)| *r == regra) {
                Some((_, n)) => *n += 1,
                None => sem_origem.push((regra, 1)),
            },
        }
    }
    mapeados.sort_by(|a, b| (a.0, a.1, &a.3, a.2).cmp(&(b.0, b.1, &b.3, b.2)));

    // De onde sai a linha que se compara entre versões: da cópia inteira do conteúdo, se houver.
    let inteiras: HashMap<u64, (usize, &Origem)> = origens
        .iter()
        .enumerate()
        .filter_map(|(i, o)| o.parte.filter(|p| p.inteiro).map(|p| (p.conteudo, (i, o))))
        .collect();
    // Linhas pedidas por arquivo do histórico: cada arquivo é lido uma vez, na primeira vez em que
    // aparece.
    let mut pedidas: HashMap<usize, BTreeSet<u32>> = HashMap::new();
    for &(i, na_pasta, _, _, o, linha, _) in &mapeados {
        let (j, n, _) = linha_comparada(&inteiras, (i, na_pasta, o, linha));
        if o.local.grupo == Grupo::Historico && n > 0 {
            pedidas.entry(j).or_default().insert(n);
        }
    }
    let mut cache: HashMap<usize, HashMap<u32, [u8; 32]>> = HashMap::new();

    let mut vistos_historico: HashSet<(String, String, u32, [u8; 32], bool)> = HashSet::new();
    // O último arquivo relido para conferir referências: os achados de um arquivo vêm juntos.
    let mut relido: Option<(usize, Vec<u8>)> = None;
    // Sobreposição das partes: quantos de cada (conteúdo, regra, linha, coluna) já saíram e quantos cada
    // parte trouxe.
    let mut saidos: HashMap<(u64, String, u32, u64), u32> = HashMap::new();
    let mut na_parte: HashMap<(usize, String, u32, u64), u32> = HashMap::new();
    // Quantos de cada (conteúdo, regra, linha) as partes deram e a cópia inteira trouxe.
    let mut das_partes: HashMap<(u64, String, u32), u32> = HashMap::new();
    let mut na_inteira: HashMap<(u64, String, u32), u32> = HashMap::new();
    let mut criticas = Vec::new();
    for (i, na_pasta, coluna, regra, o, linha, trecho) in mapeados {
        if let Some(parte) = o.parte.filter(|p| p.inteiro) {
            // A cópia inteira vem depois das partes na tabela de origens.
            let chave = (parte.conteudo, regra.clone(), linha);
            let n = na_inteira.entry(chave.clone()).or_default();
            *n += 1;
            if *n <= das_partes.get(&chave).copied().unwrap_or(0) {
                continue;
            }
        } else if let Some(parte) = o.parte {
            let n = na_parte
                .entry((i, regra.clone(), linha, coluna))
                .or_default();
            *n += 1;
            let ja = saidos
                .entry((parte.conteudo, regra.clone(), linha, coluna))
                .or_default();
            if *n <= *ja {
                continue;
            }
            *ja = *n;
            *das_partes
                .entry((parte.conteudo, regra.clone(), linha))
                .or_default() += 1;
        }
        let grupo = o.local.grupo;
        let (j, n, relativo) = linha_comparada(&inteiras, (i, na_pasta, o, linha));
        let hash = if grupo != Grupo::Historico || n == 0 {
            None
        } else if let Some(h) = cache.get(&j) {
            h.get(&n).copied()
        } else if prazo.is_some_and(|p| Instant::now() >= p) {
            None
        } else {
            let linhas = pedidas.remove(&j).unwrap_or_default();
            let h = hashes_das_linhas(pasta, relativo, &linhas);
            let r = h.get(&n).copied();
            cache.insert(j, h);
            r
        };
        let e_referencia = trecho.is_some_and(|colunas| {
            if prazo.is_some_and(|p| Instant::now() >= p) {
                return false;
            }
            if relido.as_ref().is_none_or(|(lido, _)| *lido != i) {
                relido = ler_materializado(pasta, &o.relativo_na_pasta).map(|bytes| (i, bytes));
            }
            let arquivo = o.local.arquivo.as_deref().unwrap_or("");
            relido.as_ref().is_some_and(|(_, bytes)| {
                referencia::e_referencia(bytes, arquivo, na_pasta, colunas)
            })
        });
        if let Some(hash) = hash {
            let arquivo = o.local.arquivo.clone().unwrap_or_default();
            // A linha igual com outra continuação é outro achado: a referência não esconde o resto.
            if !vistos_historico.insert((arquivo, regra.clone(), linha, hash, e_referencia)) {
                continue;
            }
        }
        let regra_rg = match grupo {
            Grupo::Historico | Grupo::Notes => REGRA_HISTORICO,
            _ => REGRA_CODIGO,
        };
        let mut local = o.local.clone();
        local.linha = (linha > 0).then_some(linha);
        criticas.push(Critica {
            regra: regra_rg.to_string(),
            nivel_origem: None,
            local,
            evidencia: Evidencia::mascarada(&format!("gitleaks:{regra}")),
            ferramenta: FERRAMENTA.to_string(),
            ajuste: if e_referencia {
                Ajuste {
                    nivel: Some(Nivel::Info),
                    confianca: Some(Confianca::Baixa),
                    motivo: Some(MotivoAjuste::ReferenciaDeAmbiente),
                    ..Ajuste::default()
                }
            } else {
                Ajuste::default()
            },
        });
        if criticas.len() > maximo {
            break;
        }
    }

    let nao_verificados = sem_origem
        .into_iter()
        .map(|(regra, n)| NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::Msg(msg::secrets_finding_without_origin()),
            motivo: msg::secrets_findings_outside_origin_table(n, regra),
            como_resolver: msg::secrets_report_and_run_by_hand(),
        })
        .collect();
    (criticas, nao_verificados)
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::modelo::Local;

    /// Com teto, as críticas param logo acima dele: o bastante para a recusa, sem montar as demais.
    #[test]
    fn as_criticas_param_logo_acima_do_teto() {
        let origem = Origem {
            relativo_na_pasta: "0001/arvore/000001/a.txt".to_string(),
            local: Local {
                grupo: Grupo::Rastreado,
                arquivo: Some("a.txt".to_string()),
                linha: None,
                commit: None,
            },
            parte: None,
        };
        let achados: Vec<_> = (1..=100)
            .map(|linha| AchadoGitleaks {
                rule_id: "r".to_string(),
                file: "arvore/000001/a.txt".to_string(),
                start_line: Some(linha),
                start_column: None,
                end_line: None,
                end_column: None,
            })
            .collect();
        let origens = [origem];
        let (criticas, _) = mapear_com(&achados, &origens, Path::new("."), None, 7);
        assert_eq!(criticas.len(), 8);
        let (todas, _) = mapear(&achados, &origens, Path::new("."));
        assert_eq!(todas.len(), 100);
    }
}
