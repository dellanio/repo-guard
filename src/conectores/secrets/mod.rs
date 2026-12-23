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
//! - o relatório sai de um modelo nosso ([`MODELO_DO_RELATORIO`]), só com a regra, o arquivo, a linha e
//!   a coluna: o valor, o trecho e a linha nunca são escritos, e nunca entram numa estrutura do
//!   repo-guard. O stderr do Gitleaks não sai, nem na depuração. A evidência é
//!   `[REDACTED:gitleaks:<regra>]`;
//! - a memória dele cresce com os achados de uma chamada: a pasta vai em lotes de até `LOTE_BYTES`.
//!
//! Códigos de saída (`--exit-code 2`): `0` = sem achados, `2` = achados; qualquer outro, sinal, timeout
//! ou relatório que não concorde com o código é falha (o núcleo transforma em `nao_verificado`).

use crate::escopo::Escopo;
use crate::ferramentas::executar::{
    LIMITE_SAIDA_BYTES, TIMEOUT_FERRAMENTA, pasta_pessoal_isolada, rodar_em,
};
use crate::ferramentas::{self, Ferramenta};
use crate::i18n::{Idioma, Msg, msg, t};
use crate::materializar::{
    LIMITE_ARQUIVO_BYTES, LIMITE_MATERIALIZACAO_BYTES, Origem, Parte, limpar_pastas_velhas,
    materializar_ate,
};
use crate::modelo::{Critica, Evidencia, Grupo, NaoVerificado, Texto};
use crate::validador::{Contexto, SaidaValidador, Validador, depuracao};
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
/// Prazo do conector, abaixo dos 120 s do executor. A materialização confere o prazo a cada arquivo,
/// blob e nota; o Gitleaks recebe só o tempo que sobra (e é morto ao fim dele); o agrupamento do
/// histórico deixa de ler arquivos quando o prazo vence. Assim, no caso comum, o conector termina antes
/// do executor e apaga as próprias pastas temporárias. Não é garantia absoluta: uma única leitura que
/// trave além do prazo ainda pode fazer o executor desistir e o processo sair com a pasta no disco;
/// por isso cada varredura começa apagando as pastas do repo-guard com mais de `IDADE_PASTA_VELHA`.
const ORCAMENTO: Duration = Duration::from_secs(110);
/// Idade a partir da qual uma pasta temporária do repo-guard é considerada abandonada.
const IDADE_PASTA_VELHA: Duration = Duration::from_secs(3600);
/// Tempo mínimo que precisa sobrar para valer a pena iniciar o Gitleaks.
const MINIMO_FERRAMENTA: Duration = Duration::from_secs(5);
/// Quantos bytes materializados vão em cada chamada do Gitleaks. Sem limite, a memória dele cresce com o
/// repositório: uns 1,7 KB por achado. No pior caso medido (um valor pego por 5 regras em cada linha
/// curta, 87 mil achados por MB), 10 MB levam uns 1,3 GB, e 12 MB, até 1,7 GB. Cada chamada custa uns
/// 0,4 s só para o Gitleaks começar, e por isso o lote não é menor. Um repositório de até um lote é uma
/// chamada só.
const LOTE_BYTES: u64 = 10_000_000;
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

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let bin = gitleaks().and_then(ferramentas::localizar);
        varrer(&ctx.escopo, bin.as_deref())
    }
}

/// Materializa o escopo, roda o Gitleaks `bin` sobre a pasta e mapeia os achados, tudo dentro de
/// `ORCAMENTO`. `None` (Gitleaks ausente) é `Err` com a instrução do `doctor --install`.
pub fn varrer(escopo: &Escopo, bin: Option<&Path>) -> Result<SaidaValidador, Msg> {
    varrer_ate(escopo, bin, Instant::now() + ORCAMENTO)
}

/// Como `varrer`, com o prazo explícito. Se o prazo vencer na materialização, a pasta parcial não é
/// varrida: é apagada e o resultado é `Err` de tempo esgotado (o núcleo transforma em
/// `nao_verificado`).
pub fn varrer_ate(
    escopo: &Escopo,
    bin: Option<&Path>,
    prazo: Instant,
) -> Result<SaidaValidador, Msg> {
    let bin = bin.ok_or_else(msg_ausente)?;
    limpar_pastas_velhas(&std::env::temp_dir(), SystemTime::now(), IDADE_PASTA_VELHA);
    let esgotado = msg::secrets_materialization_timeout;
    let mut m = materializar_ate(escopo, LIMITE_MATERIALIZACAO_BYTES, Some(prazo))?;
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

    let achados = buscar_em_lotes(bin, &m.origens, m.pasta.path(), prazo)?;
    let (criticas, nao_verificados) = mapear_ate(&achados, &m.origens, m.pasta.path(), Some(prazo));
    if criticas.len() > MAXIMO_ACHADOS {
        return Err(achados_demais());
    }
    saida.criticas = criticas;
    saida.nao_verificados.extend(nao_verificados);
    Ok(saida)
}

fn achados_demais() -> Msg {
    msg::secrets_report_too_large(LIMITE_SAIDA_BYTES >> 20)
}

/// A parte de `relativo_na_pasta` que é só daquele arquivo: a pasta numerada dele, ou a nota.
fn unidade(relativo: &str) -> &str {
    match relativo.match_indices('/').nth(1) {
        Some((i, _)) => &relativo[..i],
        None => relativo,
    }
}

/// Divide as origens, na ordem delas, em trechos de até `LOTE_BYTES` (um arquivo maior vai sozinho).
fn lotes<'a>(origens: &'a [Origem], pasta: &Path) -> Result<Vec<Vec<&'a str>>, Msg> {
    let mut lotes = vec![Vec::new()];
    let mut bytes = 0;
    for o in origens {
        let tamanho = std::fs::metadata(pasta.join(&o.relativo_na_pasta))
            .map_err(msg::secrets_temp_folder_failed)?
            .len();
        if bytes > 0 && bytes + tamanho > LOTE_BYTES {
            lotes.push(Vec::new());
            bytes = 0;
        }
        bytes += tamanho;
        if let Some(lote) = lotes.last_mut() {
            lote.push(unidade(&o.relativo_na_pasta));
        }
    }
    Ok(lotes)
}

/// Muda cada unidade de `de` para `para`, no mesmo caminho relativo.
fn mover(unidades: &[&str], de: &Path, para: &Path) -> Result<(), Msg> {
    for u in unidades {
        let destino = para.join(u);
        if let Some(pai) = destino.parent() {
            std::fs::create_dir_all(pai).map_err(msg::secrets_temp_folder_failed)?;
        }
        std::fs::rename(de.join(u), destino).map_err(msg::secrets_temp_folder_failed)?;
    }
    Ok(())
}

/// Roda o Gitleaks sobre a pasta materializada, um lote por vez, e junta os achados. Um lote que falha é a
/// falha da busca inteira. Quando os achados já lidos bastam para a recusa por `MAXIMO_ACHADOS`, os lotes
/// que faltam não são lidos: os lotes seguem a ordem das origens, e o que vem depois só acrescenta
/// críticas ao que [`mapear_ate`] já deu.
///
/// Cada lote é movido para uma subpasta, que só tem `arvore/`, `historico/` e `notes/`, e volta depois: o
/// Gitleaks vê os mesmos caminhos relativos, e nenhuma configuração do alvo na raiz.
fn buscar_em_lotes(
    bin: &Path,
    origens: &[Origem],
    pasta: &Path,
    prazo: Instant,
) -> Result<Vec<AchadoGitleaks>, Msg> {
    let lotes = lotes(origens, pasta)?;
    let do_lote = pasta.join("lote");
    let mut achados = Vec::new();
    let mut bytes_do_relatorio = 0;
    // Quantos achados lidos pedem o próximo exame: cresce aos poucos, para o exame não custar caro.
    let mut examinar = MAXIMO_ACHADOS + 1;
    for (i, unidades) in lotes.iter().enumerate() {
        let (lidos, bytes) = if lotes.len() == 1 {
            rodar_gitleaks(bin, pasta, prazo, TIMEOUT_FERRAMENTA)?
        } else {
            mover(unidades, pasta, &do_lote)?;
            let lidos = rodar_gitleaks(bin, &do_lote, prazo, TIMEOUT_FERRAMENTA);
            mover(unidades, &do_lote, pasta)?;
            lidos?
        };
        achados.extend(lidos);
        bytes_do_relatorio += bytes;
        if bytes_do_relatorio > LIMITE_RELATORIO_BYTES {
            return Err(msg::secrets_report_too_large(LIMITE_RELATORIO_BYTES >> 20));
        }
        if i + 1 < lotes.len() && achados.len() >= examinar {
            let (criticas, _) = mapear_ate(&achados, origens, pasta, Some(prazo));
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
    r#""StartLine":{{ $f.StartLine }},"StartColumn":{{ $f.StartColumn }}}{{ end }}]"#,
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
    let s =
        rodar_em(bin, &args, pasta, resta.min(teto), &ambiente).map_err(msg::secrets_run_failed)?;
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

/// SHA-256 das linhas `linhas` (1-based) do arquivo materializado `relativo`, só para a chave de
/// agrupamento: o arquivo é lido uma vez e os bytes de cada linha pedida são resumidos e descartados
/// aqui, nunca guardados nem mostrados. Linha inexistente (ou arquivo ilegível) fica fora do mapa.
fn hashes_das_linhas(
    pasta: &Path,
    relativo: &str,
    linhas: &BTreeSet<u32>,
) -> HashMap<u32, [u8; 32]> {
    let mut hashes = HashMap::new();
    let caminho = relativo
        .split('/')
        .fold(pasta.to_path_buf(), |p, c| p.join(c));
    let mut bytes = Vec::new();
    let lido = std::fs::File::open(caminho)
        .and_then(|f| f.take(LIMITE_ARQUIVO_BYTES + 1).read_to_end(&mut bytes));
    if lido.is_err() {
        return hashes;
    }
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
    let tabela: HashMap<&str, (usize, &Origem)> = origens
        .iter()
        .enumerate()
        .map(|(i, o)| (o.relativo_na_pasta.as_str(), (i, o)))
        .collect();
    // (origem, linha no arquivo da pasta, coluna no original, regra, origem, linha no original)
    let mut mapeados: Vec<(usize, u32, u64, String, &Origem, u32)> = Vec::new();
    let mut sem_origem: Vec<(String, u64)> = Vec::new();
    for a in achados {
        let regra = regra_segura(&a.rule_id);
        match achar_origem(&a.file, &tabela) {
            Some((i, o)) => {
                let na_pasta = a.start_line.unwrap_or(0);
                let (linha, coluna) = o
                    .parte
                    .map_or((na_pasta, 0), |parte| no_original(a, &parte));
                mapeados.push((i, na_pasta, coluna, regra, o, linha));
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
    for &(i, na_pasta, _, _, o, linha) in &mapeados {
        let (j, n, _) = linha_comparada(&inteiras, (i, na_pasta, o, linha));
        if o.local.grupo == Grupo::Historico && n > 0 {
            pedidas.entry(j).or_default().insert(n);
        }
    }
    let mut cache: HashMap<usize, HashMap<u32, [u8; 32]>> = HashMap::new();

    let mut vistos_historico: HashSet<(String, String, u32, [u8; 32])> = HashSet::new();
    // Sobreposição das partes: quantos de cada (conteúdo, regra, linha, coluna) já saíram e quantos cada
    // parte trouxe.
    let mut saidos: HashMap<(u64, String, u32, u64), u32> = HashMap::new();
    let mut na_parte: HashMap<(usize, String, u32, u64), u32> = HashMap::new();
    // Quantos de cada (conteúdo, regra, linha) as partes deram e a cópia inteira trouxe.
    let mut das_partes: HashMap<(u64, String, u32), u32> = HashMap::new();
    let mut na_inteira: HashMap<(u64, String, u32), u32> = HashMap::new();
    let mut criticas = Vec::new();
    for (i, na_pasta, coluna, regra, o, linha) in mapeados {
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
        if let Some(hash) = hash {
            let arquivo = o.local.arquivo.clone().unwrap_or_default();
            if !vistos_historico.insert((arquivo, regra.clone(), linha, hash)) {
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
        });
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
