//! Conector `segredos` (§4.4): segredos nos três grupos do escopo, no histórico e nas Git Notes, com o
//! Gitleaks do manifesto.
//!
//! Isolamento (§4.14 e restrições do Plano 2a):
//! - o Gitleaks só vê a pasta materializada (`materializar`), nunca a raiz do repositório nem um `.git`;
//!   a raiz dessa pasta nunca tem `.gitleaks.toml` nem `.gitleaksignore`;
//! - roda com ambiente limpo (`ferramentas::executar::rodar`), então `GITLEAKS_CONFIG` e
//!   `GITLEAKS_CONFIG_TOML` não chegam a ele, e com a pasta atual numa pasta temporária vazia (o Gitleaks
//!   carrega `./.gitleaksignore` da pasta atual, e no Windows a pasta atual entra na busca de DLLs);
//! - recebe um arquivo de ignore vazio e `--ignore-gitleaks-allow` (os comentários de supressão inline
//!   do Gitleaks não valem);
//! - `--redact` e uma struct de leitura sem `Secret`, `Match` nem `Fragment`: o valor nunca entra numa
//!   estrutura do repo-guard. A evidência é `[MASCARADO:gitleaks:<regra>]`.
//!
//! Códigos de saída (`--exit-code 2`): `0` = sem achados, `2` = achados; qualquer outro, sinal, timeout
//! ou relatório que não concorde com o código é falha (o núcleo transforma em `nao_verificado`).

use crate::escopo::Escopo;
use crate::ferramentas::executar::{LIMITE_SAIDA_BYTES, TIMEOUT_FERRAMENTA, rodar};
use crate::ferramentas::{self, Ferramenta};
use crate::materializar::{
    LIMITE_ARQUIVO_BYTES, LIMITE_MATERIALIZACAO_BYTES, MOTIVO_TEMPO, Origem, limpar_pastas_velhas,
    materializar_ate,
};
use crate::modelo::{Critica, Evidencia, Grupo, NaoVerificado};
use crate::validador::{Contexto, SaidaValidador, Validador, depuracao};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

const ID: &str = "segredos";
const FERRAMENTA: &str = "gitleaks";
const REGRA_CODIGO: &str = "segredos.segredo-no-codigo";
const REGRA_HISTORICO: &str = "segredos.segredo-no-historico";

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
/// Tamanho máximo de um `RuleID` na evidência.
const MAX_REGRA: usize = 80;

pub struct Segredos;

fn gitleaks() -> Option<&'static Ferramenta> {
    ferramentas::buscar(FERRAMENTA)
}

fn msg_ausente() -> String {
    let versao = gitleaks().map_or("", |g| g.versao);
    format!(
        "gitleaks {versao} não está instalado na pasta de ferramentas do repo-guard; \
         rode `repoguard doctor --install`"
    )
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

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, String> {
        let bin = gitleaks().and_then(ferramentas::localizar);
        varrer(&ctx.escopo, bin.as_deref())
    }
}

/// Materializa o escopo, roda o Gitleaks `bin` sobre a pasta e mapeia os achados, tudo dentro de
/// `ORCAMENTO`. `None` (Gitleaks ausente) é `Err` com a instrução do `doctor --install`.
pub fn varrer(escopo: &Escopo, bin: Option<&Path>) -> Result<SaidaValidador, String> {
    varrer_ate(escopo, bin, Instant::now() + ORCAMENTO)
}

/// Como `varrer`, com o prazo explícito. Se o prazo vencer na materialização, a pasta parcial não é
/// varrida: é apagada e o resultado é `Err` de tempo esgotado (o núcleo transforma em
/// `nao_verificado`).
pub fn varrer_ate(
    escopo: &Escopo,
    bin: Option<&Path>,
    prazo: Instant,
) -> Result<SaidaValidador, String> {
    let bin = bin.ok_or_else(msg_ausente)?;
    limpar_pastas_velhas(&std::env::temp_dir(), SystemTime::now(), IDADE_PASTA_VELHA);
    let esgotado = || format!("gitleaks: {MOTIVO_TEMPO} do escopo");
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

    // Pasta auxiliar irmã da materializada: pasta atual vazia, relatório e ignore vazio.
    let aux = tempfile::Builder::new()
        .prefix(".repoguard-gitleaks-")
        .tempdir()
        .map_err(|e| format!("gitleaks: não foi possível criar a pasta temporária: {e}"))?;
    let cwd = aux.path().join("cwd");
    std::fs::create_dir(&cwd).map_err(|e| format!("gitleaks: pasta temporária: {e}"))?;
    let relatorio = aux.path().join("relatorio.json");
    let ignore = aux.path().join("vazio.gitleaksignore");
    std::fs::write(&ignore, b"").map_err(|e| format!("gitleaks: pasta temporária: {e}"))?;

    let args: Vec<OsString> = vec![
        "dir".into(),
        m.pasta.path().into(),
        "--report-format".into(),
        "json".into(),
        "--report-path".into(),
        relatorio.clone().into(),
        "--redact".into(),
        "--no-banner".into(),
        "--exit-code".into(),
        CODIGO_ACHADOS.to_string().into(),
        "--gitleaks-ignore-path".into(),
        ignore.into(),
        "--ignore-gitleaks-allow".into(),
        "--max-target-megabytes".into(),
        "5".into(),
    ];
    let resta = prazo.saturating_duration_since(Instant::now());
    if resta < MINIMO_FERRAMENTA {
        return Err(esgotado());
    }
    let s = rodar(bin, &args, &cwd, resta.min(TIMEOUT_FERRAMENTA))
        .map_err(|e| format!("gitleaks: {e}"))?;
    let bytes = ler_relatorio(&relatorio)?;
    let achados = interpretar_relatorio(s.codigo, bytes.as_deref()).map_err(|e| {
        if depuracao() {
            let err = String::from_utf8_lossy(&s.stderr);
            let err: String = err.chars().take(2000).collect();
            format!("{e} (stderr: {err})")
        } else {
            e
        }
    })?;
    let (criticas, nao_verificados) = mapear_ate(&achados, &m.origens, m.pasta.path(), Some(prazo));
    saida.criticas = criticas;
    saida.nao_verificados.extend(nao_verificados);
    Ok(saida)
}

/// Lê o relatório, se existir, com o mesmo limite da saída do processo.
fn ler_relatorio(caminho: &Path) -> Result<Option<Vec<u8>>, String> {
    let arquivo = match std::fs::File::open(caminho) {
        Ok(a) => a,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("gitleaks: relatório ilegível: {e}")),
    };
    let mut buf = Vec::new();
    arquivo
        .take(LIMITE_SAIDA_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("gitleaks: relatório ilegível: {e}"))?;
    if buf.len() > LIMITE_SAIDA_BYTES {
        return Err(format!(
            "gitleaks: relatório acima de {} MiB",
            LIMITE_SAIDA_BYTES >> 20
        ));
    }
    Ok(Some(buf))
}

/// Um achado do relatório JSON do Gitleaks, só com o que o repo-guard usa. Não há campo para `Secret`,
/// `Match`, `Fragment` nem nenhum outro texto do achado: esses valores nunca entram aqui.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct AchadoGitleaks {
    #[serde(rename = "RuleID")]
    pub rule_id: String,
    #[serde(rename = "File")]
    pub file: String,
    #[serde(rename = "StartLine", default)]
    pub start_line: Option<u32>,
}

/// Confere o código de saída contra o relatório e devolve os achados.
///
/// - `Some(0)`: o relatório precisa ser uma lista vazia;
/// - `Some(2)`: o relatório precisa ser uma lista com pelo menos um achado;
/// - qualquer outro código, sinal (`None`), relatório ausente ou ilegível: `Err`.
pub fn interpretar_relatorio(
    codigo: Option<i32>,
    relatorio: Option<&[u8]>,
) -> Result<Vec<AchadoGitleaks>, String> {
    let codigo = codigo.ok_or("gitleaks: o processo terminou sem código de saída")?;
    if codigo != 0 && codigo != CODIGO_ACHADOS {
        return Err(format!("gitleaks: saiu com o código {codigo} (falha)"));
    }
    let bytes = relatorio.ok_or("gitleaks: o relatório não foi gravado")?;
    let achados: Vec<AchadoGitleaks> = serde_json::from_slice(bytes)
        .map_err(|_| "gitleaks: relatório JSON ilegível".to_string())?;
    match (codigo, achados.is_empty()) {
        (0, true) | (CODIGO_ACHADOS, false) => Ok(achados),
        (0, false) => Err("gitleaks: código 0 (sem achados) com achados no relatório".to_string()),
        _ => Err(format!(
            "gitleaks: código {CODIGO_ACHADOS} (achados) com o relatório vazio"
        )),
    }
}

/// `RuleID` só com `[A-Za-z0-9._-]` e no máximo `MAX_REGRA` caracteres (vai para a evidência).
fn regra_segura(r: &str) -> String {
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

/// Leva os achados às origens. Achado sem origem conhecida nunca some: vira `nao_verificado`, um por
/// regra. No histórico, achados com o mesmo `(arquivo, regra, linha)` **e a mesma linha, byte a byte,**
/// em várias versões viram uma crítica só, no commit mais antigo (a materialização vai dos pais para os
/// filhos). Um segredo trocado na mesma linha (girado e commitado de novo) tem outra linha e aparece.
/// Se a linha não puder ser lida em `pasta` (a pasta materializada), o achado não é agrupado. O
/// resultado sai na ordem das origens, depois por linha e regra.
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
    let mut mapeados: Vec<(usize, u32, String, &Origem)> = Vec::new();
    let mut sem_origem: Vec<(String, u64)> = Vec::new();
    for a in achados {
        let regra = regra_segura(&a.rule_id);
        match achar_origem(&a.file, &tabela) {
            Some((i, o)) => mapeados.push((i, a.start_line.unwrap_or(0), regra, o)),
            None => match sem_origem.iter_mut().find(|(r, _)| *r == regra) {
                Some((_, n)) => *n += 1,
                None => sem_origem.push((regra, 1)),
            },
        }
    }
    mapeados.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));

    // Linhas pedidas por arquivo do histórico: cada arquivo é lido uma vez, na primeira vez em que
    // aparece (os achados estão ordenados por origem).
    let mut pedidas: HashMap<usize, BTreeSet<u32>> = HashMap::new();
    for (i, linha, _, o) in &mapeados {
        if o.local.grupo == Grupo::Historico && *linha > 0 {
            pedidas.entry(*i).or_default().insert(*linha);
        }
    }
    let mut cache: HashMap<usize, HashMap<u32, [u8; 32]>> = HashMap::new();

    let mut vistos_historico: HashSet<(String, String, u32, [u8; 32])> = HashSet::new();
    let mut criticas = Vec::new();
    for (i, linha, regra, o) in mapeados {
        let grupo = o.local.grupo;
        let hash = if grupo != Grupo::Historico || linha == 0 {
            None
        } else if let Some(h) = cache.get(&i) {
            h.get(&linha).copied()
        } else if prazo.is_some_and(|p| Instant::now() >= p) {
            None
        } else {
            let linhas = pedidas.remove(&i).unwrap_or_default();
            let h = hashes_das_linhas(pasta, &o.relativo_na_pasta, &linhas);
            let r = h.get(&linha).copied();
            cache.insert(i, h);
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
            o_que: "achado do gitleaks sem origem conhecida".to_string(),
            motivo: format!(
                "{n} achado(s) da regra {regra} do gitleaks num arquivo fora da tabela de origem"
            ),
            como_resolver:
                "Reporte o problema e rode o gitleaks à mão no repositório para localizar \
                            o achado."
                    .to_string(),
        })
        .collect();
    (criticas, nao_verificados)
}
