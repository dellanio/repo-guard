//! Prova de constante: baixa para `info` o achado de SQL Injection ou XSS do Safe Anything, que só olha o
//! texto, quando o que o fez disparar é uma constante escrita ali mesmo.
//!
//! 1. O Opengrep, com `proof.yml` e as mesmas flags e o mesmo isolamento do `sast`, marca os trechos
//!    provados (template cujas interpolações são literais ou ternário entre literais, passado a um método
//!    de banco; `innerHTML` que recebe um literal fixo).
//! 2. Numa cópia temporária, cada trecho é apagado e o Safe Anything roda de novo.
//! 3. Só o achado (arquivo, linha, regra) que sumiu, numa linha coberta por um trecho do tipo dele, é
//!    rebaixado. Casar por linha não basta: a ferramenta dá um achado só por regra e linha.
//!
//! Qualquer falha deixa os achados como estavam: nada aqui devolve erro, e a segunda rodada nunca
//! acrescenta achado.

use crate::conectores::declarativo::{DECLARATIVOS, executar_motor};
use crate::ferramentas::checagem::pronta;
use crate::ferramentas::executar::TIMEOUT_FERRAMENTA;
use crate::ferramentas::{self};
use crate::i18n::msg;
use crate::materializar::caminho_da_ferramenta;
use crate::modelo::{Confianca, Critica, MotivoAjuste, Nivel};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const REGRAS: &str = include_str!("proof.yml");
const REGRA_SQL: &str = "patterns.code.sql-injection";
const PREFIXO_XSS: &str = "patterns.code.xss-";
const EXTENSOES: &[&str] = &["js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts"];

/// O que um trecho provado é.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TipoTrecho {
    /// Um template literal com interpolações constantes.
    Sql,
    /// Uma atribuição inteira de literal fixo a `innerHTML`.
    Html,
}

/// Um trecho provado, em bytes do arquivo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trecho {
    pub inicio: usize,
    pub fim: usize,
    pub tipo: TipoTrecho,
}

/// As linhas (a partir de 1) que um trecho apagado ocupava.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coberta {
    pub de: u32,
    pub ate: u32,
    pub tipo: TipoTrecho,
}

fn quebras(b: &[u8]) -> usize {
    b.iter().filter(|c| **c == b'\n').count()
}

/// `true` se a atribuição em `conteudo[inicio..fim]` é uma instrução sozinha (ou o corpo de uma arrow),
/// e não parte de uma expressão maior, onde trocar por `0` mudaria o que sobra.
fn instrucao_sozinha(conteudo: &[u8], inicio: usize, fim: usize) -> bool {
    let antes = conteudo[..inicio].trim_ascii_end();
    let antes = antes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(antes);
    let comeca = antes.is_empty()
        || antes.ends_with(b"=>")
        || matches!(antes.last(), Some(b'{' | b'}' | b';' | b')'));
    let resto = &conteudo[fim..];
    let na_linha = resto
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t' | b'\r'))
        .map_or(&resto[resto.len()..], |i| &resto[i..]);
    let termina = na_linha.is_empty()
        || matches!(na_linha.first(), Some(b';' | b'}' | b')' | b'\n'))
        || na_linha.starts_with(b"//");
    comeca && termina
}

/// Apaga os trechos de `conteudo`: o template vira um template vazio, a atribuição vira `0`, e as quebras
/// de linha ficam. Devolve o texto novo e as linhas cobertas, ou `None` se algum trecho não bate com o
/// arquivo (fora dele, sobreposto, sem o formato esperado) ou se o arquivo não é UTF-8: aí nada dele é
/// provado. Uma atribuição que não é instrução sozinha só é deixada de lado.
pub fn apagar(conteudo: &[u8], trechos: &[Trecho]) -> Option<(Vec<u8>, Vec<Coberta>)> {
    let texto = std::str::from_utf8(conteudo).ok()?;
    let mut ordem = trechos.to_vec();
    ordem.sort_by_key(|t| (t.inicio, t.fim));
    ordem.dedup();
    let mut novo = Vec::with_capacity(conteudo.len());
    let mut cobertas = Vec::new();
    let (mut feito, mut linha) = (0usize, 1usize);
    for t in ordem {
        if t.inicio < feito || t.inicio >= t.fim {
            return None;
        }
        // `get` recusa o que passa do fim e o que corta um caractere ao meio.
        let trecho = texto.get(t.inicio..t.fim)?;
        let troca: &[u8] = match t.tipo {
            TipoTrecho::Sql => {
                if trecho.len() < 2 || !trecho.starts_with('`') || !trecho.ends_with('`') {
                    return None;
                }
                b"``"
            }
            TipoTrecho::Html => {
                if !trecho.contains("innerHTML") || !trecho.ends_with(['\'', '"', '`']) {
                    return None;
                }
                if !instrucao_sozinha(conteudo, t.inicio, t.fim) {
                    continue;
                }
                b"0"
            }
        };
        novo.extend_from_slice(&conteudo[feito..t.inicio]);
        linha += quebras(&conteudo[feito..t.inicio]);
        let dentro = quebras(trecho.as_bytes());
        cobertas.push(Coberta {
            de: u32::try_from(linha).ok()?,
            ate: u32::try_from(linha + dentro).ok()?,
            tipo: t.tipo,
        });
        novo.extend_from_slice(troca);
        novo.extend(std::iter::repeat_n(b'\n', dentro));
        linha += dentro;
        feito = t.fim;
    }
    novo.extend_from_slice(&conteudo[feito..]);
    Some((novo, cobertas))
}

fn tipo_da_regra(regra: &str) -> Option<TipoTrecho> {
    if regra == REGRA_SQL {
        Some(TipoTrecho::Sql)
    } else {
        regra.starts_with(PREFIXO_XSS).then_some(TipoTrecho::Html)
    }
}

/// O arquivo de um achado que a prova pode examinar.
fn candidato(c: &Critica) -> Option<&str> {
    tipo_da_regra(&c.regra)?;
    c.local.linha?;
    let arquivo = c.local.arquivo.as_deref()?;
    let (_, ext) = arquivo.rsplit_once('.')?;
    EXTENSOES
        .contains(&ext.to_ascii_lowercase().as_str())
        .then_some(arquivo)
}

/// `true` se há achado que a prova pode examinar.
pub fn ha_candidato(criticas: &[Critica]) -> bool {
    criticas.iter().any(|c| candidato(c).is_some())
}

/// Rebaixa para `info`, com confiança baixa, cada achado que não está em `restantes` (arquivo, regra,
/// linha: o que a segunda rodada ainda acusa) e cuja linha um trecho apagado do tipo dele cobria.
pub fn rebaixar(
    criticas: &mut [Critica],
    cobertas: &HashMap<String, Vec<Coberta>>,
    restantes: &HashSet<(String, String, u32)>,
) {
    for c in criticas {
        let (Some(tipo), Some(arquivo), Some(linha)) = (
            tipo_da_regra(&c.regra),
            c.local.arquivo.as_deref(),
            c.local.linha,
        ) else {
            continue;
        };
        let coberta = cobertas.get(arquivo).is_some_and(|v| {
            v.iter()
                .any(|x| x.tipo == tipo && (x.de..=x.ate).contains(&linha))
        });
        if !coberta || restantes.contains(&(arquivo.to_string(), c.regra.clone(), linha)) {
            continue;
        }
        c.ajuste.nivel = Some(Nivel::Info);
        c.ajuste.confianca = Some(Confianca::Baixa);
        c.ajuste.motivo = Some(match tipo {
            TipoTrecho::Sql => MotivoAjuste::InterpolacaoSqlConstante,
            TipoTrecho::Html => MotivoAjuste::HtmlConstante,
        });
    }
}

/// O Opengrep do manifesto, se instalado e íntegro.
pub fn opengrep() -> Option<PathBuf> {
    let f = ferramentas::buscar("opengrep")?;
    pronta(Some(f), || {
        msg::validator_tool_missing("opengrep", f.versao)
    })
    .ok()?;
    ferramentas::localizar(f)
}

/// Aplica a prova aos achados de `criticas`. `copia` é a árvore materializada que o Safe Anything `sa`
/// varreu, e não é alterada. Sem achado candidato, sem `opengrep` ou com qualquer falha, nada muda.
pub fn provar(
    criticas: &mut [Critica],
    sa: &Path,
    opengrep: Option<&Path>,
    copia: &Path,
    prazo: Instant,
) {
    let arquivos: BTreeSet<String> = criticas
        .iter()
        .filter_map(|c| candidato(c).map(str::to_string))
        .collect();
    let Some(opengrep) = opengrep else { return };
    if !arquivos.is_empty() {
        // `None` é falha: os achados ficam como estão.
        let _ = tentar(criticas, &arquivos, sa, opengrep, copia, prazo);
    }
}

fn juntar(pasta: &Path, rel: &str) -> PathBuf {
    rel.split('/').fold(pasta.to_path_buf(), |p, c| p.join(c))
}

fn resta(prazo: Instant) -> Option<Duration> {
    let r = prazo.saturating_duration_since(Instant::now());
    (r >= Duration::from_secs(1)).then(|| r.min(TIMEOUT_FERRAMENTA))
}

fn pasta_temporaria(prefixo: &str) -> Option<tempfile::TempDir> {
    tempfile::Builder::new().prefix(prefixo).tempdir().ok()
}

fn tentar(
    criticas: &mut [Critica],
    arquivos: &BTreeSet<String>,
    sa: &Path,
    opengrep: &Path,
    copia: &Path,
    prazo: Instant,
) -> Option<()> {
    let area = pasta_temporaria(".repoguard-arv-")?;
    let aux_og = pasta_temporaria(".repoguard-run-")?;
    let aux_sa = pasta_temporaria(".repoguard-run-")?;
    for rel in arquivos {
        let destino = juntar(area.path(), rel);
        std::fs::create_dir_all(destino.parent()?).ok()?;
        std::fs::copy(juntar(copia, rel), destino).ok()?;
    }

    // As flags e os códigos de saída são os do `run:` do `sast`.
    let d = DECLARATIVOS.iter().find(|d| d.id == "sast")?;
    let rel = executar_motor(
        d.args,
        d.codigos,
        &[("proof.yml", REGRAS)],
        opengrep,
        area.path(),
        aux_og.path(),
        prazo,
    )
    .ok()?;
    if rel.erro_sem_arquivo {
        return None;
    }
    let no_copiado = |c: &str| caminho_da_ferramenta(area.path(), c);
    // Fora de `varridos` ficam os arquivos citados em `errors[]` e os pulados: deles não se aceita prova.
    let varridos: HashSet<String> = rel.varridos.iter().filter_map(|c| no_copiado(c)).collect();
    let mut trechos: BTreeMap<String, Vec<Trecho>> = BTreeMap::new();
    for a in &rel.achados {
        let tipo = match a.regra.as_str() {
            "proof.sql-constant" => TipoTrecho::Sql,
            "proof.html-literal" => TipoTrecho::Html,
            _ => return None,
        };
        let arquivo = no_copiado(&a.caminho)?;
        if !varridos.contains(&arquivo) {
            continue;
        }
        trechos.entry(arquivo).or_default().push(Trecho {
            inicio: usize::try_from(a.inicio?).ok()?,
            fim: usize::try_from(a.fim?).ok()?,
            tipo,
        });
    }

    let mut cobertas: HashMap<String, Vec<Coberta>> = HashMap::new();
    for arquivo in arquivos {
        let destino = juntar(area.path(), arquivo);
        let novo = trechos
            .get(arquivo)
            .and_then(|t| apagar(&std::fs::read(&destino).ok()?, t))
            .filter(|(_, c)| !c.is_empty());
        match novo {
            Some((texto, c)) => {
                std::fs::write(&destino, texto).ok()?;
                cobertas.insert(arquivo.clone(), c);
            }
            None => std::fs::remove_file(&destino).ok()?,
        }
    }
    if cobertas.is_empty() {
        return Some(());
    }

    let segunda =
        super::executar_safe_anything(sa, area.path(), aux_sa.path(), resta(prazo)?).ok()?;
    // Cobertura incompleta faria um achado "sumir" sem ter sido provado.
    if segunda.incompleto
        || !segunda.nao_lidos.is_empty()
        || segunda.arquivos_varridos != cobertas.len() as u64
    {
        return None;
    }
    let mut restantes = HashSet::new();
    for a in &segunda.achados {
        let arquivo = caminho_da_ferramenta(area.path(), &a.caminho)?;
        // Achado sem linha não dá para casar: nada deste resultado é aceito.
        restantes.insert((arquivo, format!("patterns.{}", a.regra), a.linha?));
    }
    rebaixar(criticas, &cobertas, &restantes);
    Some(())
}
