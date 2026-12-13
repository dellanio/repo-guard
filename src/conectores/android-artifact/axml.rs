//! AXML binário (o `AndroidManifest.xml` compilado de um APK): blocos `RES_XML`, string pool (UTF-8 ou
//! UTF-16), resource map e elementos com atributos tipados. Cada offset é conferido; o trabalho é
//! limitado pelo número de blocos, elementos e atributos.

use super::Falha;
use super::manifesto::{Atributo, Elemento, MAX_ATRIBUTOS, MAX_ELEMENTOS, MAX_PROFUNDIDADE, Valor};

const RES_XML: u16 = 0x0003;
const STRING_POOL: u16 = 0x0001;
const RESOURCE_MAP: u16 = 0x0180;
const START_ELEMENT: u16 = 0x0102;
const END_ELEMENT: u16 = 0x0103;

/// Maior número de strings aceito no pool.
const MAX_STRINGS: usize = 500_000;
/// Maior número de blocos percorridos.
const MAX_BLOCOS: usize = 1_000_000;

const fn mal(o_que: &'static str) -> Falha {
    Falha::Malformado(o_que)
}

fn u16_em(b: &[u8], i: usize) -> Result<u16, Falha> {
    b.get(i..i.wrapping_add(2))
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or(mal("axml: truncated"))
}

fn u32_em(b: &[u8], i: usize) -> Result<u32, Falha> {
    b.get(i..i.wrapping_add(4))
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(mal("axml: truncated"))
}

/// Lê o AXML e devolve os elementos em ordem, com a profundidade.
pub fn ler_axml(b: &[u8]) -> Result<Vec<Elemento>, Falha> {
    if u16_em(b, 0)? != RES_XML {
        return Err(mal("axml: not binary xml"));
    }
    let cab = u16_em(b, 2)? as usize;
    let total = u32_em(b, 4)? as usize;
    if cab < 8 || total > b.len() || cab > total {
        return Err(mal("axml: header"));
    }
    let b = &b[..total];
    let mut pos = cab;
    let mut strings: Vec<String> = Vec::new();
    let mut ids: Vec<u32> = Vec::new();
    let mut elementos = Vec::new();
    let mut profundidade: u32 = 0;
    let mut blocos = 0;
    while pos < b.len() {
        blocos += 1;
        if blocos > MAX_BLOCOS {
            return Err(Falha::Limite("axml: too many chunks"));
        }
        let tipo = u16_em(b, pos)?;
        let cab_bloco = u16_em(b, pos + 2)? as usize;
        let tam = u32_em(b, pos + 4)? as usize;
        if tam < 8 || cab_bloco < 8 || cab_bloco > tam || tam > b.len() - pos {
            return Err(mal("axml: chunk size"));
        }
        let bloco = &b[pos..pos + tam];
        match tipo {
            STRING_POOL => strings = ler_pool(bloco)?,
            RESOURCE_MAP => {
                ids = bloco[cab_bloco..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_le_bytes(*c))
                    .collect();
            }
            START_ELEMENT => {
                if elementos.len() >= MAX_ELEMENTOS {
                    return Err(Falha::Limite("xml: too many elements"));
                }
                if profundidade >= MAX_PROFUNDIDADE {
                    return Err(Falha::Limite("xml: too deep"));
                }
                elementos.push(ler_elemento(
                    bloco,
                    cab_bloco,
                    &strings,
                    &ids,
                    profundidade,
                )?);
                profundidade += 1;
            }
            END_ELEMENT => {
                profundidade = profundidade
                    .checked_sub(1)
                    .ok_or(mal("axml: unbalanced end"))?;
            }
            _ => {}
        }
        pos += tam;
    }
    if elementos.is_empty() {
        return Err(mal("axml: no element"));
    }
    Ok(elementos)
}

fn string(strings: &[String], i: u32) -> Option<String> {
    if i == u32::MAX {
        return None;
    }
    strings.get(i as usize).cloned()
}

fn ler_elemento(
    bloco: &[u8],
    cab: usize,
    strings: &[String],
    ids: &[u32],
    profundidade: u32,
) -> Result<Elemento, Falha> {
    // Extensão: ns, nome, attributeStart, attributeSize, attributeCount, id, class, style.
    let ext = cab;
    let nome_i = u32_em(bloco, ext + 4)?;
    let inicio = u16_em(bloco, ext + 8)? as usize;
    let tam_attr = u16_em(bloco, ext + 10)? as usize;
    let n = u16_em(bloco, ext + 12)? as usize;
    if n > MAX_ATRIBUTOS {
        return Err(Falha::Limite("xml: too many attributes"));
    }
    if n > 0 && tam_attr < 20 {
        return Err(mal("axml: attribute size"));
    }
    let nome = string(strings, nome_i).ok_or(mal("axml: element name"))?;
    let mut atributos = Vec::with_capacity(n);
    for k in 0..n {
        let a = ext
            .checked_add(inicio)
            .and_then(|x| x.checked_add(k.checked_mul(tam_attr)?))
            .ok_or(mal("axml: attribute offset"))?;
        let nome_a = u32_em(bloco, a + 4)?;
        let bruto = u32_em(bloco, a + 8)?;
        let tipo = *bloco.get(a + 15).ok_or(mal("axml: truncated"))?;
        let dado = u32_em(bloco, a + 16)?;
        let valor = match tipo {
            0x12 => Valor::Bool(dado != 0),
            0x10 => Valor::Int(dado as i32 as i64),
            0x11 => Valor::Int(dado as i64),
            0x03 => string(strings, dado)
                .or_else(|| string(strings, bruto))
                .map_or(Valor::Outro, Valor::Texto),
            0x01 | 0x02 | 0x07 | 0x08 => Valor::Ref(dado),
            _ => match string(strings, bruto) {
                Some(s) => Valor::Texto(s),
                None => Valor::Outro,
            },
        };
        atributos.push(Atributo {
            nome: string(strings, nome_a).unwrap_or_default(),
            id_recurso: ids.get(nome_a as usize).copied(),
            valor,
        });
    }
    Ok(Elemento {
        nome,
        profundidade,
        atributos,
    })
}

/// String pool: offsets relativos a `stringsStart`; UTF-8 com a flag `0x100`, senão UTF-16.
fn ler_pool(bloco: &[u8]) -> Result<Vec<String>, Falha> {
    let n = u32_em(bloco, 8)? as usize;
    let flags = u32_em(bloco, 16)?;
    let inicio = u32_em(bloco, 20)? as usize;
    let cab = u16_em(bloco, 2)? as usize;
    if n > MAX_STRINGS {
        return Err(Falha::Limite("axml: too many strings"));
    }
    if n.checked_mul(4)
        .and_then(|x| x.checked_add(cab))
        .is_none_or(|fim| fim > bloco.len())
        || inicio > bloco.len()
    {
        return Err(mal("axml: string pool"));
    }
    let dados = &bloco[inicio..];
    let utf8 = flags & 0x100 != 0;
    let mut v = Vec::with_capacity(n);
    for i in 0..n {
        let off = u32_em(bloco, cab + 4 * i)? as usize;
        let s = if utf8 {
            ler_utf8(dados, off)?
        } else {
            ler_utf16(dados, off)?
        };
        v.push(s);
    }
    Ok(v)
}

fn ler_utf16(d: &[u8], off: usize) -> Result<String, Falha> {
    let mut n = u16_em(d, off)? as usize;
    let mut p = off + 2;
    if n & 0x8000 != 0 {
        n = ((n & 0x7fff) << 16) | u16_em(d, p)? as usize;
        p += 2;
    }
    let fim = n
        .checked_mul(2)
        .and_then(|x| x.checked_add(p))
        .filter(|&f| f <= d.len())
        .ok_or(mal("axml: utf-16 string"))?;
    let unidades: Vec<u16> = d[p..fim]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    Ok(String::from_utf16_lossy(&unidades))
}

fn ler_utf8(d: &[u8], off: usize) -> Result<String, Falha> {
    let byte = |i: usize| d.get(i).copied().ok_or(mal("axml: utf-8 string"));
    // Primeiro o comprimento em UTF-16 (ignorado), depois o comprimento em bytes.
    let mut p = off;
    if byte(p)? & 0x80 != 0 {
        p += 1;
    }
    p += 1;
    let mut n = byte(p)? as usize;
    if n & 0x80 != 0 {
        n = ((n & 0x7f) << 8) | byte(p + 1)? as usize;
        p += 1;
    }
    p += 1;
    let fim = p
        .checked_add(n)
        .filter(|&f| f <= d.len())
        .ok_or(mal("axml: utf-8 string"))?;
    Ok(String::from_utf8_lossy(&d[p..fim]).into_owned())
}
