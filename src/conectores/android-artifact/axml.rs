//! AXML binário (o `AndroidManifest.xml` compilado de um APK): blocos `RES_XML`, string pool (UTF-8 ou
//! UTF-16), resource map e elementos com atributos tipados. Cada offset é conferido; o trabalho é
//! limitado pelo número de blocos, elementos e atributos.
//!
//! As strings do pool são decodificadas sob demanda, no máximo uma vez por índice, e compartilhadas
//! (`Arc<str>`) entre elementos e atributos. O total decodificado tem teto ([`MAX_DECODIFICADO`]): um
//! pool com muitos offsets apontando para a mesma string longa não multiplica a memória.

use super::Falha;
use super::manifesto::{Atributo, Elemento, MAX_ATRIBUTOS, MAX_ELEMENTOS, MAX_PROFUNDIDADE, Valor};
use std::sync::Arc;

const RES_XML: u16 = 0x0003;
const STRING_POOL: u16 = 0x0001;
const RESOURCE_MAP: u16 = 0x0180;
const START_ELEMENT: u16 = 0x0102;
const END_ELEMENT: u16 = 0x0103;

/// Maior número de strings aceito no pool.
const MAX_STRINGS: usize = 500_000;
/// Maior número de blocos percorridos.
const MAX_BLOCOS: usize = 1_000_000;
/// Teto de bytes decodificados das strings do pool, somados, por manifesto.
pub const MAX_DECODIFICADO: usize = 16 << 20;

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
    pools_unico(b, cab)?;
    let mut pos = cab;
    let mut strings = Pool::vazio();
    let mut pools = 0u32;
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
            // O aapt2 grava um pool só. Um segundo zeraria o orçamento de [`MAX_DECODIFICADO`], que é
            // por manifesto: é recusado como malformado.
            STRING_POOL if pools > 0 => {
                return Err(mal("axml: more than one string pool"));
            }
            STRING_POOL => {
                pools += 1;
                strings = ler_pool(bloco)?;
            }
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
                    &mut strings,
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

/// O string pool: os bytes e os offsets, com as strings já decodificadas guardadas por índice.
struct Pool<'a> {
    dados: &'a [u8],
    offsets: Vec<u32>,
    utf8: bool,
    lidas: Vec<Option<Arc<str>>>,
    /// Bytes decodificados até aqui.
    gasto: usize,
}

impl<'a> Pool<'a> {
    fn vazio() -> Pool<'a> {
        Pool {
            dados: &[],
            offsets: vec![],
            utf8: false,
            lidas: vec![],
            gasto: 0,
        }
    }

    /// A string `i`; `Ok(None)` para o índice nulo (`0xffffffff`) ou fora do pool.
    fn get(&mut self, i: u32) -> Result<Option<Arc<str>>, Falha> {
        let i = i as usize;
        let Some(&off) = self.offsets.get(i) else {
            return Ok(None);
        };
        if let Some(Some(s)) = self.lidas.get(i) {
            return Ok(Some(Arc::clone(s)));
        }
        let s = if self.utf8 {
            ler_utf8(self.dados, off as usize, MAX_DECODIFICADO - self.gasto)?
        } else {
            ler_utf16(self.dados, off as usize, MAX_DECODIFICADO - self.gasto)?
        };
        self.gasto += s.len();
        let s: Arc<str> = Arc::from(s);
        self.lidas[i] = Some(Arc::clone(&s));
        Ok(Some(s))
    }
}

fn ler_elemento(
    bloco: &[u8],
    cab: usize,
    strings: &mut Pool<'_>,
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
    let nome = strings.get(nome_i)?.ok_or(mal("axml: element name"))?;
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
            0x03 => match strings.get(dado)? {
                Some(s) => Valor::Texto(s),
                None => strings.get(bruto)?.map_or(Valor::Outro, Valor::Texto),
            },
            0x01 | 0x02 | 0x07 | 0x08 => Valor::Ref(dado),
            _ => strings.get(bruto)?.map_or(Valor::Outro, Valor::Texto),
        };
        atributos.push(Atributo {
            nome: strings.get(nome_a)?.unwrap_or_else(|| Arc::from("")),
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

/// String pool: offsets relativos a `stringsStart`; UTF-8 com a flag `0x100`, senão UTF-16. Só os offsets
/// são lidos aqui; cada string é decodificada quando usada.
fn ler_pool(bloco: &[u8]) -> Result<Pool<'_>, Falha> {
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
    let mut offsets = Vec::with_capacity(n);
    for i in 0..n {
        offsets.push(u32_em(bloco, cab + 4 * i)?);
    }
    Ok(Pool {
        dados: &bloco[inicio..],
        offsets,
        utf8: flags & 0x100 != 0,
        lidas: vec![None; n],
        gasto: 0,
    })
}

const ORCAMENTO: Falha = Falha::Limite("axml: decoded strings over budget");

/// Uma string UTF-16; `resta` é o que sobra do orçamento de bytes decodificados.
fn ler_utf16(d: &[u8], off: usize, resta: usize) -> Result<String, Falha> {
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
    // Cada unidade UTF-16 vira de 1 a 3 bytes; a conta conservadora usa o mínimo.
    if n > resta {
        return Err(ORCAMENTO);
    }
    let unidades: Vec<u16> = d[p..fim]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let s = String::from_utf16_lossy(&unidades);
    if s.len() > resta {
        return Err(ORCAMENTO);
    }
    Ok(s)
}

fn ler_utf8(d: &[u8], off: usize, resta: usize) -> Result<String, Falha> {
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
    // A troca por U+FFFD pode crescer o texto (1 byte inválido vira 3).
    if n > resta {
        return Err(ORCAMENTO);
    }
    let s = String::from_utf8_lossy(&d[p..fim]).into_owned();
    if s.len() > resta {
        return Err(ORCAMENTO);
    }
    Ok(s)
}

/// Percorre só os cabeçalhos dos blocos e recusa um segundo `STRING_POOL` antes de decodificar qualquer
/// string: o aapt2 grava um pool só, e o orçamento de [`MAX_DECODIFICADO`] é do manifesto inteiro.
fn pools_unico(b: &[u8], cab: usize) -> Result<(), Falha> {
    let mut pos = cab;
    let mut pools = 0;
    let mut blocos = 0;
    while pos < b.len() {
        blocos += 1;
        if blocos > MAX_BLOCOS {
            return Err(Falha::Limite("axml: too many chunks"));
        }
        let tipo = u16_em(b, pos)?;
        let tam = u32_em(b, pos + 4)? as usize;
        if tam < 8 || tam > b.len() - pos {
            return Err(mal("axml: chunk size"));
        }
        if tipo == STRING_POOL {
            pools += 1;
            if pools > 1 {
                return Err(mal("axml: more than one string pool"));
            }
        }
        pos += tam;
    }
    Ok(())
}
