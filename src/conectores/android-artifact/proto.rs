//! Protocol Buffers mínimo para o `XmlNode` do aapt2 (`Resources.proto`), o formato do
//! `base/manifest/AndroidManifest.xml` de um AAB. Só os campos usados são lidos; os demais são pulados
//! pelo tipo de fio. Grupos (tipos 3 e 4) são recusados.
//!
//! ```text
//! XmlNode      { XmlElement element = 1; string text = 2; }
//! XmlElement   { string namespace_uri = 2; string name = 3; repeated XmlAttribute attribute = 4;
//!                repeated XmlNode child = 5; }
//! XmlAttribute { string namespace_uri = 1; string name = 2; string value = 3; uint32 resource_id = 5;
//!                Item compiled_item = 6; }
//! Item         { Reference ref = 1; ... Primitive prim = 7; }
//! Reference    { uint32 id = 1; }
//! Primitive    { int32 int_decimal_value = 6; uint32 int_hexadecimal_value = 7; bool boolean_value = 8; }
//! ```

use super::Falha;
use super::manifesto::{Atributo, Elemento, MAX_ATRIBUTOS, MAX_ELEMENTOS, MAX_PROFUNDIDADE, Valor};
use std::sync::Arc;

const fn mal(o_que: &'static str) -> Falha {
    Falha::Malformado(o_que)
}

/// Um campo lido: o número e o valor (varint ou bytes; fixed32/64 viram varint).
enum Dado<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

struct Leitor<'a> {
    b: &'a [u8],
}

impl<'a> Leitor<'a> {
    fn varint(&mut self) -> Result<u64, Falha> {
        let mut v: u64 = 0;
        for i in 0..10 {
            let (&x, r) = self.b.split_first().ok_or(mal("proto: truncated varint"))?;
            self.b = r;
            v |= ((x & 0x7f) as u64) << (7 * i);
            if x & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(mal("proto: varint too long"))
    }

    fn fixo(&mut self, n: usize) -> Result<u64, Falha> {
        if self.b.len() < n {
            return Err(mal("proto: truncated fixed"));
        }
        let (f, r) = self.b.split_at(n);
        self.b = r;
        let mut v = [0u8; 8];
        v[..n].copy_from_slice(f);
        Ok(u64::from_le_bytes(v))
    }

    fn proximo(&mut self) -> Result<Option<(u64, Dado<'a>)>, Falha> {
        if self.b.is_empty() {
            return Ok(None);
        }
        let chave = self.varint()?;
        let numero = chave >> 3;
        let dado = match chave & 7 {
            0 => Dado::Varint(self.varint()?),
            1 => Dado::Varint(self.fixo(8)?),
            5 => Dado::Varint(self.fixo(4)?),
            2 => {
                let n = self.varint()?;
                if n > self.b.len() as u64 {
                    return Err(mal("proto: length past end"));
                }
                let (d, r) = self.b.split_at(n as usize);
                self.b = r;
                Dado::Bytes(d)
            }
            _ => return Err(mal("proto: unsupported wire type")),
        };
        Ok(Some((numero, dado)))
    }
}

fn campos(b: &[u8]) -> impl Iterator<Item = Result<(u64, Dado<'_>), Falha>> {
    let mut l = Leitor { b };
    let mut parou = false;
    std::iter::from_fn(move || {
        if parou {
            return None;
        }
        match l.proximo() {
            Ok(Some(x)) => Some(Ok(x)),
            Ok(None) => None,
            Err(e) => {
                parou = true;
                Some(Err(e))
            }
        }
    })
}

fn texto(d: &[u8]) -> Arc<str> {
    Arc::from(String::from_utf8_lossy(d))
}

/// Lê um `XmlNode` e devolve os elementos em ordem, com a profundidade.
pub fn ler_xml_proto(b: &[u8]) -> Result<Vec<Elemento>, Falha> {
    let mut elementos = Vec::new();
    no(b, 0, &mut elementos)?;
    if elementos.is_empty() {
        return Err(mal("proto: no element"));
    }
    Ok(elementos)
}

fn no(b: &[u8], profundidade: u32, saida: &mut Vec<Elemento>) -> Result<(), Falha> {
    for c in campos(b) {
        if let (1, Dado::Bytes(e)) = c? {
            elemento(e, profundidade, saida)?;
        }
    }
    Ok(())
}

fn elemento(b: &[u8], profundidade: u32, saida: &mut Vec<Elemento>) -> Result<(), Falha> {
    if profundidade >= MAX_PROFUNDIDADE {
        return Err(Falha::Limite("xml: too deep"));
    }
    if saida.len() >= MAX_ELEMENTOS {
        return Err(Falha::Limite("xml: too many elements"));
    }
    let indice = saida.len();
    saida.push(Elemento {
        nome: Arc::from(""),
        profundidade,
        atributos: vec![],
    });
    let mut filhos: Vec<&[u8]> = Vec::new();
    for c in campos(b) {
        match c? {
            (3, Dado::Bytes(n)) => saida[indice].nome = texto(n),
            (4, Dado::Bytes(a)) => {
                if saida[indice].atributos.len() >= MAX_ATRIBUTOS {
                    return Err(Falha::Limite("xml: too many attributes"));
                }
                let a = atributo(a)?;
                saida[indice].atributos.push(a);
            }
            (5, Dado::Bytes(f)) => filhos.push(f),
            _ => {}
        }
    }
    for f in filhos {
        no(f, profundidade + 1, saida)?;
    }
    Ok(())
}

fn atributo(b: &[u8]) -> Result<Atributo, Falha> {
    let mut nome: Arc<str> = Arc::from("");
    let mut bruto: Option<Arc<str>> = None;
    let mut id: Option<u32> = None;
    let mut compilado: Option<Valor> = None;
    for c in campos(b) {
        match c? {
            (2, Dado::Bytes(n)) => nome = texto(n),
            (3, Dado::Bytes(v)) => bruto = Some(texto(v)),
            (5, Dado::Varint(v)) => id = Some(v as u32),
            (6, Dado::Bytes(item)) => compilado = valor_do_item(item)?,
            _ => {}
        }
    }
    let valor = compilado.unwrap_or_else(|| match bruto {
        Some(s) if s.eq_ignore_ascii_case("true") => Valor::Bool(true),
        Some(s) if s.eq_ignore_ascii_case("false") => Valor::Bool(false),
        Some(s) => s.parse().map_or(Valor::Texto(s), Valor::Int),
        None => Valor::Outro,
    });
    Ok(Atributo {
        nome,
        id_recurso: id,
        valor,
    })
}

/// `Item`: `ref` (1) vira referência; `prim` (7) dá booleano ou inteiro; o resto fica para o texto bruto.
fn valor_do_item(b: &[u8]) -> Result<Option<Valor>, Falha> {
    for c in campos(b) {
        match c? {
            (1, Dado::Bytes(r)) => {
                let mut id = 0u32;
                for c in campos(r) {
                    if let (1, Dado::Varint(v)) = c? {
                        id = v as u32;
                    }
                }
                return Ok(Some(Valor::Ref(id)));
            }
            (7, Dado::Bytes(p)) => {
                for c in campos(p) {
                    match c? {
                        (8, Dado::Varint(v)) => return Ok(Some(Valor::Bool(v != 0))),
                        (6, Dado::Varint(v)) => return Ok(Some(Valor::Int(v as i32 as i64))),
                        (7, Dado::Varint(v)) => return Ok(Some(Valor::Int(v as u32 as i64))),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(None)
}
