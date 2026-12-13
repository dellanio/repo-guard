//! DER mínimo: TLV com limites, o `subject` e o `issuer` de um certificado X.509 e os certificados de
//! um PKCS#7 `SignedData`. Só o necessário para apontar `CN=Android Debug`; nada é verificado aqui.
//!
//! Toda leitura confere o comprimento contra o que resta; comprimento indefinido, tag de número alto e
//! comprimento com mais de 4 bytes são recusados (não são DER de certificado).

use super::Falha;
use sha2::{Digest, Sha256};

/// Profundidade máxima percorrida num `Name`.
const MAX_ATRIBUTOS: usize = 64;

/// Um TLV: a tag, o conteúdo e os bytes completos (cabeçalho e conteúdo).
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub conteudo: &'a [u8],
    pub bruto: &'a [u8],
}

const fn mal(o_que: &'static str) -> Falha {
    Falha::Malformado(o_que)
}

/// Lê um TLV do início de `b`; devolve o TLV e o resto.
pub fn ler_tlv(b: &[u8]) -> Result<(Tlv<'_>, &[u8]), Falha> {
    let (&tag, resto) = b.split_first().ok_or(mal("der: empty"))?;
    if tag & 0x1f == 0x1f {
        return Err(mal("der: high tag number"));
    }
    let (&l0, mut resto) = resto.split_first().ok_or(mal("der: no length"))?;
    let tamanho = if l0 < 0x80 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 {
            return Err(mal("der: indefinite length"));
        }
        if n > 4 || resto.len() < n {
            return Err(mal("der: length field"));
        }
        let mut t: usize = 0;
        for &x in &resto[..n] {
            t = (t << 8) | x as usize;
        }
        resto = &resto[n..];
        t
    };
    if tamanho > resto.len() {
        return Err(mal("der: length past end"));
    }
    let cabecalho = b.len() - resto.len();
    let conteudo = &resto[..tamanho];
    Ok((
        Tlv {
            tag,
            conteudo,
            bruto: &b[..cabecalho + tamanho],
        },
        &resto[tamanho..],
    ))
}

/// Lê um TLV e exige a tag.
fn esperar<'a>(b: &'a [u8], tag: u8, o_que: &'static str) -> Result<(Tlv<'a>, &'a [u8]), Falha> {
    let (t, r) = ler_tlv(b)?;
    if t.tag != tag {
        return Err(mal(o_que));
    }
    Ok((t, r))
}

/// Os TLVs filhos de um conteúdo construído.
fn filhos(mut b: &[u8]) -> Result<Vec<Tlv<'_>>, Falha> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let (t, r) = ler_tlv(b)?;
        v.push(t);
        b = r;
    }
    Ok(v)
}

/// O que o leitor extrai de um certificado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificado {
    /// `(rótulo, valor)` na ordem do `Name`: `C`, `O`, `CN`... (OIDs desconhecidos ficam como texto do
    /// OID).
    pub subject: Vec<(String, String)>,
    pub issuer: Vec<(String, String)>,
    /// SHA-256 do DER, em hexadecimal minúsculo.
    pub sha256: String,
}

impl Certificado {
    pub fn subject_texto(&self) -> String {
        texto_do_nome(&self.subject)
    }

    pub fn issuer_texto(&self) -> String {
        texto_do_nome(&self.issuer)
    }

    /// `CN=Android Debug` no subject: o certificado que o Android SDK gera para builds de debug.
    pub fn e_debug(&self) -> bool {
        self.subject
            .iter()
            .any(|(k, v)| k == "CN" && v.trim().eq_ignore_ascii_case("Android Debug"))
    }
}

fn texto_do_nome(n: &[(String, String)]) -> String {
    n.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Lê `subject` e `issuer` de um certificado X.509 em DER.
pub fn ler_certificado(der: &[u8]) -> Result<Certificado, Falha> {
    let (cert, _) = esperar(der, 0x30, "x509: certificate")?;
    let (tbs, _) = esperar(cert.conteudo, 0x30, "x509: tbsCertificate")?;
    let mut campos = filhos(tbs.conteudo)?.into_iter();
    let mut proximo = campos.next().ok_or(mal("x509: empty tbs"))?;
    if proximo.tag == 0xa0 {
        proximo = campos.next().ok_or(mal("x509: no serial"))?;
    }
    if proximo.tag != 0x02 {
        return Err(mal("x509: serial"));
    }
    let alg = campos.next().ok_or(mal("x509: no algorithm"))?;
    if alg.tag != 0x30 {
        return Err(mal("x509: algorithm"));
    }
    let issuer = campos.next().ok_or(mal("x509: no issuer"))?;
    let validade = campos.next().ok_or(mal("x509: no validity"))?;
    let subject = campos.next().ok_or(mal("x509: no subject"))?;
    if issuer.tag != 0x30 || validade.tag != 0x30 || subject.tag != 0x30 {
        return Err(mal("x509: name"));
    }
    Ok(Certificado {
        subject: ler_nome(subject.conteudo)?,
        issuer: ler_nome(issuer.conteudo)?,
        sha256: hex::encode(Sha256::digest(cert.bruto)),
    })
}

/// `Name` = SEQUENCE OF SET OF SEQUENCE { OID, valor }.
fn ler_nome(b: &[u8]) -> Result<Vec<(String, String)>, Falha> {
    let mut saida = Vec::new();
    for rdn in filhos(b)? {
        if rdn.tag != 0x31 {
            return Err(mal("x509: rdn"));
        }
        for atv in filhos(rdn.conteudo)? {
            if saida.len() >= MAX_ATRIBUTOS {
                return Err(Falha::Limite("x509: too many name attributes"));
            }
            if atv.tag != 0x30 {
                return Err(mal("x509: attribute"));
            }
            let (oid, r) = esperar(atv.conteudo, 0x06, "x509: attribute oid")?;
            let (valor, _) = ler_tlv(r)?;
            saida.push((rotulo(oid.conteudo), texto_der(valor)));
        }
    }
    Ok(saida)
}

fn rotulo(oid: &[u8]) -> String {
    match oid {
        [0x55, 0x04, 0x03] => "CN".to_string(),
        [0x55, 0x04, 0x06] => "C".to_string(),
        [0x55, 0x04, 0x07] => "L".to_string(),
        [0x55, 0x04, 0x08] => "ST".to_string(),
        [0x55, 0x04, 0x0a] => "O".to_string(),
        [0x55, 0x04, 0x0b] => "OU".to_string(),
        _ => format!("OID.{}", hex::encode(oid)),
    }
}

/// O texto de um valor de atributo: UTF-8, Printable, IA5, T61 (como Latin-1), BMP (UTF-16BE) e
/// Universal (UCS-4 big-endian).
fn texto_der(t: Tlv<'_>) -> String {
    match t.tag {
        0x1c => t
            .conteudo
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| char::from_u32(u32::from_be_bytes(*c)).unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
        0x1e => {
            let unidades: Vec<u16> = t
                .conteudo
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16_lossy(&unidades)
        }
        0x14 => t.conteudo.iter().map(|&b| b as char).collect(),
        _ => String::from_utf8_lossy(t.conteudo).into_owned(),
    }
}

/// OID 1.2.840.113549.1.7.2 (`signedData`).
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

/// Os certificados (DER completo de cada um) de um `ContentInfo` PKCS#7 `SignedData`.
pub fn certificados_pkcs7(der: &[u8]) -> Result<Vec<Vec<u8>>, Falha> {
    let (ci, _) = esperar(der, 0x30, "pkcs7: content info")?;
    let (oid, r) = esperar(ci.conteudo, 0x06, "pkcs7: content type")?;
    if oid.conteudo != OID_SIGNED_DATA {
        return Err(mal("pkcs7: not signedData"));
    }
    let (explicito, _) = esperar(r, 0xa0, "pkcs7: content")?;
    let (sd, _) = esperar(explicito.conteudo, 0x30, "pkcs7: signedData")?;
    let mut certs = Vec::new();
    for campo in filhos(sd.conteudo)? {
        if campo.tag == 0xa0 {
            for c in filhos(campo.conteudo)? {
                if c.tag == 0x30 {
                    certs.push(c.bruto.to_vec());
                }
            }
            return Ok(certs);
        }
    }
    Ok(certs)
}
