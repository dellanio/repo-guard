//! APK Signing Block (esquemas v2, v3 e v3.1): achado pelo EOCD do ZIP e pelo offset do diretório
//! central, com a magia `APK Sig Block 42` logo antes dele. Os certificados de todos os signatários de
//! todos os esquemas presentes são extraídos, cada um com o esquema; as assinaturas não são conferidas
//! aqui (isso é do `apksigner`). Um esquema que não pôde ser lido vira uma falha própria, sem apagar os
//! outros; um esquema presente sem nenhum certificado também.

use super::Falha;
use std::io::{Read, Seek, SeekFrom};

/// Maior bloco de assinatura aceito.
pub const MAX_BLOCO: u64 = 16 << 20;
/// Maior número de pares, signatários e certificados percorridos.
const MAX_ITENS: usize = 1024;

const MAGIA: &[u8; 16] = b"APK Sig Block 42";
const ID_V2: u32 = 0x7109_871a;
const ID_V3: u32 = 0xf053_68c0;
const ID_V31: u32 = 0x1b93_ad61;

/// O que o bloco traz.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlocoAssinatura {
    pub v2: bool,
    /// v3 ou v3.1.
    pub v3: bool,
    /// `(esquema, DER)` de cada certificado de cada signatário, na ordem do bloco: `"v2"`, `"v3"` ou
    /// `"v3.1"`.
    pub certificados: Vec<(&'static str, Vec<u8>)>,
    /// Esquemas presentes que não puderam ser lidos (ou que não trazem certificado).
    pub falhas: Vec<Falha>,
}

const fn mal(o_que: &'static str) -> Falha {
    Falha::Malformado(o_que)
}

/// Posição e tamanho do diretório central, pelo EOCD (que pode ter comentário de até 64 KiB).
pub fn diretorio_central<R: Read + Seek>(r: &mut R, tamanho: u64) -> Result<(u64, u64), Falha> {
    if tamanho < 22 {
        return Err(mal("zip: no end of central directory"));
    }
    let janela = tamanho.min(22 + 0xffff);
    let inicio = tamanho - janela;
    let mut buf = vec![0u8; janela as usize];
    r.seek(SeekFrom::Start(inicio))
        .and_then(|_| r.read_exact(&mut buf))
        .map_err(|_| mal("zip: read failed"))?;
    let pos = (0..=buf.len() - 22)
        .rev()
        .find(|&i| {
            buf[i..i + 4] == [0x50, 0x4b, 0x05, 0x06]
                && u16::from_le_bytes([buf[i + 20], buf[i + 21]]) as usize == buf.len() - i - 22
        })
        .ok_or(mal("zip: no end of central directory"))?;
    let tam_cd = u32::from_le_bytes(buf[pos + 12..pos + 16].try_into().unwrap_or([0; 4]));
    let off_cd = u32::from_le_bytes(buf[pos + 16..pos + 20].try_into().unwrap_or([0; 4]));
    if off_cd == u32::MAX || tam_cd == u32::MAX {
        return Err(Falha::NaoSuportado("zip: zip64"));
    }
    let eocd = inicio + pos as u64;
    let (off_cd, tam_cd) = (off_cd as u64, tam_cd as u64);
    if off_cd.checked_add(tam_cd).is_none_or(|fim| fim > eocd) {
        return Err(mal("zip: central directory offset"));
    }
    Ok((off_cd, tam_cd))
}

/// Lê o APK Signing Block; `None` quando não há (APK só com v1, ou sem assinatura).
pub fn ler_bloco<R: Read + Seek>(
    r: &mut R,
    tamanho: u64,
) -> Result<Option<BlocoAssinatura>, Falha> {
    let (off_cd, _) = diretorio_central(r, tamanho)?;
    if off_cd < 32 {
        return Ok(None);
    }
    let mut rodape = [0u8; 24];
    r.seek(SeekFrom::Start(off_cd - 24))
        .and_then(|_| r.read_exact(&mut rodape))
        .map_err(|_| mal("apk sig block: read failed"))?;
    if &rodape[8..24] != MAGIA {
        return Ok(None);
    }
    let tam = u64::from_le_bytes(rodape[..8].try_into().unwrap_or([0; 8]));
    if tam > MAX_BLOCO {
        return Err(Falha::Limite("apk sig block: too large"));
    }
    if tam < 24 || tam.checked_add(8).is_none_or(|t| t > off_cd) {
        return Err(mal("apk sig block: size"));
    }
    let inicio = off_cd - tam - 8;
    let mut b = vec![0u8; (tam + 8) as usize];
    r.seek(SeekFrom::Start(inicio))
        .and_then(|_| r.read_exact(&mut b))
        .map_err(|_| mal("apk sig block: read failed"))?;
    if u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8])) != tam {
        return Err(mal("apk sig block: size mismatch"));
    }
    let pares = &b[8..b.len() - 24];
    interpretar(pares).map(Some)
}

/// Os pares `(u64 tamanho, u32 id, valor)` do bloco.
fn interpretar(mut pares: &[u8]) -> Result<BlocoAssinatura, Falha> {
    let mut esquemas: Vec<(&'static str, &[u8])> = Vec::new();
    let mut n = 0;
    while !pares.is_empty() {
        n += 1;
        if n > MAX_ITENS {
            return Err(Falha::Limite("apk sig block: too many pairs"));
        }
        if pares.len() < 8 {
            return Err(mal("apk sig block: pair header"));
        }
        let tam = u64::from_le_bytes(pares[..8].try_into().unwrap_or([0; 8]));
        let resto = &pares[8..];
        if tam < 4 || tam > resto.len() as u64 {
            return Err(mal("apk sig block: pair size"));
        }
        let (par, depois) = resto.split_at(tam as usize);
        let id = u32::from_le_bytes(par[..4].try_into().unwrap_or([0; 4]));
        match id {
            ID_V2 => esquemas.push(("v2", &par[4..])),
            ID_V3 => esquemas.push(("v3", &par[4..])),
            ID_V31 => esquemas.push(("v3.1", &par[4..])),
            _ => {}
        }
        pares = depois;
    }
    let mut bloco = BlocoAssinatura {
        v2: esquemas.iter().any(|(e, _)| *e == "v2"),
        v3: esquemas.iter().any(|(e, _)| *e != "v2"),
        ..Default::default()
    };
    for (esquema, valor) in esquemas {
        match certificados_do_esquema(valor) {
            Ok(certs) if certs.is_empty() => bloco.falhas.push(sem_certificado(esquema)),
            Ok(certs) => bloco
                .certificados
                .extend(certs.into_iter().map(|c| (esquema, c))),
            Err(f) => bloco.falhas.push(f),
        }
    }
    Ok(bloco)
}

fn sem_certificado(esquema: &str) -> Falha {
    mal(match esquema {
        "v2" => "apk sig block: v2 without certificate",
        "v3" => "apk sig block: v3 without certificate",
        _ => "apk sig block: v3.1 without certificate",
    })
}

/// Um campo prefixado por `u32` (little-endian); devolve o campo e o resto.
fn prefixado(b: &[u8]) -> Result<(&[u8], &[u8]), Falha> {
    if b.len() < 4 {
        return Err(mal("apk sig block: field header"));
    }
    let n = u32::from_le_bytes(b[..4].try_into().unwrap_or([0; 4])) as usize;
    let resto = &b[4..];
    if n > resto.len() {
        return Err(mal("apk sig block: field size"));
    }
    Ok(resto.split_at(n))
}

/// v2 e v3: `signers` → cada `signer` → `signed data` → `digests`, `certificates`. Os certificados de
/// todos os signatários.
fn certificados_do_esquema(valor: &[u8]) -> Result<Vec<Vec<u8>>, Falha> {
    let (mut signers, _) = prefixado(valor)?;
    let mut saida = Vec::new();
    let mut n = 0;
    while !signers.is_empty() {
        n += 1;
        if n > MAX_ITENS {
            return Err(Falha::Limite("apk sig block: too many signers"));
        }
        let (signer, resto_signers) = prefixado(signers)?;
        let (signed, _) = prefixado(signer)?;
        let (_digests, resto) = prefixado(signed)?;
        let (mut certs, _) = prefixado(resto)?;
        while !certs.is_empty() {
            if saida.len() >= MAX_ITENS {
                return Err(Falha::Limite("apk sig block: too many certificates"));
            }
            let (c, r) = prefixado(certs)?;
            saida.push(c.to_vec());
            certs = r;
        }
        signers = resto_signers;
    }
    Ok(saida)
}

/// Os nomes de todas as entradas do diretório central, como estão gravados (com repetição). O crate
/// `zip` guarda as entradas por nome e esconde a duplicata; este leitor não esconde.
pub fn nomes_do_diretorio<R: Read + Seek>(
    r: &mut R,
    tamanho: u64,
    max_entradas: usize,
) -> Result<Vec<String>, Falha> {
    let (off, tam) = diretorio_central(r, tamanho)?;
    if tam > 64 << 20 {
        return Err(Falha::Limite("zip: central directory too large"));
    }
    let mut cd = vec![0u8; tam as usize];
    r.seek(SeekFrom::Start(off))
        .and_then(|_| r.read_exact(&mut cd))
        .map_err(|_| mal("zip: read failed"))?;
    let mut nomes = Vec::new();
    let mut p = 0usize;
    while p < cd.len() {
        if nomes.len() >= max_entradas {
            return Err(Falha::Limite("zip: too many entries"));
        }
        let cab = cd
            .get(p..p + 46)
            .ok_or(mal("zip: central directory entry"))?;
        if cab[..4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(mal("zip: central directory entry"));
        }
        let n = u16::from_le_bytes([cab[28], cab[29]]) as usize;
        let extra = u16::from_le_bytes([cab[30], cab[31]]) as usize;
        let comentario = u16::from_le_bytes([cab[32], cab[33]]) as usize;
        let nome = cd
            .get(p + 46..p + 46 + n)
            .ok_or(mal("zip: central directory entry"))?;
        nomes.push(String::from_utf8_lossy(nome).into_owned());
        p += 46 + n + extra + comentario;
    }
    Ok(nomes)
}
