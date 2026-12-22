//! Leitura de ZIP que veio de fora: o diretório central lido à parte (o crate `zip` guarda as entradas
//! por nome e esconde a duplicata) e uma entrada de cada vez, em memória, com teto de tamanho e de taxa
//! de compressão. Nada é extraído para o disco.

use std::io::{Read, Seek, SeekFrom};

/// Taxa de compressão acima da qual uma entrada grande é tratada como zip bomb.
pub const MAX_TAXA: u64 = 200;
/// Tamanho a partir do qual a taxa de compressão é conferida.
const TAXA_A_PARTIR_DE: u64 = 1 << 20;

/// Por que o ZIP, ou uma entrada dele, não foi lido.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErroZip {
    /// Os bytes não seguem o formato.
    Malformado(&'static str),
    /// Passou de um limite de tamanho, quantidade ou taxa de compressão.
    Limite(&'static str),
    /// Forma válida que este leitor não trata (ZIP64, por exemplo).
    NaoSuportado(&'static str),
}

const fn mal(o_que: &'static str) -> ErroZip {
    ErroZip::Malformado(o_que)
}

/// Posição e tamanho do diretório central, pelo EOCD (que pode ter comentário de até 64 KiB).
pub fn diretorio_central<R: Read + Seek>(r: &mut R, tamanho: u64) -> Result<(u64, u64), ErroZip> {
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
        return Err(ErroZip::NaoSuportado("zip: zip64"));
    }
    let eocd = inicio + pos as u64;
    let (off_cd, tam_cd) = (off_cd as u64, tam_cd as u64);
    if off_cd.checked_add(tam_cd).is_none_or(|fim| fim > eocd) {
        return Err(mal("zip: central directory offset"));
    }
    Ok((off_cd, tam_cd))
}

/// Os nomes de todas as entradas do diretório central, como estão gravados (com repetição). O crate
/// `zip` guarda as entradas por nome e esconde a duplicata; este leitor não esconde.
pub fn nomes_do_diretorio<R: Read + Seek>(
    r: &mut R,
    tamanho: u64,
    max_entradas: usize,
) -> Result<Vec<String>, ErroZip> {
    Ok(entradas_do_diretorio(r, tamanho, max_entradas)?
        .into_iter()
        .map(|(_, nome)| String::from_utf8_lossy(&nome).into_owned())
        .collect())
}

/// Cada entrada do diretório central, na ordem: a posição do cabeçalho no arquivo e o nome em bytes.
/// Serve para conferir se o crate `zip` está lendo este mesmo diretório.
pub fn entradas_do_diretorio<R: Read + Seek>(
    r: &mut R,
    tamanho: u64,
    max_entradas: usize,
) -> Result<Vec<(u64, Vec<u8>)>, ErroZip> {
    let (off, tam) = diretorio_central(r, tamanho)?;
    if tam > 64 << 20 {
        return Err(ErroZip::Limite("zip: central directory too large"));
    }
    let mut cd = vec![0u8; tam as usize];
    r.seek(SeekFrom::Start(off))
        .and_then(|_| r.read_exact(&mut cd))
        .map_err(|_| mal("zip: read failed"))?;
    let mut entradas = Vec::new();
    let mut p = 0usize;
    while p < cd.len() {
        if entradas.len() >= max_entradas {
            return Err(ErroZip::Limite("zip: too many entries"));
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
        entradas.push((off + p as u64, nome.to_vec()));
        p += 46 + n + extra + comentario;
    }
    Ok(entradas)
}

/// Lê a entrada `i` inteira, com teto de tamanho e de taxa de compressão.
pub fn ler_entrada<R: Read + Seek>(
    z: &mut zip::ZipArchive<R>,
    i: usize,
    limite: u64,
) -> Result<Vec<u8>, ErroZip> {
    let e = z
        .by_index(i)
        .map_err(|_| ErroZip::NaoSuportado("zip: entry compression"))?;
    let declarado = e.size();
    let comprimido = e.compressed_size().max(1);
    if declarado > limite {
        return Err(ErroZip::Limite("zip: entry larger than the limit"));
    }
    if declarado > TAXA_A_PARTIR_DE && declarado / comprimido > MAX_TAXA {
        return Err(ErroZip::Limite("zip: compression ratio"));
    }
    let mut v = Vec::new();
    e.take(limite + 1)
        .read_to_end(&mut v)
        .map_err(|_| ErroZip::Malformado("zip: entry data"))?;
    if v.len() as u64 > limite {
        return Err(ErroZip::Limite("zip: entry larger than the limit"));
    }
    Ok(v)
}
