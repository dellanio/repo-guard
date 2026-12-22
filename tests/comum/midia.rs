//! Construtores de vídeos, áudios e imagens HEIF sintéticos (caixas ISO BMFF montadas byte a byte),
//! para os testes do `metadata`.

/// Identificador da caixa `uuid` que guarda XMP.
pub const UUID_XMP: [u8; 16] = [
    0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC,
];

/// Caixa com tamanho de 32 bits.
pub fn caixa(tipo: &[u8; 4], dados: &[u8]) -> Vec<u8> {
    let mut v = (dados.len() as u32 + 8).to_be_bytes().to_vec();
    v.extend(tipo);
    v.extend(dados);
    v
}

/// Vários filhos numa caixa.
pub fn pai(tipo: &[u8; 4], filhos: &[Vec<u8>]) -> Vec<u8> {
    caixa(tipo, &filhos.concat())
}

/// Caixa com `size == 1` e o tamanho em 64 bits.
pub fn caixa_64(tipo: &[u8; 4], dados: &[u8]) -> Vec<u8> {
    let mut v = 1u32.to_be_bytes().to_vec();
    v.extend(tipo);
    v.extend((dados.len() as u64 + 16).to_be_bytes());
    v.extend(dados);
    v
}

pub fn ftyp(marca: &[u8; 4]) -> Vec<u8> {
    caixa(b"ftyp", &[marca.as_slice(), &[0; 4], marca].concat())
}

/// Átomo de texto clássico do `udta`: tamanho de 16 bits, idioma e texto.
pub fn texto_udta(tipo: &[u8; 4], valor: &str) -> Vec<u8> {
    let mut d = (valor.len() as u16).to_be_bytes().to_vec();
    d.extend(0x15C7u16.to_be_bytes());
    d.extend(valor.as_bytes());
    caixa(tipo, &d)
}

/// Item do `ilst` com uma caixa `data` em UTF-8.
pub fn item(tipo: &[u8; 4], valor: &str) -> Vec<u8> {
    let dados = [&[0, 0, 0, 1, 0, 0, 0, 0][..], valor.as_bytes()].concat();
    caixa(tipo, &caixa(b"data", &dados))
}

fn hdlr(tipo: &[u8; 4]) -> Vec<u8> {
    caixa(b"hdlr", &[&[0; 8][..], tipo.as_slice(), &[0; 13]].concat())
}

/// `meta` no desenho do QuickTime (sem versão) com `keys` e `ilst`.
pub fn meta_chaves(pares: &[(&str, &str)]) -> Vec<u8> {
    let mut keys = vec![0; 4];
    keys.extend((pares.len() as u32).to_be_bytes());
    for (chave, _) in pares {
        keys.extend((chave.len() as u32 + 8).to_be_bytes());
        keys.extend(b"mdta");
        keys.extend(chave.as_bytes());
    }
    let itens: Vec<Vec<u8>> = pares
        .iter()
        .enumerate()
        .map(|(i, (_, v))| item(&(i as u32 + 1).to_be_bytes(), v))
        .collect();
    pai(
        b"meta",
        &[hdlr(b"mdta"), caixa(b"keys", &keys), pai(b"ilst", &itens)],
    )
}

/// `meta` no desenho do ISO (com versão e flags).
pub fn meta_iso(filhos: &[Vec<u8>]) -> Vec<u8> {
    caixa(
        b"meta",
        &[vec![0; 4], hdlr(b"mdir"), filhos.concat()].concat(),
    )
}

pub fn uuid_xmp(xmp: &str) -> Vec<u8> {
    caixa(b"uuid", &[&UUID_XMP[..], xmp.as_bytes()].concat())
}

/// `ftyp`, um `mdat` pequeno e o `moov` com os filhos dados.
pub fn video(filhos_do_moov: &[Vec<u8>]) -> Vec<u8> {
    [
        ftyp(b"isom"),
        caixa(b"mdat", &[0x55; 32]),
        pai(b"moov", filhos_do_moov),
    ]
    .concat()
}

/// Um item do HEIF: tipo, tipo MIME (só para `mime`) e conteúdo.
pub struct Item<'a> {
    pub tipo: &'a [u8; 4],
    pub mime: &'a str,
    pub dados: Vec<u8>,
}

/// Item `Exif`: deslocamento até o cabeçalho TIFF, prefixo `Exif\0\0` e o TIFF.
pub fn item_exif(tiff: &[u8]) -> Item<'static> {
    Item {
        tipo: b"Exif",
        mime: "",
        dados: [&6u32.to_be_bytes()[..], b"Exif\0\0", tiff].concat(),
    }
}

pub fn item_xmp(xmp: &str) -> Item<'static> {
    Item {
        tipo: b"mime",
        mime: "application/rdf+xml",
        dados: xmp.as_bytes().to_vec(),
    }
}

/// HEIF/AVIF com os itens dados. `metodo` é o `construction_method` do `iloc`: 0 põe os dados num
/// `mdat`; 1, num `idat` dentro do `meta`; outro valor só é escrito no `iloc`.
pub fn heif(marca: &[u8; 4], itens: &[Item], metodo: u16) -> Vec<u8> {
    let montar = |inicio: u32| {
        let mut iinf = vec![0, 0, 0, 0];
        iinf.extend((itens.len() as u16).to_be_bytes());
        for (i, it) in itens.iter().enumerate() {
            let mut infe = vec![2, 0, 0, 0];
            infe.extend((i as u16 + 1).to_be_bytes());
            infe.extend([0, 0]);
            infe.extend(it.tipo);
            infe.push(0);
            if it.tipo == b"mime" {
                infe.extend(it.mime.as_bytes());
                infe.push(0);
            }
            iinf.extend(caixa(b"infe", &infe));
        }
        // Versão 1, offset e length de 4 bytes, sem base_offset.
        let mut iloc = vec![1, 0, 0, 0, 0x44, 0x00];
        iloc.extend((itens.len() as u16).to_be_bytes());
        let mut pos = inicio;
        for (i, it) in itens.iter().enumerate() {
            iloc.extend((i as u16 + 1).to_be_bytes());
            iloc.extend(metodo.to_be_bytes());
            iloc.extend([0, 0]);
            iloc.extend(1u16.to_be_bytes());
            iloc.extend(pos.to_be_bytes());
            iloc.extend((it.dados.len() as u32).to_be_bytes());
            pos += it.dados.len() as u32;
        }
        let dados: Vec<u8> = itens.iter().flat_map(|i| i.dados.clone()).collect();
        let mut filhos = vec![caixa(b"iinf", &iinf), caixa(b"iloc", &iloc)];
        if metodo == 1 {
            filhos.push(caixa(b"idat", &dados));
        }
        [ftyp(marca), meta_iso(&filhos), caixa(b"mdat", &dados)].concat()
    };
    if metodo != 0 {
        return montar(0);
    }
    let dados: usize = itens.iter().map(|i| i.dados.len()).sum();
    let inicio = montar(0).len() - dados;
    montar(inicio as u32)
}
