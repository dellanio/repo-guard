//! Construtores de documentos OOXML e OpenDocument, montados com o crate `zip`.
#![allow(dead_code)]

use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

pub const NS_W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
pub const NS_S: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
pub const NS_P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";

/// ZIP com as entradas dadas; `deflate` falso grava sem compressão.
pub fn pacote_com(entradas: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
    let metodo = if deflate {
        CompressionMethod::Deflated
    } else {
        CompressionMethod::Stored
    };
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for (nome, dados) in entradas {
        w.start_file(
            *nome,
            SimpleFileOptions::default().compression_method(metodo),
        )
        .unwrap();
        w.write_all(dados).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Documento OOXML: `[Content_Types].xml` e as partes dadas.
pub fn ooxml(partes: &[(&str, &str)]) -> Vec<u8> {
    let tipos = "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>";
    let mut v: Vec<(&str, &[u8])> = vec![("[Content_Types].xml", tipos.as_bytes())];
    v.extend(partes.iter().map(|(n, c)| (*n, c.as_bytes())));
    pacote_com(&v, true)
}

/// Documento OpenDocument: `mimetype` e as partes dadas.
pub fn odf(partes: &[(&str, &str)]) -> Vec<u8> {
    let mut v: Vec<(&str, &[u8])> = vec![("mimetype", b"application/vnd.oasis.opendocument.text")];
    v.extend(partes.iter().map(|(n, c)| (*n, c.as_bytes())));
    pacote_com(&v, true)
}

/// `docProps/core.xml` com os dois autores.
pub fn core(criador: &str, ultimo: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<cp:coreProperties \
         xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" \
         xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:creator>{criador}</dc:creator>\
         <cp:lastModifiedBy>{ultimo}</cp:lastModifiedBy></cp:coreProperties>"
    )
}

/// `docProps/app.xml` com empresa e gerente.
pub fn app(empresa: &str, gerente: &str) -> String {
    format!(
        "<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\">\
         <Application>Programa</Application><Company>{empresa}</Company><Manager>{gerente}</Manager></Properties>"
    )
}

/// Elemento raiz `r` de um namespace, com o corpo dado (prefixo `n`).
pub fn parte(ns: &str, corpo: &str) -> String {
    format!("<n:raiz xmlns:n=\"{ns}\">{corpo}</n:raiz>")
}

/// `meta.xml` de um OpenDocument com o corpo dado.
pub fn odf_xml(corpo: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><office:document \
         xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
         xmlns:meta=\"urn:oasis:names:tc:opendocument:xmlns:meta:1.0\" \
         xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
         xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\" \
         xmlns:xlink=\"http://www.w3.org/1999/xlink\">{corpo}</office:document>"
    )
}

/// Troca todas as ocorrências de `de` por `para` (do mesmo tamanho), no ZIP já montado.
pub fn trocar(mut zip: Vec<u8>, de: &str, para: &str) -> Vec<u8> {
    assert_eq!(de.len(), para.len());
    let n = de.len();
    for i in 0..=zip.len() - n {
        if &zip[i..i + n] == de.as_bytes() {
            zip[i..i + n].copy_from_slice(para.as_bytes());
        }
    }
    zip
}

/// Liga o bit de cifra de todas as entradas, nos cabeçalhos local e central.
pub fn marcar_cifrado(mut zip: Vec<u8>) -> Vec<u8> {
    for i in 0..zip.len() - 10 {
        match &zip[i..i + 4] {
            [0x50, 0x4b, 0x03, 0x04] => zip[i + 6] |= 1,
            [0x50, 0x4b, 0x01, 0x02] => zip[i + 8] |= 1,
            _ => {}
        }
    }
    zip
}
