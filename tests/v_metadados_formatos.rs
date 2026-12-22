//! Leitores de metadados de PNG, JPEG, WebP e PDF, sobre arquivos sintéticos montados aqui. Caminhos de
//! usuário são montados em tempo de execução para a auto-varredura não acusar este arquivo.

use flate2::Compression;
use flate2::write::ZlibEncoder;
use repoguard::conectores::metadados::formatos::{Falha, Formato, Tipo, formato, ler};
use std::io::Write;

// ---- montadores ------------------------------------------------------------------------------

/// Um campo de IFD: tag, tipo, contagem e bytes do valor.
struct Campo(u16, u16, u32, Vec<u8>);

fn ascii(tag: u16, s: &str) -> Campo {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    Campo(tag, 2, v.len() as u32, v)
}
fn racionais(tag: u16, r: [(u32, u32); 3]) -> Campo {
    let mut v = Vec::new();
    for (n, d) in r {
        v.extend(n.to_le_bytes());
        v.extend(d.to_le_bytes());
    }
    Campo(tag, 5, 3, v)
}
fn longo(tag: u16, x: u32) -> Campo {
    Campo(tag, 4, 1, x.to_le_bytes().to_vec())
}
fn ucs2(tag: u16, s: &str) -> Campo {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    v.extend([0, 0]);
    Campo(tag, 1, v.len() as u32, v)
}

/// IFD em `base` (offset no TIFF) com os dados longos logo depois.
fn ifd(base: u32, campos: &[Campo]) -> Vec<u8> {
    let n = campos.len() as u32;
    let mut dados_off = base + 2 + 12 * n + 4;
    let mut cab = Vec::new();
    let mut dados = Vec::new();
    cab.extend((n as u16).to_le_bytes());
    for Campo(tag, tipo, cont, valor) in campos {
        cab.extend(tag.to_le_bytes());
        cab.extend(tipo.to_le_bytes());
        cab.extend(cont.to_le_bytes());
        if valor.len() <= 4 {
            let mut v = valor.clone();
            v.resize(4, 0);
            cab.extend(v);
        } else {
            cab.extend(dados_off.to_le_bytes());
            dados.extend(valor);
            if dados.len() % 2 == 1 {
                dados.push(0);
            }
            dados_off = base + 2 + 12 * n + 4 + dados.len() as u32;
        }
    }
    cab.extend(0u32.to_le_bytes());
    cab.extend(dados);
    cab
}

fn tiff(ifd0: Vec<Campo>, exif: Option<Vec<Campo>>, gps: Option<Vec<Campo>>) -> Vec<u8> {
    let montar = |p_exif: u32, p_gps: u32| {
        let mut c: Vec<Campo> = ifd0
            .iter()
            .map(|Campo(a, b, c, d)| Campo(*a, *b, *c, d.clone()))
            .collect();
        if exif.is_some() {
            c.push(longo(0x8769, p_exif));
        }
        if gps.is_some() {
            c.push(longo(0x8825, p_gps));
        }
        ifd(8, &c)
    };
    let tam0 = montar(0, 0).len() as u32;
    let p_exif = 8 + tam0;
    let b_exif = exif.as_ref().map(|e| ifd(p_exif, e)).unwrap_or_default();
    let p_gps = p_exif + b_exif.len() as u32;
    let b_gps = gps.as_ref().map(|g| ifd(p_gps, g)).unwrap_or_default();
    let mut t = b"II*\0".to_vec();
    t.extend(8u32.to_le_bytes());
    t.extend(montar(p_exif, p_gps));
    t.extend(b_exif);
    t.extend(b_gps);
    t
}

fn gps(lat: [(u32, u32); 3]) -> Vec<Campo> {
    vec![
        ascii(0x0001, "S"),
        racionais(0x0002, lat),
        ascii(0x0003, "W"),
        racionais(0x0004, [(46, 1), (38, 1), (0, 1)]),
    ]
}

fn exif_app1(t: &[u8]) -> Vec<u8> {
    let mut v = b"Exif\0\0".to_vec();
    v.extend(t);
    v
}

fn jpeg(segmentos: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8];
    for (m, dados) in segmentos {
        v.extend([0xFF, *m]);
        v.extend(((dados.len() + 2) as u16).to_be_bytes());
        v.extend(dados);
    }
    v.extend([0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0]);
    v.extend([0x12, 0x34, 0xFF, 0x00, 0x56]);
    v.extend([0xFF, 0xD9]);
    v
}

fn chunk_png(tipo: &[u8; 4], dados: &[u8]) -> Vec<u8> {
    let mut v = (dados.len() as u32).to_be_bytes().to_vec();
    v.extend(tipo);
    v.extend(dados);
    v.extend([0, 0, 0, 0]);
    v
}

fn png(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    v.extend(chunk_png(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
    for (t, d) in chunks {
        v.extend(chunk_png(t, d));
    }
    v.extend(chunk_png(b"IEND", &[]));
    v
}

fn webp(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
    let mut corpo = b"WEBP".to_vec();
    for (t, d) in chunks {
        corpo.extend(*t);
        corpo.extend((d.len() as u32).to_le_bytes());
        corpo.extend(d);
        if d.len() % 2 == 1 {
            corpo.push(0);
        }
    }
    let mut v = b"RIFF".to_vec();
    v.extend((corpo.len() as u32).to_le_bytes());
    v.extend(corpo);
    v
}

fn zlib(b: &[u8]) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn pdf(corpo: &[u8]) -> Vec<u8> {
    let mut v = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    v.extend(corpo);
    v.extend(b"\ntrailer\n<< /Root 1 0 R /Info 2 0 R >>\n%%EOF\n");
    v
}

fn caminho() -> String {
    ["C:\\Us", "ers\\fulano\\Documentos\\relatorio.docx"].concat()
}

fn xmp(miolo: &str) -> String {
    format!(
        "<?xpacket begin=\"\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?><x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
         <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
         <rdf:Description rdf:about=\"\">{miolo}</rdf:Description></rdf:RDF></x:xmpmeta>\
         <?xpacket end=\"w\"?>"
    )
}

fn tipos(f: Formato, b: &[u8]) -> Vec<Tipo> {
    let mut v: Vec<Tipo> = ler(f, b)
        .unwrap_or_else(|e| panic!("{e:?}"))
        .into_iter()
        .map(|a| a.tipo)
        .collect();
    v.sort();
    v.dedup();
    v
}

const LAT: [(u32, u32); 3] = [(23, 1), (33, 1), (1234, 100)];

// ---- testes ----------------------------------------------------------------------------------

#[test]
fn formato_pela_extensao() {
    assert_eq!(formato("a/Foto.JPG"), Some(Formato::Jpeg));
    assert_eq!(formato("b.jpeg"), Some(Formato::Jpeg));
    assert_eq!(formato("c.png"), Some(Formato::Png));
    assert_eq!(formato("d.webp"), Some(Formato::Webp));
    assert_eq!(formato("e.PDF"), Some(Formato::Pdf));
    assert_eq!(formato("f.gif"), None);
    assert_eq!(formato("png"), None);
}

#[test]
fn jpeg_exif_com_gps() {
    let t = tiff(vec![], None, Some(gps(LAT)));
    let j = jpeg(&[(0xE1, exif_app1(&t))]);
    assert_eq!(tipos(Formato::Jpeg, &j), vec![Tipo::Gps]);
}

#[test]
fn jpeg_gps_zerado_nao_acusa() {
    let zero = vec![
        racionais(0x0002, [(0, 1), (0, 1), (0, 1)]),
        racionais(0x0004, [(0, 1), (0, 1), (0, 1)]),
    ];
    let t = tiff(vec![], None, Some(zero));
    let j = jpeg(&[(0xE1, exif_app1(&t))]);
    assert!(tipos(Formato::Jpeg, &j).is_empty());
}

#[test]
fn jpeg_exif_autor_serial_e_dono() {
    let t = tiff(
        vec![ascii(0x010F, "Canon"), ascii(0x013B, "Fulano de Tal")],
        Some(vec![ascii(0xA431, "0123456789")]),
        None,
    );
    let j = jpeg(&[(0xE1, exif_app1(&t))]);
    assert_eq!(tipos(Formato::Jpeg, &j), vec![Tipo::Autor, Tipo::Serial]);
    let t = tiff(
        vec![ucs2(0x9C9D, "Fulano")],
        Some(vec![ascii(0xA430, "Fulano")]),
        None,
    );
    let j = jpeg(&[(0xE1, exif_app1(&t))]);
    assert_eq!(tipos(Formato::Jpeg, &j), vec![Tipo::Autor]);
}

#[test]
fn jpeg_exif_vazio_ou_so_camera_nao_acusa() {
    let t = tiff(
        vec![ascii(0x010F, "Canon"), ascii(0x013B, "  ")],
        Some(vec![ascii(0xA431, "")]),
        None,
    );
    let j = jpeg(&[(0xE1, exif_app1(&t)), (0xE0, b"JFIF\0\x01\x01".to_vec())]);
    assert!(tipos(Formato::Jpeg, &j).is_empty());
}

#[test]
fn jpeg_xmp_criador_e_caminho() {
    let x = xmp(&format!(
        "<dc:creator><rdf:Seq><rdf:li>Fulano</rdf:li></rdf:Seq></dc:creator>\
         <xmpMM:DerivedFrom stRef:filePath=\"{}\"/>",
        caminho()
    ));
    let mut seg = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    seg.extend(x.as_bytes());
    let j = jpeg(&[(0xE1, seg)]);
    assert_eq!(tipos(Formato::Jpeg, &j), vec![Tipo::Autor, Tipo::Caminho]);
}

#[test]
fn xmp_gps_e_serial_em_atributo() {
    let x = xmp("<rdf:Description exif:GPSLatitude=\"23,33.2N\" aux:SerialNumber=\"ABC123\"/>");
    let mut seg = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    seg.extend(x.as_bytes());
    let j = jpeg(&[(0xE1, seg)]);
    assert_eq!(tipos(Formato::Jpeg, &j), vec![Tipo::Gps, Tipo::Serial]);
    let x = xmp("<rdf:Description exif:GPSLatitude=\"0,0.0N\" dc:creator=\"\"/>");
    let mut seg = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    seg.extend(x.as_bytes());
    assert!(tipos(Formato::Jpeg, &jpeg(&[(0xE1, seg)])).is_empty());
}

#[test]
fn png_textos() {
    let p = png(&[(b"tEXt", b"Author\0Fulano".to_vec())]);
    assert_eq!(tipos(Formato::Png, &p), vec![Tipo::Autor]);
    let mut z = b"Comment\0\0".to_vec();
    z.extend(zlib(caminho().as_bytes()));
    let p = png(&[(b"zTXt", z)]);
    assert_eq!(tipos(Formato::Png, &p), vec![Tipo::Caminho]);
    let mut i = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
    i.extend(xmp("<exif:GPSLongitude>46,38.0W</exif:GPSLongitude>").as_bytes());
    let p = png(&[(b"iTXt", i)]);
    assert_eq!(tipos(Formato::Png, &p), vec![Tipo::Gps]);
    let mut ic = b"XML:com.adobe.xmp\0\x01\0\0\0".to_vec();
    ic.extend(zlib(xmp("<tiff:Artist>Fulano</tiff:Artist>").as_bytes()));
    let p = png(&[(b"iTXt", ic)]);
    assert_eq!(tipos(Formato::Png, &p), vec![Tipo::Autor]);
    let t = tiff(vec![ascii(0xC62F, "SN-1")], None, None);
    let p = png(&[(b"eXIf", t)]);
    assert_eq!(tipos(Formato::Png, &p), vec![Tipo::Serial]);
}

#[test]
fn png_idat_nunca_e_descomprimido() {
    let p = png(&[
        (b"tEXt", b"Software\0paint".to_vec()),
        (b"IDAT", b"isto nao e zlib".to_vec()),
    ]);
    assert!(tipos(Formato::Png, &p).is_empty());
}

#[test]
fn webp_exif_e_xmp() {
    let t = tiff(vec![], None, Some(gps(LAT)));
    let w = webp(&[(b"VP8 ", vec![1, 2, 3]), (b"EXIF", exif_app1(&t))]);
    assert_eq!(tipos(Formato::Webp, &w), vec![Tipo::Gps]);
    let w = webp(&[(b"EXIF", t.clone())]);
    assert_eq!(tipos(Formato::Webp, &w), vec![Tipo::Gps]);
    let w = webp(&[(b"XMP ", xmp("<tiff:Artist>F</tiff:Artist>").into_bytes())]);
    assert_eq!(tipos(Formato::Webp, &w), vec![Tipo::Autor]);
}

#[test]
fn pdf_info_autor_e_caminho_no_titulo() {
    let corpo = format!(
        "1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Author (Fulano \\(eu\\)) /Creator (Microsoft Word) \
         /Producer (x) /Title ({}) >>\nendobj\n",
        caminho().replace('\\', "\\\\")
    );
    let p = pdf(corpo.as_bytes());
    assert_eq!(tipos(Formato::Pdf, &p), vec![Tipo::Autor, Tipo::Caminho]);
}

#[test]
fn pdf_creator_e_producer_nao_sao_autor() {
    let p = pdf(
        b"2 0 obj\n<< /Creator (LaTeX with hyperref) /Producer (pdfTeX) /Author () >>\nendobj\n",
    );
    assert!(tipos(Formato::Pdf, &p).is_empty());
    let p = pdf(b"2 0 obj\n<< /Author <FEFF> >>\nendobj\n");
    assert!(tipos(Formato::Pdf, &p).is_empty());
}

#[test]
fn pdf_autor_em_hexa_utf16() {
    let p = pdf(b"2 0 obj\n<< /Author <FEFF00460075006C> >>\nendobj\n");
    assert_eq!(tipos(Formato::Pdf, &p), vec![Tipo::Autor]);
}

#[test]
fn pdf_xmp_cru_e_comprimido() {
    let x = xmp("<dc:creator><rdf:Seq><rdf:li>Fulano</rdf:li></rdf:Seq></dc:creator>");
    let corpo = format!(
        "3 0 obj\n<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n{x}\nendstream\nendobj\n",
        x.len()
    );
    assert_eq!(
        tipos(Formato::Pdf, &pdf(corpo.as_bytes())),
        vec![Tipo::Autor]
    );

    let z = zlib(xmp("<exif:GPSLatitude>23,33.2S</exif:GPSLatitude>").as_bytes());
    let mut corpo = format!(
        "3 0 obj\n<< /Type /Metadata /Subtype /XML /Filter /FlateDecode /Length {} >>\nstream\n",
        z.len()
    )
    .into_bytes();
    corpo.extend(&z);
    corpo.extend(b"\nendstream\nendobj\n");
    assert_eq!(tipos(Formato::Pdf, &pdf(&corpo)), vec![Tipo::Gps]);
}

#[test]
fn pdf_info_dentro_de_objstm() {
    let z = zlib(b"2 0 << /Author (Fulano) >>");
    let mut corpo = format!(
        "5 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter [/FlateDecode] /Length {} >>\nstream\r\n",
        z.len()
    )
    .into_bytes();
    corpo.extend(&z);
    corpo.extend(b"\r\nendstream\nendobj\n");
    assert_eq!(tipos(Formato::Pdf, &pdf(&corpo)), vec![Tipo::Autor]);
}

#[test]
fn pdf_conteudo_e_imagem_nao_sao_lidos() {
    let mut corpo =
        b"4 0 obj\n<< /Type /XObject /Subtype /Image /Filter /DCTDecode /Length 5 >>\nstream\n"
            .to_vec();
    corpo.extend([0xFF, 0xD8, 0x00, 0x01, 0x02]);
    corpo.extend(b"\nendstream\nendobj\n");
    let z = zlib(b"BT (texto) Tj ET");
    corpo.extend(b"6 0 obj\n<< /Length 9 /Filter /FlateDecode >>\nstream\n");
    corpo.extend(&z);
    corpo.extend(b"\nendstream\nendobj\n");
    assert!(tipos(Formato::Pdf, &pdf(&corpo)).is_empty());
}

#[test]
fn pdf_cifrado_ou_filtro_desconhecido_nao_e_suportado() {
    let p = pdf(b"2 0 obj\n<< /Author (x) >>\nendobj\n9 0 obj\n<< /Encrypt 8 0 R >>\nendobj\n");
    assert_eq!(ler(Formato::Pdf, &p), Err(Falha::NaoSuportado));
    let corpo =
        b"3 0 obj\n<< /Type /Metadata /Filter /LZWDecode /Length 3 >>\nstream\nabc\nendstream\nendobj\n";
    assert_eq!(ler(Formato::Pdf, &pdf(corpo)), Err(Falha::NaoSuportado));
}

#[test]
fn malformados_viram_falha_sem_panico() {
    assert_eq!(
        ler(
            Formato::Png,
            b"version https://git-lfs.github.com/spec/v1\n"
        ),
        Err(Falha::Malformado)
    );
    assert_eq!(ler(Formato::Jpeg, b"nao e jpeg"), Err(Falha::Malformado));
    assert_eq!(
        ler(Formato::Webp, b"RIFF\xff\xff\xff\xffWEBP"),
        Err(Falha::Malformado)
    );
    assert_eq!(ler(Formato::Pdf, b"texto qualquer"), Err(Falha::Malformado));
    let mut z = b"Comment\0\0".to_vec();
    z.extend(b"zlib quebrado");
    assert_eq!(
        ler(Formato::Png, &png(&[(b"zTXt", z)])),
        Err(Falha::Malformado)
    );
    let mut t = b"II*\0".to_vec();
    t.extend(9999u32.to_le_bytes());
    assert_eq!(
        ler(Formato::Jpeg, &jpeg(&[(0xE1, exif_app1(&t))])),
        Err(Falha::Malformado)
    );
}

#[test]
fn todo_prefixo_de_um_arquivo_valido_termina_sem_panico() {
    let t = tiff(
        vec![ascii(0x013B, "Fulano")],
        Some(vec![ascii(0xA431, "1")]),
        Some(gps(LAT)),
    );
    let x = xmp("<tiff:Artist>F</tiff:Artist>");
    let mut seg = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    seg.extend(x.as_bytes());
    let casos = [
        (Formato::Jpeg, jpeg(&[(0xE1, exif_app1(&t)), (0xE1, seg)])),
        (
            Formato::Png,
            png(&[(b"eXIf", t.clone()), (b"tEXt", b"Author\0F".to_vec())]),
        ),
        (Formato::Webp, webp(&[(b"EXIF", t.clone())])),
        (
            Formato::Pdf,
            pdf(b"2 0 obj\n<< /Author (F) >>\nendobj\n3 0 obj\n<< /Type /Metadata >>\nstream\nx\nendstream\n"),
        ),
    ];
    for (f, b) in casos {
        assert!(!ler(f, &b).unwrap().is_empty(), "{f:?}");
        for n in 0..b.len() {
            let _ = ler(f, &b[..n]);
        }
        // Bytes trocados também não derrubam o leitor.
        for i in (0..b.len()).step_by(3) {
            let mut c = b.clone();
            c[i] ^= 0xA5;
            let _ = ler(f, &c);
        }
    }
}

fn rapido(f: Formato, b: &[u8]) -> Result<Vec<Tipo>, Falha> {
    let ini = std::time::Instant::now();
    let r = ler(f, b).map(|v| v.into_iter().map(|a| a.tipo).collect());
    let gasto = ini.elapsed();
    assert!(gasto.as_secs_f64() < 2.0, "levou {gasto:?}");
    r
}

#[test]
fn pdf_com_strings_aninhadas_e_linear() {
    let mut p = b"%PDF-1.4\n".to_vec();
    p.extend(b"/Title (".repeat(110_000));
    p.extend(b")".repeat(110_000));
    // Termina rápido; pode ler ou desistir como não suportado, nunca estourar o tempo.
    let _ = rapido(Formato::Pdf, &p);
}

#[test]
fn pdf_com_xmp_sem_fechamento_e_linear() {
    let mut p = b"%PDF-1.4\n".to_vec();
    p.extend(b"<x:xmpmeta</x:xapmeta>".repeat(40_000));
    let _ = rapido(Formato::Pdf, &p);
    let mut p = b"%PDF-1.4\n".to_vec();
    p.extend(b"<x:xapmeta<x:xmpmeta ".repeat(40_000));
    let _ = rapido(Formato::Pdf, &p);
}

#[test]
fn pdf_xapmeta_antes_de_xmpmeta_e_lido() {
    let antigo = "<x:xapmeta><dc:creator>Fulano</dc:creator></x:xapmeta>";
    let novo = "<x:xmpmeta><exif:GPSLatitude>23,33.2S</exif:GPSLatitude></x:xmpmeta>";
    let p = pdf(format!("{antigo}\n{novo}\n").as_bytes());
    assert_eq!(tipos(Formato::Pdf, &p), vec![Tipo::Gps, Tipo::Autor]);
}

#[test]
fn pdf_autor_indireto_e_resolvido_ou_nao_suportado() {
    let p = pdf(b"2 0 obj\n<< /Author 12 0 R >>\nendobj\n12 0 obj\n(Fulano)\nendobj\n");
    assert_eq!(tipos(Formato::Pdf, &p), vec![Tipo::Autor]);
    let p = pdf(b"2 0 obj\n<< /Author 12 0 R >>\nendobj\n");
    assert_eq!(ler(Formato::Pdf, &p), Err(Falha::NaoSuportado));
}

#[test]
fn caminho_em_qualquer_trecho_de_texto_das_imagens() {
    let c = caminho();
    // JPEG: APP13 (IPTC) e APP2 (ICC).
    let j = jpeg(&[(0xED, [b"Photoshop 3.0\0".as_slice(), c.as_bytes()].concat())]);
    assert_eq!(tipos(Formato::Jpeg, &j), vec![Tipo::Caminho]);
    let j = jpeg(&[(0xE2, [b"ICC_PROFILE\0".as_slice(), c.as_bytes()].concat())]);
    assert_eq!(tipos(Formato::Jpeg, &j), vec![Tipo::Caminho]);
    // PNG: chunk privado que não é de texto.
    let p = png(&[(b"prVt", c.as_bytes().to_vec())]);
    assert_eq!(tipos(Formato::Png, &p), vec![Tipo::Caminho]);
    // WebP: chunk ICCP.
    let w = webp(&[(b"ICCP", c.as_bytes().to_vec())]);
    assert_eq!(tipos(Formato::Webp, &w), vec![Tipo::Caminho]);
    // EXIF: XPComment em UCS-2.
    let t = tiff(vec![ucs2(0x9C9C, &c)], None, None);
    let j = jpeg(&[(0xE1, exif_app1(&t))]);
    assert_eq!(tipos(Formato::Jpeg, &j), vec![Tipo::Caminho]);
}

/// Muitos streams `/Metadata` que dividem o mesmo `endstream` distante: cada um relê o mesmo trecho.
fn pdf_com_endstream_compartilhado(streams: usize, miolo: &[u8]) -> Vec<u8> {
    let mut c = Vec::new();
    for i in 0..streams {
        c.extend(format!("{} 0 obj\n<< /Type /Metadata >>\nstream\n", i + 3).bytes());
    }
    c.extend(miolo);
    c.extend(b"\nendstream\nendobj\n");
    pdf(&c)
}

#[test]
fn pdf_streams_sobrepostos_gastam_o_orcamento() {
    let p = pdf_com_endstream_compartilhado(200, &vec![b'a'; 1_500_000]);
    assert_eq!(ler(Formato::Pdf, &p), Err(Falha::NaoSuportado));
}

#[test]
fn pdf_achados_repetidos_ou_demais_nao_acumulam() {
    let miolo: String = (0..2_000)
        .map(|i| format!("<dc:creator>Fulano {i}</dc:creator><dc:creator>Fulano</dc:creator>"))
        .collect();
    let p = pdf_com_endstream_compartilhado(20, miolo.as_bytes());
    let a = ler(Formato::Pdf, &p).unwrap();
    assert!(!a.is_empty() && a.len() <= 256, "{}", a.len());
}

#[test]
fn exif_com_entradas_sobrepostas_gasta_o_orcamento() {
    // 600 entradas de texto apontando para o mesmo bloco de 500 KB.
    let n = 600u16;
    let inicio = 8 + 2 + 12 * u32::from(n) + 4;
    let tam = 500_000u32;
    let mut t = b"II*\0".to_vec();
    t.extend(8u32.to_le_bytes());
    t.extend(n.to_le_bytes());
    for _ in 0..n {
        t.extend(0x010Eu16.to_le_bytes());
        t.extend(2u16.to_le_bytes());
        t.extend(tam.to_le_bytes());
        t.extend(inicio.to_le_bytes());
    }
    t.extend(0u32.to_le_bytes());
    t.extend(vec![b'a'; tam as usize]);
    assert_eq!(
        ler(Formato::Png, &png(&[(b"eXIf", t), (b"IEND", Vec::new())])),
        Err(Falha::NaoSuportado)
    );
}
