//! Validador `metadata` sobre documentos OOXML e OpenDocument, montados aqui.

mod comum;

use base64::Engine as _;
use comum::RepoTeste;
use comum::documentos::*;
use repoguard::conectores::Metadados;
use repoguard::conectores::metadados::formatos::{
    Achado, Falha, Formato, Tipo, formato, ler, ler_parcial,
};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::i18n::{Idioma, t};
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};

fn lido(nome: &str, bytes: &[u8]) -> Result<Vec<Achado>, Falha> {
    ler(formato(nome).expect("formato conhecido"), bytes)
}

/// Os achados `(tipo, valor)`, ordenados.
fn pares(a: &[Achado]) -> Vec<(Tipo, String)> {
    let mut v: Vec<_> = a
        .iter()
        .map(|a| (a.tipo, String::from_utf8_lossy(&a.valor).into_owned()))
        .collect();
    v.sort();
    v
}

fn autores(nomes: &[&str]) -> Vec<(Tipo, String)> {
    let mut v: Vec<_> = nomes.iter().map(|n| (Tipo::Autor, n.to_string())).collect();
    v.sort();
    v
}

fn achados(nome: &str, bytes: &[u8]) -> Vec<(Tipo, String)> {
    pares(&lido(nome, bytes).unwrap())
}

type Parcial = (Vec<(Tipo, String)>, Option<Falha>);

/// Achados e falha, sem descartar nenhum dos dois.
fn parcial(nome: &str, bytes: &[u8]) -> Parcial {
    let f = formato(nome).expect("formato conhecido");
    let (a, falha) = ler_parcial(f, std::io::Cursor::new(bytes), bytes.len() as u64);
    (pares(&a), falha)
}

fn so_core() -> String {
    core("Ana Exemplo", "")
}

fn caminho_unix() -> String {
    ["/ho", "me/", "maria"].concat()
}

#[test]
fn extensoes_de_documentos() {
    for e in [
        "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "pptx", "pptm", "potx",
        "potm", "ppsx", "PPSM",
    ] {
        assert_eq!(formato(&format!("a.{e}")), Some(Formato::Ooxml), "{e}");
    }
    for e in ["odt", "ods", "odp", "odg", "ott", "ots", "OTP"] {
        let f = formato(&format!("a.{e}"));
        assert_eq!(f, Some(Formato::OpenDocument), "{e}");
    }
    for e in ["xlsb", "doc", "xls", "ppt", "rtf", "fodt"] {
        assert_eq!(formato(&format!("a.{e}")), None, "{e}");
    }
}

#[test]
fn ooxml_propriedades() {
    let v = ooxml(&[
        ("docProps/core.xml", &core("Ana Exemplo", "Bruno Exemplo")),
        ("docProps/app.xml", &app("Firma Exemplo", "Carla Exemplo")),
    ]);
    let esperado = autores(&[
        "Ana Exemplo",
        "Bruno Exemplo",
        "Firma Exemplo",
        "Carla Exemplo",
    ]);
    for nome in ["a.docx", "a.xlsx", "a.pptx"] {
        assert_eq!(achados(nome, &v), esperado, "{nome}");
    }
}

#[test]
fn ooxml_comentarios_e_alteracoes() {
    let w = |corpo: &str| format!("<w:raiz xmlns:w=\"{NS_W}\">{corpo}</w:raiz>");
    let v = ooxml(&[
        ("word/comments.xml", &w("<w:comment w:author=\"Um\"/>")),
        (
            "word/document.xml",
            &w("<w:body><w:ins w:author=\"Dois\"/><w:del w:author=\"Três\"/></w:body>"),
        ),
        (
            "word/people.xml",
            "<w15:people xmlns:w15=\"http://schemas.microsoft.com/office/word/2012/wordml\">\
             <w15:person w15:author=\"Quatro\"/></w15:people>",
        ),
        (
            "word/glossary/document.xml",
            &w("<w:ins w:author=\"Cinco\"/>"),
        ),
        ("word/footer1.xml", &w("<w:ins w:author=\"Seis\"/>")),
    ]);
    assert_eq!(
        achados("a.docx", &v),
        autores(&["Um", "Dois", "Três", "Quatro", "Cinco", "Seis"])
    );

    let autor = |n: &str| {
        parte(
            NS_S,
            &format!("<n:authors><n:author>{n}</n:author></n:authors>"),
        )
    };
    let v = ooxml(&[
        ("xl/comments1.xml", &autor("Um")),
        // Onde o openpyxl grava.
        ("xl/comments/comment2.xml", &autor("Dois")),
        (
            "xl/persons/person.xml",
            "<personList xmlns=\"http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments\">\
             <person displayName=\"Três\"/></personList>",
        ),
        (
            "xl/revisions/revisionHeaders.xml",
            &parte(NS_S, "<n:header userName=\"Quatro\"/>"),
        ),
        (
            "xl/revisions/userNames.xml",
            &parte(NS_S, "<n:userInfo name=\"Cinco\"/>"),
        ),
    ]);
    assert_eq!(
        achados("a.xlsx", &v),
        autores(&["Um", "Dois", "Três", "Quatro", "Cinco"])
    );

    let v = ooxml(&[
        (
            "ppt/commentAuthors.xml",
            &parte(NS_P, "<n:cmAuthor name=\"Um\" initials=\"U\"/>"),
        ),
        (
            "ppt/authors.xml",
            &parte(
                "http://schemas.microsoft.com/office/powerpoint/2018/8/main",
                "<n:author name=\"Dois\"/>",
            ),
        ),
    ]);
    assert_eq!(achados("a.pptx", &v), autores(&["Um", "Dois"]));
}

#[test]
fn namespaces_estritos_sao_lidos() {
    let v = ooxml(&[
        (
            "word/comments.xml",
            "<w:comments xmlns:w=\"http://purl.oclc.org/ooxml/wordprocessingml/main\">\
             <w:comment w:author=\"Um\"/></w:comments>",
        ),
        (
            "xl/comments1.xml",
            &parte(
                "http://purl.oclc.org/ooxml/spreadsheetml/main",
                "<n:authors><n:author>Dois</n:author></n:authors>",
            ),
        ),
        (
            "docProps/app.xml",
            &parte(
                "http://purl.oclc.org/ooxml/officeDocument/extendedProperties",
                "<n:Company>Três</n:Company>",
            ),
        ),
        (
            "ppt/commentAuthors.xml",
            &parte(
                "http://purl.oclc.org/ooxml/presentationml/main",
                "<n:cmAuthor name=\"Quatro\"/>",
            ),
        ),
    ]);
    assert_eq!(
        achados("a.docx", &v),
        autores(&["Um", "Dois", "Três", "Quatro"])
    );
}

#[test]
fn opendocument() {
    let meta = odf_xml(
        "<office:meta><meta:initial-creator>Um</meta:initial-creator>\
         <dc:creator>Dois</dc:creator><meta:printed-by>Três</meta:printed-by>\
         <meta:user-defined meta:name=\"x\">valor qualquer</meta:user-defined></office:meta>",
    );
    let conteudo = odf_xml(
        "<office:body><office:annotation><dc:creator>Quatro</dc:creator></office:annotation>\
         <office:change-info><dc:creator>Cinco</dc:creator></office:change-info></office:body>",
    );
    let estilos = odf_xml("<office:annotation><dc:creator>Seis</dc:creator></office:annotation>");
    let v = odf(&[
        ("meta.xml", &meta),
        ("content.xml", &conteudo),
        ("styles.xml", &estilos),
    ]);
    for nome in ["a.odt", "a.ods", "a.odp"] {
        assert_eq!(
            achados(nome, &v),
            autores(&["Um", "Dois", "Três", "Quatro", "Cinco", "Seis"]),
            "{nome}"
        );
    }
}

#[test]
fn caminhos_em_valores_e_em_links() {
    let casa = caminho_unix();
    let meta = odf_xml(&format!(
        "<meta:user-defined meta:name=\"x\">{casa}/a</meta:user-defined>"
    ));
    let v = odf(&[("meta.xml", &meta)]);
    assert_eq!(achados("a.odt", &v), vec![(Tipo::Caminho, casa.clone())]);

    let conteudo = odf_xml(&format!(
        "<text:a xlink:href=\"file://{casa}/nota%20a.odt\">x</text:a>"
    ));
    let v = odf(&[("content.xml", &conteudo)]);
    assert_eq!(achados("a.odt", &v), vec![(Tipo::Caminho, casa.clone())]);

    let janela = ["C:/Us", "ers/maria"].concat();
    let rels = format!(
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <Relationship Id=\"r1\" Type=\"t\" Target=\"file:///{janela}/modelo.dotx\" TargetMode=\"External\"/>\
         </Relationships>"
    );
    let v = ooxml(&[("word/_rels/settings.xml.rels", &rels)]);
    assert_eq!(achados("a.docx", &v), vec![(Tipo::Caminho, janela)]);

    // Valor de autor e propriedade personalizada.
    let custom = format!("<Properties><property><v>{casa}/x</v></property></Properties>");
    let v = ooxml(&[("docProps/custom.xml", &custom)]);
    assert_eq!(achados("a.docx", &v), vec![(Tipo::Caminho, casa)]);
}

#[test]
fn propriedades_com_outro_nome_sao_achadas_pelos_rels() {
    let rels = relacoes(&format!(
        "{}<Relationship Id=\"r1\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"/meta/Nucleo.xml\"/>\
         <Relationship Id=\"r2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" Target=\"meta/app.xml\"/>",
        rel_principal("word/document.xml")
    ));
    let v = ooxml(&[
        ("_rels/.rels", &rels),
        ("meta/nucleo.xml", &so_core()),
        ("meta/app.xml", &app("Firma", "")),
    ]);
    assert_eq!(achados("a.docx", &v), autores(&["Ana Exemplo", "Firma"]));
}

#[test]
fn prefixo_de_namespace_diferente_e_lido() {
    let c = "<x:coreProperties xmlns:x=\"http://purl.org/dc/elements/1.1/\">\
             <x:creator>Ana Exemplo</x:creator></x:coreProperties>";
    let v = ooxml(&[("docProps/core.xml", c)]);
    assert_eq!(achados("a.docx", &v), autores(&["Ana Exemplo"]));
    // O mesmo nome local de outro namespace não é o autor.
    let outro = c.replace("http://purl.org/dc/elements/1.1/", "urn:outro");
    let v = ooxml(&[("docProps/core.xml", &outro)]);
    assert_eq!(achados("a.docx", &v), autores(&[]));
}

#[test]
fn autor_generico_nao_e_achado() {
    for nome in [
        "python-docx",
        "openpyxl",
        "Apache POI",
        "Microsoft Office User",
        "Unknown Author",
        "  microsoft office user ",
        "   ",
    ] {
        let v = ooxml(&[("docProps/core.xml", &core(nome, nome))]);
        assert_eq!(achados("a.docx", &v), autores(&[]), "{nome:?}");
    }
    let v = ooxml(&[("docProps/core.xml", &core("openpyxl 2", ""))]);
    assert_eq!(achados("a.docx", &v), autores(&["openpyxl 2"]));
}

/// Um XML com `mib` MiB de comentário que comprime cerca de 40 vezes.
fn recheado(mib: usize) -> Vec<u8> {
    let mut bloco = String::new();
    let mut x = 7u64;
    while bloco.len() < 200 {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        bloco.push_str(&format!("{x:016x}"));
    }
    bloco.push_str(&" ".repeat(10_000 - bloco.len()));
    format!("<a><!--{}--></a>", bloco.repeat(mib * 105)).into_bytes()
}

#[test]
fn limites() {
    let c = so_core();
    let base: (&str, &[u8]) = ("[Content_Types].xml", b"<Types/>");
    let rels = relacoes(&rel_principal("word/document.xml"));
    let raiz: (&str, &[u8]) = ("_rels/.rels", rels.as_bytes());
    let principal: (&str, &[u8]) = ("word/document.xml", b"<a/>");
    let falha = |v: &[u8]| parcial("a.docx", v).1;
    let lim = Some(Falha::NaoSuportado);

    let nomes: Vec<String> = (0..9_998).map(|i| format!("x/{i}")).collect();
    let mut muitas = vec![base, raiz, principal];
    muitas.extend(nomes.iter().map(|n| (n.as_str(), &b""[..])));
    assert_eq!(falha(&pacote_com(&muitas, false)), lim, "10.001 entradas");
    muitas.pop();
    assert_eq!(falha(&pacote_com(&muitas, false)), None, "10.000 entradas");

    let grande = vec![b' '; 33 << 20];
    let v = pacote_com(&[base, raiz, ("word/document.xml", &grande)], false);
    assert_eq!(falha(&v), lim, "entrada de 33 MiB");

    let zeros = vec![b' '; 2 << 20];
    let v = pacote_com(&[base, raiz, ("word/document.xml", &zeros)], true);
    assert_eq!(falha(&v), lim, "taxa de compressão");

    let parte = recheado(30);
    let nomes: Vec<String> = (0..5).map(|i| format!("word/p{i}.xml")).collect();
    let mut total = vec![base, raiz, principal, ("docProps/core.xml", c.as_bytes())];
    total.extend(nomes.iter().map(|n| (n.as_str(), parte.as_slice())));
    let v = pacote_com(&total, true);
    assert_eq!(
        parcial("a.docx", &v),
        (autores(&["Ana Exemplo"]), lim),
        "total descomprimido"
    );

    let nomes: Vec<String> = (0..5_001).map(|i| format!("word/p{i}.xml")).collect();
    // Com o `_rels/.rels` (lido duas vezes) e a parte principal, passam de 5.000.
    let mut partes = vec![base, raiz, principal];
    partes.extend(nomes.iter().map(|n| (n.as_str(), &b"<a/>"[..])));
    assert_eq!(falha(&pacote_com(&partes, false)), lim, "5.001 partes");
    partes.truncate(4_000);
    assert_eq!(falha(&pacote_com(&partes, false)), None, "4.000 partes");

    let dupla = pacote_com(
        &[
            base,
            raiz,
            ("docProps/core.xml", c.as_bytes()),
            ("docProps/cora.xml", c.as_bytes()),
        ],
        true,
    );
    let dupla = trocar(dupla, "docProps/cora.xml", "docProps/core.xml");
    assert_eq!(falha(&dupla), Some(Falha::Malformado), "entrada duplicada");
    for outro in ["DocProps/Core.xml", "docProps\\core.xml"] {
        let v = pacote_com(
            &[
                base,
                raiz,
                ("docProps/core.xml", c.as_bytes()),
                (outro, c.as_bytes()),
            ],
            true,
        );
        assert_eq!(falha(&v), Some(Falha::Malformado), "{outro}");
    }

    let dtd = "<!DOCTYPE a [<!ENTITY e \"x\">]><a>&e;</a>";
    assert!(lido("a.docx", &ooxml(&[("docProps/core.xml", dtd)])).is_err());
    let dtd_vazio = "<!DOCTYPE a><a/>";
    assert!(lido("a.docx", &ooxml(&[("word/document.xml", dtd_vazio)])).is_err());
}

#[test]
fn xml_hostil_e_recusado_sem_custar_caro() {
    let atributos: String = (0..70_000).map(|i| format!(" a{i}=\"\"")).collect();
    let muitos = format!("<a{atributos}/>");
    let declaracoes: String = (0..300).map(|i| format!(" xmlns:p{i}=\"u{i}\"")).collect();
    let aninhado = format!("<a{declaracoes}><b{declaracoes}/></a>");
    let uri_longa = format!("<a xmlns:p=\"{}\"/>", "u".repeat(5_000));
    let em_cascata: String = (0..400)
        .map(|i| format!("<a xmlns:p{i}=\"u\">"))
        .chain((0..400).map(|_| "</a>".to_string()))
        .collect();
    for (rotulo, xml) in [
        ("atributos", muitos),
        ("declarações", aninhado),
        ("URI", uri_longa),
        ("cascata", em_cascata),
    ] {
        let v = ooxml(&[("word/document.xml", &xml)]);
        assert_eq!(lido("a.docx", &v), Err(Falha::NaoSuportado), "{rotulo}");
    }
    // Redeclarar o mesmo prefixo em muitos irmãos é normal (imagens num documento do Word).
    let irmaos = format!("<a>{}</a>", "<b xmlns:p=\"u\" x='a>b'/>".repeat(5_000));
    let v = ooxml(&[("word/document.xml", &irmaos)]);
    assert_eq!(lido("a.docx", &v), Ok(Vec::new()));
}

#[test]
fn valor_com_elementos_dentro_nao_passa_em_silencio() {
    let meta = odf_xml("<dc:creator><text:span>Ana</text:span></dc:creator>");
    let v = odf(&[("meta.xml", &meta)]);
    assert_eq!(lido("a.odt", &v), Err(Falha::NaoSuportado));
}

#[test]
fn docx_com_senha_sai_nao_lido() {
    let mut ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    ole.resize(4096, 0);
    // Um OOXML com senha é um arquivo OLE: válido, mas não há como abrir.
    assert_eq!(lido("a.docx", &ole), Err(Falha::NaoSuportado));
    // Menos que a assinatura inteira, ou OLE com extensão de OpenDocument, é só um arquivo errado.
    assert_eq!(lido("a.docx", &ole[..7]), Err(Falha::Malformado));
    assert_eq!(lido("a.odt", &ole), Err(Falha::Malformado));
    assert_eq!(lido("a.odt", b"texto"), Err(Falha::Malformado));
}

#[test]
fn entrada_cifrada_e_opendocument_com_senha() {
    let v = marcar_cifrado(ooxml(&[("docProps/core.xml", &so_core())]));
    assert_eq!(lido("a.docx", &v), Err(Falha::NaoSuportado));

    let manifesto = "<m:manifest xmlns:m=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\">\
        <m:file-entry><m:encryption-data/></m:file-entry></m:manifest>";
    let meta = odf_xml("<dc:creator>Ana Exemplo</dc:creator>");
    let v = odf(&[
        ("META-INF/manifest.xml", manifesto),
        ("meta.xml", &meta),
        ("content.xml", "bytes cifrados"),
    ]);
    assert_eq!(
        parcial("a.odt", &v),
        (autores(&["Ana Exemplo"]), Some(Falha::NaoSuportado))
    );
}

#[test]
fn sem_a_parte_principal_nao_foi_lido() {
    let c = so_core();
    let v = pacote_com(&[("docProps/core.xml", c.as_bytes())], true);
    assert_eq!(
        parcial("a.docx", &v),
        (autores(&["Ana Exemplo"]), Some(Falha::Malformado))
    );
    let v = odf(&[("styles.xml", &odf_xml(""))]);
    assert_eq!(lido("a.odt", &v), Err(Falha::Malformado));
    // Sem `docProps` é normal.
    assert_eq!(lido("a.docx", &ooxml(&[])), Ok(Vec::new()));
}

#[test]
fn parte_quebrada_nao_apaga_o_que_foi_achado() {
    let v = ooxml(&[
        ("word/comments.xml", "<a><b></a>"),
        ("docProps/core.xml", &so_core()),
    ]);
    assert_eq!(
        parcial("a.docx", &v),
        (autores(&["Ana Exemplo"]), Some(Falha::Malformado))
    );
}

#[test]
fn utf16_e_lido_e_outra_codificacao_nao() {
    let xml = so_core().replace("UTF-8", "UTF-16");
    for le in [true, false] {
        let mut b = if le {
            vec![0xFF, 0xFE]
        } else {
            vec![0xFE, 0xFF]
        };
        for u in xml.encode_utf16() {
            b.extend(if le { u.to_le_bytes() } else { u.to_be_bytes() });
        }
        let v = ooxml_bytes(&[("docProps/core.xml", &b)], true);
        assert_eq!(achados("a.docx", &v), autores(&["Ana Exemplo"]));
    }
    let latin = so_core().replace("UTF-8", "ISO-8859-1");
    let v = ooxml(&[("docProps/core.xml", &latin)]);
    assert_eq!(lido("a.docx", &v), Err(Falha::NaoSuportado));
}

/// PNG com o chunk `tEXt` de autor.
fn png(autor: &str) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    for (tipo, dados) in [
        (b"tEXt", format!("Author\0{autor}").into_bytes()),
        (b"IEND", Vec::new()),
    ] {
        v.extend((dados.len() as u32).to_be_bytes());
        v.extend(tipo);
        v.extend(dados);
        v.extend([0; 4]);
    }
    v
}

#[test]
fn imagens_dentro_do_documento_sao_lidas() {
    let imagens = [
        ("word/media/a.png", png("Um")),
        ("xl/media/b.PNG", png("Dois")),
        ("ppt/media/c.png", png("Três")),
        ("docProps/thumbnail.png", png("Quatro")),
    ];
    let entradas: Vec<(&str, &[u8])> = imagens.iter().map(|(n, b)| (*n, b.as_slice())).collect();
    let v = ooxml_bytes(&entradas, true);
    assert_eq!(
        achados("a.docx", &v),
        autores(&["Um", "Dois", "Três", "Quatro"])
    );

    let (p, t) = (png("Um"), png("Dois"));
    let v = pacote_com(
        &[
            ("content.xml", odf_xml("").as_bytes()),
            ("Pictures/a.png", &p),
            ("Thumbnails/thumbnail.png", &t),
        ],
        true,
    );
    assert_eq!(achados("a.odt", &v), autores(&["Um", "Dois"]));

    // Imagem quebrada marca o documento, sem apagar o resto. Documento e objeto dentro do
    // documento não são abertos.
    let dentro = ooxml(&[("docProps/core.xml", &so_core())]);
    let v = ooxml_bytes(
        &[
            ("word/media/a.png", &p),
            ("word/media/b.png", b"isto nao e png"),
            ("word/media/c.docx", &dentro),
            ("word/embeddings/d.docx", &dentro),
            ("word/media/e.emf", b"qualquer"),
        ],
        true,
    );
    assert_eq!(
        parcial("a.docx", &v),
        (autores(&["Um"]), Some(Falha::Malformado))
    );
}

#[test]
fn audio_embutido_nao_apaga_autor_do_documento() {
    use comum::midia::{pai, texto_udta, video};
    let musica = video(&[pai(b"udta", &[texto_udta(b"\xA9ART", "Ana Exemplo")])]);
    let c = so_core();
    let v = ooxml_bytes(
        &[
            ("ppt/media/a.m4a", &musica),
            ("docProps/core.xml", c.as_bytes()),
        ],
        true,
    );
    assert_eq!(achados("a.pptx", &v), autores(&["Ana Exemplo"]));
}

#[test]
fn planilhas_e_textos_compartilhados_nao_sao_lidos() {
    let ruim = "<!DOCTYPE a><a/>";
    let v = ooxml(&[
        ("xl/worksheets/sheet1.xml", ruim),
        ("xl/sharedStrings.xml", ruim),
    ]);
    assert_eq!(lido("a.xlsx", &v), Ok(Vec::new()));
}

#[test]
fn validador_le_documentos_na_pasta_e_no_historico() {
    let r = RepoTeste::novo();
    let v = ooxml(&[("docProps/core.xml", &so_core())]);
    r.escrever("docs/antigo.docx", &v);
    r.commit("um");
    r.remover("docs/antigo.docx");
    r.commit("dois");
    let v = ooxml(&[("docProps/core.xml", &core("Bruno Exemplo", ""))]);
    r.escrever("novo.xlsx", &v);
    r.escrever("com-senha.docx", b"\xD0\xCF\x11\xE0 cifrado");
    let s = rodar(&r);
    let onde: Vec<_> = s
        .criticas
        .iter()
        .map(|c| (c.regra.as_str(), c.local.arquivo.clone().unwrap()))
        .collect();
    assert_eq!(
        onde,
        [
            ("metadata.author-serial-or-path", "novo.xlsx".to_string()),
            (
                "metadata.author-serial-or-path",
                "docs/antigo.docx".to_string()
            ),
        ]
    );
    assert_eq!(s.cobertura.fora.len(), 1);
    assert_eq!(s.cobertura.fora[0].motivo.chave(), "metadata.malformed");
    assert!(!s.nao_verificados.is_empty());
}

fn rodar(r: &RepoTeste) -> SaidaValidador {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    let ctx = Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    Metadados.executar(&ctx).unwrap()
}

#[test]
fn propriedades_declaradas_e_ausentes_nao_passam_em_silencio() {
    let rels = relacoes(&format!(
        "{}<Relationship Id=\"r1\" Type=\"a/metadata/core-properties\" Target=\"meta/nucleo.xml\"/>",
        rel_principal("word/document.xml")
    ));
    let v = ooxml(&[("_rels/.rels", &rels)]);
    assert_eq!(lido("a.docx", &v), Err(Falha::Malformado));
}

#[test]
fn valor_enorme_cheio_de_caminhos_nao_custa_tempo_quadratico() {
    let janela = ["C:\\Us", "ers\\maria "].concat();
    let unix = ["/ho", "me/joao "].concat();
    let valor = janela.repeat(200_000) + &unix.repeat(200_000);
    let custom = format!("<Properties><v>{valor}</v></Properties>");
    let v = ooxml_bytes(&[("docProps/custom.xml", custom.as_bytes())], false);
    let inicio = std::time::Instant::now();
    assert_eq!(lido("a.docx", &v).unwrap().len(), 2);
    assert!(inicio.elapsed().as_secs() < 20, "{:?}", inicio.elapsed());
}

#[test]
fn campos_do_office_fora_das_propriedades() {
    let janela = ["C:\\Us", "ers\\maria"].concat();
    let casa = caminho_unix();
    let workbook = format!(
        "<workbook xmlns=\"{NS_S}\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" \
         xmlns:x15ac=\"http://schemas.microsoft.com/office/spreadsheetml/2010/11/ac\">\
         <fileSharing userName=\"Um\"/><mc:AlternateContent><mc:Choice Requires=\"x15\">\
         <x15ac:absPath url=\"{janela}\\Documents\\\"/></mc:Choice></mc:AlternateContent></workbook>"
    );
    let v = ooxml(&[("xl/workbook.xml", &workbook)]);
    assert_eq!(
        achados("a.xlsx", &v),
        vec![(Tipo::Autor, "Um".into()), (Tipo::Caminho, janela.clone())]
    );

    let pivot = format!("<pivotCacheDefinition xmlns=\"{NS_S}\" refreshedBy=\"Dois\"/>");
    let v = ooxml(&[("xl/pivotCache/pivotCacheDefinition1.xml", &pivot)]);
    assert_eq!(achados("a.xlsx", &v), autores(&["Dois"]));

    for atributos in [
        format!("<connection sourceFile=\"{casa}/a.accdb\"/>"),
        format!("<connection odcFile=\"{casa}/a.odc\"/>"),
        format!("<connection><dbPr connection=\"Data Source={casa}/a.db;\"/></connection>"),
    ] {
        let x = format!("<connections xmlns=\"{NS_S}\">{atributos}</connections>");
        let v = ooxml(&[("xl/connections.xml", &x)]);
        assert_eq!(
            achados("a.xlsx", &v),
            vec![(Tipo::Caminho, casa.clone())],
            "{atributos}"
        );
    }

    let mudancas = "<pc:chgInfo xmlns:pc=\"http://schemas.microsoft.com/office/powerpoint/2013/main/command\">\
         <pc:docChgLst><pc:chgData name=\"Três\" userId=\"x\"/></pc:docChgLst></pc:chgInfo>";
    let autor = parte(NS_P, "<n:cmAuthor name=\"Quatro\"/>");
    let autor_2018 = parte(
        "http://schemas.microsoft.com/office/powerpoint/2018/8/main",
        "<n:author name=\"Cinco\"/>",
    );
    let v = ooxml(&[
        ("ppt/changesInfos/changesInfo1.xml", mudancas),
        ("ppt/commentAuthors2.xml", &autor),
        ("ppt/authors1.xml", &autor_2018),
    ]);
    assert_eq!(achados("a.pptx", &v), autores(&["Três", "Quatro", "Cinco"]));
}

#[test]
fn texto_alternativo_das_imagens() {
    let casa = caminho_unix();
    for (nome, pasta) in [
        ("a.docx", "word/document.xml"),
        ("a.pptx", "ppt/slides/slide1.xml"),
        ("a.pptx", "ppt/notesSlides/notesSlide1.xml"),
        ("a.xlsx", "xl/drawings/drawing1.xml"),
    ] {
        for elemento in ["docPr", "cNvPr"] {
            for atributo in ["descr", "title"] {
                let x = format!("<a><{elemento} {atributo}=\"{casa}/foto.png\"/></a>");
                let v = ooxml(&[(pasta, &x)]);
                assert_eq!(
                    achados(nome, &v),
                    vec![(Tipo::Caminho, casa.clone())],
                    "{pasta} {elemento} {atributo}"
                );
            }
        }
    }
}

#[test]
fn a_parte_principal_tem_de_estar_numa_pasta_conhecida() {
    let c = so_core();
    let com = |rels: &str| {
        parcial(
            "a.docx",
            &ooxml(&[
                ("_rels/.rels", rels),
                ("docProps/core.xml", &c),
                ("xl/workbook.xml", "<a/>"),
                ("ppt/p.xml", "<a/>"),
                ("outro/document.xml", "<a/>"),
            ]),
        )
    };
    let recusado = (autores(&["Ana Exemplo"]), Some(Falha::NaoSuportado));
    assert_eq!(com(&relacoes("")), recusado);
    assert_eq!(
        com(&relacoes(&rel_principal("outro/document.xml"))),
        recusado
    );
    assert_eq!(com(&relacoes(&rel_principal("word/../x/d.xml"))), recusado);
    let sem_rels = pacote_com(
        &[
            ("[Content_Types].xml", b"<Types/>"),
            ("docProps/core.xml", c.as_bytes()),
        ],
        true,
    );
    assert_eq!(parcial("a.docx", &sem_rels), recusado);
    let lido_bem = (autores(&["Ana Exemplo"]), None);
    for alvo in ["/word/document.xml", "./x/../xl/workbook.xml", "ppt\\p.xml"] {
        assert_eq!(com(&relacoes(&rel_principal(alvo))), lido_bem, "{alvo}");
    }
    let estrito = relacoes(
        "<Relationship Type=\"http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument\" \
         Target=\"word/document.xml\"/>\
         <Relationship Type=\"http://purl.oclc.org/ooxml/officeDocument/relationships/extendedProperties\" \
         Target=\"./meta/x/../app.xml\"/>",
    );
    let v = ooxml(&[
        ("_rels/.rels", &estrito),
        ("meta/app.xml", &app("Firma", "")),
    ]);
    assert_eq!(achados("a.docx", &v), autores(&["Firma"]));
}

#[test]
fn limites_nao_escondem_o_autor() {
    let autor = parte(NS_P, "<n:cmAuthor name=\"Ana Exemplo\"/>");
    let nomes: Vec<String> = (0..5_001)
        .map(|i| format!("ppt/slides/_rels/slide{i}.xml.rels"))
        .collect();
    let mut partes: Vec<(&str, &[u8])> = nomes.iter().map(|n| (n.as_str(), &b"<a/>"[..])).collect();
    let desenho = png("Bruno Exemplo");
    partes.push(("ppt/media/a.png", &desenho));
    partes.push(("ppt/commentAuthors.xml", autor.as_bytes()));
    assert_eq!(
        parcial("a.pptx", &ooxml_bytes(&partes, true)),
        (
            autores(&["Ana Exemplo", "Bruno Exemplo"]),
            Some(Falha::NaoSuportado)
        )
    );
}

#[test]
fn custo_de_prefixos_em_vigor_e_recusado() {
    let declarar = |de: usize, ate: usize| -> String {
        (de..ate).map(|i| format!(" xmlns:p{i}=\"u{i}\"")).collect()
    };
    // 250 prefixos em vigor, em dois elementos para não passar do teto de atributos.
    let com = |filhos: usize| {
        format!(
            "<a{}><a{}>{}</a></a>",
            declarar(0, 125),
            declarar(125, 250),
            "<p249:a/>".repeat(filhos)
        )
    };
    let c = so_core();
    let documento = |x: &str| {
        ooxml_bytes(
            &[
                ("word/document.xml", x.as_bytes()),
                ("docProps/core.xml", c.as_bytes()),
            ],
            false,
        )
    };
    assert_eq!(
        parcial("a.docx", &documento(&com(900_000))),
        (autores(&["Ana Exemplo"]), None)
    );
    assert_eq!(
        parcial("a.docx", &documento(&com(1_200_000))),
        (autores(&["Ana Exemplo"]), Some(Falha::NaoSuportado))
    );
    // O mesmo para atributos repetidos a conferir, sem namespace nenhum.
    let atributos: String = (0..128).map(|i| format!(" a{i}=\"\"")).collect();
    let muitos = format!("<a>{}</a>", format!("<b{atributos}/>").repeat(16_000));
    let meio = format!("<a>{}</a>", format!("<b{atributos}/>").repeat(8_000));
    let dois = |x: &str| {
        ooxml_bytes(
            &[("word/a.xml", x.as_bytes()), ("word/b.xml", x.as_bytes())],
            false,
        )
    };
    assert_eq!(lido("a.docx", &dois(&meio)), Ok(Vec::new()));
    assert_eq!(lido("a.docx", &dois(&muitos)), Err(Falha::NaoSuportado));
    // Prefixo comprido encarece cada comparação.
    let longo = format!("<a xmlns:{}=\"u\"/>", "p".repeat(100));
    let v = ooxml(&[("word/document.xml", &longo)]);
    assert_eq!(lido("a.docx", &v), Err(Falha::NaoSuportado));
}

#[test]
fn nos_e_atributos_tem_teto_no_documento_inteiro() {
    let tres = |xml: &str| {
        ooxml_bytes(
            &[
                ("word/a.xml", xml.as_bytes()),
                ("word/b.xml", xml.as_bytes()),
                ("word/c.xml", xml.as_bytes()),
            ],
            false,
        )
    };
    let nos = format!("<a>{}</a>", "<b/>".repeat(1_500_000));
    assert_eq!(lido("a.docx", &tres(&nos)), Err(Falha::NaoSuportado));
    let atributos = format!("<a>{}</a>", "<b c='' d='' e='' f='' g=''/>".repeat(300_000));
    assert_eq!(lido("a.docx", &tres(&atributos)), Err(Falha::NaoSuportado));
}

/// Diretório falso dentro do comentário do ZIP, com um byte sobrando: o crate `zip` escolhe ele, e o
/// leitor do diretório, o verdadeiro.
fn com_diretorio_falso(verdadeiro: Vec<u8>, falso: &[u8]) -> Vec<u8> {
    let mut v = verdadeiro;
    let n = v.len();
    v[n - 2..].copy_from_slice(&((falso.len() + 1) as u16).to_le_bytes());
    v.extend(falso);
    v.push(0);
    v
}

#[test]
fn diretorio_falso_no_comentario_e_malformado() {
    let rels = relacoes(&rel_principal("word/document.xml"));
    let montar = |autor: &str| {
        let c = core(autor, "");
        zip_manual(&[
            ("[Content_Types].xml", b"<Types/>", Vec::new()),
            ("_rels/.rels", rels.as_bytes(), Vec::new()),
            ("docProps/core.xml", c.as_bytes(), Vec::new()),
            ("word/document.xml", b"<a/>", Vec::new()),
        ])
    };
    assert_eq!(achados("a.docx", &montar("Ana")), autores(&["Ana"]));
    let v = com_diretorio_falso(montar("Ana"), &montar(""));
    assert_eq!(lido("a.docx", &v), Err(Falha::Malformado));
}

#[test]
fn nome_trocado_pelo_campo_extra_e_malformado() {
    let rels = relacoes(&rel_principal("word/document.xml"));
    let c = so_core();
    // Campo 0x7075 (Unicode Path): versão, CRC do nome original e o nome novo.
    let mut crc = flate2::Crc::new();
    crc.update(b"docProps/core.xml");
    let novo = b"docProps/outro.bin";
    let mut extra = 0x7075u16.to_le_bytes().to_vec();
    extra.extend((5 + novo.len() as u16).to_le_bytes());
    extra.push(1);
    extra.extend(crc.sum().to_le_bytes());
    extra.extend(novo);
    let v = zip_manual(&[
        ("[Content_Types].xml", b"<Types/>", Vec::new()),
        ("_rels/.rels", rels.as_bytes(), Vec::new()),
        ("docProps/core.xml", c.as_bytes(), extra),
        ("word/document.xml", b"<a/>", Vec::new()),
    ]);
    assert_eq!(lido("a.docx", &v), Err(Falha::Malformado));
}

#[test]
fn content_xml_do_opendocument_passa_de_32_mib() {
    let conteudo = odf_xml(&format!(
        "<office:annotation><dc:creator>Ana</dc:creator></office:annotation><!--{}-->",
        " ".repeat(40 << 20)
    ));
    let v = pacote_com(&[("content.xml", conteudo.as_bytes())], false);
    assert_eq!(achados("a.ods", &v), autores(&["Ana"]));
    let v = pacote_com(
        &[
            ("styles.xml", conteudo.as_bytes()),
            ("content.xml", b"<a/>"),
        ],
        false,
    );
    assert_eq!(lido("a.ods", &v), Err(Falha::NaoSuportado));
}

#[test]
fn busca_de_caminhos_e_atributos_por_elemento_tem_teto() {
    let valor = format!("<a><v>{}{}</v></a>", caminho_unix(), " x".repeat(12 << 20));
    let c = so_core();
    let v = ooxml_bytes(
        &[
            ("docProps/a.xml", valor.as_bytes()),
            ("docProps/b.xml", valor.as_bytes()),
            ("docProps/c.xml", valor.as_bytes()),
            ("docProps/core.xml", c.as_bytes()),
        ],
        false,
    );
    let (achados, falha) = parcial("a.docx", &v);
    assert_eq!(falha, Some(Falha::NaoSuportado));
    assert_eq!(
        achados,
        [
            autores(&["Ana Exemplo"]),
            vec![(Tipo::Caminho, caminho_unix())]
        ]
        .concat()
    );
    let atributos: String = (0..129).map(|i| format!(" a{i}=\"\"")).collect();
    let v = ooxml(&[("word/document.xml", &format!("<a{atributos}/>"))]);
    assert_eq!(lido("a.docx", &v), Err(Falha::NaoSuportado));
}

#[test]
fn muitos_pdfs_pequenos_com_referencias_esbarram_no_teto_de_trabalho() {
    // Cada referência indireta custa uma expressão nova, por menor que o PDF seja.
    let pdf: String = std::iter::once("%PDF-1.7\n".to_string())
        .chain((1..=16).map(|i| format!("/Author {i} 0 R\n{i} 0 obj (a)\n")))
        .collect();
    let com = |n: usize| {
        let nomes: Vec<String> = (0..n).map(|i| format!("word/media/{i}.pdf")).collect();
        let partes: Vec<(&str, &[u8])> =
            nomes.iter().map(|n| (n.as_str(), pdf.as_bytes())).collect();
        ooxml_bytes(&partes, true)
    };
    assert_eq!(parcial("a.docx", &com(3)), (autores(&["a"]), None));
    assert_eq!(
        parcial("a.docx", &com(200)),
        (autores(&["a"]), Some(Falha::NaoSuportado))
    );
}

/// Resultado de um documento cuja raiz aponta `alvos` como parte principal.
fn com_principais(alvos: &[&str], partes: &[(&str, &str)]) -> (Vec<(Tipo, String)>, Option<Falha>) {
    let rels = relacoes(&alvos.iter().map(|a| rel_principal(a)).collect::<String>());
    let mut v = vec![("_rels/.rels", rels.as_str())];
    v.extend_from_slice(partes);
    parcial("a.docx", &ooxml(&v))
}

fn pasta_de_trabalho(autor: &str) -> String {
    format!("<workbook xmlns=\"{NS_S}\"><fileSharing userName=\"{autor}\"/></workbook>")
}

#[test]
fn parte_principal_com_outro_numero_e_lida() {
    let x = pasta_de_trabalho("Um");
    assert_eq!(
        com_principais(&["xl/workbook2.xml"], &[("xl/workbook2.xml", &x)]),
        (autores(&["Um"]), None)
    );
}

#[test]
fn duas_partes_principais_nao_passam_em_silencio() {
    let x = format!("<w:a xmlns:w=\"{NS_W}\"><w:ins w:author=\"Um\"/></w:a>");
    for alvos in [
        ["doc/main.xml", "word/document.xml"],
        ["word/document.xml", "doc/main.xml"],
    ] {
        assert_eq!(
            com_principais(&alvos, &[("doc/main.xml", &x)]),
            (autores(&["Um"]), Some(Falha::NaoSuportado)),
            "{alvos:?}"
        );
    }
}

#[test]
fn parte_principal_com_outra_extensao_e_lida() {
    let x = format!("<w:a xmlns:w=\"{NS_W}\"><w:ins w:author=\"Um\"/></w:a>");
    for alvo in ["word/main.dat", "word/media/main.png"] {
        assert_eq!(
            com_principais(&[alvo], &[(alvo, &x)]),
            (autores(&["Um"]), None),
            "{alvo}"
        );
    }
}

#[test]
fn parte_principal_ausente_do_pacote_nao_passa_em_silencio() {
    assert_eq!(
        com_principais(&["word/outro.xml"], &[("docProps/core.xml", &so_core())]),
        (autores(&["Ana Exemplo"]), Some(Falha::NaoSuportado))
    );
}

/// JPEG com um perfil ICC de `n` bytes, repartido em segmentos APP2.
fn jpeg_com_perfil(n: usize, semente: u64) -> Vec<u8> {
    let mut x = semente;
    let perfil: Vec<u8> = (0..n)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (x >> 56) as u8
        })
        .collect();
    let mut v = vec![0xFF, 0xD8];
    for pedaco in perfil.chunks(65_000) {
        v.extend([0xFF, 0xE2]);
        v.extend((pedaco.len() as u16 + 16).to_be_bytes());
        v.extend(b"ICC_PROFILE\0\x01\x01");
        v.extend(pedaco);
    }
    v.extend([0xFF, 0xD9]);
    v
}

#[test]
fn apresentacao_com_fotos_e_perfis_de_cor_e_lida() {
    let fotos: Vec<(String, Vec<u8>)> = (0..40)
        .map(|i| {
            let nome = format!("ppt/media/image{i}.jpeg");
            (nome, jpeg_com_perfil(557 << 10, i))
        })
        .collect();
    let partes: Vec<(&str, &[u8])> = fotos
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (_, falha) = parcial("a.pptx", &ooxml_bytes(&partes, false));
    assert_eq!(falha, None);
}

// ---- notebooks do Jupyter ------------------------------------------------------------------------

/// JPEG com um APP1 EXIF que tem só o IFD de GPS (uma latitude diferente de zero).
fn jpeg_gps() -> Vec<u8> {
    let mut t = b"II*\0".to_vec();
    t.extend(8u32.to_le_bytes());
    // IFD0 em 8: só o ponteiro do IFD de GPS, em 26.
    t.extend(1u16.to_le_bytes());
    t.extend([0x25, 0x88, 4, 0]);
    t.extend(1u32.to_le_bytes());
    t.extend(26u32.to_le_bytes());
    t.extend(0u32.to_le_bytes());
    // IFD de GPS: a latitude, com os três racionais em 44.
    t.extend(1u16.to_le_bytes());
    t.extend([2, 0, 5, 0]);
    t.extend(3u32.to_le_bytes());
    t.extend(44u32.to_le_bytes());
    t.extend(0u32.to_le_bytes());
    for n in [23u32, 1, 33, 1, 7, 1] {
        t.extend(n.to_le_bytes());
    }
    let app1 = [b"Exif\0\0".as_slice(), &t].concat();
    let mut v = vec![0xFF, 0xD8, 0xFF, 0xE1];
    v.extend(((app1.len() + 2) as u16).to_be_bytes());
    v.extend(app1);
    v.extend([0xFF, 0xDA, 0, 2, 0xFF, 0xD9]);
    v
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// PNG só com a assinatura e o fim.
fn png_sem_metadados() -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n\0\0\0\0IEND".to_vec();
    v.extend([0; 4]);
    v
}

/// Notebook nbformat 4 com as células dadas (o corpo da lista, em JSON).
fn notebook(celulas: &str) -> Vec<u8> {
    format!("{{\"cells\":[{celulas}],\"metadata\":{{}},\"nbformat\":4,\"nbformat_minor\":5}}")
        .into_bytes()
}

/// Célula de código cuja saída tem o pacote MIME dado.
fn saida(pacote: &str) -> String {
    format!(
        "{{\"cell_type\":\"code\",\"source\":[],\"outputs\":[{{\"output_type\":\"display_data\",\"data\":{{{pacote}}},\"metadata\":{{}}}}]}}"
    )
}

fn imagem(mime: &str, bytes: &[u8]) -> String {
    saida(&format!("\"{mime}\":\"{}\"", b64(bytes)))
}

fn tipos_de(v: &[u8]) -> (Vec<Tipo>, Option<Falha>) {
    let (a, falha) = parcial("a.ipynb", v);
    (a.into_iter().map(|(t, _)| t).collect(), falha)
}

#[test]
fn notebook_extensao() {
    assert_eq!(formato("a.ipynb"), Some(Formato::Notebook));
    assert_eq!(formato("dir/B.IPYNB"), Some(Formato::Notebook));
    assert_eq!(Formato::Notebook.limite(), 32 * 1024 * 1024);
}

#[test]
fn notebook_imagem_com_gps() {
    let texto = b64(&jpeg_gps());
    let so_gps = (vec![Tipo::Gps], None);
    // Numa string só.
    let v = notebook(&saida(&format!("\"image/jpeg\":\"{texto}\\n\"")));
    assert_eq!(tipos_de(&v), so_gps);
    // Numa lista de linhas, sem o preenchimento do fim e com espaços.
    let linhas: Vec<String> = texto
        .trim_end_matches('=')
        .as_bytes()
        .chunks(7)
        .map(|c| format!("\" {}\\r\\n\\t\"", std::str::from_utf8(c).unwrap()))
        .collect();
    let v = notebook(&saida(&format!("\"image/jpeg\":[{}]", linhas.join(","))));
    assert_eq!(tipos_de(&v), so_gps);
    // Num anexo de célula Markdown.
    let v = notebook(&format!(
        "{{\"cell_type\":\"markdown\",\"source\":\"\",\"attachments\":{{\"foto.jpg\":{{\"image/jpeg\":\"{texto}\"}}}}}}"
    ));
    assert_eq!(tipos_de(&v), so_gps);
}

#[test]
fn notebook_tipos_mime() {
    let gps = jpeg_gps();
    for mime in [
        "image/jpg",
        "IMAGE/JPEG",
        "Image/Jpeg; charset=x ",
        "image/pjpeg",
    ] {
        let v = notebook(&imagem(mime, &gps));
        assert_eq!(tipos_de(&v), (vec![Tipo::Gps], None), "{mime}");
    }
    let autor = autores(&["Bruno Exemplo"]);
    for mime in ["image/png", "image/x-png"] {
        let v = notebook(&imagem(mime, &png("Bruno Exemplo")));
        assert_eq!(achados("a.ipynb", &v), autor, "{mime}");
    }
    let pdf = b"%PDF-1.4\n1 0 obj\n<< /Author (Bruno Exemplo) >>\nendobj\n%%EOF\n";
    let v = notebook(&imagem("application/pdf", pdf));
    assert_eq!(achados("a.ipynb", &v), autor);
    let xmp = "<dc:creator>Bruno Exemplo</dc:creator>";
    let mut webp = b"RIFF\0\0\0\0WEBPXMP ".to_vec();
    webp.extend((xmp.len() as u32).to_le_bytes());
    webp.extend(xmp.as_bytes());
    if xmp.len() % 2 == 1 {
        webp.push(0);
    }
    let riff = (webp.len() as u32 - 8).to_le_bytes();
    webp[4..8].copy_from_slice(&riff);
    let v = notebook(&imagem("image/webp", &webp));
    assert_eq!(achados("a.ipynb", &v), autor);
    let itens = [comum::midia::item_xmp(xmp)];
    for (mime, marca) in [
        ("image/heic", b"heic"),
        ("image/heif", b"mif1"),
        ("image/avif", b"avif"),
    ] {
        let v = notebook(&imagem(mime, &comum::midia::heif(marca, &itens, 0)));
        assert_eq!(achados("a.ipynb", &v), autor, "{mime}");
    }
    // Os outros tipos são texto, que o `personal-data` já lê: não são abertos.
    let v = notebook(&saida(
        "\"image/svg+xml\":\"<svg/>\",\"text/html\":[\"<b>\"],\"image/gif\":\"!!\",\"application/x\":{\"a\":[1]}",
    ));
    assert_eq!(parcial("a.ipynb", &v), (vec![], None));
}

#[test]
fn notebook_limpo() {
    let v = notebook(&format!(
        "{},{{\"cell_type\":\"markdown\",\"source\":[\"# a\"],\"metadata\":{{}}}}",
        imagem("image/png", &png_sem_metadados())
    ));
    assert_eq!(lido("a.ipynb", &v), Ok(vec![]));
    assert_eq!(lido("a.ipynb", &notebook("")), Ok(vec![]));
}

#[test]
fn notebook_invalido() {
    let bom = notebook(&imagem("image/jpeg", &jpeg_gps()));
    assert_eq!(
        lido("a.ipynb", &bom[..bom.len() - 3]),
        Err(Falha::Malformado)
    );
    assert_eq!(lido("a.ipynb", b""), Err(Falha::Malformado));
    let com_lixo = [bom.as_slice(), b"{}"].concat();
    assert_eq!(lido("a.ipynb", &com_lixo), Err(Falha::Malformado));
    for valor in [
        "\"@@@@\"",
        "\"QUJD====\"",
        "\"Q\"",
        "5",
        "null",
        "{\"a\":1}",
        "[\"QUJD\",1]",
        "[[\"QUJD\"]]",
    ] {
        let v = notebook(&saida(&format!("\"image/png\":{valor}")));
        assert_eq!(lido("a.ipynb", &v), Err(Falha::Malformado), "{valor}");
    }
    // Forma que não é a do nbformat: o que estaria ali não foi lido.
    for celulas in [
        "1",
        "{\"outputs\":{}}",
        "{\"outputs\":[1]}",
        "{\"outputs\":[{\"data\":[]}]}",
        "{\"attachments\":[]}",
        "{\"attachments\":{\"a\":\"b\"}}",
    ] {
        let v = notebook(celulas);
        assert_eq!(lido("a.ipynb", &v), Err(Falha::Malformado), "{celulas}");
    }
}

#[test]
fn notebook_de_formato_antigo_ou_sem_versao() {
    let antigo = b"{\"metadata\":{},\"nbformat\":3,\"worksheets\":[{\"cells\":[]}]}";
    assert_eq!(lido("a.ipynb", antigo), Err(Falha::NaoSuportado));
    for v in [
        "{}",
        "[]",
        "{\"cells\":[]}",
        "{\"nbformat\":4}",
        "{\"cells\":{},\"nbformat\":4}",
        "{\"cells\":[],\"nbformat\":\"4\"}",
        "{\"cells\":[],\"nbformat\":4,\"nbformat\":4}",
    ] {
        assert_eq!(lido("a.ipynb", v.as_bytes()), Err(Falha::Malformado), "{v}");
    }
    assert_eq!(
        lido("a.ipynb", b"{\"nbformat\":5,\"cells\":[]}"),
        Ok(vec![])
    );
}

#[test]
fn notebook_chaves_repetidas_nao_escondem_imagem() {
    let gps = b64(&jpeg_gps());
    let limpo = b64(&png_sem_metadados());
    let so_gps = (vec![Tipo::Gps], None);
    for pacote in [
        format!("\"image/jpeg\":\"{gps}\",\"image/jpeg\":\"{limpo}\""),
        format!("\"image/jpeg\":\"{limpo}\",\"image/jpeg\":\"{gps}\""),
    ] {
        let (tipos, _) = tipos_de(&notebook(&saida(&pacote)));
        assert_eq!(tipos, vec![Tipo::Gps], "{pacote}");
    }
    let celula = saida(&format!("\"image\\u002fjpeg\":\"{gps}\""));
    assert_eq!(tipos_de(&notebook(&celula)), so_gps);
    for v in [
        format!("{{\"cells\":[{celula}],\"cells\":[],\"nbformat\":4}}"),
        format!("{{\"cells\":[],\"cells\":[{celula}],\"nbformat\":4}}"),
        format!(
            "{{\"cells\":[{{\"outputs\":[],\"outputs\":[{{\"data\":{{}},\"data\":{{\"image/jpeg\":\"{gps}\"}}}}]}}],\"nbformat\":4}}"
        ),
    ] {
        assert_eq!(tipos_de(v.as_bytes()).0, vec![Tipo::Gps], "{v}");
    }
}

#[test]
fn notebook_autores() {
    let com = |autores: &str| {
        format!("{{\"cells\":[],\"metadata\":{{\"kernelspec\":{{\"name\":\"python3\"}},\"authors\":{autores}}},\"nbformat\":4}}")
            .into_bytes()
    };
    let v = com(
        "[{\"name\":\"Ana Exemplo\",\"x\":1},{\"name\":\"openpyxl\"},\"Bruno Exemplo\",{\"name\":\" \"}]",
    );
    assert_eq!(
        parcial("a.ipynb", &v),
        (autores(&["Ana Exemplo", "Bruno Exemplo"]), None)
    );
    let casa = caminho_unix();
    let v = com(&format!("[{{\"name\":\"python-docx {casa}/x\"}}]"));
    assert!(achados("a.ipynb", &v).contains(&(Tipo::Caminho, casa)));
    for torto in ["\"Ana\"", "[1]", "[{\"name\":[\"Ana\"]}]"] {
        assert_eq!(
            lido("a.ipynb", &com(torto)),
            Err(Falha::Malformado),
            "{torto}"
        );
    }
}

#[test]
fn notebook_do_colab_guarda_quem_rodou_a_celula() {
    let celula = |execucao: &str| {
        notebook(&format!(
            "{{\"cell_type\":\"code\",\"source\":[],\"outputs\":[],\"metadata\":{{\"id\":\"a\",\"executionInfo\":{execucao}}}}}"
        ))
    };
    let v = celula(
        "{\"status\":\"ok\",\"timestamp\":1,\"elapsed\":2,\"user_tz\":180,\"user\":{\"displayName\":\"Ana Exemplo\",\"userId\":\"1\"}}",
    );
    assert_eq!(parcial("a.ipynb", &v), (autores(&["Ana Exemplo"]), None));
    for nada in [
        "null",
        "{}",
        "{\"user\":null}",
        "{\"user\":{\"displayName\":null}}",
        "{\"user\":{\"displayName\":\"\"}}",
        "{\"user\":{\"displayName\":\"Unknown Author\"}}",
    ] {
        assert_eq!(parcial("a.ipynb", &celula(nada)), (vec![], None), "{nada}");
    }
    for torto in [
        "1",
        "{\"user\":\"Ana\"}",
        "{\"user\":{\"displayName\":[\"Ana\"]}}",
    ] {
        assert_eq!(
            lido("a.ipynb", &celula(torto)),
            Err(Falha::Malformado),
            "{torto}"
        );
    }
}

#[test]
fn notebook_imagem_ruim_nao_apaga_as_outras() {
    let gps = imagem("image/jpeg", &jpeg_gps());
    for ruim in [
        saida("\"image/png\":\"@@\""),
        imagem("image/png", b"nao e png"),
    ] {
        let v = notebook(&format!("{ruim},{gps}"));
        assert_eq!(tipos_de(&v), (vec![Tipo::Gps], Some(Falha::Malformado)));
    }
    // Imagem acima do limite de uma imagem solta.
    let mut grande = png_sem_metadados();
    grande.resize(5 * 1024 * 1024 + 1, 0);
    let v = notebook(&format!("{},{gps}", imagem("image/png", &grande)));
    assert_eq!(tipos_de(&v), (vec![Tipo::Gps], Some(Falha::NaoSuportado)));
}

#[test]
fn notebook_aninhamento_fundo_nao_derruba() {
    let fundo = format!("{}{}", "[".repeat(1_000_000), "]".repeat(1_000_000));
    let gps = imagem("image/jpeg", &jpeg_gps());
    let v = notebook(&format!("{gps},{{\"source\":{fundo}}}"));
    assert_eq!(tipos_de(&v), (vec![Tipo::Gps], None));
    let v = notebook(&saida(&format!("\"image/png\":{fundo}")));
    assert_eq!(lido("a.ipynb", &v), Err(Falha::Malformado));
}

#[test]
fn notebook_na_arvore_e_no_historico() {
    let r = RepoTeste::novo();
    r.escrever("a.ipynb", notebook(&imagem("image/jpeg", &jpeg_gps())));
    r.commit("com foto");
    r.remover("a.ipynb");
    r.escrever("b.ipynb", "{");
    r.commit("sem foto");
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    let ctx = Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    let s: SaidaValidador = Metadados.executar(&ctx).unwrap();
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    assert_eq!(s.criticas[0].regra, "metadata.gps");
    assert!(s.criticas[0].local.commit.is_some());
    assert!(!s.nao_verificados.is_empty());
}

#[test]
fn notebook_imagens_dividem_o_orcamento_do_arquivo() {
    // Cada referência indireta de um PDF custa 64 KiB de trabalho: mil PDFs passam dos 64 MiB.
    let pdf = b"%PDF-1.4\n1 0 obj\n<< /Author 2 0 R >>\nendobj\n2 0 obj\n(Ana)\nendobj\n%%EOF\n";
    let pacote = imagem("application/pdf", pdf);
    let poucos = notebook(&vec![pacote.as_str(); 100].join(","));
    assert_eq!(lido("a.ipynb", &poucos).unwrap().len(), 1);
    let muitos = notebook(&vec![pacote.as_str(); 1_100].join(","));
    assert_eq!(lido("a.ipynb", &muitos), Err(Falha::NaoSuportado));
}

#[test]
fn muitas_relacoes_principais_nao_custam_tempo_quadratico() {
    let c = so_core();
    let com = |rels: &str, extras: &[String]| {
        let mut partes: Vec<(&str, &[u8])> = vec![
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<a/>"),
            ("_rels/.rels", rels.as_bytes()),
            ("docProps/core.xml", c.as_bytes()),
        ];
        partes.extend(extras.iter().map(|n| (n.as_str(), &b""[..])));
        pacote_com(&partes, true)
    };
    let recusado = (autores(&["Ana Exemplo"]), Some(Falha::NaoSuportado));
    // Duas relações contam como duas, mesmo com o mesmo alvo, e a sem alvo também conta.
    let uma = rel_principal("word/document.xml");
    let sem_alvo = format!("<Relationship Type=\"{REL_DOCUMENTO}\"/>");
    for rels in [uma.repeat(2), format!("{uma}{sem_alvo}"), sem_alvo] {
        let v = com(&relacoes(&rels), &[]);
        assert_eq!(parcial("a.docx", &v), recusado, "{rels}");
    }
    // Cada entrada do ZIP não pode percorrer todas as relações.
    let nomes: Vec<String> = (0..9_990).map(|i| format!("x/{i}")).collect();
    let muitas = "<Relationship Type=\"".to_string() + REL_DOCUMENTO + "\" Target=\"y\"/>";
    let rels = relacoes(&muitas.repeat(100_000));
    // A referência é o mesmo documento sem as entradas: assim o limite acompanha a máquina.
    let (base, _) = medido(&com(&rels, &[]));
    let (gasto, lido) = medido(&com(&rels, &nomes));
    assert_eq!(lido, recusado);
    assert!(gasto < base * 3 + FOLGA, "{gasto:?} contra {base:?}");
}

/// Sobra, além do triplo da referência, para uma máquina carregada.
const FOLGA: std::time::Duration = std::time::Duration::from_secs(2);

fn medido(docx: &[u8]) -> (std::time::Duration, Parcial) {
    let inicio = std::time::Instant::now();
    let lido = parcial("a.docx", docx);
    (inicio.elapsed(), lido)
}

#[test]
fn muitas_partes_de_propriedades_declaradas_nao_custam_tempo_quadratico() {
    // Cada parte declarada é procurada entre as entradas.
    let nomes: Vec<String> = (0..9_990).map(|i| format!("x/{i}")).collect();
    let rels = |tipo: &str| {
        let declaradas: String = nomes[..]
            .iter()
            .map(|n| format!("<Relationship Type=\"{tipo}\" Target=\"{n}\"/>"))
            .collect();
        relacoes(&(rel_principal("word/document.xml") + &declaradas))
    };
    let documento = |rels: &str| {
        let mut partes: Vec<(&str, &[u8])> = vec![
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<a/>"),
            ("_rels/.rels", rels.as_bytes()),
        ];
        partes.extend(nomes.iter().map(|n| (n.as_str(), &b"<a/>"[..])));
        pacote_com(&partes, false)
    };
    // A diferença é pequena: vale o melhor de três tempos de cada um.
    let melhor = |docx: Vec<u8>| {
        (0..3)
            .map(|_| medido(&docx))
            .min_by_key(|(gasto, _)| *gasto)
            .unwrap()
    };
    let (base, lido) = melhor(documento(&rels("a/outra")));
    assert_eq!(lido, (vec![], None));
    let (gasto, lido) = melhor(documento(&rels("a/extended-properties")));
    assert_eq!(lido, (vec![], Some(Falha::NaoSuportado)));
    assert!(
        gasto < base * 3 / 2 + std::time::Duration::from_millis(250),
        "{gasto:?} contra {base:?}"
    );
}

// ---- prazo do conector ---------------------------------------------------------------------------

/// Roda o conector com o prazo vencendo depois de `n` conferências.
fn com_prazo(r: &RepoTeste, n: usize) -> SaidaValidador {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    let ctx = Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    let feitas = std::cell::Cell::new(0);
    repoguard::conectores::metadados::varrer_com_prazo(&ctx, &|| {
        feitas.set(feitas.get() + 1);
        feitas.get() > n
    })
}

fn achados_de(s: &SaidaValidador) -> Vec<(String, String)> {
    let mut v: Vec<_> = s
        .criticas
        .iter()
        .map(|c| (c.regra.clone(), c.local.arquivo.clone().unwrap()))
        .collect();
    v.sort();
    v
}

fn lacunas(s: &SaidaValidador) -> Vec<String> {
    s.nao_verificados
        .iter()
        .map(|n| format!("{} | {}", n.o_que.em(Idioma::En), t(Idioma::En, &n.motivo)))
        .collect()
}

#[test]
fn prazo_vencido_guarda_os_achados_e_le_antes_os_formatos_antigos() {
    let r = RepoTeste::novo();
    // Os nomes põem os documentos antes da imagem, em ordem alfabética.
    r.escrever("a.docx", ooxml(&[("docProps/core.xml", &so_core())]));
    r.escrever("b.ods", odf(&[("meta.xml", &odf_xml(""))]));
    r.commit("um");
    r.escrever("z.jpg", jpeg_gps());
    let s = com_prazo(&r, 1);
    assert_eq!(
        achados_de(&s),
        [("metadata.gps".to_string(), "z.jpg".to_string())]
    );
    assert_eq!(
        lacunas(&s),
        [
            "2 files of the working tree, and the history, not read within the time limit | timed out"
        ]
    );
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn prazo_no_historico_guarda_os_achados() {
    let r = RepoTeste::novo();
    r.escrever("foto.jpg", jpeg_gps());
    r.commit("um");
    r.remover("foto.jpg");
    r.escrever("a.docx", ooxml(&[("docProps/core.xml", &so_core())]));
    r.commit("dois");
    // A árvore e a entrada no histórico passam; o primeiro blob já não.
    let s = com_prazo(&r, 2);
    assert_eq!(achados_de(&s).len(), 1, "{:?}", s.criticas);
    assert_eq!(
        lacunas(&s),
        ["history check not finished (timed out) | timed out"]
    );
    let inteiro = com_prazo(&r, usize::MAX);
    assert_eq!(achados_de(&inteiro).len(), 2);
    assert!(lacunas(&inteiro).is_empty());
}

#[test]
fn prazo_em_qualquer_ponto_nao_inventa_nada() {
    let r = RepoTeste::novo();
    let foto = jpeg_gps();
    let sha = {
        use sha2::Digest as _;
        sha2::Sha256::digest(&foto)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    // O histórico guarda o ponteiro do LFS; a pasta, o conteúdo dele.
    let ponteiro = format!(
        "version https://git-lfs.github.com/spec/v1\noid sha256:{sha}\nsize {}\n",
        foto.len()
    );
    r.escrever("foto.jpg", ponteiro);
    r.commit("ponteiro");
    r.escrever("foto.jpg", &foto);
    let inteiro = com_prazo(&r, usize::MAX);
    assert!(lacunas(&inteiro).is_empty(), "{:?}", lacunas(&inteiro));
    for n in 0..7 {
        let s = com_prazo(&r, n);
        let l = lacunas(&s);
        assert!(!l.iter().any(|x| x.contains("LFS")), "{n}: {l:?}");
        if l.is_empty() {
            assert_eq!(achados_de(&s), achados_de(&inteiro), "{n}");
        } else {
            assert_eq!(l.len(), 1, "{n}: {l:?}");
        }
    }
    // Uma conferência antes da árvore, uma antes do histórico, uma antes do preparado, uma antes do
    // blob e uma antes do SHA-256.
    assert_eq!(lacunas(&com_prazo(&r, 4)).len(), 1);
    assert!(lacunas(&com_prazo(&r, 5)).is_empty());
}

#[test]
fn preparado_no_indice_e_lido_antes_do_historico() {
    let r = RepoTeste::novo();
    r.escrever("a.docx", ooxml(&[("docProps/core.xml", &so_core())]));
    r.commit("um");
    r.remover("a.docx");
    r.escrever("foto.jpg", [0xFF, 0xD8, 0xFF, 0xDA, 0, 2, 0xFF, 0xD9]);
    r.commit("dois");
    // Preparado com GPS e limpo no disco.
    r.escrever("foto.jpg", jpeg_gps());
    r.git(&["add", "foto.jpg"]);
    r.escrever("foto.jpg", [0xFF, 0xD8, 0xFF, 0xDA, 0, 2, 0xFF, 0xD9]);
    // A árvore, a entrada no histórico e o preparado passam; o primeiro blob do histórico já não.
    let s = com_prazo(&r, 3);
    assert_eq!(
        achados_de(&s),
        [("metadata.gps".to_string(), "foto.jpg".to_string())]
    );
    assert_eq!(s.criticas[0].local.commit.as_deref(), Some("index"));
    assert_eq!(
        lacunas(&s),
        ["history check not finished (timed out) | timed out"]
    );
    let inteiro = com_prazo(&r, usize::MAX);
    assert_eq!(achados_de(&inteiro).len(), 2);
}

#[test]
fn preparado_que_ja_esta_no_historico_sai_uma_vez_com_o_commit() {
    let r = RepoTeste::novo();
    r.escrever("foto.jpg", jpeg_gps());
    r.escrever("quebrado.jpg", "nada");
    r.commit("um");
    // O índice guarda o mesmo que o commit, e o disco não.
    r.escrever("foto.jpg", png_sem_metadados());
    r.escrever("quebrado.jpg", png_sem_metadados());
    let s = com_prazo(&r, usize::MAX);
    let gps: Vec<_> = s
        .criticas
        .iter()
        .filter(|c| c.regra == "metadata.gps")
        .collect();
    assert_eq!(gps.len(), 1, "{:?}", s.criticas);
    assert_ne!(gps[0].local.commit.as_deref(), Some("index"));
    assert!(gps[0].local.commit.is_some());
    let fora: Vec<String> = s
        .cobertura
        .fora
        .iter()
        .map(|f| f.o_que.em(Idioma::En))
        .collect();
    // Os dois da pasta (PNG com extensão .jpg é malformado) e o do commit; nada repetido do índice.
    assert_eq!(
        fora.iter().filter(|f| f.contains("index")).count(),
        0,
        "{fora:?}"
    );
    assert_eq!(s.cobertura.itens_varridos, 4, "{fora:?}");
}
