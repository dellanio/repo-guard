//! Validador `metadata` sobre documentos OOXML e OpenDocument, montados aqui.

mod comum;

use comum::RepoTeste;
use comum::documentos::*;
use repoguard::conectores::Metadados;
use repoguard::conectores::metadados::formatos::{
    Achado, Falha, Formato, Tipo, formato, ler, ler_parcial,
};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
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

/// Achados e falha, sem descartar nenhum dos dois.
fn parcial(nome: &str, bytes: &[u8]) -> (Vec<(Tipo, String)>, Option<Falha>) {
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
    let rels = "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"r1\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"/meta/Nucleo.xml\"/>\
        <Relationship Id=\"r2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" Target=\"meta/app.xml\"/>\
        </Relationships>";
    let v = ooxml(&[
        ("_rels/.rels", rels),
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
    let falha = |v: &[u8]| parcial("a.docx", v).1;
    let lim = Some(Falha::NaoSuportado);

    let nomes: Vec<String> = (0..10_000).map(|i| format!("x/{i}")).collect();
    let mut muitas = vec![base];
    muitas.extend(nomes.iter().map(|n| (n.as_str(), &b""[..])));
    assert_eq!(falha(&pacote_com(&muitas, false)), lim, "10.001 entradas");
    muitas.pop();
    assert_eq!(falha(&pacote_com(&muitas, false)), None, "10.000 entradas");

    let grande = vec![b' '; 33 << 20];
    let v = pacote_com(&[base, ("word/document.xml", &grande)], false);
    assert_eq!(falha(&v), lim, "entrada de 33 MiB");

    let zeros = vec![b' '; 2 << 20];
    let v = pacote_com(&[base, ("word/document.xml", &zeros)], true);
    assert_eq!(falha(&v), lim, "taxa de compressão");

    let parte = recheado(30);
    let nomes: Vec<String> = (0..5).map(|i| format!("word/p{i}.xml")).collect();
    let mut total = vec![base, ("docProps/core.xml", c.as_bytes())];
    total.extend(nomes.iter().map(|n| (n.as_str(), parte.as_slice())));
    let v = pacote_com(&total, true);
    assert_eq!(
        parcial("a.docx", &v),
        (autores(&["Ana Exemplo"]), lim),
        "total descomprimido"
    );

    let nomes: Vec<String> = (0..1_001).map(|i| format!("word/p{i}.xml")).collect();
    let mut partes = vec![base];
    partes.extend(nomes.iter().map(|n| (n.as_str(), &b"<a/>"[..])));
    assert_eq!(falha(&pacote_com(&partes, false)), lim, "1.001 partes");

    let dupla = pacote_com(
        &[
            base,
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
    assert_eq!(lido("a.docx", &ole), Err(Falha::Malformado));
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
        let v = pacote_com(
            &[
                ("[Content_Types].xml", b"<Types/>"),
                ("docProps/core.xml", &b),
            ],
            true,
        );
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
    let base: (&str, &[u8]) = ("[Content_Types].xml", b"<Types/>");
    let imagens = [
        ("word/media/a.png", png("Um")),
        ("xl/media/b.PNG", png("Dois")),
        ("ppt/media/c.png", png("Três")),
        ("docProps/thumbnail.png", png("Quatro")),
    ];
    let mut entradas = vec![base];
    entradas.extend(imagens.iter().map(|(n, b)| (*n, b.as_slice())));
    let v = pacote_com(&entradas, true);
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
    let v = pacote_com(
        &[
            base,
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
    let v = pacote_com(
        &[
            ("[Content_Types].xml", b"<Types/>"),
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
    let rels = "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"r1\" Type=\"a/metadata/core-properties\" Target=\"meta/nucleo.xml\"/>\
        </Relationships>";
    let v = ooxml(&[("_rels/.rels", rels)]);
    assert_eq!(lido("a.docx", &v), Err(Falha::Malformado));
}

#[test]
fn valor_enorme_cheio_de_caminhos_nao_custa_tempo_quadratico() {
    let janela = ["C:\\Us", "ers\\maria "].concat();
    let unix = ["/ho", "me/joao "].concat();
    let valor = janela.repeat(200_000) + &unix.repeat(200_000);
    let custom = format!("<Properties><v>{valor}</v></Properties>");
    let v = pacote_com(
        &[
            ("[Content_Types].xml", b"<Types/>"),
            ("docProps/custom.xml", custom.as_bytes()),
        ],
        false,
    );
    let inicio = std::time::Instant::now();
    assert_eq!(lido("a.docx", &v).unwrap().len(), 2);
    assert!(inicio.elapsed().as_secs() < 20, "{:?}", inicio.elapsed());
}
