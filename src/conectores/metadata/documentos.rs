//! Leitor de metadados de documentos Office (OOXML) e OpenDocument: autores, empresa e gerente,
//! autores de comentários e de alterações controladas, caminhos em vínculos e os metadados das imagens
//! guardadas dentro. O texto do documento, as planilhas e os documentos embutidos não são lidos.
//!
//! O arquivo é um ZIP que veio de fora: entradas, tamanho, taxa de compressão, total descomprimido,
//! número de partes XML, nós e atributos têm teto; o XML é aceito sem DTD e passa antes por uma
//! conferência que barra o que custaria caro demais ao analisador. Autores são lidos primeiro, para um
//! teto não os esconder, e uma parte que falha não apaga o que as outras mostraram.

use super::formatos::{Coletor, Falha, Formato, embutido, formato};
use crate::zip_seguro::{ErroZip, entradas_do_diretorio, ler_entrada};
use roxmltree::{Document, Node, ParsingOptions};
use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use zip::ZipArchive;

/// Assinatura dos arquivos OLE (Compound File).
const OLE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const LIMITE_ENTRADAS: usize = 10_000;
const LIMITE_ENTRADA: u64 = 32 << 20;
/// Soma do que as entradas lidas descomprimem.
const LIMITE_TOTAL: u64 = 128 << 20;
const LIMITE_PARTES: usize = 5_000;
const LIMITE_NOS: u32 = 2_000_000;

// O analisador de XML tem passos quadráticos em atributos e em declarações de namespace.
const LIMITE_ATRIBUTOS: usize = 128;
/// Declarações de namespace em vigor num mesmo ponto, e no XML inteiro.
const LIMITE_EM_VIGOR: usize = 256;
const LIMITE_DECLARACOES: usize = 20_000;
const LIMITE_URI: usize = 256;
const LIMITE_PREFIXO: usize = 64;
// Tetos do documento inteiro: o tempo do analisador cresce com eles.
const LIMITE_NOS_DOCUMENTO: u64 = 4_000_000;
const LIMITE_ATRIBUTOS_DOCUMENTO: u64 = 3_000_000;
/// Comparações do analisador, por elemento: (1 + atributos) × declarações de namespace em vigor, para
/// achar os prefixos, mais atributos² / 2, para achar atributo repetido.
const LIMITE_CUSTO: u64 = 250_000_000;
/// Texto em que se procuram caminhos, contando o dos metadados das imagens.
pub(super) const LIMITE_BUSCA: usize = 64 << 20;
/// Trabalho somado dos leitores das imagens e mídias guardadas.
pub(super) const LIMITE_TRABALHO_EMBUTIDO: u64 = 64 << 20;

const DC: &str = "http://purl.org/dc/elements/1.1/";
const CP: &str = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties";
const PROPRIEDADES: [&str; 2] = [
    "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
    "http://purl.oclc.org/ooxml/officeDocument/extendedProperties",
];
const WORD: [&str; 3] = [
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "http://purl.oclc.org/ooxml/wordprocessingml/main",
    "http://schemas.microsoft.com/office/word/2012/wordml",
];
const PLANILHA: [&str; 2] = [
    "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "http://purl.oclc.org/ooxml/spreadsheetml/main",
];
const PESSOAS: &str = "http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments";
const APRESENTACAO: [&str; 2] = [
    "http://schemas.openxmlformats.org/presentationml/2006/main",
    "http://purl.oclc.org/ooxml/presentationml/main",
];
const APRESENTACAO_2018: &str = "http://schemas.microsoft.com/office/powerpoint/2018/8/main";
const APRESENTACAO_MUDANCAS: &str =
    "http://schemas.microsoft.com/office/powerpoint/2013/main/command";
const CAMINHO_ABSOLUTO: &str = "http://schemas.microsoft.com/office/spreadsheetml/2010/11/ac";
const REL_PRINCIPAL: [&str; 2] = [
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument",
];
const RELACOES: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const ODF_META: &str = "urn:oasis:names:tc:opendocument:xmlns:meta:1.0";
const ODF_MANIFESTO: &str = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
const XLINK: &str = "http://www.w3.org/1999/xlink";

fn do_zip(e: ErroZip) -> Falha {
    match e {
        ErroZip::Malformado(_) => Falha::Malformado,
        ErroZip::Limite(_) | ErroZip::NaoSuportado(_) => Falha::NaoSuportado,
    }
}

struct Entrada {
    indice: usize,
    /// No OOXML, sem diferenciar maiúsculas e com `/`, como o Office compara.
    nome: String,
    tamanho: u64,
    comprimido: u64,
    cifrada: bool,
}

fn normalizar(nome: &str, ooxml: bool) -> String {
    if ooxml {
        nome.replace('\\', "/")
            .trim_start_matches('/')
            .to_ascii_lowercase()
    } else {
        nome.to_string()
    }
}

/// O que o analisador de XML já recebeu neste documento.
#[derive(Clone, Copy, Default)]
struct Gasto {
    nos: u64,
    atributos: u64,
    custo: u64,
}

struct Leitor<'a, R> {
    zip: ZipArchive<R>,
    c: &'a mut Coletor,
    total: u64,
    partes: usize,
    gasto: Gasto,
    falha: Option<Falha>,
}

impl<R: Read + Seek> Leitor<'_, R> {
    /// Guarda a primeira falha; a leitura do resto continua.
    fn anotar(&mut self, f: Falha) {
        self.falha.get_or_insert(f);
    }

    fn entrada(&mut self, e: &Entrada, limite: u64) -> Option<Vec<u8>> {
        // Cobrado antes de ler, para uma entrada que falha também contar; o comprimido entra na conta
        // porque várias entradas podem apontar para os mesmos bytes.
        let custo = e.tamanho.max(e.comprimido);
        if e.cifrada || e.tamanho > limite || custo > LIMITE_TOTAL - self.total {
            self.anotar(Falha::NaoSuportado);
            return None;
        }
        self.total += custo;
        match ler_entrada(&mut self.zip, e.indice, limite) {
            Ok(b) => Some(b),
            Err(erro) => {
                self.anotar(do_zip(erro));
                None
            }
        }
    }

    /// Uma parte XML, já conferida e analisada, entregue a `ver`.
    fn xml(&mut self, e: &Entrada, limite: u64, ver: impl FnOnce(&mut Self, &Document)) {
        self.partes += 1;
        if self.partes > LIMITE_PARTES {
            self.anotar(Falha::NaoSuportado);
            return;
        }
        let Some(bytes) = self.entrada(e, limite) else {
            return;
        };
        let texto = match decodificar(&bytes) {
            Ok(t) => t,
            Err(f) => return self.anotar(f),
        };
        // Só o que é aceito entra na conta: uma parte recusada não tira as menores que vêm depois.
        let Some(gasto) = conferir(&texto, self.gasto) else {
            return self.anotar(Falha::NaoSuportado);
        };
        self.gasto = gasto;
        let opcoes = ParsingOptions {
            allow_dtd: false,
            nodes_limit: LIMITE_NOS,
            ..ParsingOptions::default()
        };
        match Document::parse_with_options(&texto, opcoes) {
            Ok(d) => ver(self, &d),
            Err(erro) => self.anotar(match erro {
                roxmltree::Error::DtdDetected
                | roxmltree::Error::NodesLimitReached
                | roxmltree::Error::AttributesLimitReached
                | roxmltree::Error::NamespacesLimitReached => Falha::NaoSuportado,
                _ => Falha::Malformado,
            }),
        }
    }

    /// Texto de um elemento de valor. Com elementos dentro, o leitor não sabe o que o valor é.
    fn texto(&mut self, n: Node) -> String {
        if n.children().any(|f| f.is_element()) {
            self.anotar(Falha::NaoSuportado);
        }
        n.children()
            .filter(Node::is_text)
            .filter_map(|f| f.text())
            .collect()
    }

    /// Autores e vínculos, pelo namespace e pelo nome local, em qualquer parte.
    fn metadados(&mut self, d: &Document) {
        for n in d.descendants().filter(Node::is_element) {
            let ns = n.tag_name().namespace().unwrap_or_default();
            let nome = n.tag_name().name();
            for a in n.attributes() {
                let ans = a.namespace().unwrap_or_default();
                match a.name() {
                    "author" if WORD.contains(&ans) => self.c.autor(a.value()),
                    "href" if ans == XLINK && resto_de_file(a.value()).is_some() => {
                        endereco(self.c, a.value());
                    }
                    "displayName" if ns == PESSOAS && nome == "person" => self.c.autor(a.value()),
                    "userName" if PLANILHA.contains(&ns) => self.c.autor(a.value()),
                    "name" if PLANILHA.contains(&ns) && nome == "userInfo" => {
                        self.c.autor(a.value())
                    }
                    "name" if APRESENTACAO.contains(&ns) && nome == "cmAuthor" => {
                        self.c.autor(a.value());
                    }
                    "name" if ns == APRESENTACAO_2018 && nome == "author" => {
                        self.c.autor(a.value())
                    }
                    "name" if ns == APRESENTACAO_MUDANCAS && nome == "chgData" => {
                        self.c.autor(a.value());
                    }
                    "refreshedBy" if PLANILHA.contains(&ns) => self.c.autor(a.value()),
                    "url" if ns == CAMINHO_ABSOLUTO && nome == "absPath" => {
                        endereco(self.c, a.value());
                    }
                    "sourceFile" | "connection" | "odcFile" if PLANILHA.contains(&ns) => {
                        endereco(self.c, a.value());
                    }
                    // Texto alternativo das imagens: costuma guardar o caminho do arquivo inserido.
                    "descr" | "title" if matches!(nome, "docPr" | "cNvPr") => {
                        endereco(self.c, a.value());
                    }
                    _ => {}
                }
            }
            let e_autor = match nome {
                "creator" => ns == DC,
                "lastModifiedBy" => ns == CP,
                "Company" | "Manager" => PROPRIEDADES.contains(&ns),
                "initial-creator" | "printed-by" => ns == ODF_META,
                "author" => {
                    PLANILHA.contains(&ns)
                        && n.parent_element()
                            .is_some_and(|p| p.tag_name().name() == "authors")
                }
                _ => false,
            };
            if e_autor {
                let v = self.texto(n);
                self.c.autor(&v);
            }
        }
    }

    /// Numa parte de propriedades, todo valor pode guardar um caminho.
    fn todos_os_valores(&mut self, d: &Document) {
        for n in d.descendants() {
            if n.is_text() {
                endereco(self.c, n.text().unwrap_or_default());
            }
            for a in n.attributes() {
                endereco(self.c, a.value());
            }
        }
    }
}

/// O que vem depois de `file:`, se o valor for um endereço desse tipo.
fn resto_de_file(v: &str) -> Option<&str> {
    let v = v.trim_start();
    v.get(..5)
        .filter(|p| p.eq_ignore_ascii_case("file:"))
        .map(|_| &v[5..])
}

/// Desfaz o `%XX` de um endereço.
fn sem_porcentagem(v: &[u8]) -> Vec<u8> {
    let hexa = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let mut saida = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        match (v[i], hexa(v.get(i + 1)), hexa(v.get(i + 2))) {
            (b'%', Some(a), Some(b)) => {
                saida.push((a * 16 + b) as u8);
                i += 3;
            }
            (outro, ..) => {
                saida.push(outro);
                i += 1;
            }
        }
    }
    saida
}

/// Procura caminhos num valor. Num `file:`, o detector precisa do caminho sem o esquema.
fn endereco(c: &mut Coletor, v: &str) {
    let Some(resto) = resto_de_file(v) else {
        c.caminhos(v.as_bytes());
        return;
    };
    let decodificado = sem_porcentagem(resto.as_bytes());
    let mut caminho = decodificado.as_slice();
    while let [b'/' | b'\\', depois @ ..] = caminho {
        caminho = depois;
    }
    caminho = caminho.strip_prefix(b"localhost/").unwrap_or(caminho);
    match caminho {
        [_, b':', ..] => c.caminhos(caminho),
        _ => c.caminhos(&[b"/", caminho].concat()),
    }
}

/// O XML em UTF-8. UTF-16 com BOM é convertido; outra codificação declarada não é aberta.
fn decodificar(b: &[u8]) -> Result<Cow<'_, str>, Falha> {
    let utf16 = |resto: &[u8], converter: fn([u8; 2]) -> u16| {
        let (pares, sobra) = resto.as_chunks::<2>();
        let unidades: Vec<u16> = pares.iter().map(|p| converter(*p)).collect();
        match String::from_utf16(&unidades) {
            Ok(t) if sobra.is_empty() => Ok(Cow::Owned(t)),
            _ => Err(Falha::Malformado),
        }
    };
    let (texto, aceitas): (Cow<str>, &[&str]) = match b {
        [0xFF, 0xFE, resto @ ..] => (utf16(resto, u16::from_le_bytes)?, &["utf-16", "utf-16le"]),
        [0xFE, 0xFF, resto @ ..] => (utf16(resto, u16::from_be_bytes)?, &["utf-16", "utf-16be"]),
        _ => {
            let b = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b);
            let t = std::str::from_utf8(b).map_err(|_| Falha::Malformado)?;
            (Cow::Borrowed(t), &["utf-8", "utf8", "us-ascii", "ascii"])
        }
    };
    let declarada = texto
        .strip_prefix("<?xml")
        .and_then(|t| t.split_once("?>"))
        .and_then(|(declaracao, _)| declaracao.split_once("encoding"))
        .and_then(|(_, depois)| depois.split(['"', '\'']).nth(1));
    match declarada {
        Some(d) if !aceitas.iter().any(|a| d.eq_ignore_ascii_case(a)) => Err(Falha::NaoSuportado),
        _ => Ok(texto),
    }
}

/// Uma passada pelas tags, antes do analisador: atributos por elemento, declarações de namespace (em
/// vigor e no total), tamanho dos prefixos e das URIs, e o que o documento já gastou em nós, atributos e
/// comparações de prefixo. Devolve o gasto com esta parte, ou `None` se ela passa de um teto.
fn conferir(t: &str, mut gasto: Gasto) -> Option<Gasto> {
    let b = t.as_bytes();
    let mut em_vigor = 0usize;
    let mut total = 0usize;
    // Declarações de cada elemento aberto.
    let mut abertos: Vec<usize> = Vec::new();
    let mut i = 0;
    while let Some(p) = t.get(i..).and_then(|r| r.find('<')) {
        // Texto entre duas marcas também é um nó.
        gasto.nos += u64::from(p > 0);
        i += p;
        gasto.nos += u64::from(!t[i..].starts_with("</"));
        if gasto.nos > LIMITE_NOS_DOCUMENTO {
            return None;
        }
        let resto = &t[i..];
        let pular = [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")]
            .into_iter()
            .find(|(abre, _)| resto.starts_with(abre));
        if let Some((abre, fecha)) = pular {
            // Sem fim, o analisador recusa o arquivo aqui.
            match resto[abre.len()..].find(fecha) {
                Some(f) => i += abre.len() + f + fecha.len(),
                None => return Some(gasto),
            }
            continue;
        }
        if resto.starts_with("</") {
            em_vigor -= abertos.pop().unwrap_or(0);
            i += 2;
            continue;
        }
        let (mut atributos, mut declaracoes) = (0usize, 0usize);
        let (mut aspas, mut inicio, mut declarando) = (None, 0, false);
        let mut j = i + 1;
        while let Some(&ch) = b.get(j) {
            match aspas {
                Some(q) if ch == q => {
                    if declarando && j - inicio > LIMITE_URI {
                        return None;
                    }
                    aspas = None;
                    declarando = false;
                }
                Some(_) => {}
                None => match ch {
                    b'"' | b'\'' => {
                        aspas = Some(ch);
                        inicio = j + 1;
                    }
                    b'=' => atributos += 1,
                    b'>' | b'<' => break,
                    b'x' if b[j - 1].is_ascii_whitespace() && b[j..].starts_with(b"xmlns") => {
                        declarando = true;
                        declaracoes += 1;
                        let nome = b[j..].iter().take_while(|c| {
                            !c.is_ascii_whitespace() && !matches!(c, b'=' | b'>' | b'/')
                        });
                        if nome.take(LIMITE_PREFIXO + 7).count() > LIMITE_PREFIXO + 6 {
                            return None;
                        }
                    }
                    _ => {}
                },
            }
            j += 1;
        }
        total += declaracoes;
        gasto.atributos += atributos as u64;
        let n = atributos as u64;
        gasto.custo += (1 + n) * (em_vigor + declaracoes) as u64 + n * n / 2;
        if atributos > LIMITE_ATRIBUTOS
            || em_vigor + declaracoes > LIMITE_EM_VIGOR
            || total > LIMITE_DECLARACOES
            || gasto.atributos > LIMITE_ATRIBUTOS_DOCUMENTO
            || gasto.custo > LIMITE_CUSTO
        {
            return None;
        }
        if b.get(j) != Some(&b'>') {
            return Some(gasto);
        }
        if b[j - 1] != b'/' {
            abertos.push(declaracoes);
            em_vigor += declaracoes;
        }
        i = j + 1;
    }
    Some(gasto)
}

/// Resolve o alvo de uma relação da raiz: `\`, `/` inicial, `.` e `..`, sem diferenciar maiúsculas.
fn resolver_alvo(alvo: &str) -> String {
    let mut partes: Vec<&str> = Vec::new();
    let alvo = normalizar(alvo, true);
    for p in alvo.split('/') {
        match p {
            "" | "." => {}
            ".." if partes.last().is_some_and(|u| *u != "..") => {
                partes.pop();
            }
            _ => partes.push(p),
        }
    }
    partes.join("/")
}

/// O que o `_rels/.rels` declara.
#[derive(Default)]
struct Raiz {
    /// Quantas relações `officeDocument` há, com ou sem alvo: um documento tem exatamente uma.
    relacoes_principais: usize,
    /// Os alvos delas, num conjunto: cada entrada do ZIP é procurada aqui.
    principais: HashSet<String>,
    /// Partes de propriedades, qualquer que seja o nome delas.
    propriedades: HashSet<String>,
}

fn ler_raiz<R: Read + Seek>(l: &mut Leitor<R>, rels: &Entrada) -> Raiz {
    let mut raiz = Raiz::default();
    l.xml(rels, LIMITE_ENTRADA, |_, d| {
        for n in d.descendants() {
            let tipo = n.attribute("Type").unwrap_or_default();
            if !n.has_tag_name((RELACOES, "Relationship")) {
                continue;
            }
            let alvo = n.attribute("Target");
            if REL_PRINCIPAL.contains(&tipo) {
                // Sem alvo também conta: é uma relação que não se sabe aonde leva.
                raiz.relacoes_principais += 1;
                raiz.principais
                    .insert(resolver_alvo(alvo.unwrap_or_default()));
                continue;
            }
            let Some(alvo) = alvo else {
                continue;
            };
            if tipo.ends_with("/metadata/core-properties")
                || tipo.ends_with("/extended-properties")
                || tipo.ends_with("/extendedProperties")
            {
                raiz.propriedades.insert(resolver_alvo(alvo));
            }
        }
    });
    raiz
}

/// Imagem ou mídia guardada no documento, de um formato que este validador lê.
fn midia_embutida(nome: &str, ooxml: bool) -> Option<Formato> {
    let na_pasta = if ooxml {
        nome.starts_with("docprops/")
            || (["word/", "xl/", "ppt/"].iter().any(|p| nome.starts_with(p))
                && nome.contains("/media/"))
    } else {
        nome.starts_with("Pictures/") || nome.starts_with("Thumbnails/")
    };
    let f = formato(nome).filter(|_| na_pasta)?;
    (!matches!(
        f,
        Formato::Ooxml | Formato::OpenDocument | Formato::Notebook
    ))
    .then_some(f)
}

/// Partes onde há autor ou caminho de quem fez o documento.
fn parte_de_autor(nome: &str, ooxml: bool) -> bool {
    if !ooxml {
        return matches!(nome, "content.xml" | "styles.xml");
    }
    matches!(nome, "xl/workbook.xml" | "xl/connections.xml")
        || (nome.ends_with(".xml")
            && [
                "word/",
                "xl/comments",
                "xl/threadedcomments/",
                "xl/persons/",
                "xl/revisions/",
                "xl/pivotcache/pivotcachedefinition",
                "ppt/comments/",
                "ppt/commentauthors",
                "ppt/authors",
                "ppt/changesinfos/",
            ]
            .iter()
            .any(|p| nome.starts_with(p)))
}

/// Partes lidas só pelo texto alternativo das imagens.
fn parte_de_desenho(nome: &str) -> bool {
    nome.ends_with(".xml")
        && ["ppt/slides/", "ppt/notesslides/", "xl/drawings/"]
            .iter()
            .any(|p| nome.starts_with(p))
}

/// O que se faz com cada entrada, na ordem em que é feito: o que um teto deixar de fora é o que vem por
/// último.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Papel {
    Propriedades,
    Autores,
    Midia(Formato),
    Desenho,
    Vinculos,
    Nada,
}

impl Papel {
    fn de(nome: &str, ooxml: bool, raiz: &Raiz) -> Papel {
        if nome.ends_with('/') {
            Papel::Nada
        } else if raiz.principais.contains(nome) {
            // A parte principal é lida como XML, com qualquer nome ou extensão.
            Papel::Autores
        } else if ooxml && nome.ends_with(".rels") {
            Papel::Vinculos
        } else if (ooxml && nome.starts_with("docprops/") && nome.ends_with(".xml"))
            || raiz.propriedades.contains(nome)
            || (!ooxml && nome == "meta.xml")
        {
            Papel::Propriedades
        } else if parte_de_autor(nome, ooxml) {
            Papel::Autores
        } else if ooxml && parte_de_desenho(nome) {
            Papel::Desenho
        } else {
            midia_embutida(nome, ooxml).map_or(Papel::Nada, Papel::Midia)
        }
    }
}

/// Abre o ZIP e lista as entradas, recusando nome repetido.
fn abrir<R: Read + Seek>(mut r: R, ooxml: bool) -> Result<(ZipArchive<R>, Vec<Entrada>), Falha> {
    let ler = |_| Falha::Malformado;
    let tamanho = r.seek(SeekFrom::End(0)).map_err(ler)?;
    let mut inicio = Vec::new();
    r.seek(SeekFrom::Start(0))
        .and_then(|_| (&mut r).take(OLE.len() as u64).read_to_end(&mut inicio))
        .map_err(ler)?;
    // Um OOXML com senha é guardado num arquivo OLE, não num ZIP.
    if ooxml && inicio == OLE {
        return Err(Falha::NaoSuportado);
    }
    if !inicio.starts_with(b"PK") {
        return Err(Falha::Malformado);
    }
    let diretorio = entradas_do_diretorio(&mut r, tamanho, LIMITE_ENTRADAS).map_err(do_zip)?;
    let mut vistos = HashSet::new();
    if !diretorio
        .iter()
        .all(|(_, n)| vistos.insert(normalizar(&String::from_utf8_lossy(n), ooxml)))
    {
        return Err(Falha::Malformado);
    }
    r.seek(SeekFrom::Start(0)).map_err(ler)?;
    let mut zip = ZipArchive::new(r).map_err(|_| Falha::Malformado)?;
    // O crate `zip` tem de ler o mesmo diretório que foi conferido: ele aceita um diretório falso no
    // comentário do arquivo e troca o nome pelo do campo extra Unicode.
    if zip.len() != diretorio.len() {
        return Err(Falha::Malformado);
    }
    let mut entradas = Vec::with_capacity(zip.len());
    for (indice, (posicao, cru)) in diretorio.iter().enumerate() {
        let e = zip.by_index_raw(indice).map_err(|_| Falha::Malformado)?;
        if e.central_header_start() != *posicao || e.name_raw() != cru {
            return Err(Falha::Malformado);
        }
        let nome = e.name().map_err(|_| Falha::Malformado)?;
        entradas.push(Entrada {
            indice,
            nome: normalizar(&nome, ooxml),
            tamanho: e.size(),
            comprimido: e.compressed_size(),
            cifrada: e.encrypted(),
        });
    }
    Ok((zip, entradas))
}

pub(super) fn ler_documento<R: Read + Seek>(
    c: &mut Coletor,
    f: Formato,
    r: R,
) -> Result<(), Falha> {
    let ooxml = f == Formato::Ooxml;
    let (zip, entradas) = abrir(r, ooxml)?;
    c.limitar_documento(LIMITE_BUSCA, LIMITE_TRABALHO_EMBUTIDO);
    let mut l = Leitor {
        zip,
        c,
        total: 0,
        partes: 0,
        gasto: Gasto::default(),
        falha: None,
    };
    // Num conjunto: o `_rels/.rels` pode declarar tantas partes quantas são as entradas.
    let nomes: HashSet<&str> = entradas.iter().map(|e| e.nome.as_str()).collect();
    let tem = |nome: &str| nomes.contains(nome);
    let principal = if ooxml {
        tem("[content_types].xml")
    } else {
        tem("content.xml") || tem("meta.xml")
    };
    if !principal {
        l.anotar(Falha::Malformado);
    }
    if entradas.iter().any(|e| e.cifrada) {
        l.anotar(Falha::NaoSuportado);
    }

    let mut raiz = Raiz::default();
    if ooxml {
        if let Some(rels) = entradas.iter().find(|e| e.nome == "_rels/.rels") {
            raiz = ler_raiz(&mut l, rels);
        }
        // Sem uma única parte principal, presente e numa pasta conhecida, o conteúdo pode estar onde
        // não se procura.
        let conhecida = |p: &str| {
            ["word/", "xl/", "ppt/"]
                .iter()
                .any(|pasta| p.starts_with(pasta))
        };
        let uma_so = raiz.relacoes_principais == 1;
        if !(uma_so && raiz.principais.iter().all(|p| conhecida(p) && tem(p))) {
            l.anotar(Falha::NaoSuportado);
        }
        // Parte de propriedades declarada e ausente: o que ela diria não foi lido.
        if !raiz.propriedades.iter().all(|p| tem(p)) {
            l.anotar(Falha::Malformado);
        }
    } else if let Some(m) = entradas.iter().find(|e| e.nome == "META-INF/manifest.xml") {
        l.xml(m, LIMITE_ENTRADA, |l, d| {
            if d.descendants()
                .any(|n| n.has_tag_name((ODF_MANIFESTO, "encryption-data")))
            {
                l.anotar(Falha::NaoSuportado);
            }
        });
    }

    let mut fila: Vec<(Papel, &Entrada)> = entradas
        .iter()
        .map(|e| (Papel::de(&e.nome, ooxml, &raiz), e))
        .collect();
    fila.sort_by_key(|(papel, _)| *papel);
    for (papel, e) in fila {
        // Uma planilha grande é um `content.xml` só.
        let limite = if !ooxml && e.nome == "content.xml" {
            LIMITE_TOTAL
        } else {
            LIMITE_ENTRADA
        };
        match papel {
            Papel::Propriedades => l.xml(e, limite, |l, d| {
                l.metadados(d);
                l.todos_os_valores(d);
            }),
            Papel::Autores | Papel::Desenho => l.xml(e, limite, Leitor::metadados),
            Papel::Vinculos => l.xml(e, limite, |l, d| {
                for n in d.descendants() {
                    if let Some(alvo) = n.attribute("Target") {
                        endereco(l.c, alvo);
                    }
                }
            }),
            Papel::Midia(f) => {
                if let Some(bytes) = l.entrada(e, f.limite().min(LIMITE_ENTRADA))
                    && let Err(falha) = embutido(l.c, f, &bytes)
                {
                    l.anotar(falha);
                }
            }
            Papel::Nada => {}
        }
    }
    if l.c.busca_cortada() {
        l.anotar(Falha::NaoSuportado);
    }
    l.falha.map_or(Ok(()), Err)
}
