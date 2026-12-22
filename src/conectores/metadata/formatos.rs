//! Leitores mínimos de metadados de PNG, JPEG, WebP e PDF, e a entrada única de todos os formatos
//! (vídeo, áudio e HEIF ficam em `bmff`; Office e OpenDocument, em `documentos`; notebooks, em
//! `notebook`). Só os metadados são lidos: pixels, `IDAT`, dados de varredura do JPEG e streams de
//! conteúdo ou de imagem do PDF nunca são decodificados.
//!
//! Todo acesso a byte passa por `get` com limite; um arquivo que não segue o formato vira
//! `Falha::Malformado` e o que o leitor não sabe abrir (PDF cifrado, filtro desconhecido, limite de
//! descompressão) vira `Falha::NaoSuportado`. Nenhum dos dois pode entrar em pânico.

use super::{bmff, documentos, notebook};
use crate::conectores::dados_pessoais::detectores::detectar_binario;
use crate::escopo::LIMITE_BLOB_BYTES;
use flate2::read::ZlibDecoder;
use regex::bytes::Regex;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::sync::LazyLock;

/// Limite de bytes descomprimidos por stream ou chunk.
const LIMITE_INFLADO: u64 = 8 * 1024 * 1024;
/// Limite de bytes descomprimidos por arquivo.
const LIMITE_TOTAL_INFLADO: u64 = 32 * 1024 * 1024;
/// Limite de streams `/Metadata` e `/ObjStm` lidos por PDF.
const LIMITE_STREAMS: usize = 256;
/// Limite de entradas de um IFD do EXIF.
const LIMITE_ENTRADAS_IFD: u16 = 1024;
/// Quanto o leitor de PDF volta, a partir de `stream`, para achar o dicionário.
const JANELA_DICIONARIO: usize = 4096;
/// Orçamento de trabalho por arquivo: bytes percorridos pelos leitores de string, de XMP cru e de
/// objeto indireto do PDF. Acabou o orçamento, o arquivo vira `NaoSuportado` (parcial), em vez de
/// estourar o tempo do validador.
const LIMITE_TRABALHO: u64 = 256 * 1024 * 1024;
/// Limite de valores indiretos (`/Author 12 0 R`) resolvidos por PDF; cada um percorre o arquivo.
const LIMITE_REFERENCIAS: usize = 16;
/// Trabalho cobrado a mais por referência: montar a expressão dela custa, por menor que seja o PDF.
const CUSTO_DA_REFERENCIA: usize = 64 << 10;
/// Limite de achados diferentes de um mesmo tipo por arquivo: os primeiros já reprovam o arquivo.
const LIMITE_ACHADOS_POR_TIPO: usize = 64;

/// Nomes que os próprios programas gravam como autor.
const AUTORES_GENERICOS: [&str; 5] = [
    "python-docx",
    "openpyxl",
    "Apache POI",
    "Microsoft Office User",
    "Unknown Author",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Formato {
    Png,
    Jpeg,
    Webp,
    Pdf,
    /// MP4, M4V e MOV.
    Video,
    /// M4A: artista e autor são da música, não de quem publica.
    Audio,
    /// HEIC, HEIF e AVIF.
    Heif,
    /// Word, Excel e PowerPoint (OOXML).
    Ooxml,
    OpenDocument,
    /// Notebook do Jupyter.
    Notebook,
}

impl Formato {
    /// Tamanho máximo do arquivo que o leitor abre. Mídia e documentos vão até 100 MiB, o maior
    /// arquivo que um push comum aceita.
    pub fn limite(self) -> u64 {
        match self {
            Formato::Png | Formato::Jpeg | Formato::Webp | Formato::Pdf => LIMITE_BLOB_BYTES,
            Formato::Video
            | Formato::Audio
            | Formato::Heif
            | Formato::Ooxml
            | Formato::OpenDocument => 100 * 1024 * 1024,
            Formato::Notebook => 32 * 1024 * 1024,
        }
    }
}

/// O formato pela extensão do nome do arquivo, sem diferenciar maiúsculas.
pub fn formato(caminho: &str) -> Option<Formato> {
    let nome = caminho.rsplit(['/', '\\']).next().unwrap_or("");
    let (base, ext) = nome.rsplit_once('.')?;
    if base.is_empty() {
        return None;
    }
    match ext.to_ascii_lowercase().as_str() {
        "png" => Some(Formato::Png),
        "jpg" | "jpeg" => Some(Formato::Jpeg),
        "webp" => Some(Formato::Webp),
        "pdf" => Some(Formato::Pdf),
        "mp4" | "m4v" | "mov" => Some(Formato::Video),
        "m4a" => Some(Formato::Audio),
        "ipynb" => Some(Formato::Notebook),
        "heic" | "heif" | "avif" => Some(Formato::Heif),
        "docx" | "docm" | "dotx" | "dotm" | "xlsx" | "xlsm" | "xltx" | "xltm" | "pptx" | "pptm"
        | "potx" | "potm" | "ppsx" | "ppsm" => Some(Formato::Ooxml),
        "odt" | "ods" | "odp" | "odg" | "ott" | "ots" | "otp" => Some(Formato::OpenDocument),
        _ => None,
    }
}

/// Imagens cujos caminhos de usuário ficam com o `metadata`: o leitor delas roda o detector de
/// caminho em todo trecho que não é pixel (chunks, segmentos APPn, EXIF, XMP). O PDF fica de fora: o
/// leitor dele não olha o arquivo inteiro, então o `personal-data` continua dono dos caminhos ali.
pub fn caminhos_sao_do_metadata(caminho: &str) -> bool {
    matches!(
        formato(caminho),
        Some(Formato::Png | Formato::Jpeg | Formato::Webp)
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tipo {
    Gps,
    Autor,
    Serial,
    Caminho,
    Aparelho,
}

/// Um metadado sensível. `valor` serve só para deduplicar (pelo SHA-256) e nunca sai do validador.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Achado {
    pub tipo: Tipo,
    pub valor: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Falha {
    /// O arquivo não segue o formato (assinatura, tamanho, ponteiro ou compressão inválidos).
    Malformado,
    /// O formato é válido, mas o leitor não sabe abrir esta parte (PDF cifrado, filtro desconhecido,
    /// limite de descompressão).
    NaoSuportado,
}

/// Lê os metadados de um arquivo inteiro.
pub fn ler(formato: Formato, bytes: &[u8]) -> Result<Vec<Achado>, Falha> {
    let mut c = Coletor::default();
    match formato {
        Formato::Png => png(&mut c, bytes)?,
        Formato::Jpeg => jpeg(&mut c, bytes)?,
        Formato::Webp => webp(&mut c, bytes)?,
        Formato::Pdf => pdf(&mut c, bytes)?,
        _ => return ler_fluxo(formato, Cursor::new(bytes), bytes.len() as u64),
    }
    Ok(c.achados)
}

/// Lê os metadados de um arquivo de `tamanho` bytes. Vídeo, áudio e HEIF são percorridos por saltos;
/// imagens e PDF são lidos inteiros, dentro do limite do formato.
pub fn ler_fluxo<R: Read + Seek>(
    formato: Formato,
    r: R,
    tamanho: u64,
) -> Result<Vec<Achado>, Falha> {
    match ler_parcial(formato, r, tamanho) {
        (achados, None) => Ok(achados),
        (_, Some(falha)) => Err(falha),
    }
}

/// Como `ler_fluxo`, mas um vídeo, áudio, HEIF, documento ou notebook lido só em parte devolve o que foi
/// achado junto com a falha.
pub fn ler_parcial<R: Read + Seek>(
    formato: Formato,
    r: R,
    tamanho: u64,
) -> (Vec<Achado>, Option<Falha>) {
    if tamanho > formato.limite() {
        return (Vec::new(), Some(Falha::NaoSuportado));
    }
    match formato {
        Formato::Png | Formato::Jpeg | Formato::Webp | Formato::Pdf => {
            match inteiro(formato, r).and_then(|b| ler(formato, &b)) {
                Ok(achados) => (achados, None),
                Err(falha) => (Vec::new(), Some(falha)),
            }
        }
        Formato::Video | Formato::Audio | Formato::Heif => {
            let mut c = Coletor::default();
            let falha = midia(&mut c, formato, r, tamanho).err();
            (c.achados, falha)
        }
        Formato::Ooxml | Formato::OpenDocument => {
            let mut c = Coletor::default();
            let falha = documentos::ler_documento(&mut c, formato, r).err();
            (c.achados, falha)
        }
        Formato::Notebook => {
            let mut c = Coletor::default();
            let falha = inteiro(formato, r)
                .and_then(|b| notebook::ler_notebook(&mut c, &b))
                .err();
            (c.achados, falha)
        }
    }
}

/// Vídeo, áudio ou HEIF. No áudio, autor e aparelho são da música, não de quem publica.
fn midia<R: Read + Seek>(
    c: &mut Coletor,
    formato: Formato,
    r: R,
    tamanho: u64,
) -> Result<(), Falha> {
    let antes = c.achados.len();
    let lido = bmff::ler(c, r, tamanho);
    if formato == Formato::Audio {
        c.manter_desde(antes, |t| matches!(t, Tipo::Gps | Tipo::Caminho));
    }
    lido
}

/// Uma imagem ou mídia guardada dentro de um documento: os mesmos leitores, no coletor do documento,
/// que assim divide com ela os orçamentos de descompressão e de trabalho.
pub(super) fn embutido(c: &mut Coletor, formato: Formato, bytes: &[u8]) -> Result<(), Falha> {
    match formato {
        Formato::Png => png(c, bytes),
        Formato::Jpeg => jpeg(c, bytes),
        Formato::Webp => webp(c, bytes),
        Formato::Pdf => pdf(c, bytes),
        Formato::Video | Formato::Audio | Formato::Heif => {
            midia(c, formato, Cursor::new(bytes), bytes.len() as u64)
        }
        // Documento ou notebook dentro de documento não é aberto.
        Formato::Ooxml | Formato::OpenDocument | Formato::Notebook => Err(Falha::NaoSuportado),
    }
}

/// O arquivo inteiro, até o limite do formato.
fn inteiro<R: Read + Seek>(formato: Formato, mut r: R) -> Result<Vec<u8>, Falha> {
    let limite = formato.limite();
    let mut bytes = Vec::new();
    r.seek(SeekFrom::Start(0))
        .and_then(|_| r.take(limite + 1).read_to_end(&mut bytes))
        .map_err(|_| Falha::Malformado)?;
    if bytes.len() as u64 > limite {
        return Err(Falha::NaoSuportado);
    }
    Ok(bytes)
}

// ---- coletor -------------------------------------------------------------------------------------

#[derive(Default)]
pub(super) struct Coletor {
    achados: Vec<Achado>,
    /// Valores já acusados, por tipo, e quantos há de cada tipo.
    vistos: HashSet<(Tipo, Vec<u8>)>,
    por_tipo: HashMap<Tipo, usize>,
    inflado: u64,
    trabalho: u64,
    /// Num documento, teto do texto em que se procuram caminhos, o já procurado e se algo ficou de fora.
    teto_de_busca: Option<usize>,
    buscado: usize,
    busca_cortada: bool,
}

pub(super) fn aparar(v: &[u8]) -> &[u8] {
    let ini = v
        .iter()
        .position(|b| !b.is_ascii_whitespace() && *b != 0)
        .unwrap_or(v.len());
    let fim = v
        .iter()
        .rposition(|b| !b.is_ascii_whitespace() && *b != 0)
        .map_or(ini, |p| p + 1);
    &v[ini..fim.max(ini)]
}

impl Coletor {
    /// Tira, dos achados a partir do `n`-ésimo, os de tipo que não interessa.
    fn manter_desde(&mut self, n: usize, fica: impl Fn(Tipo) -> bool) {
        for a in self.achados.split_off(n.min(self.achados.len())) {
            if fica(a.tipo) {
                self.achados.push(a);
            } else {
                self.vistos.remove(&(a.tipo, a.valor));
                if let Some(total) = self.por_tipo.get_mut(&a.tipo) {
                    *total -= 1;
                }
            }
        }
    }

    pub(super) fn add(&mut self, tipo: Tipo, valor: &[u8]) {
        let n = self.por_tipo.entry(tipo).or_default();
        if *n >= LIMITE_ACHADOS_POR_TIPO || !self.vistos.insert((tipo, valor.to_vec())) {
            return;
        }
        *n += 1;
        self.achados.push(Achado {
            tipo,
            valor: valor.to_vec(),
        });
    }

    /// Caminhos de usuário em qualquer texto de metadado (detector do `personal-data`).
    pub(super) fn caminhos(&mut self, texto: &[u8]) {
        if let Some(teto) = self.teto_de_busca {
            // Só o que é procurado entra na conta: um valor grande não tira os pequenos.
            if texto.len() > teto - self.buscado {
                self.busca_cortada = true;
                return;
            }
            self.buscado += texto.len();
        }
        for a in detectar_binario(texto) {
            if let Some(v) = texto.get(a.inicio..a.fim) {
                self.add(Tipo::Caminho, v);
            }
        }
    }

    /// Autor de um documento ou notebook: o nome que um programa grava sozinho não é de ninguém, mas
    /// ainda pode trazer um caminho.
    pub(super) fn autor(&mut self, valor: &str) {
        let v = valor.trim();
        if v.is_empty() || AUTORES_GENERICOS.iter().any(|g| v.eq_ignore_ascii_case(g)) {
            self.caminhos(valor.as_bytes());
        } else {
            self.valor(Tipo::Autor, v.as_bytes());
        }
    }

    /// Valor de autor ou serial: acusa se não for vazio, e procura caminhos nele.
    pub(super) fn valor(&mut self, tipo: Tipo, valor: &[u8]) {
        let v = aparar(valor);
        if !v.is_empty() {
            self.add(tipo, v);
        }
        self.caminhos(valor);
    }

    fn inflar(&mut self, dados: &[u8]) -> Result<Vec<u8>, Falha> {
        let restante = LIMITE_TOTAL_INFLADO
            .saturating_sub(self.inflado)
            .min(LIMITE_INFLADO);
        let mut saida = Vec::new();
        ZlibDecoder::new(dados)
            .take(restante + 1)
            .read_to_end(&mut saida)
            .map_err(|_| Falha::Malformado)?;
        if saida.len() as u64 > restante {
            return Err(Falha::NaoSuportado);
        }
        self.inflado += saida.len() as u64;
        Ok(saida)
    }

    /// Num documento, muitas imagens e partes somam: o texto em que se procuram caminhos tem teto, e o
    /// orçamento de trabalho é menor que o de um arquivo solto.
    pub(super) fn limitar_documento(&mut self, busca: usize, trabalho: u64) {
        self.teto_de_busca = Some(busca);
        self.trabalho = LIMITE_TRABALHO.saturating_sub(trabalho);
    }

    pub(super) fn busca_cortada(&self) -> bool {
        self.busca_cortada
    }

    /// Desconta `n` bytes do orçamento de trabalho.
    pub(super) fn gastar(&mut self, n: usize) -> Result<(), Falha> {
        self.trabalho = self.trabalho.saturating_add(n as u64);
        if self.trabalho > LIMITE_TRABALHO {
            return Err(Falha::NaoSuportado);
        }
        Ok(())
    }
}

fn be16(b: &[u8], p: usize) -> Result<u16, Falha> {
    let s = b.get(p..p.checked_add(2).ok_or(Falha::Malformado)?);
    s.map(|s| u16::from_be_bytes([s[0], s[1]]))
        .ok_or(Falha::Malformado)
}

fn be32(b: &[u8], p: usize) -> Result<u32, Falha> {
    let s = b.get(p..p.checked_add(4).ok_or(Falha::Malformado)?);
    s.map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(Falha::Malformado)
}

fn le32(b: &[u8], p: usize) -> Result<u32, Falha> {
    let s = b.get(p..p.checked_add(4).ok_or(Falha::Malformado)?);
    s.map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(Falha::Malformado)
}

fn fatia(b: &[u8], ini: usize, tam: usize) -> Result<&[u8], Falha> {
    b.get(ini..ini.checked_add(tam).ok_or(Falha::Malformado)?)
        .ok_or(Falha::Malformado)
}

fn contem(b: &[u8], agulha: &[u8]) -> Option<usize> {
    b.windows(agulha.len()).position(|j| j == agulha)
}

// ---- EXIF (TIFF) ---------------------------------------------------------------------------------

struct Tiff<'a> {
    b: &'a [u8],
    le: bool,
}

struct CampoIfd<'a> {
    tag: u16,
    tipo: u16,
    /// `None` quando o valor aponta para fora do bloco.
    valor: Option<&'a [u8]>,
}

fn tamanho_do_tipo(t: u16) -> Option<usize> {
    match t {
        1 | 2 | 6 | 7 => Some(1),
        3 | 8 => Some(2),
        4 | 9 | 11 | 13 => Some(4),
        5 | 10 | 12 => Some(8),
        _ => None,
    }
}

impl<'a> Tiff<'a> {
    fn u16(&self, p: usize) -> Result<u16, Falha> {
        let s = fatia(self.b, p, 2)?;
        Ok(if self.le {
            u16::from_le_bytes([s[0], s[1]])
        } else {
            u16::from_be_bytes([s[0], s[1]])
        })
    }

    fn u32(&self, p: usize) -> Result<u32, Falha> {
        let s = fatia(self.b, p, 4)?;
        Ok(if self.le {
            u32::from_le_bytes([s[0], s[1], s[2], s[3]])
        } else {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        })
    }

    fn ifd(&self, off: u32) -> Result<Vec<CampoIfd<'a>>, Falha> {
        let off = off as usize;
        let n = self.u16(off)?;
        if n > LIMITE_ENTRADAS_IFD {
            return Err(Falha::Malformado);
        }
        let mut v = Vec::with_capacity(usize::from(n));
        for i in 0..usize::from(n) {
            let e = off + 2 + 12 * i;
            let tag = self.u16(e)?;
            let tipo = self.u16(e + 2)?;
            let contagem = self.u32(e + 4)? as usize;
            let Some(tam) = tamanho_do_tipo(tipo).and_then(|t| t.checked_mul(contagem)) else {
                v.push(CampoIfd {
                    tag,
                    tipo,
                    valor: None,
                });
                continue;
            };
            let valor = if tam <= 4 {
                Some(fatia(self.b, e + 8, tam)?)
            } else {
                let p = self.u32(e + 8)? as usize;
                fatia(self.b, p, tam).ok()
            };
            v.push(CampoIfd { tag, tipo, valor });
        }
        Ok(v)
    }

    fn ponteiro(&self, c: &CampoIfd) -> Result<u32, Falha> {
        let v = c.valor.ok_or(Falha::Malformado)?;
        if v.len() != 4 {
            return Err(Falha::Malformado);
        }
        Ok(if self.le {
            u32::from_le_bytes([v[0], v[1], v[2], v[3]])
        } else {
            u32::from_be_bytes([v[0], v[1], v[2], v[3]])
        })
    }
}

fn ucs2_le(v: &[u8]) -> Vec<u8> {
    let unidades: Vec<u16> = v
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    String::from_utf16_lossy(&unidades).into_bytes()
}

/// Algum numerador dos 3 racionais (24 bytes) diferente de zero.
fn coordenada_nao_nula(t: &Tiff, v: &[u8]) -> bool {
    v.as_chunks::<8>().0.iter().any(|r| {
        let n = if t.le {
            u32::from_le_bytes([r[0], r[1], r[2], r[3]])
        } else {
            u32::from_be_bytes([r[0], r[1], r[2], r[3]])
        };
        n != 0
    })
}

fn exif(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    let le = match b.get(0..2) {
        Some(b"II") => true,
        Some(b"MM") => false,
        _ => return Err(Falha::Malformado),
    };
    let t = Tiff { b, le };
    if t.u16(2)? != 42 {
        return Err(Falha::Malformado);
    }
    let mut p_exif = None;
    let mut p_gps = None;
    for campo in t.ifd(t.u32(4)?)? {
        // Várias entradas podem apontar para o mesmo bloco: cada uma paga o que manda ler.
        c.gastar(campo.valor.map_or(0, <[u8]>::len))?;
        match campo.tag {
            0x013B => c.valor(Tipo::Autor, campo.valor.ok_or(Falha::Malformado)?),
            0x9C9D => c.valor(Tipo::Autor, &ucs2_le(campo.valor.ok_or(Falha::Malformado)?)),
            // XPTitle, XPComment, XPKeywords e XPSubject: texto em UCS-2.
            0x9C9B | 0x9C9C | 0x9C9E | 0x9C9F => {
                if let Some(v) = campo.valor {
                    c.caminhos(&ucs2_le(v));
                }
            }
            0xC62F => c.valor(Tipo::Serial, campo.valor.ok_or(Falha::Malformado)?),
            0x8769 => p_exif = Some(t.ponteiro(&campo)?),
            0x8825 => p_gps = Some(t.ponteiro(&campo)?),
            _ if campo.tipo == 2 => {
                if let Some(v) = campo.valor {
                    c.caminhos(v);
                }
            }
            _ => {}
        }
    }
    if let Some(p) = p_exif {
        for campo in t.ifd(p)? {
            c.gastar(campo.valor.map_or(0, <[u8]>::len))?;
            match campo.tag {
                0xA430 => c.valor(Tipo::Autor, campo.valor.ok_or(Falha::Malformado)?),
                0xA431 | 0xA435 => c.valor(Tipo::Serial, campo.valor.ok_or(Falha::Malformado)?),
                _ if campo.tipo == 2 || campo.tag == 0x9286 => {
                    if let Some(v) = campo.valor {
                        c.caminhos(v);
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(p) = p_gps {
        let mut coordenadas = Vec::new();
        for campo in t.ifd(p)? {
            if matches!(campo.tag, 0x0002 | 0x0004) {
                let v = campo.valor.ok_or(Falha::Malformado)?;
                if campo.tipo == 5 && v.len() == 24 && coordenada_nao_nula(&t, v) {
                    coordenadas.extend_from_slice(v);
                }
            }
        }
        if !coordenadas.is_empty() {
            c.add(Tipo::Gps, &coordenadas);
        }
    }
    Ok(())
}

/// EXIF com ou sem o prefixo `Exif\0\0`.
pub(super) fn exif_com_prefixo(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    exif(c, b.strip_prefix(b"Exif\0\0").unwrap_or(b))
}

// ---- XMP -----------------------------------------------------------------------------------------

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("regex fixa dos leitores de metadados")
}

const NOME_GPS: &str = r"[A-Za-z][\w\-]*:GPS(?:Latitude|Longitude)";
const NOMES_AUTOR: &str = r"dc:creator|tiff:Artist|pdf:Author|[A-Za-z][\w\-]*:CameraOwnerName";
const NOMES_SERIAL: &str = r"[A-Za-z][\w\-]*:(?:Body|Lens)?SerialNumber";

fn regexes_de(nomes: &str) -> (Regex, Regex) {
    (
        rx(&format!(
            r"(?s)<(?:{nomes})(?:\s[^>]*)?>(.*?)</(?:{nomes})>"
        )),
        rx(&format!(
            r#"(?:^|[\s"'])(?:{nomes})\s*=\s*(?:"([^"]*)"|'([^']*)')"#
        )),
    )
}

static XMP_GPS: LazyLock<(Regex, Regex)> = LazyLock::new(|| regexes_de(NOME_GPS));
static XMP_AUTOR: LazyLock<(Regex, Regex)> = LazyLock::new(|| regexes_de(NOMES_AUTOR));
static XMP_SERIAL: LazyLock<(Regex, Regex)> = LazyLock::new(|| regexes_de(NOMES_SERIAL));
static TAG_XML: LazyLock<Regex> = LazyLock::new(|| rx(r"<[^>]*>"));

/// Valores (sem as tags internas) de cada elemento ou atributo casado.
fn valores(re: &(Regex, Regex), b: &[u8]) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    for c in re.0.captures_iter(b) {
        if let Some(g) = c.get(1) {
            v.push(TAG_XML.replace_all(g.as_bytes(), &b" "[..]).into_owned());
        }
    }
    for c in re.1.captures_iter(b) {
        if let Some(g) = c.get(1).or_else(|| c.get(2)) {
            v.push(g.as_bytes().to_vec());
        }
    }
    v
}

pub(super) fn xmp(c: &mut Coletor, b: &[u8]) {
    for v in valores(&XMP_GPS, b) {
        if v.iter().any(|x| (b'1'..=b'9').contains(x)) {
            c.add(Tipo::Gps, aparar(&v));
        }
    }
    for v in valores(&XMP_AUTOR, b) {
        let v = aparar(&v);
        if !v.is_empty() {
            c.add(Tipo::Autor, v);
        }
    }
    for v in valores(&XMP_SERIAL, b) {
        let v = aparar(&v);
        if !v.is_empty() {
            c.add(Tipo::Serial, v);
        }
    }
    c.caminhos(b);
}

// ---- PNG -----------------------------------------------------------------------------------------

const ASSINATURA_PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn dividir_nulo(b: &[u8]) -> Result<(&[u8], &[u8]), Falha> {
    let p = b.iter().position(|x| *x == 0).ok_or(Falha::Malformado)?;
    Ok((&b[..p], &b[p + 1..]))
}

/// Perfil cru em hexadecimal do ImageMagick: `\n<nome>\n<tamanho>\n<hexa...>`.
fn perfil_hexa(valor: &[u8]) -> Result<Vec<u8>, Falha> {
    let corpo = valor
        .split(|b| *b == b'\n')
        .skip(3)
        .flatten()
        .filter(|b| !b.is_ascii_whitespace())
        .copied()
        .collect::<Vec<u8>>();
    if corpo.len() % 2 == 1 {
        return Err(Falha::Malformado);
    }
    corpo
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            std::str::from_utf8(p)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .ok_or(Falha::Malformado)
        })
        .collect()
}

fn texto_png(c: &mut Coletor, chave: &[u8], valor: &[u8]) -> Result<(), Falha> {
    let chave = String::from_utf8_lossy(chave).to_ascii_lowercase();
    match chave.as_str() {
        "xml:com.adobe.xmp" => xmp(c, valor),
        "author" | "artist" => c.valor(Tipo::Autor, valor),
        "raw profile type exif" | "raw profile type app1" => {
            exif_com_prefixo(c, &perfil_hexa(valor)?)?;
        }
        "raw profile type xmp" => xmp(c, &perfil_hexa(valor)?),
        _ => c.caminhos(valor),
    }
    Ok(())
}

fn png(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    if !b.starts_with(ASSINATURA_PNG) {
        return Err(Falha::Malformado);
    }
    let mut p = ASSINATURA_PNG.len();
    loop {
        let tam = be32(b, p)? as usize;
        let tipo = fatia(b, p + 4, 4)?;
        let dados = fatia(b, p + 8, tam)?;
        // O CRC precisa existir, mas não é conferido.
        fatia(b, p + 8 + tam, 4)?;
        match tipo {
            b"tEXt" => {
                let (chave, texto) = dividir_nulo(dados)?;
                texto_png(c, chave, texto)?;
            }
            b"zTXt" => {
                let (chave, resto) = dividir_nulo(dados)?;
                let comprimido = resto.get(1..).ok_or(Falha::Malformado)?;
                let texto = c.inflar(comprimido)?;
                texto_png(c, chave, &texto)?;
            }
            b"iTXt" => {
                let (chave, resto) = dividir_nulo(dados)?;
                let flag = *resto.first().ok_or(Falha::Malformado)?;
                let resto = resto.get(2..).ok_or(Falha::Malformado)?;
                let (_idioma, resto) = dividir_nulo(resto)?;
                let (_traduzida, texto) = dividir_nulo(resto)?;
                if flag == 1 {
                    let texto = c.inflar(texto)?;
                    texto_png(c, chave, &texto)?;
                } else {
                    texto_png(c, chave, texto)?;
                }
            }
            b"eXIf" => exif_com_prefixo(c, dados)?,
            b"IEND" => return Ok(()),
            // Pixels e estrutura da imagem não têm texto.
            b"IHDR" | b"PLTE" | b"IDAT" | b"fdAT" | b"tRNS" | b"acTL" | b"fcTL" => {}
            // Qualquer outro chunk (iCCP, privados) pode guardar texto cru.
            _ => c.caminhos(dados),
        }
        p += 12 + tam;
    }
}

// ---- JPEG ----------------------------------------------------------------------------------------

const XMP_JPEG: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
const XMP_ESTENDIDO_JPEG: &[u8] = b"http://ns.adobe.com/xmp/extension/\0";

fn jpeg(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    if !b.starts_with(&[0xFF, 0xD8]) {
        return Err(Falha::Malformado);
    }
    let mut p = 2;
    loop {
        if b.get(p) != Some(&0xFF) {
            return Err(Falha::Malformado);
        }
        while b.get(p) == Some(&0xFF) {
            p += 1;
        }
        let marcador = *b.get(p).ok_or(Falha::Malformado)?;
        p += 1;
        match marcador {
            // Fim da imagem ou início da varredura: daqui em diante só há pixels.
            0xD9 | 0xDA => return Ok(()),
            0x01 | 0xD0..=0xD7 => continue,
            _ => {}
        }
        let tam = usize::from(be16(b, p)?);
        if tam < 2 {
            return Err(Falha::Malformado);
        }
        let dados = fatia(b, p + 2, tam - 2)?;
        p += tam;
        match marcador {
            0xE1 => {
                if let Some(t) = dados.strip_prefix(b"Exif\0\0") {
                    exif(c, t)?;
                } else if let Some(x) = dados.strip_prefix(XMP_JPEG) {
                    xmp(c, x);
                } else if let Some(x) = dados.strip_prefix(XMP_ESTENDIDO_JPEG) {
                    // GUID (32) + tamanho total (4) + deslocamento (4).
                    xmp(c, x.get(40..).ok_or(Falha::Malformado)?);
                } else {
                    c.caminhos(dados);
                }
            }
            // Comentário e os demais segmentos APPn (IPTC no APP13, ICC no APP2...): texto cru.
            0xFE | 0xE0..=0xEF => c.caminhos(dados),
            _ => {}
        }
    }
}

// ---- WebP ----------------------------------------------------------------------------------------

fn webp(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    if b.get(0..4) != Some(b"RIFF") || b.get(8..12) != Some(b"WEBP") {
        return Err(Falha::Malformado);
    }
    let fim = 8usize
        .checked_add(le32(b, 4)? as usize)
        .ok_or(Falha::Malformado)?;
    let b = b.get(..fim).ok_or(Falha::Malformado)?;
    let mut p = 12;
    while p < b.len() {
        let tipo = fatia(b, p, 4)?;
        let tam = le32(b, p + 4)? as usize;
        let dados = fatia(b, p + 8, tam)?;
        match tipo {
            b"EXIF" => exif_com_prefixo(c, dados)?,
            b"XMP " => xmp(c, dados),
            // Pixels, alfa e animação não têm texto.
            b"VP8 " | b"VP8L" | b"VP8X" | b"ALPH" | b"ANIM" | b"ANMF" => {}
            // ICCP e chunks desconhecidos podem guardar texto cru.
            _ => c.caminhos(dados),
        }
        p = p + 8 + tam + (tam & 1);
    }
    Ok(())
}

// ---- PDF -----------------------------------------------------------------------------------------

static CIFRADO: LazyLock<Regex> = LazyLock::new(|| rx(r"/Encrypt\s*(?:\d+\s+\d+\s+R|<<)"));
static CHAVE_INFO: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"/(Author|Title|Subject|Keywords|Creator|Producer)\s*(?:([(<])|(\d{1,10})\s+(\d{1,5})\s+R\b)",
    )
});
static ABRE_XMP: LazyLock<Regex> = LazyLock::new(|| rx(r"<x:x[am]pmeta"));
static FECHA_XMP: LazyLock<Regex> = LazyLock::new(|| rx(r"</x:x[am]pmeta>"));
static FIM_STREAM: LazyLock<Regex> = LazyLock::new(|| rx(r"endstream"));
static OBJ: LazyLock<Regex> = LazyLock::new(|| rx(r"obj"));
static STREAM: LazyLock<Regex> = LazyLock::new(|| rx(r">>\s*stream(?:\r\n|\n|\r)"));
static TIPO_METADATA: LazyLock<Regex> = LazyLock::new(|| rx(r"/Type\s*/Metadata\b"));
static TIPO_OBJSTM: LazyLock<Regex> = LazyLock::new(|| rx(r"/Type\s*/ObjStm\b"));
static FILTRO: LazyLock<Regex> = LazyLock::new(|| rx(r"/Filter\b"));
static SO_FLATE: LazyLock<Regex> =
    LazyLock::new(|| rx(r"/Filter\s*(?:/FlateDecode\b|\[\s*/FlateDecode\s*\])"));
static PREDITOR: LazyLock<Regex> = LazyLock::new(|| rx(r"/Predictor\s*(\d+)"));

/// String literal `( ... )` a partir do `(`, com escapes e parênteses aninhados. Devolve também a
/// posição logo depois do `)` que fecha.
fn string_literal(b: &[u8], mut p: usize) -> Option<(Vec<u8>, usize)> {
    let mut nivel = 1usize;
    let mut v = Vec::new();
    p += 1;
    while let Some(&ch) = b.get(p) {
        p += 1;
        match ch {
            b'\\' => {
                let e = *b.get(p)?;
                p += 1;
                match e {
                    b'n' => v.push(b'\n'),
                    b'r' => v.push(b'\r'),
                    b't' => v.push(b'\t'),
                    b'b' => v.push(8),
                    b'f' => v.push(12),
                    b'0'..=b'7' => {
                        let mut n = u32::from(e - b'0');
                        for _ in 0..2 {
                            match b.get(p) {
                                Some(d @ b'0'..=b'7') => {
                                    n = n * 8 + u32::from(d - b'0');
                                    p += 1;
                                }
                                _ => break,
                            }
                        }
                        v.push((n & 0xFF) as u8);
                    }
                    b'\r' => {
                        if b.get(p) == Some(&b'\n') {
                            p += 1;
                        }
                    }
                    b'\n' => {}
                    outro => v.push(outro),
                }
            }
            b'(' => {
                nivel += 1;
                v.push(ch);
            }
            b')' => {
                nivel -= 1;
                if nivel == 0 {
                    return Some((v, p));
                }
                v.push(ch);
            }
            _ => v.push(ch),
        }
    }
    None
}

/// String hexadecimal `< ... >` a partir do `<`. Devolve também a posição logo depois do `>`.
fn string_hexa(b: &[u8], p: usize) -> Option<(Vec<u8>, usize)> {
    let mut digitos = Vec::new();
    for (i, &ch) in b.get(p + 1..)?.iter().enumerate() {
        match ch {
            b'>' => {
                let fim = p + 1 + i + 1;
                if digitos.len() % 2 == 1 {
                    digitos.push(b'0');
                }
                return digitos
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|d| {
                        std::str::from_utf8(d)
                            .ok()
                            .and_then(|s| u8::from_str_radix(s, 16).ok())
                    })
                    .collect::<Option<Vec<u8>>>()
                    .map(|v| (v, fim));
            }
            c if c.is_ascii_hexdigit() => digitos.push(c),
            c if c.is_ascii_whitespace() => {}
            _ => return None,
        }
    }
    None
}

/// Texto de uma string do PDF: UTF-16BE com BOM ou bytes crus (PDFDocEncoding).
fn texto_pdf(v: Vec<u8>) -> Vec<u8> {
    match v.strip_prefix(&[0xFE, 0xFF]) {
        Some(u) => {
            let unidades: Vec<u16> = u
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_be_bytes(*p))
                .collect();
            String::from_utf16_lossy(&unidades).into_bytes()
        }
        None => v,
    }
}

/// String (literal ou hexa) que começa em `p`, com a posição logo depois dela. `Ok(None)` quando em `p`
/// há um dicionário (`<<`), não uma string.
fn string_em(c: &mut Coletor, b: &[u8], p: usize) -> Result<Option<(Vec<u8>, usize)>, Falha> {
    let r = match b.get(p) {
        Some(b'(') => string_literal(b, p),
        Some(b'<') if b.get(p + 1) == Some(&b'<') => return Ok(None),
        Some(b'<') => string_hexa(b, p),
        _ => return Err(Falha::Malformado),
    };
    let (v, fim) = r.ok_or(Falha::Malformado)?;
    c.gastar(fim - p)?;
    Ok(Some((texto_pdf(v), fim)))
}

/// Valor de um objeto indireto `n g obj` que é uma string. O objeto que falta ou que não é string vira
/// `NaoSuportado`: o leitor não sabe o que há nele.
fn indireto(c: &mut Coletor, b: &[u8], n: &[u8], g: &[u8]) -> Result<Vec<u8>, Falha> {
    c.gastar(b.len().saturating_add(CUSTO_DA_REFERENCIA))?;
    let n = std::str::from_utf8(n).map_err(|_| Falha::Malformado)?;
    let g = std::str::from_utf8(g).map_err(|_| Falha::Malformado)?;
    let re = rx(&format!(r"(?:^|[^0-9]){n}\s+{g}\s+obj\s*([(<])"));
    let abre = re
        .captures(b)
        .and_then(|cap| cap.get(1))
        .ok_or(Falha::NaoSuportado)?;
    match string_em(c, b, abre.start())? {
        Some((v, _)) => Ok(v),
        None => Err(Falha::NaoSuportado),
    }
}

/// Chaves do dicionário Info. `/Creator` e `/Producer` são programas, não pessoas: só caminhos
/// contam neles. Uma passada só: depois de ler uma string, a busca continua depois do fim dela.
fn info(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    let mut p = 0;
    let mut referencias = 0usize;
    while let Some(cap) = CHAVE_INFO.captures_at(b, p) {
        let inteiro = cap.get(0).ok_or(Falha::Malformado)?;
        let chave = cap.get(1).map(|g| g.as_bytes()).unwrap_or_default();
        let texto = if let Some(abre) = cap.get(2) {
            match string_em(c, b, abre.start())? {
                Some((v, fim)) => {
                    p = fim;
                    v
                }
                None => {
                    p = abre.end();
                    continue;
                }
            }
        } else {
            referencias += 1;
            if referencias > LIMITE_REFERENCIAS {
                return Err(Falha::NaoSuportado);
            }
            p = inteiro.end();
            let n = cap.get(3).ok_or(Falha::Malformado)?.as_bytes();
            let g = cap.get(4).ok_or(Falha::Malformado)?.as_bytes();
            indireto(c, b, n, g)?
        };
        if chave == b"Author" {
            c.valor(Tipo::Autor, &texto);
        } else {
            c.caminhos(&texto);
        }
    }
    Ok(())
}

/// Pacotes XMP guardados sem compressão (o recomendado pela especificação), `xmpmeta` ou o antigo
/// `xapmeta`, na ordem em que aparecem. Uma passada só: um pacote sem fechamento vai até o fim do
/// arquivo e encerra a busca.
fn xmp_cru(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    let mut p = 0;
    while let Some(m) = ABRE_XMP.find_at(b, p) {
        let ini = m.start();
        let fecha = FECHA_XMP.find_at(b, m.end()).map(|f| f.end());
        let fim = fecha.unwrap_or(b.len());
        c.gastar(fim - ini)?;
        xmp(c, &b[ini..fim]);
        match fecha {
            Some(f) => p = f,
            None => break,
        }
    }
    Ok(())
}

/// Streams `/Metadata` e `/ObjStm`. O dicionário de cada stream começa depois do último `obj`, sem
/// voltar mais que `JANELA_DICIONARIO` nem passar do stream anterior: os dicionários não se sobrepõem e
/// a passada fica linear.
fn streams(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    let objs: Vec<usize> = OBJ.find_iter(b).map(|m| m.end()).collect();
    let fins: Vec<usize> = FIM_STREAM.find_iter(b).map(|m| m.start()).collect();
    let mut lidos = 0usize;
    let mut anterior = 0usize;
    for m in STREAM.find_iter(b) {
        let fim_dic = m.start() + 2;
        let mut ini_dic = fim_dic.saturating_sub(JANELA_DICIONARIO).max(anterior);
        anterior = m.end();
        let i = objs.partition_point(|&o| o <= fim_dic);
        if let Some(&o) = i.checked_sub(1).and_then(|i| objs.get(i)) {
            ini_dic = ini_dic.max(o);
        }
        let dic = &b[ini_dic.min(fim_dic)..fim_dic];
        let metadata = TIPO_METADATA.is_match(dic);
        let objstm = TIPO_OBJSTM.is_match(dic);
        if !metadata && !objstm {
            continue;
        }
        lidos += 1;
        if lidos > LIMITE_STREAMS {
            return Err(Falha::NaoSuportado);
        }
        let ini = m.end();
        let fim = fins
            .get(fins.partition_point(|&f| f < ini))
            .copied()
            .ok_or(Falha::Malformado)?;
        // Vários streams podem dividir o mesmo `endstream` distante: cada um paga o trecho que relê.
        c.gastar(fim - ini)?;
        let mut dados = &b[ini..fim];
        while let Some(d) = dados
            .strip_suffix(b"\n")
            .or_else(|| dados.strip_suffix(b"\r"))
        {
            dados = d;
        }
        let preditor = PREDITOR
            .captures(dic)
            .and_then(|p| p.get(1))
            .is_some_and(|g| g.as_bytes() != b"1");
        let conteudo = if !FILTRO.is_match(dic) {
            dados.to_vec()
        } else if SO_FLATE.is_match(dic) && !preditor {
            c.inflar(dados)?
        } else {
            return Err(Falha::NaoSuportado);
        };
        if metadata {
            xmp(c, &conteudo);
        }
        if objstm {
            info(c, &conteudo)?;
            xmp_cru(c, &conteudo)?;
        }
    }
    Ok(())
}

fn pdf(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    if contem(&b[..b.len().min(1024)], b"%PDF-").is_none() {
        return Err(Falha::Malformado);
    }
    if CIFRADO.is_match(b) {
        return Err(Falha::NaoSuportado);
    }
    info(c, b)?;
    xmp_cru(c, b)?;
    streams(c, b)
}
