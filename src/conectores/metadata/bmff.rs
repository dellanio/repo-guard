//! Leitor de metadados de vídeos, áudios e imagens em caixas ISO BMFF (MP4, MOV, M4V, M4A, HEIC,
//! HEIF, AVIF). Só as caixas de metadados são lidas, por salto: do `mdat` saem apenas os trechos que o
//! `iloc` aponta para os itens EXIF e XMP de um HEIF, então um vídeo grande não vai para a memória.
//!
//! Todo tamanho vem do arquivo: é conferido contra a caixa pai e o fim do arquivo, com conta
//! verificada, antes de qualquer alocação. Estrutura errada é `Falha::Malformado`; limite de
//! profundidade, de caixas ou de bytes lidos e o que o leitor não sabe abrir é `Falha::NaoSuportado`.
//!
//! Nada passa em silêncio: o que pode guardar dado pessoal e o leitor não abre (trilha de telemetria,
//! `bxml`, caixa desconhecida no `meta`) deixa o arquivo como `NaoSuportado`, mas a leitura segue, e o
//! que foi achado continua valendo.

use super::formatos::{Coletor, Falha, Tipo, aparar, exif_com_prefixo, xmp};
use regex::bytes::Regex;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::sync::LazyLock;

const PROFUNDIDADE: usize = 8;
const LIMITE_CAIXAS: u64 = 100_000;
const LIMITE_LIDO: u64 = 64 << 20;
/// Soma dos extents do `iloc`: com campos de tamanho zero eles não ocupam bytes no arquivo.
const LIMITE_EXTENTS: u64 = 100_000;

/// `uuid` de miniatura e dados de câmera da Canon.
const UUID_CANON: [u8; 16] = [
    0x85, 0xc0, 0xb6, 0x87, 0x82, 0x0f, 0x11, 0xe0, 0x81, 0x11, 0xf4, 0xce, 0x46, 0x2b, 0x6a, 0x48,
];

/// Elementos `Device` e `Creator` do XML das câmeras Sony (`NonRealTimeMeta`).
static ELEMENTO_SONY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<(?:[\w\-]+:)?(Device|Creator)\b([^>]*)>").expect("regex fixa do XML da Sony")
});
static ATRIBUTO_SONY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(serialNo|modelName|manufacturer|name)\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
        .expect("regex fixa do XML da Sony")
});

#[derive(Clone, Copy)]
struct Caixa {
    tipo: [u8; 4],
    /// Início do conteúdo, depois do cabeçalho.
    ini: u64,
    fim: u64,
}

/// Item de um HEIF que interessa: EXIF (`exif`) ou XMP.
#[derive(Clone, Copy)]
struct Item {
    exif: bool,
    /// Cifrado ou comprimido: o leitor não sabe abrir.
    fechado: bool,
}

struct Leitor<'a, R> {
    r: R,
    tamanho: u64,
    lido: u64,
    caixas: u64,
    extents: u64,
    /// Algo não foi aberto: o arquivo termina como `NaoSuportado`.
    pendente: bool,
    c: &'a mut Coletor,
}

/// Inteiro sem sinal, big-endian, de `n` bytes (até 8) a partir de `p`.
fn num(b: &[u8], p: usize, n: usize) -> Result<u64, Falha> {
    let s = b
        .get(p..p.checked_add(n).ok_or(Falha::Malformado)?)
        .ok_or(Falha::Malformado)?;
    Ok(s.iter().fold(0u64, |v, x| (v << 8) | u64::from(*x)))
}

/// Texto terminado em nulo a partir de `p` e a posição depois dele. Sem nulo, vai até o fim.
fn cstr(b: &[u8], p: usize) -> (&[u8], usize) {
    let resto = b.get(p..).unwrap_or_default();
    let n = resto.iter().position(|x| *x == 0).unwrap_or(resto.len());
    (&resto[..n], p + n + 1)
}

/// Converte UTF-16BE (sem o BOM) para UTF-8.
fn utf16_be(b: &[u8]) -> Vec<u8> {
    let unidades: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes(*p))
        .collect();
    String::from_utf16_lossy(&unidades).into_bytes()
}

/// Texto com BOM UTF-16, nas duas ordens, vira UTF-8; o resto passa como está.
fn texto(b: &[u8]) -> Vec<u8> {
    match b {
        [0xFE, 0xFF, resto @ ..] => utf16_be(resto),
        [0xFF, 0xFE, resto @ ..] => {
            let unidades: Vec<u16> = resto
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            String::from_utf16_lossy(&unidades).into_bytes()
        }
        _ => b.to_vec(),
    }
}

/// Latitude ou longitude diferente de zero numa coordenada ISO 6709 (`+27.59+086.56+8850/`). A
/// altitude sozinha não conta.
fn coordenada_iso_nao_nula(v: &[u8]) -> bool {
    v.split(|b| matches!(b, b'+' | b'-'))
        .filter(|p| !p.is_empty())
        .take(2)
        .any(|p| p.iter().any(|b| (b'1'..=b'9').contains(b)))
}

impl<R: Read + Seek> Leitor<'_, R> {
    fn ler_em(&mut self, pos: u64, n: u64) -> Result<Vec<u8>, Falha> {
        if pos.checked_add(n).is_none_or(|f| f > self.tamanho) {
            return Err(Falha::Malformado);
        }
        self.lido = self.lido.saturating_add(n);
        if self.lido > LIMITE_LIDO {
            return Err(Falha::NaoSuportado);
        }
        // Os vídeos guardados num documento dividem o orçamento dele.
        let n = usize::try_from(n).map_err(|_| Falha::NaoSuportado)?;
        self.c.gastar(n)?;
        let mut v = vec![0; n];
        self.r
            .seek(SeekFrom::Start(pos))
            .and_then(|_| self.r.read_exact(&mut v))
            .map_err(|_| Falha::Malformado)?;
        Ok(v)
    }

    fn conteudo(&mut self, c: Caixa) -> Result<Vec<u8>, Falha> {
        self.ler_em(c.ini, c.fim - c.ini)
    }

    fn so_zeros(&mut self, mut pos: u64, fim: u64) -> Result<bool, Falha> {
        while pos < fim {
            let n = (fim - pos).min(64 << 10);
            if self.ler_em(pos, n)?.iter().any(|b| *b != 0) {
                return Ok(false);
            }
            pos += n;
        }
        Ok(true)
    }

    /// Cabeçalho da caixa em `pos`, que tem de caber até `fim` (o fim do pai).
    fn cabecalho(&mut self, pos: u64, fim: u64, topo: bool) -> Result<Caixa, Falha> {
        self.caixas += 1;
        if self.caixas > LIMITE_CAIXAS {
            return Err(Falha::NaoSuportado);
        }
        let resto = fim - pos;
        if resto < 8 {
            return Err(Falha::Malformado);
        }
        let h = self.ler_em(pos, 8)?;
        let tipo = [h[4], h[5], h[6], h[7]];
        let (cab, tam) = match num(&h, 0, 4)? {
            // "Até o fim" só vale no topo, e não para um trecho de zeros com mais conteúdo depois.
            0 if topo && tipo != [0; 4] => (8, resto),
            0 => return Err(Falha::Malformado),
            1 => {
                if resto < 16 {
                    return Err(Falha::Malformado);
                }
                let grande = self.ler_em(pos + 8, 8)?;
                (16, num(&grande, 0, 8)?)
            }
            n => (8, n),
        };
        if tam < cab || tam > resto {
            return Err(Falha::Malformado);
        }
        Ok(Caixa {
            tipo,
            ini: pos + cab,
            fim: pos + tam,
        })
    }

    /// Filhas diretas de um trecho. Zeros no fim (o terminador do `udta` do QuickTime) são aceitos.
    fn filhas(&mut self, ini: u64, fim: u64) -> Result<Vec<Caixa>, Falha> {
        let mut v = Vec::new();
        let mut pos = ini;
        while pos < fim {
            let cabeca = self.ler_em(pos, (fim - pos).min(8))?;
            if cabeca.iter().all(|b| *b == 0) && self.so_zeros(pos, fim)? {
                break;
            }
            let c = self.cabecalho(pos, fim, false)?;
            pos = c.fim;
            v.push(c);
        }
        Ok(v)
    }

    fn arquivo(&mut self) -> Result<(), Falha> {
        self.topo(0, self.tamanho, false)?;
        if self.pendente {
            Err(Falha::NaoSuportado)
        } else {
            Ok(())
        }
    }

    /// As caixas do topo: as do arquivo, ou as do vídeo que o `mpvd` de uma foto em movimento guarda.
    fn topo(&mut self, mut pos: u64, fim: u64, no_mpvd: bool) -> Result<(), Falha> {
        let mut metadados = false;
        while pos < fim {
            // Sobra curta ou enchimento de zeros só é tolerado depois de lido o `moov` ou o `meta`.
            let resto = fim - pos;
            if resto < 8 {
                if metadados {
                    break;
                }
                return Err(Falha::Malformado);
            }
            if metadados
                && self.ler_em(pos, 8)?.iter().all(|b| *b == 0)
                && self.so_zeros(pos, fim)?
            {
                break;
            }
            let c = self.cabecalho(pos, fim, true)?;
            metadados |= matches!(&c.tipo, b"moov" | b"meta");
            match &c.tipo {
                // Um `mpvd` dentro de outro não é seguido.
                b"mpvd" if no_mpvd => self.pendente = true,
                b"mpvd" => self.topo(c.ini, c.fim, true)?,
                _ => self.caixa(c, 1, false)?,
            }
            pos = c.fim;
        }
        // Sem `moov` nem `meta` (um vídeo cortado, por exemplo) não houve metadado nenhum para ler.
        if metadados {
            Ok(())
        } else {
            Err(Falha::Malformado)
        }
    }

    fn caixa(&mut self, c: Caixa, nivel: usize, no_udta: bool) -> Result<(), Falha> {
        if nivel > PROFUNDIDADE {
            return Err(Falha::NaoSuportado);
        }
        match &c.tipo {
            b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"moof" | b"traf" | b"meco"
            | b"iprp" | b"ipco" | b"udta" => {
                let udta = &c.tipo == b"udta";
                for f in self.filhas(c.ini, c.fim)? {
                    self.caixa(f, nivel + 1, udta)?;
                }
            }
            b"meta" => self.meta(c, nivel)?,
            // `moov` comprimido do QuickTime antigo.
            b"cmov" => return Err(Falha::NaoSuportado),
            b"stsd" => self.stsd(c)?,
            b"uuid" => {
                if c.fim - c.ini < 16 {
                    return Err(Falha::Malformado);
                }
                let id = self.ler_em(c.ini, 16)?;
                if id == UUID_CANON {
                    self.pendente = true;
                } else {
                    // XMP ou de fabricante: o conteúdo é lido como XMP e procurado por caminhos.
                    let d = self.ler_em(c.ini + 16, c.fim - c.ini - 16)?;
                    xmp(self.c, &d);
                }
            }
            b"XMP_" => {
                let d = self.conteudo(c)?;
                xmp(self.c, &d);
            }
            b"free" | b"skip" | b"wide" => {}
            _ if no_udta => self.folha_do_udta(c)?,
            _ => {}
        }
        Ok(())
    }

    /// Um valor de metadado, pela etiqueta: o átomo de quatro letras ou o nome da chave, que é
    /// comparado sem diferenciar maiúsculas.
    fn valor(&mut self, etiqueta: &[u8], v: &[u8]) {
        let tipo = match etiqueta {
            b"\xA9xyz" => Some(Tipo::Gps),
            b"\xA9ART" | b"\xA9aut" => Some(Tipo::Autor),
            b"\xA9mak" | b"\xA9mod" => Some(Tipo::Aparelho),
            _ => match etiqueta.to_ascii_lowercase().as_slice() {
                b"location" => Some(Tipo::Gps),
                n if n.starts_with(b"location-") || n.ends_with(b".location.iso6709") => {
                    Some(Tipo::Gps)
                }
                b"author"
                | b"artist"
                | b"com.apple.quicktime.author"
                | b"com.apple.quicktime.artist" => Some(Tipo::Autor),
                b"make"
                | b"model"
                | b"com.android.manufacturer"
                | b"com.android.model"
                | b"com.apple.quicktime.make"
                | b"com.apple.quicktime.model" => Some(Tipo::Aparelho),
                _ => None,
            },
        };
        match tipo {
            Some(Tipo::Gps) => {
                if coordenada_iso_nao_nula(v) {
                    self.c.add(Tipo::Gps, aparar(v));
                }
                self.c.caminhos(v);
            }
            Some(t) => self.c.valor(t, v),
            None => self.c.caminhos(v),
        }
    }

    /// Tipos das amostras de uma trilha. A telemetria de câmera (`gpmd` da GoPro, `camm`) traz a
    /// posição dentro do `mdat`, que o leitor não abre.
    fn stsd(&mut self, c: Caixa) -> Result<(), Falha> {
        let d = self.conteudo(c)?;
        let mut p = 8;
        for _ in 0..num(&d, 4, 4)? {
            let n = num(&d, p, 4)? as usize;
            let tipo = d.get(p + 4..p + 8).ok_or(Falha::Malformado)?;
            if n < 8 || n > d.len() - p {
                return Err(Falha::Malformado);
            }
            self.pendente |= matches!(tipo, b"gpmd" | b"camm");
            p += n;
        }
        Ok(())
    }

    /// `xml ` do `meta`: versão e flags, e o texto.
    fn xml(&mut self, c: Caixa) -> Result<(), Falha> {
        let d = self.conteudo(c)?;
        let d = texto(d.get(4..).ok_or(Falha::Malformado)?);
        xmp(self.c, &d);
        for elemento in ELEMENTO_SONY.captures_iter(&d) {
            let criador = &elemento[1] == b"Creator";
            for a in ATRIBUTO_SONY.captures_iter(&elemento[2]) {
                let tipo = match &a[1] {
                    b"name" if criador => Tipo::Autor,
                    b"serialNo" if !criador => Tipo::Serial,
                    b"modelName" | b"manufacturer" if !criador => Tipo::Aparelho,
                    _ => continue,
                };
                if let Some(v) = a.get(2).or_else(|| a.get(3)) {
                    self.c.valor(tipo, v.as_bytes());
                }
            }
        }
        Ok(())
    }

    fn folha_do_udta(&mut self, c: Caixa) -> Result<(), Falha> {
        let d = self.conteudo(c)?;
        if &c.tipo == b"loci" {
            return self.loci(&d);
        }
        // `auth` do 3GPP: versão, flags, idioma e o nome, em UTF-8 ou UTF-16.
        if &c.tipo == b"auth" {
            let nome = texto(d.get(6..).ok_or(Falha::Malformado)?);
            self.c.valor(Tipo::Autor, &nome);
            return Ok(());
        }
        if c.tipo[0] != 0xA9 {
            self.c.caminhos(&d);
            return Ok(());
        }
        // Há quem grave o átomo no desenho do `ilst`, com uma caixa `data`.
        if d.get(4..8) == Some(b"data")
            && num(&d, 0, 4).is_ok_and(|n| n >= 8 && n <= d.len() as u64)
        {
            return self.dados(c, &c.tipo);
        }
        // Desenho clássico: registros de tamanho (16 bits), idioma e texto.
        let mut p = 0;
        while d.len().saturating_sub(p) >= 4 {
            let n = num(&d, p, 2)? as usize;
            let v = d.get(p + 4..p + 4 + n).ok_or(Falha::Malformado)?;
            self.valor(&c.tipo, &texto(v));
            p += 4 + n;
        }
        Ok(())
    }

    /// `loci` do 3GPP: versão, idioma, nome, papel, longitude e latitude em ponto fixo 16.16.
    fn loci(&mut self, d: &[u8]) -> Result<(), Falha> {
        let nome = d.get(6..).ok_or(Falha::Malformado)?;
        let depois = match nome.strip_prefix(&[0xFE, 0xFF]) {
            Some(u) => {
                let n = u
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .position(|p| *p == [0, 0])
                    .ok_or(Falha::Malformado)?;
                self.c.caminhos(&utf16_be(&u[..2 * n]));
                6 + 2 + 2 * n + 2
            }
            None => cstr(d, 6).1,
        };
        // Um byte de papel antes das coordenadas.
        let coordenadas = d.get(depois + 1..depois + 9).ok_or(Falha::Malformado)?;
        if coordenadas.iter().any(|b| *b != 0) {
            self.c.add(Tipo::Gps, coordenadas);
        }
        self.c.caminhos(d);
        Ok(())
    }

    /// As caixas `data` de um item do `ilst`.
    fn dados(&mut self, item: Caixa, etiqueta: &[u8]) -> Result<(), Falha> {
        for f in self.filhas(item.ini, item.fim)? {
            if &f.tipo != b"data" {
                continue;
            }
            let d = self.conteudo(f)?;
            let v = d.get(8..).ok_or(Falha::Malformado)?;
            // Tipo 2: UTF-16BE.
            if num(&d, 1, 3)? == 2 {
                self.valor(etiqueta, &utf16_be(v));
            } else {
                self.valor(etiqueta, v);
            }
        }
        Ok(())
    }

    fn meta(&mut self, c: Caixa, nivel: usize) -> Result<(), Falha> {
        if c.ini == c.fim {
            return Ok(());
        }
        // No ISO o `meta` começa por versão e flags; no QuickTime, direto pela primeira filha.
        let cabeca = self.ler_em(c.ini, (c.fim - c.ini).min(8))?;
        let quicktime = matches!(
            cabeca.get(4..8),
            Some(b"hdlr" | b"keys" | b"ilst" | b"mhdr" | b"free")
        );
        let ini = c.ini + if quicktime { 0 } else { 4 };
        if ini > c.fim {
            return Err(Falha::Malformado);
        }
        let filhas = self.filhas(ini, c.fim)?;
        if nivel + 1 > PROFUNDIDADE && !filhas.is_empty() {
            return Err(Falha::NaoSuportado);
        }
        // Uma segunda tabela poderia esconder o que a primeira declara.
        let mut vistas = HashSet::new();
        for f in &filhas {
            if matches!(&f.tipo, b"keys" | b"iinf" | b"iloc" | b"idat") && !vistas.insert(f.tipo) {
                return Err(Falha::Malformado);
            }
        }
        let mut chaves = None;
        let mut itens = HashMap::new();
        let mut idat = None;
        for f in &filhas {
            match &f.tipo {
                b"keys" => chaves = Some(self.keys(*f)?),
                b"iinf" => self.iinf(*f, nivel + 1, &mut itens)?,
                b"idat" => idat = Some(*f),
                _ => {}
            }
        }
        let mut achados = HashSet::new();
        for f in filhas {
            match &f.tipo {
                b"ilst" => self.ilst(f, nivel + 1, chaves.as_deref())?,
                b"iloc" => self.iloc(f, &itens, idat, &mut achados)?,
                b"xml " => self.xml(f)?,
                b"keys" | b"iinf" | b"idat" => {}
                b"iprp" | b"ipco" | b"uuid" | b"XMP_" | b"udta" | b"meta" => {
                    self.caixa(f, nivel + 1, false)?;
                }
                b"hdlr" | b"pitm" | b"iref" | b"dinf" | b"ipro" | b"grpl" | b"mhdr" | b"ctry"
                | b"lang" | b"free" | b"skip" | b"wide" => {}
                // `bxml` (XML binário) e o que o leitor não conhece.
                _ => self.pendente = true,
            }
        }
        // Item de metadado sem posição no `iloc`: não foi lido.
        if achados.len() != itens.len() {
            return Err(Falha::Malformado);
        }
        Ok(())
    }

    fn keys(&mut self, c: Caixa) -> Result<Vec<Vec<u8>>, Falha> {
        let d = self.conteudo(c)?;
        let mut v = Vec::new();
        let mut p = 8;
        for _ in 0..num(&d, 4, 4)? {
            let n = num(&d, p, 4)? as usize;
            if n < 8 {
                return Err(Falha::Malformado);
            }
            let fim = p.checked_add(n).ok_or(Falha::Malformado)?;
            v.push(d.get(p + 8..fim).ok_or(Falha::Malformado)?.to_vec());
            p = fim;
        }
        Ok(v)
    }

    fn ilst(&mut self, c: Caixa, nivel: usize, chaves: Option<&[Vec<u8>]>) -> Result<(), Falha> {
        let itens = self.filhas(c.ini, c.fim)?;
        // Item (nível + 1) e a caixa `data` dele (nível + 2).
        if !itens.is_empty() && nivel + 2 > PROFUNDIDADE {
            return Err(Falha::NaoSuportado);
        }
        for i in itens {
            // Com `keys`, um tipo que não é de quatro letras é o número da chave, a partir de 1.
            let numerico = !i
                .tipo
                .iter()
                .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | 0xA9));
            match chaves {
                Some(chaves) if numerico => {
                    let chave = (u32::from_be_bytes(i.tipo) as usize)
                        .checked_sub(1)
                        .and_then(|n| chaves.get(n))
                        .ok_or(Falha::Malformado)?;
                    self.dados(i, chave)?;
                }
                // Número de chave sem a caixa `keys`: não há como saber o que o valor é.
                None if numerico && i.tipo[0] == 0 => return Err(Falha::Malformado),
                _ => self.dados(i, &i.tipo)?,
            }
        }
        Ok(())
    }

    /// Anota em `itens` os itens EXIF e XMP declarados nas caixas `infe`.
    fn iinf(
        &mut self,
        c: Caixa,
        nivel: usize,
        itens: &mut HashMap<u64, Item>,
    ) -> Result<(), Falha> {
        if c.fim - c.ini < 4 {
            return Err(Falha::Malformado);
        }
        let versao = self.ler_em(c.ini, 1)?;
        // Versão e flags, e a contagem de 16 ou 32 bits.
        let ini = c.ini + if versao == [0] { 6 } else { 8 };
        if ini > c.fim {
            return Err(Falha::Malformado);
        }
        for f in self.filhas(ini, c.fim)? {
            if nivel + 1 > PROFUNDIDADE {
                return Err(Falha::NaoSuportado);
            }
            if &f.tipo != b"infe" {
                continue;
            }
            let d = self.conteudo(f)?;
            let versao = num(&d, 0, 1)?;
            let largura = match versao {
                0..=2 => 2,
                3 => 4,
                _ => return Err(Falha::NaoSuportado),
            };
            let id = num(&d, 4, largura)?;
            let protegido = num(&d, 4 + largura, 2)? != 0;
            let mut p = 6 + largura;
            let mut tipo: &[u8] = b"mime";
            if versao >= 2 {
                tipo = d.get(p..p + 4).ok_or(Falha::Malformado)?;
                p += 4;
            }
            let item = match tipo {
                b"Exif" => Item {
                    exif: true,
                    fechado: protegido,
                },
                b"mime" => {
                    let (_nome, p) = cstr(&d, p);
                    let (mime, p) = cstr(&d, p);
                    // Sem diferenciar maiúsculas e sem os parâmetros (`; charset=...`).
                    let base = mime.split(|b| *b == b';').next().unwrap_or_default();
                    let base = base.trim_ascii();
                    let de_xml: [&[u8]; 3] =
                        [b"application/rdf+xml", b"application/xml", b"text/xml"];
                    if !de_xml.iter().any(|m| base.eq_ignore_ascii_case(m)) {
                        continue;
                    }
                    let (codificacao, _) = cstr(&d, p);
                    Item {
                        exif: false,
                        fechado: protegido || !codificacao.is_empty(),
                    }
                }
                _ => continue,
            };
            // Dois itens com o mesmo número: um esconderia o outro.
            if itens.insert(id, item).is_some() {
                return Err(Falha::Malformado);
            }
        }
        Ok(())
    }

    /// Lê os extents dos itens procurados e passa o conteúdo aos leitores de EXIF e XMP.
    fn iloc(
        &mut self,
        c: Caixa,
        itens: &HashMap<u64, Item>,
        idat: Option<Caixa>,
        achados: &mut HashSet<u64>,
    ) -> Result<(), Falha> {
        let d = self.conteudo(c)?;
        let versao = num(&d, 0, 1)?;
        if versao > 2 {
            return Err(Falha::NaoSuportado);
        }
        let (a, b) = (num(&d, 4, 1)?, num(&d, 5, 1)?);
        let campo = |n: u64| match n {
            0 | 4 | 8 => Ok(n as usize),
            _ => Err(Falha::Malformado),
        };
        let de_offset = campo(a >> 4)?;
        let de_tamanho = campo(a & 15)?;
        let de_base = campo(b >> 4)?;
        let de_indice = if versao == 0 { 0 } else { campo(b & 15)? };
        let largura = if versao < 2 { 2 } else { 4 };
        let total = num(&d, 6, largura)?;
        let mut p = 6 + largura;
        for _ in 0..total {
            let id = num(&d, p, largura)?;
            p += largura;
            let mut metodo = 0;
            if versao > 0 {
                metodo = num(&d, p, 2)? & 15;
                p += 2;
            }
            let referencia = num(&d, p, 2)?;
            let base = num(&d, p + 2, de_base)?;
            p += 2 + de_base;
            let n = num(&d, p, 2)?;
            p += 2;
            let por_extent = de_indice + de_offset + de_tamanho;
            let depois = (n as usize)
                .checked_mul(por_extent)
                .and_then(|t| p.checked_add(t))
                .filter(|f| *f <= d.len())
                .ok_or(Falha::Malformado)?;
            let Some(item) = itens.get(&id) else {
                p = depois;
                continue;
            };
            // Dados em outro arquivo (`dref`) ou em outro item (método 2) não são seguidos.
            if item.fechado || referencia != 0 || metodo > 1 {
                return Err(Falha::NaoSuportado);
            }
            if n == 0 {
                return Err(Falha::Malformado);
            }
            self.extents += n;
            if self.extents > LIMITE_EXTENTS {
                return Err(Falha::NaoSuportado);
            }
            let mut dados = Vec::new();
            for _ in 0..n {
                p += de_indice;
                let offset = num(&d, p, de_offset)?;
                let tam = num(&d, p + de_offset, de_tamanho)?;
                p += de_offset + de_tamanho;
                // Tamanho zero quer dizer "a origem inteira".
                if tam == 0 {
                    return Err(Falha::NaoSuportado);
                }
                let mut pos = base.checked_add(offset).ok_or(Falha::Malformado)?;
                if metodo == 1 {
                    let idat = idat.ok_or(Falha::Malformado)?;
                    pos = pos.checked_add(idat.ini).ok_or(Falha::Malformado)?;
                    if pos.checked_add(tam).is_none_or(|f| f > idat.fim) {
                        return Err(Falha::Malformado);
                    }
                }
                dados.extend(self.ler_em(pos, tam)?);
            }
            achados.insert(id);
            if item.exif {
                // Quatro bytes com a distância até o cabeçalho TIFF.
                let salto = num(&dados, 0, 4)? as usize;
                let tiff = salto
                    .checked_add(4)
                    .and_then(|i| dados.get(i..))
                    .ok_or(Falha::Malformado)?;
                exif_com_prefixo(self.c, tiff)?;
            } else {
                xmp(self.c, &dados);
            }
        }
        Ok(())
    }
}

pub(super) fn ler<R: Read + Seek>(c: &mut Coletor, r: R, tamanho: u64) -> Result<(), Falha> {
    Leitor {
        r,
        tamanho,
        lido: 0,
        caixas: 0,
        extents: 0,
        pendente: false,
        c,
    }
    .arquivo()
}
