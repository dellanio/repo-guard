//! Do texto baixado aos arquivos que os detectores leem: sem BOM e sem as sequências ANSI, em UTF-8, em
//! partes de no máximo [`MAXIMO`] bytes com [`SOBREPOSICAO`] entre elas, cada uma com uma primeira linha
//! neutra. Tudo em streaming: nunca há mais de uma parte na memória.

use std::io::{self, Read, Write};
use std::path::PathBuf;

/// Maior conteúdo de uma parte. O Gitleaks roda com limite de 5 MB por arquivo.
pub const MAXIMO: usize = 4_000_000;
/// Quanto uma parte repete do fim da anterior: o que cruza o corte é achado inteiro numa delas.
pub const SOBREPOSICAO: usize = 64 << 10;
/// A primeira linha de cada parte. O Gitleaks pula sem avisar o arquivo que parece binário pelos
/// primeiros bytes (e há assinaturas em deslocamentos como o 257 do `tar`).
const NEUTRA: usize = 600;
/// Onde o ISO 9660 põe a assinatura dele, longe da linha neutra.
const POSICAO_ISO: usize = 32_769;
/// Maior sequência ANSI retirada: uma sem fim não engole o texto.
const MAXIMO_ANSI: usize = 64;

/// Uma parte gravada.
pub struct Gravada {
    pub arquivo: PathBuf,
    /// Quantas linhas do texto vêm antes da primeira linha desta parte.
    pub linha_base: u64,
}

/// Como o texto de entrada é lido.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Codificacao {
    /// UTF-8 (ou bytes quaisquer), sem o BOM, se houver.
    Bytes,
    /// UTF-16 com BOM, convertido para UTF-8.
    Utf16 { le: bool },
}

impl Codificacao {
    /// A codificação que o começo do conteúdo declara, para a conversão.
    pub fn utf16(inicio: &[u8]) -> Option<Codificacao> {
        match inicio {
            [0xFF, 0xFE, ..] => Some(Codificacao::Utf16 { le: true }),
            [0xFE, 0xFF, ..] => Some(Codificacao::Utf16 { le: false }),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
enum Ansi {
    #[default]
    Fora,
    Escape(usize),
    Csi(usize),
}

impl Ansi {
    /// Copia `entrada` para `saida` sem as sequências de escape. O estado vale entre chamadas.
    fn filtrar(&mut self, entrada: &[u8], saida: &mut Vec<u8>) {
        for &b in entrada {
            *self = match (*self, b) {
                (Ansi::Fora, 0x1B) => Ansi::Escape(0),
                (Ansi::Fora, _) => {
                    saida.push(b);
                    Ansi::Fora
                }
                (Ansi::Escape(_), b'[') => Ansi::Csi(0),
                (Ansi::Escape(n), 0x20..=0x2F) if n < MAXIMO_ANSI => Ansi::Escape(n + 1),
                (Ansi::Escape(_), 0x30..=0x7E) => Ansi::Fora,
                (Ansi::Csi(n), 0x20..=0x3F) if n < MAXIMO_ANSI => Ansi::Csi(n + 1),
                (Ansi::Csi(_), 0x40..=0x7E) => Ansi::Fora,
                // Sequência quebrada: o byte é texto (ou o começo de outra).
                (_, 0x1B) => Ansi::Escape(0),
                (_, _) => {
                    saida.push(b);
                    Ansi::Fora
                }
            };
        }
    }
}

/// UTF-16 em pedaços: o byte que sobra e o substituto alto esperam o pedaço seguinte.
#[derive(Default)]
struct Utf16 {
    resto: Vec<u8>,
}

impl Utf16 {
    fn converter(&mut self, entrada: &[u8], le: bool, fim: bool) -> Vec<u8> {
        self.resto.extend_from_slice(entrada);
        let mut unidades: Vec<u16> = self
            .resto
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| {
                if le {
                    u16::from_le_bytes(*p)
                } else {
                    u16::from_be_bytes(*p)
                }
            })
            .collect();
        if !fim
            && unidades
                .last()
                .is_some_and(|u| (0xD800..=0xDBFF).contains(u))
        {
            unidades.pop();
        }
        self.resto.drain(..unidades.len() * 2);
        char::decode_utf16(unidades)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect::<String>()
            .into_bytes()
    }
}

fn linhas(b: &[u8]) -> u64 {
    b.iter().filter(|&&c| c == b'\n').count() as u64
}

/// Onde cortar uma parte cheia: depois da última quebra de linha da segunda metade, ou no limite.
fn corte(b: &[u8]) -> usize {
    b[MAXIMO / 2..MAXIMO]
        .iter()
        .rposition(|&c| c == b'\n')
        .map_or(MAXIMO, |i| MAXIMO / 2 + i + 1)
}

/// Onde a parte seguinte começa: [`SOBREPOSICAO`] antes do corte, recuado ao começo da linha quando há um
/// por perto.
fn retomada(b: &[u8], corte: usize) -> usize {
    let de = corte - SOBREPOSICAO;
    b[de - SOBREPOSICAO..de]
        .iter()
        .rposition(|&c| c == b'\n')
        .map_or(de, |i| de - SOBREPOSICAO + i + 1)
}

fn gravar(caminho: PathBuf, conteudo: &[u8], linha_base: u64) -> io::Result<Gravada> {
    let mut neutra = NEUTRA;
    let iso = POSICAO_ISO - neutra - 1;
    if conteudo.get(iso..iso + 5) == Some(b"CD001") {
        neutra += 8;
    }
    let mut f = std::fs::File::create(&caminho)?;
    let mut primeira = vec![b'#'; neutra];
    primeira.push(b'\n');
    f.write_all(&primeira)?;
    f.write_all(conteudo)?;
    Ok(Gravada {
        arquivo: caminho,
        linha_base,
    })
}

/// Grava o texto de `leitor` em partes, com os nomes dados por `novo`. `continuar` é perguntado entre os
/// pedaços: `false` para no meio, e o segundo valor devolvido é `false` (o texto não foi lido inteiro).
pub fn partir(
    leitor: &mut dyn Read,
    codificacao: Codificacao,
    novo: &mut dyn FnMut() -> PathBuf,
    continuar: &dyn Fn() -> bool,
) -> io::Result<(Vec<Gravada>, bool)> {
    let mut partes = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut linha_base = 0u64;
    let mut ansi = Ansi::default();
    let mut utf16 = Utf16::default();
    let mut pedaco = vec![0u8; 64 << 10];
    let mut primeiro = true;
    let mut completo = true;
    loop {
        if !continuar() {
            completo = false;
            break;
        }
        // O primeiro pedaço vem cheio, para o BOM não chegar partido.
        let mut n = 0;
        while n < pedaco.len() {
            match leitor.read(&mut pedaco[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let mut lido = &pedaco[..n];
        if primeiro {
            primeiro = false;
            lido = match codificacao {
                Codificacao::Bytes => lido.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(lido),
                Codificacao::Utf16 { .. } => lido.get(2..).unwrap_or_default(),
            };
        }
        match codificacao {
            Codificacao::Bytes => ansi.filtrar(lido, &mut buf),
            Codificacao::Utf16 { le } => {
                let convertido = utf16.converter(lido, le, n == 0);
                ansi.filtrar(&convertido, &mut buf);
            }
        }
        while buf.len() > MAXIMO {
            let fim = corte(&buf);
            partes.push(gravar(novo(), &buf[..fim], linha_base)?);
            let inicio = retomada(&buf, fim);
            linha_base += linhas(&buf[..inicio]);
            buf.drain(..inicio);
        }
        if n == 0 {
            break;
        }
    }
    if !buf.is_empty() {
        partes.push(gravar(novo(), &buf, linha_base)?);
    }
    Ok((partes, completo))
}
