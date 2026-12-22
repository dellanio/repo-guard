//! Do texto baixado aos arquivos que os detectores leem: sem BOM e sem as sequências ANSI, em UTF-8, em
//! partes de no máximo [`MAXIMO`] bytes com [`SOBREPOSICAO`] entre elas, cada uma com uma primeira linha
//! neutra. Tudo em streaming: nunca há mais de uma parte na memória.

use std::io::{self, Read, Write};
use std::path::PathBuf;

/// Maior conteúdo de uma parte. O Gitleaks (v8.30.1, `sources/file.go`) lê o arquivo em blocos de
/// `defaultBufferSize` = 100.000 bytes e só estende o bloco até uma linha em branco: um segredo na borda
/// de um bloco, em texto sem linha em branco, se perde. A primeira leitura de um arquivo comum traz o
/// arquivo todo quando ele cabe no bloco, então cada parte, com a linha neutra, fica abaixo disso.
pub const MAXIMO: usize = 96_000;
/// Quanto uma parte repete do fim da anterior: o que cruza o corte é achado inteiro numa delas.
pub const SOBREPOSICAO: usize = 16 << 10;
/// Até quanto a retomada recua além disso para começar no começo de uma linha.
const JANELA: usize = 4 << 10;
/// A primeira linha de cada parte. O Gitleaks pula sem avisar o arquivo que parece binário pelos
/// primeiros bytes (e há assinaturas em deslocamentos como o 257 do `tar`).
const NEUTRA: usize = 600;
/// Onde o ISO 9660 põe a assinatura dele, longe da linha neutra.
const POSICAO_ISO: usize = 32_769;
/// Maior sequência ANSI retirada: uma sem fim não engole o texto.
const MAXIMO_ANSI: usize = 64;
/// Tantos dígitos seguidos não são parâmetro de cor nem de cursor.
const DIGITOS_DE_DADO: usize = 6;

/// Uma parte gravada.
pub struct Gravada {
    pub arquivo: PathBuf,
    /// Quantas linhas do texto vêm antes da primeira linha desta parte.
    pub linha_base: u64,
    /// Onde o conteúdo desta parte começa no texto filtrado, em bytes; zero abre um texto.
    pub inicio: u64,
}

/// O que [`partir`] fez.
pub struct Partido {
    pub partes: Vec<Gravada>,
    /// `false`: o texto não foi lido inteiro.
    pub completo: bool,
    /// Uma sequência de escape pode ter comido texto (uma letra grudada no que vem depois, ou uma corrida de
    /// dígitos): ele precisa ser lido também preservando.
    pub ambiguo: bool,
}

/// Como o texto de entrada é lido.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Codificacao {
    /// UTF-8 (ou bytes quaisquer), sem o BOM, se houver.
    Bytes,
    /// UTF-16 com BOM, convertido para UTF-8.
    Utf16 { le: bool },
    /// UTF-32 com BOM, convertido para UTF-8.
    Utf32 { le: bool },
}

impl Codificacao {
    /// A codificação que o BOM no começo do conteúdo declara, quando ele pede conversão.
    pub fn do_bom(inicio: &[u8]) -> Option<Codificacao> {
        match inicio {
            // Antes do UTF-16 LE, que é o começo dele.
            [0xFF, 0xFE, 0, 0, ..] => Some(Codificacao::Utf32 { le: true }),
            [0, 0, 0xFE, 0xFF, ..] => Some(Codificacao::Utf32 { le: false }),
            [0xFF, 0xFE, ..] => Some(Codificacao::Utf16 { le: true }),
            [0xFE, 0xFF, ..] => Some(Codificacao::Utf16 { le: false }),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
enum Estado {
    #[default]
    Fora,
    Escape(usize),
    Csi(usize),
}

/// Retira as sequências de escape; o estado vale entre chamadas.
#[derive(Default)]
struct Ansi {
    estado: Estado,
    /// Os bytes da sequência em curso, depois do `ESC` e do `[`: voltam ao texto se ela não fechar.
    corpo: Vec<u8>,
    /// Deixa no texto o que uma sequência pode ter comido.
    preservar: bool,
    /// Uma letra foi retirada e o próximo byte do texto ainda não veio.
    pendente: bool,
    ambiguo: bool,
}

impl Ansi {
    fn texto(&mut self, b: u8, saida: &mut Vec<u8>) {
        self.ambiguo |= self.pendente && (b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        self.pendente = false;
        saida.push(b);
    }

    fn fim_sem_parametro(&mut self, b: u8, saida: &mut Vec<u8>) {
        if b.is_ascii_alphabetic() {
            if self.preservar {
                saida.push(b);
            } else {
                self.pendente = true;
            }
        }
    }

    /// A sequência não fechou: os bytes dela são texto.
    fn devolver(&mut self, saida: &mut Vec<u8>) {
        for b in std::mem::take(&mut self.corpo) {
            self.texto(b, saida);
        }
    }

    /// A letra `b` fecha uma sequência `CSI` de `n` bytes. Uma corrida de dígitos que cor e cursor não têm
    /// pode ser dado: a passagem que preserva a mantém inteira.
    fn fim_csi(&mut self, n: usize, b: u8, saida: &mut Vec<u8>) {
        let corrida = self
            .corpo
            .split(|c| !c.is_ascii_digit())
            .any(|d| d.len() >= DIGITOS_DE_DADO);
        if corrida {
            if self.preservar {
                self.devolver(saida);
                saida.push(b);
            } else {
                self.ambiguo = true;
            }
        } else if n == 0 {
            self.fim_sem_parametro(b, saida);
        }
        self.corpo.clear();
    }

    /// Copia `entrada` para `saida` sem as sequências de escape.
    fn filtrar(&mut self, entrada: &[u8], saida: &mut Vec<u8>) {
        for &b in entrada {
            self.estado = match (self.estado, b) {
                (Estado::Fora, 0x1B) => Estado::Escape(0),
                (Estado::Fora, _) => {
                    self.texto(b, saida);
                    Estado::Fora
                }
                (Estado::Escape(0), b'[') => Estado::Csi(0),
                (Estado::Escape(n), 0x20..=0x2F) if n < MAXIMO_ANSI => {
                    self.corpo.push(b);
                    Estado::Escape(n + 1)
                }
                (Estado::Escape(n), 0x30..=0x7E) => {
                    if n == 0 {
                        self.fim_sem_parametro(b, saida);
                    }
                    self.corpo.clear();
                    Estado::Fora
                }
                // Parâmetros (0x30-0x3F) só antes dos intermediários (0x20-0x2F).
                (Estado::Csi(n), 0x20..=0x3F)
                    if n < MAXIMO_ANSI
                        && (b < 0x30 || self.corpo.last().is_none_or(|&u| u >= 0x30)) =>
                {
                    self.corpo.push(b);
                    Estado::Csi(n + 1)
                }
                (Estado::Csi(n), 0x40..=0x7E) => {
                    self.fim_csi(n, b, saida);
                    Estado::Fora
                }
                // Sequência quebrada: o que ela tinha é texto, e o byte também (ou o começo de outra).
                (_, 0x1B) => {
                    self.devolver(saida);
                    Estado::Escape(0)
                }
                (_, _) => {
                    self.devolver(saida);
                    self.texto(b, saida);
                    Estado::Fora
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

/// UTF-32 em pedaços.
#[derive(Default)]
struct Utf32 {
    resto: Vec<u8>,
}

impl Utf32 {
    fn converter(&mut self, entrada: &[u8], le: bool) -> Vec<u8> {
        self.resto.extend_from_slice(entrada);
        let (quartetos, _) = self.resto.as_chunks::<4>();
        let texto: String = quartetos
            .iter()
            .map(|q| {
                let u = if le {
                    u32::from_le_bytes(*q)
                } else {
                    u32::from_be_bytes(*q)
                };
                char::from_u32(u).unwrap_or(char::REPLACEMENT_CHARACTER)
            })
            .collect();
        let lidos = quartetos.len() * 4;
        self.resto.drain(..lidos);
        texto.into_bytes()
    }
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
    b[de - JANELA..de]
        .iter()
        .rposition(|&c| c == b'\n')
        .map_or(de, |i| de - JANELA + i + 1)
}

fn gravar(caminho: PathBuf, conteudo: &[u8], linha_base: u64, inicio: u64) -> io::Result<Gravada> {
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
        inicio,
    })
}

/// Grava o texto de `leitor` em partes, com os nomes dados por `novo`. `continuar` é perguntado entre os
/// pedaços: `false` para no meio. `preservar` deixa a letra das sequências sem parâmetro e, inteira, a que tem
/// uma corrida de dígitos.
pub fn partir(
    leitor: &mut dyn Read,
    codificacao: Codificacao,
    preservar: bool,
    novo: &mut dyn FnMut() -> PathBuf,
    continuar: &dyn Fn() -> bool,
) -> io::Result<Partido> {
    let mut partes = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut linha_base = 0u64;
    let mut posicao = 0u64;
    let mut ansi = Ansi {
        preservar,
        ..Default::default()
    };
    let mut utf16 = Utf16::default();
    let mut utf32 = Utf32::default();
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
                Codificacao::Utf32 { .. } => lido.get(4..).unwrap_or_default(),
            };
        }
        match codificacao {
            Codificacao::Bytes => ansi.filtrar(lido, &mut buf),
            Codificacao::Utf16 { le } => {
                let convertido = utf16.converter(lido, le, n == 0);
                ansi.filtrar(&convertido, &mut buf);
            }
            Codificacao::Utf32 { le } => ansi.filtrar(&utf32.converter(lido, le), &mut buf),
        }
        while buf.len() > MAXIMO {
            let fim = corte(&buf);
            partes.push(gravar(novo(), &buf[..fim], linha_base, posicao)?);
            let inicio = retomada(&buf, fim);
            linha_base += linhas(&buf[..inicio]);
            posicao += inicio as u64;
            buf.drain(..inicio);
        }
        if n == 0 {
            break;
        }
    }
    // O texto acabou no meio de uma sequência.
    ansi.devolver(&mut buf);
    if !buf.is_empty() {
        partes.push(gravar(novo(), &buf, linha_base, posicao)?);
    }
    Ok(Partido {
        partes,
        completo,
        ambiguo: ansi.ambiguo,
    })
}
