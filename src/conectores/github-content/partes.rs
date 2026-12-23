//! Do texto baixado aos arquivos que os detectores leem: sem BOM e sem as sequências ANSI, em UTF-8, em
//! partes cortadas pelas regras do `secrets` ([`Cortador`]), cada uma com a primeira linha neutra dele; e,
//! quando um corte cai no meio de uma linha, também inteiro. Tudo em streaming: na memória ficam uma parte
//! e, até o limite por arquivo do Gitleaks, o texto inteiro.

use crate::materializar::{
    BLOCO_GITLEAKS_BYTES, Cortador, LIMITE_ARQUIVO_BYTES, MAXIMO_DA_PARTE, com_cabecalho,
};
use crate::nomes_gitleaks::parece_aplicacao;
use std::io::{self, Read};
use std::path::PathBuf;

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
    /// O texto inteiro, gravado além das partes quando um corte cai no meio de uma linha.
    pub inteiro: bool,
    /// A primeira linha do arquivo é a neutra (as partes, e o texto inteiro que o Gitleaks pularia).
    pub neutra: bool,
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
        // Modo privado (`ESC[?25h`, `ESC[?2004l`): comum.
        let privado = matches!(b, b'h' | b'l')
            && matches!(self.corpo.as_slice(), [b'?', d @ ..] if d.iter().all(u8::is_ascii_digit));
        if corrida {
            if self.preservar {
                self.devolver(saida);
                saida.push(b);
            } else {
                self.ambiguo = true;
            }
        } else if n == 0 || !(privado || matches!(b, b'm' | b'K' | b'H' | b'G' | b'J')) {
            // Com parâmetros, só cor, apagar e posicionar o cursor são comuns: outra letra depois deles pode
            // ser a primeira do texto que segue uma sequência quebrada.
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
                    // Depois de intermediários, só a escolha do conjunto de caracteres (`ESC ( B`) é
                    // comum.
                    let conjunto = b == b'B' && matches!(self.corpo.as_slice(), b"(" | b")");
                    if n == 0 || !conjunto {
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

/// Uma parte como o `secrets` a escreve: o cabeçalho, mais longo enquanto o conjunto parece uma aplicação.
/// `novo` recebe o tamanho e se é o texto inteiro, e devolve onde gravar.
fn gravar(
    novo: &mut dyn FnMut(usize, bool) -> PathBuf,
    trecho: &[u8],
    linha_base: u64,
    inicio: u64,
) -> io::Result<Gravada> {
    let mut bytes = Vec::with_capacity(BLOCO_GITLEAKS_BYTES);
    com_cabecalho(trecho, &mut bytes);
    let arquivo = novo(bytes.len(), false);
    std::fs::write(&arquivo, bytes)?;
    Ok(Gravada {
        arquivo,
        linha_base,
        inicio,
        inteiro: false,
        neutra: true,
    })
}

/// O texto inteiro, para o Gitleaks ler o que leria sem partir. Um que ele pularia pelos primeiros bytes vai
/// depois da mesma linha neutra das partes.
fn gravar_inteiro(
    novo: &mut dyn FnMut(usize, bool) -> PathBuf,
    texto: &[u8],
) -> io::Result<Gravada> {
    let neutra = parece_aplicacao(texto);
    let mut com_linha = Vec::new();
    let bytes = if neutra {
        com_cabecalho(texto, &mut com_linha);
        &com_linha[..]
    } else {
        texto
    };
    let arquivo = novo(bytes.len(), true);
    std::fs::write(&arquivo, bytes)?;
    Ok(Gravada {
        arquivo,
        linha_base: 0,
        inicio: 0,
        inteiro: true,
        neutra,
    })
}

/// Junta `mais` ao texto inteiro; passado o limite por arquivo do Gitleaks, ele é largado.
fn acumular(inteiro: &mut Option<Vec<u8>>, mais: &[u8]) {
    match inteiro {
        Some(t) if (t.len() + mais.len()) as u64 <= LIMITE_ARQUIVO_BYTES => {
            t.extend_from_slice(mais);
        }
        _ => *inteiro = None,
    }
}

/// Grava o texto de `leitor` em partes, com os nomes dados por `novo`. `continuar` é perguntado entre os
/// pedaços: `false` para no meio. `preservar` deixa a letra das sequências sem parâmetro e, inteira, a que tem
/// uma corrida de dígitos.
pub fn partir(
    leitor: &mut dyn Read,
    codificacao: Codificacao,
    preservar: bool,
    novo: &mut dyn FnMut(usize, bool) -> PathBuf,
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
    let mut cortador = Cortador::default();
    // O texto filtrado, enquanto o Gitleaks ainda o leria inteiro, e se algum corte caiu no meio de linha.
    let mut inteiro = Some(Vec::new());
    let mut no_meio = false;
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
        let ja = buf.len();
        match codificacao {
            Codificacao::Bytes => ansi.filtrar(lido, &mut buf),
            Codificacao::Utf16 { le } => {
                let convertido = utf16.converter(lido, le, n == 0);
                ansi.filtrar(&convertido, &mut buf);
            }
            Codificacao::Utf32 { le } => ansi.filtrar(&utf32.converter(lido, le), &mut buf),
        }
        acumular(&mut inteiro, &buf[ja..]);
        while buf.len() > MAXIMO_DA_PARTE {
            let (fim, proximo) = cortador.cortar(&buf);
            partes.push(gravar(novo, &buf[..fim], linha_base, posicao)?);
            no_meio |= buf[fim - 1] != b'\n' || buf[proximo - 1] != b'\n';
            linha_base += linhas(&buf[..proximo]);
            posicao += proximo as u64;
            buf.drain(..proximo);
        }
        if n == 0 {
            break;
        }
    }
    // O texto acabou no meio de uma sequência.
    let ja = buf.len();
    ansi.devolver(&mut buf);
    acumular(&mut inteiro, &buf[ja..]);
    if !buf.is_empty() {
        partes.push(gravar(novo, &buf, linha_base, posicao)?);
    }
    if let Some(texto) = inteiro.filter(|_| no_meio && completo) {
        partes.push(gravar_inteiro(novo, &texto)?);
    }
    Ok(Partido {
        partes,
        completo,
        ambiguo: ansi.ambiguo,
    })
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::materializar::trechos;

    /// Texto sem BOM nem ANSI com linhas curtas e longas, blocos base64 e hexadecimais e chaves abertas.
    fn gerado(semente: u64) -> Vec<u8> {
        let mut x = semente.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut sorteio = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let chave = format!("-----BEGIN {} KEY-----", "PRIVATE");
        let fim = format!("-----END {} KEY-----", "PRIVATE");
        let mut t = Vec::new();
        let tamanho = 100_000 + sorteio(600_000) as usize;
        while t.len() < tamanho {
            let teto = [80, 3_000, 30_000, 250_000][sorteio(4) as usize];
            let n = 1 + sorteio(teto) as usize;
            match sorteio(6) {
                0 => {
                    t.extend((0..n / 40).flat_map(|_| b"uma linha curta qualquer de um log.....\n"))
                }
                1 => t.extend(std::iter::repeat_n(b'Q', n)),
                2 => t.extend(std::iter::repeat_n(b'7', n)),
                3 => t.extend((0..n / 3).flat_map(|_| b"u. ")),
                4 => t.extend_from_slice(chave.as_bytes()),
                _ => t.extend_from_slice(fim.as_bytes()),
            }
            if sorteio(3) == 0 {
                t.push(b'\n');
            }
        }
        t
    }

    #[test]
    fn os_cortes_sao_os_do_secrets() {
        let dir = tempfile::tempdir().unwrap();
        for semente in 0..60 {
            let texto = gerado(semente);
            let mut n = 0;
            let mut novo = |_: usize, _: bool| {
                n += 1;
                dir.path().join(format!("{semente}-{n}"))
            };
            let partido = partir(
                &mut texto.as_slice(),
                Codificacao::Bytes,
                false,
                &mut novo,
                &|| true,
            )
            .unwrap();
            let daqui: Vec<(usize, usize)> = partido
                .partes
                .iter()
                .filter(|p| !p.inteiro)
                .map(|p| {
                    let c = std::fs::read(&p.arquivo).unwrap();
                    let cabecalho = c.iter().position(|&b| b == b'\n').unwrap() + 1;
                    let inicio = p.inicio as usize;
                    let fim = inicio + c.len() - cabecalho;
                    assert_eq!(&c[cabecalho..], &texto[inicio..fim]);
                    (inicio, fim)
                })
                .collect();
            assert_eq!(daqui, trechos(&texto), "semente {semente}");
        }
    }
}
