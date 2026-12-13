//! Um APK ou AAB inteiro: o ZIP aberto com limites (§4.14), o manifesto, os esquemas de assinatura e os
//! certificados. Nada é extraído para o disco: as entradas são lidas pelo nome exato, em memória e com
//! teto. Cada parte que não pôde ser lida vira uma falha com o motivo, e o resto continua.

use super::Falha;
use super::assinatura::{ler_bloco, nomes_do_diretorio};
use super::axml::ler_axml;
use super::der::{Certificado, certificados_pkcs7, ler_certificado};
use super::manifesto::{Manifesto, manifesto_de};
use super::proto::ler_xml_proto;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Maior artefato aceito (também o teto de download por asset).
pub const MAX_ARQUIVO: u64 = 300 << 20;
/// Maior número de entradas do ZIP.
pub const MAX_ENTRADAS: usize = 200_000;
/// Maior manifesto descomprimido.
pub const MAX_MANIFESTO: u64 = 8 << 20;
/// Maior arquivo de assinatura (`META-INF/*.RSA`).
pub const MAX_CERTIFICADO: u64 = 1 << 20;
/// Taxa de compressão acima da qual uma entrada grande é tratada como zip bomb.
pub const MAX_TAXA: u64 = 200;
/// Tamanho a partir do qual a taxa de compressão é conferida.
const TAXA_A_PARTIR_DE: u64 = 1 << 20;
/// Maior número de arquivos de assinatura v1 lidos.
const MAX_ASSINATURAS_V1: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tipo {
    Apk,
    Aab,
}

impl Tipo {
    /// Pela extensão (`.apk` ou `.aab`, sem diferenciar maiúsculas).
    pub fn do_nome(nome: &str) -> Option<Tipo> {
        let n = nome.to_ascii_lowercase();
        if n.ends_with(".apk") {
            Some(Tipo::Apk)
        } else if n.ends_with(".aab") {
            Some(Tipo::Aab)
        } else {
            None
        }
    }

    fn caminho_do_manifesto(self) -> &'static str {
        match self {
            Tipo::Apk => "AndroidManifest.xml",
            Tipo::Aab => "base/manifest/AndroidManifest.xml",
        }
    }
}

/// Qual parte do artefato falhou.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parte {
    /// O arquivo inteiro (não é ZIP, grande demais, entradas demais).
    Arquivo,
    Manifesto,
    /// O APK Signing Block.
    Assinatura,
    /// Um certificado ou arquivo de assinatura v1.
    Certificado,
}

/// Um certificado de signatário e os esquemas em que ele aparece (`"v1"`, `"v2"`, `"v3"`, `"v3.1"`).
#[derive(Clone, Debug)]
pub struct Assinante {
    pub certificado: Certificado,
    pub esquemas: Vec<&'static str>,
}

impl std::ops::Deref for Assinante {
    type Target = Certificado;
    fn deref(&self) -> &Certificado {
        &self.certificado
    }
}

/// O que foi lido de um artefato.
#[derive(Clone, Debug)]
pub struct Leitura {
    pub tipo: Tipo,
    pub manifesto: Option<Manifesto>,
    /// Certificados dos signatários, sem repetição: de todos os signatários dos esquemas v2, v3 e v3.1 do
    /// APK; da assinatura v1 (JAR) quando não há v2 nem v3, e sempre no AAB.
    pub certificados: Vec<Assinante>,
    pub v1: bool,
    pub v2: bool,
    pub v3: bool,
    pub falhas: Vec<(Parte, Falha)>,
}

impl Leitura {
    fn nova(tipo: Tipo) -> Leitura {
        Leitura {
            tipo,
            manifesto: None,
            certificados: vec![],
            v1: false,
            v2: false,
            v3: false,
            falhas: vec![],
        }
    }

    /// Leu ao menos o manifesto ou um certificado.
    pub fn leu_algo(&self) -> bool {
        self.manifesto.is_some() || !self.certificados.is_empty()
    }

    fn acrescentar_certificado(&mut self, der: &[u8], esquema: &'static str) {
        match ler_certificado(der) {
            Ok(c) => match self.certificados.iter_mut().find(|x| x.sha256 == c.sha256) {
                Some(a) => {
                    if !a.esquemas.contains(&esquema) {
                        a.esquemas.push(esquema);
                    }
                }
                None => self.certificados.push(Assinante {
                    certificado: c,
                    esquemas: vec![esquema],
                }),
            },
            Err(f) => self.falhas.push((Parte::Certificado, f)),
        }
    }
}

/// Lê um artefato do disco (sem seguir para fora do arquivo pedido; o tamanho é conferido antes).
pub fn ler_arquivo(caminho: &Path, tipo: Tipo) -> Leitura {
    let falha = |f| {
        let mut l = Leitura::nova(tipo);
        l.falhas.push((Parte::Arquivo, f));
        l
    };
    let Ok(meta) = std::fs::metadata(caminho) else {
        return falha(Falha::Malformado("file: cannot read"));
    };
    if !meta.is_file() {
        return falha(Falha::Malformado("file: not a regular file"));
    }
    let Ok(arquivo) = std::fs::File::open(caminho) else {
        return falha(Falha::Malformado("file: cannot read"));
    };
    ler(std::io::BufReader::new(arquivo), meta.len(), tipo)
}

/// Lê um artefato de `r`, que tem `tamanho` bytes.
pub fn ler<R: Read + Seek>(mut r: R, tamanho: u64, tipo: Tipo) -> Leitura {
    let mut l = Leitura::nova(tipo);
    if tamanho > MAX_ARQUIVO {
        l.falhas
            .push((Parte::Arquivo, Falha::Limite("file: larger than the limit")));
        return l;
    }
    // O diretório central lido à parte: conta as entradas e acha nome repetido, que o crate `zip`
    // esconde (duas cópias do manifesto são um truque conhecido contra verificadores).
    let alvo = tipo.caminho_do_manifesto();
    match nomes_do_diretorio(&mut r, tamanho, MAX_ENTRADAS) {
        Ok(nomes) => {
            if nomes.iter().filter(|n| *n == alvo).count() > 1 {
                l.falhas
                    .push((Parte::Manifesto, Falha::Malformado("zip: duplicate entry")));
                return l;
            }
        }
        Err(f) => {
            l.falhas.push((Parte::Arquivo, f));
            return l;
        }
    }
    if tipo == Tipo::Apk {
        match ler_bloco(&mut r, tamanho) {
            Ok(Some(b)) => {
                l.v2 = b.v2;
                l.v3 = b.v3;
                for (esquema, c) in &b.certificados {
                    l.acrescentar_certificado(c, esquema);
                }
                l.falhas
                    .extend(b.falhas.into_iter().map(|f| (Parte::Assinatura, f)));
            }
            Ok(None) => {}
            Err(f) => l.falhas.push((Parte::Assinatura, f)),
        }
    }
    if r.seek(SeekFrom::Start(0)).is_err() {
        l.falhas
            .push((Parte::Arquivo, Falha::Malformado("file: cannot read")));
        return l;
    }
    let mut z = match zip::ZipArchive::new(r) {
        Ok(z) => z,
        Err(_) => {
            l.falhas
                .push((Parte::Arquivo, Falha::Malformado("zip: not a zip archive")));
            return l;
        }
    };
    if z.len() > MAX_ENTRADAS {
        l.falhas
            .push((Parte::Arquivo, Falha::Limite("zip: too many entries")));
        return l;
    }
    // Nomes das entradas que interessam: o manifesto (contado, para recusar duplicata) e as assinaturas
    // v1 (`META-INF/<nome>.RSA|.DSA|.EC`, sem subpasta).
    let mut indices_manifesto = Vec::new();
    let mut indices_v1 = Vec::new();
    for i in 0..z.len() {
        let Ok(e) = z.by_index_raw(i) else {
            l.falhas
                .push((Parte::Arquivo, Falha::Malformado("zip: entry header")));
            return l;
        };
        let Ok(nome) = e.name().map(|n| n.into_owned()) else {
            continue;
        };
        if nome == alvo {
            indices_manifesto.push(i);
        } else if e_assinatura_v1(&nome) {
            indices_v1.push(i);
        }
    }
    match indices_manifesto.as_slice() {
        [] => l.falhas.push((
            Parte::Manifesto,
            Falha::Malformado(match tipo {
                Tipo::Apk => "apk: no AndroidManifest.xml",
                Tipo::Aab => "aab: no base/manifest/AndroidManifest.xml",
            }),
        )),
        [i] => match ler_entrada(&mut z, *i, MAX_MANIFESTO) {
            Ok(b) => {
                let elementos = match tipo {
                    Tipo::Apk => ler_axml(&b),
                    Tipo::Aab => ler_xml_proto(&b),
                };
                match elementos {
                    Ok(e) => l.manifesto = Some(manifesto_de(&e)),
                    Err(f) => l.falhas.push((Parte::Manifesto, f)),
                }
            }
            Err(f) => l.falhas.push((Parte::Manifesto, f)),
        },
        _ => l
            .falhas
            .push((Parte::Manifesto, Falha::Malformado("zip: duplicate entry"))),
    }
    l.v1 = !indices_v1.is_empty();
    // Com v2 ou v3, o Android (7+) não usa a v1; ela só é lida no APK sem esses esquemas e no AAB.
    let ler_v1 = tipo == Tipo::Aab || (!l.v2 && !l.v3);
    let indices_v1 = if ler_v1 { indices_v1 } else { vec![] };
    for &i in indices_v1.iter().take(MAX_ASSINATURAS_V1) {
        match ler_entrada(&mut z, i, MAX_CERTIFICADO).and_then(|b| certificados_pkcs7(&b)) {
            Ok(certs) if certs.is_empty() => l.falhas.push((
                Parte::Certificado,
                Falha::Malformado("pkcs7: no certificate"),
            )),
            Ok(certs) => {
                for c in &certs {
                    l.acrescentar_certificado(c, "v1");
                }
            }
            Err(f) => l.falhas.push((Parte::Certificado, f)),
        }
    }
    l
}

fn e_assinatura_v1(nome: &str) -> bool {
    let Some(arquivo) = nome.strip_prefix("META-INF/") else {
        return false;
    };
    let n = arquivo.to_ascii_uppercase();
    !arquivo.contains('/') && (n.ends_with(".RSA") || n.ends_with(".DSA") || n.ends_with(".EC"))
}

/// Lê a entrada `i` inteira, com teto de tamanho e de taxa de compressão.
fn ler_entrada<R: Read + Seek>(
    z: &mut zip::ZipArchive<R>,
    i: usize,
    limite: u64,
) -> Result<Vec<u8>, Falha> {
    let e = z
        .by_index(i)
        .map_err(|_| Falha::NaoSuportado("zip: entry compression"))?;
    let declarado = e.size();
    let comprimido = e.compressed_size().max(1);
    if declarado > limite {
        return Err(Falha::Limite("zip: entry larger than the limit"));
    }
    if declarado > TAXA_A_PARTIR_DE && declarado / comprimido > MAX_TAXA {
        return Err(Falha::Limite("zip: compression ratio"));
    }
    let mut v = Vec::new();
    e.take(limite + 1)
        .read_to_end(&mut v)
        .map_err(|_| Falha::Malformado("zip: entry data"))?;
    if v.len() as u64 > limite {
        return Err(Falha::Limite("zip: entry larger than the limit"));
    }
    Ok(v)
}
