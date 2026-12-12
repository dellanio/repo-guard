//! Instalação verificada (§4.13): baixa o pacote, confere o SHA-256 do manifesto **antes** de abri-lo,
//! extrai só o executável e os companheiros esperados e grava de forma atômica. Se qualquer passo falha, nada fica gravado.
//!
//! A rede só aparece em `baixar_https`, chamado pelo `doctor --install`. Os testes passam um `baixar`
//! falso a `instalar_em`.

use super::{Ferramenta, FormatoPacote, Plataforma, caminho_instalado, pasta_ferramentas};
use crate::i18n::{Idioma, Msg, msg, t};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Limite do pacote baixado e de cada arquivo extraído (o executável e cada companheiro): `200 MiB`.
pub const LIMITE_PACOTE_BYTES: u64 = 200 << 20;

/// Limite de entradas num pacote (contra pacote montado para esgotar memória ou tempo).
pub const LIMITE_ENTRADAS: usize = 10_000;

/// O pacote descomprimido inteiro (todas as entradas, não só o membro) pode ter até este múltiplo do
/// limite. Barra a bomba de compressão em entradas que não são o membro.
const FATOR_DESCOMPRIMIDO: u64 = 2;

/// O que passou do limite de tamanho.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjetoLimite {
    Pacote,
    BinarioExtraido,
    PacoteDescomprimido,
}

#[derive(Debug)]
pub enum ErroInstalacao {
    /// O manifesto não tem pacote da ferramenta para a plataforma.
    SemPacote {
        ferramenta: String,
        plataforma: Plataforma,
    },
    /// A pasta de ferramentas não é absoluta (resolveria contra a pasta atual).
    PastaInvalida(PathBuf),
    UrlNaoHttps(String),
    /// O texto do erro de rede (ou o motivo em inglês de `baixar_https`).
    Download(String),
    AcimaDoLimite {
        o_que: ObjetoLimite,
        limite: u64,
    },
    HashDivergente {
        esperado: String,
        obtido: String,
    },
    /// O pacote não abre como o formato declarado (texto do erro da biblioteca de extração).
    PacoteInvalido(String),
    /// Entrada com `..`, caminho absoluto, link, tipo especial ou o membro repetido.
    PacoteInseguro(Msg),
    MembroAusente(String),
    /// Um arquivo companheiro (DLL) listado no manifesto não está no pacote.
    CompanheiroAusente(String),
    /// O texto do erro do sistema operacional.
    Gravacao(String),
}

impl ErroInstalacao {
    /// O erro como a pessoa o lê, no idioma pedido.
    pub fn texto(&self, idioma: Idioma) -> String {
        match self {
            ErroInstalacao::PacoteInseguro(motivo) => {
                t(idioma, &msg::tools_package_refused(t(idioma, motivo)))
            }
            outro => t(idioma, &outro.mensagem()),
        }
    }

    /// A mensagem de cada variante, menos `PacoteInseguro`, que embrulha outra mensagem.
    fn mensagem(&self) -> Msg {
        match self {
            ErroInstalacao::SemPacote {
                ferramenta,
                plataforma,
            } => msg::tools_no_package(plataforma, ferramenta),
            ErroInstalacao::PastaInvalida(p) => msg::tools_folder_invalid(p.display()),
            ErroInstalacao::UrlNaoHttps(u) => msg::tools_url_not_https(u),
            ErroInstalacao::Download(m) => msg::tools_download_failed(m),
            ErroInstalacao::AcimaDoLimite { o_que, limite } => {
                let mib = limite / (1 << 20);
                match o_que {
                    ObjetoLimite::Pacote => msg::tools_package_over_limit(mib),
                    ObjetoLimite::BinarioExtraido => msg::tools_binary_over_limit(mib),
                    ObjetoLimite::PacoteDescomprimido => msg::tools_unpacked_over_limit(mib),
                }
            }
            ErroInstalacao::HashDivergente { esperado, obtido } => {
                msg::tools_hash_mismatch(esperado, obtido)
            }
            ErroInstalacao::PacoteInvalido(m) => msg::tools_package_unreadable(m),
            ErroInstalacao::PacoteInseguro(_) => unreachable!("tratado em `texto`"),
            ErroInstalacao::MembroAusente(m) => msg::tools_member_missing(m),
            ErroInstalacao::CompanheiroAusente(c) => msg::tools_companion_missing(c),
            ErroInstalacao::Gravacao(m) => msg::tools_write_failed(m),
        }
    }
}

/// O texto em inglês, para depuração e para o trait `Error`. A CLI imprime `texto(idioma)`.
impl fmt::Display for ErroInstalacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.texto(Idioma::En))
    }
}

impl std::error::Error for ErroInstalacao {}

/// Instala `f` para `p` em `pasta_ferramentas()`, com o limite de `200 MiB`.
pub fn instalar(
    f: &Ferramenta,
    p: Plataforma,
    baixar: &dyn Fn(&str) -> Result<Vec<u8>, String>,
) -> Result<PathBuf, ErroInstalacao> {
    instalar_em(f, p, &pasta_ferramentas(), LIMITE_PACOTE_BYTES, baixar)
}

/// Como `instalar`, com a pasta e o limite explícitos. Ordem: confere a pasta, baixa, confere o tamanho,
/// confere o SHA-256, extrai em memória só o `membro` e os companheiros e só então grava (arquivo temporário na mesma pasta
/// e renomeação). Devolve o caminho do binário instalado.
pub fn instalar_em(
    f: &Ferramenta,
    p: Plataforma,
    pasta: &Path,
    limite_bytes: u64,
    baixar: &dyn Fn(&str) -> Result<Vec<u8>, String>,
) -> Result<PathBuf, ErroInstalacao> {
    let pacote = f.pacote(p).ok_or_else(|| ErroInstalacao::SemPacote {
        ferramenta: f.nome.to_string(),
        plataforma: p,
    })?;
    if !pasta.is_absolute() {
        return Err(ErroInstalacao::PastaInvalida(pasta.to_path_buf()));
    }
    if !pacote.url.starts_with("https://") {
        return Err(ErroInstalacao::UrlNaoHttps(pacote.url.to_string()));
    }

    let bytes = baixar(pacote.url).map_err(ErroInstalacao::Download)?;
    if bytes.len() as u64 > limite_bytes {
        return Err(ErroInstalacao::AcimaDoLimite {
            o_que: ObjetoLimite::Pacote,
            limite: limite_bytes,
        });
    }
    let obtido = hex::encode(Sha256::digest(&bytes));
    if obtido != pacote.sha256 {
        return Err(ErroInstalacao::HashDivergente {
            esperado: pacote.sha256.to_string(),
            obtido,
        });
    }

    let destino = caminho_instalado(f, p, pasta).expect("pacote da plataforma existe");
    let dir = destino.parent().expect("destino tem pasta");
    let arquivos: Vec<(PathBuf, Vec<u8>)> = match pacote.formato {
        // O asset é o próprio executável: o hash e o limite de tamanho já foram conferidos.
        FormatoPacote::Binario => vec![(destino.clone(), bytes)],
        formato => {
            // Alvos no pacote: o membro (com a pasta, se houver) e os companheiros da mesma pasta.
            let pasta_do_membro = pacote.membro.rsplit_once('/').map_or("", |(d, _)| d);
            let mut alvos = vec![pacote.membro.to_string()];
            for c in pacote.companheiros {
                alvos.push(if pasta_do_membro.is_empty() {
                    (*c).to_string()
                } else {
                    format!("{pasta_do_membro}/{c}")
                });
            }
            let achados = match formato {
                FormatoPacote::TarGz => extrair_tar_gz(&bytes, &alvos, limite_bytes)?,
                _ => extrair_zip(&bytes, &alvos, limite_bytes)?,
            };
            let mut nomes = vec![pacote.nome_instalado()];
            nomes.extend(pacote.companheiros.iter().copied());
            let mut arquivos = Vec::new();
            for (i, (achado, nome)) in achados.into_iter().zip(nomes).enumerate() {
                let Some(dados) = achado else {
                    return Err(if i == 0 {
                        ErroInstalacao::MembroAusente(pacote.membro.to_string())
                    } else {
                        ErroInstalacao::CompanheiroAusente(nome.to_string())
                    });
                };
                arquivos.push((dir.join(nome), dados));
            }
            arquivos
        }
    };
    gravar_atomico(dir, &arquivos)?;
    Ok(destino)
}

/// O cliente HTTPS do `doctor`: só `https://` (também em cada redirecionamento), até 10 redirecionamentos.
fn agente_https(timeout_global: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(10)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_global(Some(timeout_global))
        .user_agent(concat!("repoguard/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// Download real, só para o `doctor --install`: só `https://` (também em cada redirecionamento) e no
/// máximo `LIMITE_PACOTE_BYTES`.
pub fn baixar_https(url: &str) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err(t(Idioma::En, &msg::tools_url_not_https(url)));
    }
    let agente = agente_https(Duration::from_secs(600));
    let mut resposta = agente.get(url).call().map_err(|e| format!("{url}: {e}"))?;
    resposta
        .body_mut()
        .with_config()
        .limit(LIMITE_PACOTE_BYTES)
        .read_to_vec()
        .map_err(|e| format!("{url}: {e}"))
}

/// Tempo máximo de um download grande (a base do npm passa de 200 MB).
const TIMEOUT_DOWNLOAD_GRANDE: Duration = Duration::from_secs(3600);

/// Como `baixar_https`, mas grava o corpo em streaming em `destino`, sem guardá-lo na memória, e com o
/// limite de `limite` bytes. Devolve os bytes gravados. Se falhar ou passar do limite, apaga `destino`.
pub fn baixar_https_para_arquivo(url: &str, destino: &Path, limite: u64) -> Result<u64, String> {
    if !url.starts_with("https://") {
        return Err(t(Idioma::En, &msg::tools_url_not_https(url)));
    }
    let agente = agente_https(TIMEOUT_DOWNLOAD_GRANDE);
    let mut resposta = agente.get(url).call().map_err(|e| format!("{url}: {e}"))?;
    // O limite do `ureq` é uma segunda trava: `copiar_com_limite` já para no teto.
    let leitor = resposta
        .body_mut()
        .with_config()
        .limit(limite.saturating_add(1))
        .reader();
    copiar_com_limite(leitor, destino, limite).map_err(|e| format!("{url}: {e}"))
}

/// Copia `leitor` para um arquivo novo em `destino`, parando em `limite` bytes. Devolve os bytes
/// gravados; em erro, ou se o corpo passar do limite, apaga o arquivo parcial.
pub fn copiar_com_limite(leitor: impl Read, destino: &Path, limite: u64) -> Result<u64, String> {
    let resultado = (|| {
        let arquivo = std::fs::File::create(destino).map_err(|e| e.to_string())?;
        let mut saida = io::BufWriter::new(arquivo);
        let n = io::copy(&mut leitor.take(limite.saturating_add(1)), &mut saida)
            .map_err(|e| e.to_string())?;
        if n > limite {
            return Err(format!(
                "the download went over the limit of {limite} bytes"
            ));
        }
        saida.flush().map_err(|e| e.to_string())?;
        Ok(n)
    })();
    if resultado.is_err() {
        let _ = std::fs::remove_file(destino);
    }
    resultado
}

// ---------------------------------------------------------------------------------------------------
// Extração
// ---------------------------------------------------------------------------------------------------

fn invalido(e: impl fmt::Display) -> ErroInstalacao {
    ErroInstalacao::PacoteInvalido(e.to_string())
}

fn inseguro(m: Msg) -> ErroInstalacao {
    ErroInstalacao::PacoteInseguro(m)
}

/// Componentes de um caminho de entrada de pacote, recusando o que poderia escapar da pasta: caminho
/// absoluto, `..`, `\`, `:` (unidade do Windows, fluxo alternativo do NTFS), NUL e nome que não é UTF-8.
/// `.` e barras repetidas são ignorados.
fn componentes_seguros(bruto: &[u8]) -> Result<Vec<&str>, ErroInstalacao> {
    let nome = std::str::from_utf8(bruto).map_err(|_| inseguro(msg::tools_unsafe_not_utf8()))?;
    if nome.starts_with('/') {
        return Err(inseguro(msg::tools_unsafe_absolute(nome)));
    }
    let mut comps = Vec::new();
    for c in nome.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(inseguro(msg::tools_unsafe_dotdot(nome))),
            _ if c.contains(['\\', ':', '\0']) => {
                return Err(inseguro(msg::tools_unsafe_bad_chars(nome)));
            }
            _ => comps.push(c),
        }
    }
    Ok(comps)
}

/// Lê no máximo `limite` bytes de `r`; mais do que isso vira `AcimaDoLimite`.
fn ler_limitado(r: impl Read, limite: u64) -> Result<Vec<u8>, ErroInstalacao> {
    let mut buf = Vec::new();
    r.take(limite.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(invalido)?;
    if buf.len() as u64 > limite {
        return Err(ErroInstalacao::AcimaDoLimite {
            o_que: ObjetoLimite::BinarioExtraido,
            limite,
        });
    }
    Ok(buf)
}

/// Leitor que falha (e marca) ao passar de `resta` bytes: limita o `.tar` descomprimido inteiro.
struct LeitorLimitado<'a, R> {
    dentro: R,
    resta: u64,
    estourou: &'a Cell<bool>,
}

impl<R: Read> Read for LeitorLimitado<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.dentro.read(buf)?;
        if n as u64 > self.resta {
            self.estourou.set(true);
            return Err(io::Error::other("pacote descomprimido acima do limite"));
        }
        self.resta -= n as u64;
        Ok(n)
    }
}

/// Extrai de um `.tar.gz` os arquivos em `alvos` (caminhos com `/`), na ordem de `alvos`; `None` onde o
/// pacote não tem o arquivo. Todas as entradas passam pelas verificações de entrada insegura.
fn extrair_tar_gz(
    bytes: &[u8],
    alvos: &[String],
    limite: u64,
) -> Result<Vec<Option<Vec<u8>>>, ErroInstalacao> {
    let estourou = Cell::new(false);
    let leitor = LeitorLimitado {
        dentro: flate2::read::GzDecoder::new(bytes),
        resta: limite.saturating_mul(FATOR_DESCOMPRIMIDO),
        estourou: &estourou,
    };
    let erro_de_leitura = |e: io::Error| {
        if estourou.get() {
            ErroInstalacao::AcimaDoLimite {
                o_que: ObjetoLimite::PacoteDescomprimido,
                limite: limite.saturating_mul(FATOR_DESCOMPRIMIDO),
            }
        } else {
            invalido(e)
        }
    };
    let mut arquivo = tar::Archive::new(leitor);
    let mut achados: Vec<Option<Vec<u8>>> = vec![None; alvos.len()];
    for (n, entrada) in arquivo.entries().map_err(erro_de_leitura)?.enumerate() {
        if n >= LIMITE_ENTRADAS {
            return Err(inseguro(msg::tools_unsafe_too_many_entries(
                LIMITE_ENTRADAS,
            )));
        }
        let entrada = entrada.map_err(erro_de_leitura)?;
        let bruto = entrada.path_bytes().into_owned();
        let comps = componentes_seguros(&bruto)?;
        let tipo = entrada.header().entry_type();
        if tipo.is_pax_global_extensions() || tipo.is_dir() {
            continue;
        }
        if tipo.is_symlink() || tipo.is_hard_link() {
            return Err(inseguro(msg::tools_unsafe_link(String::from_utf8_lossy(
                &bruto,
            ))));
        }
        if !(tipo.is_file() || tipo.is_contiguous()) {
            return Err(inseguro(msg::tools_unsafe_entry_type(
                String::from_utf8_lossy(&bruto),
            )));
        }
        let Some(i) = indice_do_alvo(alvos, &comps) else {
            continue;
        };
        if achados[i].is_some() {
            return Err(inseguro(msg::tools_unsafe_duplicate_member(&alvos[i])));
        }
        if entrada.size() > limite {
            return Err(ErroInstalacao::AcimaDoLimite {
                o_que: ObjetoLimite::BinarioExtraido,
                limite,
            });
        }
        achados[i] = Some(ler_limitado(entrada, limite).map_err(|e| match e {
            ErroInstalacao::PacoteInvalido(_) if estourou.get() => ErroInstalacao::AcimaDoLimite {
                o_que: ObjetoLimite::PacoteDescomprimido,
                limite: limite.saturating_mul(FATOR_DESCOMPRIMIDO),
            },
            outro => outro,
        })?);
    }
    Ok(achados)
}

/// Qual alvo tem esses componentes (o caminho da entrada, já normalizado e seguro).
fn indice_do_alvo(alvos: &[String], comps: &[&str]) -> Option<usize> {
    let nome = comps.join("/");
    alvos.iter().position(|a| *a == nome)
}

/// Como `extrair_tar_gz`, para `.zip`.
fn extrair_zip(
    bytes: &[u8],
    alvos: &[String],
    limite: u64,
) -> Result<Vec<Option<Vec<u8>>>, ErroInstalacao> {
    let mut z = zip::ZipArchive::new(io::Cursor::new(bytes)).map_err(invalido)?;
    if z.len() > LIMITE_ENTRADAS {
        return Err(inseguro(msg::tools_unsafe_too_many_entries(
            LIMITE_ENTRADAS,
        )));
    }
    let mut achados: Vec<Option<Vec<u8>>> = vec![None; alvos.len()];
    let mut total: u64 = 0;
    for i in 0..z.len() {
        let entrada = z.by_index(i).map_err(invalido)?;
        let nome = entrada.name().map_err(invalido)?.into_owned();
        let comps = componentes_seguros(nome.as_bytes())?;
        if entrada.enclosed_name().is_none() {
            return Err(inseguro(msg::tools_unsafe_outside_folder(&nome)));
        }
        if entrada.is_symlink() {
            return Err(inseguro(msg::tools_unsafe_link(&nome)));
        }
        total = total.saturating_add(entrada.size());
        if total > limite.saturating_mul(FATOR_DESCOMPRIMIDO) {
            return Err(ErroInstalacao::AcimaDoLimite {
                o_que: ObjetoLimite::PacoteDescomprimido,
                limite: limite.saturating_mul(FATOR_DESCOMPRIMIDO),
            });
        }
        if entrada.is_dir() {
            continue;
        }
        let Some(i) = indice_do_alvo(alvos, &comps) else {
            continue;
        };
        if achados[i].is_some() {
            return Err(inseguro(msg::tools_unsafe_duplicate_member(&alvos[i])));
        }
        if entrada.size() > limite {
            return Err(ErroInstalacao::AcimaDoLimite {
                o_que: ObjetoLimite::BinarioExtraido,
                limite,
            });
        }
        achados[i] = Some(ler_limitado(entrada, limite)?);
    }
    Ok(achados)
}

// ---------------------------------------------------------------------------------------------------
// Gravação atômica
// ---------------------------------------------------------------------------------------------------

/// Grava cada arquivo por um temporário na mesma pasta, renomeado no fim (no Unix, com permissão de
/// execução). Tudo ou nada: se falhar, apaga os temporários, os arquivos já renomeados e as pastas que ele
/// mesmo criou.
fn gravar_atomico(dir: &Path, arquivos: &[(PathBuf, Vec<u8>)]) -> Result<(), ErroInstalacao> {
    let criadas: Vec<PathBuf> = dir
        .ancestors()
        .take_while(|a| !a.exists())
        .map(Path::to_path_buf)
        .collect();
    let resultado = gravar_temporarios_e_renomear(dir, arquivos);
    if resultado.is_err() {
        // `remove_dir` só apaga pasta vazia: nada que já existia se perde.
        for pasta in &criadas {
            let _ = std::fs::remove_dir(pasta);
        }
    }
    resultado
}

fn gravar_temporarios_e_renomear(
    dir: &Path,
    arquivos: &[(PathBuf, Vec<u8>)],
) -> Result<(), ErroInstalacao> {
    let gravacao = |e: io::Error| ErroInstalacao::Gravacao(format!("{}: {e}", dir.display()));
    std::fs::create_dir_all(dir).map_err(gravacao)?;
    let mut temporarios = Vec::new();
    for (_, dados) in arquivos {
        let mut tmp = tempfile::Builder::new()
            .prefix(".instalando-")
            .tempfile_in(dir)
            .map_err(gravacao)?;
        tmp.write_all(dados).map_err(gravacao)?;
        tmp.as_file().sync_all().map_err(gravacao)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(gravacao)?;
        }
        temporarios.push(tmp);
    }
    let mut prontos: Vec<&Path> = Vec::new();
    for (tmp, (destino, _)) in temporarios.into_iter().zip(arquivos) {
        // Se a renomeação falhar, o `PersistError` devolve o temporário, apagado ao sair de escopo.
        if let Err(e) = tmp.persist(destino) {
            for feito in prontos {
                let _ = std::fs::remove_file(feito);
            }
            return Err(gravacao(e.error));
        }
        prontos.push(destino);
    }
    Ok(())
}
