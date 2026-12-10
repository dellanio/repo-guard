//! Materialização do escopo: a única pasta que uma ferramenta externa enxerga (Plano 2a).
//!
//! A ferramenta nunca recebe a raiz do repositório avaliado nem um `.git`. Recebe uma pasta temporária
//! nova, montada só com bytes lidos pelo próprio repo-guard (`Escopo::ler` para a árvore de trabalho e
//! `gix` para o histórico e as notes), sem executar nada do alvo:
//!
//! ```text
//! <pasta>/arvore/<nnnnnn>/<nome-base>      arquivos rastreados e não rastreados
//! <pasta>/historico/<nnnnnn>/<nome-base>   blobs introduzidos no histórico
//! <pasta>/notes/<nnnnnn>.txt               Git Notes
//! ```
//!
//! - Cada arquivo fica numa pasta numerada própria: nada colide, e o caminho fica curto mesmo quando o
//!   original é longo. O nome-base é o último componente do caminho original, tornado seguro
//!   (`nome_base`), para que regras que olham a extensão continuem valendo.
//! - A raiz da pasta só tem `arvore/`, `historico/` e `notes/`. Assim um `.gitleaks.toml` ou
//!   `.gitleaksignore` do alvo nunca fica onde o Gitleaks o procuraria (a raiz do caminho varrido): ele
//!   é materializado em `arvore/…` como qualquer arquivo, e varrido.
//! - A tabela `origens` leva cada arquivo materializado de volta ao grupo, caminho e commit originais.
//! - O blob do histórico idêntico (SHA-256) ao arquivo atual no mesmo caminho não é materializado: a
//!   crítica do arquivo atual já cobre, e a correção dela manda limpar o histórico.
//! - Arquivo acima de `LIMITE_ARQUIVO_BYTES`, ilegível, link simbólico ou ausente vira `ItemFora`. Passar
//!   do limite total para a materialização e gera um `NaoVerificado` parcial do grupo que ficou de fora.
//!
//! - Com prazo (`materializar_ate`), a montagem para quando o prazo vence: o resultado sai marcado
//!   `esgotado`, com um `NaoVerificado` de tempo esgotado, e quem chama não deve varrer a pasta parcial.
//!
//! Os `NaoVerificado` saem com `validador` vazio: quem chama (o conector) preenche com o próprio id.

use crate::escopo::{
    BlobIntroduzido, Escopo, EstadoHistorico, LIMITE_BLOB_BYTES, MOTIVO_GRANDE, MOTIVO_METADADOS,
};
use crate::modelo::{Cobertura, Grupo, ItemFora, Local, NaoVerificado};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Limite total de bytes materializados numa varredura.
pub const LIMITE_MATERIALIZACAO_BYTES: u64 = 1 << 30;

/// Limite por arquivo materializado. O `--max-target-megabytes 5` do Gitleaks 8.30.1 pula, com só um
/// aviso no log, arquivo acima de 5.000.000 bytes (observado: 5.000.001 é pulado, 5.000.000 não). Um
/// arquivo entre isso e os 5 MiB do `LIMITE_BLOB_BYTES` seria materializado e não varrido; por isso ele
/// vira `ItemFora` aqui, com o motivo, em vez de sumir calado.
pub const LIMITE_ARQUIVO_BYTES: u64 = 5_000_000;

/// Tamanho máximo do nome-base materializado, em bytes.
const MAX_NOME: usize = 120;
/// Extensão preservada ao encurtar um nome, se não passar disto (em bytes, com o ponto).
const MAX_EXTENSAO: usize = 24;

const MOTIVO_LINK: &str = "link simbólico não seguido";
const MOTIVO_ILEGIVEL: &str = "ilegível";

const O_QUE_ARVORE: &str = "árvore de trabalho";
const O_QUE_HISTORICO: &str = "histórico";
const O_QUE_NOTES: &str = "notes";

/// Motivo do `NaoVerificado` quando o prazo vence durante a montagem.
pub const MOTIVO_TEMPO: &str = "tempo esgotado na materialização";

/// Prefixos das pastas temporárias do repo-guard (`tempfile` acrescenta 6 caracteres aleatórios).
pub const PREFIXOS_TEMPORARIOS: [&str; 2] = [".repoguard-mat-", ".repoguard-gitleaks-"];

/// De onde veio um arquivo materializado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origem {
    /// Caminho dentro da pasta materializada, com `/` (ex.: `arvore/000001/config.txt`).
    pub relativo_na_pasta: String,
    /// Grupo, caminho original e commit (histórico) ou objeto anotado (notes). `linha` sai `None`.
    pub local: Local,
}

/// A pasta materializada e o que se sabe sobre ela. A pasta é apagada quando o valor sai de escopo.
#[derive(Debug)]
pub struct Materializado {
    pub pasta: tempfile::TempDir,
    pub origens: Vec<Origem>,
    /// `itens_varridos` = arquivos materializados; `fora` = o que não foi materializado, com o motivo.
    pub cobertura: Cobertura,
    /// Partes inteiras que ficaram de fora (histórico raso ou ausente, limite total estourado, prazo).
    pub nao_verificados: Vec<NaoVerificado>,
    /// O prazo venceu antes do fim: a pasta está incompleta e não deve ser varrida.
    pub esgotado: bool,
}

fn nv(o_que: &str, motivo: &str, como_resolver: &str) -> NaoVerificado {
    NaoVerificado {
        validador: String::new(),
        o_que: o_que.to_string(),
        motivo: motivo.to_string(),
        como_resolver: como_resolver.to_string(),
    }
}

fn nv_limite(o_que: &str, grupo: &str) -> NaoVerificado {
    nv(
        o_que,
        &format!("{grupo} acima do limite de materialização"),
        "Reduza o escopo com `ignorados` no .repoguard.yml (arquivos de segurança continuam no escopo) \
         ou limpe o histórico; o limite é de 1 GiB por varredura.",
    )
}

struct Montagem {
    raiz: PathBuf,
    origens: Vec<Origem>,
    fora: Vec<ItemFora>,
    total: u64,
    limite: u64,
    contador: u64,
    estourou: bool,
    prazo: Option<Instant>,
    esgotado: bool,
}

impl Montagem {
    /// `true` (e marca `esgotado`) se o prazo já venceu.
    fn venceu(&mut self) -> bool {
        if !self.esgotado && self.prazo.is_some_and(|p| Instant::now() >= p) {
            self.esgotado = true;
        }
        self.esgotado
    }

    /// `true` se `n` bytes cabem no limite total; senão marca o estouro.
    fn cabe(&mut self, n: u64) -> bool {
        if self.estourou || self.total.saturating_add(n) > self.limite {
            self.estourou = true;
            return false;
        }
        true
    }

    /// Grava `conteudo` em `<pasta>/<nnnnnn>/<nome>` (ou `<pasta>/<nnnnnn>.txt` sem nome) e registra a
    /// origem. O chamador já conferiu `cabe`.
    fn gravar(
        &mut self,
        pasta: &str,
        nome: Option<&str>,
        conteudo: &[u8],
        local: Local,
    ) -> Result<(), String> {
        self.contador += 1;
        let numero = format!("{:06}", self.contador);
        let relativo = match nome {
            Some(n) => format!("{pasta}/{numero}/{n}"),
            None => format!("{pasta}/{numero}.txt"),
        };
        let destino = relativo
            .split('/')
            .fold(self.raiz.clone(), |p, c| p.join(c));
        if let Some(pai) = destino.parent() {
            fs::create_dir_all(pai)
                .map_err(|e| format!("materialização: pasta temporária: {e}"))?;
        }
        fs::write(&destino, conteudo)
            .map_err(|e| format!("materialização: não foi possível gravar um arquivo: {e}"))?;
        self.total += conteudo.len() as u64;
        self.origens.push(Origem {
            relativo_na_pasta: relativo,
            local,
        });
        Ok(())
    }

    fn fora(&mut self, o_que: &str, motivo: &str) {
        self.fora.push(ItemFora {
            o_que: o_que.to_string(),
            motivo: motivo.to_string(),
        });
    }
}

fn local(grupo: Grupo, arquivo: &str, commit: Option<&str>) -> Local {
    Local {
        grupo,
        arquivo: Some(arquivo.to_string()),
        linha: None,
        commit: commit.map(String::from),
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Por que `Escopo::ler` não devolveu o conteúdo (sem ler o arquivo de novo).
fn motivo_nao_lido(escopo: &Escopo, rel: &str) -> &'static str {
    match escopo.metadados(rel) {
        Err(m) => m,
        Ok(m) if m.file_type().is_symlink() => MOTIVO_LINK,
        Ok(m) if m.is_file() && m.len() > LIMITE_BLOB_BYTES => MOTIVO_GRANDE,
        Ok(m) if !m.is_file() => MOTIVO_METADADOS,
        Ok(_) => MOTIVO_ILEGIVEL,
    }
}

/// Monta a pasta materializada do escopo, sem prazo. `limite_bytes` é o total de bytes materializados.
pub fn materializar(escopo: &Escopo, limite_bytes: u64) -> Result<Materializado, String> {
    materializar_ate(escopo, limite_bytes, None)
}

/// Como `materializar`, mas para quando `prazo` vence (conferido a cada arquivo da árvore, blob do
/// histórico e nota): devolve o que montou, com `esgotado` e um `NaoVerificado` de `MOTIVO_TEMPO`.
pub fn materializar_ate(
    escopo: &Escopo,
    limite_bytes: u64,
    prazo: Option<Instant>,
) -> Result<Materializado, String> {
    let pasta = tempfile::Builder::new()
        .prefix(".repoguard-mat-")
        .tempdir()
        .map_err(|e| format!("materialização: não foi possível criar a pasta temporária: {e}"))?;
    let mut m = Montagem {
        raiz: pasta.path().to_path_buf(),
        origens: Vec::new(),
        fora: Vec::new(),
        total: 0,
        limite: limite_bytes,
        contador: 0,
        estourou: false,
        prazo,
        esgotado: false,
    };
    let mut nao_verificados = Vec::new();

    // Árvore de trabalho: rastreados e não rastreados.
    let mut atuais: HashMap<&str, [u8; 32]> = HashMap::new();
    let arvore = escopo
        .rastreados
        .iter()
        .map(|c| (Grupo::Rastreado, c))
        .chain(
            escopo
                .nao_rastreados
                .iter()
                .map(|c| (Grupo::NaoRastreado, c)),
        );
    for (grupo, rel) in arvore {
        if m.venceu() {
            break;
        }
        let Some(bytes) = escopo.ler(rel) else {
            m.fora(rel, motivo_nao_lido(escopo, rel));
            continue;
        };
        if bytes.len() as u64 > LIMITE_ARQUIVO_BYTES {
            m.fora(rel, MOTIVO_GRANDE);
            continue;
        }
        if !m.cabe(bytes.len() as u64) {
            nao_verificados.push(nv_limite(O_QUE_ARVORE, "árvore"));
            break;
        }
        m.gravar(
            "arvore",
            Some(&nome_base(rel)),
            &bytes,
            local(grupo, rel, None),
        )?;
        atuais.insert(rel.as_str(), sha256(&bytes));
    }

    // Histórico e notes.
    match &escopo.historico {
        EstadoHistorico::Raso => nao_verificados.push(nv(
            O_QUE_HISTORICO,
            "clone raso: o histórico e as notes não foram avaliados",
            "use fetch-depth: 0 (ou git fetch --unshallow)",
        )),
        EstadoHistorico::SemGit => nao_verificados.push(nv(
            O_QUE_HISTORICO,
            "pasta sem Git: o histórico não foi avaliado",
            "rode dentro de um repositório Git para avaliar o histórico",
        )),
        EstadoHistorico::Completo(_) if m.venceu() => {}
        EstadoHistorico::Completo(h) => {
            if m.estourou {
                nao_verificados.push(nv_limite(O_QUE_HISTORICO, "histórico"));
            } else {
                let mut erro: Option<String> = None;
                let mut estourou_aqui = false;
                let resultado = h.blobs_introduzidos(&mut |b: BlobIntroduzido| {
                    if m.venceu() {
                        return ControlFlow::Break(());
                    }
                    if atuais
                        .get(b.caminho.as_str())
                        .is_some_and(|h| *h == sha256(&b.conteudo))
                    {
                        return ControlFlow::Continue(());
                    }
                    if b.conteudo.len() as u64 > LIMITE_ARQUIVO_BYTES {
                        m.fora(&b.caminho, MOTIVO_GRANDE);
                        return ControlFlow::Continue(());
                    }
                    if !m.cabe(b.conteudo.len() as u64) {
                        estourou_aqui = true;
                        return ControlFlow::Break(());
                    }
                    let l = local(Grupo::Historico, &b.caminho, Some(&b.commit));
                    match m.gravar("historico", Some(&nome_base(&b.caminho)), &b.conteudo, l) {
                        Ok(()) => ControlFlow::Continue(()),
                        Err(e) => {
                            erro = Some(e);
                            ControlFlow::Break(())
                        }
                    }
                });
                if let Some(e) = erro {
                    return Err(e);
                }
                match resultado {
                    Ok(fora) => m.fora.extend(fora),
                    Err(e) => nao_verificados.push(nv(
                        O_QUE_HISTORICO,
                        &e,
                        "corrija a causa indicada e rode de novo",
                    )),
                }
                if estourou_aqui {
                    nao_verificados.push(nv_limite(O_QUE_HISTORICO, "histórico"));
                }
            }

            let notas = if m.venceu() { None } else { Some(h.notas()) };
            match notas {
                None => {}
                Some(Ok(notas)) => {
                    for n in notas {
                        if m.venceu() {
                            break;
                        }
                        let bytes = n.texto.as_bytes();
                        if bytes.len() as u64 > LIMITE_ARQUIVO_BYTES {
                            m.fora(&format!("{}:{}", n.referencia, n.alvo), MOTIVO_GRANDE);
                            continue;
                        }
                        if !m.cabe(bytes.len() as u64) {
                            nao_verificados.push(nv_limite(O_QUE_NOTES, "notes"));
                            break;
                        }
                        let l = local(Grupo::Notes, &n.referencia, Some(&n.alvo));
                        m.gravar("notes", None, bytes, l)?;
                    }
                }
                Some(Err(e)) => nao_verificados.push(nv(
                    O_QUE_NOTES,
                    &e,
                    "corrija a causa indicada e rode de novo",
                )),
            }
        }
    }

    if m.esgotado {
        nao_verificados.push(nv(
            "escopo materializado",
            MOTIVO_TEMPO,
            "Reduza o escopo com `ignorados` no .repoguard.yml (arquivos de segurança continuam no              escopo) ou limpe o histórico, e rode de novo.",
        ));
    }
    let cobertura = Cobertura {
        itens_varridos: m.origens.len() as u64,
        fora: m.fora,
    };
    Ok(Materializado {
        pasta,
        origens: m.origens,
        cobertura,
        nao_verificados,
        esgotado: m.esgotado,
    })
}

/// Apaga, em `dir`, as pastas temporárias do repo-guard (`PREFIXOS_TEMPORARIOS` seguido de exatamente
/// 6 letras ou dígitos, o formato do `tempfile`) modificadas há mais de `idade_max` em relação a
/// `agora`. Elas só ficam para trás se o processo terminar antes do conector (o executor desiste da
/// thread e o `scan` sai). Nada mais é tocado: outro nome, arquivo comum ou link simbólico (que não é
/// seguido) fica onde está. Devolve quantas pastas apagou; erros são ignorados (é só limpeza).
pub fn limpar_pastas_velhas(dir: &Path, agora: SystemTime, idade_max: Duration) -> usize {
    let Ok(entradas) = fs::read_dir(dir) else {
        return 0;
    };
    let mut apagadas = 0;
    for e in entradas.flatten() {
        let nome = e.file_name();
        let Some(nome) = nome.to_str() else {
            continue;
        };
        let nosso = PREFIXOS_TEMPORARIOS.iter().any(|p| {
            nome.strip_prefix(p)
                .is_some_and(|r| r.len() == 6 && r.bytes().all(|b| b.is_ascii_alphanumeric()))
        });
        if !nosso {
            continue;
        }
        // `symlink_metadata` não segue link: um link (ou junção) com o nosso nome não é pasta aqui.
        let Ok(meta) = fs::symlink_metadata(e.path()) else {
            continue;
        };
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let velha = meta
            .modified()
            .ok()
            .and_then(|t| agora.duration_since(t).ok())
            .is_some_and(|idade| idade > idade_max);
        if velha && fs::remove_dir_all(e.path()).is_ok() {
            apagadas += 1;
        }
    }
    apagadas
}

/// Nomes de dispositivo do Windows: como nome de arquivo (com qualquer extensão) não abrem um arquivo.
const RESERVADOS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2", "LPT3",
    "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

/// Último componente de `caminho`, seguro como nome de arquivo em qualquer plataforma: sem separador,
/// sem caractere proibido no Windows ou de controle, sem nome de dispositivo, sem ponto ou espaço no
/// fim e com no máximo `MAX_NOME` bytes (a extensão curta é preservada). Nunca vazio, `.` ou `..`.
pub fn nome_base(caminho: &str) -> String {
    let ultimo = caminho.rsplit('/').next().unwrap_or("");
    let mut nome: String = ultimo
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    // Ponto ou espaço no fim somem no Windows: troca cada um por `_`.
    let corpo = nome.trim_end_matches(['.', ' ']).len();
    if corpo < nome.len() {
        let n = nome.len() - corpo;
        nome.truncate(corpo);
        nome.push_str(&"_".repeat(n));
    }
    if nome.is_empty() || ultimo.chars().all(|c| c == '.') {
        return "_".to_string();
    }
    let raiz = nome.split('.').next().unwrap_or("").trim_end();
    if RESERVADOS
        .iter()
        .any(|r| r.to_uppercase() == raiz.to_uppercase())
    {
        nome.insert(0, '_');
    }
    encurtar(nome)
}

/// Corta `nome` em `MAX_NOME` bytes (em fronteira de caractere), preservando a extensão curta.
fn encurtar(nome: String) -> String {
    if nome.len() <= MAX_NOME {
        return nome;
    }
    let ext = match nome.rfind('.') {
        Some(i) if i > 0 && nome.len() - i <= MAX_EXTENSAO => &nome[i..],
        _ => "",
    };
    let mut fim = MAX_NOME - ext.len();
    while !nome.is_char_boundary(fim) {
        fim -= 1;
    }
    format!("{}{ext}", &nome[..fim])
}
