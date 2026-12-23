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
//! - O Gitleaks 8.30.1 lê em blocos de 100.000 bytes, estendidos até uma linha em branco ou 25.000 bytes
//!   a mais, sem sobreposição: um segredo na emenda se perde. Por isso, em `materializar_ate`, o
//!   conteúdo maior que um bloco vai em partes menores que ele, com `SOBREPOSICAO_BYTES` repetidos,
//!   cada uma na sua pasta numerada, e `Origem.parte` diz onde a parte começa no original. Conteúdo
//!   binário (NUL nos primeiros 8 KiB) vai inteiro: partido, o Gitleaks passaria a varrer o que pula.
//!   O corte não desalinha um bloco base64 ou hexadecimal (`Cortador`) e não separa o começo de uma
//!   chave privada do resto dela.
//! - Em `materializar_ate`, o que o Gitleaks pularia calado (`nomes_gitleaks`) é entregue com nome neutro
//!   ou depois de uma primeira linha neutra; o binário vai como está e sai em `fora`, por grupo, como
//!   conteúdo que pode não ter sido varrido; os tipos que só dão achado falso não vão, e saem em `fora`.
//! - Em lotes (`materializar_em_lotes`), cada arquivo é gravado em `<pasta>/<lote>/arvore/<nnnnnn>/…`: o
//!   lote (`0001`, `0002`…) junta os arquivos na ordem em que saem, até o total de bytes pedido. A raiz de
//!   cada lote só tem as pastas acima, e o número do arquivo continua único na materialização inteira.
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

use crate::escopo::{BlobIntroduzido, Escopo, EstadoHistorico, LIMITE_BLOB_BYTES};
use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Grupo, ItemFora, Local, NaoVerificado, Texto};
use crate::nomes_gitleaks::{nome_neutro, parece_aplicacao, so_da_achado_falso};
use crate::texto_utf16::para_utf8;
use regex::bytes::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime};

/// Limite total de bytes materializados numa varredura.
pub const LIMITE_MATERIALIZACAO_BYTES: u64 = 1 << 30;

/// Limite por arquivo materializado. O `--max-target-megabytes 5` do Gitleaks 8.30.1 pula, com só um
/// aviso no log, arquivo acima de 5.000.000 bytes (observado: 5.000.001 é pulado, 5.000.000 não). Um
/// arquivo entre isso e os 5 MiB do `LIMITE_BLOB_BYTES` seria materializado e não varrido; por isso ele
/// vira `ItemFora` aqui, com o motivo, em vez de sumir calado.
pub const LIMITE_ARQUIVO_BYTES: u64 = 5_000_000;

/// Bloco de leitura do Gitleaks 8.30.1 (`defaultBufferSize` de `sources/file.go`): até este tamanho o
/// conteúdo cabe num bloco só e vai inteiro; acima dele, vai em partes menores que isto.
pub const BLOCO_GITLEAKS_BYTES: usize = 100_000;
/// Bytes que uma parte repete do fim da anterior: o que for menor que isto aparece inteiro numa delas.
pub const SOBREPOSICAO_BYTES: usize = 16 * 1024;
/// Primeira linha das partes depois da primeira, para o Gitleaks não tomar a parte por binário pelos
/// primeiros bytes (ele olha assinaturas no início, algumas a até 257 bytes dele).
pub const CABECALHO_DA_PARTE: &[u8] = &{
    let mut c = [b'#'; 301];
    c[300] = b'\n';
    c
};
/// Quanto se volta atrás para cortar uma parte numa quebra de linha.
const FOLGA_DO_CORTE: usize = 4 * 1024;
/// Tamanho de uma parte sem quebra de linha por perto.
const PARTE_SEM_QUEBRA_BYTES: usize = 40_000;
/// Quanto antes do corte pode começar uma chave privada que ainda puxa a parte seguinte.
const CHAVE_ATRAS: usize = 64 * 1024;
/// Múltiplo do começo de um bloco codificado em que um corte no meio dele cai: 4^5, cinco camadas de
/// base64 (o `--max-decode-depth` padrão do Gitleaks 8.30.1).
const ALINHAMENTO: usize = 1024;
/// Bytes iniciais em que um NUL marca conteúdo binário (a regra do Git).
const AMOSTRA_BINARIO: usize = 8 * 1024;
/// Tamanho máximo do nome-base materializado, em bytes.
const MAX_NOME: usize = 120;
/// Extensão preservada ao encurtar um nome, se não passar disto (em bytes, com o ponto).
const MAX_EXTENSAO: usize = 24;

/// Prefixos das pastas temporárias do repo-guard (`tempfile` acrescenta 6 caracteres aleatórios).
pub const PREFIXOS_TEMPORARIOS: [&str; 5] = [
    ".repoguard-mat-",
    ".repoguard-gitleaks-",
    ".repoguard-arv-",
    ".repoguard-run-",
    ".repoguard-conteudo-",
];

/// De onde veio um arquivo materializado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origem {
    /// Caminho dentro da pasta materializada, com `/` (ex.: `arvore/000001/config.txt`).
    pub relativo_na_pasta: String,
    /// Grupo, caminho original e commit (histórico) ou objeto anotado (notes). `linha` sai `None`.
    pub local: Local,
    /// `Some` quando o arquivo é uma parte de um conteúdo maior que um bloco do Gitleaks.
    pub parte: Option<Parte>,
}

/// Onde uma parte começa no conteúdo de que ela saiu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parte {
    /// Número do conteúdo partido: o mesmo nas partes dele e em nenhuma outra.
    pub conteudo: u64,
    /// Linhas inteiras do original antes da parte.
    pub linhas_antes: u32,
    /// Bytes da primeira linha da parte que ficaram antes dela (corte no meio de uma linha longa).
    pub bytes_antes_na_linha: u64,
    /// A parte começa por `CABECALHO_DA_PARTE`, uma linha que não é do original.
    pub com_cabecalho: bool,
    /// O conteúdo inteiro, gravado além das partes quando um corte cai no meio de uma linha.
    pub inteiro: bool,
}

/// Conteúdo binário pela regra do Git: um NUL nos primeiros 8 KiB.
fn e_binario(conteudo: &[u8]) -> bool {
    conteudo.iter().take(AMOSTRA_BINARIO).any(|&b| b == 0)
}

/// `*.ext`, ou o nome quando não há extensão.
fn rotulo_de_binario(nome: &str) -> String {
    match nome.rsplit_once('.') {
        Some((antes, ext)) if !antes.is_empty() => format!("*.{}", ext.to_lowercase()),
        _ => nome.to_string(),
    }
}

/// Onde começa a corrida de bytes de `classe` que termina em `posicao`. Guarda a última resposta, para
/// um bloco de megabytes não ser relido desde o começo a cada parte. As posições são do conteúdo inteiro;
/// de cada vez só se vê a janela que começa em `base`.
struct Corrida {
    classe: fn(&u8) -> bool,
    inicio: usize,
    visto: usize,
    /// Onde começa a corrida que termina em `base`, o começo da janela.
    antes: usize,
}

impl Corrida {
    fn nova(classe: fn(&u8) -> bool) -> Self {
        Corrida {
            classe,
            inicio: 0,
            visto: 0,
            antes: 0,
        }
    }

    fn comprimento(&mut self, janela: &[u8], base: usize, posicao: usize) -> usize {
        if posicao < self.inicio || posicao > self.visto {
            let de = if posicao > self.visto {
                self.visto
            } else {
                base
            };
            match janela[de - base..posicao - base]
                .iter()
                .rposition(|b| !(self.classe)(b))
            {
                Some(i) => self.inicio = de + i + 1,
                // Sem quebra desde o começo da janela: a corrida vem de antes dela.
                None if de == base => self.inicio = self.antes,
                // Sem quebra desde o que já foi visto: a corrida de lá continua.
                None => {}
            }
            self.visto = posicao;
        }
        posicao - self.inicio
    }

    /// A janela, que começava em `base`, passa a começar em `novo`.
    fn avancar(&mut self, janela: &[u8], base: usize, novo: usize) {
        self.antes = novo - self.comprimento(janela, base, novo);
        self.inicio = self.antes;
        self.visto = novo;
    }
}

/// Começo do primeiro bloco de chave privada que começa a partir de `de` e não termina antes de `fim`,
/// pelas expressões da regra `private-key` do Gitleaks 8.30.1.
fn chave_aberta(c: &[u8], de: usize, fim: usize) -> Option<usize> {
    static COMECO: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----")
            .expect("a expressão compila")
    });
    static FINAL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)KEY(?: BLOCK)?-----").expect("a expressão compila"));
    let janela = &c[..fim];
    let mut posicao = de;
    while let Some(comeco) = COMECO.find_at(janela, posicao) {
        // A regra pede ao menos 64 bytes entre o começo e o fim.
        let depois = (comeco.end() + 64).min(janela.len());
        match FINAL.find_at(janela, depois) {
            Some(f) => posicao = f.end(),
            None => return Some(comeco.start()),
        }
    }
    None
}

/// Maior trecho do conteúdo numa parte: com o cabeçalho e o `#` a mais que ele pode ganhar, cabe num
/// bloco do Gitleaks.
pub(crate) const MAXIMO_DA_PARTE: usize = BLOCO_GITLEAKS_BYTES - 2 - CABECALHO_DA_PARTE.len();

/// As regras de corte, uma parte por vez sobre uma janela do conteúdo: servem a um arquivo inteiro na
/// memória e a um texto lido aos pedaços. Cada parte cabe num bloco com o cabeçalho, repete ao menos
/// `SOBREPOSICAO_BYTES` da anterior e começa e termina numa quebra de linha quando há uma a menos de
/// `FOLGA_DO_CORTE` do corte.
///
/// Sem quebra de linha perto, a parte é menor (`PARTE_SEM_QUEBRA_BYTES`). O tamanho vem de quando o
/// Gitleaks copiava a linha inteira em cada achado (linha × achados de memória) e fica: mudá-lo mudaria
/// onde as partes começam. O corte no meio da linha recua até um
/// múltiplo de `ALINHAMENTO` do começo do bloco base64 (ou hexadecimal) em que cairia, para a
/// decodificação, de até cinco camadas, não desalinhar.
///
/// Uma chave privada aberta puxa o começo da parte seguinte para o `BEGIN` dela (até `CHAVE_ATRAS`
/// antes), e a parte que a contém é a grande. Todo passo avança ao menos
/// `PARTE_SEM_QUEBRA_BYTES - SOBREPOSICAO_BYTES - 2 * FOLGA_DO_CORTE` (15.424 bytes).
pub(crate) struct Cortador {
    /// Onde a janela começa no conteúdo.
    base: usize,
    base64: Corrida,
    hexa: Corrida,
}

impl Default for Cortador {
    fn default() -> Self {
        Cortador {
            base: 0,
            base64: Corrida::nova(|b| b.is_ascii_alphanumeric() || b"_/+-".contains(b)),
            hexa: Corrida::nova(u8::is_ascii_hexdigit),
        }
    }
}

impl Cortador {
    /// `janela` é o conteúdo a partir do começo desta parte, maior que `MAXIMO_DA_PARTE`. Devolve onde a
    /// parte termina e onde a seguinte começa, dentro da janela; a próxima chamada recebe o conteúdo a
    /// partir daí.
    pub(crate) fn cortar(&mut self, janela: &[u8]) -> (usize, usize) {
        let base = self.base;
        let na_linha = |corte: usize| {
            janela[corte - FOLGA_DO_CORTE..corte]
                .iter()
                .rposition(|&b| b == b'\n')
                .map(|i| corte - FOLGA_DO_CORTE + i + 1)
        };
        let (base64, hexa) = (&mut self.base64, &mut self.hexa);
        let mut alinhado = |corte: usize| {
            // Uma corrida hexadecimal longa que não é o começo do bloco base64 manda no alinhamento.
            let hex = hexa.comprimento(janela, base, base + corte);
            let corrida = if hex >= 32 {
                hex
            } else {
                base64.comprimento(janela, base, base + corte)
            };
            corte - corrida % ALINHAMENTO
        };
        let grande = MAXIMO_DA_PARTE;
        let fim = na_linha(grande).unwrap_or_else(|| {
            let curto = PARTE_SEM_QUEBRA_BYTES;
            let curto = na_linha(curto).unwrap_or_else(|| alinhado(curto));
            if chave_aberta(janela, 0, curto).is_some() {
                alinhado(grande)
            } else {
                curto
            }
        });
        let alvo = fim - SOBREPOSICAO_BYTES;
        let proximo = na_linha(alvo).unwrap_or_else(|| alinhado(alvo));
        let de = SOBREPOSICAO_BYTES.max(proximo.saturating_sub(CHAVE_ATRAS));
        let proximo = chave_aberta(janela, de, fim)
            .filter(|&chave| chave < proximo)
            .unwrap_or(proximo);
        self.base64.avancar(janela, base, base + proximo);
        self.hexa.avancar(janela, base, base + proximo);
        self.base += proximo;
        (fim, proximo)
    }
}

/// Os trechos `(início, fim)` em que um conteúdo maior que um bloco é partido ([`Cortador`]).
pub(crate) fn trechos(conteudo: &[u8]) -> Vec<(usize, usize)> {
    let mut cortador = Cortador::default();
    let mut trechos = Vec::new();
    let mut inicio = 0;
    while conteudo.len() - inicio > MAXIMO_DA_PARTE {
        let (fim, proximo) = cortador.cortar(&conteudo[inicio..]);
        trechos.push((inicio, inicio + fim));
        inicio += proximo;
    }
    trechos.push((inicio, conteudo.len()));
    trechos
}

/// Junta a `bytes` o cabeçalho e o trecho: a parte como é escrita.
pub(crate) fn com_cabecalho(trecho: &[u8], bytes: &mut Vec<u8>) {
    bytes.extend_from_slice(CABECALHO_DA_PARTE);
    bytes.extend_from_slice(trecho);
    // Há assinaturas longe do começo (`CD001` no byte 32.769): o que vale é o que foi escrito.
    while parece_aplicacao(bytes) {
        bytes.insert(0, b'#');
    }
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

fn nv(o_que: Msg, motivo: Msg, como_resolver: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: String::new(),
        o_que: Texto::Msg(o_que),
        motivo,
        como_resolver,
    }
}

/// Uma parte inteira (árvore, histórico ou notes) passou do limite total de materialização.
fn nv_limite(o_que: Msg, motivo: Msg) -> NaoVerificado {
    nv(o_que, motivo, msg::scan_materialization_limit_fix())
}

struct Montagem {
    raiz: PathBuf,
    origens: Vec<Origem>,
    fora: Vec<ItemFora>,
    total: u64,
    limite: u64,
    contador: u64,
    /// Bytes que um lote pode ter; `None` grava tudo na raiz, sem lotes.
    lote_bytes: Option<u64>,
    /// O lote em que se está gravando, a partir de 1, e os bytes que ele já tem.
    lote: u32,
    no_lote: u64,
    /// Arquivos, blobs e notas materializados (cópias em UTF-8 e partes não contam).
    itens: u64,
    /// Rótulos do binário entregue como está, para agrupar em `fora`.
    binarios: Vec<String>,
    /// Rótulos do que parece comprimido ou codificado, para agrupar em `fora`.
    codificados: Vec<String>,
    /// Nomes dos arquivos não entregues por só darem achado falso, para agrupar em `fora`.
    falsos: Vec<String>,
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

    /// Grava o conteúdo e, se ele é UTF-16 com BOM (o `>` do PowerShell 5.1), também uma cópia em UTF-8
    /// com a mesma origem: o Gitleaks trata UTF-16 como binário e o pula sem avisar. O original vai junto
    /// porque um BOM na frente de texto comum não pode esconder um segredo.
    fn gravar(
        &mut self,
        pasta: &str,
        nome: Option<&str>,
        conteudo: &[u8],
        local: Local,
    ) -> Result<(), Msg> {
        let base = local
            .arquivo
            .as_deref()
            .and_then(|a| a.rsplit('/').next())
            .unwrap_or("");
        if nome.is_some() && so_da_achado_falso(base) {
            self.falsos.push(base.to_string());
            return Ok(());
        }
        let utf16 = para_utf8(conteudo);
        let rotulo = || match nome {
            Some(_) => rotulo_de_binario(base),
            None => local.arquivo.clone().unwrap_or_default(),
        };
        if utf16.is_none() && e_binario(conteudo) {
            self.binarios.push(rotulo());
        } else if parece_aplicacao(conteudo) || utf16.as_deref().is_some_and(e_binario) {
            self.codificados.push(rotulo());
        }
        if let Some(texto) = utf16 {
            if texto.len() as u64 > LIMITE_ARQUIVO_BYTES {
                let o_que = local.arquivo.clone().unwrap_or_default();
                self.fora(&o_que, msg::coverage_too_large());
            } else {
                self.gravar_em_partes(pasta, nome, &texto, local.clone())?;
            }
        }
        self.gravar_em_partes(pasta, nome, conteudo, local)?;
        self.itens += 1;
        Ok(())
    }

    /// Grava o conteúdo inteiro ou, se não cabe num bloco do Gitleaks e não é binário, em partes
    /// (conferindo o prazo entre elas). O texto que o Gitleaks pularia pelo nome ganha um nome neutro, e
    /// o que ele pularia pelos primeiros bytes, a primeira linha neutra. O limite total conta os bytes do
    /// original, sem a repetição.
    fn gravar_em_partes(
        &mut self,
        pasta: &str,
        nome: Option<&str>,
        conteudo: &[u8],
        local: Local,
    ) -> Result<(), Msg> {
        self.total += conteudo.len() as u64;
        let binario = e_binario(conteudo);
        let neutro = nome.filter(|_| !binario).and_then(nome_neutro);
        let nome = neutro.as_deref().or(nome);
        let cabecalho = !binario && parece_aplicacao(conteudo);
        // Com o cabeçalho sobra um byte para o `#` a mais que ele pode ganhar.
        let extra = if cabecalho {
            CABECALHO_DA_PARTE.len() + 1
        } else {
            0
        };
        let tamanho = conteudo.len() + extra;
        if binario || (!cabecalho && tamanho <= BLOCO_GITLEAKS_BYTES) {
            return self.gravar_um(pasta, nome, conteudo, local, None);
        }
        let id = self.contador + 1;
        // `lido` é até onde as quebras de linha já foram contadas; `linha`, onde começa a linha ali.
        let (mut lido, mut linha, mut linhas_antes) = (0, 0, 0);
        let mut bytes = Vec::with_capacity(BLOCO_GITLEAKS_BYTES);
        // Com o cabeçalho, o que ainda cabe num bloco vai numa parte só.
        let trechos = if tamanho <= BLOCO_GITLEAKS_BYTES {
            vec![(0, conteudo.len())]
        } else {
            trechos(conteudo)
        };
        // Com um corte no meio de uma linha, o alinhamento é só um palpite: o conteúdo vai também inteiro,
        // uma vez, para o Gitleaks ler exatamente o que leria sem partir. As partes acrescentam o que isso
        // perde nas emendas dele. Com o cabeçalho não há o que repetir: inteiro, ele pularia o conteúdo.
        let no_meio = |p: usize| p > 0 && p < conteudo.len() && conteudo[p - 1] != b'\n';
        let inteiro = !cabecalho && trechos.iter().any(|&(i, f)| no_meio(i) || no_meio(f));
        let trechos = trechos.into_iter().map(Some).chain(inteiro.then_some(None));
        for trecho in trechos {
            if self.venceu() {
                break;
            }
            let Some((inicio, fim)) = trecho else {
                let parte = Parte {
                    conteudo: id,
                    linhas_antes: 0,
                    bytes_antes_na_linha: 0,
                    com_cabecalho: false,
                    inteiro: true,
                };
                self.gravar_um(pasta, nome, conteudo, local.clone(), Some(parte))?;
                continue;
            };
            for (i, _) in conteudo[lido..inicio]
                .iter()
                .enumerate()
                .filter(|(_, b)| **b == b'\n')
            {
                linhas_antes += 1;
                linha = lido + i + 1;
            }
            lido = inicio;
            let parte = Parte {
                conteudo: id,
                linhas_antes,
                bytes_antes_na_linha: (inicio - linha) as u64,
                com_cabecalho: inicio > 0 || cabecalho,
                inteiro: false,
            };
            bytes.clear();
            if parte.com_cabecalho {
                com_cabecalho(&conteudo[inicio..fim], &mut bytes);
            } else {
                bytes.extend_from_slice(&conteudo[inicio..fim]);
            }
            self.gravar_um(pasta, nome, &bytes, local.clone(), Some(parte))?;
        }
        Ok(())
    }

    /// Grava `conteudo` em `<pasta>/<nnnnnn>/<nome>` (ou `<pasta>/<nnnnnn>.txt` sem nome) e registra a
    /// origem. O chamador já conferiu `cabe`.
    fn gravar_um(
        &mut self,
        pasta: &str,
        nome: Option<&str>,
        conteudo: &[u8],
        local: Local,
        parte: Option<Parte>,
    ) -> Result<(), Msg> {
        self.contador += 1;
        let numero = format!("{:06}", self.contador);
        let mut relativo = match nome {
            Some(n) => format!("{pasta}/{numero}/{n}"),
            None => format!("{pasta}/{numero}.txt"),
        };
        if let Some(maximo) = self.lote_bytes {
            // Um arquivo maior que o lote vai sozinho.
            let bytes = conteudo.len() as u64;
            if self.lote == 0 || (self.no_lote > 0 && self.no_lote + bytes > maximo) {
                self.lote += 1;
                self.no_lote = 0;
            }
            self.no_lote += bytes;
            relativo = format!("{:04}/{relativo}", self.lote);
        }
        let destino = relativo
            .split('/')
            .fold(self.raiz.clone(), |p, c| p.join(c));
        if let Some(pai) = destino.parent() {
            fs::create_dir_all(pai).map_err(msg::scan_materialization_folder_failed)?;
        }
        fs::write(&destino, conteudo).map_err(msg::scan_materialization_write_failed)?;
        self.origens.push(Origem {
            relativo_na_pasta: relativo,
            local,
            parte,
        });
        Ok(())
    }

    fn fora(&mut self, o_que: &str, motivo: Msg) {
        self.fora.push(ItemFora {
            o_que: Texto::literal(o_que),
            motivo,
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
fn motivo_nao_lido(escopo: &Escopo, rel: &str) -> Msg {
    match escopo.metadados(rel) {
        Err(e) => e.motivo(),
        Ok(m) if m.file_type().is_symlink() => msg::coverage_symlink_not_followed(),
        Ok(m) if m.is_file() && m.len() > LIMITE_BLOB_BYTES => msg::coverage_too_large(),
        Ok(m) if !m.is_file() => msg::coverage_unreadable_metadata(),
        Ok(_) => msg::coverage_unreadable(),
    }
}

/// Monta a pasta materializada do escopo, sem prazo. `limite_bytes` é o total de bytes materializados.
pub fn materializar(escopo: &Escopo, limite_bytes: u64) -> Result<Materializado, Msg> {
    materializar_ate(escopo, limite_bytes, None)
}

/// Como `materializar`, mas para quando `prazo` vence (conferido a cada arquivo da árvore, blob do
/// histórico e nota): devolve o que montou, com `esgotado` e um `NaoVerificado` de tempo esgotado
/// (`scan.materialization_timeout`).
pub fn materializar_ate(
    escopo: &Escopo,
    limite_bytes: u64,
    prazo: Option<Instant>,
) -> Result<Materializado, Msg> {
    montar(escopo, limite_bytes, prazo, None)
}

/// Como `materializar_ate`, com os arquivos gravados em lotes de até `lote_bytes` (ver o topo do módulo).
pub fn materializar_em_lotes(
    escopo: &Escopo,
    limite_bytes: u64,
    prazo: Option<Instant>,
    lote_bytes: u64,
) -> Result<Materializado, Msg> {
    montar(escopo, limite_bytes, prazo, Some(lote_bytes))
}

fn montar(
    escopo: &Escopo,
    limite_bytes: u64,
    prazo: Option<Instant>,
    lote_bytes: Option<u64>,
) -> Result<Materializado, Msg> {
    let pasta = tempfile::Builder::new()
        .prefix(".repoguard-mat-")
        .tempdir()
        .map_err(msg::scan_materialization_create_failed)?;
    let mut m = Montagem {
        raiz: pasta.path().to_path_buf(),
        origens: Vec::new(),
        fora: Vec::new(),
        total: 0,
        limite: limite_bytes,
        contador: 0,
        lote_bytes,
        lote: 0,
        no_lote: 0,
        itens: 0,
        binarios: Vec::new(),
        codificados: Vec::new(),
        falsos: Vec::new(),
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
            m.fora(rel, msg::coverage_too_large());
            continue;
        }
        if !m.cabe(bytes.len() as u64) {
            nao_verificados.push(nv_limite(
                msg::scope_worktree(),
                msg::scan_materialization_limit_tree(),
            ));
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
            msg::scope_history(),
            msg::history_shallow_with_notes(),
            msg::history_fix_shallow(),
        )),
        EstadoHistorico::SemGit => nao_verificados.push(nv(
            msg::scope_history(),
            msg::history_no_git(),
            msg::history_fix_no_git(),
        )),
        EstadoHistorico::Completo(_) if m.venceu() => {}
        EstadoHistorico::Completo(h) => {
            if m.estourou {
                nao_verificados.push(nv_limite(
                    msg::scope_history(),
                    msg::scan_materialization_limit_history(),
                ));
            } else {
                let mut erro: Option<Msg> = None;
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
                        m.fora(&b.caminho, msg::coverage_too_large());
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
                    Err(e) => {
                        nao_verificados.push(nv(msg::scope_history(), e, msg::history_fix_cause()))
                    }
                }
                if estourou_aqui {
                    nao_verificados.push(nv_limite(
                        msg::scope_history(),
                        msg::scan_materialization_limit_history(),
                    ));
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
                            let o_que = format!("{}:{}", n.referencia, n.alvo);
                            m.fora(&o_que, msg::coverage_too_large());
                            continue;
                        }
                        if !m.cabe(bytes.len() as u64) {
                            nao_verificados.push(nv_limite(
                                msg::scope_notes(),
                                msg::scan_materialization_limit_notes(),
                            ));
                            break;
                        }
                        let l = local(Grupo::Notes, &n.referencia, Some(&n.alvo));
                        m.gravar("notes", None, bytes, l)?;
                    }
                }
                Some(Err(e)) => {
                    nao_verificados.push(nv(msg::scope_notes(), e, msg::history_fix_cause()))
                }
            }
        }
    }

    if m.esgotado {
        nao_verificados.push(nv(
            msg::scan_materialized_scope(),
            msg::scan_materialization_timeout(),
            msg::scan_materialization_timeout_fix(),
        ));
    }
    for (rotulos, motivo) in [
        (m.binarios, msg::secrets_binary_content()),
        (m.codificados, msg::secrets_encoded_content()),
        (m.falsos, msg::secrets_noisy_kind()),
    ] {
        for (rotulo, n) in agrupar_rotulos(rotulos) {
            m.fora.push(ItemFora {
                o_que: Texto::Msg(msg::secrets_skipped_group(n, rotulo)),
                motivo: motivo.clone(),
            });
        }
    }
    let cobertura = Cobertura {
        itens_varridos: m.itens,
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

/// Conta os rótulos iguais e devolve `(rótulo, contagem)` em ordem alfabética. Serve para listar em
/// `cobertura.fora` um item por grupo (`img/*.png`) em vez de um por arquivo, quando listar cada um só
/// enterra as lacunas que importam.
pub fn agrupar_rotulos(rotulos: impl IntoIterator<Item = String>) -> Vec<(String, u64)> {
    let mut m: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for r in rotulos {
        *m.entry(r).or_default() += 1;
    }
    m.into_iter().collect()
}

/// Nomes-base (sem diferenciar maiúsculas, em qualquer pasta) de arquivos que configuram as ferramentas
/// externas. Eles nunca chegam às ferramentas: o repositório avaliado não pode esconder achados.
///
/// Exceção: um workflow (arquivo em `.github/workflows/`) nunca é configuração, mesmo chamado
/// `zizmor.yml` ou `actionlint.yml` (nomes comuns de workflow). O zizmor roda com `--no-config` e o
/// actionlint com `-config-file` explícito, então reter o workflow não protege nada e o tiraria das
/// auditorias. Os nomes de ignorados (`.gitignore` e afins) valem em qualquer pasta, inclusive ali.
pub const CONFIGS_DE_FERRAMENTA: &[&str] = &[
    ".gitignore",
    ".semgrepignore",
    ".safe-anything-ignore",
    "zizmor.yml",
    "zizmor.yaml",
    "actionlint.yaml",
    "actionlint.yml",
    "osv-scanner.toml",
];

/// Os nomes de `CONFIGS_DE_FERRAMENTA` que, dentro de `.github/workflows/`, são workflows.
const CONFIGS_QUE_PODEM_SER_WORKFLOW: &[&str] = &[
    "zizmor.yml",
    "zizmor.yaml",
    "actionlint.yaml",
    "actionlint.yml",
];

/// `true` se `rel` é um arquivo que configura ferramenta e por isso fica fora da cópia.
pub fn e_config_de_ferramenta(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or("").to_lowercase();
    if !CONFIGS_DE_FERRAMENTA.contains(&base.as_str()) {
        return false;
    }
    !(rel.starts_with(".github/workflows/")
        && CONFIGS_QUE_PODEM_SER_WORKFLOW.contains(&base.as_str()))
}

/// `true` se todo componente de `rel` (separado por `/`) é um nome de arquivo válido em qualquer
/// plataforma: não vazio, nem `.` nem `..`, sem `<>:"|?*\` nem caractere de controle, sem ponto ou
/// espaço no fim e que não seja nome reservado do Windows (`CON`, `AUX`, `COM1`…, com ou sem extensão).
pub fn nome_portavel(rel: &str) -> bool {
    !rel.is_empty() && rel.split('/').all(componente_portavel)
}

fn componente_portavel(c: &str) -> bool {
    if c.is_empty() || c == "." || c == ".." {
        return false;
    }
    if c.chars()
        .any(|ch| ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*'))
    {
        return false;
    }
    if c.ends_with(['.', ' ']) {
        return false;
    }
    let raiz = c.split('.').next().unwrap_or("").trim_end().to_uppercase();
    !RESERVADOS.iter().any(|r| r.to_uppercase() == raiz)
}

/// Monta a pasta com a árvore de trabalho (rastreados e não rastreados) no **layout original**:
/// `<pasta>/<caminho relativo>`. Sem histórico nem notes. Configuração de ferramenta é sempre listada em `fora`, mesmo que o filtro a recuse. Só entram os demais arquivos para os quais
/// `incluir(rel)` é verdadeiro. Dos incluídos, ficam de fora (em `cobertura.fora`) o que tem nome não
/// portável (`coverage.path_not_portable`), o que configura ferramenta (`coverage.tool_config_withheld`),
/// links, ilegíveis e acima de `LIMITE_ARQUIVO_BYTES`. `Origem.relativo_na_pasta` é o próprio `rel`.
pub fn materializar_arvore(
    escopo: &Escopo,
    incluir: &dyn Fn(&str) -> bool,
    limite_bytes: u64,
    prazo: Option<Instant>,
) -> Result<Materializado, Msg> {
    let pasta = tempfile::Builder::new()
        .prefix(".repoguard-arv-")
        .tempdir()
        .map_err(msg::scan_materialization_create_failed)?;
    let raiz = pasta.path().to_path_buf();
    let mut m = Montagem {
        raiz: raiz.clone(),
        origens: Vec::new(),
        fora: Vec::new(),
        total: 0,
        limite: limite_bytes,
        contador: 0,
        lote_bytes: None,
        lote: 0,
        no_lote: 0,
        itens: 0,
        binarios: Vec::new(),
        codificados: Vec::new(),
        falsos: Vec::new(),
        estourou: false,
        prazo,
        esgotado: false,
    };
    let mut nao_verificados = Vec::new();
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
        if e_config_de_ferramenta(rel) {
            m.fora(rel, msg::coverage_tool_config_withheld());
            continue;
        }
        if !incluir(rel) {
            continue;
        }
        if !nome_portavel(rel) {
            m.fora(rel, msg::coverage_path_not_portable());
            continue;
        }
        let Some(bytes) = escopo.ler(rel) else {
            m.fora(rel, motivo_nao_lido(escopo, rel));
            continue;
        };
        if bytes.len() as u64 > LIMITE_ARQUIVO_BYTES {
            m.fora(rel, msg::coverage_too_large());
            continue;
        }
        if !m.cabe(bytes.len() as u64) {
            nao_verificados.push(nv_limite(
                msg::scope_worktree(),
                msg::scan_materialization_limit_tree(),
            ));
            break;
        }
        let destino = rel.split('/').fold(raiz.clone(), |p, c| p.join(c));
        if let Some(pai) = destino.parent() {
            fs::create_dir_all(pai).map_err(msg::scan_materialization_folder_failed)?;
        }
        fs::write(&destino, &bytes).map_err(msg::scan_materialization_write_failed)?;
        m.total += bytes.len() as u64;
        m.origens.push(Origem {
            relativo_na_pasta: rel.clone(),
            local: local(grupo, rel, None),
            parte: None,
        });
    }
    if m.esgotado {
        nao_verificados.push(nv(
            msg::scan_materialized_scope(),
            msg::scan_materialization_timeout(),
            msg::scan_materialization_timeout_fix(),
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

/// Traz o caminho que uma ferramenta imprimiu de volta ao caminho relativo (com `/`) dentro de `pasta`.
/// Aceita `./a/b`, `.\a\b`, separadores misturados, caminho absoluto (com a `pasta` escrita com `/` ou
/// `\`; no Windows sem diferenciar maiúsculas) e URI `file://` (só aqui há decodificação de `%XX`).
/// Devolve `None` para o que resolve fora da `pasta`, tem segmento `..` ou fica vazio.
pub fn caminho_da_ferramenta(pasta: &Path, informado: &str) -> Option<String> {
    let mut texto: String = match informado.strip_prefix("file://") {
        Some(resto) => {
            let d = decodificar_percentual(resto)?;
            // `file:///C:/x` -> `C:/x`.
            match d.strip_prefix('/') {
                Some(r) if com_letra_de_unidade(r) => r.to_string(),
                _ => d,
            }
        }
        None => informado.to_string(),
    };
    texto = texto.replace('\\', "/");
    let absoluto = texto.starts_with('/') || com_letra_de_unidade(&texto);
    let relativo: &str = if absoluto {
        let mut candidatas = vec![normalizar_pasta(&pasta.to_string_lossy())];
        if let Ok(c) = fs::canonicalize(pasta) {
            candidatas.push(normalizar_pasta(&c.to_string_lossy()));
        }
        candidatas.iter().find_map(|c| tirar_prefixo(&texto, c))?
    } else {
        &texto
    };
    let mut partes = Vec::new();
    for c in relativo.split('/') {
        match c {
            "" | "." => {}
            ".." => return None,
            _ => partes.push(c),
        }
    }
    if partes.is_empty() {
        return None;
    }
    Some(partes.join("/"))
}

fn com_letra_de_unidade(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// `/` como separador, sem `\\?\` inicial e sem `/` no fim.
fn normalizar_pasta(p: &str) -> String {
    let p = p.replace('\\', "/");
    let p = p.strip_prefix("//?/").unwrap_or(&p);
    p.trim_end_matches('/').to_string()
}

/// O que sobra de `texto` depois de `prefixo/`; no Windows o prefixo não diferencia maiúsculas.
fn tirar_prefixo<'a>(texto: &'a str, prefixo: &str) -> Option<&'a str> {
    let n = prefixo.len();
    let cabeca = texto.get(..n)?;
    let igual = if cfg!(windows) {
        cabeca.to_lowercase() == prefixo.to_lowercase()
    } else {
        cabeca == prefixo
    };
    if !igual {
        return None;
    }
    texto[n..].strip_prefix('/')
}

fn decodificar_percentual(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut saida = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            saida.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            saida.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(saida).ok()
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
