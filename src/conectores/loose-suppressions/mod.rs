//! Validador `loose-suppressions` (§4.4): comentários que silenciam scanners (o de ignorar do Semgrep e
//! do Opengrep, o do Bandit, o do Gitleaks, o do Safe Anything e o `@SuppressLint` de segurança do Android).
//!
//! Também o comentário de ignorar do zizmor (com a lista de regras entre colchetes) e a forma curta do
//! marcador do Opengrep, como palavra inteira. Todos os marcadores ficam montados por `concat!`, para o
//! próprio código-fonte não ter o marcador literal.
//!
//! Lê arquivos de texto rastreados e não rastreados (não ignorados), até `LIMITE_BLOB_BYTES`. Uma
//! crítica por linha; a evidência é só o marcador, nunca o resto da linha. Para `@SuppressLint(`, o
//! marcador inclui o id de segurança encontrado.

use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, ItemFora, Local, Texto};
use crate::validador::{Contexto, SaidaValidador, Validador};

pub struct IgnoresSoltos;

/// Comentário de ignorar do zizmor: o marcador vai até o `[` que abre a lista de regras.
const ZIZMOR: &str = concat!("zizmor", ": ignore[");
/// A forma curta do marcador do Opengrep, como palavra inteira (uma palavra que só começa com ele não conta).
const OPENGREP_CURTO: &str = concat!("no", "sem");

const SAFE_ANYTHING: &str = concat!("safe-anything", ":ignore");
const SEMGREP: &str = concat!("no", "semgrep");
const GITLEAKS: &str = concat!("gitleaks", ":allow");
const BANDIT: &str = concat!("no", "sec");
/// O início do `@SuppressLint(` de segurança do Android.
const SUPPRESS_LINT: &str = concat!("@Suppress", "Lint(");

const MARCADORES: &[&str] = &[
    SAFE_ANYTHING,
    SEMGREP,
    GITLEAKS,
    BANDIT,
    ZIZMOR,
    OPENGREP_CURTO,
];
const IDS_SUPPRESS_LINT: &[&str] = &[
    "SetJavaScriptEnabled",
    "TrustAllX509TrustManager",
    "AddJavascriptInterface",
    "BadHostnameVerifier",
];

fn binario(b: &[u8]) -> bool {
    b.iter().take(8 * 1024).any(|&x| x == 0)
}

fn e_palavra(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

/// Acha `marcador` na linha com fronteira de palavra em cada ponta que é letra, dígito ou `_` (o `[` do
/// fim do marcador do zizmor já é a fronteira). A forma curta do Opengrep logo depois de `-` é o nome de
/// uma flag de linha de comando (a que desliga a supressão inline), não um comentário: não conta.
fn acha(linha: &str, marcador: &str) -> bool {
    let borda_inicio = e_palavra(marcador.chars().next());
    let borda_fim = e_palavra(marcador.chars().next_back());
    linha.match_indices(marcador).any(|(i, _)| {
        let antes = linha[..i].chars().next_back();
        let depois = linha[i + marcador.len()..].chars().next();
        let flag = marcador == OPENGREP_CURTO && antes == Some('-');
        !(borda_inicio && e_palavra(antes)) && !(borda_fim && e_palavra(depois)) && !flag
    })
}

fn marcador_da_linha(linha: &str) -> Option<String> {
    if let Some(i) = linha.find(SUPPRESS_LINT) {
        let resto = &linha[i..];
        if let Some(id) = IDS_SUPPRESS_LINT.iter().find(|id| resto.contains(**id)) {
            return Some(format!("{SUPPRESS_LINT}{id})"));
        }
    }
    MARCADORES
        .iter()
        .find(|m| acha(linha, m))
        .map(|m| (*m).to_string())
}

impl Validador for IgnoresSoltos {
    fn id(&self) -> &'static str {
        "loose-suppressions"
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let escopo = &ctx.escopo;
        let mut saida = SaidaValidador::default();
        let mut varridos = 0u64;
        let (mut binarios, mut ilegiveis) = (0u64, 0u64);

        let todos = escopo
            .rastreados
            .iter()
            .map(|c| (Grupo::Rastreado, c))
            .chain(
                escopo
                    .nao_rastreados
                    .iter()
                    .map(|c| (Grupo::NaoRastreado, c)),
            );
        for (grupo, caminho) in todos {
            let Some(bytes) = escopo.ler(caminho) else {
                ilegiveis += 1;
                continue;
            };
            if binario(&bytes) {
                binarios += 1;
                continue;
            }
            varridos += 1;
            let texto = String::from_utf8_lossy(&bytes);
            for (n, linha) in texto.lines().enumerate() {
                if let Some(m) = marcador_da_linha(linha) {
                    saida.criticas.push(Critica {
                        regra: "loose-suppressions.suppression-comment".to_string(),
                        nivel_origem: None,
                        local: Local {
                            grupo,
                            arquivo: Some(caminho.clone()),
                            linha: Some(n as u32 + 1),
                            commit: None,
                        },
                        evidencia: Evidencia::texto(m),
                        ferramenta: "repo-guard".to_string(),
                        ajuste: Default::default(),
                    });
                }
            }
        }

        let mut fora: Vec<ItemFora> = Vec::new();
        if binarios > 0 {
            fora.push(ItemFora {
                o_que: Texto::Msg(msg::loose_suppressions_binary_files(binarios)),
                motivo: msg::loose_suppressions_binary_not_read(),
            });
        }
        if ilegiveis > 0 {
            fora.push(ItemFora {
                o_que: Texto::Msg(msg::loose_suppressions_files(ilegiveis)),
                motivo: msg::loose_suppressions_not_read(),
            });
        }
        saida.cobertura = Cobertura {
            itens_varridos: varridos,
            fora,
        };
        Ok(saida)
    }
}
