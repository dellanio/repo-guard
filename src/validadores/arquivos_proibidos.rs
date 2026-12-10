//! Validador `arquivos-proibidos` (§4.4): arquivos de segurança versionados, artefatos de build,
//! binários grandes, rastro de agentes de IA e configuração de cliente de nuvem.
//!
//! Onde procura: nos rastreados (`Grupo::Rastreado`), nos caminhos que só existem no histórico
//! (`Grupo::Historico`, sem commit) e, só para arquivos de segurança, nos não rastreados e não
//! ignorados (`Grupo::NaoRastreado`). Nunca mostra conteúdo de arquivo: a evidência é o padrão que
//! casou, ou `[MASCARADO:denylist]` para o `owner-denylist.yml`.
//!
//! Decisão de agregação: `rastro-de-agente` gera **uma crítica por pasta de agente** (por grupo), com
//! `arquivo` = `"<pasta>/"` (ex.: `.claude/`) e evidência `"N arquivos"`. Arquivos soltos de agente
//! (`AGENTS.md`, `prompt-1.txt`) geram uma crítica cada, com o padrão como evidência. Uma pasta já
//! reportada como rastreada não é repetida como histórico.

use crate::escopo::{Escopo, EstadoHistorico};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, Local, NaoVerificado};
use crate::padroes_proibidos::{
    PADROES_ARTEFATO_BUILD, PADROES_CHAVE_ASSINATURA, PADROES_CONFIG_CLIENTE_CLOUD,
    PADROES_DENYLIST, PADROES_ENV, PADROES_GOOGLE_SERVICES, PADROES_LOCAL_PROPERTIES,
    PADROES_RASTRO_AGENTE, compilar, e_env_exemplo, em_gradle_wrapper,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use globset::{GlobBuilder, GlobMatcher, GlobSet};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

const ID: &str = "arquivos-proibidos";
const LIMITE_GRANDE: u64 = 5 * 1024 * 1024;

pub struct ArquivosProibidos;

struct ConjuntoRegra {
    padroes: &'static [&'static str],
    conjunto: GlobSet,
}

impl ConjuntoRegra {
    fn novo(padroes: &'static [&'static str]) -> Self {
        Self {
            padroes,
            conjunto: compilar(padroes),
        }
    }

    /// O primeiro padrão que casa, sem o `**/` inicial (é o que vai como evidência).
    fn casa(&self, caminho: &str) -> Option<String> {
        let i = self.conjunto.matches(caminho).into_iter().min()?;
        Some(sem_prefixo(self.padroes[i]))
    }
}

fn sem_prefixo(p: &str) -> String {
    p.strip_prefix("**/").unwrap_or(p).to_string()
}

static CHAVE: LazyLock<ConjuntoRegra> =
    LazyLock::new(|| ConjuntoRegra::novo(PADROES_CHAVE_ASSINATURA));
static ENV: LazyLock<ConjuntoRegra> = LazyLock::new(|| ConjuntoRegra::novo(PADROES_ENV));
static LOCAL_PROP: LazyLock<ConjuntoRegra> =
    LazyLock::new(|| ConjuntoRegra::novo(PADROES_LOCAL_PROPERTIES));
static GOOGLE: LazyLock<ConjuntoRegra> =
    LazyLock::new(|| ConjuntoRegra::novo(PADROES_GOOGLE_SERVICES));
static DENYLIST: LazyLock<ConjuntoRegra> = LazyLock::new(|| ConjuntoRegra::novo(PADROES_DENYLIST));
static ARTEFATO: LazyLock<ConjuntoRegra> =
    LazyLock::new(|| ConjuntoRegra::novo(PADROES_ARTEFATO_BUILD));
static CLOUD: LazyLock<ConjuntoRegra> =
    LazyLock::new(|| ConjuntoRegra::novo(PADROES_CONFIG_CLIENTE_CLOUD));
static AGENTE: LazyLock<ConjuntoRegra> =
    LazyLock::new(|| ConjuntoRegra::novo(PADROES_RASTRO_AGENTE));

/// Para cada padrão de agente terminado em `/**`, o glob da própria pasta (sem o `/**`).
static PASTAS_AGENTE: LazyLock<Vec<Option<GlobMatcher>>> = LazyLock::new(|| {
    PADROES_RASTRO_AGENTE
        .iter()
        .map(|p| {
            p.strip_suffix("/**").map(|pasta| {
                GlobBuilder::new(pasta)
                    .literal_separator(true)
                    .build()
                    .expect("padrão fixo deve ser válido")
                    .compile_matcher()
            })
        })
        .collect()
});

/// Rastro de agente de um caminho: `(raiz da pasta com "/" no fim, ou o próprio arquivo, é_pasta,
/// evidência do arquivo solto)`.
enum Agente {
    Pasta(String),
    Arquivo(String),
}

fn classificar_agente(caminho: &str) -> Option<Agente> {
    let todos = AGENTE.conjunto.matches(caminho);
    // Padrão de pasta tem preferência: o arquivo entra no agregado da pasta.
    let i = todos
        .iter()
        .copied()
        .filter(|&i| PASTAS_AGENTE[i].is_some())
        .min()
        .or_else(|| todos.iter().copied().min())?;
    let Some(matcher) = &PASTAS_AGENTE[i] else {
        return Some(Agente::Arquivo(sem_prefixo(PADROES_RASTRO_AGENTE[i])));
    };
    // A raiz é o menor prefixo de componentes que casa com o glob da pasta.
    let comps: Vec<&str> = caminho.split('/').collect();
    for k in 1..comps.len() {
        let prefixo = comps[..k].join("/");
        if matcher.is_match(&prefixo) {
            return Some(Agente::Pasta(format!("{prefixo}/")));
        }
    }
    None
}

fn critica(regra: &str, grupo: Grupo, arquivo: &str, evidencia: Evidencia) -> Critica {
    Critica {
        regra: regra.to_string(),
        nivel_origem: None,
        local: Local {
            grupo,
            arquivo: Some(arquivo.to_string()),
            linha: None,
            commit: None,
        },
        evidencia,
        ferramenta: "repo-guard".to_string(),
    }
}

// ---- Heurísticas de conteúdo ---------------------------------------------------------------------

fn binario(b: &[u8]) -> bool {
    b.iter().take(8 * 1024).any(|&x| x == 0)
}

/// Depois de `chave`, aceita espaços, `:` e espaços; devolve o resto.
fn depois_de_campo<'a>(s: &'a str, chave: &'a str) -> impl Iterator<Item = &'a str> {
    s.match_indices(chave).filter_map(move |(i, _)| {
        let resto = s[i + chave.len()..].trim_start();
        resto.strip_prefix(':').map(str::trim_start)
    })
}

/// `"client_type": 3` (com qualquer espaçamento) ou um campo `"private_key"`.
fn tem_chave_de_servidor(s: &str) -> bool {
    let client3 = depois_de_campo(s, "\"client_type\"").any(|r| {
        r.strip_prefix('3')
            .is_some_and(|x| !x.starts_with(|c: char| c.is_ascii_digit() || c == '.'))
    });
    client3 || depois_de_campo(s, "\"private_key\"").next().is_some()
}

/// Espaço dentro da linha: não atravessa `\n`, para que valor vazio não leia a linha seguinte.
const ESPACO_LINHA: [char; 2] = [' ', '\t'];

fn placeholder(v: &str) -> bool {
    let m = v.to_lowercase();
    [
        "your",
        "xxx",
        "placeholder",
        "example",
        "changeme",
        "<",
        "${",
        "{{",
    ]
    .iter()
    .any(|p| m.contains(p))
        || v.starts_with("process.")
        || v.starts_with("import.")
        || v.starts_with("env.")
        || v.starts_with('$')
}

fn valor_entre_aspas(r: &str) -> Option<&str> {
    let q = r.chars().next().filter(|c| matches!(c, '"' | '\'' | '`'))?;
    let corpo = &r[1..];
    Some(&corpo[..corpo.find(q)?])
}

/// `firebaseConfig = {` seguido, nas próximas linhas, de `apiKey: "<valor real>"`.
fn tem_firebase_config(s: &str) -> bool {
    s.match_indices("firebaseConfig").any(|(i, _)| {
        let resto = s[i + "firebaseConfig".len()..].trim_start();
        let Some(resto) = resto
            .strip_prefix('=')
            .or_else(|| resto.strip_prefix(':'))
            .map(str::trim_start)
        else {
            return false;
        };
        let Some(corpo) = resto.strip_prefix('{') else {
            return false;
        };
        let fim = corpo
            .char_indices()
            .nth(1500)
            .map_or(corpo.len(), |(i, _)| i);
        depois_de_campo(&corpo[..fim], "apiKey")
            .any(|r| valor_entre_aspas(r).is_some_and(|v| v.len() >= 8 && !placeholder(v)))
    })
}

/// `SUPABASE_ANON_KEY=<valor>` ou `supabaseAnonKey = "<valor>"`, com valor de 20+ caracteres.
fn tem_supabase_anon(s: &str) -> bool {
    ["SUPABASE_ANON_KEY", "supabaseAnonKey"].iter().any(|nome| {
        s.match_indices(nome).any(|(i, _)| {
            let r = s[i + nome.len()..].trim_start_matches(ESPACO_LINHA);
            let Some(r) = r
                .strip_prefix('=')
                .or_else(|| r.strip_prefix(':'))
                .map(|x| x.trim_start_matches(ESPACO_LINHA))
            else {
                return false;
            };
            let valor = valor_entre_aspas(r).unwrap_or_else(|| {
                let fim = r
                    .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
                    .unwrap_or(r.len());
                &r[..fim]
            });
            valor.len() >= 20 && !placeholder(valor)
        })
    })
}

/// `https://<16 a 64 hex>@<host>.ingest...sentry.io`.
fn tem_sentry_dsn(s: &str) -> bool {
    s.match_indices("https://").any(|(i, _)| {
        let r = &s[i + "https://".len()..];
        let hex = r.bytes().take_while(u8::is_ascii_hexdigit).count();
        if !(16..=64).contains(&hex) {
            return false;
        }
        let Some(r) = r[hex..].strip_prefix('@') else {
            return false;
        };
        let fim = r
            .find(|c: char| c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | '`'))
            .unwrap_or(r.len());
        let host = &r[..fim];
        host.contains(".ingest.") && host.ends_with("sentry.io")
    })
}

fn heuristica_cliente_cloud(texto: &str) -> Option<&'static str> {
    if tem_firebase_config(texto) {
        Some("firebaseConfig")
    } else if tem_supabase_anon(texto) {
        Some("chave anon do Supabase")
    } else if tem_sentry_dsn(texto) {
        Some("DSN do Sentry")
    } else {
        None
    }
}

// ---- Validador -----------------------------------------------------------------------------------

struct Acumulador {
    criticas: Vec<Critica>,
    vistos: HashSet<(String, String)>,
}

impl Acumulador {
    fn push(&mut self, c: Critica) {
        let chave = (c.regra.clone(), c.local.arquivo.clone().unwrap_or_default());
        if self.vistos.insert(chave) {
            self.criticas.push(c);
        }
    }
}

fn nv_historico(motivo: &str, como_resolver: &str) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que: "histórico".to_string(),
        motivo: motivo.to_string(),
        como_resolver: como_resolver.to_string(),
    }
}

fn ler_texto(escopo: &Escopo, caminho: &str) -> Option<String> {
    let b = escopo.ler(caminho)?;
    if binario(&b) {
        return None;
    }
    Some(String::from_utf8_lossy(&b).into_owned())
}

fn tem_irmao_example(escopo: &Escopo, caminho: &str) -> bool {
    let alvo = format!("{caminho}.example");
    escopo
        .rastreados
        .iter()
        .chain(escopo.nao_rastreados.iter())
        .any(|c| *c == alvo)
}

fn grande(escopo: &Escopo, caminho: &str) -> bool {
    std::fs::symlink_metadata(escopo.raiz.join(caminho))
        .is_ok_and(|m| m.is_file() && m.len() > LIMITE_GRANDE)
}

impl Validador for ArquivosProibidos {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, String> {
        let escopo = &ctx.escopo;
        let mut saida = SaidaValidador::default();
        let mut acc = Acumulador {
            criticas: vec![],
            vistos: HashSet::new(),
        };

        // Caminhos que só existem no histórico.
        let mut historicos: BTreeSet<String> = BTreeSet::new();
        match &escopo.historico {
            EstadoHistorico::Raso => saida.nao_verificados.push(nv_historico(
                "clone raso: o histórico não foi avaliado",
                "use fetch-depth: 0 (ou git fetch --unshallow)",
            )),
            EstadoHistorico::SemGit => saida.nao_verificados.push(nv_historico(
                "pasta sem Git: o histórico não foi avaliado",
                "rode dentro de um repositório Git para avaliar o histórico",
            )),
            EstadoHistorico::Completo(h) => match h.caminhos_historicos() {
                Ok(c) => historicos = c,
                Err(e) => saida
                    .nao_verificados
                    .push(nv_historico(&e, "corrija a causa indicada e rode de novo")),
            },
        }
        let rastreados: HashSet<&str> = escopo.rastreados.iter().map(String::as_str).collect();
        let so_historico: Vec<&String> = historicos
            .iter()
            .filter(|c| !rastreados.contains(c.as_str()))
            .collect();

        saida.cobertura = Cobertura {
            itens_varridos: escopo
                .rastreados
                .iter()
                .chain(escopo.nao_rastreados.iter())
                .chain(historicos.iter())
                .collect::<HashSet<_>>()
                .len() as u64,
            fora: vec![],
        };

        // Pastas de agente: (grupo, raiz) -> quantidade de arquivos.
        let mut pastas: BTreeMap<(u8, String), u64> = BTreeMap::new();

        let todos: Vec<(Grupo, &str)> = escopo
            .rastreados
            .iter()
            .map(|c| (Grupo::Rastreado, c.as_str()))
            .chain(so_historico.iter().map(|c| (Grupo::Historico, c.as_str())))
            .chain(
                escopo
                    .nao_rastreados
                    .iter()
                    .map(|c| (Grupo::NaoRastreado, c.as_str())),
            )
            .collect();

        for (grupo, caminho) in todos {
            // Segurança: vale nos três grupos.
            if let Some(p) = CHAVE.casa(caminho) {
                acc.push(critica(
                    "arquivos-proibidos.chave-de-assinatura",
                    grupo,
                    caminho,
                    Evidencia::texto(p),
                ));
            }
            if !e_env_exemplo(caminho)
                && let Some(p) = ENV.casa(caminho)
            {
                acc.push(critica(
                    "arquivos-proibidos.env-versionado",
                    grupo,
                    caminho,
                    Evidencia::texto(p),
                ));
            }
            if let Some(p) = LOCAL_PROP.casa(caminho) {
                acc.push(critica(
                    "arquivos-proibidos.local-properties",
                    grupo,
                    caminho,
                    Evidencia::texto(p),
                ));
            }
            if DENYLIST.casa(caminho).is_some() {
                acc.push(critica(
                    "dados-pessoais.termo-privado",
                    grupo,
                    caminho,
                    Evidencia::mascarada("denylist"),
                ));
            }
            if let Some(p) = GOOGLE.casa(caminho)
                && grupo != Grupo::Historico
                && ler_texto(escopo, caminho).is_some_and(|t| tem_chave_de_servidor(&t))
            {
                acc.push(critica(
                    "arquivos-proibidos.google-services-chave-servidor",
                    grupo,
                    caminho,
                    Evidencia::texto(p),
                ));
            }

            if grupo == Grupo::NaoRastreado {
                continue; // o resto é só de rastreados e histórico
            }

            if !em_gradle_wrapper(caminho)
                && let Some(p) = ARTEFATO.casa(caminho)
            {
                acc.push(critica(
                    "arquivos-proibidos.artefato-de-build",
                    grupo,
                    caminho,
                    Evidencia::texto(p),
                ));
            }
            match classificar_agente(caminho) {
                Some(Agente::Arquivo(p)) => acc.push(critica(
                    "arquivos-proibidos.rastro-de-agente",
                    grupo,
                    caminho,
                    Evidencia::texto(p),
                )),
                Some(Agente::Pasta(raiz)) => {
                    let g = if grupo == Grupo::Rastreado { 0 } else { 1 };
                    *pastas.entry((g, raiz)).or_default() += 1;
                }
                None => {}
            }

            if grupo != Grupo::Rastreado {
                continue; // o resto é só de rastreados
            }

            if grande(escopo, caminho) {
                acc.push(critica(
                    "arquivos-proibidos.binario-grande",
                    grupo,
                    caminho,
                    Evidencia::texto("acima de 5 MiB"),
                ));
            }
            if let Some(p) = CLOUD.casa(caminho) {
                if !tem_irmao_example(escopo, caminho) {
                    acc.push(critica(
                        "arquivos-proibidos.config-cliente-cloud",
                        grupo,
                        caminho,
                        Evidencia::texto(p),
                    ));
                }
            } else if !tem_irmao_example(escopo, caminho)
                && let Some(texto) = ler_texto(escopo, caminho)
                && let Some(h) = heuristica_cliente_cloud(&texto)
            {
                acc.push(critica(
                    "arquivos-proibidos.config-cliente-cloud",
                    grupo,
                    caminho,
                    Evidencia::texto(h),
                ));
            }
        }

        let reportadas: HashSet<String> = pastas
            .keys()
            .filter(|(g, _)| *g == 0)
            .map(|(_, r)| r.clone())
            .collect();
        for ((g, raiz), n) in pastas {
            if g == 1 && reportadas.contains(&raiz) {
                continue;
            }
            let grupo = if g == 0 {
                Grupo::Rastreado
            } else {
                Grupo::Historico
            };
            let ev = if n == 1 {
                "1 arquivo".to_string()
            } else {
                format!("{n} arquivos")
            };
            acc.push(critica(
                "arquivos-proibidos.rastro-de-agente",
                grupo,
                &raiz,
                Evidencia::texto(ev),
            ));
        }

        saida.criticas = acc.criticas;
        Ok(saida)
    }
}
