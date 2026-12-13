//! Conector `android-pipeline` (§4.4, "Android (stack)"): workflows do GitHub Actions
//! (`.github/workflows/*.yml|yaml`) que publicam um build de debug. Só lê o YAML; nada roda.
//!
//! - **Publica Release:** passo com `softprops/action-gh-release`, `actions/create-release`,
//!   `actions/upload-release-asset`, `ncipollo/release-action` ou `r0adkll/upload-google-play`, ou `run`
//!   com `gh release create|upload`.
//! - **Debug:** tarefa `(assemble|bundle)<Variante>Debug` ou arquivo `*-debug.apk|aab` em qualquer texto do
//!   passo (`run`, `with`).
//! - `release-with-debug`: um job que publica e usa debug; ou que publica, baixa artefato
//!   (`actions/download-artifact`) e depende (`needs`, transitivo) de um job que usa debug e sobe artefato
//!   (`actions/upload-artifact`). Um job de teste com `assembleDebug` antes do release, sem artefato, não conta.
//! - `debug-fallback`: num workflow que publica, um passo com tarefa debug sob `if:` que testa segredo vazio
//!   (`secrets.X == ''`, `!secrets.X`, também `env.`), um `|| gradlew …Debug`, ou um `run` que testa variável
//!   vazia no shell (`-z`/`-n`) e escolhe entre debug e release/assinatura.
//!
//! Sem workflow o validador fica `pulado`; YAML ilegível vira `not_verified` parcial daquele arquivo. A
//! evidência traz o job e a tarefa, nunca o nome do segredo.

use crate::conectores::actions::workflow::{self, Tipo, linhas_das_chaves};
use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto};
use crate::stack::Stack;
use crate::validador::{Contexto, SaidaValidador, Validador};
use regex::Regex;
use serde_yaml_ng::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

const ID: &str = "android-pipeline";
const RELEASE: &str = "android-pipeline.release-with-debug";
const FALLBACK: &str = "android-pipeline.debug-fallback";

const ACOES_DE_RELEASE: &[&str] = &[
    "softprops/action-gh-release",
    "actions/create-release",
    "actions/upload-release-asset",
    "ncipollo/release-action",
    "r0adkll/upload-google-play",
];

pub struct AndroidPipeline;

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("regex fixa do android-pipeline")
}

static TAREFA_DEBUG: LazyLock<Regex> =
    LazyLock::new(|| rx(r"\b(?:assemble|bundle)[A-Za-z0-9]*Debug\b"));
static APK_DEBUG: LazyLock<Regex> = LazyLock::new(|| rx(r"[A-Za-z0-9_.*-]*-debug\.(?:apk|aab)\b"));
static GH_RELEASE: LazyLock<Regex> = LazyLock::new(|| rx(r"\bgh\s+release\s+(?:create|upload)\b"));
static SEGREDO_VAZIO: LazyLock<Regex> = LazyLock::new(|| {
    rx(r#"(?:secrets|env)\.[A-Za-z_][A-Za-z0-9_]*\s*==\s*(?:''|"")|!\s*(?:secrets|env)\.[A-Za-z_]"#)
});
static OU_DEBUG: LazyLock<Regex> = LazyLock::new(|| {
    rx(r"\|\|\s*(?:\./)?gradlew(?:\.bat)?\b[^\n]*\b(?:assemble|bundle)[A-Za-z0-9]*Debug\b")
});
static TESTE_SHELL: LazyLock<Regex> = LazyLock::new(|| rx(r"(?:\[\[?|\btest)\s+-[zn]\s"));
static RELEASE_OU_ASSINATURA: LazyLock<Regex> =
    LazyLock::new(|| rx(r"(?i)release|keystore|signing|store_?pass|key_?alias|secrets\."));

/// `true` se `rel` é um workflow (`.github/workflows/*.yml|yaml`).
fn eh_workflow(rel: &str) -> bool {
    workflow::tipo(rel) == Some(Tipo::Workflow)
}

fn texto(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Todos os textos escalares de `v`, em profundidade.
fn textos(v: &Value, saida: &mut Vec<String>) {
    match v {
        Value::Mapping(m) => {
            for (_, x) in m {
                textos(x, saida);
            }
        }
        Value::Sequence(s) => {
            for x in s {
                textos(x, saida);
            }
        }
        Value::Tagged(t) => textos(&t.value, saida),
        x => saida.extend(texto(x)),
    }
}

fn campo<'a>(v: &'a Value, chave: &str) -> Option<&'a Value> {
    v.as_mapping().and_then(|m| m.get(chave))
}

/// O que interessa de um passo.
#[derive(Default)]
struct Passo {
    uses: String,
    run: String,
    se: String,
    /// `run`, `with` e o resto: onde procurar tarefa ou arquivo de debug.
    tudo: String,
}

impl Passo {
    fn debug(&self) -> Option<String> {
        TAREFA_DEBUG
            .find(&self.tudo)
            .or_else(|| APK_DEBUG.find(&self.tudo))
            .map(|m| m.as_str().to_string())
    }

    fn usa(&self, acao: &str) -> bool {
        let u = self.uses.to_ascii_lowercase();
        u == acao || u.starts_with(&format!("{acao}@"))
    }

    fn publica(&self) -> bool {
        ACOES_DE_RELEASE.iter().any(|a| self.usa(a)) || GH_RELEASE.is_match(&self.run)
    }
}

struct Job {
    linha: Option<u32>,
    se: String,
    needs: Vec<String>,
    passos: Vec<Passo>,
}

impl Job {
    fn publica(&self) -> bool {
        self.passos.iter().any(Passo::publica)
    }

    fn debug(&self) -> Option<String> {
        self.passos.iter().find_map(Passo::debug)
    }

    fn usa(&self, acao: &str) -> bool {
        self.passos.iter().any(|p| p.usa(acao))
    }
}

fn ler_jobs(raiz: &Value, texto_wf: &str) -> BTreeMap<String, Job> {
    let linhas = linhas_das_chaves(texto_wf);
    let mut jobs = BTreeMap::new();
    let Some(Value::Mapping(m)) = campo(raiz, "jobs") else {
        return jobs;
    };
    for (k, v) in m {
        let Some(id) = texto(k) else { continue };
        let needs = match campo(v, "needs") {
            Some(Value::Sequence(s)) => s.iter().filter_map(texto).collect(),
            Some(x) => texto(x).into_iter().collect(),
            None => Vec::new(),
        };
        let passos = match campo(v, "steps") {
            Some(Value::Sequence(s)) => s
                .iter()
                .map(|p| {
                    let mut tudo = Vec::new();
                    textos(p, &mut tudo);
                    Passo {
                        uses: campo(p, "uses").and_then(texto).unwrap_or_default(),
                        run: campo(p, "run").and_then(texto).unwrap_or_default(),
                        se: campo(p, "if").and_then(texto).unwrap_or_default(),
                        tudo: tudo.join("\n"),
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        let linha = linhas.get(&id).filter(|ls| ls.len() == 1).map(|ls| ls[0]);
        jobs.insert(
            id,
            Job {
                linha,
                se: campo(v, "if").and_then(texto).unwrap_or_default(),
                needs,
                passos,
            },
        );
    }
    jobs
}

/// Os jobs de que `id` depende, transitivamente.
fn dependencias(jobs: &BTreeMap<String, Job>, id: &str) -> BTreeSet<String> {
    let mut vistos = BTreeSet::new();
    let mut pilha: Vec<String> = jobs.get(id).map(|j| j.needs.clone()).unwrap_or_default();
    while let Some(n) = pilha.pop() {
        if vistos.insert(n.clone())
            && let Some(j) = jobs.get(&n)
        {
            pilha.extend(j.needs.iter().cloned());
        }
    }
    vistos
}

/// A tarefa debug de um passo que cai em debug quando falta o segredo, ou `None`.
fn fallback(job: &Job, p: &Passo) -> Option<String> {
    let tarefa = TAREFA_DEBUG.find(&p.tudo).map(|m| m.as_str().to_string())?;
    if SEGREDO_VAZIO.is_match(&p.se) || SEGREDO_VAZIO.is_match(&job.se) {
        return Some(tarefa);
    }
    if let Some(m) = OU_DEBUG.find(&p.run) {
        return TAREFA_DEBUG
            .find(m.as_str())
            .map(|t| t.as_str().to_string());
    }
    if TESTE_SHELL.is_match(&p.run)
        && TAREFA_DEBUG.is_match(&p.run)
        && RELEASE_OU_ASSINATURA.is_match(&TAREFA_DEBUG.replace_all(&p.run, ""))
    {
        return Some(tarefa);
    }
    None
}

fn critica(rel: &str, grupo: Grupo, regra: &str, linha: Option<u32>, m: Msg) -> Critica {
    Critica {
        regra: regra.to_string(),
        nivel_origem: None,
        local: Local {
            grupo,
            arquivo: Some(rel.to_string()),
            linha,
            commit: None,
        },
        evidencia: Evidencia::msg(m),
        ferramenta: "repo-guard".to_string(),
    }
}

/// As críticas de um workflow já lido.
fn avaliar(rel: &str, grupo: Grupo, raiz: &Value, texto_wf: &str) -> Vec<Critica> {
    let jobs = ler_jobs(raiz, texto_wf);
    let mut v = Vec::new();
    let publica = jobs.values().any(Job::publica);
    for (id, job) in &jobs {
        if job.publica() {
            if let Some(t) = job.debug() {
                v.push(critica(
                    rel,
                    grupo,
                    RELEASE,
                    job.linha,
                    msg::android_pipeline_release_with_debug(id, &t),
                ));
            } else if job.usa("actions/download-artifact") {
                let origem = dependencias(&jobs, id).into_iter().find_map(|d| {
                    let j = jobs.get(&d)?;
                    if !j.usa("actions/upload-artifact") {
                        return None;
                    }
                    j.debug().map(|t| (d, t))
                });
                if let Some((d, t)) = origem {
                    v.push(critica(
                        rel,
                        grupo,
                        RELEASE,
                        job.linha,
                        msg::android_pipeline_release_from_job(id, &d, &t),
                    ));
                }
            }
        }
        if publica && let Some(t) = job.passos.iter().find_map(|p| fallback(job, p)) {
            v.push(critica(
                rel,
                grupo,
                FALLBACK,
                job.linha,
                msg::android_pipeline_debug_fallback(id, &t),
            ));
        }
    }
    v
}

impl Validador for AndroidPipeline {
    fn id(&self) -> &'static str {
        ID
    }

    /// Só com a stack Android (o núcleo deixa a stack a cargo do `aplica` de um conector implementado).
    /// Sem workflow não há pipeline a avaliar: `pulado`, não `not_verified`.
    fn aplica(&self, ctx: &Contexto) -> bool {
        let e = &ctx.escopo;
        ctx.stacks.contains(&Stack::Android)
            && e.rastreados
                .iter()
                .chain(&e.nao_rastreados)
                .any(|c| eh_workflow(c))
    }

    fn motivo_nao_aplica(&self) -> Msg {
        msg::android_pipeline_no_workflows()
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let e = &ctx.escopo;
        let mut saida = SaidaValidador::default();
        let mut varridos = 0u64;
        let mut fora = Vec::new();
        let rastreados = e.rastreados.iter().map(|c| (c, Grupo::Rastreado));
        let outros = e.nao_rastreados.iter().map(|c| (c, Grupo::NaoRastreado));
        for (rel, grupo) in rastreados.chain(outros).filter(|(c, _)| eh_workflow(c)) {
            let Some(b) = e.ler(rel) else {
                fora.push(ItemFora {
                    o_que: Texto::literal(rel.as_str()),
                    motivo: msg::coverage_unreadable(),
                });
                continue;
            };
            varridos += 1;
            let t = String::from_utf8_lossy(&b);
            match serde_yaml_ng::from_str::<Value>(&t) {
                Ok(raiz @ Value::Mapping(_)) => {
                    saida.criticas.extend(avaliar(rel, grupo, &raiz, &t));
                }
                _ => saida.nao_verificados.push(NaoVerificado {
                    validador: ID.to_string(),
                    o_que: Texto::literal(rel.as_str()),
                    motivo: msg::android_pipeline_invalid_yaml(),
                    como_resolver: msg::android_pipeline_fix_invalid_yaml(),
                }),
            }
        }
        saida.cobertura = Cobertura {
            itens_varridos: varridos,
            fora,
        };
        Ok(saida)
    }
}
