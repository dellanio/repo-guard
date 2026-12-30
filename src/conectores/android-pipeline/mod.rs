//! Conector `android-pipeline` (§4.4, "Android (stack)"): workflows do GitHub Actions
//! (`.github/workflows/*.yml|yaml`) que publicam um build de debug. Só lê o YAML; nada roda.
//!
//! - **Publica Release:** passo com uma das `ACOES_DE_RELEASE`, ou `run` com `gh release create|upload` ou
//!   `firebase appdistribution:distribute`.
//! - **Debug:** tarefa `(assemble|bundle)<Variante>Debug` ou arquivo `*-debug.apk|aab` em qualquer texto do
//!   passo (`run`, `with`).
//! - `release-with-debug`: um job que publica e usa debug; ou que publica, baixa artefato
//!   (`actions/download-artifact`) e depende (`needs`, transitivo) de um job que usa debug e sobe artefato
//!   (`actions/upload-artifact`). Um job de teste com `assembleDebug` antes do release, sem artefato, não conta.
//!   Quando o job gera debug, mas todos os passos que publicam nomeiam arquivos literais que não são de debug,
//!   o caso vai para `conferir_a_mao` em vez de crítica.
//! - `debug-fallback`: uma tarefa debug sob uma condição que testa um segredo ou variável de assinatura
//!   (nome com `KEYSTORE`, `SIGN`, `STORE_PASS`, `KEY_PASS` ou `KEY_ALIAS`) vazio ou ausente: `if:` com
//!   `secrets.X == ''` ou `!env.X`, ou um teste `-z`/`-n` do shell no `run`. Só no job que publica ou num job
//!   de que ele depende (`needs`, transitivo). `!env.ACT` e afins não contam. Nos mesmos jobs, uma linha
//!   `<build ou assinatura de release> || <tarefa Gradle *Debug>` também é fallback, sem condição de segredo
//!   (release: `assemble*Release`, `bundle*Release`, `apksigner`, `jarsigner`).
//!
//! Num workflow que publica, um job que chama workflow reutilizável (`uses:` no job) ou roda tarefa Gradle
//! montada por expressão (`assemble${{ matrix.variant }}`) vira `not_verified` parcial que nomeia o job.
//!
//! Sem workflow o validador fica `pulado`; YAML ilegível vira `not_verified` parcial daquele arquivo. A
//! evidência traz o job e a tarefa, nunca o nome do segredo.

use crate::conectores::actions::workflow::{self, Tipo, linhas_das_chaves};
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto,
};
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
    "svenstaro/upload-release-action",
    "marvinpinto/action-automatic-releases",
    "wzieba/firebase-distribution-github-action",
];

/// Entradas (`with:`) em que as ações de publicação nomeiam os arquivos publicados.
const CAMPOS_DE_ARQUIVO: &[&str] = &["files", "file", "releaseFiles", "artifacts", "asset_path"];

/// Partes de nome que fazem de um segredo ou variável um dado de assinatura.
const NOMES_DE_ASSINATURA: &[&str] = &["KEYSTORE", "SIGN", "STORE_PASS", "KEY_PASS", "KEY_ALIAS"];

pub struct AndroidPipeline;

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("regex fixa do android-pipeline")
}

static TAREFA_DEBUG: LazyLock<Regex> =
    LazyLock::new(|| rx(r"\b(?:assemble|bundle)[A-Za-z0-9]*Debug\b"));
static APK_DEBUG: LazyLock<Regex> = LazyLock::new(|| rx(r"[A-Za-z0-9_.*-]*-debug\.(?:apk|aab)\b"));
static GH_RELEASE: LazyLock<Regex> = LazyLock::new(|| {
    rx(r"\bgh\s+release\s+(?:create|upload)\b|\bfirebase\s+appdistribution:distribute\b")
});
/// Segredo ou variável vazio (`== ''`) ou ausente (`!x`) numa condição; o grupo 1 ou 2 é o nome.
static SEGREDO_VAZIO: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r#"(?:secrets|env)\.([A-Za-z_][A-Za-z0-9_]*)\s*==\s*(?:''|"")|!\s*(?:secrets|env)\.([A-Za-z_][A-Za-z0-9_]*)"#,
    )
});
/// Teste `-z`/`-n` do shell sobre uma variável ou expressão; o grupo 1 é o nome.
static TESTE_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    rx(r#"(?:\[\[?|\btest)\s+-[zn]\s+"?\$\{?\{?\s*(?:secrets\.|env\.)?([A-Za-z_][A-Za-z0-9_]*)"#)
});

/// `<build ou assinatura de release> || <tarefa Gradle *Debug>` numa linha do shell.
static OU_DEBUG: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"(?:\b(?:assemble|bundle)[A-Za-z0-9]*Release\b|\b(?:apksigner|jarsigner)\b)[^\n|]*(?:\|[^|\n][^\n|]*)*\|\|[^\n]*\bgradlew(?:\.bat)?\b[^\n]*?\b((?:assemble|bundle)[A-Za-z0-9]*Debug)\b",
    )
});

/// `true` se o nome é de segredo ou variável de assinatura.
fn de_assinatura(nome: &str) -> bool {
    let n = nome.to_ascii_uppercase();
    NOMES_DE_ASSINATURA.iter().any(|p| n.contains(p))
}

/// `true` se a condição testa segredo ou variável de assinatura vazio ou ausente.
fn condicao_de_assinatura(cond: &str) -> bool {
    SEGREDO_VAZIO.captures_iter(cond).any(|c| {
        c.get(1)
            .or_else(|| c.get(2))
            .is_some_and(|g| de_assinatura(g.as_str()))
    })
}

/// `true` se uma linha do `run` chama o Gradle com uma tarefa montada por expressão do workflow
/// (`assemble${{ … }}` ou `${{ matrix.task }}`); `-P…=${{ … }}` e `--opção` não são tarefa.
fn tarefa_por_expressao(run: &str) -> bool {
    run.lines().any(|l| {
        let Some(i) = l.find("gradlew") else {
            return false;
        };
        l[i..]
            .split_ascii_whitespace()
            .skip(1)
            .any(|t| t.contains("${{") && !t.starts_with('-'))
    })
}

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
    /// Os arquivos que o passo publica, como escritos (`with.files` e afins, ou o `run` do `gh release`).
    arquivos: String,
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

    /// `true` se o passo publica só arquivos nomeados por literal que não são de debug.
    fn publica_so_literais_sem_debug(&self) -> bool {
        let a = &self.arquivos;
        !a.trim().is_empty()
            && !a.to_ascii_lowercase().contains("debug")
            && !a.contains('*')
            && !a.contains('$')
    }
}

struct Job {
    linha: Option<u32>,
    se: String,
    needs: Vec<String>,
    passos: Vec<Passo>,
    /// Workflow reutilizável chamado (`uses:` no nível do job).
    uses: String,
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
                    let run = campo(p, "run").and_then(texto).unwrap_or_default();
                    let mut arquivos: Vec<String> = campo(p, "with")
                        .map(|w| {
                            CAMPOS_DE_ARQUIVO
                                .iter()
                                .filter_map(|c| campo(w, c).and_then(texto))
                                .collect()
                        })
                        .unwrap_or_default();
                    if GH_RELEASE.is_match(&run) {
                        arquivos.push(run.clone());
                    }
                    Passo {
                        uses: campo(p, "uses").and_then(texto).unwrap_or_default(),
                        run,
                        se: campo(p, "if").and_then(texto).unwrap_or_default(),
                        tudo: tudo.join("\n"),
                        arquivos: arquivos.join("\n"),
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
                uses: campo(v, "uses").and_then(texto).unwrap_or_default(),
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

/// A tarefa debug de um passo que cai em debug quando falta o segredo de assinatura, ou `None`.
fn fallback(job: &Job, p: &Passo) -> Option<String> {
    let tarefa = TAREFA_DEBUG.find(&p.tudo).map(|m| m.as_str().to_string())?;
    if condicao_de_assinatura(&p.se) || condicao_de_assinatura(&job.se) {
        return Some(tarefa);
    }
    if let Some(c) = OU_DEBUG.captures(&p.run) {
        return Some(c[1].to_string());
    }
    let shell = TESTE_SHELL
        .captures_iter(&p.run)
        .any(|c| de_assinatura(&c[1]));
    if shell && TAREFA_DEBUG.is_match(&p.run) {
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
        ajuste: Default::default(),
    }
}

/// O que sai de um workflow já lido.
#[derive(Default)]
struct Avaliacao {
    criticas: Vec<Critica>,
    nao_verificados: Vec<NaoVerificado>,
    conferir: Vec<ConferirAMao>,
}

fn nv_job(rel: &str, id: &str, motivo: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::Msg(msg::android_pipeline_job_in_file(rel, id)),
        motivo,
        como_resolver: msg::android_pipeline_fix_check_job(),
    }
}

fn avaliar(rel: &str, grupo: Grupo, raiz: &Value, texto_wf: &str) -> Avaliacao {
    let jobs = ler_jobs(raiz, texto_wf);
    let mut r = Avaliacao::default();
    let v = &mut r.criticas;
    let publica = jobs.values().any(Job::publica);
    // Os jobs que publicam e os de que eles dependem: onde um fallback para debug chega à publicação.
    let mut caminho: BTreeSet<String> = BTreeSet::new();
    for (id, job) in &jobs {
        if job.publica() {
            caminho.insert(id.clone());
            caminho.extend(dependencias(&jobs, id));
        }
    }
    for (id, job) in &jobs {
        if publica {
            if !job.uses.is_empty() {
                r.nao_verificados
                    .push(nv_job(rel, id, msg::android_pipeline_reusable_workflow()));
            } else if job.passos.iter().any(|p| tarefa_por_expressao(&p.run)) {
                r.nao_verificados.push(nv_job(
                    rel,
                    id,
                    msg::android_pipeline_task_from_expression(),
                ));
            }
        }
        if job.publica() {
            if let Some(t) = job.debug() {
                let so_release = job
                    .passos
                    .iter()
                    .filter(|p| p.publica())
                    .all(Passo::publica_so_literais_sem_debug);
                if so_release {
                    r.conferir.push(ConferirAMao {
                        validador: ID.to_string(),
                        o_que: Texto::Msg(msg::android_pipeline_debug_built_release_published(
                            id, &t,
                        )),
                        motivo: msg::android_pipeline_check_published_files(),
                        arquivo: Some(rel.to_string()),
                        linha: job.linha,
                    });
                } else {
                    v.push(critica(
                        rel,
                        grupo,
                        RELEASE,
                        job.linha,
                        msg::android_pipeline_release_with_debug(id, &t),
                    ));
                }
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
        if caminho.contains(id)
            && let Some(t) = job.passos.iter().find_map(|p| fallback(job, p))
        {
            v.push(critica(
                rel,
                grupo,
                FALLBACK,
                job.linha,
                msg::android_pipeline_debug_fallback(id, &t),
            ));
        }
    }
    r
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
            match crate::yaml::ler::<Value>(&t) {
                Ok(raiz @ Value::Mapping(_)) => {
                    let a = avaliar(rel, grupo, &raiz, &t);
                    saida.criticas.extend(a.criticas);
                    saida.nao_verificados.extend(a.nao_verificados);
                    saida.conferir_a_mao.extend(a.conferir);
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
