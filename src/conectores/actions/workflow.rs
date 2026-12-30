//! Regras próprias do `actions` sobre o YAML dos workflows (`.github/workflows/*.yml|yaml`) e das actions
//! compostas (`action.yml|yaml`). Rodam sempre, sem ferramenta externa.
//!
//! O YAML é lido com `serde_yaml_ng`; a linha de cada valor é a da k-ésima ocorrência da chave no texto
//! (`linhas_das_chaves`), contada na mesma ordem em que o mapa é percorrido. Conteúdo de bloco literal
//! (`run: |`) não conta como chave. Se as contagens de uma chave no mapa e no texto diferem (alias, estilo
//! fluxo), os valores dessa chave ficam sem linha.
//!
//! Regras:
//! - `unpinned-action`: `uses:` que não é `./…`, `docker://…@sha256:<64 hex>` nem
//!   `<dono>/<repo>[/caminho]@<40 hex>`;
//! - `checkout-persists-credentials`: passo `actions/checkout@…` cujo `with.persist-credentials` não é
//!   `false` (booleano ou texto);
//! - `self-hosted-runner`: `runs-on` com `self-hosted` (texto, lista ou `labels`). `group:` e rótulo fora
//!   de `ubuntu-*`, `windows-*` e `macos-*` vão para `conferir_a_mao`;
//! - `missing-top-level-permissions`: workflow sem `permissions` no topo (linha 1);
//! - `broad-permissions`: `permissions: write-all` em qualquer nível.
//!
//! Expressão `${{ }}` em `runs-on` ou `uses` não é julgada: vai para `conferir_a_mao`. YAML ilegível (ou
//! que não é um mapa) vai para `conferir_a_mao` e marca a análise como `ilegivel`.

use crate::i18n::{Msg, msg};
use crate::modelo::{ConferirAMao, Critica, Evidencia, Grupo, Local, Texto};
use serde_yaml_ng::{Mapping, Value};
use std::collections::{BTreeSet, HashMap};

pub const SELF_HOSTED: &str = "actions.self-hosted-runner";
pub const SCRIPT_INJECTION: &str = "actions.script-injection";
pub const PULL_REQUEST_TARGET: &str = "actions.unsafe-pull-request-target";
pub const WORKFLOW_RUN: &str = "actions.unsafe-workflow-run";
pub const BROAD_PERMISSIONS: &str = "actions.broad-permissions";
pub const UNPINNED: &str = "actions.unpinned-action";
pub const CHECKOUT: &str = "actions.checkout-persists-credentials";
pub const MISSING_PERMISSIONS: &str = "actions.missing-top-level-permissions";

const VALIDADOR: &str = "actions";
/// Tamanho máximo da evidência e dos valores levados ao relatório, em caracteres.
const MAX_TEXTO: usize = 120;

/// O tipo de arquivo que o `actions` lê.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tipo {
    /// `.github/workflows/<nome>.yml|yaml`, filho direto da pasta (o GitHub só lê esses).
    Workflow,
    /// `action.yml` ou `action.yaml` em qualquer pasta (action composta, Docker ou JavaScript).
    Acao,
}

/// O tipo de `rel` (relativo, com `/`), ou `None` se o `actions` não o lê.
pub fn tipo(rel: &str) -> Option<Tipo> {
    if let Some(nome) = rel.strip_prefix(".github/workflows/")
        && !nome.contains('/')
    {
        let minusculo = nome.to_ascii_lowercase();
        if minusculo.ends_with(".yml") || minusculo.ends_with(".yaml") {
            return Some(Tipo::Workflow);
        }
    }
    let base = rel.rsplit('/').next().unwrap_or("");
    matches!(base, "action.yml" | "action.yaml").then_some(Tipo::Acao)
}

/// Os eventos que disparam um workflow (`on:`), como escritos.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gatilhos {
    pub eventos: BTreeSet<String>,
}

impl Gatilhos {
    pub fn tem(&self, evento: &str) -> bool {
        self.eventos.contains(evento)
    }
}

/// O resultado das regras próprias num arquivo.
#[derive(Debug, Default)]
pub struct Analise {
    pub criticas: Vec<Critica>,
    pub conferir: Vec<ConferirAMao>,
    pub gatilhos: Gatilhos,
    /// O arquivo não é YAML válido, ou não é um mapa: nenhuma regra própria o conferiu.
    pub ilegivel: bool,
}

/// As regras próprias sobre o arquivo `rel` com o conteúdo `texto`: as críticas (grupo `Rastreado`; quem
/// chama ajusta) e os itens de `conferir_a_mao`.
pub fn regras_proprias(rel: &str, texto: &str) -> (Vec<Critica>, Vec<ConferirAMao>) {
    let a = analisar(rel, texto);
    (a.criticas, a.conferir)
}

/// Como `regras_proprias`, com os gatilhos do workflow e a marca de arquivo ilegível.
pub fn analisar(rel: &str, texto: &str) -> Analise {
    let mut a = Analise::default();
    let Some(tipo) = tipo(rel) else {
        return a;
    };
    let raiz: Option<Value> = crate::yaml::ler(texto).ok();
    let Some(Value::Mapping(raiz)) = raiz else {
        a.ilegivel = true;
        a.conferir.push(ConferirAMao {
            validador: VALIDADOR.to_string(),
            o_que: Texto::literal(rel),
            motivo: msg::actions_invalid_yaml(),
            arquivo: Some(rel.to_string()),
            linha: None,
        });
        return a;
    };
    let linhas = linhas_dos_valores(&raiz, texto);
    let mut r = Regras {
        rel,
        linhas: &linhas,
        a: &mut a,
    };
    match tipo {
        Tipo::Workflow => r.workflow(&raiz),
        Tipo::Acao => r.acao(&raiz),
    }
    a
}

struct Regras<'a> {
    rel: &'a str,
    linhas: &'a HashMap<*const Value, u32>,
    a: &'a mut Analise,
}

impl Regras<'_> {
    fn linha(&self, v: &Value) -> Option<u32> {
        self.linhas.get(&(v as *const Value)).copied()
    }

    fn critica(&mut self, regra: &str, linha: Option<u32>, evidencia: Evidencia) {
        self.a.criticas.push(Critica {
            regra: regra.to_string(),
            nivel_origem: None,
            local: Local {
                grupo: Grupo::Rastreado,
                arquivo: Some(self.rel.to_string()),
                linha,
                commit: None,
            },
            evidencia,
            ferramenta: "repo-guard".to_string(),
            ajuste: Default::default(),
        });
    }

    fn conferir(&mut self, o_que: Msg, motivo: Msg, linha: Option<u32>) {
        self.a.conferir.push(ConferirAMao {
            validador: VALIDADOR.to_string(),
            o_que: Texto::Msg(o_que),
            motivo,
            arquivo: Some(self.rel.to_string()),
            linha,
        });
    }

    fn workflow(&mut self, raiz: &Mapping) {
        let on = raiz.get("on").or_else(|| raiz.get(Value::Bool(true)));
        if let Some(on) = on {
            self.a.gatilhos = eventos(on);
        }
        match raiz.get("permissions") {
            Some(p) => self.permissoes(p),
            None => self.critica(
                MISSING_PERMISSIONS,
                Some(1),
                Evidencia::msg(msg::actions_no_top_level_permissions()),
            ),
        }
        let Some(Value::Mapping(jobs)) = raiz.get("jobs") else {
            return;
        };
        for (nome, job) in jobs {
            let Value::Mapping(job) = job else {
                continue;
            };
            let nome = texto_da_chave(nome);
            if let Some(p) = job.get("permissions") {
                self.permissoes(p);
            }
            if let Some(r) = job.get("runs-on") {
                self.runs_on(&nome, r);
            }
            // Job que chama um workflow reutilizável.
            if let Some(u) = job.get("uses") {
                self.uses(u);
            }
            self.passos(job.get("steps"));
        }
    }

    fn acao(&mut self, raiz: &Mapping) {
        if let Some(Value::Mapping(runs)) = raiz.get("runs") {
            self.passos(runs.get("steps"));
        }
    }

    fn passos(&mut self, passos: Option<&Value>) {
        let Some(Value::Sequence(passos)) = passos else {
            return;
        };
        for passo in passos {
            let Value::Mapping(passo) = passo else {
                continue;
            };
            let Some(u) = passo.get("uses") else {
                continue;
            };
            self.uses(u);
            if let Value::String(s) = u
                && e_checkout(s)
                && !persiste_falso(passo)
            {
                self.critica(CHECKOUT, self.linha(u), Evidencia::texto(limpar(s.trim())));
            }
        }
    }

    fn uses(&mut self, u: &Value) {
        let Value::String(s) = u else {
            return;
        };
        let s = s.trim();
        if s.contains("${{") {
            self.conferir(
                msg::actions_uses(limpar(s)),
                msg::actions_value_is_expression(),
                self.linha(u),
            );
        } else if !fixado(s) {
            self.critica(UNPINNED, self.linha(u), Evidencia::texto(limpar(s)));
        }
    }

    fn permissoes(&mut self, p: &Value) {
        if let Value::String(s) = p
            && s.trim() == "write-all"
        {
            self.critica(
                BROAD_PERMISSIONS,
                self.linha(p),
                Evidencia::texto("permissions: write-all"),
            );
        }
    }

    fn runs_on(&mut self, job: &str, r: &Value) {
        let linha = self.linha(r);
        let mut grupo = false;
        let mut rotulos: Vec<&Value> = Vec::new();
        match r {
            Value::Mapping(m) => {
                grupo = m.contains_key("group");
                match m.get("labels") {
                    Some(Value::Sequence(s)) => rotulos.extend(s.iter()),
                    Some(v) => rotulos.push(v),
                    None => {}
                }
            }
            Value::Sequence(s) => rotulos.extend(s.iter()),
            v => rotulos.push(v),
        }
        let textos: Vec<String> = rotulos
            .into_iter()
            .filter_map(escalar)
            .map(|s| s.trim().to_string())
            .collect();
        if textos.iter().any(|t| t.eq_ignore_ascii_case("self-hosted")) {
            self.critica(SELF_HOSTED, linha, Evidencia::texto("runs-on: self-hosted"));
            return;
        }
        let valor = |t: &str| msg::actions_runs_on(limpar(job), limpar(t));
        if let Some(t) = textos.iter().find(|t| t.contains("${{")) {
            self.conferir(valor(t), msg::actions_value_is_expression(), linha);
        } else if grupo {
            let g = match r {
                Value::Mapping(m) => m.get("group").and_then(escalar).unwrap_or_default(),
                _ => String::new(),
            };
            self.conferir(
                valor(&format!("group: {}", g.trim())),
                msg::actions_runner_group(),
                linha,
            );
        } else if let Some(t) = textos.iter().find(|t| !hospedado(t)) {
            self.conferir(valor(t), msg::actions_unknown_runner_label(), linha);
        }
    }
}

/// Texto de um escalar (string, número ou booleano), ou `None`.
fn escalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn texto_da_chave(k: &Value) -> String {
    escalar(k).unwrap_or_default()
}

/// Os eventos de `on:`: texto, lista ou mapa.
fn eventos(on: &Value) -> Gatilhos {
    let eventos = match on {
        Value::String(s) => std::iter::once(s.trim().to_string()).collect(),
        Value::Sequence(s) => s
            .iter()
            .filter_map(escalar)
            .map(|e| e.trim().to_string())
            .collect(),
        Value::Mapping(m) => m.keys().filter_map(escalar).collect(),
        _ => BTreeSet::new(),
    };
    Gatilhos { eventos }
}

/// Sem caracteres de controle e com no máximo `MAX_TEXTO` caracteres.
fn limpar(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXTO)
        .collect()
}

fn hex(s: &str, tamanho: usize) -> bool {
    s.len() == tamanho && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `true` se a referência está fixada: `./…` (no próprio repositório), `docker://…@sha256:<64 hex>` ou
/// `<dono>/<repo>[/caminho]@<40 hex>`.
pub fn fixado(uses: &str) -> bool {
    let uses = uses.trim();
    if uses.starts_with("./") {
        return true;
    }
    if let Some(imagem) = uses.strip_prefix("docker://") {
        return imagem
            .rsplit_once("@sha256:")
            .is_some_and(|(nome, h)| !nome.is_empty() && hex(h, 64));
    }
    let Some((caminho, referencia)) = uses.rsplit_once('@') else {
        return false;
    };
    let partes: Vec<&str> = caminho.split('/').collect();
    partes.len() >= 2 && partes.iter().all(|p| !p.is_empty()) && hex(referencia, 40)
}

fn e_checkout(uses: &str) -> bool {
    uses.trim()
        .to_ascii_lowercase()
        .starts_with("actions/checkout@")
}

/// `with.persist-credentials` é `false` (booleano ou texto, sem diferenciar maiúsculas).
fn persiste_falso(passo: &Mapping) -> bool {
    let Some(Value::Mapping(with)) = passo.get("with") else {
        return false;
    };
    match with.get("persist-credentials") {
        Some(Value::Bool(b)) => !b,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("false"),
        _ => false,
    }
}

/// Rótulo de runner hospedado pelo GitHub: `^(ubuntu|windows|macos)-[a-z0-9.\-]+$`.
pub fn hospedado(rotulo: &str) -> bool {
    let Some((so, resto)) = rotulo.split_once('-') else {
        return false;
    };
    matches!(so, "ubuntu" | "windows" | "macos")
        && !resto.is_empty()
        && resto
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

// ---- Linhas ---------------------------------------------------------------------------------------

/// A linha (a partir de 1) da chave de cada valor de mapa de `raiz`, pela k-ésima ocorrência da chave no
/// texto. A chave do mapa vira o valor apontado (`*const Value`), estável enquanto `raiz` não muda.
///
/// Se o número de ocorrências de uma chave no mapa difere do número no texto (alias que o parser expande,
/// mapa em estilo fluxo `{uses: x}` que a leitura das linhas não vê), nenhum valor dessa chave ganha
/// linha: melhor sem linha que com a linha de outro.
fn linhas_dos_valores(raiz: &Mapping, texto: &str) -> HashMap<*const Value, u32> {
    let tabela = linhas_das_chaves(texto);
    let mut ordem: Vec<(&str, *const Value)> = Vec::new();
    visitar_mapa(raiz, &mut ordem);
    let mut total: HashMap<&str, usize> = HashMap::new();
    for (nome, _) in &ordem {
        *total.entry(nome).or_default() += 1;
    }
    let mut contagem: HashMap<&str, usize> = HashMap::new();
    let mut saida = HashMap::new();
    for (nome, v) in ordem {
        let i = contagem.entry(nome).or_default();
        if let Some(ls) = tabela.get(nome)
            && ls.len() == total[nome]
        {
            saida.insert(v, ls[*i]);
        }
        *i += 1;
    }
    saida
}

/// Os valores de mapa com chave de texto, na ordem do documento.
fn visitar_mapa<'a>(m: &'a Mapping, ordem: &mut Vec<(&'a str, *const Value)>) {
    for (k, v) in m {
        if let Value::String(nome) = k {
            ordem.push((nome.as_str(), v as *const Value));
        }
        visitar(v, ordem);
    }
}

fn visitar<'a>(v: &'a Value, ordem: &mut Vec<(&'a str, *const Value)>) {
    match v {
        Value::Mapping(m) => visitar_mapa(m, ordem),
        Value::Sequence(s) => {
            for x in s {
                visitar(x, ordem);
            }
        }
        Value::Tagged(t) => visitar(&t.value, ordem),
        _ => {}
    }
}

/// A coluna da chave numa linha de YAML em estilo bloco (o recuo mais os `- ` de item de lista), e o resto
/// da linha a partir dela.
pub(crate) fn coluna_da_chave(linha: &str) -> (usize, &str) {
    let linha = linha.trim_end_matches('\r');
    let recuo = linha.len() - linha.trim_start_matches(' ').len();
    sem_tracos(linha[recuo..].trim_end(), recuo)
}

/// As linhas (a partir de 1) de cada chave de mapa em estilo bloco, na ordem do texto. Pula comentários e
/// o conteúdo de blocos literais (`|`, `>`), que não tem chave.
pub fn linhas_das_chaves(texto: &str) -> HashMap<String, Vec<u32>> {
    let mut tabela: HashMap<String, Vec<u32>> = HashMap::new();
    // Coluna da chave que abriu um bloco literal: linhas mais recuadas que ela são conteúdo.
    let mut bloco: Option<usize> = None;
    for (i, bruta) in texto.lines().enumerate() {
        let linha = bruta.trim_end_matches('\r');
        let recuo = linha.len() - linha.trim_start_matches(' ').len();
        let conteudo = linha[recuo..].trim_end();
        if let Some(col) = bloco {
            if conteudo.is_empty() || recuo > col {
                continue;
            }
            bloco = None;
        }
        if conteudo.is_empty() || conteudo.starts_with('#') {
            continue;
        }
        let (col, resto) = sem_tracos(conteudo, recuo);
        if abre_bloco(resto) {
            // `- |`: o bloco é o próprio item, mais recuado que o traço.
            bloco = Some(recuo);
            continue;
        }
        let Some((chave, valor)) = chave_e_valor(resto) else {
            continue;
        };
        tabela.entry(chave).or_default().push(i as u32 + 1);
        if abre_bloco(valor) {
            bloco = Some(col);
        }
    }
    tabela
}

/// Tira os `- ` do começo (itens de lista) e devolve a coluna do que sobra e o resto.
fn sem_tracos(conteudo: &str, recuo: usize) -> (usize, &str) {
    let mut col = recuo;
    let mut s = conteudo;
    while let Some(r) = s.strip_prefix('-') {
        if !(r.is_empty() || r.starts_with([' ', '\t'])) {
            break;
        }
        let sem = r.trim_start();
        col += s.len() - sem.len();
        s = sem;
    }
    (col, s)
}

/// `true` se o valor abre um bloco literal ou dobrado (`|`, `>-`, `|+2`…), com comentário opcional.
fn abre_bloco(valor: &str) -> bool {
    let v = match valor.find(" #") {
        Some(i) => &valor[..i],
        None => valor,
    }
    .trim();
    let mut c = v.chars();
    matches!(c.next(), Some('|' | '>')) && c.all(|x| matches!(x, '-' | '+' | '0'..='9'))
}

/// A chave de uma linha `chave: valor` (sem aspas) e o valor, ou `None` se a linha não é de chave.
fn chave_e_valor(s: &str) -> Option<(String, &str)> {
    let primeiro = s.chars().next()?;
    if matches!(primeiro, '"' | '\'') {
        let fim = s[1..].find(primeiro)? + 1;
        let chave = &s[1..fim];
        let depois = &s[fim + 1..];
        let valor = depois.strip_prefix(':')?;
        if !(valor.is_empty() || valor.starts_with([' ', '\t'])) {
            return None;
        }
        return Some((chave.to_string(), valor.trim_start()));
    }
    if matches!(
        primeiro,
        '{' | '[' | '&' | '*' | '!' | '|' | '>' | '%' | '@' | '`' | '?' | '#' | ','
    ) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'#' if i > 0 && matches!(bytes[i - 1], b' ' | b'\t') => return None,
            b':' if i + 1 == bytes.len() || matches!(bytes[i + 1], b' ' | b'\t') => {
                let chave = s[..i].trim_end();
                if chave.is_empty() {
                    return None;
                }
                return Some((chave.to_string(), s[i + 1..].trim_start()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}
