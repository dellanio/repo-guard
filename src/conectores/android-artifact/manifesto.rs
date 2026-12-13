//! O manifesto lido de um APK (AXML) ou de um AAB (protobuf), numa forma comum: a lista plana de
//! elementos com profundidade e atributos tipados, e o resumo que as regras usam.
//!
//! Os textos são `Arc<str>` compartilhados com o string pool: nenhum atributo copia a string.

use std::sync::Arc;

/// Limite de elementos de um manifesto (trabalho máximo do leitor).
pub const MAX_ELEMENTOS: usize = 200_000;
/// Limite de profundidade dos elementos.
pub const MAX_PROFUNDIDADE: u32 = 64;
/// Limite de atributos de um elemento.
pub const MAX_ATRIBUTOS: usize = 4096;

/// Valor de um atributo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Valor {
    Bool(bool),
    Int(i64),
    Texto(Arc<str>),
    /// Referência a recurso (`@bool/x`): o valor real está no `resources.arsc`, que não é lido.
    Ref(u32),
    Outro,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atributo {
    /// Nome sem prefixo (`debuggable`); pode vir vazio em APK encolhido.
    pub nome: Arc<str>,
    /// Id de recurso do atributo (`0x0101000f`), quando conhecido.
    pub id_recurso: Option<u32>,
    pub valor: Valor,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Elemento {
    pub nome: Arc<str>,
    /// 0 para o `<manifest>`.
    pub profundidade: u32,
    pub atributos: Vec<Atributo>,
}

/// Um campo do manifesto: ausente, lido, ou apontando para um recurso que não é resolvido.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Campo<T> {
    Ausente,
    Valor(T),
    Referencia(u32),
}

impl<T> Campo<T> {
    pub fn valor(&self) -> Option<&T> {
        match self {
            Campo::Valor(v) => Some(v),
            _ => None,
        }
    }
}

/// Componente declarado com `android:exported="true"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Componente {
    /// `activity`, `activity-alias`, `service`, `receiver` ou `provider`.
    pub tipo: Arc<str>,
    pub nome: Option<Arc<str>>,
    pub permissao: Option<Arc<str>>,
}

/// O que as regras usam do manifesto.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifesto {
    pub pacote: Option<String>,
    pub version_code: Campo<i64>,
    pub version_name: Campo<String>,
    pub min_sdk: Campo<i64>,
    pub target_sdk: Campo<i64>,
    pub debuggable: Campo<bool>,
    pub allow_backup: Campo<bool>,
    pub exportados: Vec<Componente>,
}

/// `(nome, id de recurso)` dos atributos `android:` lidos.
const ATRIBUTOS: &[(&str, u32)] = &[
    ("name", 0x0101_0003),
    ("permission", 0x0101_0006),
    ("debuggable", 0x0101_000f),
    ("exported", 0x0101_0010),
    ("minSdkVersion", 0x0101_020c),
    ("versionCode", 0x0101_021b),
    ("versionName", 0x0101_021c),
    ("targetSdkVersion", 0x0101_0270),
    ("allowBackup", 0x0101_0280),
];

/// Dois atributos com o mesmo id de recurso e valores diferentes: ambíguo, lido como referência não
/// resolvida (falha fechada).
static AMBIGUO: Valor = Valor::Outro;

/// O valor de um atributo `android:` do elemento. Como o Android, procura primeiro pelo id de recurso;
/// só quando nenhum atributo do elemento tem esse id vale o nome (APK sem resource map, ou atributo sem
/// id como `package`). Um atributo com o mesmo nome e sem o id nunca encobre o verdadeiro.
fn atributo<'a>(e: &'a Elemento, nome: &str) -> Option<&'a Valor> {
    if let Some((_, id)) = ATRIBUTOS.iter().find(|(n, _)| *n == nome) {
        let mut com_id = e.atributos.iter().filter(|a| a.id_recurso == Some(*id));
        if let Some(primeiro) = com_id.next() {
            if com_id.any(|a| a.valor != primeiro.valor) {
                return Some(&AMBIGUO);
            }
            return Some(&primeiro.valor);
        }
    }
    e.atributos
        .iter()
        .find(|a| &*a.nome == nome)
        .map(|a| &a.valor)
}

fn campo_bool(v: Option<&Valor>) -> Campo<bool> {
    match v {
        None => Campo::Ausente,
        Some(Valor::Bool(b)) => Campo::Valor(*b),
        Some(Valor::Int(i)) => Campo::Valor(*i != 0),
        Some(Valor::Texto(s)) if s.eq_ignore_ascii_case("true") => Campo::Valor(true),
        Some(Valor::Texto(s)) if s.eq_ignore_ascii_case("false") => Campo::Valor(false),
        Some(Valor::Ref(r)) => Campo::Referencia(*r),
        // Forma inesperada: tratada como referência não resolvida (falha fechada).
        Some(_) => Campo::Referencia(0),
    }
}

fn campo_int(v: Option<&Valor>) -> Campo<i64> {
    match v {
        None => Campo::Ausente,
        Some(Valor::Int(i)) => Campo::Valor(*i),
        Some(Valor::Texto(s)) => s.trim().parse().map_or(Campo::Referencia(0), Campo::Valor),
        Some(Valor::Ref(r)) => Campo::Referencia(*r),
        Some(_) => Campo::Referencia(0),
    }
}

fn campo_texto(v: Option<&Valor>) -> Campo<String> {
    match v {
        None => Campo::Ausente,
        Some(Valor::Texto(s)) => Campo::Valor(s.to_string()),
        Some(Valor::Int(i)) => Campo::Valor(i.to_string()),
        Some(Valor::Ref(r)) => Campo::Referencia(*r),
        Some(_) => Campo::Referencia(0),
    }
}

fn texto(v: Option<&Valor>) -> Option<Arc<str>> {
    match v {
        Some(Valor::Texto(s)) => Some(s.clone()),
        _ => None,
    }
}

const COMPONENTES: &[&str] = &[
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
];

/// Resume a lista de elementos. Só o primeiro `<manifest>` (profundidade 0) e os seus descendentes
/// contam: o `<uses-sdk>` e o `<application>` filhos dele e os componentes do `<application>`.
pub fn manifesto_de(elementos: &[Elemento]) -> Manifesto {
    let inicio = elementos
        .iter()
        .position(|e| e.profundidade == 0 && &*e.nome == "manifest");
    // Os descendentes vêm logo depois, até o próximo elemento de profundidade 0.
    let arvore: &[Elemento] = match inicio {
        Some(i) => {
            let fim = elementos[i + 1..]
                .iter()
                .position(|e| e.profundidade == 0)
                .map_or(elementos.len(), |n| i + 1 + n);
            &elementos[i..fim]
        }
        None => &[],
    };
    let raiz = arvore.first();
    let filho = |nome: &str| {
        arvore
            .iter()
            .find(|e| e.profundidade == 1 && &*e.nome == nome)
    };
    let sdk = filho("uses-sdk");
    let app = filho("application");
    let exportados = arvore
        .iter()
        .filter(|e| e.profundidade == 2 && COMPONENTES.contains(&&*e.nome))
        .filter(|e| campo_bool(atributo(e, "exported")) == Campo::Valor(true))
        .map(|e| Componente {
            tipo: e.nome.clone(),
            nome: texto(atributo(e, "name")),
            permissao: texto(atributo(e, "permission")),
        })
        .collect();
    Manifesto {
        pacote: raiz
            .and_then(|r| texto(atributo(r, "package")))
            .map(|s| s.to_string()),
        version_code: campo_int(raiz.and_then(|r| atributo(r, "versionCode"))),
        version_name: campo_texto(raiz.and_then(|r| atributo(r, "versionName"))),
        min_sdk: campo_int(sdk.and_then(|s| atributo(s, "minSdkVersion"))),
        target_sdk: campo_int(sdk.and_then(|s| atributo(s, "targetSdkVersion"))),
        debuggable: campo_bool(app.and_then(|a| atributo(a, "debuggable"))),
        allow_backup: campo_bool(app.and_then(|a| atributo(a, "allowBackup"))),
        exportados,
    }
}
