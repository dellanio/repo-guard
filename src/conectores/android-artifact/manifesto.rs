//! O manifesto lido de um APK (AXML) ou de um AAB (protobuf), numa forma comum: a lista plana de
//! elementos com profundidade e atributos tipados, e o resumo que as regras usam.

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
    Texto(String),
    /// Referência a recurso (`@bool/x`): o valor real está no `resources.arsc`, que não é lido.
    Ref(u32),
    Outro,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atributo {
    /// Nome sem prefixo (`debuggable`); pode vir vazio em APK encolhido.
    pub nome: String,
    /// Id de recurso do atributo (`0x0101000f`), quando conhecido.
    pub id_recurso: Option<u32>,
    pub valor: Valor,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Elemento {
    pub nome: String,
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
    pub tipo: String,
    pub nome: Option<String>,
    pub permissao: Option<String>,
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

/// O nome canônico de um atributo: pelo id de recurso, se for um dos conhecidos; senão pelo nome.
pub fn nome_canonico(a: &Atributo) -> &str {
    if let Some(id) = a.id_recurso
        && let Some((n, _)) = ATRIBUTOS.iter().find(|(_, i)| *i == id)
    {
        return n;
    }
    &a.nome
}

fn atributo<'a>(e: &'a Elemento, nome: &str) -> Option<&'a Valor> {
    e.atributos
        .iter()
        .find(|a| nome_canonico(a) == nome)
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
        Some(Valor::Texto(s)) => Campo::Valor(s.clone()),
        Some(Valor::Int(i)) => Campo::Valor(i.to_string()),
        Some(Valor::Ref(r)) => Campo::Referencia(*r),
        Some(_) => Campo::Referencia(0),
    }
}

fn texto(v: Option<&Valor>) -> Option<String> {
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

/// Resume a lista de elementos. Só o primeiro `<manifest>` (profundidade 0), o `<uses-sdk>` e o
/// `<application>` filhos dele contam.
pub fn manifesto_de(elementos: &[Elemento]) -> Manifesto {
    let raiz = elementos
        .iter()
        .find(|e| e.profundidade == 0 && e.nome == "manifest");
    let filho = |nome: &str| {
        elementos
            .iter()
            .find(|e| e.profundidade == 1 && e.nome == nome)
    };
    let sdk = filho("uses-sdk");
    let app = filho("application");
    let exportados = elementos
        .iter()
        .filter(|e| e.profundidade == 2 && COMPONENTES.contains(&e.nome.as_str()))
        .filter(|e| campo_bool(atributo(e, "exported")) == Campo::Valor(true))
        .map(|e| Componente {
            tipo: e.nome.clone(),
            nome: texto(atributo(e, "name")),
            permissao: texto(atributo(e, "permission")),
        })
        .collect();
    Manifesto {
        pacote: raiz.and_then(|r| texto(atributo(r, "package"))),
        version_code: campo_int(raiz.and_then(|r| atributo(r, "versionCode"))),
        version_name: campo_texto(raiz.and_then(|r| atributo(r, "versionName"))),
        min_sdk: campo_int(sdk.and_then(|s| atributo(s, "minSdkVersion"))),
        target_sdk: campo_int(sdk.and_then(|s| atributo(s, "targetSdkVersion"))),
        debuggable: campo_bool(app.and_then(|a| atributo(a, "debuggable"))),
        allow_backup: campo_bool(app.and_then(|a| atributo(a, "allowBackup"))),
        exportados,
    }
}
