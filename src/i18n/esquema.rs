//! Esquema dos catálogos de mensagens (§6.3 do desenho): chave → texto, ou chave → `{one, other}`.
//!
//! Este arquivo é compilado duas vezes: pelo `build.rs` (via `#[path]`), que valida os catálogos e gera
//! `$OUT_DIR/mensagens_gerado.rs`, e pela biblioteca, para que as verificações sejam testáveis sem quebrar
//! o build de propósito. Por isso ele só usa `std` e `serde_yaml_ng`, nunca `crate::`. Nada aqui depende
//! de onde o catálogo mora: o mesmo formato serve para `src/i18n/<idioma>.yml` e para as `messages:` de um
//! conector. Os erros são para colaboradores, em inglês, e citam arquivo e chave.

use std::collections::{BTreeMap, BTreeSet};

/// Idiomas conhecidos, na ordem de `Idioma::TODOS`: `(código, tem a forma `one`)`. O `zh-CN` não tem
/// plural: usa sempre `other`.
pub const IDIOMAS: &[(&str, bool)] = &[
    ("en", true),
    ("pt-BR", true),
    ("es", true),
    ("fr", true),
    ("zh-CN", false),
];

/// O idioma de referência: toda chave existe nele, e é o texto usado quando falta tradução.
pub const INGLES: &str = "en";

/// Nomes que não podem virar parâmetro da função gerada (palavras reservadas do Rust).
const PALAVRAS_RESERVADAS: &[&str] = &[
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "crate",
    "do", "dyn", "else", "enum", "extern", "false", "final", "fn", "for", "gen", "if", "impl",
    "in", "let", "loop", "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref",
    "return", "self", "static", "struct", "super", "trait", "true", "try", "type", "typeof",
    "unsafe", "unsized", "use", "virtual", "where", "while", "yield",
];

/// O texto de uma mensagem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Texto {
    Simples(String),
    /// `one` é obrigatório no inglês; numa tradução, só falta no `zh-CN`.
    Plural {
        one: Option<String>,
        other: String,
    },
}

/// Um catálogo lido e conferido: chave → texto, em ordem de chave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Catalogo {
    pub mensagens: BTreeMap<String, Texto>,
}

/// Um pedaço de um modelo de mensagem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pedaco<'a> {
    Literal(&'a str),
    /// `{nome}` com `nome` em `[a-z_]+`; guarda só o nome.
    Marcador(&'a str),
}

/// Parte um modelo em literais e marcadores. Chaves que não formam um marcador (`{Nao}`, `${{ x }}`,
/// `{}`) ficam no literal.
pub fn pedacos(modelo: &str) -> Vec<Pedaco<'_>> {
    let b = modelo.as_bytes();
    let mut saida = Vec::new();
    let mut inicio = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'{' {
            let mut j = i + 1;
            while j < b.len() && (b[j].is_ascii_lowercase() || b[j] == b'_') {
                j += 1;
            }
            if j > i + 1 && j < b.len() && b[j] == b'}' {
                if inicio < i {
                    saida.push(Pedaco::Literal(&modelo[inicio..i]));
                }
                saida.push(Pedaco::Marcador(&modelo[i + 1..j]));
                i = j + 1;
                inicio = i;
                continue;
            }
        }
        i += 1;
    }
    if inicio < b.len() {
        saida.push(Pedaco::Literal(&modelo[inicio..]));
    }
    saida
}

/// O conjunto de marcadores de um modelo.
pub fn marcadores(modelo: &str) -> BTreeSet<String> {
    pedacos(modelo)
        .into_iter()
        .filter_map(|p| match p {
            Pedaco::Marcador(m) => Some(m.to_string()),
            Pedaco::Literal(_) => None,
        })
        .collect()
}

impl Texto {
    /// Os marcadores que a função gerada recebe: os do texto (no plural, os de `other`), mais `count` se
    /// a mensagem for plural.
    pub fn parametros(&self) -> BTreeSet<String> {
        match self {
            Texto::Simples(s) => marcadores(s),
            Texto::Plural { other, .. } => {
                let mut m = marcadores(other);
                m.insert("count".to_string());
                m
            }
        }
    }
}

/// Lê um catálogo de referência (inglês). Plural precisa de `one` e `other` (verificação 4 do §6.3), e
/// todo marcador precisa servir de nome de parâmetro.
pub fn ler_catalogo(arquivo: &str, texto: &str) -> Result<Catalogo, String> {
    let valor: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(texto).map_err(|e| format!("{arquivo}: {e}"))?;
    ler_catalogo_de_valor(arquivo, &valor)
}

/// Como `ler_catalogo`, sobre um valor YAML já lido: serve à seção `messages:` de um `conector.yml`.
/// `Null` (seção vazia) é um catálogo vazio.
pub fn ler_catalogo_de_valor(
    arquivo: &str,
    valor: &serde_yaml_ng::Value,
) -> Result<Catalogo, String> {
    let c = de_valor(arquivo, valor, true)?;
    let mut erros = Vec::new();
    for (chave, t) in &c.mensagens {
        for nome in t.parametros() {
            if !nome.starts_with(|c: char| c.is_ascii_lowercase()) {
                erros.push(format!(
                    "{arquivo}: key `{chave}`: placeholder `{{{nome}}}` must start with a letter"
                ));
            } else if PALAVRAS_RESERVADAS.contains(&nome.as_str()) {
                erros.push(format!(
                    "{arquivo}: key `{chave}`: placeholder `{{{nome}}}` is a Rust keyword; pick another name"
                ));
            }
        }
        if let Texto::Plural {
            one: Some(one),
            other,
        } = t
            && let Some(e) = comparar_one(&marcadores(other), one)
        {
            erros.push(format!("{arquivo}: key `{chave}`: `one` {e}"));
        }
    }
    if erros.is_empty() {
        Ok(c)
    } else {
        Err(erros.join("\n"))
    }
}

/// Lê uma tradução. Plural pode vir sem `one` aqui; `validar_traducao` decide pelo idioma.
pub fn ler_traducao(arquivo: &str, texto: &str) -> Result<Catalogo, String> {
    let valor: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(texto).map_err(|e| format!("{arquivo}: {e}"))?;
    ler_traducao_de_valor(arquivo, &valor)
}

/// Como `ler_traducao`, sobre um valor YAML já lido (a seção `messages:` de um `texts.<idioma>.yml`).
pub fn ler_traducao_de_valor(
    arquivo: &str,
    valor: &serde_yaml_ng::Value,
) -> Result<Catalogo, String> {
    de_valor(arquivo, valor, false)
}

/// Confere uma tradução contra o inglês (verificações 2 e 3 do §6.3): idioma conhecido, só chaves que
/// existem em inglês, a mesma forma (texto ou plural), as formas de plural do idioma e o mesmo conjunto
/// de marcadores do inglês em cada forma (a forma `one` pode omitir `{count}`).
pub fn validar_traducao(
    arquivo: &str,
    ingles: &Catalogo,
    traducao: &Catalogo,
    idioma: &str,
) -> Vec<String> {
    if let Some(e) = conferir_idioma(arquivo, idioma) {
        return vec![e];
    }
    let tem_one = IDIOMAS
        .iter()
        .find(|(c, _)| *c == idioma)
        .is_some_and(|(_, one)| *one);
    let mut erros = Vec::new();
    for (chave, tr) in &traducao.mensagens {
        let Some(en) = ingles.mensagens.get(chave) else {
            erros.push(format!(
                "{arquivo}: key `{chave}` does not exist in English (renamed or removed?)"
            ));
            continue;
        };
        let local = |e: String| format!("{arquivo}: key `{chave}`: {e}");
        match (en, tr) {
            (Texto::Simples(en), Texto::Simples(tr)) => {
                if let Some(e) = comparar(&marcadores(en), tr) {
                    erros.push(local(e));
                }
            }
            (Texto::Simples(_), Texto::Plural { .. }) => erros.push(local(
                "the English text is not plural; use a single text".to_string(),
            )),
            (Texto::Plural { .. }, Texto::Simples(_)) => erros.push(local(format!(
                "the English text is plural; use {}",
                if tem_one {
                    "`one` and `other`"
                } else {
                    "`other`"
                }
            ))),
            (Texto::Plural { other: en, .. }, Texto::Plural { one, other }) => {
                let esperado = marcadores(en);
                match (tem_one, one) {
                    (true, None) => {
                        erros.push(local(format!("plural needs `one` and `other` in {idioma}")))
                    }
                    (false, Some(_)) => erros.push(local(format!(
                        "{idioma} has no `one` form; keep only `other`"
                    ))),
                    (true, Some(one)) => {
                        if let Some(e) = comparar_one(&esperado, one) {
                            erros.push(local(format!("`one` {e}")));
                        }
                    }
                    (false, None) => {}
                }
                if let Some(e) = comparar(&esperado, other) {
                    erros.push(local(format!("`other` {e}")));
                }
            }
        }
    }
    erros
}

/// `None` se `idioma` é o código de uma tradução (`pt-BR`, `es`, `fr`, `zh-CN`); senão, o erro: o
/// inglês é a referência e outro código é desconhecido.
fn conferir_idioma(arquivo: &str, idioma: &str) -> Option<String> {
    if idioma == INGLES {
        return Some(format!(
            "{arquivo}: English is the reference catalog, not a translation; put English texts there"
        ));
    }
    if IDIOMAS.iter().any(|(c, _)| *c == idioma) {
        return None;
    }
    let aceitos: Vec<&str> = IDIOMAS
        .iter()
        .map(|(c, _)| *c)
        .filter(|c| *c != INGLES)
        .collect();
    Some(format!(
        "{arquivo}: unknown language `{idioma}`; accepted: {}",
        aceitos.join(", ")
    ))
}

/// `None` se `texto` usa exatamente os marcadores `esperado`; senão, a explicação.
fn comparar(esperado: &BTreeSet<String>, texto: &str) -> Option<String> {
    let achado = marcadores(texto);
    (achado != *esperado).then(|| diferenca(esperado, &achado))
}

/// Como `comparar`, mas a forma `one` pode omitir `{count}`.
fn comparar_one(esperado: &BTreeSet<String>, texto: &str) -> Option<String> {
    let achado = marcadores(texto);
    let mut sem_count = esperado.clone();
    sem_count.remove("count");
    (achado != *esperado && achado != sem_count).then(|| diferenca(esperado, &achado))
}

fn diferenca(esperado: &BTreeSet<String>, achado: &BTreeSet<String>) -> String {
    let lista = |s: &BTreeSet<String>| {
        if s.is_empty() {
            "none".to_string()
        } else {
            s.iter()
                .map(|m| format!("{{{m}}}"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    format!(
        "uses placeholders {}, but the English text uses {}",
        lista(achado),
        lista(esperado)
    )
}

/// Uma chave válida: duas ou mais partes separadas por `.`, cada uma com `a-z`, `0-9`, `_` e `-`,
/// começando por letra (`scan.missing_tools`, `forbidden-files.history_only_key`).
fn chave_valida(chave: &str) -> bool {
    let partes: Vec<&str> = chave.split('.').collect();
    partes.len() >= 2
        && partes.iter().all(|p| {
            p.starts_with(|c: char| c.is_ascii_lowercase())
                && p.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        })
}

fn de_valor(
    arquivo: &str,
    valor: &serde_yaml_ng::Value,
    referencia: bool,
) -> Result<Catalogo, String> {
    let mapa = match valor {
        serde_yaml_ng::Value::Null => return Ok(Catalogo::default()),
        serde_yaml_ng::Value::Mapping(m) => m,
        _ => return Err(format!("{arquivo}: expected a mapping of key → text")),
    };
    let mut mensagens = BTreeMap::new();
    let mut erros = Vec::new();
    for (k, v) in mapa {
        let Some(chave) = k.as_str().map(str::to_string) else {
            erros.push(format!("{arquivo}: key {} is not a text", nome_yaml(k)));
            continue;
        };
        if !chave_valida(&chave) {
            erros.push(format!(
                "{arquivo}: key `{chave}`: expected dotted lowercase parts, like `scan.missing_tools`"
            ));
            continue;
        }
        match ler_texto(v, referencia) {
            Ok(t) => {
                mensagens.insert(chave, t);
            }
            Err(e) => erros.push(format!("{arquivo}: key `{chave}`: {e}")),
        }
    }
    if erros.is_empty() {
        Ok(Catalogo { mensagens })
    } else {
        Err(erros.join("\n"))
    }
}

fn ler_texto(v: &serde_yaml_ng::Value, referencia: bool) -> Result<Texto, String> {
    let nao_vazio = |campo: &str, v: &serde_yaml_ng::Value| -> Result<String, String> {
        match v.as_str() {
            Some(s) if !s.trim().is_empty() => Ok(s.to_string()),
            Some(_) => Err(format!("{campo}empty text")),
            None => Err(format!("{campo}expected a text")),
        }
    };
    let serde_yaml_ng::Value::Mapping(m) = v else {
        return nao_vazio("", v)
            .map(Texto::Simples)
            .map_err(|e| format!("{e} or a mapping with `one` and `other`"));
    };
    let mut one = None;
    let mut other = None;
    for (k, v) in m {
        match k.as_str() {
            Some("one") => one = Some(nao_vazio("`one`: ", v)?),
            Some("other") => other = Some(nao_vazio("`other`: ", v)?),
            _ => {
                return Err(format!(
                    "unknown plural form {}; only `one` and `other` are accepted",
                    nome_yaml(k)
                ));
            }
        }
    }
    let Some(other) = other else {
        return Err("plural needs `other`".to_string());
    };
    if referencia && one.is_none() {
        return Err("plural needs `one` and `other` in English".to_string());
    }
    Ok(Texto::Plural { one, other })
}

fn nome_yaml(v: &serde_yaml_ng::Value) -> String {
    match v.as_str() {
        Some(s) => format!("`{s}`"),
        None => format!("{v:?}"),
    }
}

/// Nome da função gerada para uma chave: `.` e `-` viram `_` (`forbidden-files.x` →
/// `forbidden_files_x`).
pub fn nome_de_funcao(chave: &str) -> String {
    chave.replace(['.', '-'], "_")
}

/// As mensagens em inglês de um conector (a seção `messages:` do `conector.yml`).
pub struct MensagensDoConector<'a> {
    pub id: &'a str,
    pub arquivo: &'a str,
    pub catalogo: &'a Catalogo,
}

/// Confere as chaves do inglês de todos os catálogos juntos (`conectores` traz todo conector, mesmo o
/// sem mensagens): a primeira parte de uma chave do núcleo nunca é id de conector; uma chave de conector
/// começa pelo id do próprio conector, nunca pelo de outro; e duas chaves nunca viram a mesma função
/// gerada. Devolve os erros, cada um com arquivo e chave.
pub fn conferir_chaves(
    arquivo_nucleo: &str,
    nucleo: &Catalogo,
    conectores: &[MensagensDoConector],
) -> Vec<String> {
    let mut erros = Vec::new();
    let area = |chave: &str| chave.split('.').next().unwrap_or_default().to_string();
    let e_conector = |id: &str| conectores.iter().any(|c| c.id == id);
    for chave in nucleo.mensagens.keys() {
        let a = area(chave);
        if e_conector(&a) {
            erros.push(format!(
                "{arquivo_nucleo}: key `{chave}`: starts with connector id `{a}`; \
                 connector messages live in the connector folder"
            ));
        }
    }
    for c in conectores {
        for chave in c.catalogo.mensagens.keys() {
            let a = area(chave);
            if a == c.id {
                continue;
            }
            if e_conector(&a) {
                erros.push(format!(
                    "{}: key `{chave}`: belongs to connector `{a}`; a message key must start with \
                     `{}.`",
                    c.arquivo, c.id
                ));
            } else {
                erros.push(format!(
                    "{}: key `{chave}`: a message key must start with the connector id `{}.`",
                    c.arquivo, c.id
                ));
            }
        }
    }
    let mut funcoes: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    let todas = nucleo
        .mensagens
        .keys()
        .map(|k| (arquivo_nucleo, k.as_str()))
        .chain(conectores.iter().flat_map(|c| {
            c.catalogo
                .mensagens
                .keys()
                .map(move |k| (c.arquivo, k.as_str()))
        }));
    for (arquivo, chave) in todas {
        let nome = nome_de_funcao(chave);
        if let Some((outro_arquivo, outra)) = funcoes.insert(nome.clone(), (arquivo, chave)) {
            erros.push(format!(
                "{arquivo}: key `{chave}` and key `{outra}` ({outro_arquivo}) both become function \
                 `msg::{nome}`"
            ));
        }
    }
    erros
}

/// Os campos de uma regra que uma tradução pode trazer; cada um é opcional e cai no inglês quando falta.
/// `how_to_verify` (um comando) e `sources` não se traduzem.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextoDeRegra {
    pub titulo: Option<String>,
    pub por_que: Option<String>,
    pub como_corrigir: Option<String>,
}

/// O conteúdo de um `texts.<idioma>.yml`: textos de regra (por id) e a seção `messages:`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextosDoConector {
    pub regras: BTreeMap<String, TextoDeRegra>,
    pub mensagens: Catalogo,
}

/// O código de idioma no nome de um arquivo `texts.<código>.yml` (o código pode ainda ser inválido).
pub fn codigo_do_arquivo_de_textos(nome: &str) -> Option<&str> {
    nome.strip_prefix("texts.")?.strip_suffix(".yml")
}

/// Lê e confere um `texts.<código>.yml` de um conector. `regras` são os ids das regras do conector
/// (inclusive as de `outside_prefix`); `ingles` é a seção `messages:` do `conector.yml`. Chaves de topo:
/// um id de regra (mapa com `title`, `why`, `how_to_fix`, todos opcionais e não vazios) ou `messages`.
/// Devolve todos os erros de uma vez, cada um com arquivo e chave.
pub fn ler_textos_do_conector(
    arquivo: &str,
    codigo: &str,
    texto: &str,
    regras: &[&str],
    ingles: &Catalogo,
) -> Result<TextosDoConector, Vec<String>> {
    if let Some(e) = conferir_idioma(arquivo, codigo) {
        return Err(vec![e]);
    }
    let valor: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(texto).map_err(|e| vec![format!("{arquivo}: {e}")])?;
    let mapa = match valor {
        serde_yaml_ng::Value::Null => return Ok(TextosDoConector::default()),
        serde_yaml_ng::Value::Mapping(m) => m,
        _ => {
            return Err(vec![format!(
                "{arquivo}: expected a mapping of rule id → texts, plus `messages`"
            )]);
        }
    };
    let mut erros = Vec::new();
    let mut saida = TextosDoConector::default();
    for (k, v) in &mapa {
        let Some(chave) = k.as_str() else {
            erros.push(format!("{arquivo}: key {} is not a text", nome_yaml(k)));
            continue;
        };
        if chave == "messages" {
            match ler_traducao_de_valor(arquivo, v) {
                Ok(c) => {
                    erros.extend(validar_traducao(arquivo, ingles, &c, codigo));
                    saida.mensagens = c;
                }
                Err(e) => erros.push(e),
            }
        } else if !regras.contains(&chave) {
            erros.push(format!(
                "{arquivo}: key `{chave}` is not a rule of this connector (renamed or removed?)"
            ));
        } else {
            match ler_texto_de_regra(arquivo, chave, v) {
                Ok(t) => {
                    saida.regras.insert(chave.to_string(), t);
                }
                Err(e) => erros.extend(e),
            }
        }
    }
    if erros.is_empty() {
        Ok(saida)
    } else {
        Err(erros)
    }
}

fn ler_texto_de_regra(
    arquivo: &str,
    regra: &str,
    v: &serde_yaml_ng::Value,
) -> Result<TextoDeRegra, Vec<String>> {
    let local = |campo: &str, e: &str| format!("{arquivo}: key `{regra}`: field `{campo}`: {e}");
    let serde_yaml_ng::Value::Mapping(m) = v else {
        return Err(vec![format!(
            "{arquivo}: key `{regra}`: expected a mapping with `title`, `why` and `how_to_fix`"
        )]);
    };
    let mut t = TextoDeRegra::default();
    let mut erros = Vec::new();
    for (k, v) in m {
        let campo = k.as_str().unwrap_or_default();
        let destino = match campo {
            "title" => &mut t.titulo,
            "why" => &mut t.por_que,
            "how_to_fix" => &mut t.como_corrigir,
            "how_to_verify" | "sources" => {
                erros.push(local(
                    campo,
                    "is not translated; it stays in conector.yml (English only)",
                ));
                continue;
            }
            _ => {
                erros.push(format!(
                    "{arquivo}: key `{regra}`: unknown field {}; only `title`, `why` and \
                     `how_to_fix` can be translated",
                    nome_yaml(k)
                ));
                continue;
            }
        };
        match v.as_str() {
            Some(s) if !s.trim().is_empty() => *destino = Some(s.to_string()),
            Some(_) => erros.push(local(campo, "empty text")),
            None => erros.push(local(campo, "expected a text")),
        }
    }
    if erros.is_empty() { Ok(t) } else { Err(erros) }
}
