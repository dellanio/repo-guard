//! Esquema do `conector.yml` (§4.2 do desenho) e a validação de cada declaração e do conjunto.
//!
//! Este arquivo é compilado duas vezes: pelo `build.rs` (via `#[path]`), que gera o catálogo e quebra o
//! build numa declaração inválida, e pela biblioteca, para que as regras sejam testáveis sem quebrar o
//! build de propósito. Por isso ele só usa `std`, `serde` e `serde_yaml_ng`, nunca `crate::`.

use serde::Deserialize;
use std::collections::BTreeMap;

/// Donos de regra que não são validadores do `scan`: `github` (comando `github check`, §4.5) e `waivers`
/// (política de exceções do núcleo, §4.10). Declaram-se com `kind: core`, entram no catálogo e nunca
/// na lista de validadores esperados. Aumentar esta lista é mudança do núcleo, revisada à parte.
pub const DONOS_DO_NUCLEO: &[&str] = &["github", "waivers"];

/// Regras cujo id não começa pelo id do conector dono: `(id da regra, conector dono)`. O id de regra é
/// contrato público (`explain`, waivers), então mover o dono não o renomeia. A regra precisa também
/// declarar `outside_prefix` com a justificativa no `conector.yml`.
///
/// - `personal-data.private-term`: decisão do Plano 2a. A denylist versionada é presença de arquivo,
///   não conteúdo, e o `forbidden-files` já a emite. Custo se errado: mover a regra no Plano 3.
pub const EXCECOES_DE_PREFIXO: &[(&str, &str)] =
    &[("personal-data.private-term", "forbidden-files")];

/// Stacks aceitas em `stacks:` e a variante de `Stack` que cada uma gera; `universal` é `None`.
pub const STACKS: &[(&str, Option<&str>)] = &[
    ("universal", None),
    ("python", Some("Python")),
    ("node", Some("Node")),
    ("typescript", Some("TypeScript")),
    ("jvm", Some("Jvm")),
    ("kotlin", Some("Kotlin")),
    ("android", Some("Android")),
    ("rust", Some("Rust")),
    ("go", Some("Go")),
    ("containers", Some("Conteineres")),
    ("iac", Some("Iac")),
    ("github-actions", Some("GithubActions")),
    ("firebase", Some("Firebase")),
    ("shell", Some("Shell")),
    ("web-frontend", Some("WebFrontend")),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Categoria {
    #[serde(rename = "security")]
    Seguranca,
    #[serde(rename = "publication")]
    Publicacao,
    #[serde(rename = "administrative")]
    Administrativa,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Nivel {
    #[serde(rename = "critical")]
    Critico,
    #[serde(rename = "high")]
    Alto,
    #[serde(rename = "medium")]
    Medio,
    #[serde(rename = "low")]
    Baixo,
    Info,
    /// Famílias de scanner: o nível vem da ferramenta de origem.
    #[serde(rename = "from_source")]
    DaOrigem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Estado {
    #[serde(rename = "active")]
    Ativo,
    #[serde(rename = "planned")]
    Planejado,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sabor {
    Rust,
    /// Sem código; o executor genérico entra no Plano 2b.
    #[serde(rename = "declarative")]
    Declarativo,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tipo {
    /// Validador do `scan` (o caso normal).
    #[default]
    #[serde(rename = "validator")]
    Validador,
    /// Dono de regra fora do `scan` (só os de `DONOS_DO_NUCLEO`).
    #[serde(rename = "core")]
    Nucleo,
}

/// Um `conector.yml` desserializado.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declaracao {
    pub id: String,
    #[serde(default, rename = "kind")]
    pub tipo: Tipo,
    #[serde(rename = "category")]
    pub categoria: Categoria,
    pub stacks: Option<Vec<String>>,
    #[serde(rename = "public_only")]
    pub so_publico: Option<bool>,
    #[serde(rename = "status")]
    pub estado: Option<Estado>,
    #[serde(rename = "flavor")]
    pub sabor: Option<Sabor>,
    #[serde(rename = "tools")]
    pub ferramentas: Option<Vec<String>>,
    /// Posição na lista de validadores (relatório e `detect`); sem ela, vai para o fim, por id.
    #[serde(rename = "order")]
    pub ordem: Option<u32>,
    #[serde(rename = "rules")]
    pub regras: Vec<Regra>,
    /// Mensagens do conector em inglês (chave → texto ou plural). O formato e as chaves são conferidos
    /// por `src/i18n/esquema.rs`, que enxerga o conjunto de conectores.
    #[serde(rename = "messages")]
    pub mensagens: Option<serde_yaml_ng::Value>,
}

/// Uma regra declarada num `conector.yml`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Regra {
    pub id: String,
    #[serde(rename = "level")]
    pub nivel: Nivel,
    /// Quando ausente, vale a categoria do conector.
    #[serde(rename = "category")]
    pub categoria: Option<Categoria>,
    #[serde(rename = "public_only")]
    pub so_publico: bool,
    #[serde(rename = "title")]
    pub titulo: String,
    #[serde(rename = "why")]
    pub por_que: String,
    #[serde(rename = "how_to_fix")]
    pub como_corrigir: String,
    #[serde(rename = "how_to_verify")]
    pub como_verificar: String,
    #[serde(default, rename = "sources")]
    pub fontes: Vec<String>,
    /// Justificativa de uma regra listada em `EXCECOES_DE_PREFIXO`.
    #[serde(rename = "outside_prefix")]
    pub fora_do_prefixo: Option<String>,
}

impl Declaracao {
    /// Validador do `scan` (não é dono do núcleo).
    pub fn e_validador(&self) -> bool {
        self.tipo == Tipo::Validador
    }

    /// Validador de sabor `rust` e estado `ativo`: precisa de `mod.rs` e de uma linha no registro.
    pub fn rust_ativo(&self) -> bool {
        self.e_validador() && self.sabor == Some(Sabor::Rust) && self.estado == Some(Estado::Ativo)
    }

    /// Variante de `Stack` do conector (`None` = universal). Só depois de `ler` ter validado.
    pub fn stack(&self) -> Option<&'static str> {
        let nome = self.stacks.as_ref().and_then(|s| s.first())?;
        STACKS.iter().find(|(n, _)| n == nome).and_then(|(_, v)| *v)
    }
}

impl Regra {
    /// Categoria efetiva: a da regra ou, sem ela, a do conector.
    pub fn categoria_em(&self, conector: &Declaracao) -> Categoria {
        self.categoria.unwrap_or(conector.categoria)
    }
}

fn id_de_conector_valido(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && !id.ends_with('-')
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `a-b.c-d`, com `*` só no fim, depois de um ponto (família: `patterns.*`).
fn id_de_regra_valido(id: &str) -> bool {
    let (corpo, minimo) = match id.strip_suffix(".*") {
        Some(c) => (c, 1),
        None => (id, 2),
    };
    let partes: Vec<&str> = corpo.split('.').collect();
    partes.len() >= minimo && partes.iter().all(|p| id_de_conector_valido(p))
}

/// Lê e valida um `conector.yml`. `arquivo` só serve para a mensagem; `pasta` é o nome da pasta, que
/// precisa ser igual ao `id`. A mensagem de erro sempre diz o arquivo e o campo.
pub fn ler(arquivo: &str, pasta: &str, texto: &str) -> Result<Declaracao, String> {
    let d: Declaracao = serde_yaml_ng::from_str(texto).map_err(|e| format!("{arquivo}: {e}"))?;
    validar(&d, pasta).map_err(|e| format!("{arquivo}: {e}"))?;
    Ok(d)
}

fn validar(d: &Declaracao, pasta: &str) -> Result<(), String> {
    if !id_de_conector_valido(&d.id) {
        return Err(format!(
            "field `id`: `{}` is not a valid id (lowercase letters, digits and `-`)",
            d.id
        ));
    }
    if d.id != pasta {
        return Err(format!(
            "field `id`: `{}` differs from the folder name `{pasta}`",
            d.id
        ));
    }
    match d.tipo {
        Tipo::Validador => validar_validador(d)?,
        Tipo::Nucleo => validar_nucleo(d)?,
    }
    let mut vistos = BTreeMap::new();
    for (i, r) in d.regras.iter().enumerate() {
        validar_regra(d, i, r)?;
        if let Some(j) = vistos.insert(r.id.as_str(), i) {
            return Err(format!(
                "field `rules[{i}].id`: `{}` is repeated (already in `rules[{j}]`)",
                r.id
            ));
        }
    }
    Ok(())
}

fn validar_validador(d: &Declaracao) -> Result<(), String> {
    let ausente = |campo: &str| format!("field `{campo}`: required and missing");
    let stacks = d.stacks.as_ref().ok_or_else(|| ausente("stacks"))?;
    d.so_publico.ok_or_else(|| ausente("public_only"))?;
    d.estado.ok_or_else(|| ausente("status"))?;
    let sabor = d.sabor.ok_or_else(|| ausente("flavor"))?;
    if sabor == Sabor::Declarativo {
        return Err(
            "field `flavor`: `declarative` is not accepted yet; the generic executor comes in \
                    Plan 2b. Use `flavor: rust`"
                .to_string(),
        );
    }
    if stacks.len() != 1 {
        return Err(format!(
            "field `stacks`: declare exactly one stack (got {}); use `[universal]` for every \
             project",
            stacks.len()
        ));
    }
    for s in stacks {
        if !STACKS.iter().any(|(n, _)| n == s) {
            let aceitas: Vec<&str> = STACKS.iter().map(|(n, _)| *n).collect();
            return Err(format!(
                "field `stacks`: `{s}` is unknown; accepted: {}",
                aceitas.join(", ")
            ));
        }
    }
    for (i, f) in d.ferramentas.iter().flatten().enumerate() {
        if f.trim().is_empty() {
            return Err(format!("field `tools[{i}]`: empty name"));
        }
    }
    Ok(())
}

fn validar_nucleo(d: &Declaracao) -> Result<(), String> {
    if !DONOS_DO_NUCLEO.contains(&d.id.as_str()) {
        return Err(format!(
            "field `kind`: `core` only applies to {}; a new connector is `kind: validator`",
            DONOS_DO_NUCLEO.join(", ")
        ));
    }
    let proibidos = [
        ("stacks", d.stacks.is_some()),
        ("public_only", d.so_publico.is_some()),
        ("flavor", d.sabor.is_some()),
        ("tools", d.ferramentas.is_some()),
        ("order", d.ordem.is_some()),
    ];
    if let Some((campo, _)) = proibidos.iter().find(|(_, presente)| *presente) {
        return Err(format!(
            "field `{campo}`: does not apply to `kind: core` (it is not a scan validator)"
        ));
    }
    Ok(())
}

fn validar_regra(d: &Declaracao, i: usize, r: &Regra) -> Result<(), String> {
    let campo = |nome: &str| format!("field `rules[{i}].{nome}`");
    if !id_de_regra_valido(&r.id) {
        return Err(format!(
            "{}: `{}` is not a valid rule id (`connector.name`, lowercase letters, digits and `-`)",
            campo("id"),
            r.id
        ));
    }
    let prefixo = format!("{}.", d.id);
    let listada = EXCECOES_DE_PREFIXO.contains(&(r.id.as_str(), d.id.as_str()));
    let justificada = r
        .fora_do_prefixo
        .as_ref()
        .is_some_and(|j| !j.trim().is_empty());
    if r.id.starts_with(&prefixo) {
        if r.fora_do_prefixo.is_some() {
            return Err(format!(
                "{}: rule `{}` already starts with `{prefixo}`; remove the field",
                campo("outside_prefix"),
                r.id
            ));
        }
    } else if !listada {
        let dica = if r.fora_do_prefixo.is_some() {
            format!(
                " (`outside_prefix` only applies to the core list in `src/conectores/esquema.rs`, \
                 and `{}` is not in it)",
                r.id
            )
        } else {
            String::new()
        };
        return Err(format!(
            "{}: rule `{}` does not start with `{prefixo}`: every rule belongs to the connector in \
             whose folder it is declared{dica}",
            campo("id"),
            r.id
        ));
    } else if !justificada {
        return Err(format!(
            "{}: rule `{}` is outside the prefix `{prefixo}` and needs the justification in \
             `outside_prefix`",
            campo("outside_prefix"),
            r.id
        ));
    }
    for (nome, valor) in [
        ("title", &r.titulo),
        ("why", &r.por_que),
        ("how_to_fix", &r.como_corrigir),
        ("how_to_verify", &r.como_verificar),
    ] {
        if valor.trim().is_empty() {
            return Err(format!("{}: empty text", campo(nome)));
        }
    }
    for (k, f) in r.fontes.iter().enumerate() {
        if !f.starts_with("https://") || f.len() <= "https://".len() {
            return Err(format!(
                "field `rules[{i}].sources[{k}]`: `{f}` must start with `https://`"
            ));
        }
    }
    Ok(())
}

/// Valida o que só se vê no conjunto: id de regra repetido entre conectores e id de conector repetido.
/// Cada item é `(arquivo, declaração já lida por `ler`)`. Junta todos os erros numa mensagem.
pub fn validar_conjunto(decls: &[(String, Declaracao)]) -> Result<(), String> {
    let mut erros = Vec::new();
    let mut conectores: BTreeMap<&str, &str> = BTreeMap::new();
    let mut regras: BTreeMap<&str, &str> = BTreeMap::new();
    for (arquivo, d) in decls {
        if let Some(outro) = conectores.insert(d.id.as_str(), arquivo.as_str()) {
            erros.push(format!(
                "{arquivo}: field `id`: connector `{}` already declared in {outro}",
                d.id
            ));
        }
        for (i, r) in d.regras.iter().enumerate() {
            if let Some(outro) = regras.insert(r.id.as_str(), arquivo.as_str()) {
                erros.push(format!(
                    "{arquivo}: field `rules[{i}].id`: rule `{}` is repeated, already declared in {outro}",
                    r.id
                ));
            }
        }
    }
    if erros.is_empty() {
        Ok(())
    } else {
        Err(erros.join("\n"))
    }
}
