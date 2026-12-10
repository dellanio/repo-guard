//! Padrões de arquivos de segurança e de rastro de agente (§4.4 do desenho).
//!
//! Fica num módulo próprio para que o escopo (Tarefa 4), o validador `arquivos-proibidos` (Tarefa 9) e
//! `higiene` (Tarefa 10) usem a mesma lista sem dependência circular.
//!
//! Todos os globs são casados contra caminhos relativos à raiz, normalizados para `/`, com
//! `literal_separator(true)` e **sem** diferenciar maiúsculas de minúsculas (`.ENV`, `release.JKS` e
//! `.Claude/` também casam, como num sistema de arquivos que não diferencia): `*` não atravessa `/`;
//! `**/` casa com qualquer profundidade, inclusive a raiz. Artefatos de build **não** são "nunca
//! ignoráveis".

use globset::{GlobBuilder, GlobMatcher, GlobSet, GlobSetBuilder};
use std::sync::LazyLock;

// ---- Segurança, por regra -------------------------------------------------------------------------

pub const PADROES_CHAVE_ASSINATURA: &[&str] = &["**/*.keystore", "**/*.jks", "**/*.p12"];
/// `.env.example` e `.env.sample` casam com `.env.*`, mas são excluídos por [`e_env_exemplo`].
pub const PADROES_ENV: &[&str] = &["**/.env", "**/.env.*"];
pub const PADROES_LOCAL_PROPERTIES: &[&str] = &["**/local.properties"];
pub const PADROES_GOOGLE_SERVICES: &[&str] = &["**/google-services.json"];
pub const PADROES_DENYLIST: &[&str] = &["**/owner-denylist.yml"];
/// Fora de `gradle/wrapper/` (ver [`em_gradle_wrapper`]). Não são nunca ignoráveis.
pub const PADROES_ARTEFATO_BUILD: &[&str] = &["**/*.apk", "**/*.aab", "**/*.jar", "**/*.pdb"];
pub const PADROES_CONFIG_CLIENTE_CLOUD: &[&str] =
    &["**/google-services.json", "**/GoogleService-Info.plist"];

/// Todos os arquivos de segurança que `ignorados` não pode esconder.
pub const PADROES_SEGURANCA: &[&str] = &[
    "**/*.keystore",
    "**/*.jks",
    "**/*.p12",
    "**/.env",
    "**/.env.*",
    "**/local.properties",
    "**/google-services.json",
    "**/owner-denylist.yml",
];

// ---- Rastro de agentes de IA ----------------------------------------------------------------------

/// Rastro de agentes de IA (§4.4). Um padrão terminado em `/**` é uma pasta inteira.
/// `brain/` só vale na raiz; `prompt*.txt`, `chat.md`, `conversa*.md` e `transcript*.jsonl` valem em
/// qualquer pasta.
pub const PADROES_RASTRO_AGENTE: &[&str] = &[
    "**/.claude/**",
    "**/.claude.json",
    "**/CLAUDE.md",
    "**/CLAUDE.local.md",
    "**/.codex/**",
    "**/codex.json",
    "**/CODEX.md",
    "**/.gemini/**",
    "**/GEMINI.md",
    "brain/**",
    "**/.hermes/**",
    "**/.orca/**",
    "**/.cursor/**",
    "**/.cursorrules",
    "**/.cursorignore",
    "**/.windsurf/**",
    "**/.windsurfrules",
    "**/.continue/**",
    "**/.roo/**",
    "**/.cline/**",
    "**/.aider*",
    "**/.aider*/**",
    "**/.specstory/**",
    "**/.mcp.json",
    "**/mcp_config.json",
    "**/AGENTS.md",
    "**/AGENTS.local.md",
    "**/docs/superpowers/**",
    "**/.superpowers/**",
    "**/docs/origem/**",
    "**/scratch/**",
    "**/transcript*.jsonl",
    "**/chat.md",
    "**/conversa*.md",
    "**/prompt*.txt",
];

pub fn compilar(padroes: &[&str]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for p in padroes {
        let g = GlobBuilder::new(p)
            .literal_separator(true)
            .case_insensitive(true)
            .build()
            .expect("padrão fixo deve ser um glob válido");
        b.add(g);
    }
    b.build().expect("conjunto fixo de padrões deve compilar")
}

static CONJUNTO_SEGURANCA: LazyLock<GlobSet> = LazyLock::new(|| compilar(PADROES_SEGURANCA));
static CONJUNTO_AGENTE: LazyLock<GlobSet> = LazyLock::new(|| compilar(PADROES_RASTRO_AGENTE));

/// O padrão sem o `**/` inicial (é o que vai como evidência).
pub fn sem_prefixo(p: &str) -> String {
    p.strip_prefix("**/").unwrap_or(p).to_string()
}

fn nome_do_arquivo(caminho: &str) -> &str {
    caminho.rsplit('/').next().unwrap_or(caminho)
}

/// `.env.example` e `.env.sample`, em qualquer pasta, não são arquivos de segredo.
pub fn e_env_exemplo(caminho: &str) -> bool {
    let nome = nome_do_arquivo(caminho);
    nome.eq_ignore_ascii_case(".env.example") || nome.eq_ignore_ascii_case(".env.sample")
}

/// `true` se o caminho está em `gradle/wrapper/` (onde o `gradle-wrapper.jar` é legítimo).
pub fn em_gradle_wrapper(caminho: &str) -> bool {
    caminho.starts_with("gradle/wrapper/") || caminho.contains("/gradle/wrapper/")
}

/// `true` se o caminho (relativo à raiz, com `/`) é de segurança ou rastro de agente e, por isso,
/// não sai do escopo mesmo que um glob de `ignorados` case com ele.
/// `.env.example` e `.env.sample` ficam de fora (decisão do controlador).
pub fn nunca_ignoravel(caminho: &str) -> bool {
    if e_env_exemplo(caminho) {
        return false;
    }
    CONJUNTO_SEGURANCA.is_match(caminho) || CONJUNTO_AGENTE.is_match(caminho)
}

// ---- Classificação de rastro de agente (compartilhada por arquivos-proibidos e higiene) ----

static AGENTE_CONJ: LazyLock<GlobSet> = LazyLock::new(|| compilar(PADROES_RASTRO_AGENTE));

/// Para cada padrão de agente terminado em `/**`, o glob da própria pasta (sem o `/**`).
static PASTAS_AGENTE: LazyLock<Vec<Option<GlobMatcher>>> = LazyLock::new(|| {
    PADROES_RASTRO_AGENTE
        .iter()
        .map(|p| {
            p.strip_suffix("/**").map(|pasta| {
                GlobBuilder::new(pasta)
                    .literal_separator(true)
                    .case_insensitive(true)
                    .build()
                    .expect("padrão fixo deve ser válido")
                    .compile_matcher()
            })
        })
        .collect()
});

/// Rastro de agente de um caminho: `(raiz da pasta com "/" no fim, ou o próprio arquivo, é_pasta,
/// evidência do arquivo solto)`.
pub enum Agente {
    Pasta(String),
    Arquivo(String),
}

pub fn classificar_agente(caminho: &str) -> Option<Agente> {
    let todos = AGENTE_CONJ.matches(caminho);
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

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn padroes_por_regra_estao_em_seguranca() {
        for p in PADROES_CHAVE_ASSINATURA
            .iter()
            .chain(PADROES_ENV)
            .chain(PADROES_LOCAL_PROPERTIES)
            .chain(PADROES_GOOGLE_SERVICES)
            .chain(PADROES_DENYLIST)
        {
            assert!(
                PADROES_SEGURANCA.contains(p),
                "{p} falta em PADROES_SEGURANCA"
            );
        }
    }

    #[test]
    fn env_exemplo_nao_e_nunca_ignoravel() {
        assert!(nunca_ignoravel(".env"));
        assert!(nunca_ignoravel("app/.env.local"));
        assert!(!nunca_ignoravel(".env.example"));
        assert!(!nunca_ignoravel("app/.env.sample"));
        assert!(!nunca_ignoravel("app/build/x.apk"));
    }
}
