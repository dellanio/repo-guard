//! Padrões de arquivos de segurança e de rastro de agente que `ignorados` não pode esconder.
//!
//! Fica num módulo próprio para que o escopo (Tarefa 4) e o validador `arquivos-proibidos` (Tarefa 9)
//! usem a mesma lista sem dependência circular. A Tarefa 9 pode completar ou ajustar a lista.

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::sync::LazyLock;

/// Globs no estilo `.gitignore`, casados contra caminhos relativos à raiz, com `/`.
/// `*` não atravessa `/`; `**/` casa com qualquer profundidade, inclusive a raiz.
pub const PADROES_NUNCA_IGNORAVEIS: &[&str] = &[
    // Segurança (§4.4)
    "**/*.keystore",
    "**/*.jks",
    "**/*.p12",
    "**/.env",
    "**/.env.*",
    "**/local.properties",
    "**/google-services.json",
    "**/owner-denylist.yml",
    // Rastro de agentes de IA (§4.4)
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

static CONJUNTO: LazyLock<GlobSet> = LazyLock::new(|| {
    let mut b = GlobSetBuilder::new();
    for p in PADROES_NUNCA_IGNORAVEIS {
        let g = GlobBuilder::new(p)
            .literal_separator(true)
            .build()
            .expect("padrão fixo de PADROES_NUNCA_IGNORAVEIS deve ser válido");
        b.add(g);
    }
    b.build()
        .expect("conjunto fixo de PADROES_NUNCA_IGNORAVEIS deve compilar")
});

/// `true` se o caminho (relativo à raiz, com `/`) é de segurança ou rastro de agente e, por isso,
/// não sai do escopo mesmo que um glob de `ignorados` case com ele.
pub fn nunca_ignoravel(caminho: &str) -> bool {
    CONJUNTO.is_match(caminho)
}
