//! Detecção das stacks de um repositório, a partir de marcadores de arquivo.

use crate::escopo::Escopo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stack {
    Python,
    Node,
    #[serde(rename = "typescript")]
    TypeScript,
    Jvm,
    Kotlin,
    Android,
    Rust,
    Go,
    #[serde(rename = "containers")]
    Conteineres,
    Iac,
    GithubActions,
    Firebase,
    Shell,
    WebFrontend,
}

const PASTAS_IGNORADAS: [&str; 4] = ["node_modules", "target", "build", ".git"];

fn sob_node_modules(segmentos: &[&str]) -> bool {
    segmentos.contains(&"node_modules")
}

/// Devolve as stacks detectadas, ordenadas pela declaração do enum e sem repetição.
pub fn detectar(e: &Escopo) -> Vec<Stack> {
    let mut achadas = BTreeSet::new();
    let mut tem_index_html = false;
    let mut tem_js_ts = false;

    for rel in e.rastreados.iter().chain(e.nao_rastreados.iter()) {
        let segmentos: Vec<&str> = rel.split('/').collect();
        let Some((nome, pastas)) = segmentos.split_last() else {
            continue;
        };
        if pastas.iter().any(|s| PASTAS_IGNORADAS.contains(s)) {
            continue;
        }
        let nome = *nome;

        match nome {
            "pyproject.toml" | "Pipfile" | "uv.lock" => {
                achadas.insert(Stack::Python);
            }
            "package.json" | "pnpm-lock.yaml" | "yarn.lock" | "package-lock.json" => {
                achadas.insert(Stack::Node);
            }
            "tsconfig.json" => {
                achadas.insert(Stack::TypeScript);
            }
            "pom.xml" => {
                achadas.insert(Stack::Jvm);
            }
            "build.gradle" | "build.gradle.kts" => {
                achadas.insert(Stack::Jvm);
                let android = e
                    .ler(rel)
                    .is_some_and(|b| contem(&b, b"com.android.application"));
                if android {
                    achadas.insert(Stack::Android);
                }
            }
            "AndroidManifest.xml" => {
                achadas.insert(Stack::Android);
            }
            "Cargo.toml" | "Cargo.lock" => {
                achadas.insert(Stack::Rust);
            }
            "go.mod" => {
                achadas.insert(Stack::Go);
            }
            "Dockerfile" => {
                achadas.insert(Stack::Conteineres);
            }
            "Chart.yaml" => {
                achadas.insert(Stack::Iac);
            }
            "firebase.json" | "firestore.rules" => {
                achadas.insert(Stack::Firebase);
            }
            "index.html" => tem_index_html = true,
            _ => {}
        }

        if nome.starts_with("requirements") && nome.ends_with(".txt") {
            achadas.insert(Stack::Python);
        }
        if nome.starts_with("compose") && (nome.ends_with(".yml") || nome.ends_with(".yaml")) {
            achadas.insert(Stack::Conteineres);
        }
        if nome.ends_with(".kt") || nome.ends_with(".kts") {
            achadas.insert(Stack::Kotlin);
        }
        if nome.ends_with(".tf") {
            achadas.insert(Stack::Iac);
        }
        if nome.ends_with(".sh") {
            achadas.insert(Stack::Shell);
        }
        if pastas.contains(&"k8s") {
            achadas.insert(Stack::Iac);
        }
        if pastas.len() == 2
            && pastas[0] == ".github"
            && pastas[1] == "workflows"
            && (nome.ends_with(".yml") || nome.ends_with(".yaml"))
        {
            achadas.insert(Stack::GithubActions);
        }
        if (nome.ends_with(".js") || nome.ends_with(".ts")) && !sob_node_modules(pastas) {
            tem_js_ts = true;
        }
    }

    if tem_index_html && tem_js_ts {
        achadas.insert(Stack::WebFrontend);
    }
    achadas.into_iter().collect()
}

fn contem(texto: &[u8], agulha: &[u8]) -> bool {
    texto.windows(agulha.len()).any(|j| j == agulha)
}
