//! Guarda contra deriva: os cinco README precisam citar toda regra do catálogo
//! (`src/conectores/*/conector.yml`) e as contagens de conectores e regras.

use std::fs;
use std::path::{Path, PathBuf};

const READMES: [&str; 5] = [
    "README.md",
    "README.pt-BR.md",
    "README.es.md",
    "README.fr.md",
    "README.zh-CN.md",
];

/// Lê o catálogo: (conector, ids das regras), sem a pasta `_template`.
fn catalogo(raiz: &Path) -> Vec<(String, Vec<String>)> {
    let mut saida = Vec::new();
    let mut pastas: Vec<PathBuf> = fs::read_dir(raiz.join("src/conectores"))
        .expect("src/conectores")
        .map(|e| e.expect("entrada").path())
        .filter(|p| p.is_dir())
        .collect();
    pastas.sort();
    for pasta in pastas {
        let nome = pasta.file_name().unwrap().to_string_lossy().into_owned();
        if nome == "_template" {
            continue;
        }
        let texto = fs::read_to_string(pasta.join("conector.yml")).expect("conector.yml");
        let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(&texto).expect("YAML válido");
        let ids: Vec<String> = doc["rules"]
            .as_sequence()
            .map(|regras| {
                regras
                    .iter()
                    .map(|r| r["id"].as_str().expect("id da regra").to_string())
                    .collect()
            })
            .unwrap_or_default();
        saida.push((nome, ids));
    }
    saida
}

#[test]
fn readmes_citam_todas_as_regras_e_as_contagens() {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
    let catalogo = catalogo(raiz);
    let conectores = catalogo.len();
    let regras: usize = catalogo.iter().map(|(_, ids)| ids.len()).sum();
    assert!(conectores > 0 && regras > 0, "catálogo vazio");

    let selo = format!("Checks-{regras}%20rules%20%C2%B7%20{conectores}%20connectors");
    let total = format!("{conectores}");
    let n_regras = format!("{regras}");

    for arquivo in READMES {
        let texto = fs::read_to_string(raiz.join(arquivo)).expect(arquivo);

        let faltando: Vec<String> = catalogo
            .iter()
            .flat_map(|(_, ids)| ids.iter())
            .filter(|id| !texto.contains(&format!("`{id}`")))
            .cloned()
            .collect();
        assert!(
            faltando.is_empty(),
            "{arquivo} não cita estas regras entre crases: {faltando:?}"
        );

        for (conector, _) in &catalogo {
            assert!(
                texto.contains(&format!("[`{conector}`](#")),
                "{arquivo} não tem a linha do conector `{conector}` na tabela de visão geral"
            );
        }

        assert!(
            texto.contains(&selo),
            "{arquivo}: o selo de contagem deve ser {selo}"
        );
        for numero in [&total, &n_regras] {
            let achou = texto
                .split(|c: char| !c.is_ascii_digit())
                .any(|parte| parte == numero);
            assert!(achou, "{arquivo} não menciona o número {numero}");
        }
    }
}
