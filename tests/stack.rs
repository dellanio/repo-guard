use repoguard::escopo::montar_escopo;
use repoguard::stack::{Stack, detectar};
use std::fs;
use std::path::Path;

fn criar(d: &Path, arquivos: &[(&str, &str)]) {
    for (rel, conteudo) in arquivos {
        let p = d.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, conteudo).unwrap();
    }
}

fn detectar_em(arquivos: &[(&str, &str)]) -> Vec<Stack> {
    let d = tempfile::tempdir().unwrap();
    criar(d.path(), arquivos);
    let e = montar_escopo(d.path(), &[]).unwrap();
    detectar(&e)
}

#[test]
fn detecta_android_hibrido() {
    let s = detectar_em(&[
        ("app/src/main/AndroidManifest.xml", "<manifest/>"),
        (
            "build.gradle.kts",
            "plugins { id(\"com.android.application\") }",
        ),
        (".github/workflows/ci.yml", "on: push"),
        ("firebase.json", "{}"),
    ]);
    assert_eq!(
        s,
        vec![
            Stack::Jvm,
            Stack::Kotlin,
            Stack::Android,
            Stack::GithubActions,
            Stack::Firebase
        ]
    );
}

#[test]
fn android_por_plugin_sem_manifesto() {
    let s = detectar_em(&[(
        "app/build.gradle",
        "apply plugin: 'com.android.application'",
    )]);
    assert_eq!(s, vec![Stack::Jvm, Stack::Android]);
    let s = detectar_em(&[("app/build.gradle", "apply plugin: 'java'")]);
    assert_eq!(s, vec![Stack::Jvm]);
}

#[test]
fn detecta_rust() {
    assert_eq!(
        detectar_em(&[("Cargo.toml", "[package]")]),
        vec![Stack::Rust]
    );
}

#[test]
fn detecta_python_por_requirements() {
    assert_eq!(
        detectar_em(&[("sub/requirements-dev.txt", "flask")]),
        vec![Stack::Python]
    );
}

#[test]
fn pasta_vazia_nenhuma_stack() {
    assert!(detectar_em(&[]).is_empty());
}

#[test]
fn outros_marcadores() {
    let s = detectar_em(&[
        ("go.mod", ""),
        ("Dockerfile", ""),
        ("infra/main.tf", ""),
        ("run.sh", ""),
        ("tsconfig.json", ""),
        ("package.json", ""),
        ("firestore.rules", ""),
    ]);
    assert_eq!(
        s,
        vec![
            Stack::Node,
            Stack::TypeScript,
            Stack::Go,
            Stack::Conteineres,
            Stack::Iac,
            Stack::Firebase,
            Stack::Shell
        ]
    );
    assert_eq!(detectar_em(&[("x/k8s/a.yaml", "")]), vec![Stack::Iac]);
    assert_eq!(
        detectar_em(&[("compose.yaml", "")]),
        vec![Stack::Conteineres]
    );
}

#[test]
fn web_frontend_ignora_node_modules() {
    let s = detectar_em(&[
        ("index.html", "<html/>"),
        ("node_modules/lib/x.js", ""),
        ("node_modules/lib/Cargo.toml", ""),
    ]);
    assert!(s.is_empty());
    let s = detectar_em(&[("index.html", "<html/>"), ("src/app.ts", "")]);
    assert_eq!(s, vec![Stack::WebFrontend]);
}

#[test]
fn nomes_serializados_das_stacks_sao_snake_case_em_ingles() {
    let nome = |s: Stack| serde_json::to_value(s).unwrap();
    assert_eq!(nome(Stack::TypeScript), "typescript");
    assert_eq!(nome(Stack::GithubActions), "github_actions");
    assert_eq!(nome(Stack::Conteineres), "containers");
}
