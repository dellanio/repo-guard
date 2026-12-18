//! Localização do `.pom` e do `Cargo.toml` nos caches locais do Gradle, Maven e Cargo
//! (`licenses::caches`). Os testes montam os caches num `TempDir`; nunca usam o cache real da máquina.

use flate2::Compression;
use flate2::write::GzEncoder;
use repoguard::conectores::licenses::{
    Caches, cargo_toml_no_cache, coordenada_java_valida, pom_no_cache,
};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn escrever(p: &Path, conteudo: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, conteudo).unwrap();
}

fn caches(t: &TempDir) -> Caches {
    Caches {
        gradle: Some(t.path().join("gradle")),
        maven: Some(t.path().join("m2")),
        cargo: Some(t.path().join("cargo")),
    }
}

fn pom_gradle(t: &TempDir, hash: &str, conteudo: &[u8]) {
    escrever(
        &t.path()
            .join("gradle/caches/modules-2/files-2.1/org.foo/bar/1.0")
            .join(hash)
            .join("bar-1.0.pom"),
        conteudo,
    );
}

fn pom_maven(t: &TempDir, conteudo: &[u8]) {
    escrever(&t.path().join("m2/org/foo/bar/1.0/bar-1.0.pom"), conteudo);
}

#[test]
fn acha_no_gradle_com_hash_arbitrario() {
    let t = TempDir::new().unwrap();
    pom_gradle(&t, "0a1b2c3d4e5f", b"<g/>");
    assert_eq!(
        pom_no_cache(&caches(&t), "org.foo", "bar", "1.0", true).as_deref(),
        Some(&b"<g/>"[..])
    );
}

#[test]
fn acha_no_maven() {
    let t = TempDir::new().unwrap();
    pom_maven(&t, b"<m/>");
    assert_eq!(
        pom_no_cache(&caches(&t), "org.foo", "bar", "1.0", false).as_deref(),
        Some(&b"<m/>"[..])
    );
}

#[test]
fn ordem_depende_de_gradle_primeiro() {
    let t = TempDir::new().unwrap();
    pom_gradle(&t, "aa", b"<g/>");
    pom_maven(&t, b"<m/>");
    let c = caches(&t);
    assert_eq!(
        pom_no_cache(&c, "org.foo", "bar", "1.0", true).as_deref(),
        Some(&b"<g/>"[..])
    );
    assert_eq!(
        pom_no_cache(&c, "org.foo", "bar", "1.0", false).as_deref(),
        Some(&b"<m/>"[..])
    );
}

#[test]
fn cai_no_outro_cache_quando_falta() {
    let t = TempDir::new().unwrap();
    pom_maven(&t, b"<m/>");
    assert!(pom_no_cache(&caches(&t), "org.foo", "bar", "1.0", true).is_some());
    let t2 = TempDir::new().unwrap();
    pom_gradle(&t2, "aa", b"<g/>");
    assert!(pom_no_cache(&caches(&t2), "org.foo", "bar", "1.0", false).is_some());
}

#[test]
fn sem_cache_ou_raiz_ausente_da_none() {
    let t = TempDir::new().unwrap();
    assert!(pom_no_cache(&caches(&t), "org.foo", "bar", "1.0", true).is_none());
    assert!(pom_no_cache(&Caches::default(), "org.foo", "bar", "1.0", true).is_none());
    assert!(cargo_toml_no_cache(&Caches::default(), "serde", "1.0.0").is_none());
}

#[test]
fn coordenadas_invalidas_sao_recusadas() {
    assert!(coordenada_java_valida("org.foo", "bar-baz_2", "1.0.0+b-1"));
    for (g, a, v) in [
        ("..", "bar", "1.0"),
        ("../../x", "y", "1"),
        ("org.foo", "bar", "../../etc"),
        ("org/foo", "bar", "1.0"),
        ("org\\foo", "bar", "1.0"),
        ("org.foo", "b:ar", "1.0"),
        ("", "bar", "1.0"),
        ("org.foo", "", "1.0"),
        ("org.foo", "bar", ""),
        (".org", "bar", "1.0"),
        ("org..foo", "bar", "1.0"),
        ("org.foo", "bar", "1 0"),
    ] {
        assert!(!coordenada_java_valida(g, a, v), "{g}:{a}:{v}");
    }
    let longo = "a".repeat(201);
    assert!(!coordenada_java_valida(&longo, "bar", "1.0"));
}

#[test]
fn coordenada_maliciosa_nao_le_fora_do_cache() {
    let t = TempDir::new().unwrap();
    // Arquivo que um caminho com `..` alcançaria a partir do cache do Maven.
    escrever(&t.path().join("m2/x/y/1/y-1.pom"), b"<fora/>");
    escrever(&t.path().join("segredo/a/1/a-1.pom"), b"<fora/>");
    let c = caches(&t);
    assert!(pom_no_cache(&c, "..", "x", "1", false).is_none());
    assert!(pom_no_cache(&c, "x", "y", "../../segredo", false).is_none());
    assert!(pom_no_cache(&c, "../segredo", "a", "1", false).is_none());
    assert!(pom_no_cache(&c, "x/y", "a", "1", false).is_none());
}

#[test]
fn pom_acima_do_limite_da_none() {
    let t = TempDir::new().unwrap();
    pom_maven(&t, &vec![b'a'; 4 * 1024 * 1024 + 1]);
    assert!(pom_no_cache(&caches(&t), "org.foo", "bar", "1.0", false).is_none());
    let t2 = TempDir::new().unwrap();
    pom_maven(&t2, &vec![b'a'; 4 * 1024 * 1024]);
    assert!(pom_no_cache(&caches(&t2), "org.foo", "bar", "1.0", false).is_some());
}

fn crate_tar_gz(dir: &str, toml: &[u8]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(toml.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    tar.append_data(&mut h, format!("{dir}/Cargo.toml"), toml)
        .unwrap();
    let bytes = tar.into_inner().unwrap();
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    std::io::Write::write_all(&mut gz, &bytes).unwrap();
    gz.finish().unwrap()
}

#[test]
fn cargo_acha_no_registry_src() {
    let t = TempDir::new().unwrap();
    escrever(
        &t.path()
            .join("cargo/registry/src/index.crates.io-abc/serde-1.0.0/Cargo.toml"),
        b"[package]\nname=\"serde\"\n",
    );
    assert_eq!(
        cargo_toml_no_cache(&caches(&t), "serde", "1.0.0").as_deref(),
        Some(&b"[package]\nname=\"serde\"\n"[..])
    );
}

#[test]
fn cargo_cai_no_crate_do_registry_cache() {
    let t = TempDir::new().unwrap();
    escrever(
        &t.path()
            .join("cargo/registry/cache/index.crates.io-abc/serde-1.0.0.crate"),
        &crate_tar_gz("serde-1.0.0", b"[package]\nname=\"serde\"\n"),
    );
    assert_eq!(
        cargo_toml_no_cache(&caches(&t), "serde", "1.0.0").as_deref(),
        Some(&b"[package]\nname=\"serde\"\n"[..])
    );
}

#[test]
fn cargo_prefere_src_ao_crate() {
    let t = TempDir::new().unwrap();
    escrever(
        &t.path().join("cargo/registry/src/i/serde-1.0.0/Cargo.toml"),
        b"src",
    );
    escrever(
        &t.path().join("cargo/registry/cache/i/serde-1.0.0.crate"),
        &crate_tar_gz("serde-1.0.0", b"crate"),
    );
    assert_eq!(
        cargo_toml_no_cache(&caches(&t), "serde", "1.0.0").as_deref(),
        Some(&b"src"[..])
    );
}

#[test]
fn cargo_crate_sem_a_entrada_ou_acima_do_limite_da_none() {
    let t = TempDir::new().unwrap();
    escrever(
        &t.path().join("cargo/registry/cache/i/serde-1.0.0.crate"),
        &crate_tar_gz("outro-1.0.0", b"x"),
    );
    assert!(cargo_toml_no_cache(&caches(&t), "serde", "1.0.0").is_none());
    let t2 = TempDir::new().unwrap();
    escrever(
        &t2.path().join("cargo/registry/cache/i/serde-1.0.0.crate"),
        &crate_tar_gz("serde-1.0.0", &vec![b'a'; 4 * 1024 * 1024 + 1]),
    );
    assert!(cargo_toml_no_cache(&caches(&t2), "serde", "1.0.0").is_none());
    let t3 = TempDir::new().unwrap();
    escrever(
        &t3.path()
            .join("cargo/registry/src/i/serde-1.0.0/Cargo.toml"),
        &vec![b'a'; 4 * 1024 * 1024 + 1],
    );
    assert!(cargo_toml_no_cache(&caches(&t3), "serde", "1.0.0").is_none());
}

#[test]
fn cargo_nome_ou_versao_invalidos_sao_recusados() {
    let t = TempDir::new().unwrap();
    escrever(&t.path().join("cargo/registry/src/i/x-1/Cargo.toml"), b"x");
    escrever(&t.path().join("cargo/segredo-1/Cargo.toml"), b"x");
    let c = caches(&t);
    for (n, v) in [
        ("..", "1"),
        ("../..", "1"),
        ("a/b", "1"),
        ("a\\b", "1"),
        ("", "1"),
        ("x", ""),
        ("x", "../1"),
        ("x", "1:0"),
        ("x.y", "1"),
        ("x", ".1"),
    ] {
        assert!(cargo_toml_no_cache(&c, n, v).is_none(), "{n} {v}");
    }
}
