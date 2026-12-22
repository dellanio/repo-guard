//! Localização do `.pom` e do `Cargo.toml` nos caches locais do Gradle, Maven e Cargo
//! (`licenses::caches`). Os testes montam os caches num `TempDir`; nunca usam o cache real da máquina.

use flate2::Compression;
use flate2::write::GzEncoder;
use repoguard::conectores::licenses::{
    Caches, cargo_toml_no_cache, coordenada_java_valida, copyleft_forte, licenca_do_pom,
    licencas_cargo, licencas_gradle_lockfile, licencas_pom_xml, pom_no_cache,
    spdx_de_licenca_maven,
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

// ---- Task 3: licenças de POM, lockfiles do Gradle e pom.xml ----------------------------------------

fn pom_com_licenca(nome: &str, url: &str) -> String {
    format!(
        "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><licenses><license><name>{nome}</name>\
         <url>{url}</url></license></licenses></project>"
    )
}

/// Guarda um POM no cache do Gradle (hash `h`).
fn no_gradle(t: &TempDir, g: &str, a: &str, v: &str, pom: &str) {
    escrever(
        &t.path()
            .join("gradle/caches/modules-2/files-2.1")
            .join(g)
            .join(a)
            .join(v)
            .join("h")
            .join(format!("{a}-{v}.pom")),
        pom.as_bytes(),
    );
}

/// Guarda um POM no Maven local.
fn no_maven(t: &TempDir, g: &str, a: &str, v: &str, pom: &str) {
    let mut p = t.path().join("m2");
    for parte in g.split('.') {
        p.push(parte);
    }
    escrever(
        &p.join(a).join(v).join(format!("{a}-{v}.pom")),
        pom.as_bytes(),
    );
}

#[test]
fn traduz_nomes_e_urls_comuns_de_licenca() {
    for (nome, url, id) in [
        ("The Apache Software License, Version 2.0", "", "Apache-2.0"),
        ("Apache License, Version 2.0", "", "Apache-2.0"),
        (
            "",
            "https://www.apache.org/licenses/LICENSE-2.0.txt",
            "Apache-2.0",
        ),
        (
            "Some Name",
            "http://apache.org/licenses/LICENSE-2.0/",
            "Apache-2.0",
        ),
        ("The MIT License", "", "MIT"),
        ("MIT license", "", "MIT"),
        ("Eclipse Public License - v 1.0", "", "EPL-1.0"),
        ("Eclipse Public License v2.0", "", "EPL-2.0"),
        ("Eclipse Distribution License - v 1.0", "", "BSD-3-Clause"),
        (
            "GNU Lesser General Public License, version 2.1",
            "",
            "LGPL-2.1",
        ),
        ("GNU General Public License, version 2", "", "GPL-2.0"),
        ("GNU General Public License v3.0", "", "GPL-3.0"),
        ("", "https://www.gnu.org/licenses/gpl-3.0.html", "GPL-3.0"),
        (
            "GNU General Public License, version 2 with the Classpath Exception",
            "",
            "GPL-2.0-only WITH Classpath-exception-2.0",
        ),
        (
            "GPL2 w/ CPE",
            "",
            "GPL-2.0-only WITH Classpath-exception-2.0",
        ),
        ("Mozilla Public License, Version 2.0", "", "MPL-2.0"),
        ("CC0 1.0 Universal", "", "CC0-1.0"),
        ("The Unlicense", "", "Unlicense"),
        ("ISC License", "", "ISC"),
    ] {
        assert_eq!(spdx_de_licenca_maven(nome, url), Some(id), "{nome} {url}");
    }
    assert_eq!(spdx_de_licenca_maven("Licença Proprietária XYZ", ""), None);
    assert_eq!(spdx_de_licenca_maven("", ""), None);
    assert_eq!(spdx_de_licenca_maven("X", "https://exemplo.com/lic"), None);
}

#[test]
fn licenca_do_pom_le_do_gradle_e_do_maven_e_junta_varias_com_or() {
    let t = TempDir::new().unwrap();
    no_gradle(&t, "org.a", "x", "1", &pom_com_licenca("MIT", ""));
    no_maven(&t, "org.b", "y", "2", &pom_com_licenca("Apache-2.0", ""));
    let dupla = "<project><licenses>\
        <license><name>MIT</name></license>\
        <license><name>Apache License 2.0</name></license></licenses></project>";
    no_gradle(&t, "org.c", "z", "3", dupla);
    let c = caches(&t);
    assert_eq!(
        licenca_do_pom(&c, "org.a", "x", "1", true).as_deref(),
        Some("MIT")
    );
    assert_eq!(
        licenca_do_pom(&c, "org.b", "y", "2", true).as_deref(),
        Some("Apache-2.0")
    );
    assert_eq!(
        licenca_do_pom(&c, "org.c", "z", "3", true).as_deref(),
        Some("MIT OR Apache-2.0")
    );
    assert_eq!(licenca_do_pom(&c, "org.sumiu", "n", "1", true), None);
}

#[test]
fn nome_desconhecido_junto_de_gpl_deixa_a_expressao_vazia() {
    let t = TempDir::new().unwrap();
    let pom = "<project><licenses>\
        <license><name>Licença Proprietária XYZ</name></license>\
        <license><name>GNU General Public License v3.0</name></license></licenses></project>";
    no_gradle(&t, "org.a", "x", "1", pom);
    let c = caches(&t);
    let l = licenca_do_pom(&c, "org.a", "x", "1", true).unwrap();
    assert_eq!(l, "");
    assert_eq!(copyleft_forte(&l), None);
}

#[test]
fn licenca_do_pom_segue_o_pai_ate_8_niveis() {
    let t = TempDir::new().unwrap();
    // p0 é o pacote; p1..p9 são os pais em cadeia; a licença está no pai do nível `n`.
    let monta = |t: &TempDir, nivel_da_licenca: usize| {
        for i in 0..=9usize {
            let pom = if i == nivel_da_licenca {
                pom_com_licenca("MIT", "")
            } else {
                format!(
                    "<project><parent><groupId>g</groupId><artifactId>p{}</artifactId>\
                     <version>1</version></parent></project>",
                    i + 1
                )
            };
            no_gradle(t, "g", &format!("p{i}"), "1", &pom);
        }
    };
    monta(&t, 8);
    let c = caches(&t);
    assert_eq!(
        licenca_do_pom(&c, "g", "p0", "1", true).as_deref(),
        Some("MIT")
    );
    let t2 = TempDir::new().unwrap();
    monta(&t2, 9);
    assert_eq!(
        licenca_do_pom(&caches(&t2), "g", "p0", "1", true).as_deref(),
        Some("")
    );
    // Pai que não está no cache: licença não lida, não "fora do cache".
    let t3 = TempDir::new().unwrap();
    no_gradle(
        &t3,
        "g",
        "filho",
        "1",
        "<project><parent><groupId>g</groupId><artifactId>pai</artifactId>\
         <version>1</version></parent></project>",
    );
    assert_eq!(
        licenca_do_pom(&caches(&t3), "g", "filho", "1", true).as_deref(),
        Some("")
    );
}

#[test]
fn pom_invalido_ou_sem_licenca_e_licenca_nao_lida() {
    let t = TempDir::new().unwrap();
    no_gradle(&t, "g", "a", "1", "<project><x>");
    no_gradle(&t, "g", "b", "1", "<project></project>");
    let c = caches(&t);
    assert_eq!(licenca_do_pom(&c, "g", "a", "1", true).as_deref(), Some(""));
    assert_eq!(licenca_do_pom(&c, "g", "b", "1", true).as_deref(), Some(""));
}

#[test]
fn lockfile_do_gradle_so_le_configuracoes_de_producao() {
    let t = TempDir::new().unwrap();
    for (a, lic) in [
        ("prod", "MIT"),
        ("rel", "MIT"),
        ("teste", "GNU General Public License v3.0"),
        ("unit", "GNU General Public License v3.0"),
        ("proc", "GNU General Public License v3.0"),
        ("kapt", "GNU General Public License v3.0"),
        ("lint", "GNU General Public License v3.0"),
    ] {
        no_gradle(&t, "org.x", a, "1", &pom_com_licenca(lic, ""));
    }
    let lock = "# comentario\n\
        org.x:prod:1=compileClasspath,testCompileClasspath\n\
        org.x:rel:1=releaseRuntimeClasspath\n\
        org.x:teste:1=testRuntimeClasspath\n\
        org.x:unit:1=debugUnitTestRuntimeClasspath\n\
        org.x:proc:1=annotationProcessor\n\
        org.x:kapt:1=kapt\n\
        org.x:lint:1=lintChecks\n\
        \n\
        empty=annotationProcessor\n";
    let r = licencas_gradle_lockfile(lock.as_bytes(), None, &caches(&t));
    assert_eq!(r.fora_do_cache, 0);
    assert_eq!(
        r.pacotes,
        vec![
            ("org.x:prod".to_string(), "1".to_string(), "MIT".to_string()),
            ("org.x:rel".to_string(), "1".to_string(), "MIT".to_string()),
        ]
    );
}

#[test]
fn gpl_em_compile_classpath_aparece_e_so_em_teste_nao() {
    let t = TempDir::new().unwrap();
    no_gradle(
        &t,
        "org.x",
        "gpl",
        "1",
        &pom_com_licenca("GNU General Public License, version 3", ""),
    );
    let c = caches(&t);
    let r = licencas_gradle_lockfile(b"org.x:gpl:1=compileClasspath\n", None, &c);
    assert_eq!(r.pacotes.len(), 1);
    assert_eq!(copyleft_forte(&r.pacotes[0].2), Some(true));
    let r = licencas_gradle_lockfile(b"org.x:gpl:1=testRuntimeClasspath\n", None, &c);
    assert!(r.pacotes.is_empty());
    assert_eq!(r.fora_do_cache, 0);
}

#[test]
fn lock_por_configuracao_usa_o_nome_do_arquivo() {
    let t = TempDir::new().unwrap();
    no_gradle(&t, "org.x", "a", "1", &pom_com_licenca("MIT", ""));
    let c = caches(&t);
    let r = licencas_gradle_lockfile(b"org.x:a:1\n", Some("runtimeClasspath"), &c);
    assert_eq!(r.pacotes.len(), 1);
    for conf in ["testRuntimeClasspath", "annotationProcessor", "runtime"] {
        let r = licencas_gradle_lockfile(b"org.x:a:1\n", Some(conf), &c);
        assert!(r.pacotes.is_empty(), "{conf}");
        assert_eq!(r.fora_do_cache, 0, "{conf}");
    }
}

#[test]
fn dependencia_fora_do_cache_e_contada_sem_duplicar() {
    let t = TempDir::new().unwrap();
    let c = caches(&t);
    let lock = "zz.inventado:nada:9.9.9=compileClasspath\n\
        zz.inventado:nada:9.9.9=runtimeClasspath\n\
        zz.inventado:outra:1.0=compileClasspath\n";
    let r = licencas_gradle_lockfile(lock.as_bytes(), None, &c);
    assert!(r.pacotes.is_empty());
    assert_eq!(r.fora_do_cache, 2);
}

#[test]
fn coordenada_maliciosa_no_lockfile_nao_le_fora_do_cache() {
    let t = TempDir::new().unwrap();
    // Um POM "fora do cache", que só seria lido se o `..` escapasse da raiz.
    escrever(
        &t.path().join("gradle/segredo/1/h/x-1.pom"),
        pom_com_licenca("MIT", "").as_bytes(),
    );
    escrever(
        &t.path().join("m2/x/1/x-1.pom"),
        pom_com_licenca("MIT", "").as_bytes(),
    );
    let c = caches(&t);
    let lock = "../../x:y:1=compileClasspath\n\
        a:b:../../etc=compileClasspath\n\
        a/b:c:1=compileClasspath\n\
        a:b\\c:1=compileClasspath\n\
        so:duas=compileClasspath\n\
        a:b:c:d=compileClasspath\n";
    let r = licencas_gradle_lockfile(lock.as_bytes(), None, &c);
    assert!(r.pacotes.is_empty(), "{:?}", r.pacotes);
    assert_eq!(r.fora_do_cache, 6);
}

#[test]
fn lockfile_gradle_sem_configuracao_e_formato_inesperado() {
    let t = TempDir::new().unwrap();
    let r = licencas_gradle_lockfile(b"org.x:a:1\n", None, &caches(&t));
    assert!(r.pacotes.is_empty());
    assert_eq!(r.fora_do_cache, 1);
}

const POM_RAIZ: &str = r#"<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>app</groupId><artifactId>meu</artifactId><version>3.1</version>
  <properties><lib.versao>2.0</lib.versao></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.m</groupId><artifactId>gerenciada</artifactId><version>7</version></dependency>
    <dependency><groupId>org.m</groupId><artifactId>so-gerenciada</artifactId><version>1</version></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.m</groupId><artifactId>literal</artifactId><version>1.0</version></dependency>
    <dependency><groupId>org.m</groupId><artifactId>prop</artifactId><version>${lib.versao}</version></dependency>
    <dependency><groupId>org.m</groupId><artifactId>gerenciada</artifactId></dependency>
    <dependency><groupId>org.m</groupId><artifactId>irmao</artifactId><version>${project.version}</version></dependency>
    <dependency><groupId>org.m</groupId><artifactId>teste</artifactId><version>1</version><scope>test</scope></dependency>
    <dependency><groupId>org.m</groupId><artifactId>provida</artifactId><version>1</version><scope>provided</scope></dependency>
    <dependency><groupId>org.m</groupId><artifactId>sistema</artifactId><version>1</version><scope>system</scope></dependency>
    <dependency><groupId>org.m</groupId><artifactId>intervalo</artifactId><version>[1.0,2.0)</version></dependency>
    <dependency><groupId>org.m</groupId><artifactId>solta</artifactId><version>${nao.existe}</version></dependency>
    <dependency><groupId>org.m</groupId><artifactId>semversao</artifactId></dependency>
  </dependencies>
  <build><plugins><plugin><groupId>org.p</groupId><artifactId>plugin</artifactId><version>1</version>
    <dependencies><dependency><groupId>org.p</groupId><artifactId>do-plugin</artifactId><version>1</version></dependency></dependencies>
  </plugin></plugins></build>
</project>"#;

#[test]
fn pom_xml_resolve_versoes_filtra_escopos_e_so_olha_as_diretas() {
    let t = TempDir::new().unwrap();
    for (a, v) in [
        ("literal", "1.0"),
        ("prop", "2.0"),
        ("gerenciada", "7"),
        ("irmao", "3.1"),
        // Estas não podem ser lidas nem contadas:
        ("teste", "1"),
        ("provida", "1"),
        ("sistema", "1"),
        ("do-plugin", "1"),
        ("so-gerenciada", "1"),
    ] {
        let g = if a == "do-plugin" { "org.p" } else { "org.m" };
        no_maven(&t, g, a, v, &pom_com_licenca("MIT", ""));
    }
    let r = licencas_pom_xml(POM_RAIZ.as_bytes(), &caches(&t)).unwrap();
    assert_eq!(r.fora_do_cache, 0);
    let nomes: Vec<(&str, &str, &str)> = r
        .pacotes
        .iter()
        .map(|(n, v, l)| (n.as_str(), v.as_str(), l.as_str()))
        .collect();
    assert_eq!(
        nomes,
        vec![
            ("org.m:literal", "1.0", "MIT"),
            ("org.m:prop", "2.0", "MIT"),
            ("org.m:gerenciada", "7", "MIT"),
            ("org.m:irmao", "3.1", "MIT"),
            // Intervalo, propriedade inexistente e sem versão: licença não lida.
            ("org.m:intervalo", "", ""),
            ("org.m:solta", "", ""),
            ("org.m:semversao", "", ""),
        ]
    );
}

#[test]
fn pom_xml_dependencia_fora_do_cache_e_contada() {
    let t = TempDir::new().unwrap();
    let pom = "<project><dependencies>\
        <dependency><groupId>zz.inventado</groupId><artifactId>nada</artifactId><version>9.9.9</version></dependency>\
        </dependencies></project>";
    let r = licencas_pom_xml(pom.as_bytes(), &caches(&t)).unwrap();
    assert!(r.pacotes.is_empty());
    assert_eq!(r.fora_do_cache, 1);
}

#[test]
fn pom_xml_procura_primeiro_no_maven_e_depois_no_gradle() {
    let t = TempDir::new().unwrap();
    no_maven(&t, "org.m", "a", "1", &pom_com_licenca("MIT", ""));
    no_gradle(&t, "org.m", "a", "1", &pom_com_licenca("Apache-2.0", ""));
    no_gradle(&t, "org.m", "so-gradle", "1", &pom_com_licenca("ISC", ""));
    let pom = "<project><dependencies>\
        <dependency><groupId>org.m</groupId><artifactId>a</artifactId><version>1</version></dependency>\
        <dependency><groupId>org.m</groupId><artifactId>so-gradle</artifactId><version>1</version></dependency>\
        </dependencies></project>";
    let r = licencas_pom_xml(pom.as_bytes(), &caches(&t)).unwrap();
    assert_eq!(r.pacotes[0].2, "MIT");
    assert_eq!(r.pacotes[1].2, "ISC");
}

#[test]
fn pom_xml_invalido_ou_com_dtd_e_erro() {
    let t = TempDir::new().unwrap();
    let c = caches(&t);
    assert!(licencas_pom_xml(b"<project><dependencies>", &c).is_err());
    assert!(licencas_pom_xml(b"nao e xml", &c).is_err());
    assert!(licencas_pom_xml(b"<outro/>", &c).is_err());
    assert!(licencas_pom_xml(&[0xff, 0xfe, 0x00], &c).is_err());
    let xxe = "<?xml version=\"1.0\"?><!DOCTYPE project [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>\
        <project><dependencies><dependency><groupId>&e;</groupId><artifactId>a</artifactId>\
        <version>1</version></dependency></dependencies></project>";
    assert!(licencas_pom_xml(xxe.as_bytes(), &c).is_err());
}

#[test]
fn propriedade_que_se_referencia_nao_trava_nem_estoura() {
    let t = TempDir::new().unwrap();
    let pom = "<project><properties><a>${a}${a}</a></properties><dependencies>\
        <dependency><groupId>g</groupId><artifactId>x</artifactId><version>${a}</version></dependency>\
        </dependencies></project>";
    let r = licencas_pom_xml(pom.as_bytes(), &caches(&t)).unwrap();
    assert_eq!(r.fora_do_cache, 0);
    assert_eq!(
        r.pacotes,
        vec![("g:x".to_string(), String::new(), String::new())]
    );
}

#[test]
fn pom_gpl2_com_classpath_exception_nao_e_copyleft_forte() {
    let t = TempDir::new().unwrap();
    no_gradle(&t, "org.x", "cpe", "1", &pom_com_licenca("GPL2 w/ CPE", ""));
    let c = caches(&t);
    let l = licenca_do_pom(&c, "org.x", "cpe", "1", true).unwrap();
    assert_eq!(l, "GPL-2.0-only WITH Classpath-exception-2.0");
    assert_eq!(copyleft_forte(&l), Some(false));
    let r = licencas_gradle_lockfile(b"org.x:cpe:1=compileClasspath\n", None, &c);
    assert_eq!(r.pacotes.len(), 1);
    assert_eq!(copyleft_forte(&r.pacotes[0].2), Some(false));
}

// ---- Task 4: licenças de dependências Cargo --------------------------------------------------------

/// Guarda o `Cargo.toml` de um crate em `registry/src` (com a licença, se houver).
fn no_cargo(t: &TempDir, nome: &str, versao: &str, licenca: Option<&str>) {
    let lic = licenca
        .map(|l| format!("license = \"{l}\"\n"))
        .unwrap_or_default();
    escrever(
        &t.path()
            .join("cargo/registry/src/index.crates.io-abc")
            .join(format!("{nome}-{versao}"))
            .join("Cargo.toml"),
        format!("[package]\nname = \"{nome}\"\nversion = \"{versao}\"\n{lic}").as_bytes(),
    );
}

const REGISTRO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn entrada_lock(nome: &str, versao: &str, fonte: Option<&str>, deps: &[&str]) -> String {
    let mut s = format!("[[package]]\nname = \"{nome}\"\nversion = \"{versao}\"\n");
    if let Some(f) = fonte {
        s.push_str(&format!("source = \"{f}\"\n"));
    }
    if !deps.is_empty() {
        let l: Vec<String> = deps.iter().map(|d| format!("\"{d}\"")).collect();
        s.push_str(&format!("dependencies = [{}]\n", l.join(", ")));
    }
    s.push('\n');
    s
}

fn lock_de(entradas: &[String]) -> Vec<u8> {
    format!("version = 3\n\n{}", entradas.concat()).into_bytes()
}

fn nomes(r: &repoguard::conectores::licenses::LidasDoCache) -> Vec<&str> {
    r.pacotes.iter().map(|p| p.0.as_str()).collect()
}

#[test]
fn cargo_so_dependencias_de_producao_dos_membros() {
    let t = TempDir::new().unwrap();
    for (n, l) in [
        ("ok-crate", "MIT"),
        ("real-gpl", "GPL-3.0"),
        ("dev-gpl", "GPL-3.0"),
        ("build-gpl", "GPL-3.0"),
        ("alvo-mit", "MIT"),
        ("trans-gpl", "GPL-3.0-only"),
    ] {
        no_cargo(&t, n, "1.0.0", Some(l));
    }
    let manifesto = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n\
        [dependencies]\nok-crate = \"1\"\nrenomeada = { package = \"real-gpl\", version = \"1\" }\n\n\
        [dev-dependencies]\ndev-gpl = \"1\"\n\n[build-dependencies]\nbuild-gpl = \"1\"\n\n\
        [target.'cfg(unix)'.dependencies]\nalvo-mit = \"1\"\n";
    let lock = lock_de(&[
        entrada_lock(
            "app",
            "0.1.0",
            None,
            &[
                "ok-crate 1.0.0",
                "real-gpl",
                "dev-gpl",
                "build-gpl",
                "alvo-mit",
            ],
        ),
        entrada_lock("ok-crate", "1.0.0", Some(REGISTRO), &["trans-gpl"]),
        entrada_lock("real-gpl", "1.0.0", Some(REGISTRO), &[]),
        entrada_lock("dev-gpl", "1.0.0", Some(REGISTRO), &[]),
        entrada_lock("build-gpl", "1.0.0", Some(REGISTRO), &[]),
        entrada_lock("alvo-mit", "1.0.0", Some(REGISTRO), &[]),
        entrada_lock("trans-gpl", "1.0.0", Some(REGISTRO), &[]),
    ]);
    let r = licencas_cargo(&lock, &[manifesto.as_bytes().to_vec()], &caches(&t)).unwrap();
    assert_eq!(
        nomes(&r),
        vec!["alvo-mit", "ok-crate", "real-gpl", "trans-gpl"]
    );
    assert_eq!(r.fora_do_cache, 0);
    let gpl: Vec<&str> = r
        .pacotes
        .iter()
        .filter(|p| copyleft_forte(&p.2) == Some(true))
        .map(|p| p.0.as_str())
        .collect();
    assert_eq!(gpl, vec!["real-gpl", "trans-gpl"]);
}

#[test]
fn cargo_licenca_com_barra_vira_or_e_sem_licenca_fica_vazia() {
    let t = TempDir::new().unwrap();
    no_cargo(&t, "dupla", "1.0.0", Some("MIT/Apache-2.0"));
    no_cargo(&t, "sem-licenca", "1.0.0", None);
    escrever(
        &t.path()
            .join("cargo/registry/src/index.crates.io-abc/so-arquivo-1.0.0/Cargo.toml"),
        b"[package]\nname = \"so-arquivo\"\nlicense-file = \"LICENSE\"\n",
    );
    let lock = lock_de(&[
        entrada_lock(
            "app",
            "0.1.0",
            None,
            &["dupla", "sem-licenca", "so-arquivo"],
        ),
        entrada_lock("dupla", "1.0.0", Some(REGISTRO), &[]),
        entrada_lock("sem-licenca", "1.0.0", Some(REGISTRO), &[]),
        entrada_lock("so-arquivo", "1.0.0", Some(REGISTRO), &[]),
    ]);
    let r = licencas_cargo(&lock, &[], &caches(&t)).unwrap();
    assert_eq!(
        r.pacotes,
        vec![
            (
                "dupla".to_string(),
                "1.0.0".to_string(),
                "MIT OR Apache-2.0".to_string()
            ),
            (
                "sem-licenca".to_string(),
                "1.0.0".to_string(),
                String::new()
            ),
            ("so-arquivo".to_string(), "1.0.0".to_string(), String::new()),
        ]
    );
}

#[test]
fn cargo_git_nao_le_e_fora_do_cache_e_contado_sem_duplicar() {
    let t = TempDir::new().unwrap();
    let lock = lock_de(&[
        entrada_lock(
            "app",
            "0.1.0",
            None,
            &[
                "de-git",
                "zz-inventado-nada 9.9.9",
                "zz-inventado-nada 8.0.0",
            ],
        ),
        entrada_lock(
            "de-git",
            "0.3.0",
            Some("git+https://example.com/x.git#abc"),
            &[],
        ),
        entrada_lock("zz-inventado-nada", "9.9.9", Some(REGISTRO), &[]),
        entrada_lock("zz-inventado-nada", "8.0.0", Some(REGISTRO), &[]),
    ]);
    let r = licencas_cargo(&lock, &[], &caches(&t)).unwrap();
    assert_eq!(
        r.pacotes,
        vec![("de-git".to_string(), "0.3.0".to_string(), String::new())]
    );
    assert_eq!(r.fora_do_cache, 2);
}

#[test]
fn cargo_membro_sem_manifesto_segue_todas_as_arestas() {
    let t = TempDir::new().unwrap();
    no_cargo(&t, "a", "1.0.0", Some("MIT"));
    no_cargo(&t, "b", "1.0.0", Some("GPL-3.0"));
    let lock = lock_de(&[
        entrada_lock("app", "0.1.0", None, &["a", "b"]),
        entrada_lock("a", "1.0.0", Some(REGISTRO), &[]),
        entrada_lock("b", "1.0.0", Some(REGISTRO), &[]),
    ]);
    // Sem `Cargo.toml` do membro: todas as arestas valem.
    let r = licencas_cargo(&lock, &[], &caches(&t)).unwrap();
    assert_eq!(nomes(&r), vec!["a", "b"]);
    // Manifesto de outro pacote não diz nada sobre `app`.
    let outro = b"[package]\nname = \"outro\"\n\n[dependencies]\na = \"1\"\n".to_vec();
    let r = licencas_cargo(&lock, &[outro], &caches(&t)).unwrap();
    assert_eq!(nomes(&r), vec!["a", "b"]);
    // Com o manifesto do membro, só o que ele declara em produção.
    let meu = b"[package]\nname = \"app\"\n\n[dependencies]\na = \"1\"\n\n[dev-dependencies]\nb = \"1\"\n"
        .to_vec();
    let r = licencas_cargo(&lock, &[meu], &caches(&t)).unwrap();
    assert_eq!(nomes(&r), vec!["a"]);
}

#[test]
fn cargo_le_o_crate_empacotado_quando_nao_ha_codigo_extraido() {
    let t = TempDir::new().unwrap();
    escrever(
        &t.path()
            .join("cargo/registry/cache/index.crates.io-abc/emp-1.0.0.crate"),
        &crate_tar_gz(
            "emp-1.0.0",
            b"[package]\nname = \"emp\"\nlicense = \"AGPL-3.0\"\n",
        ),
    );
    let lock = lock_de(&[
        entrada_lock("app", "0.1.0", None, &["emp"]),
        entrada_lock("emp", "1.0.0", Some("sparse+https://index.crates.io/"), &[]),
    ]);
    let r = licencas_cargo(&lock, &[], &caches(&t)).unwrap();
    assert_eq!(
        r.pacotes,
        vec![(
            "emp".to_string(),
            "1.0.0".to_string(),
            "AGPL-3.0".to_string()
        )]
    );
}

#[test]
fn cargo_lock_invalido_e_erro() {
    let t = TempDir::new().unwrap();
    let c = caches(&t);
    assert!(licencas_cargo(b"x", &[], &c).is_err());
    assert!(licencas_cargo(&[0xff, 0xfe], &[], &c).is_err());
    assert!(licencas_cargo(b"package = 3\n", &[], &c).is_err());
    let vazio = licencas_cargo(b"version = 3\n", &[], &c).unwrap();
    assert!(vazio.pacotes.is_empty());
    assert_eq!(vazio.fora_do_cache, 0);
}

/// Dependência renomeada no `[workspace.dependencies]` e usada com `workspace = true`: o nome no lock é o
/// do `package`, e a crate (com a subárvore) não pode sumir.
#[test]
fn cargo_dependencia_renomeada_no_workspace_e_seguida() {
    let t = TempDir::new().unwrap();
    for (n, l) in [
        ("gpl-crate", "GPL-3.0"),
        ("trans", "MIT"),
        ("dev-gpl", "GPL-3.0"),
    ] {
        no_cargo(&t, n, "1.0.0", Some(l));
    }
    let lock = lock_de(&[
        entrada_lock("app", "0.1.0", None, &["gpl-crate", "dev-gpl"]),
        entrada_lock("gpl-crate", "1.0.0", Some(REGISTRO), &["trans"]),
        entrada_lock("trans", "1.0.0", Some(REGISTRO), &[]),
        entrada_lock("dev-gpl", "1.0.0", Some(REGISTRO), &[]),
    ]);
    let raiz = b"[workspace]\nmembers = [\"app\"]\n\n[workspace.dependencies]\nx = { package = \"gpl-crate\", version = \"1\" }\n".to_vec();
    let membro = b"[package]\nname = \"app\"\n\n[dependencies]\nx = { workspace = true }\n\n[dev-dependencies]\ndev-gpl = \"1\"\n".to_vec();
    let r = licencas_cargo(&lock, &[raiz.clone(), membro.clone()], &caches(&t)).unwrap();
    assert_eq!(nomes(&r), vec!["gpl-crate", "trans"]);
    // Chave que nenhum `[workspace.dependencies]` tem: segue todas as arestas do membro.
    let r = licencas_cargo(&lock, std::slice::from_ref(&membro), &caches(&t)).unwrap();
    assert_eq!(nomes(&r), vec!["dev-gpl", "gpl-crate", "trans"]);
    // Manifestos que discordam sobre a chave: idem.
    let outra = b"[workspace.dependencies]\nx = \"1\"\n".to_vec();
    let r = licencas_cargo(&lock, &[raiz, outra, membro], &caches(&t)).unwrap();
    assert_eq!(nomes(&r), vec!["dev-gpl", "gpl-crate", "trans"]);
}

/// Um `Cargo.toml` que não se lê pode ser o que manda: nenhuma aresta é filtrada.
#[test]
fn cargo_manifesto_invalido_segue_todas_as_arestas() {
    let t = TempDir::new().unwrap();
    no_cargo(&t, "a", "1.0.0", Some("MIT"));
    no_cargo(&t, "b", "1.0.0", Some("GPL-3.0"));
    let lock = lock_de(&[
        entrada_lock("app", "0.1.0", None, &["a", "b"]),
        entrada_lock("a", "1.0.0", Some(REGISTRO), &[]),
        entrada_lock("b", "1.0.0", Some(REGISTRO), &[]),
    ]);
    // Um homônimo legível não pode esconder a dependência do membro cujo manifesto está quebrado.
    let homonimo = b"[package]\nname = \"app\"\n\n[dependencies]\na = \"1\"\n".to_vec();
    let quebrado = b"[package\nname = \"app\"\n".to_vec();
    let r = licencas_cargo(&lock, &[homonimo, quebrado], &caches(&t)).unwrap();
    assert_eq!(nomes(&r), vec!["a", "b"]);
}

/// Um lock hostil (milhares de pacotes homônimos e muitas arestas iguais) não pode custar o produto das
/// duas contagens.
#[test]
fn cargo_lock_com_milhares_de_homonimos_e_rapido() {
    let t = TempDir::new().unwrap();
    let arestas = vec!["a"; 100_000];
    let mut entradas = vec![entrada_lock("app", "0.1.0", None, &arestas)];
    entradas.extend((0..20_000).map(|_| entrada_lock("a", "1.0.0", Some(REGISTRO), &[])));
    let lock = lock_de(&entradas);
    let inicio = std::time::Instant::now();
    let r = licencas_cargo(&lock, &[], &caches(&t)).unwrap();
    assert_eq!(r.fora_do_cache, 1);
    assert!(
        inicio.elapsed() < std::time::Duration::from_secs(8),
        "{:?}",
        inicio.elapsed()
    );
}

/// Só é de teste a configuração em que `test` é uma palavra inteira do nome em camelCase: variantes como
/// `testnet`, `latest` e `contest` são de produção.
#[test]
fn configuracao_de_teste_so_pela_palavra_inteira() {
    let t = TempDir::new().unwrap();
    no_gradle(&t, "org.x", "a", "1", &pom_com_licenca("MIT", ""));
    let c = caches(&t);
    let lidas = |conf: &str| {
        let lock = format!("org.x:a:1={conf}\n");
        licencas_gradle_lockfile(lock.as_bytes(), None, &c)
            .pacotes
            .len()
    };
    for conf in [
        "testnetReleaseRuntimeClasspath",
        "latestRuntimeClasspath",
        "contestReleaseCompileClasspath",
        "attestationRuntimeClasspath",
        "integrationtestRuntimeClasspath",
    ] {
        assert_eq!(lidas(conf), 1, "{conf}");
    }
    for conf in [
        "testRuntimeClasspath",
        "testCompileClasspath",
        "debugUnitTestRuntimeClasspath",
        "debugAndroidTestCompileClasspath",
        "androidTestRuntimeClasspath",
        "integrationTestRuntimeClasspath",
        "testFixturesRuntimeClasspath",
    ] {
        assert_eq!(lidas(conf), 0, "{conf}");
    }
}
