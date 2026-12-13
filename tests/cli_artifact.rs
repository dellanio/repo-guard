//! `repoguard artifact check` pela linha de comando, só com arquivos locais montados no teste (sem
//! rede). O caminho `--github` é coberto em `v_android_artifact.rs` com o cliente falso.

mod comum;

use assert_cmd::Command;
use comum::android::*;
use serde_json::Value;
use std::path::Path;

fn rg(dir: &Path) -> Command {
    let mut c = comum::repoguard();
    c.current_dir(dir)
        .env("REPOGUARD_DENYLIST", dir.join("nao-existe-denylist.yml"))
        // Nenhum apksigner da máquina entra no teste.
        .env("PATH", "")
        .env_remove("ANDROID_HOME")
        .env_remove("ANDROID_SDK_ROOT")
        .env_remove("JAVA_HOME")
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN");
    c
}

fn texto(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn apk_de_debug_sai_com_1_e_lista_as_criticas() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join("app-release.apk"),
        apk(
            &manifesto(Some(true), Some(true)),
            "Android Debug",
            true,
            false,
        ),
    )
    .unwrap();
    let s = rg(d.path())
        .args(["artifact", "check", "app-release.apk", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(s.status.code(), Some(1), "{}", texto(&s.stderr));
    let v: Value = serde_json::from_str(&texto(&s.stdout)).unwrap();
    let mut regras: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["rule"].as_str().unwrap())
        .collect();
    regras.sort();
    assert_eq!(
        regras,
        [
            "android-artifact.allow-backup",
            "android-artifact.debug-certificate",
            "android-artifact.debuggable",
            "android-artifact.missing-v2-v3-signature",
        ]
    );
    let validadores: Vec<&str> = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap())
        .collect();
    assert_eq!(validadores, ["android-artifact"]);
    // O caminho local nunca aparece; só o nome do arquivo.
    assert!(!texto(&s.stdout).contains(&*d.path().to_string_lossy()));
}

#[test]
fn aab_limpo_fica_nao_verificado_pela_assinatura_e_texto_nos_idiomas() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join("app.aab"),
        aab(&manifesto(Some(false), Some(false)), "Loja"),
    )
    .unwrap();
    let s = rg(d.path())
        .args(["artifact", "check", "app.aab", "--profile", "production"])
        .output()
        .unwrap();
    assert_eq!(s.status.code(), Some(2), "{}", texto(&s.stdout));
    assert!(texto(&s.stdout).contains("signature not cryptographically verified"));
    let s = rg(d.path())
        .args(["--lang", "pt-BR", "artifact", "check", "app.aab"])
        .output()
        .unwrap();
    assert!(
        texto(&s.stdout).contains("assinatura não verificada criptograficamente"),
        "{}",
        texto(&s.stdout)
    );
}

#[test]
fn entrada_invalida_e_erro_de_uso() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("x.zip"), b"PK").unwrap();
    for args in [
        vec!["artifact", "check"],
        vec!["artifact", "check", "x.zip"],
        vec!["artifact", "check", "nao-existe.apk"],
    ] {
        let s = rg(d.path()).args(&args).output().unwrap();
        assert_eq!(s.status.code(), Some(3), "{args:?}");
        assert!(!texto(&s.stderr).is_empty());
    }
}

#[test]
fn apk_ilegivel_nunca_sai_com_0() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("ruim.apk"), b"nada").unwrap();
    let s = rg(d.path())
        .args(["artifact", "check", "ruim.apk"])
        .output()
        .unwrap();
    assert_eq!(s.status.code(), Some(2), "{}", texto(&s.stdout));
}

#[test]
fn doctor_mostra_o_apksigner_opcional() {
    let d = tempfile::tempdir().unwrap();
    let s = rg(d.path())
        .env("REPOGUARD_TOOLS_DIR", d.path().join("ferramentas"))
        .arg("doctor")
        .output()
        .unwrap();
    let out = texto(&s.stdout);
    assert!(
        out.contains("apksigner (optional, android-artifact): not found"),
        "{out}"
    );
    // Com um SDK falso, o caminho aparece (no Windows, só com o jar e o Java).
    let bt = d.path().join("sdk/build-tools/35.0.0");
    std::fs::create_dir_all(bt.join("lib")).unwrap();
    std::fs::write(bt.join("apksigner"), b"").unwrap();
    std::fs::write(bt.join("apksigner.bat"), b"").unwrap();
    std::fs::write(bt.join("lib/apksigner.jar"), b"").unwrap();
    std::fs::create_dir_all(d.path().join("jdk/bin")).unwrap();
    std::fs::write(d.path().join("jdk/bin/java.exe"), b"").unwrap();
    let s = rg(d.path())
        .env("REPOGUARD_TOOLS_DIR", d.path().join("ferramentas"))
        .env("ANDROID_HOME", d.path().join("sdk"))
        .env("JAVA_HOME", d.path().join("jdk"))
        .arg("doctor")
        .output()
        .unwrap();
    let out = texto(&s.stdout);
    let linha = out
        .lines()
        .find(|l| l.starts_with("apksigner"))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(linha.contains("35.0.0"), "{linha}");
}
