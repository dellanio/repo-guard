//! Conectores Android pela CLI: a senha de assinatura plantada nunca aparece no relatório (§6,
//! "Mascaramento"), em nenhum dos três formatos.

mod comum;

use comum::RepoTeste;

/// Senha falsa, montada aqui para não existir como literal no fonte.
fn senha() -> String {
    ["Cli", "Sup3r", "Segr", "edo", "!77"].concat()
}

#[test]
fn senha_de_assinatura_mascarada_nos_tres_formatos() {
    let p = senha();
    let r = RepoTeste::novo();
    r.escrever(
        "app/build.gradle.kts",
        format!(
            "plugins {{ id(\"com.android.application\") }}\nandroid {{\n    defaultConfig {{ targetSdk = 35 }}\n    \
             signingConfigs {{\n        create(\"release\") {{\n            storePassword = \"{p}\"\n            \
             keyPassword = System.getenv(\"KP\") ?: \"{p}\"\n        }}\n    }}\n    \
             buildTypes {{ release {{ isMinifyEnabled = true }} }}\n}}\n"
        ),
    );
    r.escrever(
        "app/src/main/AndroidManifest.xml",
        "<manifest><application android:label=\"x\"/></manifest>\n",
    );
    r.commit("base");
    let vazia = tempfile::tempdir().unwrap();
    for formato in ["text", "json", "markdown"] {
        let o = comum::repoguard()
            .current_dir(r.caminho())
            .env(
                "REPOGUARD_DENYLIST",
                r.caminho().join("nao-existe-denylist.yml"),
            )
            .env("REPOGUARD_TOOLS_DIR", vazia.path())
            .args(["scan", "--format", formato])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&o.stdout);
        let e = String::from_utf8_lossy(&o.stderr);
        assert!(s.contains("signing-password-in-git"), "{formato}: {s}");
        assert!(s.contains("[REDACTED:storePassword]"), "{formato}: {s}");
        assert!(s.contains("[REDACTED:keyPassword]"), "{formato}: {s}");
        assert!(!s.contains(&p) && !e.contains(&p), "{formato} vaza a senha");
    }
}
