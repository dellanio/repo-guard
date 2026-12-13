//! Conector `android-build` (Plano 2e-1): heurística sobre `build.gradle(.kts)`, sem executar o Gradle.
//!
//! As senhas de assinatura dos casos são montadas em tempo de execução: o repo-guard se varre e nenhum
//! literal acusável pode estar no código-fonte.

use repoguard::conectores::android_build::PISO_TARGET_SDK_PLAY;
use repoguard::conectores::{AndroidBuild, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Critica, Perfil, Visibilidade};
use repoguard::stack::{self, Stack};
use repoguard::validador::{Contexto, Estado, SaidaValidador, Validador, esperado};
use std::fs;
use tempfile::TempDir;

const KTS: &str = "app/build.gradle.kts";
const GROOVY: &str = "app/build.gradle";

fn rodar(arquivos: &[(&str, &str)]) -> SaidaValidador {
    let d = TempDir::new().unwrap();
    let mut caminhos = Vec::new();
    for (rel, conteudo) in arquivos {
        let p = d.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, conteudo).unwrap();
        caminhos.push(rel.to_string());
    }
    caminhos.sort();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), caminhos, vec![]);
    let ctx = Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    AndroidBuild.executar(&ctx).unwrap()
}

/// Senha falsa, montada aqui para não existir como literal no fonte.
fn senha() -> String {
    ["Sup3r", "Segr", "edo", "!42"].concat()
}

fn kts(release: &str, extra: &str) -> String {
    format!(
        "plugins {{\n    id(\"com.android.application\")\n}}\n\nandroid {{\n    defaultConfig {{\n        \
         targetSdk = 35\n    }}\n    buildTypes {{\n        release {{\n{release}\n        }}\n    }}\n\
         {extra}\n}}\n"
    )
}

fn regras<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

const MINIFY: &str = "android-build.no-minify";
const SENHA: &str = "android-build.signing-password-in-git";
const TARGET: &str = "android-build.old-target-sdk";
const LINT: &str = "android-build.lint-abort-disabled";

#[test]
fn registrado_ativo_e_piso() {
    assert!(todos().iter().any(|x| x.id() == "android-build"));
    let e = esperado("android-build").unwrap();
    assert_eq!(e.estado, Estado::Ativo);
    assert_eq!(e.stack, Some(Stack::Android));
    // O piso do Play muda todo ano: a troca tem de ser consciente.
    assert_eq!(PISO_TARGET_SDK_PLAY, 35);
}

#[test]
fn limpo_nao_acusa() {
    let g = kts(
        "            isMinifyEnabled = true",
        "    lint {\n        abortOnError = true\n    }",
    );
    let s = rodar(&[(KTS, &g)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn minify_falso_ausente_variavel() {
    // KTS falso.
    let s = rodar(&[(KTS, &kts("            isMinifyEnabled = false", ""))]);
    let m = regras(&s, MINIFY);
    assert_eq!(m.len(), 1, "{:?}", s.criticas);
    assert_eq!(m[0].local.linha, Some(11));
    assert_eq!(m[0].evidencia.em(Idioma::En), "isMinifyEnabled = false");

    // Groovy falso, com `getByName`.
    let g = "apply plugin: 'com.android.application'\nandroid {\n  defaultConfig { targetSdkVersion 35 }\n  \
             buildTypes {\n    getByName('release') {\n      minifyEnabled false\n    }\n  }\n}\n";
    let s = rodar(&[(GROOVY, g)]);
    assert_eq!(regras(&s, MINIFY).len(), 1, "{:?}", s.criticas);

    // Ausente no release: o padrão do AGP é desligado.
    let s = rodar(&[(KTS, &kts("            signingConfig = null", ""))]);
    let m = regras(&s, MINIFY);
    assert_eq!(m.len(), 1);
    assert_eq!(
        m[0].evidencia.codigo(),
        Some("android-build.minify_not_set")
    );

    // Variável: `not_verified`, nunca crítica nem ok.
    let s = rodar(&[(KTS, &kts("            isMinifyEnabled = minificar", ""))]);
    assert!(regras(&s, MINIFY).is_empty());
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "android-build.not_literal")
    );

    // Debug com minify falso não importa.
    let g = kts(
        "            isMinifyEnabled = true",
        "    buildTypes { debug { isMinifyEnabled = false } }",
    );
    assert!(rodar(&[(KTS, &g)]).criticas.is_empty());

    // Comentado não conta.
    let s = rodar(&[(
        KTS,
        &kts(
            "            // isMinifyEnabled = false\n            isMinifyEnabled = true",
            "",
        ),
    )]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn app_sem_release_e_biblioteca() {
    let g = "plugins { id(\"com.android.application\") }\nandroid {\n  defaultConfig { targetSdk = 35 }\n}\n";
    let s = rodar(&[(KTS, g)]);
    assert!(s.criticas.is_empty());
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "android-build.not_declared"),
        "{:?}",
        s.nao_verificados
    );
    // Biblioteca: minify e targetSdk não são julgados.
    let g = "plugins { id(\"com.android.library\") }\nandroid {\n  defaultConfig { targetSdk = 21 }\n  \
             buildTypes { release { isMinifyEnabled = false } }\n}\n";
    let s = rodar(&[
        ("lib/build.gradle.kts", g),
        ("app/src/main/AndroidManifest.xml", "<manifest/>"),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty());
}

#[test]
fn senha_literal_mascarada() {
    let p = senha();
    // KTS
    let extra = format!(
        "    signingConfigs {{\n        create(\"release\") {{\n            storeFile = file(\"k.jks\")\n            \
         storePassword = \"{p}\"\n            keyAlias = \"a\"\n            keyPassword = \"{p}\"\n        }}\n    }}"
    );
    let g = kts("            isMinifyEnabled = true", &extra);
    let s = rodar(&[(KTS, &g)]);
    let c = regras(&s, SENHA);
    assert_eq!(c.len(), 2, "{:?}", s.criticas);
    let ev: Vec<String> = c.iter().map(|c| c.evidencia.em(Idioma::En)).collect();
    assert!(
        ev.contains(&"[REDACTED:storePassword]".to_string()),
        "{ev:?}"
    );
    assert!(ev.contains(&"[REDACTED:keyPassword]".to_string()), "{ev:?}");
    for x in &s.criticas {
        for i in [Idioma::En, Idioma::PtBr] {
            assert!(!x.evidencia.em(i).contains(&p));
        }
    }
    // Groovy, palavra separada por espaço e `setKeyPassword`.
    let g = format!(
        "apply plugin: 'com.android.application'\nandroid {{\n  defaultConfig {{ targetSdkVersion 35 }}\n  \
         signingConfigs {{\n    release {{\n      storePassword '{p}'\n      setKeyPassword(\"{p}\")\n    }}\n  }}\n  \
         buildTypes {{ release {{ minifyEnabled true }} }}\n}}\n"
    );
    let s = rodar(&[(GROOVY, &g)]);
    assert_eq!(regras(&s, SENHA).len(), 2, "{:?}", s.criticas);
}

#[test]
fn senha_de_fora_nao_acusa() {
    let extra = "    signingConfigs {\n        create(\"release\") {\n            \
                 storePassword = System.getenv(\"STORE_PASS\")\n            \
                 keyPassword = providers.gradleProperty(\"kp\").get()\n            \
                 storePassword = keystoreProperties[\"storePassword\"] as String\n            \
                 keyPassword = \"${System.getenv(\"KP\")}\"\n            storePassword = \"\"\n        }\n    }\n    \
                 signingConfigs { getByName(\"debug\") { storePassword = \"android\" } }";
    let g = kts("            isMinifyEnabled = true", extra);
    let s = rodar(&[(KTS, &g)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn target_sdk_antigo_e_nao_resolvido() {
    let g =
        kts("            isMinifyEnabled = true", "").replace("targetSdk = 35", "targetSdk = 34");
    let s = rodar(&[(KTS, &g)]);
    let t = regras(&s, TARGET);
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].local.linha, Some(7));
    assert_eq!(
        t[0].evidencia.codigo(),
        Some("android-build.target_sdk_below_floor")
    );
    // Groovy com sabores: cada literal abaixo do piso.
    let g = "apply plugin: \"com.android.application\"\nandroid {\n  defaultConfig { targetSdkVersion 33 }\n  \
             productFlavors { velho { targetSdkVersion(30) } }\n  buildTypes { release { minifyEnabled true } }\n}\n";
    let s = rodar(&[(GROOVY, g)]);
    assert_eq!(regras(&s, TARGET).len(), 2, "{:?}", s.criticas);
    // Catálogo de versões: `not_verified`.
    let g = kts("            isMinifyEnabled = true", "").replace(
        "targetSdk = 35",
        "targetSdk = libs.versions.targetSdk.get().toInt()",
    );
    let s = rodar(&[(KTS, &g)]);
    assert!(regras(&s, TARGET).is_empty());
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "android-build.not_literal")
    );
    // Ausente no app: `not_verified`.
    let g = kts("            isMinifyEnabled = true", "").replace("targetSdk = 35", "");
    let s = rodar(&[(KTS, &g)]);
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "android-build.not_declared")
    );
}

#[test]
fn lint_desligado() {
    for (extra, n) in [
        ("    lint {\n        abortOnError = false\n    }", 1),
        ("    lint {\n        checkReleaseBuilds = false\n    }", 1),
        (
            "    lintOptions {\n        abortOnError false\n        checkReleaseBuilds false\n    }",
            2,
        ),
        ("    lint { isAbortOnError = false }", 1),
        (
            "    lint { abortOnError = true\n checkReleaseBuilds = true }",
            0,
        ),
    ] {
        let g = kts("            isMinifyEnabled = true", extra);
        let s = rodar(&[(KTS, &g)]);
        assert_eq!(regras(&s, LINT).len(), n, "{extra}: {:?}", s.criticas);
    }
}

#[test]
fn pasta_gerada_fica_fora() {
    let g = kts("            isMinifyEnabled = false", "");
    let s = rodar(&[
        ("app/build/tmp/build.gradle.kts", &g),
        (KTS, &kts("            isMinifyEnabled = true", "")),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn mensagens_nos_cinco_idiomas() {
    let g = kts("", "").replace("targetSdk = 35", "targetSdk = 30");
    let s = rodar(&[(KTS, &g)]);
    assert!(s.criticas.len() >= 2);
    for c in &s.criticas {
        for i in [
            Idioma::En,
            Idioma::PtBr,
            Idioma::Es,
            Idioma::Fr,
            Idioma::ZhCn,
        ] {
            let t = c.evidencia.em(i);
            assert!(!t.is_empty() && !t.contains("android-build."), "{t}");
        }
    }
}

/// O núcleo deixa a stack a cargo do `aplica` de um conector implementado: sem a stack Android, não roda.
#[test]
fn nao_aplica_sem_stack_android() {
    let d = TempDir::new().unwrap();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec![], vec![]);
    let ctx = Contexto {
        stacks: vec![Stack::Jvm],
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    assert!(!AndroidBuild.aplica(&ctx));
}
