//! Conector `android-build` (Plano 2e-1): heurística sobre `build.gradle(.kts)`, sem executar o Gradle.
//!
//! As senhas de assinatura dos casos são montadas em tempo de execução: o repo-guard se varre e nenhum
//! literal acusável pode estar no código-fonte.

use repoguard::conectores::android_build::PISO_TARGET_SDK_PLAY;
use repoguard::conectores::{AndroidBuild, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::{Idioma, t};
use repoguard::modelo::{Critica, Perfil, Visibilidade};
use repoguard::stack::{self, Stack};
use repoguard::validador::{Contexto, Estado, SaidaValidador, Validador, esperado};
use std::fs;
use tempfile::TempDir;

const KTS: &str = "app/build.gradle.kts";
const GROOVY: &str = "app/build.gradle";

fn rodar(arquivos: &[(&str, &str)]) -> SaidaValidador {
    let (_d, ctx) = contexto(arquivos);
    AndroidBuild.executar(&ctx).unwrap()
}

fn contexto(arquivos: &[(&str, &str)]) -> (TempDir, Contexto) {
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
    (d, ctx)
}

/// Roda o validador e mede só a varredura (sem escrever os arquivos nem detectar a stack).
fn rodar_medindo(arquivos: &[(&str, &str)]) -> (SaidaValidador, std::time::Duration) {
    let (_d, ctx) = contexto(arquivos);
    let inicio = std::time::Instant::now();
    let s = AndroidBuild.executar(&ctx).unwrap();
    (s, inicio.elapsed())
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

fn nv_textos(s: &SaidaValidador) -> Vec<String> {
    s.nao_verificados
        .iter()
        .map(|n| format!("{} | {}", n.o_que.em(Idioma::En), t(Idioma::En, &n.motivo)))
        .collect()
}

/// I-1: o plugin de app aplicado por alias ou id com "application" no nome conta como app.
#[test]
fn app_por_alias_ou_id_de_convencao() {
    // Modelo do assistente KMP.
    let g = "plugins {\n    alias(libs.plugins.kotlinMultiplatform)\n    alias(libs.plugins.androidApplication)\n}\n\
             android {\n    defaultConfig { targetSdk = 33 }\n    buildTypes {\n        getByName(\"release\") {\n            \
             isMinifyEnabled = false\n        }\n    }\n}\n";
    let s = rodar(&[("composeApp/build.gradle.kts", g)]);
    assert_eq!(regras(&s, MINIFY).len(), 1, "{:?}", s.criticas);
    assert_eq!(regras(&s, TARGET).len(), 1, "{:?}", s.criticas);
    // Estilo nowinandroid (convention plugin).
    let g = "plugins {\n    alias(libs.plugins.nowinandroid.android.application)\n}\nandroid {\n    defaultConfig { targetSdk = 35 }\n    \
             buildTypes {\n        release {\n            isMinifyEnabled = false\n        }\n    }\n}\n";
    let s = rodar(&[(KTS, g)]);
    assert_eq!(regras(&s, MINIFY).len(), 1, "{:?}", s.criticas);
    // Id Groovy de convenção e o catálogo com hífen.
    let g = "plugins {\n    id 'androidApplication'\n}\nandroid {\n  defaultConfig { targetSdkVersion 35 }\n  \
             buildTypes { release { minifyEnabled false } }\n}\n";
    assert_eq!(regras(&rodar(&[(GROOVY, g)]), MINIFY).len(), 1);
    // A raiz que só declara o plugin (`apply false`) não é módulo de app, e o `application` da JVM também não.
    let raiz = "plugins {\n    alias(libs.plugins.android.application) apply false\n    \
                id(\"com.android.application\") version \"8.7.0\" apply false\n}\n";
    let jvm = "plugins {\n    id(\"application\")\n}\n";
    let s = rodar(&[("build.gradle.kts", raiz), ("server/build.gradle.kts", jvm)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", nv_textos(&s));
}

/// I-1: módulo com `android {` ou com manifesto com `<application>` cujo tipo não se decide vira
/// `not_verified` parcial que nomeia o módulo, nunca `ok` calado.
#[test]
fn tipo_de_modulo_indefinido_e_nao_verificado() {
    let g = "plugins {\n    id(\"minha.convencao\")\n}\nandroid {\n    buildTypes {\n        release {\n            \
             isMinifyEnabled = false\n        }\n    }\n}\n";
    let s = rodar(&[("feature/build.gradle.kts", g)]);
    assert!(regras(&s, MINIFY).is_empty(), "{:?}", s.criticas);
    let nv = nv_textos(&s);
    assert_eq!(nv.len(), 1, "{nv:?}");
    assert!(nv[0].contains("`feature`"), "{nv:?}");
    // Sem bloco `android`, mas com manifesto `main` que tem `<application>`.
    let g = "plugins {\n    id(\"minha.convencao\")\n}\n";
    let m = "<manifest><application android:label=\"x\"/></manifest>";
    let s = rodar(&[
        ("outro/build.gradle.kts", g),
        ("outro/src/main/AndroidManifest.xml", m),
    ]);
    let nv = nv_textos(&s);
    assert_eq!(nv.len(), 1, "{nv:?}");
    assert!(nv[0].contains("`outro`"), "{nv:?}");
    // Biblioteca (por id ou por alias) com `android {`: decidido, sem NV.
    let lib = "plugins {\n    alias(libs.plugins.android.library)\n}\nandroid {\n    namespace = \"x\"\n}\n";
    let lib2 =
        "plugins {\n    id(\"com.android.library\")\n}\nandroid {\n    namespace = \"y\"\n}\n";
    let s = rodar(&[
        ("core/build.gradle.kts", lib),
        ("data/build.gradle.kts", lib2),
        ("core/src/main/AndroidManifest.xml", m),
    ]);
    assert!(s.nao_verificados.is_empty(), "{:?}", nv_textos(&s));
}

/// I-6: literal de reserva ou concatenado na senha de assinatura é crítico e mascarado.
#[test]
fn senha_literal_de_reserva_ou_concatenada() {
    let p = senha();
    let casos = [
        format!("storePassword = System.getenv(\"KS_PASS\") ?: \"{p}\""),
        format!("keyPassword = (System.getenv(\"KEY_PASS\") ?: \"{p}\")"),
        format!("storePassword = System.getenv(\"KS_PASS\") ?: '{p}'"),
        format!("storePassword = \"{p}\" + \"\""),
        format!("storePassword = prefixo + \"{p}\""),
        format!("storePassword = System.getenv(\"KS_PASS\") || \"{p}\""),
        format!("storePassword = Optional.ofNullable(System.getenv(\"KS\")).orElse(\"{p}\")"),
        format!("storePassword = providers.gradleProperty(\"ks\").getOrElse {{ \"{p}\" }}"),
    ];
    for caso in &casos {
        let extra = format!(
            "    signingConfigs {{\n        create(\"release\") {{\n            {caso}\n        }}\n    }}"
        );
        let s = rodar(&[(KTS, &kts("            isMinifyEnabled = true", &extra))]);
        let c = regras(&s, SENHA);
        assert_eq!(c.len(), 1, "{caso}: {:?}", s.criticas);
        let e = c[0].evidencia.em(Idioma::En);
        assert!(e.starts_with("[REDACTED:"), "{e}");
        assert!(!e.contains(&p), "{e}");
    }
    // Só leitura externa, ou só cadeia vazia: nada.
    let limpos = [
        "storePassword = System.getenv(\"KS_PASS\")",
        "storePassword = \"\"",
        "storePassword = System.getenv(\"KS_PASS\") ?: \"\"",
        "storePassword = keystoreProperties[\"storePassword\"] as String",
        "storePassword = project.findProperty(\"ks\").toString()",
        "storePassword = \"${System.getenv(\"KS\")}\"",
    ];
    for caso in limpos {
        let extra = format!(
            "    signingConfigs {{\n        create(\"release\") {{\n            {caso}\n        }}\n    }}"
        );
        let s = rodar(&[(KTS, &kts("            isMinifyEnabled = true", &extra))]);
        assert!(regras(&s, SENHA).is_empty(), "{caso}: {:?}", s.criticas);
    }
}

/// M-3: `targetSdk` de `lint {}` e `testOptions {}` não é o do app.
#[test]
fn target_sdk_de_lint_e_testoptions_nao_conta() {
    let extra = "    lint {\n        targetSdk = 30\n    }\n    testOptions {\n        targetSdk = 30\n    }";
    let s = rodar(&[(KTS, &kts("            isMinifyEnabled = true", extra))]);
    assert!(regras(&s, TARGET).is_empty(), "{:?}", s.criticas);
}

/// M-1 e M-11: leitura linear de um arquivo de 4 MB, e o mesmo `not_verified` agregado por arquivo e item.
#[test]
fn gradle_grande_e_linear_e_nv_agregado() {
    let g = ")\n{\n".repeat(1_000_000);
    let (s, tempo) = rodar_medindo(&[(KTS, &g)]);
    // Teto de 10 s: muito abaixo do comportamento quadrático anterior (mais de 120 s) e folgado
    // para runner de CI carregado (cerca de 1 s numa máquina livre, em build de teste).
    assert!(tempo.as_secs_f64() < 10.0, "{tempo:?}");
    assert_eq!(s.cobertura.itens_varridos, 1);
    let mut g = String::from(
        "plugins { id(\"com.android.application\") }\nandroid {\n defaultConfig { targetSdk = 35 }\n buildTypes {\n",
    );
    while g.len() < 4_000_000 {
        g.push_str("  release { isMinifyEnabled = x }\n");
    }
    g.push_str(" }\n}\n");
    let (s, tempo) = rodar_medindo(&[(KTS, &g)]);
    assert_eq!(s.nao_verificados.len(), 1, "{}", s.nao_verificados.len());
    // Teto de 10 s: muito abaixo do comportamento quadrático anterior (mais de 120 s) e folgado
    // para runner de CI carregado (cerca de 1 s numa máquina livre, em build de teste).
    assert!(tempo.as_secs_f64() < 10.0, "{tempo:?}");
}

/// R-2: literal num ramo de `if/else` ou `when`, ou como padrão de `getProperty(chave, "lit")`, é crítico e
/// mascarado.
#[test]
fn senha_literal_em_ramo_ou_padrao_de_propriedade() {
    let p = senha();
    let casos = [
        format!("keyPassword = if (isCi) System.getenv(\"KP\") else \"{p}\""),
        format!("keyPassword = if (isCi) \"{p}\" else System.getenv(\"KP\")"),
        format!("keyPassword = if (isCi) {{ System.getenv(\"KP\") }} else {{ \"{p}\" }}"),
        format!("keyPassword = when {{ isCi -> System.getenv(\"KP\")\n else -> \"{p}\" }}"),
        format!("keyPassword = props.getProperty(\"keyPassword\", \"{p}\")"),
        format!("keyPassword = project.findProperty(\"kp\") ?: \"{p}\""),
        // Nome do campo montado em tempo de execução: nesta forma o texto inteiro parece uma senha de
        // keystore para scanners de segredo (o valor já vem de `senha()`).
        format!(
            "{} = isCi ? System.getenv('KP') : '{p}'",
            ["key", "Password"].concat()
        ),
    ];
    for caso in &casos {
        let extra = format!(
            "    signingConfigs {{\n        create(\"release\") {{\n            {caso}\n        }}\n    }}"
        );
        let s = rodar(&[(KTS, &kts("            isMinifyEnabled = true", &extra))]);
        let c = regras(&s, SENHA);
        assert_eq!(c.len(), 1, "{caso}: {:?}", s.criticas);
        let e = c[0].evidencia.em(Idioma::En);
        assert_eq!(e, "[REDACTED:keyPassword]");
    }
    // A chave de `getProperty` e a condição não são a senha.
    for caso in [
        "keyPassword = props.getProperty(\"keyPassword\")",
        "keyPassword = if (env == \"ci\") System.getenv(\"KP\") else props.getProperty(\"kp\")",
        "keyPassword = when (env) { \"ci\" -> System.getenv(\"KP\")\n else -> props[\"kp\"] as String }",
    ] {
        let extra = format!(
            "    signingConfigs {{\n        create(\"release\") {{\n            {caso}\n        }}\n    }}"
        );
        let s = rodar(&[(KTS, &kts("            isMinifyEnabled = true", &extra))]);
        assert!(regras(&s, SENHA).is_empty(), "{caso}: {:?}", s.criticas);
    }
}

/// `$` sozinho ou escapado não é interpolação: a senha continua literal no arquivo.
#[test]
fn senha_com_cifrao_literal_e_critica() {
    let fim = ["Segr", "edo"].concat();
    let casos = [
        format!("storePassword = \"{fim}$\""),
        format!("storePassword = \"{fim}$$\""),
        format!("storePassword = \"Pa\\$\\$w0rd{fim}\""),
        format!("storePassword = \"{fim}$1\""),
        format!("storePassword = \"\\\\\\${{x}}{fim}\""),
        format!("storePassword = System.getenv(\"KS\") ?: \"{fim}$\""),
    ];
    for arquivo in [KTS, GROOVY] {
        for caso in &casos {
            let extra = format!(
                "    signingConfigs {{\n        create(\"release\") {{\n            {caso}\n        }}\n    }}"
            );
            let s = rodar(&[(arquivo, &kts("            isMinifyEnabled = true", &extra))]);
            assert_eq!(regras(&s, SENHA).len(), 1, "{caso}: {:?}", s.criticas);
        }
    }
    for caso in [
        "storePassword = \"$senha\"",
        "storePassword = \"${env}\"",
        "storePassword = \"prefixo$_var\"",
        "storePassword = \"\\\\$senha\"",
        "storePassword = System.getenv(\"KS\") ?: \"$reserva\"",
    ] {
        let extra = format!(
            "    signingConfigs {{\n        create(\"release\") {{\n            {caso}\n        }}\n    }}"
        );
        let s = rodar(&[(KTS, &kts("            isMinifyEnabled = true", &extra))]);
        assert!(regras(&s, SENHA).is_empty(), "{caso}: {:?}", s.criticas);
    }
}

/// Atribuições sobrepostas numa linha enorme e blocos muito aninhados não custam tempo quadrático; o que
/// passa do orçamento de leitura vira `not_verified`, nunca `ok`.
#[test]
fn gradle_adversario_termina_a_tempo() {
    let linha = "storePassword=f,\"b\",".repeat(5 * 1024 * 1024 / 20);
    let (s, tempo) = rodar_medindo(&[(KTS, &linha)]);
    assert!(tempo.as_secs_f64() < 20.0, "{tempo:?}");
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", nv_textos(&s));

    let fundo = format!(
        "{}{}",
        "a {\n".repeat(200_000),
        "storePassword = x\nabortOnError = x\n".repeat(50_000)
    );
    let (s, tempo) = rodar_medindo(&[(KTS, &fundo)]);
    assert!(tempo.as_secs_f64() < 20.0, "{tempo:?}");
    assert!(s.criticas.is_empty(), "{}", s.criticas.len());
}
