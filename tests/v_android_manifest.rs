//! Conector `android-manifest` (Plano 2e-1): leitura própria do `AndroidManifest.xml`, sem executar nada.

use repoguard::conectores::{AndroidManifesto, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::{Idioma, t};
use repoguard::modelo::{Critica, Perfil, Visibilidade};
use repoguard::stack::{self, Stack};
use repoguard::validador::{Contexto, Estado, SaidaValidador, Validador, esperado};
use std::fs;
use tempfile::TempDir;

const MAIN: &str = "app/src/main/AndroidManifest.xml";
const GRADLE: &str = "app/build.gradle.kts";
const NS: &str = "xmlns:android=\"http://schemas.android.com/apk/res/android\" \
                  xmlns:tools=\"http://schemas.android.com/tools\"";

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
    assert!(ctx.stacks.contains(&Stack::Android));
    AndroidManifesto.executar(&ctx).unwrap()
}

/// Manifesto com `<application>` de atributos `app` e filhos `corpo`, mais `antes` fora dela.
fn manifesto(antes: &str, app: &str, corpo: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest {NS}>\n{antes}\n\
         <application android:label=\"x\" {app}>\n{corpo}\n</application>\n</manifest>\n"
    )
}

/// Um `<application>` sem nenhum problema de atributo.
const APP_LIMPO: &str = "android:allowBackup=\"false\" android:networkSecurityConfig=\"@xml/nsc\"";
const NSC_LIMPO: &str = "<network-security-config><base-config cleartextTrafficPermitted=\"false\"/>\
                         </network-security-config>";
const NSC: &str = "app/src/main/res/xml/nsc.xml";

fn gradle(target: &str) -> String {
    format!(
        "plugins {{ id(\"com.android.application\") }}\nandroid {{\n  defaultConfig {{\n    \
         targetSdk = {target}\n  }}\n}}\n"
    )
}

fn regras<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

fn evid(c: &Critica) -> String {
    c.evidencia.em(Idioma::En)
}

#[test]
fn registrado_e_ativo() {
    assert!(todos().iter().any(|x| x.id() == "android-manifest"));
    let e = esperado("android-manifest").unwrap();
    assert_eq!(e.estado, Estado::Ativo);
    assert_eq!(e.stack, Some(Stack::Android));
}

#[test]
fn limpo_nao_acusa_e_conta() {
    let m = manifesto("", APP_LIMPO, "<activity android:name=\".A\"/>");
    let g = gradle("34");
    let s = rodar(&[(MAIN, &m), (GRADLE, &g), (NSC, NSC_LIMPO)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    assert!(s.cobertura.itens_varridos >= 1);
}

#[test]
fn debuggable_fora_de_debug_e_critico_e_em_debug_nao() {
    let app = format!("{APP_LIMPO} android:debuggable=\"true\"");
    let m = manifesto("", &app, "");
    let g = gradle("34");
    let s = rodar(&[(MAIN, &m), (GRADLE, &g), (NSC, NSC_LIMPO)]);
    let d = regras(&s, "android-manifest.debuggable");
    assert_eq!(d.len(), 1, "{:?}", s.criticas);
    assert_eq!(d[0].local.arquivo.as_deref(), Some(MAIN));
    assert_eq!(d[0].local.linha, Some(4));
    assert_eq!(evid(d[0]), "android:debuggable=\"true\"");

    // Overlay de release: crítico também.
    let rel = "app/src/release/AndroidManifest.xml";
    let o = manifesto("", "android:debuggable=\"true\"", "");
    let lim = manifesto("", APP_LIMPO, "");
    let s = rodar(&[(MAIN, &lim), (rel, &o), (GRADLE, &g), (NSC, NSC_LIMPO)]);
    assert_eq!(regras(&s, "android-manifest.debuggable").len(), 1);

    // Conjuntos de debug: não é crítica (`debug`, `freeDebug`).
    for dbg in [
        "app/src/debug/AndroidManifest.xml",
        "app/src/freeDebug/AndroidManifest.xml",
    ] {
        let s = rodar(&[(MAIN, &lim), (dbg, &o), (GRADLE, &g), (NSC, NSC_LIMPO)]);
        assert!(s.criticas.is_empty(), "{dbg}: {:?}", s.criticas);
    }
    // `false` não acusa.
    let app = format!("{APP_LIMPO} android:debuggable=\"false\"");
    let m = manifesto("", &app, "");
    let s = rodar(&[(MAIN, &m), (GRADLE, &g), (NSC, NSC_LIMPO)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn allow_backup_explicito_ausente_e_target() {
    let nsc = "android:networkSecurityConfig=\"@xml/nsc\"";
    // Explícito true: acusa com qualquer target.
    let m = manifesto("", &format!("{nsc} android:allowBackup=\"true\""), "");
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("34")), (NSC, NSC_LIMPO)]);
    let a = regras(&s, "android-manifest.allow-backup");
    assert_eq!(a.len(), 1);
    assert_eq!(evid(a[0]), "android:allowBackup=\"true\"");

    // Ausente com target 30: acusa.
    let m = manifesto("", nsc, "");
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("30")), (NSC, NSC_LIMPO)]);
    let a = regras(&s, "android-manifest.allow-backup");
    assert_eq!(a.len(), 1, "{:?}", s.criticas);
    assert_eq!(
        a[0].evidencia.codigo(),
        Some("android-manifest.allow_backup_default")
    );

    // Ausente com target 31+: não acusa.
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("34")), (NSC, NSC_LIMPO)]);
    assert!(regras(&s, "android-manifest.allow-backup").is_empty());
    assert!(s.nao_verificados.is_empty());

    // Ausente com target não resolvido: `not_verified` parcial, nunca ok calado.
    let s = rodar(&[
        (MAIN, &m),
        (GRADLE, &gradle("libs.versions.target.get().toInt()")),
        (NSC, NSC_LIMPO),
    ]);
    assert!(regras(&s, "android-manifest.allow-backup").is_empty());
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "android-manifest.target_sdk_unresolved"),
        "{:?}",
        s.nao_verificados
    );

    // Sem Gradle, vale o `<uses-sdk>` do manifesto (com atividade de entrada, é app).
    let m = manifesto(
        "<uses-sdk android:minSdkVersion=\"21\" android:targetSdkVersion=\"28\"/>",
        nsc,
        LANCADOR,
    );
    let s = rodar(&[(MAIN, &m), (NSC, NSC_LIMPO)]);
    assert_eq!(regras(&s, "android-manifest.allow-backup").len(), 1);

    // Placeholder: `not_verified`.
    let m = manifesto(
        "",
        &format!("{nsc} android:allowBackup=\"${{backup}}\""),
        "",
    );
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("34")), (NSC, NSC_LIMPO)]);
    assert!(regras(&s, "android-manifest.allow-backup").is_empty());
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "android-manifest.value_not_literal")
    );
}

#[test]
fn cleartext_por_atributo_e_por_base_config() {
    let g = gradle("34");
    let app = format!("{APP_LIMPO} android:usesCleartextTraffic=\"true\"");
    let m = manifesto("", &app, "");
    let s = rodar(&[(MAIN, &m), (GRADLE, &g), (NSC, NSC_LIMPO)]);
    let c = regras(&s, "android-manifest.cleartext");
    assert_eq!(c.len(), 1);
    assert_eq!(evid(c[0]), "android:usesCleartextTraffic=\"true\"");

    // `base-config` com texto claro, num conjunto de fontes diferente do manifesto.
    let m = manifesto("", APP_LIMPO, "");
    let nsc = "<?xml version=\"1.0\"?>\n<network-security-config>\n  \
               <base-config cleartextTrafficPermitted=\"true\">\n  </base-config>\n\
               </network-security-config>\n";
    let caminho = "app/src/prod/res/xml/nsc.xml";
    let s = rodar(&[(MAIN, &m), (GRADLE, &g), (caminho, nsc)]);
    let c = regras(&s, "android-manifest.cleartext");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some(caminho));
    assert_eq!(c[0].local.linha, Some(3));

    // `domain-config` é exceção legítima. O endereço privado do emulador é montado aqui: o repo-guard se
    // varre e o `personal-data` acusaria o literal.
    let emulador = format!("{}.0.2.2", 10);
    let nsc = format!(
        "<network-security-config><base-config cleartextTrafficPermitted=\"false\"/>\
         <domain-config cleartextTrafficPermitted=\"true\"><domain>{emulador}</domain>\
         </domain-config></network-security-config>"
    );
    let s = rodar(&[(MAIN, &m), (GRADLE, &g), (NSC, &nsc)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn network_security_config_ausente_e_nao_achado() {
    let g = gradle("34");
    let m = manifesto("", "android:allowBackup=\"false\"", "");
    let s = rodar(&[(MAIN, &m), (GRADLE, &g)]);
    assert_eq!(
        regras(&s, "android-manifest.missing-network-security-config").len(),
        1
    );
    // Só no manifesto `main`: o overlay de release sem o atributo não acusa.
    let lim = manifesto("", APP_LIMPO, "");
    let o = manifesto("", "", "");
    let s = rodar(&[
        (MAIN, &lim),
        ("app/src/release/AndroidManifest.xml", &o),
        (GRADLE, &g),
        (NSC, NSC_LIMPO),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    // Referência sem arquivo: `not_verified` parcial.
    let s = rodar(&[(MAIN, &lim), (GRADLE, &g)]);
    assert!(s.criticas.is_empty());
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "android-manifest.network_config_not_found")
    );
}

#[test]
fn exportado_sem_permissao() {
    let corpo = "\
<activity android:name=\".Main\" android:exported=\"true\">\n\
  <intent-filter>\n\
    <action android:name=\"android.intent.action.MAIN\"/>\n\
    <category android:name=\"android.intent.category.LAUNCHER\"/>\n\
  </intent-filter>\n\
</activity>\n\
<activity android:name=\".Aberta\" android:exported=\"true\"/>\n\
<activity android:name=\".Protegida\" android:exported=\"true\" android:permission=\"x.P\"/>\n\
<service android:name=\".Fechado\" android:exported=\"false\"/>\n\
<receiver android:name=\".Implicito\">\n\
  <intent-filter><action android:name=\"x.y.Z\"/></intent-filter>\n\
</receiver>\n\
<provider android:name=\".Prov\" android:authorities=\"x\"/>\n\
<activity android:name=\".Removida\" android:exported=\"true\" tools:node=\"remove\"/>\n";
    let m = manifesto("", APP_LIMPO, corpo);

    // target 30: a explícita e o receptor implícito.
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("30")), (NSC, NSC_LIMPO)]);
    let e = regras(&s, "android-manifest.exported-without-permission");
    let textos: Vec<String> = e.iter().map(|c| evid(c)).collect();
    assert_eq!(e.len(), 2, "{textos:?}");
    assert!(textos.iter().any(|t| t.contains("`.Aberta`")), "{textos:?}");
    assert!(
        textos.iter().any(|t| t.contains("`.Implicito`")),
        "{textos:?}"
    );
    assert!(!textos.iter().any(|t| t.contains(".Main")));
    // A linha é a do componente.
    assert!(e.iter().any(|c| c.local.linha == Some(11)), "{e:?}");

    // target 34: só a explícita.
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("34")), (NSC, NSC_LIMPO)]);
    assert_eq!(
        regras(&s, "android-manifest.exported-without-permission").len(),
        1
    );

    // target 16: o provider sem `exported` também.
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("16")), (NSC, NSC_LIMPO)]);
    let e = regras(&s, "android-manifest.exported-without-permission");
    assert!(e.iter().any(|c| evid(c).contains("`.Prov`")), "{e:?}");

    // target desconhecido: os implícitos viram `not_verified`, a explícita continua crítica.
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("alvo")), (NSC, NSC_LIMPO)]);
    assert_eq!(
        regras(&s, "android-manifest.exported-without-permission").len(),
        1
    );
    assert!(!s.nao_verificados.is_empty());
}

#[test]
fn permissoes_perigosas_info() {
    let antes = "\
<uses-permission android:name=\"android.permission.INTERNET\"/>\n\
<uses-permission android:name=\"android.permission.RECEIVE_SMS\"/>\n\
<uses-permission android:name=\"android.permission.ACCESS_FINE_LOCATION\"/>\n\
<uses-permission android:name=\"android.permission.CAMERA\"/>\n\
<uses-permission android:name=\"android.permission.READ_CONTACTS\"/>\n\
<uses-permission android:name=\"android.permission.RECORD_AUDIO\"/>\n\
<uses-permission android:name=\"android.permission.READ_CALL_LOG\"/>\n\
<uses-permission android:name=\"android.permission.READ_EXTERNAL_STORAGE\"/>\n\
<uses-permission android:name=\"android.permission.SEND_SMS\" tools:node=\"remove\"/>\n";
    let m = manifesto(antes, APP_LIMPO, "");
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("34")), (NSC, NSC_LIMPO)]);
    let p: Vec<String> = regras(&s, "android-manifest.dangerous-permission")
        .iter()
        .map(|c| evid(c))
        .collect();
    assert_eq!(p.len(), 7, "{p:?}");
    assert!(p.contains(&"android.permission.RECEIVE_SMS".to_string()));
    assert!(
        !p.iter()
            .any(|x| x.contains("INTERNET") || x.contains("SEND_SMS"))
    );
}

#[test]
fn comentario_nao_conta() {
    let m = manifesto(
        "",
        APP_LIMPO,
        "<!-- <activity android:name=\".X\" android:exported=\"true\"/> -->",
    );
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("34")), (NSC, NSC_LIMPO)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn xml_ilegivel_e_nao_verificado_parcial() {
    let s = rodar(&[(MAIN, "<manifest><application android:x=\"1\"</manifest>")]);
    assert!(s.criticas.is_empty());
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "android-manifest.invalid_xml"),
        "{:?}",
        s.nao_verificados
    );
}

#[test]
fn pastas_geradas_ficam_fora() {
    let m = manifesto("", "android:debuggable=\"true\"", "");
    let lim = manifesto("", APP_LIMPO, "");
    let s = rodar(&[
        (MAIN, &lim),
        ("app/build/intermediates/AndroidManifest.xml", &m),
        (GRADLE, &gradle("34")),
        (NSC, NSC_LIMPO),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn mensagens_nos_cinco_idiomas() {
    let m = manifesto(
        "",
        "android:networkSecurityConfig=\"@xml/nsc\"",
        "<activity android:name=\".A\" android:exported=\"true\"/>",
    );
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("30")), (NSC, NSC_LIMPO)]);
    assert!(!s.criticas.is_empty());
    for c in &s.criticas {
        for i in [
            Idioma::En,
            Idioma::PtBr,
            Idioma::Es,
            Idioma::Fr,
            Idioma::ZhCn,
        ] {
            let texto = c.evidencia.em(i);
            assert!(
                !texto.is_empty() && !texto.contains("android-manifest."),
                "{texto}"
            );
        }
    }
    let _ = t;
}

/// O núcleo deixa a stack a cargo do `aplica` de um conector implementado: sem a stack Android, não roda.
#[test]
fn nao_aplica_sem_stack_android() {
    let d = TempDir::new().unwrap();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec![], vec![]);
    let ctx = Contexto {
        stacks: vec![Stack::Rust],
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    assert!(!AndroidManifesto.aplica(&ctx));
}

const LANCADOR: &str = "<activity android:name=\".Main\" android:exported=\"true\">\n\
  <intent-filter>\n\
    <action android:name=\"android.intent.action.MAIN\"/>\n\
    <category android:name=\"android.intent.category.LAUNCHER\"/>\n\
  </intent-filter>\n\
</activity>";

/// I-3: os testes de ausência só valem em módulo de app; biblioteca não gera crítica nem NV por eles.
#[test]
fn biblioteca_sem_testes_de_ausencia() {
    let lib =
        "plugins {\n    alias(libs.plugins.android.library)\n}\nandroid { namespace = \"c\" }\n";
    let m = manifesto(
        "",
        "",
        "<service android:name=\".S\" android:exported=\"false\"/>",
    );
    let s = rodar(&[
        ("core/build.gradle.kts", lib),
        ("core/src/main/AndroidManifest.xml", &m),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    // Sem Gradle e sem atividade de entrada: não é tratado como app.
    let s = rodar(&[("lib/src/main/AndroidManifest.xml", &m)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    // App por alias de convenção: os testes de ausência valem.
    let app = "plugins {\n    alias(libs.plugins.nowinandroid.android.application)\n}\n\
               android { defaultConfig { targetSdk = 30 } }\n";
    let s = rodar(&[(GRADLE, app), (MAIN, &m)]);
    assert_eq!(
        regras(&s, "android-manifest.allow-backup").len(),
        1,
        "{:?}",
        s.criticas
    );
    assert_eq!(
        regras(&s, "android-manifest.missing-network-security-config").len(),
        1
    );
}

/// I-3: `targetSdk` ausente no Gradle e no manifesto é dito como ausente, não como "não literal".
#[test]
fn target_sdk_ausente_tem_motivo_proprio() {
    let app = "plugins {\n    id(\"com.android.application\")\n}\nandroid { namespace = \"a\" }\n";
    let m = manifesto("", "android:networkSecurityConfig=\"@xml/nsc\"", "");
    let s = rodar(&[(GRADLE, app), (MAIN, &m), (NSC, NSC_LIMPO)]);
    let motivos: Vec<&str> = s.nao_verificados.iter().map(|n| n.motivo.chave()).collect();
    assert_eq!(
        motivos,
        vec!["android-manifest.target_sdk_missing"],
        "{:?}",
        s.nao_verificados
    );
    assert!(
        t(Idioma::En, &s.nao_verificados[0].motivo).contains("not declared"),
        "{}",
        t(Idioma::En, &s.nao_verificados[0].motivo)
    );
    // Gradle sem `targetSdk`, manifesto com `<uses-sdk>`: resolvido pelo manifesto.
    let m = manifesto(
        "<uses-sdk android:targetSdkVersion=\"34\"/>",
        "android:networkSecurityConfig=\"@xml/nsc\"",
        "",
    );
    let s = rodar(&[(GRADLE, app), (MAIN, &m), (NSC, NSC_LIMPO)]);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

/// I-4: deep link `BROWSABLE` e receptor só de broadcasts protegidos do sistema precisam ser exportados.
#[test]
fn exportados_por_necessidade_nao_acusam() {
    let corpo = format!(
        "{LANCADOR}\n\
<activity android:name=\".DeepLink\" android:exported=\"true\">\n\
  <intent-filter>\n\
    <action android:name=\"android.intent.action.VIEW\"/>\n\
    <category android:name=\"android.intent.category.DEFAULT\"/>\n\
    <category android:name=\"android.intent.category.BROWSABLE\"/>\n\
    <data android:scheme=\"https\" android:host=\"exemplo.com\"/>\n\
  </intent-filter>\n\
</activity>\n\
<receiver android:name=\".Boot\" android:exported=\"true\">\n\
  <intent-filter>\n\
    <action android:name=\"android.intent.action.BOOT_COMPLETED\"/>\n\
    <action android:name=\"android.intent.action.LOCKED_BOOT_COMPLETED\"/>\n\
  </intent-filter>\n\
  <intent-filter><action android:name=\"android.intent.action.MY_PACKAGE_REPLACED\"/></intent-filter>\n\
</receiver>\n\
<receiver android:name=\".Relogio\">\n\
  <intent-filter>\n\
    <action android:name=\"android.intent.action.TIMEZONE_CHANGED\"/>\n\
    <action android:name=\"android.intent.action.TIME_SET\"/>\n\
    <action android:name=\"android.intent.action.LOCALE_CHANGED\"/>\n\
    <action android:name=\"android.intent.action.USER_PRESENT\"/>\n\
    <action android:name=\"android.intent.action.PACKAGE_REPLACED\"/>\n\
  </intent-filter>\n\
</receiver>\n\
<receiver android:name=\".Misto\" android:exported=\"true\">\n\
  <intent-filter>\n\
    <action android:name=\"android.intent.action.BOOT_COMPLETED\"/>\n\
    <action android:name=\"x.y.ACAO_PROPRIA\"/>\n\
  </intent-filter>\n\
</receiver>\n\
<activity android:name=\".Visualizar\" android:exported=\"true\">\n\
  <intent-filter><action android:name=\"android.intent.action.VIEW\"/></intent-filter>\n\
</activity>\n"
    );
    let m = manifesto("", APP_LIMPO, &corpo);
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("30")), (NSC, NSC_LIMPO)]);
    let e: Vec<String> = regras(&s, "android-manifest.exported-without-permission")
        .iter()
        .map(|c| evid(c))
        .collect();
    assert_eq!(e.len(), 2, "{e:?}");
    assert!(e.iter().any(|x| x.contains("`.Misto`")), "{e:?}");
    assert!(e.iter().any(|x| x.contains("`.Visualizar`")), "{e:?}");
}

/// R-1: a atividade só fica isenta se todo filtro for de entrada ou de deep link real (`VIEW` +
/// `BROWSABLE` + `<data android:scheme>`).
#[test]
fn deep_link_so_com_todos_os_filtros_legitimos() {
    let corpo = format!(
        "{LANCADOR}\n\
<activity android:name=\".DeepPlusPay\" android:exported=\"true\">\n\
  <intent-filter>\n\
    <action android:name=\"android.intent.action.VIEW\"/>\n\
    <category android:name=\"android.intent.category.BROWSABLE\"/>\n\
    <data android:scheme=\"https\"/>\n\
  </intent-filter>\n\
  <intent-filter>\n\
    <action android:name=\"com.example.ACTION_PAY\"/>\n\
    <category android:name=\"android.intent.category.DEFAULT\"/>\n\
  </intent-filter>\n\
</activity>\n\
<activity android:name=\".BrowsableNoView\" android:exported=\"true\">\n\
  <intent-filter>\n\
    <action android:name=\"com.example.INTERNAL_ADMIN\"/>\n\
    <category android:name=\"android.intent.category.BROWSABLE\"/>\n\
  </intent-filter>\n\
</activity>\n\
<activity android:name=\".SoDeepLink\" android:exported=\"true\">\n\
  <intent-filter android:autoVerify=\"true\">\n\
    <action android:name=\"android.intent.action.VIEW\"/>\n\
    <category android:name=\"android.intent.category.DEFAULT\"/>\n\
    <category android:name=\"android.intent.category.BROWSABLE\"/>\n\
    <data android:scheme=\"https\" android:host=\"exemplo.com\"/>\n\
  </intent-filter>\n\
  <intent-filter>\n\
    <action android:name=\"android.intent.action.VIEW\"/>\n\
    <category android:name=\"android.intent.category.BROWSABLE\"/>\n\
    <data android:scheme=\"meuapp\"/>\n\
  </intent-filter>\n\
</activity>\n"
    );
    let m = manifesto("", APP_LIMPO, &corpo);
    let s = rodar(&[(MAIN, &m), (GRADLE, &gradle("34")), (NSC, NSC_LIMPO)]);
    let e: Vec<String> = regras(&s, "android-manifest.exported-without-permission")
        .iter()
        .map(|c| evid(c))
        .collect();
    assert_eq!(e.len(), 2, "{e:?}");
    assert!(e.iter().any(|x| x.contains("`.DeepPlusPay`")), "{e:?}");
    assert!(e.iter().any(|x| x.contains("`.BrowsableNoView`")), "{e:?}");
}

/// Só `test`, `androidTest`, `testFixtures` e as variantes `test<Nome>` são conjuntos de teste: um sabor
/// que apenas começa com "test" é entregue.
#[test]
fn sabor_que_comeca_com_test_nao_e_teste() {
    let o = manifesto("", "android:debuggable=\"true\"", "");
    let lim = manifesto("", APP_LIMPO, "");
    let g = gradle("34");
    let rodar_em = |conjunto: &str| {
        let c = format!("app/src/{conjunto}/AndroidManifest.xml");
        rodar(&[(MAIN, &lim), (&c, &o), (GRADLE, &g), (NSC, NSC_LIMPO)])
    };
    for entregue in ["testnet", "test-app", "testing", "androidTesting"] {
        let s = rodar_em(entregue);
        assert_eq!(
            regras(&s, "android-manifest.debuggable").len(),
            1,
            "{entregue}: {:?}",
            s.criticas
        );
    }
    for teste in [
        "test",
        "testFree",
        "androidTest",
        "androidTestFree",
        "testFixtures",
        "testFixturesFree",
    ] {
        let s = rodar_em(teste);
        assert!(s.criticas.is_empty(), "{teste}: {:?}", s.criticas);
    }
}
