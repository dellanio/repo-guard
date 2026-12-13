//! Validador `privacy`.

use repoguard::conectores::{Privacidade, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};
use std::fs;
use tempfile::TempDir;

const REGRA: &str = "privacy.missing-policy";

fn rodar(arquivos: &[(&str, &str)], vis: Visibilidade) -> SaidaValidador {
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
        visibilidade: vis,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    Privacidade.executar(&ctx).unwrap()
}

fn manifesto(permissao: &str) -> String {
    format!(
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">\n\
         <uses-permission android:name=\"android.permission.INTERNET\"/>\n\
         <uses-permission android:name=\"android.permission.{permissao}\" />\n</manifest>\n"
    )
}

const MANIFESTO: &str = "app/src/main/AndroidManifest.xml";

fn acusa(s: &SaidaValidador) -> bool {
    s.criticas.iter().filter(|c| c.regra == REGRA).count() == 1
}

#[test]
fn registrado_em_todos() {
    assert!(todos().iter().any(|x| x.id() == "privacy"));
}

#[test]
fn android_sensivel_sem_politica_acusa_em_privado() {
    for p in [
        "RECEIVE_SMS",
        "READ_SMS",
        "POST_NOTIFICATIONS",
        "BIND_NOTIFICATION_LISTENER_SERVICE",
        "ACCESS_FINE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION",
    ] {
        let m = manifesto(p);
        let s = rodar(
            &[(MANIFESTO, &m), ("README.md", "# App\n")],
            Visibilidade::Privada,
        );
        assert!(acusa(&s), "{p}: {:?}", s.criticas);
        let c = &s.criticas[0];
        assert_eq!(c.local.arquivo.as_deref(), Some(MANIFESTO));
        assert_eq!(c.evidencia.codigo(), Some("privacy.sensitive_permission"));
    }
}

#[test]
fn android_sem_permissao_sensivel_nao_acusa_em_privado() {
    let m = manifesto("CAMERA");
    let s = rodar(&[(MANIFESTO, &m)], Visibilidade::Privada);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty());
    assert!(s.cobertura.itens_varridos > 0);
}

#[test]
fn firebase_sem_politica_acusa_em_privado() {
    let casos: [(&str, &str); 5] = [
        ("firebase.json", "{}"),
        ("app/google-services.json", "{}"),
        ("ios/GoogleService-Info.plist", "<plist/>"),
        (
            "app/build.gradle.kts",
            "plugins { id(\"com.google.gms.google-services\") }",
        ),
        (
            "package.json",
            "{\"dependencies\": {\"firebase\": \"^10.0.0\"}}",
        ),
    ];
    for (arquivo, conteudo) in casos {
        let s = rodar(&[(arquivo, conteudo)], Visibilidade::Privada);
        assert!(acusa(&s), "{arquivo}: {:?}", s.criticas);
        assert_eq!(s.criticas[0].local.arquivo.as_deref(), Some(arquivo));
        assert_eq!(s.criticas[0].evidencia.codigo(), Some("privacy.firebase"));
    }
    let s = rodar(
        &[("package.json", "{\"name\": \"firebase-tools-docs\"}")],
        Visibilidade::Privada,
    );
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn politica_presente_nao_acusa() {
    let m = manifesto("SEND_SMS");
    let politicas: [(&str, &str); 8] = [
        ("PRIVACY.md", "# Privacy\n"),
        ("docs/privacy.md", "x"),
        (
            "README.md",
            "# App\n\n## Privacy\n\nNothing leaves the device.\n",
        ),
        (
            "README.md",
            "# App\n\n## Privacidade\n\nNada sai do aparelho.\n",
        ),
        ("README.fr.md", "# App\n\n## 🔒 Confidentialité\n\nRien.\n"),
        ("README.md", "# App\n\n## 隐私\n\n不联网。\n"),
        (
            "README.md",
            "# App\n\nVeja a [política de privacidade](https://exemplo.invalid/p).\n",
        ),
        (
            "README.md",
            "# App\n\n<a href=\"https://exemplo.invalid/privacy-policy\"> Privacy Policy </a>\n",
        ),
    ];
    for (arquivo, conteudo) in politicas {
        for vis in [Visibilidade::Privada, Visibilidade::Publica] {
            let s = rodar(&[(MANIFESTO, &m), (arquivo, conteudo)], vis);
            assert!(
                s.criticas.is_empty(),
                "{arquivo} {conteudo:?}: {:?}",
                s.criticas
            );
        }
    }
}

#[test]
fn secao_vazia_nao_conta() {
    let m = manifesto("SEND_SMS");
    let s = rodar(
        &[
            (MANIFESTO, &m),
            (
                "README.md",
                "# App\n\n## Privacy\n\n## Build\n\ncargo build\n",
            ),
        ],
        Visibilidade::Privada,
    );
    assert!(acusa(&s), "{:?}", s.criticas);
}

#[test]
fn projeto_comum_so_acusa_em_publico() {
    let arquivos = [
        ("README.md", "# Lib\n\nUma biblioteca.\n"),
        ("src/lib.rs", ""),
    ];
    let s = rodar(&arquivos, Visibilidade::Privada);
    assert!(s.criticas.is_empty());
    assert!(s.nao_verificados.is_empty());
    let s = rodar(&arquivos, Visibilidade::Publica);
    assert!(acusa(&s), "{:?}", s.criticas);
    assert_eq!(s.criticas[0].local.arquivo, None);
    assert_eq!(
        s.criticas[0].evidencia.codigo(),
        Some("privacy.public_project")
    );
}

#[test]
fn manifesto_ilegivel_e_nao_verificado_parcial() {
    let grande = "x".repeat(6 * 1024 * 1024);
    let s = rodar(&[(MANIFESTO, &grande)], Visibilidade::Privada);
    let nv = s
        .nao_verificados
        .iter()
        .find(|n| n.o_que.codigo() == Some("privacy.unread_files"))
        .expect("parcial");
    assert_eq!(nv.como_resolver.chave(), "privacy.fix_unread_files");
    assert!(!s.cobertura.fora.is_empty());
}

#[test]
fn com_politica_o_ilegivel_nao_importa() {
    let grande = "x".repeat(6 * 1024 * 1024);
    let s = rodar(
        &[(MANIFESTO, &grande), ("PRIVACY.md", "# Privacy\n")],
        Visibilidade::Publica,
    );
    assert!(s.criticas.is_empty());
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

#[test]
fn titulo_em_bloco_de_codigo_nao_e_secao() {
    let m = manifesto("ACCESS_FINE_LOCATION");
    for cerca in ["```", "~~~"] {
        let readme = format!(
            "# App\n\n## Build\n\n{cerca}bash\n# disable privacy telemetry of gradle\n./gradlew build\n{cerca}\n"
        );
        let s = rodar(
            &[(MANIFESTO, &m), ("README.md", &readme)],
            Visibilidade::Privada,
        );
        assert!(acusa(&s), "{cerca}: {:?}", s.criticas);
    }
}

#[test]
fn link_para_politica_de_terceiro_nao_conta() {
    let m = manifesto("ACCESS_FINE_LOCATION");
    for readme in [
        "Uses the [Google Maps SDK](https://policies.google.com/privacy) for maps.\n",
        "See Google's [Privacy Policy](https://policies.google.com/privacy).\n",
        "Read the [Privacy Policy](https://policies.google.com/privacy) of Google.\n",
        "Veja a [política](legal/privacy-notice.md).\n",
        "Veja o [aviso](legal/LEIAME.md).\n",
    ] {
        let s = rodar(
            &[(MANIFESTO, &m), ("README.md", readme)],
            Visibilidade::Privada,
        );
        assert!(acusa(&s), "{readme:?}: {:?}", s.criticas);
    }
}

#[test]
fn link_relativo_para_arquivo_de_politica_do_repo_conta() {
    let m = manifesto("ACCESS_FINE_LOCATION");
    for readme in [
        "Veja o [aviso](legal/privacy-notice.md).\n",
        "Veja o [aviso](./legal/privacy-notice.md#dados).\n",
        "Read our [Privacy Policy](https://exemplo.invalid/p).\n",
    ] {
        let s = rodar(
            &[
                (MANIFESTO, &m),
                ("README.md", readme),
                ("legal/privacy-notice.md", "Nada sai do aparelho."),
            ],
            Visibilidade::Privada,
        );
        assert!(s.criticas.is_empty(), "{readme:?}: {:?}", s.criticas);
    }
}

#[test]
fn permissao_removida_ou_comentada_nao_e_gatilho() {
    for manifesto in [
        "<manifest>\n<uses-permission tools:node=\"remove\" android:name=\"android.permission.ACCESS_FINE_LOCATION\"/>\n</manifest>\n",
        "<manifest>\n<!--\n<uses-permission android:name=\"android.permission.SEND_SMS\"/>\n-->\n</manifest>\n",
    ] {
        let s = rodar(&[(MANIFESTO, manifesto)], Visibilidade::Privada);
        assert!(s.criticas.is_empty(), "{manifesto:?}: {:?}", s.criticas);
    }
}

#[test]
fn firebase_em_catalogo_flutter_e_react_native_e_gatilho() {
    for (arquivo, conteudo) in [
        (
            "gradle/libs.versions.toml",
            "[libraries]\nfirebase-bom = { module = \"com.google.firebase:firebase-bom\", version = \"33.0.0\" }\n",
        ),
        (
            "app/build.gradle.kts",
            "plugins {\n    alias(libs.plugins.google.services)\n}\n",
        ),
        (
            "package.json",
            "{\"dependencies\": {\"@react-native-firebase/app\": \"^20.0.0\"}}\n",
        ),
        ("pubspec.yaml", "dependencies:\n  firebase_core: ^3.0.0\n"),
    ] {
        let s = rodar(&[(arquivo, conteudo)], Visibilidade::Privada);
        assert!(acusa(&s), "{arquivo}: {:?}", s.criticas);
    }
}
