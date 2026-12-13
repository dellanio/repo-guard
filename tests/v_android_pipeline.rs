//! Conector `android-pipeline` (Plano 2e-1): workflows do GitHub Actions que publicam build de debug.

use repoguard::conectores::{AndroidPipeline, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Critica, Perfil, Visibilidade};
use repoguard::stack::{self, Stack};
use repoguard::validador::{Contexto, Estado, SaidaValidador, Validador, esperado};
use std::fs;
use tempfile::TempDir;

const RELEASE: &str = "android-pipeline.release-with-debug";
const FALLBACK: &str = "android-pipeline.debug-fallback";
const WF: &str = ".github/workflows/release.yml";

fn contexto(arquivos: &[(&str, &str)]) -> (TempDir, Contexto) {
    let d = TempDir::new().unwrap();
    let mut caminhos = vec!["app/src/main/AndroidManifest.xml".to_string()];
    fs::create_dir_all(d.path().join("app/src/main")).unwrap();
    fs::write(d.path().join(&caminhos[0]), "<manifest/>").unwrap();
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

fn rodar(wf: &str) -> SaidaValidador {
    let (_d, ctx) = contexto(&[(WF, wf)]);
    assert!(AndroidPipeline.aplica(&ctx));
    AndroidPipeline.executar(&ctx).unwrap()
}

fn regras<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

#[test]
fn registrado_e_ativo() {
    assert!(todos().iter().any(|x| x.id() == "android-pipeline"));
    let e = esperado("android-pipeline").unwrap();
    assert_eq!(e.estado, Estado::Ativo);
    assert_eq!(e.stack, Some(Stack::Android));
}

#[test]
fn publica_release_com_debug_no_mesmo_job() {
    let wf = "on: push\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./gradlew assembleDebug\n      \
              - run: gh release create v1 app/build/outputs/apk/debug/app-debug.apk\n";
    let s = rodar(wf);
    let r = regras(&s, RELEASE);
    assert_eq!(r.len(), 1, "{:?}", s.criticas);
    assert_eq!(r[0].local.linha, Some(3));
    let e = r[0].evidencia.em(Idioma::En);
    assert!(
        e.contains("`release`") && e.contains("assembleDebug"),
        "{e}"
    );
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn acao_de_release_com_apk_debug() {
    let wf = "on: push\njobs:\n  publicar:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./gradlew assembleRelease\n      \
              - uses: softprops/action-gh-release@v2\n        with:\n          files: app/build/outputs/apk/app-direct-debug.apk\n";
    assert_eq!(regras(&rodar(wf), RELEASE).len(), 1);
    // Variante com sabor e Play Store.
    let wf = "on: push\njobs:\n  play:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./gradlew :app:bundleProdDebug\n      \
              - uses: r0adkll/upload-google-play@v1\n";
    assert_eq!(regras(&rodar(wf), RELEASE).len(), 1);
}

#[test]
fn debug_vindo_de_job_anterior_por_artefato() {
    let wf = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./gradlew assembleDirectDebug\n      \
              - uses: actions/upload-artifact@v4\n        with:\n          name: apk\n          path: app/build/outputs/apk\n  \
              publicar:\n    needs: build\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/download-artifact@v4\n      \
              - uses: softprops/action-gh-release@v2\n        with:\n          files: '*.apk'\n";
    let s = rodar(wf);
    let r = regras(&s, RELEASE);
    assert_eq!(r.len(), 1, "{:?}", s.criticas);
    let e = r[0].evidencia.em(Idioma::En);
    assert!(
        e.contains("`publicar`") && e.contains("`build`") && e.contains("assembleDirectDebug"),
        "{e}"
    );
}

#[test]
fn job_de_teste_com_debug_sem_artefato_nao_acusa() {
    let wf = "on: push\njobs:\n  teste:\n    runs-on: ubuntu-latest\n    steps:\n      \
              - run: ./gradlew assembleDebug assembleDebugAndroidTest testDebugUnitTest\n  \
              release:\n    needs: [teste]\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./gradlew assembleRelease\n      \
              - run: gh release upload v1 app/build/outputs/apk/release/app-release.apk\n";
    let s = rodar(wf);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn release_limpo_nao_acusa() {
    let wf = "on: push\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./gradlew bundleRelease\n      \
              - uses: softprops/action-gh-release@v2\n        with:\n          files: app-release.aab\n";
    let s = rodar(wf);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty());
}

#[test]
fn fallback_por_if_por_ou_e_por_shell() {
    let publica =
        "      - uses: softprops/action-gh-release@v2\n        with:\n          files: '*.apk'\n";
    let casos = [
        format!(
            "      - if: ${{{{ secrets.KEYSTORE == '' }}}}\n        run: ./gradlew assembleRelease\n{publica}"
        )
        .replace("assembleRelease", "assembleDebug"),
        format!("      - run: ./gradlew assembleRelease || ./gradlew assembleDebug\n{publica}"),
        format!(
            "      - run: |\n          if [ -z \"$KEYSTORE_B64\" ]; then\n            ./gradlew assembleDebug\n          \
             else\n            ./gradlew assembleRelease\n          fi\n{publica}"
        ),
        format!(
            "      - if: \"!secrets.STORE_PASSWORD\"\n        run: ./gradlew bundleDebug\n{publica}"
        ),
    ];
    for passos in casos {
        let wf =
            format!("on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n{passos}");
        let s = rodar(&wf);
        assert_eq!(regras(&s, FALLBACK).len(), 1, "{wf}\n{:?}", s.criticas);
        let e = regras(&s, FALLBACK)[0].evidencia.em(Idioma::En);
        assert!(
            !e.contains("KEYSTORE") && !e.contains("STORE_PASSWORD"),
            "{e}"
        );
    }
}

#[test]
fn fallback_sem_publicacao_nao_acusa() {
    let wf = "on: pull_request\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      \
              - if: ${{ secrets.KEYSTORE == '' }}\n        run: ./gradlew assembleDebug\n      \
              - run: ./gradlew assembleRelease || ./gradlew assembleDebug\n";
    let s = rodar(wf);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn yaml_ilegivel_e_nao_verificado_parcial() {
    let s = rodar("on: [push\njobs: {\n");
    assert!(s.criticas.is_empty());
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "android-pipeline.invalid_yaml"),
        "{:?}",
        s.nao_verificados
    );
}

#[test]
fn sem_workflow_fica_pulado() {
    let (_d, ctx) = contexto(&[("README.md", "x")]);
    assert!(!AndroidPipeline.aplica(&ctx));
    assert_eq!(
        AndroidPipeline.motivo_nao_aplica().chave(),
        "android-pipeline.no_workflows"
    );
}

#[test]
fn mensagens_nos_cinco_idiomas() {
    let wf = "on: push\njobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n      \
              - run: ./gradlew assembleRelease || ./gradlew assembleDebug\n      - run: gh release create v1 x-debug.apk\n";
    let s = rodar(wf);
    assert_eq!(s.criticas.len(), 2, "{:?}", s.criticas);
    for c in &s.criticas {
        for i in [
            Idioma::En,
            Idioma::PtBr,
            Idioma::Es,
            Idioma::Fr,
            Idioma::ZhCn,
        ] {
            let t = c.evidencia.em(i);
            assert!(!t.is_empty() && !t.contains("android-pipeline."), "{t}");
        }
    }
}

/// O núcleo deixa a stack a cargo do `aplica` de um conector implementado: workflow sem a stack Android
/// (o próprio repo-guard) não roda.
#[test]
fn nao_aplica_sem_stack_android() {
    let d = TempDir::new().unwrap();
    let p = d.path().join(WF);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, "on: push\njobs: {}\n").unwrap();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec![WF.to_string()], vec![]);
    let ctx = Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    assert!(!ctx.stacks.contains(&Stack::Android));
    assert!(!AndroidPipeline.aplica(&ctx));
}
