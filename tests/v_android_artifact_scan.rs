//! `scan --github` numa stack Android: o `android-artifact` lê o último Release pelo mesmo cliente do
//! `github` (falso, sem rede). Um teste só neste binário, porque ele fixa variáveis de ambiente do
//! processo (`REPOGUARD_DENYLIST` e uma pasta de ferramentas vazia) antes do `scan`.

mod comum;

use comum::android::*;
use repoguard::conectores::github::Acesso;
use repoguard::conectores::github::http::{ClienteHttp, ErroDownload, ErroHttp, Resposta, Token};
use repoguard::scan::{OpcoesScan, executar_scan_completo};
use repoguard::validador::EstadoValidador;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

struct Falso {
    json: HashMap<String, serde_json::Value>,
    apk: Vec<u8>,
}

impl ClienteHttp for Falso {
    fn get(&self, caminho: &str, _t: Option<&Token>) -> Result<Resposta, ErroHttp> {
        Ok(match self.json.get(caminho) {
            Some(v) => Resposta {
                status: 200,
                corpo: v.to_string(),
                ..Default::default()
            },
            None => Resposta {
                status: 404,
                corpo: r#"{"message":"Not Found"}"#.to_string(),
                ..Default::default()
            },
        })
    }

    fn baixar(
        &self,
        caminho: &str,
        _t: Option<&Token>,
        destino: &Path,
        _limite: u64,
        _cancelar: &std::sync::atomic::AtomicBool,
    ) -> Result<u64, ErroDownload> {
        assert_eq!(caminho, "/repos/dono/app/releases/assets/7");
        std::fs::write(destino, &self.apk).map_err(|_| ErroDownload::Gravacao)?;
        Ok(self.apk.len() as u64)
    }
}

#[test]
// `unsafe`: `set_var` mexe no ambiente do processo, e a varredura o lê das variáveis.
#[allow(unsafe_code)]
fn scan_github_em_projeto_android_avalia_o_ultimo_release() {
    let aux = tempfile::tempdir().unwrap();
    // SAFETY: único teste deste binário; nenhuma outra thread lê o ambiente neste momento.
    unsafe {
        std::env::set_var("REPOGUARD_DENYLIST", aux.path().join("nao-existe.yml"));
        std::env::set_var("REPOGUARD_TOOLS_DIR", aux.path().join("ferramentas"));
    }
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("app/src/main")).unwrap();
    std::fs::write(
        d.path().join("app/src/main/AndroidManifest.xml"),
        "<manifest package=\"a.b\"/>\n",
    )
    .unwrap();
    std::fs::write(
        d.path().join("app/build.gradle"),
        "plugins { id 'com.android.application' }\nandroid {\n  defaultConfig {\n    versionCode 9\n    versionName \"1.0.9\"\n  }\n}\n",
    )
    .unwrap();
    let apk = apk(
        &manifesto(Some(true), Some(false)),
        "Android Debug",
        false,
        true,
    );
    let json: HashMap<String, serde_json::Value> = [
        (
            "/repos/dono/app".to_string(),
            serde_json::json!({
                "visibility": "private", "default_branch": "main",
                "owner": {"type": "User"}, "permissions": {"admin": false}
            }),
        ),
        (
            "/repos/dono/app/releases/latest".to_string(),
            serde_json::json!({
                "id": 1, "tag_name": "v1.0.7", "draft": false,
                "published_at": "2026-01-02T10:00:00Z",
                "assets": [{"id": 7, "name": "app-release.apk", "size": apk.len()}]
            }),
        ),
    ]
    .into_iter()
    .collect();
    let cliente: Arc<dyn ClienteHttp> = Arc::new(Falso { json, apk });
    let acesso = move || Acesso {
        cliente: Arc::clone(&cliente),
        token: None,
    };
    let o = OpcoesScan {
        politica: None,
        caminho: d.path().to_path_buf(),
        perfil: None,
        visibilidade: None,
        fail_on: None,
        idioma: repoguard::i18n::Idioma::En,
        github: Some("dono/app".to_string()),
    };
    let r = executar_scan_completo(&o, repoguard::scan::hoje_utc(), &|_, _| {}, &acesso).unwrap();
    let a = r
        .resultados
        .iter()
        .find(|x| x.id == "android-artifact")
        .unwrap();
    assert_eq!(a.estado, EstadoValidador::ComCriticas, "{:?}", a);
    let mut regras: Vec<&str> = a.criticas.iter().map(|c| c.regra.as_str()).collect();
    regras.sort();
    assert_eq!(
        regras,
        [
            "android-artifact.debug-certificate",
            "android-artifact.debuggable",
            "android-artifact.outdated",
        ]
    );
    assert!(
        a.criticas
            .iter()
            .all(|c| c.local.arquivo.as_deref() == Some("v1.0.7/app-release.apk"))
    );
}
