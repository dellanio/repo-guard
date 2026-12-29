//! Comandos que forçam o código 2 por fora dos conectores (`github check`, `github content` e
//! `artifact check`): a cobertura tem de dizer o mesmo. O acesso ao GitHub é injetado; nada usa a rede.

use chrono::NaiveDate;
use repoguard::conectores::android_artifact::comando::{OpcoesArtefato, executar_artifact_check};
use repoguard::conectores::github::Acesso;
use repoguard::conectores::github::http::{ClienteHttp, ErroDownload, ErroHttp, Resposta, Token};
use repoguard::i18n::Idioma;
use repoguard::modelo::Perfil;
use repoguard::politica::LimiteFalha;
use repoguard::relatorio::{Formato, Relatorio, renderizar};
use repoguard::scan::{
    OpcoesGithub, RecursosDoConteudo, executar_github_check, executar_github_content_com,
};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Só o repositório `dono/app` existe, sem nenhum Release.
struct SemRelease;

impl ClienteHttp for SemRelease {
    fn get(&self, caminho: &str, _t: Option<&Token>) -> Result<Resposta, ErroHttp> {
        let (status, corpo) = if caminho == "/repos/dono/app" {
            (
                200,
                r#"{"visibility":"private","default_branch":"main","owner":{"type":"User"}}"#,
            )
        } else {
            (404, r#"{"message":"Not Found"}"#)
        };
        Ok(Resposta {
            status,
            corpo: corpo.to_string(),
            ..Default::default()
        })
    }

    fn baixar(
        &self,
        _caminho: &str,
        _t: Option<&Token>,
        _destino: &Path,
        _limite: u64,
        _cancelar: &AtomicBool,
    ) -> Result<u64, ErroDownload> {
        Err(ErroDownload::Gravacao)
    }
}

fn acesso() -> Acesso {
    Acesso {
        cliente: Arc::new(SemRelease),
        token: None,
    }
}

fn hoje() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 13).unwrap()
}

/// O relatório tem de estar parcial, com a linha no resumo e a lacuna obrigatória com o que fazer.
fn conferir_parcial(r: &Relatorio, conector: &str, fail_on: Option<LimiteFalha>) {
    let esperado = if fail_on.is_some() { 0 } else { 2 };
    assert_eq!(r.avaliacao.codigo_saida, esperado);
    let v: Value = serde_json::from_str(&renderizar(r, Formato::Json)).unwrap();
    assert_eq!(v["coverage_status"], "partial", "{v}");
    let lacuna = v["coverage_gaps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["validator"] == conector && g["required"] == true && g["accepted"] == false)
        .unwrap_or_else(|| panic!("{v}"));
    assert!(!lacuna["code"].as_str().unwrap().is_empty(), "{lacuna}");
    assert!(
        !lacuna["how_to_resolve"].as_str().unwrap().is_empty(),
        "{lacuna}"
    );
    for formato in [Formato::Texto, Formato::Markdown] {
        let s = renderizar(r, formato);
        assert!(
            s.lines()
                .any(|l| l.contains("Coverage:") && l.contains(conector)),
            "{s}"
        );
    }
}

fn opcoes(pasta: &Path, fail_on: Option<LimiteFalha>) -> OpcoesGithub {
    OpcoesGithub {
        pasta: pasta.to_path_buf(),
        alvo: None,
        perfil: None,
        visibilidade: None,
        fail_on,
        idioma: Idioma::En,
    }
}

const LIMITES: [Option<LimiteFalha>; 2] = [None, Some(LimiteFalha::Nunca)];

#[test]
fn github_check_sem_nada_validado_e_parcial() {
    let d = tempfile::tempdir().unwrap();
    for fail_on in LIMITES {
        let r = executar_github_check(&opcoes(d.path(), fail_on), hoje(), &acesso).unwrap();
        conferir_parcial(&r, "github", fail_on);
        let v: Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
        assert_eq!(v["coverage_gaps"][0]["code"], "report.github_not_validated");
        assert_eq!(v["not_verified"], serde_json::json!([]), "campo antigo");
    }
}

#[test]
fn github_content_sem_nada_validado_e_parcial() {
    let d = tempfile::tempdir().unwrap();
    for fail_on in LIMITES {
        let recursos = RecursosDoConteudo {
            gitleaks: None,
            denylist: None,
            prazo_termos: Duration::from_secs(1),
        };
        let r =
            executar_github_content_com(&opcoes(d.path(), fail_on), 1, hoje(), &acesso, recursos)
                .unwrap();
        conferir_parcial(&r, "github-content", fail_on);
    }
}

fn artefato(
    pasta: &Path,
    arquivos: Vec<std::path::PathBuf>,
    github: Option<&str>,
    perfil: Perfil,
    fail_on: Option<LimiteFalha>,
) -> Relatorio {
    let o = OpcoesArtefato {
        arquivos,
        github: github.map(str::to_string),
        pasta: pasta.to_path_buf(),
        perfil: Some(perfil),
        visibilidade: None,
        fail_on,
        idioma: Idioma::En,
    };
    executar_artifact_check(&o, hoje(), &acesso).unwrap()
}

#[test]
fn artifact_check_sem_artefato_algum_e_parcial() {
    let d = tempfile::tempdir().unwrap();
    for fail_on in LIMITES {
        let r = artefato(d.path(), vec![], Some("dono/app"), Perfil::Padrao, fail_on);
        conferir_parcial(&r, "android-artifact", fail_on);
    }
}

#[test]
fn artifact_check_com_arquivo_ilegivel_e_parcial_mesmo_no_poc() {
    let d = tempfile::tempdir().unwrap();
    let apk = d.path().join("quebrado.apk");
    std::fs::write(&apk, b"isto nao e um zip").unwrap();
    for fail_on in LIMITES {
        let r = artefato(d.path(), vec![apk.clone()], None, Perfil::Poc, fail_on);
        conferir_parcial(&r, "android-artifact", fail_on);
    }
}
