mod comum;

use predicates::prelude::*;

#[test]
fn versao_responde() {
    comum::repoguard()
        .arg("--version")
        .assert()
        .success()
        .code(0)
        .stdout(predicate::str::contains("repoguard"));
}

/// Saída padrão fechada antes de o processo escrever: o `print!` do relatório entra em pânico. O pânico
/// fora dos validadores tem de virar código 3, com uma linha genérica no stderr e sem o texto do pânico.
/// O `scan` só escreve no fim, depois de varrer, o que dá folga para a saída já estar fechada.
/// Roda `scan` com a saída padrão fechada (o que faz o `print!` do relatório entrar em pânico) e devolve
/// o código e o stderr. `extra` são argumentos a mais, como `--lang`.
fn scan_com_panico(extra: &[&str]) -> (Option<i32>, String) {
    let pasta = tempfile::tempdir().unwrap();
    std::fs::write(pasta.path().join("a.txt"), "a\n").unwrap();
    let mut filho = std::process::Command::new(assert_cmd::cargo::cargo_bin("repoguard"))
        .arg("scan")
        .arg(pasta.path())
        .args(extra)
        .env("REPOGUARD_DENYLIST", pasta.path().join("nao-existe.yml"))
        .env_remove("REPOGUARD_DEBUG")
        .env_remove("REPOGUARD_LANG")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(filho.stdout.take());
    let saida = filho.wait_with_output().unwrap();
    (
        saida.status.code(),
        String::from_utf8_lossy(&saida.stderr).to_string(),
    )
}

#[test]
fn panico_fora_de_validador_sai_3_sem_detalhe() {
    let (codigo, stderr) = scan_com_panico(&[]);
    assert_eq!(codigo, Some(3), "{stderr}");
    assert!(!stderr.contains("failed printing"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(
        stderr.contains("internal repoguard error (panic)"),
        "{stderr}"
    );
}

#[test]
fn linha_de_panico_sai_no_idioma_da_flag() {
    let (codigo, stderr) = scan_com_panico(&["--lang", "pt-BR"]);
    assert_eq!(codigo, Some(3), "{stderr}");
    assert!(
        stderr.contains("erro interno do repoguard (pânico)"),
        "{stderr}"
    );
}

#[test]
fn explain_mostra_fontes() {
    comum::repoguard()
        .args(["explain", "forbidden-files.signing-key"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Sources:"))
        .stdout(predicate::str::contains(
            "\n  https://developer.android.com/studio/publish/app-signing\n",
        ));
}

#[test]
fn explain_sem_fontes_nao_mostra_secao() {
    comum::repoguard()
        .args(["explain", "forbidden-files.large-binary"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Sources:").not());
}
