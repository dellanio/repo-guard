use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn versao_responde() {
    Command::cargo_bin("repoguard")
        .unwrap()
        .arg("--version")
        .assert()
        .success()
        .code(0)
        .stdout(predicate::str::contains("repoguard"));
}
