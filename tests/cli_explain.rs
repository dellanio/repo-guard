use assert_cmd::Command;

/// `explain` não lê repositório: roda de qualquer pasta.
fn rg_sem_repo() -> Command {
    let pasta = std::env::temp_dir();
    let mut c = Command::cargo_bin("repoguard").unwrap();
    c.current_dir(pasta);
    c
}

#[test]
fn explain_regra_com_id_novo() {
    let s = rg_sem_repo()
        .args(["explain", "secrets.secret-in-history"])
        .output()
        .unwrap();
    assert_eq!(s.status.code(), Some(0));
    let saida = String::from_utf8_lossy(&s.stdout);
    assert!(saida.contains("secrets.secret-in-history"));
    assert!(saida.contains("Nível: critical"), "{saida}");
}

#[test]
fn explain_id_antigo_e_regra_desconhecida() {
    let s = rg_sem_repo()
        .args(["explain", "segredos.segredo-no-historico"])
        .output()
        .unwrap();
    assert_eq!(s.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&s.stderr).contains("regra desconhecida"));
}
