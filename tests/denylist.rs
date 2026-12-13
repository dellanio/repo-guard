use repoguard::config::Denylist;
use repoguard::denylist::{ErroDenylist, compilar};

fn dl(literais: &[&str], regex: &[&str], emails: &[&str]) -> Denylist {
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect();
    Denylist {
        literais: v(literais),
        regex: v(regex),
        allowed_git_emails: v(emails),
    }
}

#[test]
fn literal_casa_sem_diferenciar_caixa() {
    let c = compilar(&dl(&["Projeto-Secreto"], &[], &[])).unwrap();
    assert_eq!(c.termos(b"um projeto-secreto aqui"), vec![3..18]);
}

#[test]
fn literal_vazio_e_ignorado() {
    let c = compilar(&dl(&["", "   "], &[], &[])).unwrap();
    assert!(!c.tem_termos());
    assert!(c.termos(b"abc").is_empty());
}

#[test]
fn regex_casa() {
    let c = compilar(&dl(&[], &["srv-[0-9]+"], &[])).unwrap();
    assert!(c.tem_termos());
    assert_eq!(c.termos(b"host srv-42 ok"), vec![5..11]);
}

#[test]
fn regex_invalida_devolve_o_indice() {
    assert_eq!(
        compilar(&dl(&[], &["ok", "("], &[])).err(),
        Some(ErroDenylist::Regex(1))
    );
}

#[test]
fn termos_vem_ordenados_e_sem_repeticao() {
    let c = compilar(&dl(&["abc", "ABC"], &["b"], &[])).unwrap();
    assert_eq!(c.termos(b"xabc abc"), vec![1..4, 2..3, 5..8, 6..7]);
}

#[test]
fn email_permitido_por_glob_sem_caixa() {
    let c = compilar(&dl(&[], &[], &["*@users.noreply.github.com"])).unwrap();
    assert!(c.tem_emails_permitidos());
    assert!(c.email_permitido(&["Fulano", "@Users.Noreply", ".GitHub.com"].concat()));
    assert!(!c.email_permitido(&["x", "@gmail", ".com"].concat()));
    assert!(!c.email_permitido("x@users.noreply.github.com.evil.example"));
}

#[test]
fn glob_sem_asterisco_e_igualdade() {
    let c = compilar(&dl(&[], &[], &["dev@empresa.example"])).unwrap();
    assert!(c.email_permitido("dev@empresa.example"));
    assert!(!c.email_permitido("xdev@empresa.example"));
    assert!(!c.email_permitido("devXempresa.example"));
}
