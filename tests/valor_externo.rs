use repoguard::valor_externo::{TipoExterno, detectar};

#[test]
fn detectar_reconhece_as_cinco_formas() {
    for v in [
        "$DB_SENHA",
        "${DB_SENHA}",
        "{env.DB_SENHA}",
        "{$DB_SENHA}",
        "%DB_SENHA%",
        "postgres://u:${PASS}@host/db",
    ] {
        assert_eq!(detectar(v), Some(TipoExterno::VariavelDeAmbiente), "{v}");
    }
}

#[test]
fn detectar_ignora_cifrao_literal_sem_nome() {
    for v in [
        "US$ 10",
        "100%",
        "$",
        "${}",
        "{env.}",
        "{$}",
        "5 % de 10 %",
        "$1",
        "abc",
        "",
    ] {
        assert_eq!(detectar(v), None, "{v}");
    }
}
