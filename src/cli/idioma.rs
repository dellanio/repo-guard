//! Escolha do idioma dos textos (§6.4): `--lang`, depois `REPOGUARD_LANG`, depois `language:` no
//! `.repoguard.yml` da pasta do comando, e por fim `en`.

use super::{erro, erro_no_json};
use repoguard::config::idioma_do_repo;
use repoguard::escopo::descobrir_raiz;
use repoguard::i18n::{Idioma, Msg, msg, t};
use std::path::Path;
use std::process::ExitCode;

/// O idioma de um código ou o erro "idioma desconhecido" com os códigos aceitos.
fn de_codigo(codigo: &str) -> Result<Idioma, Msg> {
    Idioma::de_codigo(codigo)
        .ok_or_else(|| msg::cli_unknown_language(Idioma::aceitos(), codigo.to_string()))
}

/// A variável de ambiente sem os espaços das pontas; vazia conta como ausente.
fn variavel_efetiva(env: Option<&str>) -> Option<&str> {
    env.map(str::trim).filter(|v| !v.is_empty())
}

/// Escolhe o idioma: `flag`, depois `env`, depois o `language:` do `.repoguard.yml` de `pasta`, depois
/// `en`. O primeiro que existir vence; se for desconhecido, o resultado é o erro (nunca cai para o próximo).
pub fn resolver(flag: Option<&str>, env: Option<&str>, pasta: &Path) -> Result<Idioma, Msg> {
    if let Some(f) = flag {
        return de_codigo(f);
    }
    if let Some(v) = variavel_efetiva(env) {
        return de_codigo(v);
    }
    // A config fica na raiz do repositório, que pode estar acima de `pasta`.
    let raiz = descobrir_raiz(pasta).unwrap_or_else(|_| pasta.to_path_buf());
    match idioma_do_repo(&raiz) {
        // Mesmo texto do erro de configuração (`ErroConfig::Invalida`), com ou sem `--lang`.
        Some(c) => Idioma::de_codigo(&c).ok_or_else(|| {
            let m = msg::config_unknown_language(Idioma::aceitos(), c);
            msg::config_invalid(t(Idioma::default(), &m))
        }),
        None => Ok(Idioma::default()),
    }
}

/// O idioma em que o erro de idioma desconhecido é escrito: se a flag é a errada, o da variável (se
/// válida) ou `en`; se a variável ou o arquivo é o errado, `en`.
fn idioma_do_erro(flag: Option<&str>, env: Option<&str>) -> Idioma {
    match flag {
        Some(_) => variavel_efetiva(env)
            .and_then(Idioma::de_codigo)
            .unwrap_or_default(),
        None => Idioma::default(),
    }
}

/// Como `resolver`, lendo `REPOGUARD_LANG`; no erro, imprime a mensagem no stderr e devolve o código 3.
pub fn resolver_ou_sair(flag: Option<&str>, pasta: &Path) -> Result<Idioma, ExitCode> {
    let env = std::env::var("REPOGUARD_LANG").ok();
    resolver(flag, env.as_deref(), pasta).map_err(|m| {
        let idioma = idioma_do_erro(flag, env.as_deref());
        // `--lang` e `REPOGUARD_LANG` são erro de uso, só no stderr; o `language:` do arquivo é erro
        // operacional e sai também em JSON.
        if flag.is_none() && variavel_efetiva(env.as_deref()).is_none() {
            let codigo = msg::config_unknown_language("", "").chave();
            let texto = msg::config_unknown_language(Idioma::aceitos(), "…".to_string());
            let texto = msg::config_invalid(t(idioma, &texto));
            erro_no_json(idioma, codigo, &t(idioma, &texto));
        }
        erro(idioma, &m)
    })
}

/// O idioma que `--lang` ou `REPOGUARD_LANG` pedem, se for um código válido; sem ler arquivo. Serve à
/// linha de pânico, que não pode falhar: valor ausente ou desconhecido dá `None`.
pub fn de_flag_ou_variavel(flag: Option<&str>) -> Option<Idioma> {
    let env = std::env::var("REPOGUARD_LANG").ok();
    match flag {
        Some(f) => Idioma::de_codigo(f),
        None => variavel_efetiva(env.as_deref()).and_then(Idioma::de_codigo),
    }
}
