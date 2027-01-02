//! O JSON decide sozinho: `outcome` e `exit_code` no relatório, e o erro operacional também em JSON.

mod comum;

use comum::RepoTeste;
use serde_json::Value;
use std::path::Path;

/// Montados em tempo de execução: a auto-varredura não deve acusar este arquivo.
fn token() -> String {
    ["ghp", "_", "Zq9SYNTHETICmarker0123456789abcdefgh"].concat()
}

fn pessoa() -> String {
    ["fulana.sintetica", "@", "exemplo-pessoal.test"].concat()
}

fn repo() -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# P\n");
    r.commit("base");
    r
}

struct Saida {
    codigo: i32,
    stdout: String,
    stderr: String,
}

fn rodar(dir: &Path, args: &[&str]) -> Saida {
    let vazia = tempfile::tempdir().unwrap();
    let s = comum::repoguard()
        .current_dir(dir)
        .env("REPOGUARD_DENYLIST", dir.join("nao-existe-denylist.yml"))
        .env("REPOGUARD_TOOLS_DIR", vazia.path())
        .args(args)
        .output()
        .unwrap();
    Saida {
        codigo: s.status.code().unwrap(),
        stdout: String::from_utf8(s.stdout).unwrap(),
        stderr: String::from_utf8(s.stderr).unwrap(),
    }
}

/// O stdout é um JSON só, de erro, com código 3, e a linha de sempre continua no stderr.
fn erro_em_json(dir: &Path, args: &[&str], code: &str) -> Value {
    let s = rodar(dir, args);
    assert_eq!(s.codigo, 3, "{args:?}: {}{}", s.stdout, s.stderr);
    let v: Value = serde_json::from_str(&s.stdout)
        .unwrap_or_else(|e| panic!("{args:?}: json inválido ({e}): {}", s.stdout));
    let chaves: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        chaves,
        [
            "schema_version",
            "language",
            "repoguard_version",
            "outcome",
            "exit_code",
            "error"
        ],
        "{v}"
    );
    assert_eq!(v["schema_version"], 3);
    assert_eq!(v["outcome"], "error");
    assert_eq!(v["exit_code"], 3);
    assert_eq!(v["error"]["code"], code, "{v}");
    assert!(!v["error"]["message"].as_str().unwrap().is_empty(), "{v}");
    assert!(!s.stderr.trim().is_empty(), "{args:?}: sem linha no stderr");
    v
}

const COMANDOS: [&[&str]; 4] = [
    &["scan", "--format", "json"],
    &["github", "check", "--format", "json"],
    &["github", "content", "--format", "json"],
    &["artifact", "check", "x.apk", "--format", "json"],
];

#[test]
fn erro_de_configuracao_em_json_nos_quatro_comandos() {
    let r = repo();
    r.escrever(".repoguard.yml", format!("{}: 1\n", token()));
    // O `artifact check` confere a entrada antes de ler a configuração.
    r.escrever("x.apk", "nao e um apk");
    for args in COMANDOS {
        let v = erro_em_json(r.caminho(), args, "config.yaml_unknown_field_accepted");
        assert!(!v.to_string().contains(&token()), "{v}");
    }
}

#[test]
fn erro_nao_leva_valor_nem_caminho_para_o_json() {
    let r = repo();
    // Alvo com token e e-mail: o stderr continua como era, o JSON não repete.
    let alvo = format!("https://{}@github.com/{}", token(), pessoa());
    for args in [
        vec!["scan", "--format", "json", "--github", alvo.as_str()],
        vec!["github", "check", alvo.as_str(), "--format", "json"],
        vec!["github", "content", alvo.as_str(), "--format", "json"],
        vec![
            "artifact",
            "check",
            "--github",
            alvo.as_str(),
            "--format",
            "json",
        ],
    ] {
        let v = erro_em_json(r.caminho(), &args, "github.invalid_target");
        let s = v.to_string();
        assert!(!s.contains(&token()) && !s.contains(&pessoa()), "{s}");
    }
    let falta = r.caminho().join(pessoa());
    let falta = falta.to_str().unwrap();
    let v = erro_em_json(
        r.caminho(),
        &["scan", falta, "--format", "json"],
        "scope.cannot_access",
    );
    assert!(!v.to_string().contains(&pessoa()), "{v}");
}

#[test]
fn idioma_do_arquivo_invalido_sai_em_json() {
    let r = repo();
    r.escrever(".repoguard.yml", format!("language: {}\n", token()));
    let v = erro_em_json(
        r.caminho(),
        &["scan", "--format", "json"],
        "config.unknown_language",
    );
    assert!(!v.to_string().contains(&token()), "{v}");
}

#[test]
fn codigo_do_erro_nao_depende_do_idioma() {
    let r = repo();
    let v = erro_em_json(
        r.caminho(),
        &["--lang", "pt-BR", "scan", "nao-existe", "--format", "json"],
        "scope.cannot_access",
    );
    assert_eq!(v["language"], "pt-BR");
}

#[test]
fn falha_de_out_sai_em_um_json_so() {
    let r = repo();
    erro_em_json(
        r.caminho(),
        &["scan", "--format", "json", "--out", "nao/existe/r.json"],
        "scan.write_failed",
    );
}

#[test]
fn sem_format_json_o_erro_fica_so_no_stderr() {
    let r = repo();
    for args in [
        &["scan", "nao-existe"][..],
        &["scan", "nao-existe", "--format", "markdown"],
        // Erro de uso e de `--lang`: só stderr, mesmo com `--format json`.
        &["scan", "--format", "json", "--nao-existe"],
        &["--lang", "xx", "scan", "--format", "json"],
    ] {
        let s = rodar(r.caminho(), args);
        assert_eq!(s.codigo, 3, "{args:?}");
        assert!(s.stdout.is_empty(), "{args:?}: {}", s.stdout);
        assert!(!s.stderr.is_empty(), "{args:?}");
    }
}

#[test]
fn relatorio_traz_outcome_e_o_codigo_do_processo() {
    let r = repo();
    for extra in [&[][..], &["--fail-on", "never"]] {
        for args in [
            &["scan", "--format", "json"][..],
            // Sem alvo nada é validado: nunca `pass`.
            &["github", "check", "--format", "json"],
            &["github", "content", "--format", "json"],
        ] {
            let args = [args, extra].concat();
            let s = rodar(r.caminho(), &args);
            let v: Value = serde_json::from_str(&s.stdout).unwrap();
            assert_eq!(v["exit_code"], s.codigo, "{args:?}: {v}");
            assert_eq!(v["outcome"], "not_verified", "{args:?}: {v}");
        }
        let args = [
            &["artifact", "check", "x.apk", "--format", "json"][..],
            extra,
        ]
        .concat();
        r.escrever("x.apk", "nao e um apk");
        let s = rodar(r.caminho(), &args);
        let v: Value = serde_json::from_str(&s.stdout).unwrap();
        assert_eq!(v["exit_code"], s.codigo, "{args:?}: {v}");
        assert_ne!(v["outcome"], "pass", "{args:?}: {v}");
    }
}

/// O erro do arquivo de `--policy` também sai em JSON, sem o caminho nem valor do arquivo.
#[test]
fn erro_da_politica_sai_em_json() {
    let r = repo();
    r.escrever("policy.yml", "profile: poc\n");
    let fora = tempfile::tempdir().unwrap();
    let quebrada = fora.path().join("politica-sintetica.yml");
    std::fs::write(&quebrada, format!("profile: {}\n", token())).unwrap();
    for (arquivo, code) in [
        (r.caminho().join("policy.yml"), "config.policy_inside"),
        (fora.path().join("ausente.yml"), "config.read_failed"),
    ] {
        let arquivo = arquivo.to_str().unwrap().to_string();
        let args = ["scan", ".", "--format", "json", "--policy", &arquivo];
        let v = erro_em_json(r.caminho(), &args, code);
        assert!(!v.to_string().contains("policy.yml"), "{v}");
        assert!(v.to_string().contains("--policy"), "{v}");
    }
    let quebrada = quebrada.to_str().unwrap().to_string();
    let s = rodar(
        r.caminho(),
        &["scan", ".", "--format", "json", "--policy", &quebrada],
    );
    assert_eq!(s.codigo, 3);
    let v: Value = serde_json::from_str(&s.stdout).unwrap();
    assert_eq!(v["outcome"], "error");
    assert!(!s.stdout.contains(&token()), "{}", s.stdout);
    assert!(!s.stdout.contains("politica-sintetica"), "{}", s.stdout);
}
