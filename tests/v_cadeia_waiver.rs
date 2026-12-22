//! O waiver das regras de origem do `supply-chain` vale só para o host que ele nomeia.

mod comum;

use assert_cmd::Command;
use comum::RepoTeste;
use repoguard::config::{carregar_config, salvar_config};
use serde_json::Value;

const COM_HOST: [&str; 4] = [
    "supply-chain.insecure-source",
    "supply-chain.unknown-source",
    "supply-chain.unpinned-git",
    "supply-chain.wrapper-unverified",
];

fn rg(r: &RepoTeste) -> Command {
    let mut c = comum::repoguard();
    c.current_dir(r.caminho())
        .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
        .env("REPOGUARD_TOOLS_DIR", r.caminho().join("sem-ferramentas"));
    c
}

fn data() -> String {
    (repoguard::scan::hoje_utc() + chrono::Days::new(30)).to_string()
}

fn saida(c: &mut Command, args: &[&str]) -> (i32, String) {
    let s = c.args(args).output().unwrap();
    let mut t = String::from_utf8_lossy(&s.stdout).into_owned();
    t.push_str(&String::from_utf8_lossy(&s.stderr));
    (s.status.code().unwrap(), t)
}

fn add(r: &RepoTeste, regra: &str, extra: &[&str]) -> (i32, String) {
    let d = data();
    let mut args = vec!["waiver", "add", "--rule", regra];
    args.extend_from_slice(extra);
    args.extend_from_slice(&["--reason", "r", "--author", "a", "--expires-on", &d]);
    saida(&mut rg(r), &args)
}

fn scan(r: &RepoTeste) -> Value {
    let s = rg(r).args(["scan", "--format", "json"]).output().unwrap();
    serde_json::from_slice(&s.stdout).unwrap()
}

/// `(regra, evidência, tipo)` dos achados do `supply-chain` e dos waivers inválidos.
fn achados(v: &Value) -> Vec<(String, String, String)> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            let r = f["rule"].as_str().unwrap();
            r.starts_with("supply-chain") || r.starts_with("waivers")
        })
        .map(|f| {
            let s = |c: &str| f[c].as_str().unwrap_or_default().to_string();
            (s("rule"), s("evidence"), s("type"))
        })
        .collect()
}

fn aceito(v: &Value, trecho: &str) -> bool {
    let a = achados(v);
    let alvo: Vec<_> = a.iter().filter(|(_, e, _)| e.contains(trecho)).collect();
    assert!(!alvo.is_empty(), "nenhum achado com {trecho}: {a:?}");
    alvo.iter().all(|(_, _, t)| t == "accepted")
}

fn lock(enderecos: &[(&str, &str)]) -> String {
    let p: Vec<String> = enderecos
        .iter()
        .map(|(nome, url)| {
            format!(
                "\"node_modules/{nome}\":{{\"resolved\":\"{url}\",\"integrity\":\"sha512-{}==\"}}",
                "A".repeat(86)
            )
        })
        .collect();
    format!("{{\"lockfileVersion\":3,\"packages\":{{{}}}}}", p.join(","))
}

fn repo(arquivos: &[(&str, &str)]) -> RepoTeste {
    let r = RepoTeste::novo();
    for (n, c) in arquivos {
        r.escrever(n, c);
    }
    r
}

fn yaml(regra: &str, host: Option<&str>) -> String {
    let host = host.map_or(String::new(), |h| format!("    host: {h}\n"));
    format!(
        "waivers:\n  - id: {regra}\n    scope: repository\n{host}    reason: r\n    author: a\n    expires_on: {}\n",
        data()
    )
}

const ESPELHO: (&str, &str) = ("a", "https://espelho.exemplo/a/-/a-1.tgz");
const NOVO: (&str, &str) = ("b", "https://novo.exemplo/b/-/b-1.tgz");

#[test]
fn o_espelho_aceito_nao_cobre_um_host_novo_no_mesmo_arquivo() {
    for escopo in [
        &["--file", "x/package-lock.json"][..],
        &["--folder", "x"],
        &["--repository-scope"],
    ] {
        let r = repo(&[("x/package-lock.json", &lock(&[ESPELHO, NOVO]))]);
        let antes = scan(&r);
        let mut args = escopo.to_vec();
        args.extend_from_slice(&["--host", "espelho.exemplo"]);
        let (codigo, t) = add(&r, "supply-chain.unknown-source", &args);
        assert_eq!(codigo, 0, "{t}");
        let v = scan(&r);
        assert!(aceito(&v, "espelho.exemplo"), "{escopo:?}");
        assert!(!aceito(&v, "novo.exemplo"), "{escopo:?}");
        // O host não muda o que o relatório mostra nem o `id` dos achados.
        let campos = |v: &Value| {
            let mut c: Vec<(String, String)> = v["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["rule"] == "supply-chain.unknown-source")
                .map(|f| (f["id"].to_string(), f["evidence"].to_string()))
                .collect();
            c.sort();
            c
        };
        assert_eq!(campos(&antes), campos(&v));
    }
}

#[test]
fn caixa_espacos_e_ponto_final_nao_importam_mas_sufixo_nao_casa() {
    let r = repo(&[("package-lock.json", &lock(&[ESPELHO]))]);
    for (host, vale) in [
        ("\"  ESPELHO.Exemplo.  \"", true),
        ("exemplo", false),
        ("a.espelho.exemplo", false),
    ] {
        r.escrever(
            ".repoguard.yml",
            yaml("supply-chain.unknown-source", Some(host)),
        );
        assert_eq!(aceito(&scan(&r), "espelho.exemplo"), vale, "{host}");
    }
}

#[test]
fn host_ausente_em_branco_ou_malformado_invalida_o_waiver() {
    let r = repo(&[("package-lock.json", &lock(&[ESPELHO]))]);
    let maus = [
        "https://espelho.exemplo",
        "espelho.exemplo/a",
        "espelho.exemplo:443",
        "usuario:senha-secreta@espelho.exemplo",
        "*.exemplo",
        "*",
        "espelho.exemplo..",
        "[::1]:80",
    ];
    for regra in COM_HOST {
        assert_eq!(add(&r, regra, &["--repository-scope"]).0, 3, "{regra}");
        assert_eq!(
            add(&r, regra, &["--repository-scope", "--host", "  "]).0,
            3,
            "{regra}"
        );
    }
    for mau in maus {
        let (codigo, t) = add(
            &r,
            "supply-chain.unknown-source",
            &["--repository-scope", "--host", mau],
        );
        assert_eq!(codigo, 3, "{mau}: {t}");
        assert!(!t.contains("senha-secreta"), "{t}");
    }
    assert!(!r.caminho().join(".repoguard.yml").exists());
    for host in [None, Some("\"\"")] {
        r.escrever(".repoguard.yml", yaml("supply-chain.unknown-source", host));
        let v = scan(&r);
        assert!(!aceito(&v, "espelho.exemplo"), "{host:?}");
        assert!(
            achados(&v)
                .iter()
                .any(|(r, e, _)| r == "waivers.invalid" && e.contains("`host`")),
            "{host:?}: {:?}",
            achados(&v)
        );
    }
    for mau in maus {
        r.escrever(
            ".repoguard.yml",
            yaml("supply-chain.unknown-source", Some(&format!("\"{mau}\""))),
        );
        let v = scan(&r);
        assert!(!aceito(&v, "espelho.exemplo"), "{mau}");
        assert!(
            achados(&v)
                .iter()
                .any(|(r, e, _)| r == "waivers.invalid" && e.contains("only the host")),
            "{mau}: {:?}",
            achados(&v)
        );
        // Um valor com usuário e senha não aparece em lugar nenhum.
        for args in [
            &["waiver", "list"][..],
            &["scan", "--format", "json"],
            &["scan", "--format", "text"],
            &["scan", "--format", "markdown"],
        ] {
            let (_, t) = saida(&mut rg(&r), args);
            assert!(!t.contains("senha-secreta"), "{args:?}: {t}");
        }
    }
}

#[test]
fn host_e_recusado_nas_outras_regras() {
    let r = repo(&[("requirements.txt", "a==1.0\n")]);
    for regra in [
        "supply-chain.missing-integrity",
        "supply-chain.install-script",
        "supply-chain",
        "forbidden-files.agent-trace",
    ] {
        let (codigo, t) = add(&r, regra, &["--repository-scope", "--host", "a.exemplo"]);
        assert_eq!(codigo, 3, "{regra}: {t}");
        r.escrever(".repoguard.yml", yaml(regra, Some("a.exemplo")));
        let v = scan(&r);
        assert!(
            achados(&v).iter().any(|(r, _, _)| r == "waivers.invalid"),
            "{regra}: {:?}",
            achados(&v)
        );
        std::fs::remove_file(r.caminho().join(".repoguard.yml")).unwrap();
    }
    // Sem `host`, as outras regras continuam como antes.
    r.escrever(
        ".repoguard.yml",
        yaml("supply-chain.missing-integrity", None),
    );
    assert!(aceito(&scan(&r), "without a hash"));
}

#[test]
fn o_endereco_de_outro_pacote_no_registro_oficial_nao_tem_waiver() {
    let r = repo(&[(
        "package-lock.json",
        &lock(&[("a", "https://registry.npmjs.org/outro/-/outro-1.tgz")]),
    )]);
    r.escrever(
        ".repoguard.yml",
        yaml("supply-chain.unknown-source", Some("registry.npmjs.org")),
    );
    assert!(!aceito(&scan(&r), "another package"));
}

#[test]
fn cada_regra_com_host_e_coberta_so_no_seu_host() {
    let wrapper = |h: &str| format!("distributionUrl=https\\://{h}/g/gradle-8.14-bin.zip\n");
    let pip = |e: &str, h: &str| format!("a @ {e}{h}/r.git\n");
    let casos: [(&str, &str, String); 3] = [
        (
            "supply-chain.insecure-source",
            "requirements.txt",
            "--index-url http://um.exemplo/s\n--extra-index-url http://dois.exemplo/s\n"
                .to_string(),
        ),
        (
            "supply-chain.unpinned-git",
            "requirements.txt",
            pip("git+https://", "um.exemplo")
                + &pip("git+https://", "dois.exemplo").replace("a @", "b @"),
        ),
        (
            "supply-chain.wrapper-unverified",
            "gradle/wrapper/gradle-wrapper.properties",
            wrapper("um.exemplo"),
        ),
    ];
    for (regra, arquivo, conteudo) in casos {
        let r = repo(&[(arquivo, &conteudo)]);
        r.escrever(".repoguard.yml", yaml(regra, Some("um.exemplo")));
        let v = scan(&r);
        assert!(aceito(&v, "um.exemplo"), "{regra}");
        if regra == "supply-chain.wrapper-unverified" {
            r.escrever(arquivo, wrapper("dois.exemplo"));
            assert!(!aceito(&scan(&r), "dois.exemplo"), "{regra}");
        } else {
            assert!(!aceito(&v, "dois.exemplo"), "{regra}");
        }
    }
}

/// Dois repositórios na mesma linha são dois achados: aceitar um não esconde o outro.
#[test]
fn gradle_dois_hosts_na_mesma_linha() {
    let r = repo(&[(
        "build.gradle",
        "repositories { maven { url 'https://um.exemplo/m' }; maven { url 'https://dois.exemplo/m' } }\n",
    )]);
    r.escrever(
        ".repoguard.yml",
        yaml("supply-chain.unknown-source", Some("um.exemplo")),
    );
    let v = scan(&r);
    assert!(aceito(&v, "um.exemplo"));
    assert!(!aceito(&v, "dois.exemplo"));
}

/// O `source` e os espelhos do Composer com outro host saem à parte, mesmo quando o `dist` já é
/// desconhecido.
#[test]
fn composer_cada_host_de_um_pacote_e_um_achado() {
    let lock = r#"{"packages":[{"name":"a/b","dist":{"type":"zip","url":"https://um.exemplo/a.zip",
"mirrors":[{"url":"https://tres.exemplo/a.zip"}]},
"source":{"type":"git","url":"https://dois.exemplo/a/b.git","reference":"0123456789abcdef0123456789abcdef01234567"}}]}"#;
    let r = repo(&[("composer.lock", lock)]);
    r.escrever(
        ".repoguard.yml",
        yaml("supply-chain.unknown-source", Some("um.exemplo")),
    );
    let v = scan(&r);
    assert!(aceito(&v, "um.exemplo"));
    assert!(!aceito(&v, "dois.exemplo"));
    assert!(!aceito(&v, "tres.exemplo"));
}

#[test]
fn o_host_aparece_nos_relatorios_e_sobrevive_a_regravacao() {
    let r = repo(&[("package-lock.json", &lock(&[ESPELHO]))]);
    let (codigo, t) = add(
        &r,
        "supply-chain.unknown-source",
        &["--repository-scope", "--host", "Espelho.Exemplo."],
    );
    assert_eq!(codigo, 0, "{t}");
    let v = scan(&r);
    assert_eq!(v["active_waivers"][0]["host"], "espelho.exemplo");
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "supply-chain.unknown-source")
        .unwrap();
    assert_eq!(f["waiver"]["host"], "espelho.exemplo");
    for args in [
        &["waiver", "list"][..],
        &["scan", "--format", "text"],
        &["scan", "--format", "markdown"],
    ] {
        let (_, t) = saida(&mut rg(&r), args);
        assert!(
            t.contains("host espelho.exemplo") || t.contains("host `espelho.exemplo`"),
            "{args:?}: {t}"
        );
    }
    let cfg = carregar_config(r.caminho()).unwrap();
    salvar_config(r.caminho(), &cfg).unwrap();
    assert_eq!(carregar_config(r.caminho()).unwrap(), cfg);
    assert_eq!(cfg.waivers[0].host.as_deref(), Some("espelho.exemplo"));
}
