mod comum;

use chrono::NaiveDate;
use repoguard::config::*;
use repoguard::i18n::{Idioma, Msg, t};
use repoguard::modelo::{Perfil, Visibilidade};
use std::fs;
use tempfile::tempdir;

/// O texto inglês de uma mensagem: os testes não dependem do idioma da máquina.
fn en(m: &Msg) -> String {
    t(Idioma::En, m)
}

fn com_yaml(yaml: &str) -> (tempfile::TempDir, Result<ConfigProjeto, ErroConfig>) {
    let d = tempdir().unwrap();
    fs::write(d.path().join(".repoguard.yml"), yaml).unwrap();
    let r = carregar_config(d.path());
    (d, r)
}

#[test]
fn sem_arquivo_usa_padrao() {
    let d = tempdir().unwrap();
    let c = carregar_config(d.path()).unwrap();
    assert_eq!(c.perfil, None);
    assert_eq!(c.releases_publicos, 20);
    assert!(c.waivers.is_empty());
}

#[test]
fn publico_true_equivale_a_visibilidade_publica() {
    let (_d, r) = com_yaml("public: true\n");
    assert_eq!(r.unwrap().visibilidade, Some(Visibilidade::Publica));
    let (_d, r) = com_yaml("public: false\n");
    assert_eq!(r.unwrap().visibilidade, Some(Visibilidade::Privada));
    let (_d, r) = com_yaml("visibility: private\nprofile: production\ngithub:\n  repo: a/b\n");
    let c = r.unwrap();
    assert_eq!(c.visibilidade, Some(Visibilidade::Privada));
    assert_eq!(c.perfil, Some(Perfil::Producao));
    assert_eq!(c.github_repo.as_deref(), Some("a/b"));
}

#[test]
fn chave_desconhecida_e_erro() {
    let (_d, r) = com_yaml("profile: standard\nperfill: x\n");
    match r {
        Err(ErroConfig::Yaml { linha, arquivo, .. }) => {
            assert_eq!(linha, 2);
            assert!(arquivo.ends_with(".repoguard.yml"));
        }
        outro => panic!("esperava Yaml, veio {outro:?}"),
    }
}

#[test]
fn yaml_quebrado_informa_linha() {
    let (_d, r) = com_yaml("profile: [");
    match r {
        Err(e @ ErroConfig::Yaml { .. }) => {
            if let ErroConfig::Yaml { linha, .. } = &e {
                assert_eq!(*linha, 1);
            }
            assert!(e.to_string().contains(".repoguard.yml"));
        }
        outro => panic!("esperava Yaml, veio {outro:?}"),
    }
}

#[test]
fn agente_permitido_com_curinga_e_invalido() {
    let (_d, r) = com_yaml("allowed_agents:\n  - path: \"*.md\"\n    reason: x\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
}

#[test]
fn agente_permitido_pasta_e_invalido() {
    let (_d, r) = com_yaml("allowed_agents:\n  - path: \".claude/\"\n    reason: x\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
    let (_d, r) = com_yaml("allowed_agents:\n  - path: docs/superpowers/plano.md\n    reason: x\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
}

#[test]
fn agente_permitido_caminho_inseguro_e_invalido() {
    for c in [
        "../AGENTS.md",
        "a/../AGENTS.md",
        "/AGENTS.md",
        "a\\AGENTS.md",
    ] {
        let (_d, r) = com_yaml(&format!(
            "allowed_agents:
  - path: '{c}'
    reason: x
"
        ));
        assert!(matches!(r, Err(ErroConfig::Invalida(_))), "{c}");
    }
}

#[test]
fn agente_permitido_sem_motivo_e_invalido() {
    let (_d, r) = com_yaml("allowed_agents:\n  - path: AGENTS.md\n    reason: \"  \"\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
}

#[test]
fn agente_permitido_valido() {
    let (_d, r) = com_yaml("allowed_agents:\n  - path: AGENTS.md\n    reason: \"x\"\n");
    let c = r.unwrap();
    assert_eq!(c.agentes_permitidos[0].caminho, "AGENTS.md");
    let (_d, r) = com_yaml("allowed_agents:\n  - path: sub/AGENTS.md\n    reason: \"x\"\n");
    assert!(r.is_ok());
}

#[test]
fn waiver_alcances() {
    let yaml = "waivers:
  - id: a
    file: src/x.rs
    line: 3
    line_hash: abc
    reason: m
    author: dono
    expires_on: 2027-01-31
  - id: b
    target: github
  - id: c
    folder: vendor
  - id: d
    scope: repository
";
    let (_d, r) = com_yaml(yaml);
    let c = r.unwrap();
    assert_eq!(
        c.waivers[0].alcance,
        AlcanceWaiver::Arquivo {
            arquivo: "src/x.rs".into(),
            linha: Some(3),
            hash_linha: Some("abc".into())
        }
    );
    assert_eq!(c.waivers[0].expira_em, NaiveDate::from_ymd_opt(2027, 1, 31));
    assert_eq!(c.waivers[0].autor.as_deref(), Some("dono"));
    assert_eq!(c.waivers[1].alcance, AlcanceWaiver::Github);
    assert_eq!(c.waivers[2].alcance, AlcanceWaiver::Pasta("vendor".into()));
    assert_eq!(c.waivers[3].alcance, AlcanceWaiver::Repositorio);
}

#[test]
fn waiver_com_alcance_ambiguo_ou_ausente_e_invalido() {
    for w in [
        "  - id: z\n",
        "  - id: z\n    file: a\n    folder: b\n",
        "  - id: z\n    target: gitlab\n",
        "  - id: z\n    scope: tudo\n",
        "  - id: z\n    line: 3\n    folder: b\n",
    ] {
        let (_d, r) = com_yaml(&format!("waivers:\n{w}"));
        match r {
            Err(ErroConfig::Invalida(m)) => assert!(en(&m).contains('z'), "{m:?}"),
            outro => panic!("esperava Invalida para {w:?}, veio {outro:?}"),
        }
    }
}

#[test]
fn denylist_de_caminho() {
    let d = tempdir().unwrap();
    let p = d.path().join("owner-denylist.yml");
    let permitido = ["eu", "@users.noreply", ".github.com"].concat();
    fs::write(
        &p,
        format!("literals: [segredo1, segredo2]\nallowed_git_emails: [{permitido}]\n"),
    )
    .unwrap();
    let dl = carregar_denylist_de(&p).unwrap().unwrap();
    assert_eq!(dl.literais, vec!["segredo1", "segredo2"]);
    assert!(dl.regex.is_empty());
    assert_eq!(dl.allowed_git_emails, vec![permitido]);
}

#[test]
fn denylist_ausente_e_none() {
    let d = tempdir().unwrap();
    assert!(
        carregar_denylist_de(&d.path().join("nao-existe.yml"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn denylist_com_chave_desconhecida_e_erro() {
    let d = tempdir().unwrap();
    let p = d.path().join("d.yml");
    fs::write(&p, "literal: [x]\n").unwrap();
    assert!(matches!(
        carregar_denylist_de(&p),
        Err(ErroConfig::Yaml { linha: 1, .. })
    ));
}

#[test]
fn ignorar_repoguard_yml_e_invalido() {
    let (_d, r) = com_yaml("ignored: [\"*.yml\"]\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
    let (_d, r) = com_yaml("ignored: [\"[\"]\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
    let (_d, r) = com_yaml("ignored: [\"vendor/**\"]\n");
    assert!(r.is_ok());
}

#[test]
fn salvar_e_recarregar_preserva_valores() {
    let d = tempdir().unwrap();
    let cfg = ConfigProjeto {
        de_politica: false,
        perfil: Some(Perfil::Producao),
        visibilidade: Some(Visibilidade::Publica),
        idioma: Some(Idioma::Fr),
        releases_publicos: 7,
        github_repo: Some("dono/repo".into()),
        desligados: vec!["hygiene".into()],
        ignorados: vec!["vendor/**".into()],
        agentes_permitidos: vec![AgentePermitido {
            caminho: "AGENTS.md".into(),
            motivo: "documentado".into(),
        }],
        waivers: vec![
            Waiver {
                id: "w1".into(),
                alcance: AlcanceWaiver::Arquivo {
                    arquivo: "a.rs".into(),
                    linha: Some(2),
                    hash_linha: Some("h".into()),
                },
                motivo: Some("m".into()),
                autor: Some("eu".into()),
                expira_em: NaiveDate::from_ymd_opt(2027, 5, 1),
                pacote: None,
                vulnerabilidade: None,
                host: None,
                achado: Some("012345678901".into()),
                aprovado_em: NaiveDate::from_ymd_opt(2027, 1, 2),
            },
            Waiver {
                id: "w2".into(),
                alcance: AlcanceWaiver::Github,
                motivo: None,
                autor: None,
                expira_em: None,
                pacote: None,
                vulnerabilidade: None,
                host: None,
                achado: Some("1e5000000000".into()),
                aprovado_em: None,
            },
            Waiver {
                id: "w3".into(),
                alcance: AlcanceWaiver::Pasta("p".into()),
                motivo: None,
                autor: None,
                expira_em: None,
                pacote: None,
                vulnerabilidade: None,
                host: None,
                achado: None,
                aprovado_em: None,
            },
            Waiver {
                id: "w4".into(),
                alcance: AlcanceWaiver::Repositorio,
                motivo: None,
                autor: None,
                expira_em: None,
                pacote: None,
                vulnerabilidade: None,
                host: None,
                achado: None,
                aprovado_em: None,
            },
        ],
    };
    salvar_config(d.path(), &cfg).unwrap();
    assert_eq!(carregar_config(d.path()).unwrap(), cfg);
}

const VALOR: &str = "segredo-super-123";

#[test]
fn erro_de_yaml_nao_ecoa_valores() {
    for yaml in [
        format!("profile: {VALOR} abc\n"),
        format!("public_releases: \"{VALOR} abc\"\n"),
        format!("profile: standard\n{VALOR}: 1\n"),
        format!("waivers:\n  - id: z\n    scope: repository\n    line: {VALOR}\n"),
        format!("waivers:\n  - id: z\n    target: {VALOR}\n"),
        format!("waivers:\n  - id: z\n    scope: {VALOR}\n"),
        format!("visibility: [{VALOR}\n"),
    ] {
        let (_d, r) = com_yaml(&yaml);
        let e = r.expect_err(&yaml);
        let m = e.to_string();
        assert!(!m.contains(VALOR), "{yaml:?} -> {m}");
    }
}

#[test]
fn erro_de_yaml_mantem_arquivo_linha_e_tipo() {
    let (_d, r) = com_yaml(&format!("profile: standard\nvisibility: {VALOR}\n"));
    let e = r.unwrap_err();
    let m = e.to_string();
    assert!(m.contains(".repoguard.yml:2:"), "{m}");
    assert!(m.contains("value not accepted"), "{m}");
    assert!(m.contains("public"), "a lista do esquema ajuda: {m}");
}

#[test]
fn config_que_nao_e_arquivo_comum_e_recusada() {
    let d = tempdir().unwrap();
    fs::create_dir(d.path().join(".repoguard.yml")).unwrap();
    match carregar_config(d.path()) {
        Err(ErroConfig::Invalida(m)) => assert!(en(&m).contains("it is not followed"), "{m:?}"),
        outro => panic!("esperava Invalida, veio {outro:?}"),
    }
    assert!(salvar_config(d.path(), &ConfigProjeto::default()).is_err());
    assert!(d.path().join(".repoguard.yml").is_dir());
}

#[test]
fn config_acima_do_limite_e_recusada() {
    let d = tempdir().unwrap();
    let grande = vec![b'#'; 5 * 1024 * 1024 + 1];
    fs::write(d.path().join(".repoguard.yml"), grande).unwrap();
    assert!(matches!(
        carregar_config(d.path()),
        Err(ErroConfig::Invalida(_))
    ));
}

#[test]
fn config_por_link_simbolico_nao_e_lida_nem_gravada() {
    let d = tempdir().unwrap();
    let alvo_dir = tempdir().unwrap();
    let alvo = alvo_dir.path().join("alvo.yml");
    let conteudo = format!("profile: {VALOR}\n");
    fs::write(&alvo, &conteudo).unwrap();
    if !comum::link_arquivo(&alvo, &d.path().join(".repoguard.yml")) {
        return;
    }
    match carregar_config(d.path()) {
        Err(ErroConfig::Invalida(m)) => {
            let m = en(&m);
            assert!(m.contains("symbolic link"), "{m}");
            assert!(!m.contains(VALOR), "{m}");
        }
        outro => panic!("esperava Invalida, veio {outro:?}"),
    }
    assert!(salvar_config(d.path(), &ConfigProjeto::default()).is_err());
    assert_eq!(fs::read_to_string(&alvo).unwrap(), conteudo);
}

#[test]
fn salvar_nao_deixa_temporario() {
    let d = tempdir().unwrap();
    salvar_config(d.path(), &ConfigProjeto::default()).unwrap();
    salvar_config(d.path(), &ConfigProjeto::default()).unwrap();
    let nomes: Vec<String> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(nomes, vec![".repoguard.yml"]);
}

#[test]
fn erro_de_tipo_no_yml_nao_ecoa_valor_que_contem_expected() {
    for yaml in [
        "profile: \"x, expected segredo-falso-123\"\n",
        "profile: \"x, expected one of segredo-falso-123\"\n",
        "segredo-falso-123, expected y: 1\n",
    ] {
        let (_d, r) = com_yaml(yaml);
        let m = r.expect_err(yaml).to_string();
        assert!(!m.contains("segredo-falso-123"), "{yaml:?} -> {m}");
    }
}

#[test]
fn denylist_com_chave_antiga_explica_a_nova_sem_valor() {
    let d = tempdir().unwrap();
    let p = d.path().join("d.yml");
    fs::write(&p, "literais: [valor-secreto-9]\n").unwrap();
    let m = carregar_denylist_de(&p).unwrap_err().to_string();
    assert!(m.contains("key 'literais' is now called 'literals'"), "{m}");
    assert!(!m.contains("valor-secreto-9"), "{m}");
    assert!(m.contains("d.yml"), "{m}");
}

#[test]
fn escopo_antigo_repositorio_e_invalido() {
    let (_d, r) = com_yaml("waivers:\n  - id: w\n    scope: repositorio\n");
    match r {
        Err(ErroConfig::Invalida(m)) => {
            assert!(
                en(&m).contains("'scope' only accepts 'repository'"),
                "{m:?}"
            )
        }
        outro => panic!("esperava Invalida, veio {outro:?}"),
    }
}

#[test]
fn language_e_lido_e_aceita_variantes() {
    let (_d, r) = com_yaml("language: pt_br\n");
    assert_eq!(r.unwrap().idioma, Some(Idioma::PtBr));
    let (_d, r) = com_yaml("language: ZH-cn\n");
    assert_eq!(r.unwrap().idioma, Some(Idioma::ZhCn));
    let (_d, r) = com_yaml("profile: poc\n");
    assert_eq!(r.unwrap().idioma, None);
}

#[test]
fn language_desconhecido_e_erro_que_cita_o_valor_e_os_aceitos() {
    let (_d, r) = com_yaml("language: pt\n");
    let Err(ErroConfig::Invalida(m)) = r else {
        panic!("esperava configuração inválida");
    };
    let m = en(&m);
    assert!(m.contains("'pt'"), "{m}");
    assert!(m.contains("en, pt-BR, es, fr, zh-CN"), "{m}");
}

#[test]
fn language_e_regravado_com_o_codigo_canonico() {
    let d = tempdir().unwrap();
    let cfg = ConfigProjeto {
        idioma: Some(Idioma::PtBr),
        ..ConfigProjeto::default()
    };
    salvar_config(d.path(), &cfg).unwrap();
    let texto = std::fs::read_to_string(d.path().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("language: pt-BR"), "{texto}");
    assert_eq!(
        carregar_config(d.path()).unwrap().idioma,
        Some(Idioma::PtBr)
    );
}

#[test]
fn idioma_do_repo_e_tolerante() {
    let d = tempdir().unwrap();
    assert_eq!(idioma_do_repo(d.path()), None);
    std::fs::write(d.path().join(".repoguard.yml"), "profile: [\n").unwrap();
    assert_eq!(idioma_do_repo(d.path()), None);
    std::fs::write(d.path().join(".repoguard.yml"), "language: 3\n").unwrap();
    assert_eq!(idioma_do_repo(d.path()), None);
    std::fs::write(d.path().join(".repoguard.yml"), "language: pt\n").unwrap();
    assert_eq!(idioma_do_repo(d.path()), Some("pt".to_string()));
}

#[test]
fn denylist_com_regex_invalida_e_erro_sem_mostrar_o_padrao() {
    let d = tempdir().unwrap();
    let p = d.path().join("d.yml");
    fs::write(&p, "regex: [\"ok\", \"(abc\"]\n").unwrap();
    let e = carregar_denylist_de(&p).unwrap_err();
    assert!(matches!(e, ErroConfig::Invalida(_)));
    let texto = e.texto(Idioma::En);
    assert!(texto.contains('2'), "{texto}");
    assert!(!texto.contains("(abc"), "{texto}");
}

fn denylist_com_entrada_gigante(chave: &str, ok: &str, gigante: String) -> String {
    format!("{chave}: [\"{ok}\", \"{gigante}\"]\n")
}

#[test]
fn denylist_com_literal_acima_do_limite_e_erro_sem_mostrar_o_valor() {
    let d = tempdir().unwrap();
    let p = d.path().join("d.yml");
    let gigante = "zq".repeat(1_000_000);
    fs::write(&p, denylist_com_entrada_gigante("literals", "ok", gigante)).unwrap();
    let e = carregar_denylist_de(&p).unwrap_err();
    assert!(matches!(e, ErroConfig::Invalida(_)));
    let texto = e.texto(Idioma::En);
    assert!(texto.contains("entry 2"), "{texto}");
    assert!(texto.contains("literals"), "{texto}");
    assert!(!texto.contains("zqzq"), "{texto}");
}

#[test]
fn denylist_com_glob_de_email_acima_do_limite_e_erro_sem_mostrar_o_valor() {
    let d = tempdir().unwrap();
    let p = d.path().join("d.yml");
    let gigante = format!("{}*@x.test", "zq".repeat(1_000_000));
    fs::write(
        &p,
        denylist_com_entrada_gigante("allowed_git_emails", "ok@x.test", gigante),
    )
    .unwrap();
    let e = carregar_denylist_de(&p).unwrap_err();
    assert!(matches!(e, ErroConfig::Invalida(_)));
    let texto = e.texto(Idioma::En);
    assert!(texto.contains("entry 2"), "{texto}");
    assert!(texto.contains("allowed_git_emails"), "{texto}");
    assert!(!texto.contains("zqzq"), "{texto}");
}

#[test]
fn waiver_de_dependencia_vai_e_volta_pelo_yaml() {
    let d = tempdir().unwrap();
    let cfg = ConfigProjeto {
        de_politica: false,
        waivers: vec![Waiver {
            id: "dependencies.cve".into(),
            alcance: AlcanceWaiver::Arquivo {
                arquivo: "package-lock.json".into(),
                linha: None,
                hash_linha: None,
            },
            motivo: Some("sem exploração no nosso uso".into()),
            autor: Some("eu".into()),
            expira_em: NaiveDate::from_ymd_opt(2027, 5, 1),
            pacote: Some("lodash".into()),
            vulnerabilidade: Some("CVE-2020-8203".into()),
            host: None,
            achado: None,
            aprovado_em: None,
        }],
        ..Default::default()
    };
    salvar_config(d.path(), &cfg).unwrap();
    let texto = fs::read_to_string(d.path().join(".repoguard.yml")).unwrap();
    assert!(texto.contains("package: lodash"), "{texto}");
    assert!(texto.contains("vulnerability: CVE-2020-8203"), "{texto}");
    assert_eq!(carregar_config(d.path()).unwrap(), cfg);
}

#[test]
fn package_e_vulnerability_do_yaml_chegam_ao_waiver() {
    let (_d, r) = com_yaml(
        "waivers:\n  - id: dependencies.cve\n    file: Cargo.lock\n    package: time\n    vulnerability: CVE-2020-26235\n    reason: r\n    author: a\n    expires_on: 2027-01-01\n",
    );
    let w = &r.unwrap().waivers[0];
    assert_eq!(w.pacote.as_deref(), Some("time"));
    assert_eq!(w.vulnerabilidade.as_deref(), Some("CVE-2020-26235"));
}

#[test]
fn desligar_o_scope_e_recusado() {
    // `scope` vale em waiver (arquivos escondidos por `ignored`), mas não se desliga.
    let (_d, r) = com_yaml("disabled: [scope]\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
    assert!(id_de_waiver_conhecido("scope"));
    assert!(!conector_conhecido("scope"));
}

/// Poucos KB de texto que, com os aliases expandidos, passam de 1 milhão de nós.
fn bomba_de_aliases() -> String {
    let itens = vec!["x"; 2000].join(",");
    let usos = vec!["*a0"; 1000].join(",");
    format!("a0: &a0 [{itens}]\nignored: [{usos}]\n")
}

#[test]
fn bomba_de_aliases_na_config_e_erro() {
    let (_d, r) = com_yaml(&bomba_de_aliases());
    match r {
        Err(ErroConfig::Yaml { mensagem, .. }) => {
            assert_eq!(mensagem, repoguard::i18n::msg::config_yaml_too_large())
        }
        outro => panic!("esperava erro de YAML grande demais, veio {outro:?}"),
    }
    // Um texto grande repetido por alias também conta.
    let texto = "y".repeat(1 << 20);
    let usos = vec!["*a0"; 100].join(",");
    let (_d, r) = com_yaml(&format!("a0: &a0 \"{texto}\"\nignored: [{usos}]\n"));
    match r {
        Err(ErroConfig::Yaml { mensagem, .. }) => {
            assert_eq!(mensagem, repoguard::i18n::msg::config_yaml_too_large())
        }
        outro => panic!("esperava erro de YAML grande demais, veio {outro:?}"),
    }
}

#[test]
fn alias_pequeno_e_tag_continuam_lidos() {
    let (_d, r) = com_yaml("ignored: &a [a/**]\ndisabled: []\n");
    assert_eq!(r.unwrap().ignorados, vec!["a/**"]);
    let doc: serde_yaml_ng::Value =
        repoguard::yaml::ler("a: &a [1, !t x, null, 1.5, true, -3]\nb: *a\n").unwrap();
    assert!(doc.get("b").is_some());
}
