mod comum;

use chrono::NaiveDate;
use repoguard::config::*;
use repoguard::modelo::{Perfil, Visibilidade};
use std::fs;
use tempfile::tempdir;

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
    let (_d, r) = com_yaml("publico: true\n");
    assert_eq!(r.unwrap().visibilidade, Some(Visibilidade::Publica));
    let (_d, r) = com_yaml("publico: false\n");
    assert_eq!(r.unwrap().visibilidade, Some(Visibilidade::Privada));
    let (_d, r) = com_yaml("visibilidade: private\nperfil: production\ngithub:\n  repo: a/b\n");
    let c = r.unwrap();
    assert_eq!(c.visibilidade, Some(Visibilidade::Privada));
    assert_eq!(c.perfil, Some(Perfil::Producao));
    assert_eq!(c.github_repo.as_deref(), Some("a/b"));
}

#[test]
fn chave_desconhecida_e_erro() {
    let (_d, r) = com_yaml("perfil: standard\nperfill: x\n");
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
    let (_d, r) = com_yaml("perfil: [");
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
    let (_d, r) = com_yaml("agentes_permitidos:\n  - caminho: \"*.md\"\n    motivo: x\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
}

#[test]
fn agente_permitido_pasta_e_invalido() {
    let (_d, r) = com_yaml("agentes_permitidos:\n  - caminho: \".claude/\"\n    motivo: x\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
    let (_d, r) =
        com_yaml("agentes_permitidos:\n  - caminho: docs/superpowers/plano.md\n    motivo: x\n");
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
            "agentes_permitidos:
  - caminho: '{c}'
    motivo: x
"
        ));
        assert!(matches!(r, Err(ErroConfig::Invalida(_))), "{c}");
    }
}

#[test]
fn agente_permitido_sem_motivo_e_invalido() {
    let (_d, r) = com_yaml("agentes_permitidos:\n  - caminho: AGENTS.md\n    motivo: \"  \"\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
}

#[test]
fn agente_permitido_valido() {
    let (_d, r) = com_yaml("agentes_permitidos:\n  - caminho: AGENTS.md\n    motivo: \"x\"\n");
    let c = r.unwrap();
    assert_eq!(c.agentes_permitidos[0].caminho, "AGENTS.md");
    let (_d, r) = com_yaml("agentes_permitidos:\n  - caminho: sub/AGENTS.md\n    motivo: \"x\"\n");
    assert!(r.is_ok());
}

#[test]
fn waiver_alcances() {
    let yaml = "waivers:
  - id: a
    arquivo: src/x.rs
    linha: 3
    hash_linha: abc
    motivo: m
    autor: dono
    expira_em: 2027-01-31
  - id: b
    alvo: github
  - id: c
    pasta: vendor
  - id: d
    escopo: repositorio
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
        "  - id: z\n    arquivo: a\n    pasta: b\n",
        "  - id: z\n    alvo: gitlab\n",
        "  - id: z\n    escopo: tudo\n",
        "  - id: z\n    linha: 3\n    pasta: b\n",
    ] {
        let (_d, r) = com_yaml(&format!("waivers:\n{w}"));
        match r {
            Err(ErroConfig::Invalida(m)) => assert!(m.contains('z'), "{m}"),
            outro => panic!("esperava Invalida para {w:?}, veio {outro:?}"),
        }
    }
}

#[test]
fn denylist_de_caminho() {
    let d = tempdir().unwrap();
    let p = d.path().join("owner-denylist.yml");
    fs::write(
        &p,
        "literais: [segredo1, segredo2]\nallowed_git_emails: [eu@users.noreply.github.com]\n",
    )
    .unwrap();
    let dl = carregar_denylist_de(&p).unwrap().unwrap();
    assert_eq!(dl.literais, vec!["segredo1", "segredo2"]);
    assert!(dl.regex.is_empty());
    assert_eq!(dl.allowed_git_emails, vec!["eu@users.noreply.github.com"]);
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
    let (_d, r) = com_yaml("ignorados: [\"*.yml\"]\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
    let (_d, r) = com_yaml("ignorados: [\"[\"]\n");
    assert!(matches!(r, Err(ErroConfig::Invalida(_))));
    let (_d, r) = com_yaml("ignorados: [\"vendor/**\"]\n");
    assert!(r.is_ok());
}

#[test]
fn salvar_e_recarregar_preserva_valores() {
    let d = tempdir().unwrap();
    let cfg = ConfigProjeto {
        perfil: Some(Perfil::Producao),
        visibilidade: Some(Visibilidade::Publica),
        releases_publicos: 7,
        github_repo: Some("dono/repo".into()),
        desligados: vec!["REGRA-X".into()],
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
            },
            Waiver {
                id: "w2".into(),
                alcance: AlcanceWaiver::Github,
                motivo: None,
                autor: None,
                expira_em: None,
            },
            Waiver {
                id: "w3".into(),
                alcance: AlcanceWaiver::Pasta("p".into()),
                motivo: None,
                autor: None,
                expira_em: None,
            },
            Waiver {
                id: "w4".into(),
                alcance: AlcanceWaiver::Repositorio,
                motivo: None,
                autor: None,
                expira_em: None,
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
        format!("perfil: {VALOR} abc\n"),
        format!("releases_publicos: \"{VALOR} abc\"\n"),
        format!("perfil: standard\n{VALOR}: 1\n"),
        format!("waivers:\n  - id: z\n    escopo: repositorio\n    linha: {VALOR}\n"),
        format!("waivers:\n  - id: z\n    alvo: {VALOR}\n"),
        format!("waivers:\n  - id: z\n    escopo: {VALOR}\n"),
        format!("visibilidade: [{VALOR}\n"),
    ] {
        let (_d, r) = com_yaml(&yaml);
        let e = r.expect_err(&yaml);
        let m = e.to_string();
        assert!(!m.contains(VALOR), "{yaml:?} -> {m}");
    }
}

#[test]
fn erro_de_yaml_mantem_arquivo_linha_e_tipo() {
    let (_d, r) = com_yaml(&format!("perfil: standard\nvisibilidade: {VALOR}\n"));
    let e = r.unwrap_err();
    let m = e.to_string();
    assert!(m.contains(".repoguard.yml:2:"), "{m}");
    assert!(m.contains("valor não aceito"), "{m}");
    assert!(m.contains("public"), "a lista do esquema ajuda: {m}");
}

#[test]
fn config_que_nao_e_arquivo_comum_e_recusada() {
    let d = tempdir().unwrap();
    fs::create_dir(d.path().join(".repoguard.yml")).unwrap();
    match carregar_config(d.path()) {
        Err(ErroConfig::Invalida(m)) => assert!(m.contains("não é seguido"), "{m}"),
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
    let conteudo = format!("perfil: {VALOR}\n");
    fs::write(&alvo, &conteudo).unwrap();
    if !comum::link_arquivo(&alvo, &d.path().join(".repoguard.yml")) {
        return;
    }
    match carregar_config(d.path()) {
        Err(ErroConfig::Invalida(m)) => {
            assert!(m.contains("link simbólico"), "{m}");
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
        "perfil: \"x, expected segredo-falso-123\"\n",
        "perfil: \"x, expected one of segredo-falso-123\"\n",
        "segredo-falso-123, expected y: 1\n",
    ] {
        let (_d, r) = com_yaml(yaml);
        let m = r.expect_err(yaml).to_string();
        assert!(!m.contains("segredo-falso-123"), "{yaml:?} -> {m}");
    }
}
