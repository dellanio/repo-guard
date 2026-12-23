use repoguard::catalogo::{NivelRegra, buscar, todas};
use repoguard::modelo::{Categoria, Evidencia, Nivel};
use std::collections::HashSet;

/// Transcrito de §4.6.1 do desenho: (id, nível, categoria, só_publico).
const ESPERADO: &[(&str, Nivel, Categoria, bool)] = &[
    (
        "secrets.secret-in-code",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "secrets.secret-in-history",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "secure-defaults.tls-verification-disabled",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "secure-defaults.legacy-tls-protocol",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "secure-defaults.fixed-key-exchange-groups",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "secure-defaults.weakening-godebug",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "secure-defaults.rustls-without-post-quantum",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    ("sast.weak-hash", Nivel::Medio, Categoria::Seguranca, false),
    ("sast.weak-cipher", Nivel::Alto, Categoria::Seguranca, false),
    ("sast.ecb-mode", Nivel::Alto, Categoria::Seguranca, false),
    (
        "forbidden-files.signing-key",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "forbidden-files.committed-env",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "forbidden-files.google-services-server-key",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "forbidden-files.local-properties",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "forbidden-files.build-artifact",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "dependencies.outdated-database",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.self-hosted-runner",
        Nivel::Critico,
        Categoria::Seguranca,
        true,
    ),
    (
        "actions.script-injection",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.unsafe-pull-request-target",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.unsafe-workflow-run",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.broad-permissions",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.unpinned-action",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.checkout-persists-credentials",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.missing-top-level-permissions",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifest.debuggable",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifest.cleartext",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifest.exported-without-permission",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifest.allow-backup",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifest.missing-network-security-config",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifest.dangerous-permission",
        Nivel::Info,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-build.signing-password-in-git",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-build.no-minify",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-build.old-target-sdk",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-build.lint-abort-disabled",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-webview.allow-file-access",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-webview.debugging-outside-debug",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-webview.javascript-bridge",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-webview.file-scheme",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-webview.weak-csp",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-pipeline.release-with-debug",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-pipeline.debug-fallback",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artifact.debug-certificate",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artifact.debuggable",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artifact.missing-v2-v3-signature",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artifact.allow-backup",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artifact.outdated",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.self-hosted-runner",
        Nivel::Critico,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.unprotected-branch",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.force-push-allowed",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.secret-scanning-disabled",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.push-protection-disabled",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.branch-deletion-allowed",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.missing-status-checks",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.dependabot-disabled",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.actions-token-write",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.fork-pr-without-approval",
        Nivel::Medio,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.pvr-disabled",
        Nivel::Medio,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.unprotected-release-tags",
        Nivel::Medio,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.secret-scanning-without-extras",
        Nivel::Baixo,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.mutable-releases",
        Nivel::Baixo,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.plan-without-protection",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.human-review",
        Nivel::Info,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.code-scanning-disabled",
        Nivel::Medio,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.deploy-key-write",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.insecure-webhook",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.sha-pinning-not-required",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.outside-collaborators",
        Nivel::Info,
        Categoria::Seguranca,
        false,
    ),
    (
        "personal-data.tax-id",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "personal-data.private-term",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "forbidden-files.owner-denylist",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "personal-data.real-data-in-fixture",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "personal-data.pix-key",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "personal-data.email",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "personal-data.phone",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "personal-data.private-ip",
        Nivel::Baixo,
        Categoria::Publicacao,
        false,
    ),
    (
        "personal-data.user-path",
        Nivel::Baixo,
        Categoria::Publicacao,
        false,
    ),
    ("metadata.gps", Nivel::Alto, Categoria::Publicacao, false),
    (
        "metadata.author-serial-or-path",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "authors.personal-email",
        Nivel::Medio,
        Categoria::Publicacao,
        true,
    ),
    (
        "forbidden-files.cloud-client-config",
        Nivel::Medio,
        Categoria::Publicacao,
        true,
    ),
    (
        "licenses.missing-license",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "licenses.incompatible-dependency",
        Nivel::Alto,
        Categoria::Publicacao,
        true,
    ),
    (
        "licenses.cc-by-sa-without-attribution",
        Nivel::Medio,
        Categoria::Publicacao,
        true,
    ),
    (
        "licenses.assets-without-notice",
        Nivel::Medio,
        Categoria::Publicacao,
        true,
    ),
    (
        "licenses.non-spdx",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "licenses.asset-without-origin",
        Nivel::Baixo,
        Categoria::Publicacao,
        false,
    ),
    (
        "privacy.missing-policy",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "android-artifact.insecure-old-release",
        Nivel::Alto,
        Categoria::Publicacao,
        true,
    ),
    (
        "github.history-outside-git",
        Nivel::Alto,
        Categoria::Publicacao,
        true,
    ),
    (
        "github.inventory.*",
        Nivel::Info,
        Categoria::Publicacao,
        true,
    ),
    (
        "github-content.secret",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "github-content.private-term",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "forbidden-files.agent-trace",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "ai-traces.transcript",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "ai-traces.prompt-envelope",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "ai-traces.dialogue",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "ai-traces.conversation-link",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "ai-traces.git-notes",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "ai-traces.chat-phrase",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "ai-traces.commit-message",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "ai-traces.agent-trailer",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "ai-traces.conversation-note",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "hygiene.agent-folder-not-ignored",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "loose-suppressions.suppression-comment",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "waivers.expired",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "waivers.invalid",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "hygiene.missing-readme",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "hygiene.gitignore-without-secrets",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "hygiene.incomplete-readme",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "hygiene.env-example-mismatch",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "hygiene.security-md-without-pvr",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "hygiene.hardcoded-path-in-build",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "hygiene.incomplete-gitignore",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
    (
        "hygiene.missing-security-md",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
    (
        "hygiene.missing-dependabot",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
    (
        "hygiene.missing-pr-ci",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
    (
        "hygiene.missing-contributing",
        Nivel::Baixo,
        Categoria::Administrativa,
        true,
    ),
    (
        "hygiene.missing-gitattributes",
        Nivel::Baixo,
        Categoria::Administrativa,
        true,
    ),
    (
        "forbidden-files.large-binary",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
    (
        "hidden-text.bidi-control",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "hidden-text.invisible-payload",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "hidden-text.zero-width",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "supply-chain.insecure-source",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "supply-chain.unknown-source",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "supply-chain.unpinned-git",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "supply-chain.missing-integrity",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "supply-chain.wrapper-unverified",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "supply-chain.install-script",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
];

#[test]
fn catalogo_bate_com_a_especificacao() {
    assert_eq!(ESPERADO.len(), 128);
    for (id, nivel, categoria, so_publico) in ESPERADO {
        let regra = buscar(id).unwrap_or_else(|| panic!("regra ausente no catálogo: {id}"));
        assert_eq!(regra.nivel, NivelRegra::Fixo(*nivel), "nível de {id}");
        assert_eq!(regra.categoria, *categoria, "categoria de {id}");
        assert_eq!(regra.so_publico, *so_publico, "so_publico de {id}");
    }
}

#[test]
fn familia_de_inventario_e_info_so_publico() {
    let regra = buscar("github.inventory.qualquer").expect("família github.inventory.*");
    assert_eq!(regra.nivel, NivelRegra::Fixo(Nivel::Info));
    assert!(regra.so_publico);
}

#[test]
fn familias_de_scanner_usam_nivel_da_origem() {
    for id in ["patterns.qualquer", "dependencies.cve"] {
        let regra = buscar(id).unwrap_or_else(|| panic!("família ausente: {id}"));
        assert_eq!(regra.nivel, NivelRegra::DaOrigem, "{id}");
    }
}

#[test]
fn regra_inexistente_nao_e_encontrada() {
    assert!(buscar("nao.existe").is_none());
}

#[test]
fn toda_regra_tem_textos() {
    for r in todas() {
        assert!(!r.titulo.is_empty(), "titulo vazio em {}", r.id);
        assert!(!r.por_que.is_empty(), "por_que vazio em {}", r.id);
        assert!(
            !r.como_corrigir.is_empty(),
            "como_corrigir vazio em {}",
            r.id
        );
        assert!(
            !r.como_verificar.is_empty(),
            "como_verificar vazio em {}",
            r.id
        );
    }
}

#[test]
fn ids_unicos() {
    let mut vistos = HashSet::new();
    for r in todas() {
        assert!(vistos.insert(r.id), "id repetido: {}", r.id);
    }
}

#[test]
fn evidencia_mascarada_nao_contem_valor() {
    assert_eq!(
        Evidencia::mascarada("cpf").em(repoguard::i18n::Idioma::En),
        "[REDACTED:cpf]"
    );
}

#[test]
fn niveis_sao_ordenados() {
    assert!(Nivel::Info < Nivel::Baixo && Nivel::Baixo < Nivel::Medio);
    assert!(Nivel::Medio < Nivel::Alto && Nivel::Alto < Nivel::Critico);
}

#[test]
fn todo_dono_e_um_validador_esperado() {
    use repoguard::conectores::esquema::DONOS_DO_NUCLEO;
    use repoguard::validador;
    for r in todas() {
        // Exceção documentada: `github.*` (comando `github check`) e `waivers.*` (política do núcleo)
        // não são validadores do scan.
        assert!(
            validador::esperado(r.dono).is_some() || DONOS_DO_NUCLEO.contains(&r.dono),
            "{}",
            r.id
        );
    }
}

#[test]
fn id_da_regra_comeca_pelo_dono_salvo_excecao_listada() {
    use repoguard::conectores::esquema::EXCECOES_DE_PREFIXO;
    for r in todas() {
        let no_prefixo = r.id.starts_with(&format!("{}.", r.dono));
        let excecao = EXCECOES_DE_PREFIXO.contains(&(r.id, r.dono));
        assert!(no_prefixo != excecao, "{} (dono {})", r.id, r.dono);
    }
}

#[test]
fn fontes_sao_https() {
    for r in todas() {
        for f in r.fontes {
            assert!(f.starts_with("https://"), "{}: {f}", r.id);
        }
    }
}

#[test]
fn regra_de_seguranca_implementada_tem_fonte_https() {
    let implementados: Vec<_> = repoguard::conectores::todos()
        .iter()
        .map(|v| v.id())
        .collect();
    let mut conferidas = 0;
    for r in todas() {
        if r.categoria == Categoria::Seguranca && implementados.contains(&r.dono) {
            assert!(!r.fontes.is_empty(), "{} sem fonte", r.id);
            assert!(
                r.fontes.iter().all(|u| u.starts_with("https://")),
                "{}",
                r.id
            );
            conferidas += 1;
        }
    }
    assert!(conferidas >= 5, "poucas regras conferidas: {conferidas}");
}

// ---- Mensagens e traduções por conector (texto YAML, sem tocar nos conectores reais) ----

mod por_conector {
    use repoguard::catalogo::{self, TextoRegra};
    use repoguard::conectores::esquema::{self, Declaracao};
    use repoguard::i18n::Idioma;
    use repoguard::i18n::esquema::{
        Catalogo, MensagensDoConector, conferir_chaves, ler_catalogo_de_valor,
        ler_textos_do_conector,
    };

    /// Um `conector.yml` mínimo e válido, com `resto` (por exemplo uma seção `messages:`) no fim.
    fn declaracao(id: &str, resto: &str) -> Result<Declaracao, String> {
        let texto = format!(
            "id: {id}\ncategory: security\nstacks: [universal]\npublic_only: false\nstatus: active\n\
             flavor: rust\nrules:\n  - id: {id}.regra\n    level: high\n    public_only: false\n    \
             title: \"T\"\n    why: \"W\"\n    how_to_fix: \"F\"\n    how_to_verify: \"V\"\n{resto}"
        );
        esquema::ler(&format!("src/conectores/{id}/conector.yml"), id, &texto)
    }

    fn mensagens_de(d: &Declaracao) -> Catalogo {
        let nulo = serde_yaml_ng::Value::Null;
        ler_catalogo_de_valor("conector.yml", d.mensagens.as_ref().unwrap_or(&nulo)).unwrap()
    }

    #[test]
    fn mensagens_do_proprio_conector_sao_aceitas() {
        let d = declaracao("alpha", "messages:\n  alpha.skipped: \"Skipped {path}\"\n").unwrap();
        let c = mensagens_de(&d);
        let erros = conferir_chaves(
            "src/i18n/en.yml",
            &Catalogo::default(),
            &[MensagensDoConector {
                id: "alpha",
                arquivo: "src/conectores/alpha/conector.yml",
                catalogo: &c,
            }],
        );
        assert!(erros.is_empty(), "{erros:?}");
    }

    #[test]
    fn mensagens_com_chave_de_outro_conector_e_erro_com_arquivo_e_chave() {
        let d = declaracao("alpha", "messages:\n  beta.skipped: \"Skipped {path}\"\n").unwrap();
        let alpha = mensagens_de(&d);
        let beta = Catalogo::default();
        let erros = conferir_chaves(
            "src/i18n/en.yml",
            &Catalogo::default(),
            &[
                MensagensDoConector {
                    id: "alpha",
                    arquivo: "src/conectores/alpha/conector.yml",
                    catalogo: &alpha,
                },
                MensagensDoConector {
                    id: "beta",
                    arquivo: "src/conectores/beta/conector.yml",
                    catalogo: &beta,
                },
            ],
        );
        assert_eq!(erros.len(), 1, "{erros:?}");
        assert!(
            erros[0].contains("src/conectores/alpha/conector.yml"),
            "{erros:?}"
        );
        assert!(erros[0].contains("beta.skipped"), "{erros:?}");
        assert!(erros[0].contains("beta"), "{erros:?}");

        // Prefixo que não é de conector nenhum também é erro.
        let d = declaracao("alpha", "messages:\n  scan.skipped: \"x\"\n").unwrap();
        let alpha = mensagens_de(&d);
        let erros = conferir_chaves(
            "src/i18n/en.yml",
            &Catalogo::default(),
            &[MensagensDoConector {
                id: "alpha",
                arquivo: "src/conectores/alpha/conector.yml",
                catalogo: &alpha,
            }],
        );
        assert_eq!(erros.len(), 1, "{erros:?}");
        assert!(erros[0].contains("scan.skipped"), "{erros:?}");
    }

    #[test]
    fn mensagens_que_nao_sao_um_mapa_sao_erro() {
        let d = declaracao("alpha", "messages: 3\n").unwrap();
        let nulo = serde_yaml_ng::Value::Null;
        let e = ler_catalogo_de_valor("conector.yml", d.mensagens.as_ref().unwrap_or(&nulo))
            .unwrap_err();
        assert!(e.contains("conector.yml"), "{e}");
    }

    #[test]
    fn regra_com_why_vazio_em_ingles_e_erro() {
        let texto = "id: alpha\ncategory: security\nstacks: [universal]\npublic_only: false\n\
                     status: active\nflavor: rust\nrules:\n  - id: alpha.regra\n    level: high\n    \
                     public_only: false\n    title: \"T\"\n    why: \"  \"\n    how_to_fix: \"F\"\n    \
                     how_to_verify: \"V\"\n";
        let e = esquema::ler("src/conectores/alpha/conector.yml", "alpha", texto).unwrap_err();
        assert!(e.contains("src/conectores/alpha/conector.yml"), "{e}");
        assert!(e.contains("why"), "{e}");
    }

    const REGRAS: &[&str] = &["alpha.regra", "alpha.outra", "patterns.*"];

    fn ler_texts(codigo: &str, texto: &str) -> Result<(), Vec<String>> {
        let arquivo = format!("src/conectores/alpha/texts.{codigo}.yml");
        let ingles = {
            let d =
                declaracao("alpha", "messages:\n  alpha.skipped: \"Skipped {path}\"\n").unwrap();
            mensagens_de(&d)
        };
        ler_textos_do_conector(&arquivo, codigo, texto, REGRAS, &ingles).map(|_| ())
    }

    #[test]
    fn texts_valido_com_campos_opcionais_e_messages() {
        let r = ler_texts(
            "pt-BR",
            "alpha.regra:\n  title: \"Título\"\nalpha.outra:\n  why: \"Porque\"\n  how_to_fix: \"Corrija\"\n\
             \"patterns.*\":\n  title: \"Padrões\"\nmessages:\n  alpha.skipped: \"Ignorado {path}\"\n",
        );
        assert_eq!(r, Ok(()));
        assert_eq!(ler_texts("zh-CN", ""), Ok(()));
    }

    #[test]
    fn texts_com_regra_que_nao_existe_no_conector_e_erro() {
        let erros = ler_texts("pt-BR", "alpha.fantasma:\n  title: \"X\"\n").unwrap_err();
        assert_eq!(erros.len(), 1, "{erros:?}");
        assert!(
            erros[0].contains("src/conectores/alpha/texts.pt-BR.yml"),
            "{erros:?}"
        );
        assert!(erros[0].contains("alpha.fantasma"), "{erros:?}");
        // A regra de outro conector também não vale.
        assert!(ler_texts("pt-BR", "beta.regra:\n  title: \"X\"\n").is_err());
    }

    #[test]
    fn texts_em_ingles_e_erro() {
        let erros = ler_texts("en", "alpha.regra:\n  title: \"X\"\n").unwrap_err();
        assert_eq!(erros.len(), 1, "{erros:?}");
        assert!(erros[0].contains("texts.en.yml"), "{erros:?}");
        assert!(erros[0].contains("conector.yml") || erros[0].contains("English"));
    }

    #[test]
    fn texts_de_idioma_desconhecido_e_erro() {
        for codigo in ["de", "pt", "zh", ""] {
            let erros = ler_texts(codigo, "alpha.regra:\n  title: \"X\"\n").unwrap_err();
            assert_eq!(erros.len(), 1, "{codigo}: {erros:?}");
            assert!(erros[0].contains("unknown language"), "{erros:?}");
            assert!(erros[0].contains(&format!("`{codigo}`")), "{erros:?}");
        }
    }

    #[test]
    fn traducao_com_how_to_verify_ou_sources_e_erro() {
        for campo in ["how_to_verify", "sources"] {
            let texto = format!("alpha.regra:\n  title: \"X\"\n  {campo}: \"y\"\n");
            let erros = ler_texts("es", &texto).unwrap_err();
            assert_eq!(erros.len(), 1, "{campo}: {erros:?}");
            assert!(erros[0].contains("texts.es.yml"), "{erros:?}");
            assert!(erros[0].contains("alpha.regra"), "{erros:?}");
            assert!(erros[0].contains(campo), "{erros:?}");
        }
    }

    #[test]
    fn texts_com_campo_desconhecido_vazio_ou_nao_texto_e_erro() {
        for texto in [
            "alpha.regra:\n  titel: \"X\"\n",
            "alpha.regra:\n  title: \"  \"\n",
            "alpha.regra:\n  why: 3\n",
            "alpha.regra: \"X\"\n",
            "- a\n",
        ] {
            assert!(ler_texts("fr", texto).is_err(), "{texto}");
        }
    }

    #[test]
    fn texts_messages_confere_chaves_e_marcadores_do_ingles() {
        // Chave que não existe nas mensagens em inglês do conector (inclui a de outro conector).
        for texto in [
            "messages:\n  alpha.fantasma: \"x\"\n",
            "messages:\n  beta.skipped: \"x {path}\"\n",
            // Marcador diferente do inglês.
            "messages:\n  alpha.skipped: \"Ignorado {caminho}\"\n",
        ] {
            let erros = ler_texts("pt-BR", texto).unwrap_err();
            assert_eq!(erros.len(), 1, "{texto}: {erros:?}");
            assert!(erros[0].contains("texts.pt-BR.yml"), "{erros:?}");
        }
    }

    #[test]
    fn textos_do_catalogo_em_ingles_batem_com_a_regra() {
        let info = catalogo::buscar("secrets.secret-in-code").unwrap();
        let t = catalogo::textos(Idioma::En, "secrets.secret-in-code");
        assert_eq!(t.titulo, info.titulo);
        assert_eq!(t.por_que, info.por_que);
        assert_eq!(t.como_corrigir, info.como_corrigir);
        assert_eq!(t.como_verificar, info.como_verificar);
    }

    #[test]
    fn textos_resolvem_familia_e_regra_desconhecida() {
        let familia = catalogo::textos(Idioma::En, "patterns.qualquer");
        assert_eq!(
            familia.titulo,
            catalogo::buscar("patterns.qualquer").unwrap().titulo
        );
        let t = catalogo::textos(Idioma::En, "nao.existe");
        assert_eq!(t.titulo, "nao.existe");
        assert!(t.por_que.is_empty() && t.como_corrigir.is_empty() && t.como_verificar.is_empty());
    }

    #[test]
    fn aplicar_traducao_cai_no_ingles_campo_a_campo() {
        let info = catalogo::buscar("secrets.secret-in-code").unwrap();
        let t = catalogo::aplicar_traducao(
            info,
            Some(&TextoRegra {
                titulo: Some("Título"),
                por_que: None,
                como_corrigir: Some("Corrija"),
            }),
        );
        assert_eq!(t.titulo, "Título");
        assert_eq!(t.por_que, info.por_que);
        assert_eq!(t.como_corrigir, "Corrija");
        assert_eq!(t.como_verificar, info.como_verificar);
        // Sem tradução nenhuma, tudo em inglês.
        let t = catalogo::aplicar_traducao(info, None);
        assert_eq!(t.titulo, info.titulo);
    }
}

#[test]
fn textos_ingleses_sem_portugues() {
    // Acentos e palavras inteiras que só existem em português ("a", "o" e "de" são palavras válidas em inglês).
    const ACENTOS: &[char] = &['ã', 'õ', 'ç', 'á', 'é', 'í', 'ó', 'ú', 'â', 'ê', 'ô', 'à'];
    const PALAVRAS: &[&str] = &[
        "não", "para", "com", "uma", "é", "exemplo", "nome", "arquivo", "arquivos", "pasta",
        "senha", "usuario", "chave", "regra", "caminho",
    ];
    for r in todas() {
        let t = repoguard::catalogo::textos(repoguard::i18n::Idioma::En, r.id);
        for (campo, texto) in [
            ("title", &t.titulo),
            ("why", &t.por_que),
            ("how_to_fix", &t.como_corrigir),
            ("how_to_verify", &t.como_verificar),
        ] {
            let minusculo = texto.to_lowercase();
            if let Some(c) = ACENTOS.iter().find(|c| minusculo.contains(**c)) {
                panic!("{} ({campo}) tem `{c}`: {texto}", r.id);
            }
            let palavras: Vec<&str> = minusculo
                .split(|c: char| !c.is_alphanumeric() && c != '.')
                .map(|p| p.trim_matches('.'))
                .filter(|p| !p.is_empty())
                .collect();
            if let Some(p) = PALAVRAS.iter().find(|p| palavras.contains(p)) {
                panic!("{} ({campo}) tem a palavra `{p}`: {texto}", r.id);
            }
        }
    }
}

#[test]
fn pt_br_completo() {
    use repoguard::i18n::{Idioma, faltantes};
    let sufixos = [".title", ".why", ".how_to_fix"];
    let faltando: Vec<&str> = faltantes(Idioma::PtBr)
        .into_iter()
        .filter(|k| {
            sufixos
                .iter()
                .any(|s| k.strip_suffix(s).is_some_and(|id| buscar(id).is_some()))
        })
        .collect();
    assert!(faltando.is_empty(), "sem tradução pt-BR: {faltando:?}");
}

#[test]
fn texto_de_regra_passa_pela_tabela_gerada_de_ponta_a_ponta() {
    use repoguard::catalogo::textos;
    use repoguard::i18n::Idioma;
    let pt = textos(Idioma::PtBr, "secrets.secret-in-code");
    assert_eq!(pt.titulo, "Segredo no código atual");
    assert!(pt.por_que.starts_with("Uma credencial versionada"));
    let en = textos(Idioma::En, "secrets.secret-in-code");
    assert_eq!(en.titulo, "Secret in the current code");
    // A queda no inglês, campo a campo, é testada com textos sintéticos em
    // `aplicar_traducao_cai_no_ingles_campo_a_campo`, sem depender de um idioma real incompleto.
    // O `why` desta regra usa escapes do YAML nos marcadores; o texto carregado traz a letra `n` inteira.
    let solta = textos(Idioma::PtBr, "loose-suppressions.suppression-comment");
    assert!(solta.por_que.starts_with("`n"), "{}", solta.por_que);
    assert!(solta.por_que.contains(" e similares silenciam"));
    // `how_to_verify` nunca se traduz.
    assert_eq!(pt.como_verificar, en.como_verificar);
    assert!(en.como_verificar.contains("filter rule"));
    // A tradução de uma regra fica no arquivo do conector dono.
    assert_eq!(
        textos(Idioma::PtBr, "personal-data.private-term").titulo,
        "Termo da denylist encontrado"
    );
}
