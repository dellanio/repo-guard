use repoguard::catalogo::{NivelRegra, buscar, todas};
use repoguard::modelo::{Categoria, Evidencia, Nivel};
use std::collections::HashSet;

/// Transcrito de §4.6.1 do desenho: (id, nível, categoria, só_publico).
const ESPERADO: &[(&str, Nivel, Categoria, bool)] = &[
    (
        "segredos.segredo-no-codigo",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "segredos.segredo-no-historico",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "arquivos-proibidos.chave-de-assinatura",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "arquivos-proibidos.env-versionado",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "arquivos-proibidos.google-services-chave-servidor",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "arquivos-proibidos.local-properties",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "arquivos-proibidos.artefato-de-build",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "dependencias.base-desatualizada",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.runner-self-hosted",
        Nivel::Critico,
        Categoria::Seguranca,
        true,
    ),
    (
        "actions.injecao-de-script",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.pull-request-target",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.workflow-run-inseguro",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.permissoes-amplas",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.action-sem-hash",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.checkout-persiste-credenciais",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "actions.sem-permissions-no-topo",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifesto.debuggable",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifesto.cleartext",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifesto.exported-sem-permissao",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifesto.allow-backup",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifesto.sem-network-security-config",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-manifesto.permissao-perigosa",
        Nivel::Info,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-build.senha-de-assinatura-no-git",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-build.sem-minify",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-build.target-sdk-antigo",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-build.lint-abort-desligado",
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
        "android-webview.debug-fora-de-debug",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-webview.ponte-js",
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
        "android-webview.csp-fraca",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-pipeline.release-com-debug",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-pipeline.fallback-para-debug",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artefato.certificado-debug",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artefato.debuggable",
        Nivel::Critico,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artefato.sem-assinatura-v2-v3",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artefato.allow-backup",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "android-artefato.defasado",
        Nivel::Baixo,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.runner-self-hosted",
        Nivel::Critico,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.sem-protecao-da-branch",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.force-push-permitido",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.secret-scanning-desligado",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.push-protection-desligado",
        Nivel::Alto,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.exclusao-da-branch-permitida",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.sem-status-checks",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.dependabot-desligado",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.actions-token-com-escrita",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.fork-pr-sem-aprovacao",
        Nivel::Medio,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.pvr-desligado",
        Nivel::Medio,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.tag-de-release-sem-protecao",
        Nivel::Medio,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.secret-scanning-sem-extras",
        Nivel::Baixo,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.releases-mutaveis",
        Nivel::Baixo,
        Categoria::Seguranca,
        true,
    ),
    (
        "github.plano-sem-protecao",
        Nivel::Medio,
        Categoria::Seguranca,
        false,
    ),
    (
        "github.revisao-humana",
        Nivel::Info,
        Categoria::Seguranca,
        false,
    ),
    (
        "dados-pessoais.documento",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "dados-pessoais.termo-privado",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "dados-pessoais.dado-real-em-fixture",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "dados-pessoais.chave-pix",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "dados-pessoais.email",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "dados-pessoais.telefone",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "dados-pessoais.ip-privado",
        Nivel::Baixo,
        Categoria::Publicacao,
        false,
    ),
    (
        "dados-pessoais.caminho-de-usuario",
        Nivel::Baixo,
        Categoria::Publicacao,
        false,
    ),
    ("metadados.gps", Nivel::Alto, Categoria::Publicacao, false),
    (
        "metadados.autor-serial-ou-caminho",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "autores.email-pessoal",
        Nivel::Medio,
        Categoria::Publicacao,
        true,
    ),
    (
        "arquivos-proibidos.config-cliente-cloud",
        Nivel::Medio,
        Categoria::Publicacao,
        true,
    ),
    (
        "licencas.sem-licenca",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "licencas.dependencia-incompativel",
        Nivel::Alto,
        Categoria::Publicacao,
        false,
    ),
    (
        "licencas.cc-by-sa-sem-atribuicao",
        Nivel::Medio,
        Categoria::Publicacao,
        true,
    ),
    (
        "licencas.assets-sem-notice",
        Nivel::Medio,
        Categoria::Publicacao,
        true,
    ),
    (
        "licencas.nao-spdx",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "licencas.asset-sem-origem",
        Nivel::Baixo,
        Categoria::Publicacao,
        false,
    ),
    (
        "privacidade.sem-politica",
        Nivel::Medio,
        Categoria::Publicacao,
        false,
    ),
    (
        "android-artefato.release-antigo-inseguro",
        Nivel::Alto,
        Categoria::Publicacao,
        true,
    ),
    (
        "github.historico-fora-do-git",
        Nivel::Alto,
        Categoria::Publicacao,
        true,
    ),
    (
        "github.inventario.*",
        Nivel::Info,
        Categoria::Publicacao,
        true,
    ),
    (
        "arquivos-proibidos.rastro-de-agente",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "rastro-ia.transcricao",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "rastro-ia.envelope-de-prompt",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "rastro-ia.dialogo",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "rastro-ia.link-de-conversa",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "rastro-ia.git-notes",
        Nivel::Alto,
        Categoria::Administrativa,
        false,
    ),
    (
        "rastro-ia.frase-de-chat",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "rastro-ia.mensagem-de-commit",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "rastro-ia.trailer-de-agente",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "rastro-ia.nota-de-conversa",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "higiene.agente-sem-gitignore",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "ignores-soltos.comentario-de-supressao",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "waivers.vencido",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "waivers.invalido",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "higiene.sem-readme",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "higiene.gitignore-sem-segredos",
        Nivel::Medio,
        Categoria::Administrativa,
        false,
    ),
    (
        "higiene.readme-incompleto",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "higiene.env-example-incoerente",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "higiene.security-md-sem-pvr",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "higiene.caminho-fixo-no-build",
        Nivel::Medio,
        Categoria::Administrativa,
        true,
    ),
    (
        "higiene.gitignore-incompleto",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
    (
        "higiene.sem-security-md",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
    (
        "higiene.sem-dependabot",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
    (
        "higiene.sem-ci-em-pr",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
    (
        "higiene.sem-contributing",
        Nivel::Baixo,
        Categoria::Administrativa,
        true,
    ),
    (
        "higiene.sem-gitattributes",
        Nivel::Baixo,
        Categoria::Administrativa,
        true,
    ),
    (
        "arquivos-proibidos.binario-grande",
        Nivel::Baixo,
        Categoria::Administrativa,
        false,
    ),
];

#[test]
fn catalogo_bate_com_a_especificacao() {
    assert_eq!(ESPERADO.len(), 103);
    for (id, nivel, categoria, so_publico) in ESPERADO {
        let regra = buscar(id).unwrap_or_else(|| panic!("regra ausente no catálogo: {id}"));
        assert_eq!(regra.nivel, NivelRegra::Fixo(*nivel), "nível de {id}");
        assert_eq!(regra.categoria, *categoria, "categoria de {id}");
        assert_eq!(regra.so_publico, *so_publico, "so_publico de {id}");
    }
}

#[test]
fn familia_de_inventario_e_info_so_publico() {
    let regra = buscar("github.inventario.qualquer").expect("família github.inventario.*");
    assert_eq!(regra.nivel, NivelRegra::Fixo(Nivel::Info));
    assert!(regra.so_publico);
}

#[test]
fn familias_de_scanner_usam_nivel_da_origem() {
    for id in ["padroes.qualquer", "sast.x.y", "dependencias.cve"] {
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
    assert_eq!(Evidencia::mascarada("cpf").como_str(), "[MASCARADO:cpf]");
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
