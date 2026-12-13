//! Arquitetura de conectores (§4.2): pastas, registro, esquema do `conector.yml` e pasta modelo.

use repoguard::catalogo;
use repoguard::conectores::{self, esquema};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack::Stack;
use repoguard::validador::{
    Contexto, Estado, EstadoValidador, VALIDADORES_ESPERADOS, esperado, executar_todos,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn pasta_conectores() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/conectores")
}

/// Lê e valida cada `src/conectores/<pasta>/conector.yml`, como o `build.rs` faz.
fn declaracoes() -> Vec<(String, esquema::Declaracao)> {
    let mut v = Vec::new();
    for entrada in std::fs::read_dir(pasta_conectores()).unwrap() {
        let entrada = entrada.unwrap();
        if !entrada.file_type().unwrap().is_dir() {
            continue;
        }
        let pasta = entrada.file_name().to_string_lossy().to_string();
        if pasta.starts_with('_') {
            continue;
        }
        let caminho = entrada.path().join("conector.yml");
        let texto = std::fs::read_to_string(&caminho).unwrap();
        let arquivo = format!("src/conectores/{pasta}/conector.yml");
        let d = esquema::ler(&arquivo, &pasta, &texto).unwrap_or_else(|e| panic!("{e}"));
        v.push((arquivo, d));
    }
    v
}

/// Validador `declarative` ativo: o build gera uma entrada de `DECLARATIVOS` e `todos()` o registra.
fn declarativo_ativo(d: &esquema::Declaracao) -> bool {
    d.e_validador()
        && d.sabor == Some(esquema::Sabor::Declarativo)
        && d.estado == Some(esquema::Estado::Ativo)
}

#[test]
fn toda_pasta_ativa_esta_registrada_e_vice_versa() {
    let declarativos: BTreeSet<String> = declaracoes()
        .into_iter()
        .filter(|(_, d)| declarativo_ativo(d))
        .map(|(_, d)| d.id)
        .collect();
    let mut pastas: BTreeSet<String> = declaracoes()
        .into_iter()
        .filter(|(_, d)| d.rust_ativo())
        .map(|(_, d)| d.id)
        .collect();
    for id in &pastas {
        assert!(
            pasta_conectores().join(id).join("mod.rs").is_file(),
            "{id} sem mod.rs"
        );
    }
    pastas.extend(declarativos);
    let registrados: BTreeSet<String> = conectores::todos()
        .iter()
        .map(|v| v.id().to_string())
        .collect();
    assert_eq!(pastas, registrados);
}

#[test]
fn declaracoes_do_repositorio_formam_um_conjunto_valido() {
    let d = declaracoes();
    esquema::validar_conjunto(&d).unwrap();
    let ids: BTreeSet<&str> = d.iter().map(|(_, d)| d.id.as_str()).collect();
    for e in VALIDADORES_ESPERADOS {
        assert!(ids.contains(e.id), "{} sem pasta", e.id);
    }
}

fn ctx_publico() -> Arc<Contexto> {
    let d = tempfile::tempdir().unwrap();
    Arc::new(Contexto {
        escopo: Escopo::para_teste(d.path().to_path_buf(), vec![], vec![]),
        stacks: vec![],
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    })
}

#[test]
fn planejado_aparece_como_nao_verificado_ainda_nao_disponivel() {
    assert_eq!(esperado("authors").unwrap().estado, Estado::Ativo);
    assert_eq!(esperado("licenses").unwrap().estado, Estado::Ativo);
    assert_eq!(esperado("dependencies").unwrap().estado, Estado::Ativo);
    assert_eq!(esperado("patterns").unwrap().estado, Estado::Ativo);
    assert_eq!(esperado("secrets").unwrap().estado, Estado::Ativo);
    assert_eq!(esperado("forbidden-files").unwrap().estado, Estado::Ativo);
    assert_eq!(esperado("ai-traces").unwrap().estado, Estado::Ativo);
    assert_eq!(esperado("metadata").unwrap().estado, Estado::Ativo);
    assert_eq!(esperado("privacy").unwrap().estado, Estado::Ativo);
    // Desde o Plano 2c-2 não sobra conector universal planejado: o caso é provado com os de Android,
    // num contexto em que a stack Android foi detectada.
    let mut ctx = Arc::try_unwrap(ctx_publico()).ok().unwrap();
    ctx.stacks = vec![Stack::Android];
    let r = executar_todos(conectores::todos(), Arc::new(ctx), Duration::from_secs(60));
    let planejados = VALIDADORES_ESPERADOS
        .iter()
        .filter(|e| e.estado == Estado::Planejado && e.stack.is_none_or(|s| s == Stack::Android));
    let mut n = 0;
    for e in planejados {
        n += 1;
        let res = r
            .iter()
            .find(|x| x.id == e.id)
            .unwrap_or_else(|| panic!("{} ausente", e.id));
        match &res.estado {
            EstadoValidador::NaoVerificado(nv) => {
                assert_eq!(nv.motivo.chave(), "validator.not_available")
            }
            outro => panic!("{}: {outro:?}", e.id),
        }
    }
    // O loop não pode ser vazio; o número cai a cada conector ativado (secrets saiu no Plano 2a e os
    // últimos universais no Plano 2c-2).
    assert!(n >= 1, "{n}");
}

const VALIDO: &str = r#"id: example
category: security
stacks: [universal]
public_only: false
status: active
flavor: rust
tools: []
rules:
  - id: example.alguma-coisa
    level: high
    public_only: false
    title: "Título"
    why: "Por quê."
    how_to_fix: "Corrija."
    how_to_verify: "Verifique."
    sources: ["https://exemplo.invalid/doc"]
"#;

fn ler(texto: &str) -> Result<esquema::Declaracao, String> {
    esquema::ler("src/conectores/example/conector.yml", "example", texto)
}

fn erro(texto: &str) -> String {
    match ler(texto) {
        Ok(_) => panic!("devia rejeitar:\n{texto}"),
        Err(e) => e,
    }
}

#[test]
fn esquema_aceita_declaracao_valida() {
    let d = ler(VALIDO).unwrap();
    assert_eq!(d.id, "example");
    assert!(d.rust_ativo());
    assert_eq!(d.regras.len(), 1);
}

#[test]
fn esquema_rejeita_regra_com_prefixo_alheio() {
    let e = erro(&VALIDO.replace("example.alguma-coisa", "secrets.alguma-coisa"));
    assert!(e.contains("src/conectores/example/conector.yml"), "{e}");
    assert!(e.contains("rules[0].id"), "{e}");
    assert!(e.contains("example."), "{e}");
}

#[test]
fn esquema_rejeita_id_repetido() {
    let a = ler(VALIDO).unwrap();
    let outro = VALIDO
        .replace("id: example\n", "id: outro\n")
        .replace("example.alguma-coisa", "outro.x");
    let mut b = esquema::ler("src/conectores/outro/conector.yml", "outro", &outro).unwrap();
    // Mesmo id de regra em dois conectores só acontece com a exceção de prefixo; aqui forçamos.
    b.regras[0].id = "example.alguma-coisa".into();
    let e = esquema::validar_conjunto(&[
        ("src/conectores/example/conector.yml".into(), a),
        ("src/conectores/outro/conector.yml".into(), b),
    ])
    .unwrap_err();
    assert!(e.contains("example.alguma-coisa"), "{e}");
    assert!(e.contains("src/conectores/outro/conector.yml"), "{e}");
    assert!(e.contains("src/conectores/example/conector.yml"), "{e}");
}

#[test]
fn esquema_rejeita_id_repetido_no_mesmo_conector() {
    let regra = VALIDO.split_once("rules:\n").unwrap().1;
    let e = erro(&format!("{VALIDO}{regra}"));
    assert!(e.contains("example.alguma-coisa"), "{e}");
    assert!(e.contains("repeated"), "{e}");
}

#[test]
fn esquema_rejeita_declarativo_sem_run() {
    let e = erro(&VALIDO.replace("flavor: rust", "flavor: declarative"));
    assert!(e.contains("`run`"), "{e}");
    assert!(e.contains("declarative"), "{e}");
}

#[test]
fn esquema_rejeita_nivel_invalido() {
    let e = erro(&VALIDO.replace("level: high", "level: altissimo"));
    assert!(e.contains("src/conectores/example/conector.yml"), "{e}");
    assert!(e.contains("level"), "{e}");
}

#[test]
fn esquema_rejeita_campo_desconhecido() {
    let e = erro(&VALIDO.replace("tools: []", "tools: []\nsurpresa: 1"));
    assert!(e.contains("surpresa"), "{e}");
}

#[test]
fn esquema_rejeita_pasta_diferente_do_id() {
    let e = esquema::ler("src/conectores/outra/conector.yml", "outra", VALIDO).unwrap_err();
    assert!(e.contains("outra"), "{e}");
    assert!(e.contains("id"), "{e}");
}

#[test]
fn esquema_rejeita_fonte_sem_https() {
    let e = erro(&VALIDO.replace("https://exemplo.invalid/doc", "http://exemplo.invalid/doc"));
    assert!(e.contains("sources"), "{e}");
    assert!(e.contains("https://"), "{e}");
}

#[test]
fn esquema_rejeita_campo_obrigatorio_ausente() {
    let e = erro(&VALIDO.replace("status: active\n", ""));
    assert!(e.contains("status"), "{e}");
}

#[test]
fn esquema_rejeita_mais_de_uma_stack() {
    let e = erro(&VALIDO.replace("[universal]", "[android, go]"));
    assert!(e.contains("stacks"), "{e}");
    let e = erro(&VALIDO.replace("[universal]", "[cobol]"));
    assert!(e.contains("cobol"), "{e}");
}

#[test]
fn excecao_de_prefixo_so_vale_para_a_lista_do_nucleo() {
    // Fora da lista: rejeitada mesmo com justificativa.
    let alheia = VALIDO.replace(
        "  - id: example.alguma-coisa\n",
        "  - id: secrets.alguma-coisa\n    outside_prefix: \"porque sim\"\n",
    );
    let e = erro(&alheia);
    assert!(e.contains("outside_prefix"), "{e}");
    // A tabela real está vazia: nenhuma regra pode declarar `outside_prefix`, nem com justificativa.
    assert!(esquema::EXCECOES_DE_PREFIXO.is_empty());
    let alheia_do_dono = VALIDO
        .replace("id: example\n", "id: forbidden-files\n")
        .replace("example.alguma-coisa", "personal-data.private-term");
    let arq = "src/conectores/forbidden-files/conector.yml";
    let e = esquema::ler(arq, "forbidden-files", &alheia_do_dono).unwrap_err();
    assert!(e.contains("does not start with"), "{e}");
    let com = alheia_do_dono.replace(
        "  - id: personal-data.private-term\n",
        "  - id: personal-data.private-term\n    outside_prefix: \"justificativa\"\n",
    );
    let e = esquema::ler(arq, "forbidden-files", &com).unwrap_err();
    assert!(e.contains("outside_prefix"), "{e}");
    // Com uma tabela fictícia injetada, a regra listada é aceita só no conector listado e com a
    // justificativa escrita.
    let tabela: &[(&str, &str)] = &[("example.alguma-coisa", "outro")];
    let listada = VALIDO.replace("id: example\n", "id: outro\n").replace(
        "  - id: example.alguma-coisa\n",
        "  - id: example.alguma-coisa\n    outside_prefix: \"justificativa\"\n",
    );
    let arq_outro = "src/conectores/outro/conector.yml";
    esquema::ler_com(arq_outro, "outro", &listada, tabela).unwrap();
    // Sem justificativa: rejeitada.
    let sem = listada.replace("    outside_prefix: \"justificativa\"\n", "");
    let e = esquema::ler_com(arq_outro, "outro", &sem, tabela).unwrap_err();
    assert!(e.contains("outside_prefix"), "{e}");
    // Em outro conector que não o listado: rejeitada.
    let outro_dono = listada.replace("id: outro\n", "id: terceiro\n");
    let e = esquema::ler_com(
        "src/conectores/terceiro/conector.yml",
        "terceiro",
        &outro_dono,
        tabela,
    )
    .unwrap_err();
    assert!(e.contains("does not start with"), "{e}");
    // Justificativa inútil numa regra que já está no prefixo: rejeitada.
    let inutil = VALIDO.replace(
        "  - id: example.alguma-coisa\n",
        "  - id: example.alguma-coisa\n    outside_prefix: \"x\"\n",
    );
    assert!(erro(&inutil).contains("outside_prefix"));
}

#[test]
fn tipo_nucleo_so_para_donos_listados() {
    assert_eq!(esquema::DONOS_DO_NUCLEO, &["github", "waivers"]);
    let nucleo = "id: example\nkind: core\ncategory: security\nrules: []\n";
    let e = erro(nucleo);
    assert!(e.contains("core"), "{e}");
    let waivers = nucleo.replace("id: example", "id: waivers");
    esquema::ler("src/conectores/waivers/conector.yml", "waivers", &waivers).unwrap();
    // Núcleo não declara campos de validador.
    let com_sabor = waivers.replace("rules: []", "flavor: rust\nrules: []");
    let e = esquema::ler("src/conectores/waivers/conector.yml", "waivers", &com_sabor).unwrap_err();
    assert!(e.contains("flavor"), "{e}");
}

#[test]
fn modelo_e_ignorado_pelo_build() {
    let pasta = pasta_conectores().join("_template");
    for f in ["conector.yml", "mod.rs", "README.md"] {
        assert!(pasta.join(f).is_file(), "_template/{f} ausente");
    }
    // O modelo é uma declaração válida (serve de ponto de partida)...
    let texto = std::fs::read_to_string(pasta.join("conector.yml")).unwrap();
    let d = esquema::ler("src/conectores/_template/conector.yml", "example", &texto).unwrap();
    assert_eq!(d.id, "example");
    // ...mas não entra no catálogo nem nos esperados.
    assert!(esperado("example").is_none());
    assert!(esperado("_template").is_none());
    for r in catalogo::todas() {
        assert!(!r.id.starts_with("example."), "{}", r.id);
        assert_ne!(r.dono, "example");
    }
}

#[test]
fn termo_privado_pertence_a_dados_pessoais() {
    let r = catalogo::buscar("personal-data.private-term").unwrap();
    assert_eq!(r.dono, "personal-data");
    let d = catalogo::buscar("forbidden-files.owner-denylist").unwrap();
    assert_eq!(d.dono, "forbidden-files");
    assert_eq!(
        catalogo::buscar("personal-data.tax-id").unwrap().dono,
        "personal-data"
    );
}

// ---------------------------------------------------------------------------------------------------
// Guia de conectores (`docs/connectors.md`)
// ---------------------------------------------------------------------------------------------------

/// Nomes dos campos de uma struct como aparecem no YAML: o `rename` do serde quando existe, senão o nome
/// do campo `pub`. Lidos do próprio código-fonte para que a lista não envelheça.
fn campos_da_struct(fonte: &str, nome: &str) -> Vec<String> {
    let inicio = format!("pub struct {nome} {{");
    let depois = fonte
        .split_once(inicio.as_str())
        .unwrap_or_else(|| panic!("struct `{nome}` não encontrada"))
        .1;
    let corpo = depois.split_once("\n}").expect("struct sem fechamento").0;
    let mut renomeado: Option<String> = None;
    let mut campos = Vec::new();
    for linha in corpo.lines().map(str::trim) {
        if linha.starts_with("#[serde(") {
            if let Some((_, resto)) = linha.split_once("rename = \"") {
                renomeado = resto.split_once('"').map(|(n, _)| n.to_string());
            }
        } else if let Some((campo, _)) = linha.strip_prefix("pub ").and_then(|l| l.split_once(':'))
        {
            campos.push(renomeado.take().unwrap_or_else(|| campo.trim().to_string()));
        }
    }
    campos
}

#[test]
fn guia_cita_todos_os_campos_do_esquema() {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
    let guia = std::fs::read_to_string(raiz.join("docs/connectors.md")).unwrap();
    let esquema_rs = std::fs::read_to_string(raiz.join("src/conectores/esquema.rs")).unwrap();
    let manifesto_rs = std::fs::read_to_string(raiz.join("src/ferramentas/manifesto.rs")).unwrap();
    let mut campos = Vec::new();
    for nome in ["Declaracao", "Regra"] {
        campos.extend(campos_da_struct(&esquema_rs, nome));
    }
    for nome in ["Manifesto", "FerramentaDecl", "PacoteDecl"] {
        campos.extend(campos_da_struct(&manifesto_rs, nome));
    }
    // A leitura do código precisa ter achado campos de verdade, não uma lista vazia que passa à toa.
    for esperado in ["id", "kind", "order", "outside_prefix", "sha256", "member"] {
        assert!(
            campos.iter().any(|c| c == esperado),
            "campo `{esperado}` não lido do código: {campos:?}"
        );
    }
    let faltam: Vec<&String> = campos
        .iter()
        .filter(|c| !guia.contains(&format!("`{c}`")))
        .collect();
    assert!(
        faltam.is_empty(),
        "campos do esquema que `docs/connectors.md` não cita (entre crases): {faltam:?}"
    );
}

#[test]
fn modelo_aponta_para_o_guia() {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
    let leiame = std::fs::read_to_string(raiz.join("src/conectores/_template/README.md")).unwrap();
    assert!(leiame.contains("docs/connectors.md"));
    assert!(raiz.join("docs/connectors.md").is_file());
}
