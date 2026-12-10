//! Arquitetura de conectores (§4.2): pastas, registro, esquema do `conector.yml` e pasta modelo.

use repoguard::catalogo;
use repoguard::conectores::{self, esquema};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::modelo::{Perfil, Visibilidade};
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

#[test]
fn toda_pasta_rust_ativa_esta_registrada_e_vice_versa() {
    let pastas: BTreeSet<String> = declaracoes()
        .into_iter()
        .filter(|(_, d)| d.rust_ativo())
        .map(|(_, d)| d.id)
        .collect();
    let registrados: BTreeSet<String> = conectores::todos()
        .iter()
        .map(|v| v.id().to_string())
        .collect();
    assert_eq!(pastas, registrados);
    for id in &pastas {
        assert!(
            pasta_conectores().join(id).join("mod.rs").is_file(),
            "{id} sem mod.rs"
        );
    }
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
    assert_eq!(esperado("padroes").unwrap().estado, Estado::Planejado);
    assert_eq!(esperado("segredos").unwrap().estado, Estado::Ativo);
    assert_eq!(
        esperado("arquivos-proibidos").unwrap().estado,
        Estado::Ativo
    );
    let r = executar_todos(conectores::todos(), ctx_publico(), Duration::from_secs(60));
    let planejados_universais = VALIDADORES_ESPERADOS
        .iter()
        .filter(|e| e.estado == Estado::Planejado && e.stack.is_none());
    let mut n = 0;
    for e in planejados_universais {
        n += 1;
        let res = r
            .iter()
            .find(|x| x.id == e.id)
            .unwrap_or_else(|| panic!("{} ausente", e.id));
        match &res.estado {
            EstadoValidador::NaoVerificado(nv) => {
                assert_eq!(nv.motivo, "validador ainda não disponível nesta versão")
            }
            outro => panic!("{}: {outro:?}", e.id),
        }
    }
    // O loop não pode ser vazio; o número cai a cada conector ativado (segredos saiu no Plano 2a).
    assert!(n >= 1, "{n}");
}

const VALIDO: &str = r#"id: exemplo
categoria: seguranca
stacks: [universal]
so_publico: false
estado: ativo
sabor: rust
ferramentas: []
regras:
  - id: exemplo.alguma-coisa
    nivel: alto
    so_publico: false
    titulo: "Título"
    por_que: "Por quê."
    como_corrigir: "Corrija."
    como_verificar: "Verifique."
    fontes: ["https://exemplo.invalid/doc"]
"#;

fn ler(texto: &str) -> Result<esquema::Declaracao, String> {
    esquema::ler("src/conectores/exemplo/conector.yml", "exemplo", texto)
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
    assert_eq!(d.id, "exemplo");
    assert!(d.rust_ativo());
    assert_eq!(d.regras.len(), 1);
}

#[test]
fn esquema_rejeita_regra_com_prefixo_alheio() {
    let e = erro(&VALIDO.replace("exemplo.alguma-coisa", "segredos.alguma-coisa"));
    assert!(e.contains("src/conectores/exemplo/conector.yml"), "{e}");
    assert!(e.contains("regras[0].id"), "{e}");
    assert!(e.contains("exemplo."), "{e}");
}

#[test]
fn esquema_rejeita_id_repetido() {
    let a = ler(VALIDO).unwrap();
    let outro = VALIDO
        .replace("id: exemplo\n", "id: outro\n")
        .replace("exemplo.alguma-coisa", "outro.x");
    let mut b = esquema::ler("src/conectores/outro/conector.yml", "outro", &outro).unwrap();
    // Mesmo id de regra em dois conectores só acontece com a exceção de prefixo; aqui forçamos.
    b.regras[0].id = "exemplo.alguma-coisa".into();
    let e = esquema::validar_conjunto(&[
        ("src/conectores/exemplo/conector.yml".into(), a),
        ("src/conectores/outro/conector.yml".into(), b),
    ])
    .unwrap_err();
    assert!(e.contains("exemplo.alguma-coisa"), "{e}");
    assert!(e.contains("src/conectores/outro/conector.yml"), "{e}");
    assert!(e.contains("src/conectores/exemplo/conector.yml"), "{e}");
}

#[test]
fn esquema_rejeita_id_repetido_no_mesmo_conector() {
    let regra = VALIDO.split_once("regras:\n").unwrap().1;
    let e = erro(&format!("{VALIDO}{regra}"));
    assert!(e.contains("exemplo.alguma-coisa"), "{e}");
    assert!(e.contains("repetid"), "{e}");
}

#[test]
fn esquema_rejeita_declarativo_neste_plano() {
    let e = erro(&VALIDO.replace("sabor: rust", "sabor: declarativo"));
    assert!(e.contains("sabor"), "{e}");
    assert!(e.contains("declarativo"), "{e}");
}

#[test]
fn esquema_rejeita_nivel_invalido() {
    let e = erro(&VALIDO.replace("nivel: alto", "nivel: altissimo"));
    assert!(e.contains("src/conectores/exemplo/conector.yml"), "{e}");
    assert!(e.contains("nivel"), "{e}");
}

#[test]
fn esquema_rejeita_campo_desconhecido() {
    let e = erro(&VALIDO.replace("ferramentas: []", "ferramentas: []\nsurpresa: 1"));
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
    assert!(e.contains("fontes"), "{e}");
    assert!(e.contains("https://"), "{e}");
}

#[test]
fn esquema_rejeita_campo_obrigatorio_ausente() {
    let e = erro(&VALIDO.replace("estado: ativo\n", ""));
    assert!(e.contains("estado"), "{e}");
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
        "  - id: exemplo.alguma-coisa\n",
        "  - id: segredos.alguma-coisa\n    fora_do_prefixo: \"porque sim\"\n",
    );
    let e = erro(&alheia);
    assert!(e.contains("fora_do_prefixo"), "{e}");
    // Na lista: aceita só no conector listado e com a justificativa escrita.
    assert_eq!(
        esquema::EXCECOES_DE_PREFIXO,
        &[("dados-pessoais.termo-privado", "arquivos-proibidos")]
    );
    let base = VALIDO
        .replace("id: exemplo\n", "id: arquivos-proibidos\n")
        .replace("exemplo.alguma-coisa", "dados-pessoais.termo-privado");
    let arq = "src/conectores/arquivos-proibidos/conector.yml";
    let e = esquema::ler(arq, "arquivos-proibidos", &base).unwrap_err();
    assert!(e.contains("fora_do_prefixo"), "{e}");
    let com = base.replace(
        "  - id: dados-pessoais.termo-privado\n",
        "  - id: dados-pessoais.termo-privado\n    fora_do_prefixo: \"denylist é presença de arquivo\"\n",
    );
    esquema::ler(arq, "arquivos-proibidos", &com).unwrap();
    // Justificativa inútil numa regra que já está no prefixo: rejeitada.
    let inutil = VALIDO.replace(
        "  - id: exemplo.alguma-coisa\n",
        "  - id: exemplo.alguma-coisa\n    fora_do_prefixo: \"x\"\n",
    );
    assert!(erro(&inutil).contains("fora_do_prefixo"));
}

#[test]
fn tipo_nucleo_so_para_donos_listados() {
    assert_eq!(esquema::DONOS_DO_NUCLEO, &["github", "waivers"]);
    let nucleo = "id: exemplo\ntipo: nucleo\ncategoria: seguranca\nregras: []\n";
    let e = erro(nucleo);
    assert!(e.contains("nucleo"), "{e}");
    let waivers = nucleo.replace("id: exemplo", "id: waivers");
    esquema::ler("src/conectores/waivers/conector.yml", "waivers", &waivers).unwrap();
    // Núcleo não declara campos de validador.
    let com_sabor = waivers.replace("regras: []", "sabor: rust\nregras: []");
    let e = esquema::ler("src/conectores/waivers/conector.yml", "waivers", &com_sabor).unwrap_err();
    assert!(e.contains("sabor"), "{e}");
}

#[test]
fn modelo_e_ignorado_pelo_build() {
    let pasta = pasta_conectores().join("_modelo");
    for f in ["conector.yml", "mod.rs", "LEIAME.md"] {
        assert!(pasta.join(f).is_file(), "_modelo/{f} ausente");
    }
    // O modelo é uma declaração válida (serve de ponto de partida)...
    let texto = std::fs::read_to_string(pasta.join("conector.yml")).unwrap();
    let d = esquema::ler("src/conectores/_modelo/conector.yml", "exemplo", &texto).unwrap();
    assert_eq!(d.id, "exemplo");
    // ...mas não entra no catálogo nem nos esperados.
    assert!(esperado("exemplo").is_none());
    assert!(esperado("_modelo").is_none());
    for r in catalogo::todas() {
        assert!(!r.id.starts_with("exemplo."), "{}", r.id);
        assert_ne!(r.dono, "exemplo");
    }
}

#[test]
fn termo_privado_pertence_a_arquivos_proibidos() {
    let r = catalogo::buscar("dados-pessoais.termo-privado").unwrap();
    assert_eq!(r.dono, "arquivos-proibidos");
    assert_eq!(
        catalogo::buscar("dados-pessoais.documento").unwrap().dono,
        "dados-pessoais"
    );
}

// ---------------------------------------------------------------------------------------------------
// Guia de conectores (`docs/conectores.md`)
// ---------------------------------------------------------------------------------------------------

/// Nomes dos campos `pub` de uma struct, lidos do próprio código-fonte para que a lista não envelheça.
fn campos_da_struct(fonte: &str, nome: &str) -> Vec<String> {
    let inicio = format!("pub struct {nome} {{");
    let depois = fonte
        .split_once(inicio.as_str())
        .unwrap_or_else(|| panic!("struct `{nome}` não encontrada"))
        .1;
    let corpo = depois.split_once("\n}").expect("struct sem fechamento").0;
    corpo
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pub "))
        .filter_map(|l| l.split_once(':'))
        .map(|(campo, _)| campo.trim().to_string())
        .collect()
}

#[test]
fn guia_cita_todos_os_campos_do_esquema() {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
    let guia = std::fs::read_to_string(raiz.join("docs/conectores.md")).unwrap();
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
    for esperado in ["id", "tipo", "ordem", "fora_do_prefixo", "sha256", "membro"] {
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
        "campos do esquema que `docs/conectores.md` não cita (entre crases): {faltam:?}"
    );
}

#[test]
fn modelo_aponta_para_o_guia() {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
    let leiame = std::fs::read_to_string(raiz.join("src/conectores/_modelo/LEIAME.md")).unwrap();
    assert!(leiame.contains("docs/conectores.md"));
    assert!(raiz.join("docs/conectores.md").is_file());
}
