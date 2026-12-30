//! Sabor declarativo (Tarefa 4 do Plano 2b-1): esquema do bloco `run:`, regras embutidas, leitura da
//! saída JSON do Opengrep e o motor.
//!
//! A "ferramenta" dos testes do motor é este próprio executável de teste, chamado de novo com o filtro do
//! teste auxiliar `auxiliar_escreve_saida` (`#[ignore]`) e a marca `MARCA`, como em `tests/ferramentas.rs`.
//! Os marcadores chegam a ele como `saida=<caminho>`, `pasta=<caminho>` e `config=<caminho>`, e o
//! cenário como `modo=<nome>`.

use globset::GlobSet;
use repoguard::conectores::declarativo::{
    AchadoMotor, DECLARATIVOS, Rodada, ValidadorDeclarativo, conjunto_de_arquivos,
    interpretar_saida, regras_embutidas, rodar_motor,
};
use repoguard::conectores::{self, esquema};
use repoguard::escopo::Escopo;
use repoguard::modelo::Grupo;
use repoguard::validador::Validador;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------------------
// Esquema do bloco `run:`
// ---------------------------------------------------------------------------------------------------

const VALIDO: &str = r#"id: example
category: security
stacks: [universal]
public_only: false
status: active
flavor: declarative
tools: [opengrep]
run:
  args: ["scan", "--config", "{config}", "--json", "--output", "{saida}", "{pasta}"]
  output: opengrep-json
  exit_codes: [0]
  files: ["**/*.py", "**/*.go"]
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
fn declarativo_valido_passa() {
    let d = ler(VALIDO).unwrap();
    let e = d.execucao.expect("run");
    assert_eq!(e.output, "opengrep-json");
    assert_eq!(e.exit_codes, vec![0]);
    assert_eq!(e.files, vec!["**/*.py", "**/*.go"]);
    assert_eq!(e.args.len(), 7);
}

#[test]
fn declarativo_sem_run_e_recusado() {
    let sem_run: String = VALIDO
        .lines()
        .filter(|l| {
            !["run:", "  args:", "  output:", "  exit_codes:", "  files:"]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let e = erro(&sem_run);
    assert!(e.contains("`run`"), "{e}");
}

#[test]
fn rust_com_run_e_recusado() {
    let e = erro(&VALIDO.replace("flavor: declarative", "flavor: rust"));
    assert!(e.contains("`run`"), "{e}");
}

#[test]
fn nucleo_com_run_e_recusado() {
    let texto = "id: waivers\nkind: core\ncategory: security\nrun:\n  args: [\"{saida}\"]\n  \
                 output: opengrep-json\n  exit_codes: [0]\n  files: [\"*\"]\nrules: []\n";
    let e = esquema::ler("src/conectores/waivers/conector.yml", "waivers", texto).unwrap_err();
    assert!(e.contains("run"), "{e}");
}

#[test]
fn numero_de_ferramentas_diferente_de_um_e_recusado() {
    for troca in ["tools: []", "tools: [opengrep, zizmor]", ""] {
        let e = erro(&VALIDO.replace("tools: [opengrep]", troca));
        assert!(e.contains("tools"), "{troca}: {e}");
    }
}

#[test]
fn marcador_desconhecido_e_recusado() {
    let e = erro(&VALIDO.replace("\"{pasta}\"", "\"{repo}\""));
    assert!(e.contains("run.args[6]"), "{e}");
    assert!(e.contains("{repo}"), "{e}");
    // Chave aberta sem fechar também é marcador inválido.
    let e = erro(&VALIDO.replace("\"{pasta}\"", "\"{pasta\""));
    assert!(e.contains("run.args[6]"), "{e}");
}

#[test]
fn saida_ausente_e_recusada() {
    let e = erro(&VALIDO.replace("\"--output\", \"{saida}\", ", ""));
    assert!(e.contains("run.args"), "{e}");
    assert!(e.contains("{saida}"), "{e}");
}

#[test]
fn formato_de_saida_desconhecido_e_recusado() {
    let e = erro(&VALIDO.replace("output: opengrep-json", "output: sarif"));
    assert!(e.contains("run.output"), "{e}");
    assert!(e.contains("sarif"), "{e}");
}

#[test]
fn codigos_vazios_sao_recusados() {
    let e = erro(&VALIDO.replace("exit_codes: [0]", "exit_codes: []"));
    assert!(e.contains("run.exit_codes"), "{e}");
}

#[test]
fn glob_invalido_e_recusado() {
    let e = erro(&VALIDO.replace("\"**/*.go\"", "\"src/[go\""));
    assert!(e.contains("run.files[1]"), "{e}");
    let e = erro(&VALIDO.replace("files: [\"**/*.py\", \"**/*.go\"]", "files: []"));
    assert!(e.contains("run.files"), "{e}");
}

#[test]
fn nivel_da_origem_e_recusado_no_declarativo() {
    let e = erro(&VALIDO.replace("level: high", "level: from_source"));
    assert!(e.contains("rules[0].level"), "{e}");
    assert!(e.contains("from_source"), "{e}");
}

#[test]
fn campo_desconhecido_em_run_e_recusado() {
    let e = erro(&VALIDO.replace(
        "output: opengrep-json",
        "output: opengrep-json\n  shell: true",
    ));
    assert!(e.contains("shell"), "{e}");
}

const REGRAS_OK: &str = "rules:\n  - id: example.alguma-coisa\n    languages: [python]\n    \
                         severity: ERROR\n    message: x\n    pattern: md5(...)\n";

#[test]
fn regras_embutidas_conferem_o_catalogo_do_conector() {
    let d = ler(VALIDO).unwrap();
    esquema::conferir_regras_embutidas(&d, &[("a.yml", REGRAS_OK)]).unwrap();
    // Id fora do catálogo do conector (mesmo que seja de outro conector).
    let alheia = REGRAS_OK.replace("example.alguma-coisa", "secrets.secret-in-code");
    let e = esquema::conferir_regras_embutidas(&d, &[("a.yml", &alheia)]).unwrap_err();
    assert!(e.contains("rules/a.yml"), "{e}");
    assert!(e.contains("secrets.secret-in-code"), "{e}");
    // Arquivo sem regras ou ilegível.
    for ruim in ["rules: []\n", "nada: 1\n", "rules: [\n"] {
        let e = esquema::conferir_regras_embutidas(&d, &[("a.yml", ruim)]).unwrap_err();
        assert!(e.contains("rules/a.yml"), "{ruim}: {e}");
    }
    // Regra sem id.
    let sem_id = REGRAS_OK.replace("id: example.alguma-coisa", "name: x");
    let e = esquema::conferir_regras_embutidas(&d, &[("a.yml", &sem_id)]).unwrap_err();
    assert!(e.contains("id"), "{e}");
}

#[test]
fn id_repetido_nas_regras_embutidas_e_recusado() {
    // O Opengrep 2.1.0 roda só a primeira regra de cada id: a repetida nunca rodaria.
    let d = ler(VALIDO).unwrap();
    let duas = format!(
        "{REGRAS_OK}  - id: example.alguma-coisa\n    languages: [go]\n    severity: ERROR\n    \
         message: x\n    pattern: md5.Sum(...)\n"
    );
    let e = esquema::conferir_regras_embutidas(&d, &[("a.yml", &duas)]).unwrap_err();
    assert!(e.contains("rules/a.yml"), "{e}");
    assert!(e.contains("example.alguma-coisa"), "{e}");
    assert!(e.contains("repeated"), "{e}");
    // Também entre arquivos diferentes.
    let e = esquema::conferir_regras_embutidas(&d, &[("a.yml", REGRAS_OK), ("b.yml", REGRAS_OK)])
        .unwrap_err();
    assert!(e.contains("rules/b.yml"), "{e}");
}

#[test]
fn config_sem_regras_e_recusado() {
    let d = ler(VALIDO).unwrap();
    let e = esquema::conferir_regras_embutidas(&d, &[]).unwrap_err();
    assert!(e.contains("{config}"), "{e}");
    assert!(e.contains("rules/"), "{e}");
    // Sem `{config}` nos argumentos, nenhuma regra é exigida.
    let sem_config = ler(&VALIDO.replace("\"--config\", \"{config}\", ", "")).unwrap();
    esquema::conferir_regras_embutidas(&sem_config, &[]).unwrap();
}

#[test]
fn regras_embutidas_de_conector_sem_pasta_rules_sao_vazias() {
    // Vale para qualquer sabor: um conector `rust` sem `rules/` e um id que não existe.
    assert!(regras_embutidas("secrets").is_empty());
    assert!(regras_embutidas("nao-existe").is_empty());
}

// ---------------------------------------------------------------------------------------------------
// Registro
// ---------------------------------------------------------------------------------------------------

fn pasta_conectores() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/conectores")
}

/// Ids das pastas com `flavor: declarative` e `status: active`, lidas do disco como o build lê.
fn declarativos_ativos_no_disco() -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for entrada in std::fs::read_dir(pasta_conectores()).unwrap() {
        let entrada = entrada.unwrap();
        let pasta = entrada.file_name().to_string_lossy().to_string();
        if !entrada.file_type().unwrap().is_dir() || pasta.starts_with('_') {
            continue;
        }
        let texto = std::fs::read_to_string(entrada.path().join("conector.yml")).unwrap();
        let d = esquema::ler(&pasta, &pasta, &texto).unwrap();
        if d.e_validador()
            && d.sabor == Some(esquema::Sabor::Declarativo)
            && d.estado == Some(esquema::Estado::Ativo)
        {
            ids.insert(d.id);
        }
    }
    ids
}

#[test]
fn todos_registra_todo_conector_declarativo_ativo() {
    let no_disco = declarativos_ativos_no_disco();
    let gerados: BTreeSet<String> = DECLARATIVOS.iter().map(|d| d.id.to_string()).collect();
    assert_eq!(no_disco, gerados);
    let registrados: BTreeSet<String> = conectores::todos()
        .iter()
        .map(|v| v.id().to_string())
        .collect();
    // O `sast` é o primeiro declarativo: tirá-lo do registro faz este laço falhar.
    for d in DECLARATIVOS {
        assert!(registrados.contains(d.id), "{} não registrado", d.id);
        let v = ValidadorDeclarativo(d);
        assert_eq!(v.id(), d.id);
        assert_eq!(v.ferramenta(), d.ferramenta);
        assert!(
            v.versao().is_some(),
            "{}: ferramenta fora do manifesto",
            d.id
        );
    }
}

// ---------------------------------------------------------------------------------------------------
// `interpretar_saida` (formato `opengrep-json`)
// ---------------------------------------------------------------------------------------------------

fn json_gravado() -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/dados/ferramentas/opengrep/json-arquivo-nao-analisado.json");
    std::fs::read(p).unwrap()
}

const DOIS_RESULTADOS: &str = r#"{"version":"2.1.0","results":[
 {"check_id":"sast.weak-hash","path":"src/app.py","start":{"line":3,"col":1},"extra":{"lines":"    h = hashlib.md5(x)  \n    outra()","message":"  Weak hash.  \nSecond line."}},
 {"check_id":"sast.weak-cipher","path":"src\\b.py","start":{"line":10},"extra":{"lines":"requires login"}}
],"errors":[],"paths":{"scanned":["src/app.py","src\\b.py"]}}"#;

#[test]
fn dois_resultados_viram_dois_achados() {
    let r = interpretar_saida(Some(0), &[0], Some(DOIS_RESULTADOS.as_bytes())).unwrap();
    assert_eq!(
        r.achados,
        vec![
            AchadoMotor {
                regra: "sast.weak-hash".into(),
                caminho: "src/app.py".into(),
                linha: Some(3),
                inicio: None,
                fim: None,
                // A primeira linha da mensagem da regra, nunca o trecho (`extra.lines`).
                mensagem: Some("Weak hash.".into()),
            },
            AchadoMotor {
                regra: "sast.weak-cipher".into(),
                caminho: "src\\b.py".into(),
                linha: Some(10),
                inicio: None,
                fim: None,
                // Sem `extra.message`: sem evidência, sem falhar.
                mensagem: None,
            },
        ]
    );
    assert_eq!(r.varridos, vec!["src/app.py", "src\\b.py"]);
    assert!(r.nao_lidos.is_empty());
}

#[test]
fn mensagem_longa_e_cortada_em_300_caracteres() {
    let longo = "x".repeat(400);
    let j = format!(
        r#"{{"results":[{{"check_id":"a.b","path":"a.py","start":{{"line":1}},"extra":{{"message":"{longo}"}}}}],"paths":{{"scanned":["a.py"]}}}}"#
    );
    let r = interpretar_saida(Some(0), &[0], Some(j.as_bytes())).unwrap();
    assert_eq!(
        r.achados[0].mensagem.as_deref().unwrap().chars().count(),
        300
    );
    let vazio = j.replace(&longo, "   ");
    let r = interpretar_saida(Some(0), &[0], Some(vazio.as_bytes())).unwrap();
    assert_eq!(r.achados[0].mensagem, None);
}

/// §4.9: o relatório nunca mostra o valor. O trecho do código (`extra.lines`) pode trazer uma senha; a
/// evidência é só a mensagem fixa da regra.
#[test]
fn evidencia_nunca_leva_o_trecho_do_codigo() {
    let senha = "hunter2-S3nh4";
    let j = format!(
        r#"{{"results":[{{"check_id":"sast.weak-hash","path":"a.py","start":{{"line":1}},"extra":{{"lines":"h = hashlib.md5(b\"admin:{senha}\")","message":"MD5 is weak."}}}},{{"check_id":"sast.weak-hash","path":"a.py","start":{{"line":2}},"extra":{{"lines":"x = md5(\"{senha}\")"}}}}],"paths":{{"scanned":["a.py"]}}}}"#
    );
    let r = interpretar_saida(Some(0), &[0], Some(j.as_bytes())).unwrap();
    assert_eq!(r.achados.len(), 2);
    assert_eq!(r.achados[0].mensagem.as_deref(), Some("MD5 is weak."));
    assert_eq!(r.achados[1].mensagem, None);
    let tudo = format!("{r:?}");
    assert!(!tudo.contains(senha), "{tudo}");
}

#[test]
fn codigo_fora_da_lista_e_erro() {
    let e = interpretar_saida(Some(2), &[0], Some(DOIS_RESULTADOS.as_bytes())).unwrap_err();
    assert_eq!(e.chave(), "engine.exit_code_unexpected");
    let e = interpretar_saida(None, &[0], Some(DOIS_RESULTADOS.as_bytes())).unwrap_err();
    assert_eq!(e.chave(), "engine.no_exit_code");
    // Um código da lista que não é zero também vale.
    interpretar_saida(Some(1), &[0, 1], Some(DOIS_RESULTADOS.as_bytes())).unwrap();
}

#[test]
fn bytes_ausentes_sao_erro() {
    let e = interpretar_saida(Some(0), &[0], None).unwrap_err();
    assert_eq!(e.chave(), "engine.output_not_written");
}

#[test]
fn json_quebrado_e_erro() {
    for ruim in [&b"{\"results\":["[..], b"", b"lixo", b"{}", b"[]"] {
        let e = interpretar_saida(Some(0), &[0], Some(ruim)).unwrap_err();
        assert_eq!(e.chave(), "engine.output_invalid", "{ruim:?}");
    }
}

#[test]
fn erro_da_ferramenta_sem_caminho_e_erro() {
    let j = r#"{"results":[],"errors":[{"code":2,"level":"error","type":"Rule parse error","message":"x"}],"paths":{"scanned":["a.py"]}}"#;
    let e = interpretar_saida(Some(0), &[0], Some(j.as_bytes())).unwrap_err();
    assert_eq!(e.chave(), "engine.tool_error");
    // Um aviso sem caminho não derruba a leitura.
    let aviso = j.replace("\"level\":\"error\"", "\"level\":\"warn\"");
    let r = interpretar_saida(Some(0), &[0], Some(aviso.as_bytes())).unwrap();
    assert_eq!(r.varridos, vec!["a.py"]);
}

#[test]
fn sem_resultados_e_com_codigo_aceito_e_vazio() {
    let j = r#"{"results":[],"errors":[],"paths":{"scanned":[]}}"#;
    let r = interpretar_saida(Some(0), &[0], Some(j.as_bytes())).unwrap();
    assert!(r.achados.is_empty() && r.varridos.is_empty() && r.nao_lidos.is_empty());
}

#[test]
fn erro_com_caminho_vira_nao_lido_e_sai_dos_varridos() {
    // A saída real gravada na Tarefa 0: `py/broken.py` tem erro de sintaxe e aparece em `paths.scanned`.
    let r = interpretar_saida(Some(0), &[0], Some(&json_gravado())).unwrap();
    assert_eq!(r.nao_lidos, vec!["<PASTA>\\py\\broken.py"]);
    assert_eq!(
        r.varridos,
        vec!["<PASTA>\\java\\Hash.java", "<PASTA>\\py\\hash.py"]
    );
    let resumo: Vec<(&str, &str, Option<u32>)> = r
        .achados
        .iter()
        .map(|a| (a.regra.as_str(), a.caminho.as_str(), a.linha))
        .collect();
    assert_eq!(
        resumo,
        vec![
            ("sast.ecb-mode", "<PASTA>\\java\\Hash.java", Some(7)),
            ("sast.weak-hash", "<PASTA>\\py\\hash.py", Some(4)),
            ("sast.weak-hash", "<PASTA>\\py\\hash.py", Some(7)),
        ]
    );
    assert_eq!(r.achados[0].mensagem.as_deref(), Some("ECB by default"));
    // Separadores diferentes entre `errors[].path` e `paths.scanned` não enganam.
    let misto = String::from_utf8(json_gravado()).unwrap().replace(
        "\"path\":\"<PASTA>\\\\py\\\\broken.py\"",
        "\"path\":\"<PASTA>/py/broken.py\"",
    );
    let r = interpretar_saida(Some(0), &[0], Some(misto.as_bytes())).unwrap();
    assert_eq!(r.nao_lidos, vec!["<PASTA>/py/broken.py"]);
    assert_eq!(r.varridos.len(), 2);
}

// ---------------------------------------------------------------------------------------------------
// Motor: a ferramenta é este executável de teste
// ---------------------------------------------------------------------------------------------------

const MARCA: &str = "repoguard-auxiliar-de-teste";
const NOME_REGRAS: &str = "regras-de-teste.yml";
const CONTEUDO_REGRAS: &str = "rules:\n  - id: example.alguma-coisa\n";
const REGRA_ACHADA: &str = "example.alguma-coisa";

fn chamado_como_auxiliar() -> bool {
    std::env::args().any(|a| a == MARCA)
}

/// O valor de `<nome>=` nos argumentos.
fn valor(nome: &str) -> Option<PathBuf> {
    let prefixo = format!("{nome}=");
    std::env::args_os().find_map(|a| {
        a.to_str()
            .and_then(|s| s.strip_prefix(&prefixo))
            .map(PathBuf::from)
    })
}

/// Escapa um texto para dentro de uma string JSON.
fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
fn auxiliar_escreve_saida() {
    if !chamado_como_auxiliar() {
        return;
    }
    let saida = valor("saida").expect("saida=");
    let pasta = valor("pasta").expect("pasta=");
    let modo = valor("modo").map(|m| m.to_string_lossy().into_owned());
    let pasta_txt = pasta.to_string_lossy().into_owned();
    // A ferramenta só recebe o que casa com `files`, no layout original.
    assert!(
        pasta.join("src").join("app.py").is_file(),
        "src/app.py ausente"
    );
    assert!(
        !pasta.join("README.md").exists(),
        "README.md não casa com files"
    );
    let absoluto_b = format!("{pasta_txt}/src/b.py");
    let achados = format!(
        r#"{{"results":[{{"check_id":"{REGRA_ACHADA}","path":"src/app.py","start":{{"line":3}},"extra":{{"lines":"    h = md5(\"hunter2-S3nh4\")   \n    y()","message":"  Weak hash in a test.  "}}}}],"errors":[],"paths":{{"scanned":["src/app.py","tests/x.py",{}]}}}}"#,
        json_str(&absoluto_b)
    );
    let texto = match modo.as_deref() {
        Some("sem-saida") => return,
        Some("dorme") => {
            std::thread::sleep(Duration::from_secs(90));
            return;
        }
        Some("nao-lido") => format!(
            r#"{{"results":[],"errors":[{{"code":3,"level":"warn","type":"Syntax error","path":{}}}],"paths":{{"scanned":["src/app.py","tests/x.py",{}]}}}}"#,
            json_str(&format!("{pasta_txt}\\src\\b.py")),
            json_str(&absoluto_b)
        ),
        Some("fora") => achados.replace("\"path\":\"src/app.py\"", "\"path\":\"outro/x.py\""),
        // `tests/x.py` foi copiado, mas a ferramenta não o cita nem em `paths.scanned` nem em `errors[]`.
        Some("pula") => achados.replace("\"tests/x.py\",", ""),
        // Erro de carga das regras embutidas: o `path` aponta para dentro de `{config}`.
        Some("regra-quebrada") => {
            let config = valor("config").expect("config=");
            let arquivo = config.join(NOME_REGRAS).to_string_lossy().into_owned();
            format!(
                r#"{{"results":[],"errors":[{{"code":2,"level":"error","type":"Rule parse error","path":{}}}],"paths":{{"scanned":["src/app.py","tests/x.py",{}]}}}}"#,
                json_str(&arquivo),
                json_str(&absoluto_b)
            )
        }
        // O ambiente: pasta pessoal isolada e o teto do Git na pasta pai da cópia.
        Some("confere-ambiente") => {
            let var = |k: &str| std::env::var_os(k).unwrap_or_else(|| panic!("{k} ausente"));
            assert_eq!(var("GIT_CONFIG_NOSYSTEM"), "1");
            assert_eq!(
                PathBuf::from(var("GIT_CEILING_DIRECTORIES")),
                std::path::absolute(pasta.parent().unwrap()).unwrap()
            );
            let home = PathBuf::from(var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }));
            assert!(home.ends_with("home") && home.is_dir(), "{home:?}");
            achados
        }
        Some("confere-config") => {
            let config = valor("config").expect("config=");
            let lido =
                std::fs::read_to_string(config.join(NOME_REGRAS)).expect("regras em {config}");
            assert_eq!(lido, CONTEUDO_REGRAS);
            achados
        }
        _ => achados,
    };
    std::fs::write(saida, texto).unwrap();
}

/// Árvore de trabalho de teste: três arquivos Python e um README que não casa com `files`.
fn escopo_de_teste() -> (tempfile::TempDir, Escopo) {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("src")).unwrap();
    std::fs::write(
        d.path().join("src/app.py"),
        "import hashlib\n\nh = md5(x)\n",
    )
    .unwrap();
    std::fs::write(d.path().join("src/b.py"), "print(1)\n").unwrap();
    std::fs::create_dir_all(d.path().join("tests")).unwrap();
    std::fs::write(d.path().join("tests/x.py"), "print(2)\n").unwrap();
    std::fs::write(d.path().join("README.md"), "# x\n").unwrap();
    let e = Escopo::para_teste(
        d.path().to_path_buf(),
        vec!["README.md".into(), "src/app.py".into(), "tests/x.py".into()],
        vec!["src/b.py".into()],
    );
    (d, e)
}

fn args_do_auxiliar(modo: &str) -> Vec<String> {
    [
        "auxiliar_escreve_saida",
        "--exact",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
        MARCA,
        "saida={saida}",
        "pasta={pasta}",
        "config={config}",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain(std::iter::once(format!("modo={modo}")))
    .collect()
}

fn rodar(modo: &str, prazo: Instant) -> Result<repoguard::validador::SaidaValidador, String> {
    let (_d, escopo) = escopo_de_teste();
    let args = args_do_auxiliar(modo);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let arquivos: GlobSet = conjunto_de_arquivos(&["**/*.py"]);
    let r = Rodada {
        validador: "example",
        ferramenta: "ferramenta-de-teste",
        args: &args,
        codigos: &[0],
        arquivos: &arquivos,
        regras: &[(NOME_REGRAS, CONTEUDO_REGRAS)],
    };
    let bin = std::env::current_exe().unwrap();
    rodar_motor(&r, &bin, &escopo, prazo).map_err(|m| m.chave().to_string())
}

fn prazo_folgado() -> Instant {
    Instant::now() + Duration::from_secs(90)
}

#[test]
fn motor_leva_o_achado_ao_arquivo_original() {
    let s = rodar("achados", prazo_folgado()).unwrap();
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    let c = &s.criticas[0];
    assert_eq!(c.regra, REGRA_ACHADA);
    assert_eq!(c.ferramenta, "ferramenta-de-teste");
    assert_eq!(c.local.grupo, Grupo::Rastreado);
    assert_eq!(c.local.arquivo.as_deref(), Some("src/app.py"));
    assert_eq!(c.local.linha, Some(3));
    assert_eq!(c.local.commit, None);
    assert_eq!(
        c.evidencia.em(repoguard::i18n::Idioma::En),
        "Weak hash in a test.",
        "a mensagem da regra, sem espaços nas pontas; nunca o trecho do código"
    );
    assert!(!format!("{:?}", s.criticas).contains("hunter2"));
    // `paths.scanned` cita `src/app.py` e `tests/x.py` (relativos) e `<pasta>/src/b.py` (absoluto): os
    // três voltam a uma origem. O README não casa com `files` e não conta.
    assert_eq!(s.cobertura.itens_varridos, 3);
    assert!(
        s.cobertura
            .fora
            .iter()
            .all(|i| i.motivo.chave() != "coverage.tool_skipped"),
        "{:?}",
        s.cobertura.fora
    );
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

#[test]
fn motor_sem_saida_e_nao_verificado() {
    assert_eq!(
        rodar("sem-saida", prazo_folgado()).unwrap_err(),
        "engine.output_not_written"
    );
}

#[test]
fn motor_com_timeout_e_nao_verificado() {
    let ini = Instant::now();
    let e = rodar("dorme", Instant::now() + Duration::from_secs(3)).unwrap_err();
    assert_eq!(e, "engine.run_failed");
    assert!(
        ini.elapsed() < Duration::from_secs(60),
        "{:?}",
        ini.elapsed()
    );
}

#[test]
fn nao_lido_vira_item_fora() {
    let s = rodar("nao-lido", prazo_folgado()).unwrap();
    assert!(s.criticas.is_empty());
    // `src/b.py` aparece em `paths.scanned`, mas teve erro: só `src/app.py` e `tests/x.py` contam.
    assert_eq!(s.cobertura.itens_varridos, 2);
    let fora: Vec<(String, &str)> = s
        .cobertura
        .fora
        .iter()
        .map(|i| (i.o_que.em(repoguard::i18n::Idioma::En), i.motivo.chave()))
        .collect();
    assert!(
        fora.contains(&("src/b.py".to_string(), "coverage.tool_could_not_analyze")),
        "{fora:?}"
    );
}

#[test]
fn config_recebe_as_regras_embutidas() {
    let s = rodar("confere-config", prazo_folgado()).unwrap();
    assert_eq!(s.criticas.len(), 1);
}

/// m3: o Opengrep roda com a pasta pessoal isolada e com `GIT_CEILING_DIRECTORIES` e
/// `GIT_CONFIG_NOSYSTEM`, como o Safe Anything (o auxiliar falha se faltar algum).
#[test]
fn motor_isola_a_pasta_pessoal_e_o_git() {
    let s = rodar("confere-ambiente", prazo_folgado()).unwrap();
    assert_eq!(s.criticas.len(), 1);
}

#[test]
fn caminho_sem_origem_e_nao_verificado() {
    assert_eq!(
        rodar("fora", prazo_folgado()).unwrap_err(),
        "engine.path_outside_copy"
    );
}

#[test]
fn ferramenta_que_falha_e_nao_verificada() {
    // Código de saída fora da lista: o auxiliar sai com 0 e a lista aceita só 7.
    let (_d, escopo) = escopo_de_teste();
    let args = args_do_auxiliar("achados");
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let arquivos = conjunto_de_arquivos(&["**/*.py"]);
    let r = Rodada {
        validador: "example",
        ferramenta: "ferramenta-de-teste",
        args: &args,
        codigos: &[7],
        arquivos: &arquivos,
        regras: &[],
    };
    let bin = std::env::current_exe().unwrap();
    let e = rodar_motor(&r, &bin, &escopo, prazo_folgado()).unwrap_err();
    assert_eq!(e.chave(), "engine.exit_code_unexpected");
}

#[test]
fn sem_arquivo_que_case_nao_roda_a_ferramenta() {
    let (_d, escopo) = escopo_de_teste();
    let arquivos = conjunto_de_arquivos(&["**/*.go"]);
    // Um binário que não existe: se o motor tentasse rodá-lo, daria erro.
    let bin = std::env::temp_dir().join("nao-existe-repoguard-teste");
    let r = Rodada {
        validador: "example",
        ferramenta: "ferramenta-de-teste",
        args: &["{saida}"],
        codigos: &[0],
        arquivos: &arquivos,
        regras: &[],
    };
    let s = rodar_motor(&r, &bin, &escopo, prazo_folgado()).unwrap();
    assert_eq!(s.cobertura.itens_varridos, 0);
    assert!(s.criticas.is_empty());
}

#[test]
fn arquivo_pulado_calado_vira_item_fora() {
    let s = rodar("pula", prazo_folgado()).unwrap();
    // `src/app.py` e `src/b.py` continuam contando; `tests/x.py` foi copiado e a ferramenta o pulou.
    assert_eq!(s.cobertura.itens_varridos, 2);
    assert_eq!(s.criticas.len(), 1);
    let pulados: Vec<String> = s
        .cobertura
        .fora
        .iter()
        .filter(|i| i.motivo.chave() == "coverage.tool_skipped")
        .map(|i| i.o_que.em(repoguard::i18n::Idioma::En))
        .collect();
    assert_eq!(pulados, vec!["tests/x.py"]);
}

#[test]
fn erro_nas_regras_embutidas_e_nao_verificado() {
    assert_eq!(
        rodar("regra-quebrada", prazo_folgado()).unwrap_err(),
        "engine.embedded_rules_failed"
    );
}

/// A mensagem de cada regra embutida vira a evidência do achado (§4.9): tem de ser texto fixo, sem
/// metavariável (`$X`), que o Opengrep trocaria por um pedaço do código avaliado.
#[test]
fn mensagens_das_regras_embutidas_sao_texto_fixo() {
    for conector in ["sast", "secure-defaults"] {
        let regras = regras_embutidas(conector);
        assert!(!regras.is_empty(), "{conector}");
        for (arquivo, conteudo) in regras {
            let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(conteudo).unwrap();
            for r in v["rules"].as_sequence().unwrap() {
                let m = r["message"].as_str().unwrap_or("");
                assert!(!m.trim().is_empty(), "{conector}/{arquivo}: {:?}", r["id"]);
                assert!(
                    !m.contains('$'),
                    "{conector}/{arquivo}: {:?} interpola metavariável",
                    r["id"]
                );
            }
        }
    }
}
