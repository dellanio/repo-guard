//! Conector `patterns` (Tarefa 7 do Plano 2b-1): Safe Anything 1.2.1. Os testes do parser e do mapeamento
//! rodam sempre, com os JSON gravados na Tarefa 0; os que rodam a ferramenta de verdade exigem
//! `REPOGUARD_TEST_TOOLS=1` (e o Safe Anything instalado na pasta de `REPOGUARD_TOOLS_DIR`) e, sem isso,
//! retornam cedo.
//!
//! O código-fonte não traz nenhum valor que um scanner reconheça (o repo-guard se varre): trechos de código
//! de risco e o segredo falso são montados em tempo de execução.

mod comum;

use comum::RepoTeste;
use repoguard::catalogo::{self, NivelRegra};
use repoguard::conectores::padroes::prova::{self, Coberta, TipoTrecho, Trecho, apagar, rebaixar};
use repoguard::conectores::padroes::{
    AchadoSA, Padroes, RelatorioSA, ambiente_da_execucao, descartada, dono_cobre, dono_externo,
    executar_safe_anything, interpretar, montar, pulado_pelo_safe_anything, tem_byte_zero,
};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::{Idioma, t};
use repoguard::materializar::Origem;
use repoguard::modelo::{Confianca, Critica, Evidencia, Grupo, Local, Nivel, Perfil, Visibilidade};
use repoguard::validador::{
    self, Contexto, Estado, EstadoValidador, SaidaValidador, VALIDADORES_ESPERADOS, Validador,
    executar_todos,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const ACHADOS: &[u8] = include_bytes!("dados/ferramentas/safe-anything/json-achados.json");
const SEM_ACHADOS: &[u8] = include_bytes!("dados/ferramentas/safe-anything/json-sem-achados.json");
const UNREADABLE: &[u8] = include_bytes!("dados/ferramentas/safe-anything/json-unreadable.json");

/// O código de risco que o Safe Anything reconhece como `code.eval`, montado em tempo de execução.
fn codigo_eval() -> String {
    format!("x = ev{}(input())\n", "al")
}

fn com_ferramentas(teste: &str) -> bool {
    let sim = std::env::var("REPOGUARD_TEST_TOOLS").as_deref() == Ok("1");
    if !sim {
        eprintln!("{teste}: ignorado (defina REPOGUARD_TEST_TOOLS=1 para rodar o Safe Anything)");
    }
    sim
}

fn escrever(dir: &Path, rel: &str, conteudo: impl AsRef<[u8]>) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, conteudo).unwrap();
}

fn contexto(dir: &TempDir, rastreados: Vec<String>) -> Contexto {
    Contexto {
        escopo: Escopo::para_teste(dir.path().to_path_buf(), rastreados, vec![]),
        stacks: vec![],
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

fn origem(rel: &str) -> Origem {
    Origem {
        relativo_na_pasta: rel.to_string(),
        local: Local {
            grupo: Grupo::Rastreado,
            arquivo: Some(rel.to_string()),
            linha: None,
            commit: None,
        },
        parte: None,
    }
}

fn erro_de(codigo: Option<i32>, bytes: &[u8]) -> String {
    match interpretar(codigo, bytes) {
        Ok(r) => panic!("devia rejeitar: {r:?}"),
        Err(m) => m.chave().to_string(),
    }
}

// ---------------------------------------------------------------------------------------------------
// Declaração (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn identidade_e_catalogo() {
    let e = validador::esperado("patterns").unwrap();
    assert_eq!(e.estado, Estado::Ativo);
    assert_eq!(e.ferramentas, &["safe-anything"]);
    assert_eq!(Padroes.id(), "patterns");
    assert_eq!(Padroes.ferramenta(), "safe-anything");
    assert_eq!(Padroes.versao().as_deref(), Some("1.2.1"));
    let r = catalogo::buscar("patterns.code.eval").expect("família patterns.*");
    assert_eq!(r.id, "patterns.*");
    assert_eq!(r.dono, "patterns");
    assert_eq!(r.nivel, NivelRegra::DaOrigem);
    assert!(registrado(), "Padroes precisa estar em conectores::todos()");
}

fn registrado() -> bool {
    repoguard::conectores::todos()
        .iter()
        .any(|v| v.id() == "patterns")
}

// ---------------------------------------------------------------------------------------------------
// Parser (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn interpreta_saida_real() {
    let r = interpretar(Some(0), ACHADOS).unwrap();
    assert_eq!(r.arquivos_varridos, 6);
    assert!(r.nao_lidos.is_empty());
    assert!(!r.incompleto);
    assert_eq!(r.achados.len(), 7);
    let eval = r.achados.iter().find(|a| a.regra == "code.eval").unwrap();
    assert_eq!(
        eval,
        &AchadoSA {
            regra: "code.eval".into(),
            nivel: Nivel::Alto,
            caminho: "js/ev.js".into(),
            linha: Some(2),
            mensagem: "Code is evaluated from a string at run time; if any part comes from input, an attacker can run code."
                .into(),
        }
    );
    let niveis: Vec<(&str, Nivel)> = r
        .achados
        .iter()
        .map(|a| (a.regra.as_str(), a.nivel))
        .collect();
    assert!(niveis.contains(&("secret.aws-access-key", Nivel::Critico)));
    assert!(niveis.contains(&("config.gha-pull-request-target", Nivel::Medio)));
    assert!(niveis.contains(&("code.weak-hash", Nivel::Baixo)));

    let vazio = interpretar(Some(0), SEM_ACHADOS).unwrap();
    assert!(vazio.achados.is_empty());
    assert_eq!(vazio.arquivos_varridos, 1);
}

#[test]
fn severidade_desconhecida_e_nao_verificado() {
    for sev in ["info", "CRITICAL", "", "urgent"] {
        let texto = format!(
            r#"{{"findings":[{{"rule":"code.eval","severity":"{sev}","path":"a.js","line":1,"message":"m"}}],"files_scanned":1}}"#
        );
        assert_eq!(
            erro_de(Some(0), texto.as_bytes()),
            "patterns.unexpected_severity",
            "{sev:?}"
        );
    }
    // Severidade inesperada numa regra que seria descartada também derruba: a saída não é confiável.
    let texto = r#"{"findings":[{"rule":"secret.x","severity":"fatal","path":"a.js","line":1,"message":"m"}],"files_scanned":1}"#;
    assert_eq!(
        erro_de(Some(0), texto.as_bytes()),
        "patterns.unexpected_severity"
    );
}

#[test]
fn codigo_diferente_de_0_e_nao_verificado() {
    assert_eq!(erro_de(Some(1), SEM_ACHADOS), "patterns.exit_code_failure");
    assert_eq!(erro_de(Some(2), SEM_ACHADOS), "patterns.exit_code_failure");
    assert_eq!(erro_de(Some(-1), ACHADOS), "patterns.exit_code_failure");
    assert_eq!(erro_de(None, SEM_ACHADOS), "patterns.no_exit_code");
}

#[test]
fn stdout_vazio_e_nao_verificado() {
    assert_eq!(erro_de(Some(0), b""), "patterns.output_empty");
    assert_eq!(erro_de(Some(0), b" \r\n\t "), "patterns.output_empty");
}

#[test]
fn json_quebrado_e_nao_verificado() {
    for ruim in [
        &b"not json"[..],
        b"{",
        b"[]",
        b"null",
        // sem `findings` ou sem `files_scanned`
        br#"{"files_scanned":1}"#,
        br#"{"findings":[]}"#,
        // tipos errados
        br#"{"findings":{},"files_scanned":1}"#,
        br#"{"findings":[],"files_scanned":"1"}"#,
        br#"{"findings":[],"files_scanned":-1}"#,
        br#"{"findings":[{"rule":"a.b"}],"files_scanned":1}"#,
        // `unreadable` precisa ser lista de textos
        br#"{"findings":[],"files_scanned":1,"unreadable":"a.js"}"#,
        br#"{"findings":[],"files_scanned":1,"unreadable":[1]}"#,
        // regra vazia
        br#"{"findings":[{"rule":"","severity":"low","path":"a.js","line":1,"message":"m"}],"files_scanned":1}"#,
    ] {
        assert_eq!(
            erro_de(Some(0), ruim),
            "patterns.output_invalid",
            "{}",
            String::from_utf8_lossy(ruim)
        );
    }
}

#[test]
fn incompleto_pelo_json() {
    // `unreadable` sozinho: lista os arquivos, os achados continuam, e não é "incompleto" (só itens fora).
    let r = interpretar(Some(0), UNREADABLE).unwrap();
    assert_eq!(r.nao_lidos, vec!["src/locked.js".to_string()]);
    assert_eq!(r.achados.len(), 1);
    assert!(!r.incompleto);

    for campo in [
        r#""tracked_files_unlisted":["a.js"]"#,
        r#""lockfiles_too_large":["package-lock.json"]"#,
        r#""lockfiles_binary":["yarn.lock"]"#,
    ] {
        let texto = format!(r#"{{"findings":[],"files_scanned":3,{campo}}}"#);
        let r = interpretar(Some(0), texto.as_bytes()).unwrap();
        assert!(r.incompleto, "{campo}");
        assert!(r.nao_lidos.is_empty(), "{campo}");
    }
    // Vazios ou ausentes não contam.
    for campo in [
        r#""tracked_files_unlisted":[]"#,
        r#""lockfiles_too_large":null"#,
        r#""lockfiles_binary":[]"#,
    ] {
        let texto = format!(r#"{{"findings":[],"files_scanned":3,{campo}}}"#);
        assert!(!interpretar(Some(0), texto.as_bytes()).unwrap().incompleto);
    }
}

// ---------------------------------------------------------------------------------------------------
// Dono único (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn donos_externos() {
    for (regra, dono) in [
        ("secret.aws-key", "secrets"),
        ("secret.aws-access-key", "secrets"),
        ("code.weak-hash", "sast"),
        ("code.weak-cipher", "sast"),
        ("code.tls-verify-off", "secure-defaults"),
        ("config.weak-tls-version", "secure-defaults"),
        ("config.gha-pull-request-target", "actions"),
        ("config.gha-script-injection", "actions"),
        ("config.gha-unpinned-action", "actions"),
        ("config.gha-write-all", "actions"),
        ("mobile.android-debuggable", "android-manifest"),
        ("mobile.android-allow-backup", "android-manifest"),
        ("mobile.android-cleartext", "android-manifest"),
        ("mobile.android-exported-provider", "android-manifest"),
        ("mobile.webview-js-bridge", "android-webview"),
        ("mobile.webview-file-access", "android-webview"),
    ] {
        assert_eq!(dono_externo(regra), Some(dono), "{regra}");
    }
    for regra in [
        "code.eval",
        "mobile.world-readable",
        "mobile.insecure-storage",
        "mobile.ios-ats-disabled",
        "config.gha-outra-coisa",
        "secretx.y",
        "code.weak-hash2",
        "",
    ] {
        assert_eq!(dono_externo(regra), None, "{regra:?}");
    }
}

/// Os donos da tabela do desenho. Todo dono tem de existir no catálogo de conectores; e só se descarta
/// regra cujo dono está ATIVO (senão o achado some enquanto ninguém o cobre).
///
/// `AINDA_PLANEJADOS` é uma catraca: enquanto um dono é `planned`, as regras dele saem como `patterns.*`.
/// O `actions` ficou ativo na Tarefa 8 e saiu da lista: todo dono tem de estar ativo, e as regras
/// `config.gha-*` são descartadas.
#[test]
fn todo_dono_externo_esta_ativo() {
    const DONOS: [&str; 6] = [
        "secrets",
        "sast",
        "secure-defaults",
        "actions",
        "android-manifest",
        "android-webview",
    ];
    const AINDA_PLANEJADOS: [&str; 0] = [];
    for dono in DONOS {
        let e = VALIDADORES_ESPERADOS
            .iter()
            .find(|e| e.id == dono)
            .unwrap_or_else(|| panic!("o dono {dono} não existe nos conectores"));
        if AINDA_PLANEJADOS.contains(&dono) {
            assert_eq!(
                e.estado,
                Estado::Planejado,
                "{dono} ficou ativo: tire-o de AINDA_PLANEJADOS e confira que `config.gha-*` é descartada"
            );
        } else {
            assert_eq!(e.estado, Estado::Ativo, "{dono} precisa estar ativo");
        }
    }
    // A tabela só usa donos conhecidos.
    for regra in [
        "secret.x",
        "code.weak-hash",
        "code.weak-cipher",
        "code.tls-verify-off",
        "config.weak-tls-version",
        "config.gha-pull-request-target",
        "config.gha-script-injection",
        "config.gha-unpinned-action",
        "config.gha-write-all",
        "mobile.android-debuggable",
        "mobile.webview-file-access",
    ] {
        let dono = dono_externo(regra).unwrap();
        assert!(DONOS.contains(&dono), "{regra}: {dono}");
        // `descartada` segue o estado do dono, hoje e depois.
        let ativo = VALIDADORES_ESPERADOS
            .iter()
            .any(|e| e.id == dono && e.estado == Estado::Ativo);
        assert_eq!(descartada(regra, coberto(regra)), ativo, "{regra}");
    }
}

/// Um arquivo que o dono da regra examina.
fn coberto(regra: &str) -> &'static str {
    match regra {
        r if r.starts_with("secret.") => "qualquer/arquivo.txt",
        "code.weak-hash" | "code.weak-cipher" => "py/hash.py",
        "code.tls-verify-off" => "go/tls.go",
        "config.weak-tls-version" => "deploy/nginx.conf",
        r if r.starts_with("mobile.android-") => "app/src/main/AndroidManifest.xml",
        r if r.starts_with("mobile.webview-") => "app/src/main/java/x/Tela.kt",
        _ => ".github/workflows/ci.yml",
    }
}

#[test]
fn descarta_so_com_dono_ativo() {
    for regra in [
        "secret.aws-access-key",
        "code.weak-hash",
        "code.weak-cipher",
        "code.tls-verify-off",
        "config.weak-tls-version",
        "config.gha-pull-request-target",
        "config.gha-script-injection",
        "config.gha-unpinned-action",
        "config.gha-write-all",
        "mobile.android-cleartext",
        "mobile.webview-js-bridge",
    ] {
        assert!(
            descartada(regra, coberto(regra)),
            "{regra}: dono ativo, descarta"
        );
    }
    for regra in [
        "code.eval",
        "mobile.world-readable",
        "config.gha-outra-coisa",
    ] {
        assert!(!descartada(regra, "src/a.py"), "{regra}: sem dono, mantém");
    }
}

/// Ruling 21: só se descarta onde o dono cobre o arquivo; fora disso o achado sai como `patterns.*`.
#[test]
fn descarta_so_onde_o_dono_cobre() {
    // (regra, arquivo, descarta?)
    for (regra, caminho, descarta) in [
        // `secrets` cobre todo arquivo.
        ("secret.aws-access-key", "js/secret.txt", true),
        ("secret.hardcoded-password", "config/app.ini", true),
        // `sast`: os globs de `run.files`.
        ("code.weak-hash", "py/hash.py", true),
        ("code.weak-hash", "hash.py", true),
        ("code.weak-cipher", "src/Crypto.cs", true),
        ("code.weak-hash", "lib/a.php", true),
        ("code.weak-hash", "lib/a.rb", true),
        ("code.weak-hash", "src/hash.rs", false),
        ("code.weak-hash", "scripts/hash.sh", false),
        ("code.weak-cipher", "src/cifra.c", false),
        // `secure-defaults`, parte de código: Go, Python, JS/TS, Java/Kotlin e C#.
        ("code.tls-verify-off", "go/tls.go", true),
        ("code.tls-verify-off", "app/client.py", true),
        ("code.tls-verify-off", "web/a.ts", true),
        ("code.tls-verify-off", "lib/curl.php", false),
        ("code.tls-verify-off", "src/client.rs", false),
        ("code.tls-verify-off", "a.rb", false),
        // `secure-defaults`, leitores de configuração.
        ("config.weak-tls-version", "nginx.conf", true),
        (
            "config.weak-tls-version",
            "etc/nginx/conf.d/site.conf",
            true,
        ),
        ("config.weak-tls-version", "haproxy.cfg", true),
        ("config.weak-tls-version", "site.conf", false),
        ("config.weak-tls-version", "default.conf", false),
        ("config.weak-tls-version", "deploy/site.conf", false),
        ("config.weak-tls-version", "app/settings.py", false),
        // `actions`: workflows e actions.
        (
            "config.gha-script-injection",
            ".github/workflows/ci.yml",
            true,
        ),
        ("config.gha-write-all", "a/action.yml", true),
        ("config.gha-pull-request-target", "docs/exemplo.yml", false),
        (
            "config.gha-unpinned-action",
            ".github/workflows/sub/x.yml",
            false,
        ),
        // `android-manifest`: manifestos e `res/xml/`, fora das pastas geradas.
        (
            "mobile.android-debuggable",
            "app/src/main/AndroidManifest.xml",
            true,
        ),
        (
            "mobile.android-debuggable",
            "app/src/debug/AndroidManifest.xml",
            true,
        ),
        (
            "mobile.android-cleartext",
            "app/src/main/res/xml/network_security_config.xml",
            true,
        ),
        (
            "mobile.android-allow-backup",
            "app/build/intermediates/AndroidManifest.xml",
            false,
        ),
        ("mobile.android-cleartext", "config/rede.xml", false),
        // `android-webview`: Kotlin e Java.
        ("mobile.webview-js-bridge", "app/src/main/java/x/A.kt", true),
        (
            "mobile.webview-file-access",
            "app/src/main/java/x/A.java",
            true,
        ),
        ("mobile.webview-file-access", "web/a.js", false),
        // Sem dono.
        ("code.eval", "js/ev.js", false),
        ("mobile.world-readable", "app/src/main/java/x/A.kt", false),
    ] {
        assert_eq!(descartada(regra, caminho), descarta, "{regra} em {caminho}");
        assert_eq!(dono_cobre(regra, caminho), descarta, "{regra} em {caminho}");
    }
}

/// Sem a stack do dono detectada, o dono não roda: o achado continua saindo como `patterns.*` (nunca some
/// calado). Dono universal (`secrets`) descarta sempre.
#[test]
fn descarta_so_com_a_stack_do_dono() {
    use repoguard::conectores::padroes::descartada_com_stacks;
    use repoguard::stack::Stack;
    let m = "app/src/main/AndroidManifest.xml";
    assert!(descartada_com_stacks(
        "mobile.android-debuggable",
        m,
        &[Stack::Android]
    ));
    assert!(!descartada_com_stacks("mobile.android-debuggable", m, &[]));
    let k = "app/src/main/java/x/A.kt";
    assert!(!descartada_com_stacks(
        "mobile.webview-js-bridge",
        k,
        &[Stack::Kotlin]
    ));
    let w = ".github/workflows/ci.yml";
    assert!(descartada_com_stacks(
        "config.gha-write-all",
        w,
        &[Stack::GithubActions]
    ));
    assert!(!descartada_com_stacks(
        "config.gha-write-all",
        "a/action.yml",
        &[]
    ));
    assert!(descartada_com_stacks("secret.aws-access-key", "x.txt", &[]));
}

/// Os casos reais do revisor, de ponta a ponta por `montar`: PHP `CURLOPT_SSL_VERIFYPEER`, Rust
/// `danger_accept_invalid_certs` e `site.conf` continuam saindo; o hash fraco em `.py` e a injeção no
/// workflow continuam com o dono.
#[test]
fn achado_fora_da_cobertura_do_dono_sai_como_patterns() {
    let achado = |regra: &str, caminho: &str| AchadoSA {
        regra: regra.into(),
        nivel: Nivel::Alto,
        caminho: caminho.into(),
        linha: Some(1),
        mensagem: "m".into(),
    };
    let r = RelatorioSA {
        achados: vec![
            achado("code.tls-verify-off", "php/curl.php"),
            achado("code.tls-verify-off", "rs/client.rs"),
            achado("config.weak-tls-version", "site.conf"),
            achado("code.weak-hash", "py/hash.py"),
            achado("config.gha-script-injection", ".github/workflows/inj.yml"),
        ],
        arquivos_varridos: 5,
        nao_lidos: vec![],
        incompleto: false,
    };
    let d = tempfile::tempdir().unwrap();
    let origens: Vec<Origem> = r.achados.iter().map(|a| origem(&a.caminho)).collect();
    for o in &origens {
        escrever(d.path(), &o.relativo_na_pasta, "x\n");
    }
    let s = montar(r, &origens, d.path(), SaidaValidador::default()).unwrap();
    let mut saem: Vec<(&str, &str)> = s
        .criticas
        .iter()
        .map(|c| (c.regra.as_str(), c.local.arquivo.as_deref().unwrap()))
        .collect();
    saem.sort();
    assert_eq!(
        saem,
        vec![
            ("patterns.code.tls-verify-off", "php/curl.php"),
            ("patterns.code.tls-verify-off", "rs/client.rs"),
            ("patterns.config.weak-tls-version", "site.conf"),
        ]
    );
}

// ---------------------------------------------------------------------------------------------------
// O que o Safe Anything pula (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn regras_de_pular() {
    for rel in [
        "node_modules/x.js",
        "a/b/node_modules/x.js",
        ".git/hooks/x",
        "target/x.rs",
        "vendor/x.go",
        "dist/x.js",
        "build/x.js",
        ".next/x.js",
        ".venv/x.py",
        "venv/x.py",
        "__pycache__/x.py",
        "Pods/x.m",
        ".gradle/x",
        ".claude/worktrees/w/x.js",
        "a.min.js",
        "src/A.MIN.JS",
        "x.map",
        "x.jsonl",
        "x.LOG",
        "img/a.png",
        "img/A.PNG",
        "fonts/a.woff2",
        "a.jar",
        "a.pyc",
        "a.wasm",
        "a.exe",
        "a.7z",
    ] {
        assert!(pulado_pelo_safe_anything(rel, 10), "{rel}");
    }
    for rel in [
        "a.js",
        "src/build.js",
        "Build/x.js", // as pastas são comparadas com maiúsculas e minúsculas
        "worktrees/x.js",
        ".claude/x.js",
        ".claude/other/worktrees/x.js",
        "min.js",
        "a.min.jsx",
        "x.svg",
        "x.txt",
        "Makefile",
        ".env",
        "a.js.bak",
    ] {
        assert!(!pulado_pelo_safe_anything(rel, 10), "{rel}");
    }
    // O limite de tamanho: 2.097.152 entra, um byte a mais é pulado.
    assert!(!pulado_pelo_safe_anything("a.js", 2_097_152));
    assert!(pulado_pelo_safe_anything("a.js", 2_097_153));
    assert!(!pulado_pelo_safe_anything("a.js", 0));
}

#[test]
fn byte_zero_nos_primeiros_8_kib() {
    assert!(tem_byte_zero(b"abc\0def"));
    assert!(!tem_byte_zero(b"abcdef"));
    assert!(!tem_byte_zero(b""));
    // Só os 8.192 bytes iniciais contam.
    let mut longo = vec![b'a'; 8192];
    longo.push(0);
    assert!(!tem_byte_zero(&longo));
    longo[8191] = 0;
    assert!(tem_byte_zero(&longo));
    // UTF-16 com marca de ordem de bytes é decodificado, não é binário.
    assert!(!tem_byte_zero(&[0xFF, 0xFE, b'a', 0, b'b', 0]));
    assert!(!tem_byte_zero(&[0xFE, 0xFF, 0, b'a', 0, b'b']));
    assert!(tem_byte_zero(&[b'a', 0xFF, 0xFE, 0]));
}

// ---------------------------------------------------------------------------------------------------
// Mapeamento e cobertura (sempre)
// ---------------------------------------------------------------------------------------------------

fn relatorio(achados: Vec<AchadoSA>, varridos: u64) -> RelatorioSA {
    RelatorioSA {
        achados,
        arquivos_varridos: varridos,
        nao_lidos: vec![],
        incompleto: false,
    }
}

fn achado(regra: &str, caminho: &str, linha: u32) -> AchadoSA {
    AchadoSA {
        regra: regra.to_string(),
        nivel: Nivel::Alto,
        caminho: caminho.to_string(),
        linha: Some(linha),
        mensagem: "A message from the tool.".to_string(),
    }
}

#[test]
fn mapeia_para_patterns_com_regra_nivel_e_evidencia() {
    let d = tempfile::tempdir().unwrap();
    escrever(d.path(), "js/ev.js", "x\n");
    let origens = vec![origem("js/ev.js")];
    let mut a = achado("code.eval", "js/ev.js", 2);
    a.nivel = Nivel::Medio;
    let s = montar(
        relatorio(vec![a], 1),
        &origens,
        d.path(),
        SaidaValidador::default(),
    )
    .unwrap();
    assert_eq!(s.criticas.len(), 1);
    let c = &s.criticas[0];
    assert_eq!(c.regra, "patterns.code.eval");
    assert_eq!(c.nivel_origem, Some(Nivel::Medio));
    assert_eq!(c.ferramenta, "safe-anything");
    assert_eq!(c.local.arquivo.as_deref(), Some("js/ev.js"));
    assert_eq!(c.local.linha, Some(2));
    assert_eq!(c.local.grupo, Grupo::Rastreado);
    // A evidência é a mensagem da ferramenta; o trecho do código nunca entra.
    assert_eq!(c.evidencia.em(Idioma::En), "A message from the tool.");
    assert_eq!(s.cobertura.itens_varridos, 1);
    assert!(s.nao_verificados.is_empty());
}

#[test]
fn evidencia_nao_leva_o_trecho_do_arquivo() {
    // Todo o relatório real passa por `montar`; nada do `snippet` pode aparecer na saída.
    let r = interpretar(Some(0), ACHADOS).unwrap();
    let d = tempfile::tempdir().unwrap();
    let origens: Vec<Origem> = r.achados.iter().map(|a| origem(&a.caminho)).collect();
    for o in &origens {
        escrever(d.path(), &o.relativo_na_pasta, "x\n");
    }
    let s = montar(r, &origens, d.path(), SaidaValidador::default()).unwrap();
    let tudo = format!("{s:?}");
    for trecho in ["AKIA", "pull_request_target:", "github.event.issue.title"] {
        assert!(!tudo.contains(trecho), "{trecho}: {tudo}");
    }
}

#[test]
fn regras_com_dono_ativo_somem_e_as_demais_saem() {
    let r = interpretar(Some(0), ACHADOS).unwrap();
    let d = tempfile::tempdir().unwrap();
    let origens: Vec<Origem> = r.achados.iter().map(|a| origem(&a.caminho)).collect();
    for o in &origens {
        escrever(d.path(), &o.relativo_na_pasta, "x\n");
    }
    let s = montar(r, &origens, d.path(), SaidaValidador::default()).unwrap();
    let regras: Vec<&str> = s.criticas.iter().map(|c| c.regra.as_str()).collect();
    // Dono ativo: secrets, sast e secure-defaults.
    assert!(
        !regras.contains(&"patterns.secret.aws-access-key"),
        "{regras:?}"
    );
    assert!(!regras.contains(&"patterns.code.weak-hash"), "{regras:?}");
    assert!(
        !regras.contains(&"patterns.code.tls-verify-off"),
        "{regras:?}"
    );
    assert!(regras.contains(&"patterns.code.eval"), "{regras:?}");
    // O `actions` é ativo (Tarefa 8): `config.gha-*` é dele e não sai como `patterns.config.gha-*`.
    for regra in [
        "patterns.config.gha-pull-request-target",
        "patterns.config.gha-script-injection",
    ] {
        assert!(!regras.contains(&regra), "{regra}: {regras:?}");
    }
    assert!(
        !regras.iter().any(|r| r.starts_with("patterns.config.gha-")),
        "{regras:?}"
    );
}

#[test]
fn nao_lidos_e_pulados_viram_item_fora() {
    let d = tempfile::tempdir().unwrap();
    escrever(d.path(), "src/a.js", "x\n");
    escrever(d.path(), "src/locked.js", "x\n");
    escrever(d.path(), "node_modules/x.js", "x\n");
    escrever(d.path(), "a.min.js", "x\n");
    escrever(d.path(), "img/b.png", "x\n");
    escrever(d.path(), "bin.js", b"abc\0def");
    escrever(d.path(), "grande.js", vec![b'a'; 2_097_153]);
    escrever(d.path(), "no_limite.js", vec![b'a'; 2_097_152]);
    let origens: Vec<Origem> = [
        "src/a.js",
        "src/locked.js",
        "node_modules/x.js",
        "a.min.js",
        "img/b.png",
        "bin.js",
        "grande.js",
        "no_limite.js",
    ]
    .iter()
    .map(|r| origem(r))
    .collect();
    let mut rel = relatorio(vec![], 2);
    rel.nao_lidos = vec!["src/locked.js".to_string()];
    let s = montar(rel, &origens, d.path(), SaidaValidador::default()).unwrap();
    assert_eq!(s.cobertura.itens_varridos, 2);
    let com = |codigo: &str| -> Vec<String> {
        s.cobertura
            .fora
            .iter()
            .filter(|i| i.motivo.chave() == codigo)
            .map(|i| i.o_que.em(Idioma::En))
            .collect()
    };
    assert_eq!(
        com("coverage.tool_could_not_analyze"),
        vec!["src/locked.js"]
    );
    // Individuais (podem esconder código): `*.min.js`, acima do limite e byte zero em extensão de texto.
    let mut pulados = com("coverage.tool_skipped");
    pulados.sort();
    assert_eq!(
        pulados,
        vec![
            "a.min.js",
            "bin.js",
            "grande.js",
            "img/*.png (1 file)",
            "node_modules/** (1 file)"
        ]
    );
    // `unreadable` por si só não é incompleto: sem `nao_verificados`.
    assert!(s.nao_verificados.is_empty());
}

#[test]
fn incompleto_vira_nao_verificado_parcial_e_os_achados_ficam() {
    let d = tempfile::tempdir().unwrap();
    escrever(d.path(), "a.js", "x\n");
    let origens = vec![origem("a.js")];
    let mut rel = relatorio(vec![achado("code.eval", "a.js", 1)], 1);
    rel.incompleto = true;
    let s = montar(rel, &origens, d.path(), SaidaValidador::default()).unwrap();
    assert_eq!(s.criticas.len(), 1);
    assert_eq!(s.nao_verificados.len(), 1);
    let nv = &s.nao_verificados[0];
    assert_eq!(nv.validador, "patterns");
    assert_eq!(nv.motivo.chave(), "patterns.scan_incomplete");
    assert!(!t(Idioma::PtBr, &nv.motivo).is_empty());
    assert!(!t(Idioma::PtBr, &nv.como_resolver).contains("{"));
}

#[test]
fn caminho_fora_da_copia_e_nao_verificado() {
    let d = tempfile::tempdir().unwrap();
    escrever(d.path(), "a.js", "x\n");
    let origens = vec![origem("a.js")];
    for caminho in ["../x.js", "outro.js", "/etc/passwd"] {
        let rel = relatorio(vec![achado("code.eval", caminho, 1)], 1);
        let e = montar(rel, &origens, d.path(), SaidaValidador::default()).unwrap_err();
        assert_eq!(e.chave(), "engine.path_outside_copy", "{caminho}");
    }
}

#[test]
fn zero_arquivos_e_nao_verificado() {
    struct Falso;
    impl Validador for Falso {
        fn id(&self) -> &'static str {
            "patterns"
        }
        fn aplica(&self, _: &Contexto) -> bool {
            true
        }
        fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, repoguard::i18n::Msg> {
            let rel = interpretar(Some(0), br#"{"findings":[],"files_scanned":0}"#)?;
            montar(rel, &[], &ctx.escopo.raiz, SaidaValidador::default())
        }
    }
    let d = tempfile::tempdir().unwrap();
    let ctx = Arc::new(contexto(&d, vec![]));
    let r = executar_todos(vec![Box::new(Falso)], ctx, Duration::from_secs(30));
    let p = r.iter().find(|x| x.id == "patterns").unwrap();
    match &p.estado {
        EstadoValidador::NaoVerificado(nv) => {
            assert_eq!(nv.motivo.chave(), "validator.nothing_scanned")
        }
        outro => panic!("{outro:?}"),
    }
}

// ---------------------------------------------------------------------------------------------------
// Ambiente (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn ambiente_isola_o_git_e_a_pasta_pessoal() {
    let aux = tempfile::tempdir().unwrap();
    let pais = tempfile::tempdir().unwrap();
    let copia = pais.path().join(".repoguard-arv-abc123");
    std::fs::create_dir(&copia).unwrap();
    let amb = ambiente_da_execucao(aux.path(), &copia).unwrap();
    let valor = |k: &str| {
        amb.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("{k} ausente"))
    };
    assert_eq!(valor("GIT_CONFIG_NOSYSTEM"), "1");
    let teto = std::path::PathBuf::from(valor("GIT_CEILING_DIRECTORIES"));
    assert_eq!(teto, std::path::absolute(pais.path()).unwrap());
    for k in [
        "HOME",
        "USERPROFILE",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        assert!(
            std::path::PathBuf::from(valor(k))
                .starts_with(std::path::absolute(aux.path()).unwrap()),
            "{k}"
        );
    }
}

#[test]
fn ferramenta_ausente_e_nao_verificado_com_a_correcao() {
    let d = tempfile::tempdir().unwrap();
    escrever(d.path(), "a.js", "x\n");
    let e = repoguard::conectores::padroes::varrer_ate(
        &Escopo::para_teste(d.path().to_path_buf(), vec!["a.js".into()], vec![]),
        None,
        Instant::now() + Duration::from_secs(60),
        &[],
        &[],
    )
    .unwrap_err();
    assert_eq!(e.chave(), "validator.tool_missing");
    assert!(t(Idioma::En, &e).contains("repoguard doctor --install"));
}

// ---------------------------------------------------------------------------------------------------
// Com a ferramenta de verdade (REPOGUARD_TEST_TOOLS=1)
// ---------------------------------------------------------------------------------------------------

/// O `.safe-anything-ignore` com `*` e o `.gitignore` que lista o `app.js` rastreado não escondem o
/// achado: os dois arquivos ficam fora da cópia e aparecem em `coverage.excluded`.
#[test]
fn ignore_versionado_nao_esconde() {
    if !com_ferramentas("ignore_versionado_nao_esconde") {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    escrever(d.path(), "app.js", codigo_eval());
    escrever(d.path(), ".safe-anything-ignore", "*\n");
    escrever(d.path(), ".gitignore", "app.js\n");
    escrever(d.path(), "a.min.js", codigo_eval());
    escrever(d.path(), "node_modules/x.js", codigo_eval());
    escrever(d.path(), "dir/segredo.txt", segredo_falso());
    let rastreados: Vec<String> = [
        "app.js",
        ".safe-anything-ignore",
        ".gitignore",
        "a.min.js",
        "node_modules/x.js",
        "dir/segredo.txt",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let ctx = contexto(&d, rastreados);
    let s = Padroes
        .executar(&ctx)
        .expect("o Safe Anything precisa rodar");
    let regras: Vec<(&str, Option<&str>)> = s
        .criticas
        .iter()
        .map(|c| (c.regra.as_str(), c.local.arquivo.as_deref()))
        .collect();
    assert_eq!(
        regras,
        vec![("patterns.code.eval", Some("app.js"))],
        "o segredo é do `secrets`: nenhuma `patterns.secret.*`"
    );
    assert_eq!(s.criticas[0].nivel_origem, Some(Nivel::Alto));
    assert_eq!(s.criticas[0].local.linha, Some(1));
    let codigos = |c: &str| -> Vec<String> {
        s.cobertura
            .fora
            .iter()
            .filter(|i| i.motivo.chave() == c)
            .map(|i| i.o_que.em(Idioma::En))
            .collect()
    };
    let mut retidos = codigos("coverage.tool_config_withheld");
    retidos.sort();
    assert_eq!(retidos, vec![".gitignore", ".safe-anything-ignore"]);
    let mut pulados = codigos("coverage.tool_skipped");
    pulados.sort();
    assert_eq!(pulados, vec!["a.min.js", "node_modules/** (1 file)"]);
    // app.js e dir/segredo.txt foram varridos.
    assert_eq!(s.cobertura.itens_varridos, 2);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

/// Chave de acesso falsa no formato da AWS, montada em tempo de execução.
fn segredo_falso() -> String {
    format!("AWS_KEY = \"{}{}\"\n", "AKIA", "FAKEFAKEFAKEFAKE")
}

/// A cópia dentro de um repositório Git não deixa o `git` do Safe Anything enxergar o repositório de fora:
/// com o teto (`GIT_CEILING_DIRECTORIES`) o resultado é o mesmo de uma pasta sem Git ao redor, e o
/// arquivo que o repositório de fora rastreia e ignora não entra. O controle negativo confere que, sem o
/// teto, o repositório de fora aparece (o teste morde).
#[test]
fn repositorio_git_externo_nao_vaza() {
    if !com_ferramentas("repositorio_git_externo_nao_vaza") {
        return;
    }
    let bin = repoguard::ferramentas::buscar("safe-anything")
        .and_then(repoguard::ferramentas::localizar)
        .expect("safe-anything instalado (REPOGUARD_TOOLS_DIR)");
    let fora = RepoTeste::novo();
    // A cópia: um arquivo comum, um `.gitignore` que o Safe Anything leria e um arquivo que o
    // repositório de fora rastreia à força (`git add -f`) embora a cópia o ignore.
    fora.escrever("copia/ok.js", codigo_eval());
    fora.escrever("copia/.gitignore", "ignorado.js\n");
    fora.escrever("copia/ignorado.js", codigo_eval());
    fora.escrever("fora.js", codigo_eval());
    fora.git(&["add", "-f", "-A"]);
    fora.commit("base");
    let copia = fora.caminho().join("copia");

    let aux = tempfile::tempdir().unwrap();
    let r = executar_safe_anything(&bin, &copia, aux.path(), Duration::from_secs(60)).unwrap();
    assert!(!r.incompleto, "tracked_files_unlisted não pode aparecer");
    let caminhos: Vec<&str> = r.achados.iter().map(|a| a.caminho.as_str()).collect();
    assert_eq!(caminhos, vec!["ok.js"], "só a cópia: {caminhos:?}");
    assert_eq!(r.arquivos_varridos, 2, "ok.js e .gitignore");

    // Controle negativo: o mesmo comando sem `GIT_CEILING_DIRECTORIES` acha o repositório de fora e varre
    // o arquivo que ele rastreia e a cópia ignora.
    let args: Vec<std::ffi::OsString> = [
        "--offline",
        "--include-tests",
        "--fail-on",
        "never",
        "--json",
    ]
    .iter()
    .map(Into::into)
    .chain([copia.clone().into_os_string()])
    .collect();
    let amb = repoguard::ferramentas::executar::pasta_pessoal_isolada(aux.path()).unwrap();
    let cwd = aux.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    let s = repoguard::ferramentas::executar::rodar_em(
        &bin,
        &args,
        &cwd,
        Duration::from_secs(60),
        &amb,
    )
    .unwrap();
    let sem_teto = interpretar(s.codigo, &s.stdout).unwrap();
    assert!(
        sem_teto.arquivos_varridos > r.arquivos_varridos,
        "sem o teto o git de fora devia aparecer ({} vs {})",
        sem_teto.arquivos_varridos,
        r.arquivos_varridos
    );
}

#[test]
fn pulados_sem_codigo_saem_agrupados_com_contagem() {
    let d = tempfile::tempdir().unwrap();
    let mut origens = Vec::new();
    for i in 0..1000 {
        let rel = format!("img/f{i}.png");
        escrever(d.path(), &rel, "x");
        origens.push(origem(&rel));
    }
    for i in 0..3 {
        let rel = format!("docs/g{i}.png");
        escrever(d.path(), &rel, "x");
        origens.push(origem(&rel));
    }
    escrever(d.path(), "ok.js", "x\n");
    origens.push(origem("ok.js"));
    escrever(d.path(), "a.min.js", "x\n");
    origens.push(origem("a.min.js"));
    escrever(d.path(), "grande.js", vec![b'a'; 2_097_153]);
    origens.push(origem("grande.js"));
    let s = montar(
        relatorio(vec![], 1),
        &origens,
        d.path(),
        SaidaValidador::default(),
    )
    .unwrap();
    let pulados: Vec<String> = s
        .cobertura
        .fora
        .iter()
        .filter(|i| i.motivo.chave() == "coverage.tool_skipped")
        .map(|i| i.o_que.em(Idioma::En))
        .collect();
    // Exatamente 2 grupos (img e docs) e os 2 individuais.
    assert_eq!(pulados.len(), 4, "{pulados:?}");
    assert!(
        pulados.contains(&"img/*.png (1000 files)".to_string()),
        "{pulados:?}"
    );
    assert!(
        pulados.contains(&"docs/*.png (3 files)".to_string()),
        "{pulados:?}"
    );
    assert!(pulados.contains(&"a.min.js".to_string()));
    assert!(pulados.contains(&"grande.js".to_string()));
    // Plural e idiomas.
    let g = s
        .cobertura
        .fora
        .iter()
        .find(|i| i.o_que.em(Idioma::En).starts_with("img/"))
        .unwrap();
    assert!(g.o_que.em(Idioma::PtBr).contains("1000 arquivos"));
}

#[test]
fn lockfile_ate_64_mib_nao_e_pulado() {
    let mib = 1024 * 1024;
    assert!(!pulado_pelo_safe_anything("package-lock.json", 3 * mib));
    assert!(!pulado_pelo_safe_anything("sub/Cargo.lock", 64 * mib));
    assert!(pulado_pelo_safe_anything("package-lock.json", 64 * mib + 1));
    // Arquivo que não é lockfile segue o limite de 2 MiB.
    assert!(pulado_pelo_safe_anything("package.json", 3 * mib));
    let d = tempfile::tempdir().unwrap();
    escrever(d.path(), "yarn.lock", vec![b'a'; 3 * mib as usize]);
    let s = montar(
        relatorio(vec![], 1),
        &[origem("yarn.lock")],
        d.path(),
        SaidaValidador::default(),
    )
    .unwrap();
    assert!(s.cobertura.fora.is_empty(), "{:?}", s.cobertura.fora);
}

/// Ruling 21 com o Safe Anything de verdade: TLS sem verificação em PHP e em Rust e protocolo antigo num
/// `site.conf` não têm dono que cubra o arquivo e saem como `patterns.*`; o hash fraco em `.py` continua
/// com o `sast`. Os trechos de risco são montados em tempo de execução (o repo-guard se varre).
#[test]
fn fora_da_cobertura_do_dono_com_a_ferramenta() {
    if !com_ferramentas("fora_da_cobertura_do_dono_com_a_ferramenta") {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let arquivos = [
        (
            "php/curl.php",
            format!(
                "<?php\ncurl_setopt($ch, CURLOPT_SSL_{}, false);\n",
                "VERIFYPEER"
            ),
        ),
        (
            "rs/client.rs",
            format!(
                "fn c() {{ let c = reqwest::Client::builder().danger_accept_invalid_{}(true); }}\n",
                "certs"
            ),
        ),
        (
            "site.conf",
            format!("server {{\n  ssl_protocols {} TLSv1.1;\n}}\n", "TLSv1"),
        ),
        (
            "py/hash.py",
            format!("import hashlib\nh = hashlib.{}(b'x').hexdigest()\n", "md5"),
        ),
    ];
    for (rel, c) in &arquivos {
        escrever(d.path(), rel, c);
    }
    let ctx = contexto(&d, arquivos.iter().map(|(r, _)| r.to_string()).collect());
    let s = Padroes
        .executar(&ctx)
        .expect("o Safe Anything precisa rodar");
    let mut saem: Vec<(&str, &str)> = s
        .criticas
        .iter()
        .map(|c| (c.regra.as_str(), c.local.arquivo.as_deref().unwrap_or("")))
        .collect();
    saem.sort();
    saem.dedup();
    assert!(
        saem.contains(&("patterns.code.tls-verify-off", "php/curl.php")),
        "{saem:?}"
    );
    assert!(
        saem.contains(&("patterns.code.tls-verify-off", "rs/client.rs")),
        "{saem:?}"
    );
    assert!(
        saem.contains(&("patterns.config.weak-tls-version", "site.conf")),
        "{saem:?}"
    );
    assert!(
        !saem.iter().any(|(_, a)| *a == "py/hash.py"),
        "o hash fraco em .py é do sast: {saem:?}"
    );
}

/// Dono desligado na configuração (`disabled`) não roda: o achado continua saindo como `patterns.*`.
#[test]
fn descarta_so_com_o_dono_ligado() {
    use repoguard::conectores::padroes::descartada_no_contexto;
    use repoguard::stack::Stack;
    let m = "app/src/main/AndroidManifest.xml";
    let st = [Stack::Android];
    assert!(descartada_no_contexto(
        "mobile.android-debuggable",
        m,
        &st,
        &[]
    ));
    assert!(!descartada_no_contexto(
        "mobile.android-debuggable",
        m,
        &st,
        &["android-manifest".to_string()]
    ));
    assert!(descartada_no_contexto(
        "mobile.android-debuggable",
        m,
        &st,
        &["android-build".to_string()]
    ));
}

// ---------------------------------------------------------------------------------------------------
// Prova de constante: apagamento e casamento (sempre)
// ---------------------------------------------------------------------------------------------------

/// O trecho de `de` até o fim de `ate` (a primeira ocorrência de cada um) em `texto`.
fn trecho(texto: &str, de: &str, ate: &str, tipo: TipoTrecho) -> Trecho {
    let inicio = texto.find(de).unwrap();
    let fim = inicio + texto[inicio..].find(ate).unwrap() + ate.len();
    Trecho { inicio, fim, tipo }
}

fn apagado(texto: &str, trechos: &[Trecho]) -> (String, Vec<(u32, u32)>) {
    let (novo, cobertas) = apagar(texto.as_bytes(), trechos).expect("trechos válidos");
    (
        String::from_utf8(novo).unwrap(),
        cobertas.iter().map(|c| (c.de, c.ate)).collect(),
    )
}

#[test]
fn apaga_template_por_bytes_com_bom_acentos_emoji_e_crlf() {
    let texto = "\u{feff}// ção 🎉\r\nq(`SELECT é🎉\r\n${'ã'}`, á);\r\n";
    let t = trecho(texto, "`", "'ã'}`", TipoTrecho::Sql);
    let (novo, linhas) = apagado(texto, &[t]);
    assert_eq!(novo, "\u{feff}// ção 🎉\r\nq(``\n, á);\r\n");
    assert_eq!(linhas, vec![(2, 3)]);
}

#[test]
fn apaga_varios_trechos_e_o_do_fim_do_arquivo() {
    let texto = "q(`a ${'x'}`);\nq(`b ${'y'}`)";
    let primeiro = trecho(texto, "`a", "}`", TipoTrecho::Sql);
    let inicio = texto.find("`b").unwrap();
    let fim_do_arquivo = Trecho {
        inicio,
        fim: texto.len() - 1,
        tipo: TipoTrecho::Sql,
    };
    let (novo, linhas) = apagado(texto, &[fim_do_arquivo, primeiro, primeiro]);
    assert_eq!(novo, "q(``);\nq(``)");
    assert_eq!(linhas, vec![(1, 1), (2, 2)]);

    let texto = "el.innerHTML = `\n<ul>+</ul>`";
    let html = trecho(texto, "el", "</ul>`", TipoTrecho::Html);
    assert_eq!(html.fim, texto.len());
    assert_eq!(apagado(texto, &[html]), ("0\n".to_string(), vec![(1, 2)]));
}

#[test]
fn trecho_que_nao_bate_com_o_arquivo_descarta_o_arquivo() {
    let texto = "q(`é`);";
    let t = |inicio, fim| Trecho {
        inicio,
        fim,
        tipo: TipoTrecho::Sql,
    };
    // Fora do arquivo, no meio de um caractere, sem crases, vazio, invertido e sobreposto.
    for ruim in [
        vec![t(2, 100)],
        vec![t(2, 4)],
        vec![t(0, 6)],
        vec![t(2, 2)],
        vec![t(6, 2)],
        vec![t(2, 6), t(3, 6)],
    ] {
        assert!(apagar(texto.as_bytes(), &ruim).is_none(), "{ruim:?}");
    }
    assert!(apagar(texto.as_bytes(), &[t(2, 6)]).is_some());
    assert!(apagar(b"q(`a`); \xff", &[t(2, 5)]).is_none());
}

#[test]
fn inner_html_no_meio_de_uma_expressao_nao_e_apagado() {
    for (texto, apaga) in [
        ("el.innerHTML = 'a';", true),
        ("if (x) el.innerHTML = 'a'\n", true),
        ("on(() => el.innerHTML = 'a')", true),
        ("{ el.innerHTML = 'a' } // c", true),
        ("y = el.innerHTML = 'a';", false),
        ("z(el.innerHTML = 'a') + u", false),
        ("el.innerHTML = 'a' , u", false),
        ("u || el.innerHTML = 'a';", false),
    ] {
        let t = trecho(texto, "el.", "'a'", TipoTrecho::Html);
        let (_, linhas) = apagado(texto, &[t]);
        assert_eq!(!linhas.is_empty(), apaga, "{texto}");
    }
}

#[test]
fn rebaixa_so_o_que_sumiu_numa_linha_coberta_do_mesmo_tipo() {
    let critica = |regra: &str, arquivo: &str, linha: u32| Critica {
        regra: regra.to_string(),
        nivel_origem: Some(Nivel::Alto),
        local: Local {
            linha: Some(linha),
            ..origem(arquivo).local
        },
        evidencia: Evidencia::texto("x".to_string()),
        ferramenta: "safe-anything".to_string(),
        ajuste: Default::default(),
    };
    const SQL: &str = "patterns.code.sql-injection";
    const XSS: &str = "patterns.code.xss-inner-html";
    let mut criticas = vec![
        critica(SQL, "a.ts", 2),
        critica(SQL, "a.ts", 3),
        critica(SQL, "a.ts", 9),
        critica(XSS, "a.ts", 2),
        critica(SQL, "b.ts", 2),
        critica("patterns.code.eval", "a.ts", 2),
    ];
    let cobertas = HashMap::from([(
        "a.ts".to_string(),
        vec![Coberta {
            de: 2,
            ate: 3,
            tipo: TipoTrecho::Sql,
        }],
    )]);
    let restantes = HashSet::from([("a.ts".to_string(), SQL.to_string(), 3)]);
    rebaixar(&mut criticas, &cobertas, &restantes);
    let niveis: Vec<Option<Nivel>> = criticas.iter().map(|c| c.ajuste.nivel).collect();
    assert_eq!(niveis, [Some(Nivel::Info), None, None, None, None, None]);
    assert_eq!(criticas[0].ajuste.confianca, Some(Confianca::Baixa));
    assert_eq!(
        serde_json::to_value(criticas[0].ajuste.motivo).unwrap(),
        "sql_constant_interpolation"
    );
}

// ---------------------------------------------------------------------------------------------------
// Prova de constante com as ferramentas de verdade (REPOGUARD_TEST_TOOLS=1)
// ---------------------------------------------------------------------------------------------------

const SQL_PROVADO: &[(&str, &str)] = &[
    (
        "ternario",
        "export function f(d) { db.query(`SELECT * FROM t ORDER BY n ${d ? 'DESC' : 'ASC'}`); }",
    ),
    (
        "literal",
        "export function f() { db.prepare(`SELECT * FROM t ORDER BY ${'n'}`).all(); }",
    ),
    (
        "multilinha",
        "export function f(a, b) {\n  db.all(`SELECT * FROM t WHERE x = 'é🎉' ORDER BY ${a ? 'x' : 'y'}\n    ${b ? \"DESC\" : \"ASC\"}`);\n}",
    ),
];

const SQL_NAO_PROVADO: &[(&str, &str)] = &[
    (
        "mesma_linha",
        "export function f(u, d) { db.query(`SELECT * FROM t ${d ? 'a' : 'b'}`); db.query(`SELECT * FROM t ${u}`); }",
    ),
    (
        "concatenacao_na_linha",
        "export function f(u) { db.query(`SELECT ${'a'} FROM t`); db.query('SELECT * FROM t WHERE id=' + u); }",
    ),
    (
        "mais_u",
        "export function f(u, d) { db.query(`SELECT * FROM t ORDER BY ${d ? 'a' : 'b'} LIMIT ` + u); }",
    ),
    (
        "ramo_variavel",
        "export function f(d, u) { db.query(`SELECT * FROM t ORDER BY ${d ? 'n' : u}`); }",
    ),
    (
        "ternario_aninhado",
        "export function f(a, b, u) { db.query(`SELECT * FROM t ORDER BY ${a ? (b ? 'x' : u) : 'y'}`); }",
    ),
    (
        "parametro",
        "export function f(u) { db.query(`SELECT * FROM t ORDER BY ${u}`); }",
    ),
    (
        "const_",
        "const C = 'n';\nexport function f() { db.query(`SELECT * FROM t ORDER BY ${C}`); }",
    ),
    (
        "const_sombreada",
        "const c = 'n';\nexport function f(req) { const { c } = req.query; db.query(`SELECT * FROM t ORDER BY ${c}`); }",
    ),
    (
        "let_",
        "export function f(u) { let c = 'n'; c = u; db.query(`SELECT * FROM t ORDER BY ${c}`); }",
    ),
    (
        "sintaxe",
        "export function f(u) { db.query(`SELECT * FROM t ORDER BY ${u ? 'a' : 'b'}`); }\nfunction ( { ] = ",
    ),
    (
        "nosemgrep",
        "// nosemgrep\nexport function f(u) { db.query(`SELECT * FROM t ORDER BY ${u}`); } // nosemgrep",
    ),
    (
        "barra_dupla",
        "export function f(u) { db.query(`SELECT * FROM t ${'a'} WHERE x = \\\\${u}`); }",
    ),
    (
        "push",
        "export function f(u, d) { const s = []; s.push(`SELECT * FROM t ${d ? 'a' : 'b'}`); db.query(s.join('') + u); }",
    ),
    (
        "atribuido",
        "export function f(u, d) { let s = `SELECT * FROM t ${d ? 'a' : 'b'}`; s += u; db.query(s); }",
    ),
];

const HTML_PROVADO: &[(&str, &str)] = &[
    (
        "html_template",
        "export function f(el) {\n  el.innerHTML = `\n<ul></ul>`;\n}",
    ),
    (
        "html_mais_no_texto",
        "export function f() { document.getElementById('x').innerHTML = '<b>a+b</b>'; }",
    ),
];

const HTML_NAO_PROVADO: &[(&str, &str)] = &[
    (
        "html_variavel_na_linha",
        "export function f(el, u) { el.innerHTML = '<b>+</b>'; el.innerHTML = u; }",
    ),
    (
        "html_concatenado",
        "export function f(el, u) { el.innerHTML = '<b>' + u + '</b>'; }",
    ),
    (
        "html_interpolado",
        "export function f(el, u) { el.innerHTML = `<b>${u}</b>`; }",
    ),
];

/// Um arquivo `.js`, `.ts` e `.tsx` para cada caso.
fn gravar_casos(dir: &Path, casos: &[&[(&str, &str)]]) -> Vec<String> {
    let mut arquivos = Vec::new();
    for (nome, codigo) in casos.iter().flat_map(|c| c.iter()) {
        for ext in ["js", "ts", "tsx"] {
            let rel = format!("src/{nome}.{ext}");
            escrever(dir, &rel, format!("{codigo}\n"));
            arquivos.push(rel);
        }
    }
    arquivos
}

fn niveis_de<'a>(s: &'a SaidaValidador, prefixo: &str) -> BTreeMap<&'a str, Vec<Option<Nivel>>> {
    let mut m: BTreeMap<&str, Vec<Option<Nivel>>> = BTreeMap::new();
    for c in s.criticas.iter().filter(|c| c.regra.starts_with(prefixo)) {
        m.entry(c.local.arquivo.as_deref().unwrap())
            .or_default()
            .push(c.ajuste.nivel);
    }
    m
}

#[test]
fn prova_de_constante_com_as_ferramentas() {
    if !com_ferramentas("prova_de_constante_com_as_ferramentas") {
        return;
    }
    assert!(
        prova::opengrep().is_some(),
        "o Opengrep precisa estar instalado"
    );
    let d = tempfile::tempdir().unwrap();
    let grupos = [
        (SQL_PROVADO, "patterns.code.sql-injection", true),
        (SQL_NAO_PROVADO, "patterns.code.sql-injection", false),
        (HTML_PROVADO, "patterns.code.xss-", true),
        (HTML_NAO_PROVADO, "patterns.code.xss-", false),
    ];
    let todos: Vec<&[(&str, &str)]> = grupos.iter().map(|g| g.0).collect();
    let arquivos = gravar_casos(d.path(), &todos);
    let originais: Vec<Vec<u8>> = arquivos
        .iter()
        .map(|a| std::fs::read(d.path().join(a)).unwrap())
        .collect();
    let s = Padroes
        .executar(&contexto(&d, arquivos.clone()))
        .expect("o Safe Anything precisa rodar");
    let mut erros = Vec::new();
    for (casos, regra, provado) in grupos {
        let niveis = niveis_de(&s, regra);
        let esperado = provado.then_some(Nivel::Info);
        for (nome, _) in casos {
            for ext in ["js", "ts", "tsx"] {
                let rel = format!("src/{nome}.{ext}");
                match niveis.get(rel.as_str()) {
                    Some(v) if v.iter().all(|n| *n == esperado) => {}
                    outro => erros.push(format!("{rel}: esperava {esperado:?}, veio {outro:?}")),
                }
            }
        }
    }
    assert!(erros.is_empty(), "{erros:#?}");
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    for (a, antes) in arquivos.iter().zip(originais) {
        assert_eq!(std::fs::read(d.path().join(a)).unwrap(), antes, "{a}");
    }
}

/// Sem o Opengrep, ou com um que falha, os achados ficam como o Safe Anything os deu.
#[test]
fn prova_que_falha_nao_muda_nada() {
    if !com_ferramentas("prova_que_falha_nao_muda_nada") {
        return;
    }
    let sa = repoguard::ferramentas::buscar("safe-anything")
        .and_then(repoguard::ferramentas::localizar)
        .unwrap();
    let d = tempfile::tempdir().unwrap();
    let arquivos = gravar_casos(d.path(), &[&SQL_PROVADO[..1]]);
    let origens: Vec<Origem> = arquivos.iter().map(|a| origem(a)).collect();
    let aux = tempfile::tempdir().unwrap();
    let rel = executar_safe_anything(&sa, d.path(), aux.path(), Duration::from_secs(60)).unwrap();
    let base = montar(rel, &origens, d.path(), SaidaValidador::default()).unwrap();
    assert_eq!(base.criticas.len(), 3);
    let longe = Instant::now() + Duration::from_secs(60);
    let ausente = d.path().join("nao-existe");
    for (opengrep, prazo) in [
        (None, longe),
        (Some(ausente.as_path()), longe),
        // Um executável que não é o Opengrep: sai com erro.
        (Some(sa.as_path()), longe),
        (prova::opengrep().as_deref(), Instant::now()),
    ] {
        let mut criticas = base.criticas.clone();
        prova::provar(&mut criticas, &sa, opengrep, d.path(), prazo);
        assert_eq!(criticas, base.criticas, "{opengrep:?}");
    }
    // Segunda rodada que falha.
    let mut criticas = base.criticas.clone();
    prova::provar(
        &mut criticas,
        &ausente,
        prova::opengrep().as_deref(),
        d.path(),
        longe,
    );
    assert_eq!(criticas, base.criticas);
    prova::provar(
        &mut criticas,
        &sa,
        prova::opengrep().as_deref(),
        d.path(),
        longe,
    );
    assert!(criticas.iter().all(|c| c.ajuste.nivel == Some(Nivel::Info)));
}
