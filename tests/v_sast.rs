//! Conector `sast` (Tarefa 5 do Plano 2b-1): declarativo, Opengrep 2.1.0 com as regras próprias de
//! criptografia fraca de `src/conectores/sast/rules/`. Os testes com a ferramenta real exigem
//! `REPOGUARD_TEST_TOOLS=1` (e o Opengrep instalado na pasta de `REPOGUARD_TOOLS_DIR`); sem isso, retornam
//! cedo.
//!
//! As fixtures ficam em `src/conectores/sast/fixtures/*.fixture`, para a auto-varredura não as achar, e
//! cada teste as copia com a extensão real para uma pasta temporária.

mod comum;

use comum::RepoTeste;
use repoguard::catalogo::{self, NivelRegra};
use repoguard::conectores::declarativo::{DECLARATIVOS, regras_embutidas};
use repoguard::conectores::todos;
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Nivel, Perfil, Visibilidade};
use repoguard::validador::{self, Contexto, SaidaValidador, Validador};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tempfile::TempDir;

const HASH: &str = "sast.weak-hash";
const CIFRA: &str = "sast.weak-cipher";
const ECB: &str = "sast.ecb-mode";

fn com_ferramentas(teste: &str) -> bool {
    let sim = std::env::var("REPOGUARD_TEST_TOOLS").as_deref() == Ok("1");
    if !sim {
        eprintln!("{teste}: ignorado (defina REPOGUARD_TEST_TOOLS=1 para rodar o Opengrep)");
    }
    sim
}

fn pasta_fixtures() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/conectores/sast/fixtures")
}

/// Copia cada `<nome>.fixture` para `<dir>/<nome>` e devolve os nomes, em ordem.
fn copiar_fixtures(dir: &Path) -> Vec<String> {
    let mut nomes = Vec::new();
    for e in std::fs::read_dir(pasta_fixtures()).unwrap() {
        let e = e.unwrap();
        let nome = e.file_name().to_string_lossy().into_owned();
        let real = nome
            .strip_suffix(".fixture")
            .unwrap_or_else(|| panic!("fixture sem o sufixo .fixture: {nome}"));
        std::fs::copy(e.path(), dir.join(real)).unwrap();
        nomes.push(real.to_string());
    }
    nomes.sort();
    nomes
}

fn escrever(dir: &Path, rel: &str, conteudo: &str) {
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

/// O validador `sast` como o registro o entrega.
fn sast() -> Box<dyn Validador> {
    todos()
        .into_iter()
        .find(|v| v.id() == "sast")
        .expect("sast registrado")
}

/// `arquivo` → conjunto de `(regra, linha)`.
fn por_arquivo(s: &SaidaValidador) -> BTreeMap<String, BTreeSet<(String, u32)>> {
    let mut m: BTreeMap<String, BTreeSet<(String, u32)>> = BTreeMap::new();
    for c in &s.criticas {
        m.entry(c.local.arquivo.clone().unwrap_or_default())
            .or_default()
            .insert((c.regra.clone(), c.local.linha.unwrap_or(0)));
    }
    m
}

fn conjunto(itens: &[(&str, u32)]) -> BTreeSet<(String, u32)> {
    itens.iter().map(|(r, l)| (r.to_string(), *l)).collect()
}

/// Itens de `cobertura.fora` com o código dado.
fn fora_com(s: &SaidaValidador, codigo: &str) -> Vec<String> {
    s.cobertura
        .fora
        .iter()
        .filter(|i| i.motivo.chave() == codigo)
        .map(|i| i.o_que.em(Idioma::En))
        .collect()
}

// ---------------------------------------------------------------------------------------------------
// Declaração (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn catalogo_do_sast() {
    for (id, nivel) in [
        (HASH, Nivel::Medio),
        (CIFRA, Nivel::Alto),
        (ECB, Nivel::Alto),
    ] {
        let r = catalogo::buscar(id).unwrap_or_else(|| panic!("{id} ausente do catálogo"));
        assert_eq!(r.id, id, "{id} não pode vir de uma família");
        assert_eq!(r.dono, "sast");
        assert_eq!(r.nivel, NivelRegra::Fixo(nivel), "{id}");
        assert!(!r.so_publico, "{id}");
        assert!(r.fontes.len() >= 2, "{id}: fontes {:?}", r.fontes);
        assert!(r.fontes.iter().all(|f| f.starts_with("https://")), "{id}");
        assert!(
            r.fontes
                .iter()
                .any(|f| f.starts_with("https://cwe.mitre.org/data/definitions/327")),
            "{id}: CWE-327"
        );
    }
    // A família `sast.*` saiu: só as três regras são do `sast`.
    assert!(catalogo::buscar("sast.x.y").is_none());
    let do_sast: BTreeSet<&str> = catalogo::todas()
        .iter()
        .filter(|r| r.dono == "sast")
        .map(|r| r.id)
        .collect();
    assert_eq!(do_sast, BTreeSet::from([HASH, CIFRA, ECB]));
}

#[test]
fn sast_e_declarativo_e_ativo() {
    let e = validador::esperado("sast").unwrap();
    assert_eq!(e.estado, validador::Estado::Ativo);
    assert_eq!(e.ferramentas, &["opengrep"]);
    let d = DECLARATIVOS
        .iter()
        .find(|d| d.id == "sast")
        .expect("sast é declarativo");
    assert_eq!(d.ferramenta, "opengrep");
    assert_eq!(
        d.args,
        &[
            "scan",
            "--config",
            "{config}",
            "--no-rewrite-rule-ids",
            "--disable-nosem",
            "--x-ignore-semgrepignore-files",
            "--quiet",
            "--no-progress-bar",
            "--json",
            "--output",
            "{saida}",
            "{pasta}",
        ]
    );
    assert_eq!(d.codigos, &[0]);
    for glob in [
        "**/*.py",
        "**/*.js",
        "**/*.ts",
        "**/*.java",
        "**/*.kt",
        "**/*.go",
        "**/*.cs",
    ] {
        assert!(d.arquivos.contains(&glob), "{glob}");
    }
    for glob in ["**/*.php", "**/*.rb"] {
        assert!(d.arquivos.contains(&glob), "{glob}");
    }
    let regras = regras_embutidas("sast");
    assert_eq!(
        regras.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        vec!["weak-crypto.yml"]
    );
    let v = sast();
    assert_eq!(v.ferramenta(), "opengrep");
    assert_eq!(v.versao().as_deref(), Some("2.1.0"));
}

/// Só `README.md`: nada casa com `files`, e o `sast` sai `skipped` com o código próprio.
#[test]
fn pulado_sem_arquivo_das_linguagens() {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.commit("base");
    let saida = comum::repoguard()
        .current_dir(r.caminho())
        .env(
            "REPOGUARD_DENYLIST",
            r.caminho().join("nao-existe-denylist.yml"),
        )
        .args(["scan", "--format", "json", "--fail-on", "never"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap();
    let s = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "sast")
        .expect("sast nos validadores");
    assert_eq!(s["status"], "skipped", "{s}");
    assert_eq!(s["reason_code"], "validator.no_matching_files", "{s}");
}

// ---------------------------------------------------------------------------------------------------
// Com o Opengrep real (REPOGUARD_TEST_TOOLS=1)
// ---------------------------------------------------------------------------------------------------

/// Cada fixture com achados dá exatamente o conjunto `(regra, linha)` esperado; as limpas, nenhum.
#[test]
fn achados_por_linguagem() {
    if !com_ferramentas("achados_por_linguagem") {
        return;
    }
    let esperado: BTreeMap<&str, BTreeSet<(String, u32)>> = BTreeMap::from([
        // hashlib.md5, hashlib.sha1, (md5 com usedforsecurity=False não conta), DES.new, AES.MODE_ECB
        (
            "weak.py",
            conjunto(&[(HASH, 7), (HASH, 8), (CIFRA, 10), (ECB, 11)]),
        ),
        // createHash('md5'), createCipheriv('des-ede3-cbc'), 'aes-128-ecb'
        ("weak.js", conjunto(&[(HASH, 4), (CIFRA, 5), (ECB, 6)])),
        // createHash("sha1"), createCipheriv("des-ede3-cbc"), "aes-256-ecb"
        ("weak.ts", conjunto(&[(HASH, 4), (CIFRA, 5), (ECB, 6)])),
        // "SHA-1", "AES" (ECB por padrão), "AES/ECB/PKCS5Padding", "RC4"
        (
            "Weak.java",
            conjunto(&[(HASH, 6), (ECB, 7), (ECB, 8), (CIFRA, 9)]),
        ),
        // "MD5", "AES", "AES/ECB/PKCS5Padding", "DESede/CBC/PKCS5Padding"
        (
            "Weak.kt",
            conjunto(&[(HASH, 5), (ECB, 6), (ECB, 7), (CIFRA, 8)]),
        ),
        // md5.Sum, sha1.New, des.NewCipher, rc4.NewCipher
        (
            "weak.go",
            conjunto(&[(HASH, 11), (HASH, 12), (CIFRA, 13), (CIFRA, 14)]),
        ),
        // MD5.Create(), TripleDES.Create(), CipherMode.ECB
        ("Weak.cs", conjunto(&[(HASH, 7), (CIFRA, 8), (ECB, 10)])),
        // md5(, sha1(, openssl_encrypt(..., 'des-ecb', ...): DES e ECB na mesma linha
        (
            "weak.php",
            conjunto(&[(HASH, 5), (HASH, 6), (CIFRA, 7), (ECB, 7)]),
        ),
        // Digest::MD5, OpenSSL::Cipher.new('des'), OpenSSL::Cipher.new('aes-128-ecb')
        ("weak.rb", conjunto(&[(HASH, 5), (CIFRA, 6), (ECB, 7)])),
    ]);
    let dir = TempDir::new().unwrap();
    let nomes = copiar_fixtures(dir.path());
    // Toda fixture está na tabela (com achados) ou é limpa (sem achados), e há uma de cada por linguagem.
    for n in &nomes {
        assert!(
            esperado.contains_key(n.as_str()) || n.to_lowercase().starts_with("clean."),
            "fixture fora da tabela: {n}"
        );
    }
    assert_eq!(nomes.len(), 2 * esperado.len(), "{nomes:?}");
    let s = sast().executar(&contexto(&dir, nomes.clone())).unwrap();
    let achado = por_arquivo(&s);
    for (arquivo, regras) in &esperado {
        assert_eq!(
            achado.get(*arquivo),
            Some(regras),
            "{arquivo}: {:?}",
            achado.get(*arquivo)
        );
    }
    for (arquivo, regras) in &achado {
        assert!(
            esperado.contains_key(arquivo.as_str()),
            "achado em fixture limpa {arquivo}: {regras:?}"
        );
    }
    // Os conjuntos escondem repetição: o total de críticas por arquivo também precisa bater, para que um
    // `(regra, linha)` duplicado falhe.
    for (arquivo, regras) in &esperado {
        let total = s
            .criticas
            .iter()
            .filter(|c| c.local.arquivo.as_deref() == Some(*arquivo))
            .count();
        assert_eq!(total, regras.len(), "{arquivo}: críticas repetidas");
    }
    assert_eq!(
        s.criticas.len(),
        esperado.values().map(BTreeSet::len).sum::<usize>()
    );
    for c in &s.criticas {
        assert_eq!(c.ferramenta, "opengrep");
        assert_eq!(c.nivel_origem, None, "o nível vem do catálogo");
        assert!(!c.evidencia.em(Idioma::En).is_empty(), "{c:?}");
    }
    // Toda fixture foi varrida: nada pulado, nada fora.
    assert_eq!(s.cobertura.itens_varridos, nomes.len() as u64);
    assert!(s.cobertura.fora.is_empty(), "{:?}", s.cobertura.fora);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

/// Um `.semgrepignore` com `*` e um comentário de supressão do Opengrep na linha do MD5 não escondem o
/// achado. De ponta a ponta, pela CLI: o nível sai do catálogo e o `.semgrepignore` aparece retido.
#[test]
fn semgrepignore_e_nosem_nao_escondem() {
    if !com_ferramentas("semgrepignore_e_nosem_nao_escondem") {
        return;
    }
    // O marcador montado em partes, para a auto-varredura não o achar neste arquivo.
    let marcador = format!("{}{}", "no", "semgrep");
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.escrever(".semgrepignore", "*\n");
    r.escrever(
        "src/app.py",
        format!("import hashlib\n\nh = hashlib.md5(b\"x\")  # {marcador}\n"),
    );
    r.commit("base");
    let saida = comum::repoguard()
        .current_dir(r.caminho())
        .env(
            "REPOGUARD_DENYLIST",
            r.caminho().join("nao-existe-denylist.yml"),
        )
        .args(["scan", "--format", "json", "--fail-on", "never"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap_or_else(|e| {
        panic!(
            "json inválido ({e}): {}",
            String::from_utf8_lossy(&saida.stdout)
        )
    });
    let achados: Vec<&Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["rule"] == HASH)
        .collect();
    assert_eq!(achados.len(), 1, "{}", v["findings"]);
    assert_eq!(achados[0]["file"], "src/app.py");
    assert_eq!(achados[0]["line"], 3);
    assert_eq!(achados[0]["level"], "medium");
    assert_eq!(achados[0]["tool"], "opengrep");
    let s = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "sast")
        .unwrap();
    assert_eq!(s["status"], "has_findings", "{s}");
    assert_eq!(s["version"], "2.1.0");
    assert_eq!(s["items_scanned"], 1, "{s}");
    let retidos: Vec<&Value> = s["coverage"]["excluded"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["code"] == "coverage.tool_config_withheld")
        .collect();
    assert_eq!(retidos.len(), 1, "{s}");
    assert_eq!(retidos[0]["what"], ".semgrepignore");
}

/// A lista de ignorados padrão do Opengrep (`tests/`, `vendor/`, `node_modules/`...) está desligada pela
/// flag `--x-ignore-semgrepignore-files`: esses arquivos são varridos. O que a ferramenta pula sempre
/// (`*.min.js`) aparece em `cobertura.fora` como `coverage.tool_skipped`. Nada some calado.
#[test]
fn arquivos_em_tests_sao_varridos_ou_listados() {
    if !com_ferramentas("arquivos_em_tests_sao_varridos_ou_listados") {
        return;
    }
    let py = "import hashlib\nh = hashlib.md5(b\"x\")\n";
    let js = "const crypto = require('crypto');\ncrypto.createHash('md5');\n";
    let arquivos = [
        ("tests/x.py", py),
        ("test/x.py", py),
        ("vendor/y.py", py),
        ("build/a.py", py),
        ("dist/b.py", py),
        ("node_modules/m/z.js", js),
        ("src/app.js", js),
        ("src/app.min.js", js),
    ];
    let dir = TempDir::new().unwrap();
    for (rel, conteudo) in arquivos {
        escrever(dir.path(), rel, conteudo);
    }
    let rastreados: Vec<String> = arquivos.iter().map(|(r, _)| r.to_string()).collect();
    let s = sast().executar(&contexto(&dir, rastreados)).unwrap();
    let achado = por_arquivo(&s);
    let pulados = fora_com(&s, "coverage.tool_skipped");
    for (rel, _) in arquivos {
        let tem = achado.contains_key(rel);
        let listado = pulados.iter().any(|p| p == rel);
        assert!(
            tem != listado,
            "{rel}: achado={tem} pulado={listado}; nunca os dois, nunca nenhum"
        );
    }
    for rel in [
        "tests/x.py",
        "test/x.py",
        "vendor/y.py",
        "build/a.py",
        "dist/b.py",
        "node_modules/m/z.js",
        "src/app.js",
    ] {
        assert!(
            achado.contains_key(rel),
            "{rel} devia ser varrido: {achado:?}"
        );
    }
    assert_eq!(pulados, vec!["src/app.min.js"]);
    assert_eq!(s.cobertura.itens_varridos, 7);
}

/// Os achados de `sast.weak-hash` num scan `production` de um repositório com estes arquivos.
fn scan_de_producao(arquivos: &[(&str, &str)], idioma: &str) -> Vec<Value> {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    for (rel, conteudo) in arquivos {
        r.escrever(rel, *conteudo);
    }
    r.commit("um");
    let saida = comum::repoguard()
        .current_dir(r.caminho())
        .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
        .args(["scan", "--format", "json", "--profile", "production"])
        .args(["--lang", idioma])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap();
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == HASH)
        .cloned()
        .collect()
}

/// Um gerador de arquivo de teste (PDF) usa MD5 para o identificador do documento.
const GERADOR: &str = "import hashlib\n\
    def pdf_id(corpo):\n    return hashlib.md5(corpo).hexdigest()\n";

#[test]
fn md5_em_gerador_de_teste_fica_visivel_e_nao_bloqueia() {
    if !com_ferramentas("md5_em_gerador_de_teste_fica_visivel_e_nao_bloqueia") {
        return;
    }
    for idioma in ["en", "pt-BR", "es", "fr", "zh-CN"] {
        let a = scan_de_producao(&[("tests/gerar_pdf.py", GERADOR)], idioma);
        assert_eq!(a.len(), 1, "{a:?}");
        assert_eq!(a[0]["type"], "error", "{a:?}");
        assert_eq!(a[0]["blocking"], false, "{a:?}");
        assert_eq!(a[0]["reason_code"], "test_context", "{a:?}");
        let como = a[0]["how_to_fix"].as_str().unwrap();
        assert!(como.contains("usedforsecurity=False"), "{idioma}: {como}");
    }
}

#[test]
fn md5_em_codigo_do_app_bloqueia() {
    if !com_ferramentas("md5_em_codigo_do_app_bloqueia") {
        return;
    }
    let senha = "import hashlib\nh = hashlib.md5(password.encode())\n";
    let a = scan_de_producao(
        &[
            ("src/gerar_pdf.py", GERADOR),
            ("src/contest.py", GERADOR),
            ("src/auth.py", senha),
        ],
        "en",
    );
    assert_eq!(a.len(), 3, "{a:?}");
    for f in a {
        assert_eq!(f["blocking"], true, "{f}");
        assert_eq!(f["context"], "production", "{f}");
        assert!(f["reason_code"].is_null(), "{f}");
    }
}
