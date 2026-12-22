//! Conector `android-webview` (Plano 2e-1): heurísticas sobre Kotlin, Java e HTML de `assets/`.
//!
//! O repo-guard se varre: os nomes das APIs de risco e o esquema `file:` entram no código dos casos por
//! marcadores (`§AJI`, `§SAFA`...) trocados em tempo de execução (`k`).

use repoguard::conectores::{AndroidWebview, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Critica, Perfil, Visibilidade};
use repoguard::stack::{self, Stack};
use repoguard::validador::{Contexto, Estado, SaidaValidador, Validador, esperado};
use std::fs;
use tempfile::TempDir;

const PONTE: &str = "android-webview.javascript-bridge";
const ARQUIVO: &str = "android-webview.allow-file-access";
const DEPURACAO: &str = "android-webview.debugging-outside-debug";
const ESQUEMA: &str = "android-webview.file-scheme";
const CSP: &str = "android-webview.weak-csp";

const MANIFESTO: &str = "app/src/main/AndroidManifest.xml";

/// Troca os marcadores pelos nomes reais.
fn k(s: &str) -> String {
    s.replace("§AJI", &["add", "Javascript", "Interface"].concat())
        .replace("§SAFA", &["setAllow", "FileAccess"].concat())
        .replace("§AFA", &["allow", "FileAccess"].concat())
        .replace("§FFU", &["FileAccess", "FromFileURLs"].concat())
        .replace("§UNI", &["Universal", "AccessFromFileURLs"].concat())
        .replace("§WCD", &["setWebContents", "DebuggingEnabled"].concat())
        .replace("§FILE", &["fi", "le:", "//"].concat())
        .replace("§UI", &["unsafe", "-inline"].concat())
        .replace("§UE", &["unsafe", "-eval"].concat())
}

fn rodar(arquivos: &[(&str, &str)]) -> SaidaValidador {
    let (_d, ctx) = contexto(arquivos);
    AndroidWebview.executar(&ctx).unwrap()
}

/// Roda o validador e mede só a varredura (sem escrever os arquivos nem detectar a stack).
fn rodar_medindo(arquivos: &[(&str, &str)]) -> (SaidaValidador, std::time::Duration) {
    let (_d, ctx) = contexto(arquivos);
    let inicio = std::time::Instant::now();
    let s = AndroidWebview.executar(&ctx).unwrap();
    (s, inicio.elapsed())
}

fn contexto(arquivos: &[(&str, &str)]) -> (TempDir, Contexto) {
    let d = TempDir::new().unwrap();
    let mut caminhos = vec![MANIFESTO.to_string()];
    fs::create_dir_all(d.path().join("app/src/main")).unwrap();
    fs::write(d.path().join(MANIFESTO), "<manifest/>").unwrap();
    for (rel, conteudo) in arquivos {
        let p = d.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, k(conteudo)).unwrap();
        caminhos.push(rel.to_string());
    }
    caminhos.sort();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), caminhos, vec![]);
    let ctx = Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    (d, ctx)
}

fn regras<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

fn en(c: &Critica) -> String {
    c.evidencia.em(Idioma::En)
}

const KT: &str = "app/src/main/java/x/Tela.kt";

#[test]
fn registrado_e_ativo() {
    assert!(todos().iter().any(|x| x.id() == "android-webview"));
    let e = esperado("android-webview").unwrap();
    assert_eq!(e.estado, Estado::Ativo);
    assert_eq!(e.stack, Some(Stack::Android));
}

#[test]
fn limpo_conta_e_nao_acusa() {
    let s = rodar(&[(
        KT,
        "package x\nclass Tela {\n  fun f(w: WebView) {\n    w.settings.§AFA = false\n    \
         w.loadUrl(\"https://appassets.androidplatform.net/assets/index.html\")\n  }\n}\n",
    )]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn ponte_lista_metodos_no_mesmo_arquivo() {
    let s = rodar(&[(
        KT,
        "package x\nclass Ponte(val c: Context) {\n    @JavascriptInterface\n    fun ler(): String = \"\"\n    \
         @JavascriptInterface fun gravar(v: String) {}\n    fun interno() {}\n}\n\nclass Tela {\n    \
         fun montar(w: WebView) {\n        w.§AJI(Ponte(ctx), \"App\")\n    }\n}\n",
    )]);
    let p = regras(&s, PONTE);
    assert_eq!(p.len(), 1, "{:?}", s.criticas);
    assert_eq!(p[0].local.linha, Some(11));
    let e = en(p[0]);
    assert!(e.contains("`App`") && e.contains("`Ponte`"), "{e}");
    assert!(e.contains("gravar, ler"), "{e}");
    assert!(!e.contains("interno"), "{e}");
    assert!(s.conferir_a_mao.is_empty());
}

#[test]
fn ponte_resolvida_na_mesma_pasta_em_java() {
    let s = rodar(&[
        (
            "app/src/main/java/x/Bridge.java",
            "package x;\npublic class Bridge {\n  @JavascriptInterface\n  public String token() { return \"\"; }\n\
             @android.webkit.JavascriptInterface\n  public void sair(int c) {}\n  public void outro() {}\n}\n",
        ),
        (
            "app/src/main/java/x/Main.java",
            "package x;\nclass Main {\n  void f(WebView web) {\n    Bridge b = new Bridge();\n    \
             web.§AJI(b, \"B\");\n  }\n}\n",
        ),
    ]);
    let p = regras(&s, PONTE);
    assert_eq!(p.len(), 1, "{:?}", s.criticas);
    let e = en(p[0]);
    assert!(e.contains("sair, token") && !e.contains("outro"), "{e}");
}

#[test]
fn ponte_nao_resolvida_vai_para_conferir_a_mao() {
    let s = rodar(&[(
        KT,
        "class Tela {\n  fun f(w: WebView) {\n    w.§AJI(fabrica.criar(), \"X\")\n  }\n}\n",
    )]);
    let p = regras(&s, PONTE);
    assert_eq!(p.len(), 1);
    assert_eq!(
        p[0].evidencia.codigo(),
        Some("android-webview.bridge_unresolved")
    );
    assert_eq!(s.conferir_a_mao.len(), 1);
    assert_eq!(s.conferir_a_mao[0].arquivo.as_deref(), Some(KT));
}

#[test]
fn acesso_a_arquivo_tres_variantes() {
    let s = rodar(&[
        (
            "app/src/main/java/x/A.java",
            "class A {\n void f(WebSettings s) {\n  s.§SAFA(true);\n  s.setAllow§FFU(true);\n  \
             s.setAllow§UNI( true );\n  s.§SAFA(false);\n }\n}\n",
        ),
        (
            KT,
            "class T {\n fun f(s: WebSettings) {\n  s.§AFA = true\n  s.allow§UNI = true\n  \
             s.allow§FFU = false\n  if (s.§AFA == true) {}\n }\n}\n",
        ),
    ]);
    let a = regras(&s, ARQUIVO);
    assert_eq!(a.len(), 5, "{:?}", s.criticas);
    assert!(a.iter().all(|c| !en(c).is_empty()));
}

#[test]
fn depuracao_com_e_sem_guarda() {
    let casos = [
        ("WebView.§WCD(true)", 1),
        ("if (BuildConfig.DEBUG) {\n    WebView.§WCD(true)\n  }", 0),
        ("if (BuildConfig.DEBUG) WebView.§WCD(true)", 0),
        ("if (BuildConfig.DEBUG)\n    WebView.§WCD(true)", 0),
        ("if (!BuildConfig.DEBUG) {\n    WebView.§WCD(true)\n  }", 1),
        ("WebView.§WCD(BuildConfig.DEBUG)", 0),
        (
            "if (0 != (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE)) {\n    WebView.§WCD(true)\n  }",
            0,
        ),
        ("val d = BuildConfig.DEBUG\n  WebView.§WCD(true)", 1),
    ];
    for (corpo, n) in casos {
        let codigo = format!("class T {{\n fun f() {{\n  {corpo}\n }}\n}}\n");
        let s = rodar(&[(KT, &codigo)]);
        assert_eq!(regras(&s, DEPURACAO).len(), n, "{corpo}: {:?}", s.criticas);
    }
    // Conjunto de debug: não acusa nada.
    let s = rodar(&[(
        "app/src/debug/java/x/D.kt",
        "class D {\n fun f(w: WebView) {\n  WebView.§WCD(true)\n  w.settings.§AFA = true\n }\n}\n",
    )]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn esquema_file() {
    let s = rodar(&[(
        KT,
        "class T {\n fun f(w: WebView) {\n  w.loadUrl(\"§FILE/android_asset/index.html\")\n  \
         w.loadUrl(\"https://exemplo.invalid/\")\n }\n}\n",
    )]);
    let f = regras(&s, ESQUEMA);
    assert_eq!(f.len(), 1, "{:?}", s.criticas);
    assert_eq!(f[0].local.linha, Some(3));
    assert!(!en(f[0]).contains("android_asset"));
}

#[test]
fn csp_fraca_em_assets() {
    let html = |csp: &str| {
        format!(
            "<!doctype html>\n<html><head>\n<meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n\
             </head><body></body></html>\n"
        )
    };
    let fraca = html("default-src 'self'; script-src 'self' '§UI' '§UE'");
    let s = rodar(&[("app/src/main/assets/www/index.html", &fraca)]);
    let c = regras(&s, CSP);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, Some(3));
    let e = en(c[0]);
    assert!(e.contains(&k("'§UI'")) && e.contains(&k("'§UE'")), "{e}");

    let estrela = html("default-src *");
    let s = rodar(&[("app/src/main/res/raw/pagina.html", &estrela)]);
    assert_eq!(regras(&s, CSP).len(), 1);

    let forte = html("default-src 'self'; img-src https://*.exemplo.invalid");
    let s = rodar(&[("app/src/main/assets/index.html", &forte)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);

    // HTML fora de `assets/` e `res/raw/` não é carregado pela WebView do app.
    let s = rodar(&[("docs/index.html", &fraca), (KT, "class T\n")]);
    assert!(s.criticas.is_empty());
}

#[test]
fn comentario_nao_acusa() {
    let s = rodar(&[(
        KT,
        "class T {\n // w.§AJI(Ponte(), \"x\")\n /* s.§SAFA(true)\n WebView.§WCD(true) */\n \
         val u = \"texto com §AJI( dentro\"\n}\n",
    )]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn mensagens_nos_cinco_idiomas() {
    let s = rodar(&[
        (
            KT,
            "class P { @JavascriptInterface fun a() {} }\nclass T {\n fun f(w: WebView) {\n  \
             w.§AJI(P(), \"N\")\n  w.§AJI(outro, \"M\")\n }\n}\n",
        ),
        (
            "app/src/main/assets/a.html",
            "<meta http-equiv='content-security-policy' content=\"script-src *\">",
        ),
    ]);
    assert_eq!(s.criticas.len(), 3, "{:?}", s.criticas);
    for c in &s.criticas {
        for i in [
            Idioma::En,
            Idioma::PtBr,
            Idioma::Es,
            Idioma::Fr,
            Idioma::ZhCn,
        ] {
            let t = c.evidencia.em(i);
            assert!(!t.is_empty() && !t.contains("android-webview."), "{t}");
        }
    }
}

/// O núcleo deixa a stack a cargo do `aplica` de um conector implementado: sem a stack Android, não roda.
#[test]
fn nao_aplica_sem_stack_android() {
    let d = TempDir::new().unwrap();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec![], vec![]);
    let ctx = Contexto {
        stacks: vec![Stack::Kotlin],
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    assert!(!AndroidWebview.aplica(&ctx));
}

/// M-4: anotações depois do `@JavascriptInterface` não tomam o lugar do nome do método.
#[test]
fn ponte_java_pula_anotacoes() {
    let s = rodar(&[(
        "app/src/main/java/x/Main.java",
        "package x;\nclass JsApi {\n  @JavascriptInterface\n  @SuppressWarnings(\"unused\")\n  public String segredo() { return \"\"; }\n}\n\
         class Main {\n  void f(WebView w) {\n    w.§AJI(new JsApi(), \"Api\");\n  }\n}\n",
    )]);
    let p = regras(&s, PONTE);
    assert_eq!(p.len(), 1, "{:?}", s.criticas);
    let e = en(p[0]);
    assert!(
        e.contains("segredo") && !e.contains("SuppressWarnings"),
        "{e}"
    );
}

/// M-5: a CSP comentada não conta, e `*` só pesa em `default-src`, `script-src`, `connect-src` e
/// `frame-src`.
#[test]
fn csp_comentada_e_estrela_fora_das_diretivas_de_codigo() {
    let comentada = "<html><head>\n<!-- <meta http-equiv=\"Content-Security-Policy\" content=\"default-src *\"> -->\n\
                     <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; img-src * data:\">\n</head></html>\n";
    let s = rodar(&[("app/src/main/assets/a.html", comentada)]);
    assert!(regras(&s, CSP).is_empty(), "{:?}", s.criticas);
    let script = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src *\">";
    let s = rodar(&[("app/src/main/assets/b.html", script)]);
    assert_eq!(regras(&s, CSP).len(), 1, "{:?}", s.criticas);
}

/// M-6: `BuildConfig.DEBUG_MENU` não é a guarda, e `== 0` com `FLAG_DEBUGGABLE` é negação.
#[test]
fn guarda_de_depuracao_exata() {
    for cond in [
        "BuildConfig.DEBUG_MENU_ENABLED",
        "0 == (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE)",
        "(applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0",
    ] {
        let src = format!(
            "class T {{\n  fun f() {{\n    if ({cond}) {{\n      WebView.§WCD(true)\n    }}\n  }}\n}}\n"
        );
        let s = rodar(&[(KT, &src)]);
        assert_eq!(regras(&s, DEPURACAO).len(), 1, "{cond}: {:?}", s.criticas);
    }
    let src = "class T {\n  fun f() {\n    if (0 != (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE)) {\n      \
               WebView.§WCD(true)\n    }\n  }\n}\n";
    assert!(regras(&rodar(&[(KT, src)]), DEPURACAO).is_empty());
}

/// M-1: Kotlin de 4 MB é varrido em tempo linear.
#[test]
fn kotlin_grande_e_linear() {
    let mut a = String::from("class T {\n fun f(s: WebSettings) {\n");
    let mut n = 0;
    // Já com os nomes reais: o arquivo final tem 4 MB (o teto de leitura do escopo é 5 MB).
    let linha_a = k("  s.§SAFA(true)\n");
    while a.len() < 4_000_000 {
        a.push_str(&linha_a);
        n += 1;
    }
    a.push_str(" }\n}\n");
    let (s, tempo) = rodar_medindo(&[(KT, &a)]);
    // Teto de 10 s: muito abaixo do comportamento quadrático anterior (mais de 120 s) e folgado
    // para runner de CI carregado (cerca de 1 s numa máquina livre, em build de teste).
    assert!(tempo.as_secs_f64() < 10.0, "{tempo:?}");
    assert_eq!(regras(&s, ARQUIVO).len(), n);
    let mut b = String::from("class U {\n fun g() {\n");
    let mut m = 0;
    let linha_b = k("  if (x) { WebView.§WCD(true) }\n");
    while b.len() < 4_000_000 {
        b.push_str(&linha_b);
        m += 1;
    }
    b.push_str(" }\n}\n");
    let (s, tempo) = rodar_medindo(&[("app/src/main/java/x/U.kt", &b)]);
    assert_eq!(regras(&s, DEPURACAO).len(), m);
    // Teto de 10 s: muito abaixo do comportamento quadrático anterior (mais de 120 s) e folgado
    // para runner de CI carregado (cerca de 1 s numa máquina livre, em build de teste).
    assert!(tempo.as_secs_f64() < 10.0, "{tempo:?}");
}

/// Muitas pontes com `this`: a classe é a última declarada antes de cada chamada, sem reler o arquivo.
#[test]
fn muitas_pontes_com_this_nao_releem_o_arquivo() {
    let codigo = format!(
        "class A {{\n  fun f() {{\n{}  }}\n}}\nclass B {{\n  fun g() {{ w.§AJI(this, \"b\") }}\n}}\n",
        "    w.§AJI(this, \"a\")\n".repeat(2000)
    );
    let (s, tempo) = rodar_medindo(&[("app/src/main/java/a/A.kt", &codigo)]);
    let p = regras(&s, PONTE);
    assert_eq!(p.len(), 2001);
    assert!(en(p[0]).contains("`A`"), "{}", en(p[0]));
    assert!(en(p[2000]).contains("`B`"), "{}", en(p[2000]));
    assert!(tempo.as_secs() < 3, "{tempo:?}");
}

/// Um objeto diferente em cada ponte: a resolução da classe tem teto por arquivo, e o que passa dele
/// continua acusado e vai para conferir à mão.
#[test]
fn muitos_objetos_distintos_na_ponte_tem_teto() {
    let pontes: String = (0..1500)
        .map(|i| format!("    w.§AJI(o{i}, \"a\")\n"))
        .collect();
    let codigo = format!("class A {{\n  fun f() {{\n{pontes}  }}\n}}\n");
    let (s, tempo) = rodar_medindo(&[("app/src/main/java/a/A.kt", &codigo)]);
    assert_eq!(regras(&s, PONTE).len(), 1500);
    assert_eq!(s.conferir_a_mao.len(), 1500);
    assert!(tempo.as_secs() < 3, "{tempo:?}");
}
