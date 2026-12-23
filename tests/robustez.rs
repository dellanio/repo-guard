//! Entradas corrompidas contra os leitores próprios. Cada caso parte de um conteúdo válido e curto
//! (semente), aplica mutações pseudoaleatórias de semente fixa e chama o leitor: não pode haver pânico
//! nem caso acima de `TETO`. Nenhuma ferramenta externa é chamada.
//!
//! Versão longa: `REPOGUARD_ROBUSTEZ_CASOS=<casos por semente> cargo test --test robustez -- --ignored
//! --nocapture`; `REPOGUARD_ROBUSTEZ_GRUPO=<nome>` roda um grupo só. A falha diz grupo, leitor, semente
//! e caso: o número do caso basta para repetir (a mutação só depende deles).

mod comum;

use base64::Engine as _;
use comum::android as a;
use comum::conteudo as c;
use comum::documentos as d;
use comum::midia as m;
use repoguard::area_temporaria::DonoDaArea;
use repoguard::conectores::actions::workflow;
use repoguard::conectores::android_artifact::{artefato, axml, der, manifesto, proto, versao};
use repoguard::conectores::android_build::gradle;
use repoguard::conectores::cadeia;
use repoguard::conectores::conteudo_github::coleta::{Limites, coletar};
use repoguard::conectores::dependencies::ecossistemas;
use repoguard::conectores::github::alvo::Alvo as Alvo_;
use repoguard::conectores::github::api::Api;
use repoguard::conectores::github::http::{Resposta, Token};
use repoguard::conectores::licenses::dependencias;
use repoguard::conectores::metadados::formatos;
use repoguard::conectores::{
    AndroidBuild, AndroidManifesto, AndroidPipeline, AndroidWebview, ArquivosProibidos,
    CadeiaDeSuprimentos, DadosPessoais, Higiene, IgnoresSoltos, Licenses, Metadados, PadraoSeguro,
    Privacidade, RastroIa, TextoInvisivel,
};
use repoguard::config::{self, ConfigProjeto};
use repoguard::escopo::Escopo;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, Validador};
use std::io::{Cursor, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Teto por caso, em debug. Folgado: um caso normal leva milissegundos.
const TETO: Duration = Duration::from_secs(10);
/// Tamanho máximo de uma entrada mutada.
const MAXIMO: usize = 64 << 10;
/// Casos por semente na versão curta.
const CASOS: u64 = 200;

// ---- gerador e mutações ----------------------------------------------------------------------

struct Gerador(u64);

impl Gerador {
    fn novo(grupo: &str, semente: usize, caso: u64) -> Gerador {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for b in grupo.bytes() {
            x = (x ^ u64::from(b)).wrapping_mul(0x100_0000_01B3);
        }
        let mut g = Gerador(x ^ ((semente as u64) << 48) ^ caso);
        g.proximo();
        g
    }

    fn proximo(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 ^ (self.0 >> 29)) >> 11
    }

    /// Valor em `0..n` (`0` quando `n` é zero).
    fn ate(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.proximo() % n as u64) as usize
        }
    }
}

const ESPECIAIS: &[&[u8]] = &[
    b"\0",
    b"{",
    b"}",
    b"[",
    b"]",
    b"(",
    b")",
    b"<",
    b">",
    b"\"",
    b"'",
    b"`",
    b"&",
    b"*",
    b"\\",
    b"/*",
    b"*/",
    b"//",
    b"<!--",
    b"-->",
    b"<<",
    b"$",
    b"${{",
    b"%",
    b"@",
    b":",
    b"- ",
    b"=",
    b"\n",
    b"\r",
    b"\t",
    b" ",
    b"#",
    b"|",
    b">-",
    b"!!",
    b"\xFF",
    b"\xFF\xFF\xFF\xFF",
    b"\x7F\xFF\xFF\xFF",
    b"\0\0\0\0",
    b"\xFF\xFE",
    b"\xEF\xBB\xBF",
    b"\xC3",
    b"\xC3\xA9",
    b"\xF0\x9F\x92\xA9",
    b"\"\"\"",
    b"<![CDATA[",
    b"<!DOCTYPE",
    b"&a;",
    b"endstream",
    b" obj",
];

fn mutar(g: &mut Gerador, original: &[u8]) -> Vec<u8> {
    let mut v = original.to_vec();
    for _ in 0..1 + g.ate(6) {
        let i = g.ate(v.len() + 1);
        let resto = v.len() - i;
        match g.ate(7) {
            0 => v.truncate(i),
            1 => {
                for _ in 0..1 + g.ate(8) {
                    let j = g.ate(v.len());
                    if let Some(b) = v.get_mut(j) {
                        *b = g.proximo() as u8;
                    }
                }
            }
            2 => {
                let e = ESPECIAIS[g.ate(ESPECIAIS.len())];
                v.splice(i..i, e.iter().copied());
            }
            // Sobrescreve sem deslocar: campos de tamanho e de offset dos formatos binários.
            3 => {
                let e = ESPECIAIS[g.ate(ESPECIAIS.len())];
                for (k, b) in e.iter().enumerate() {
                    if let Some(d) = v.get_mut(i + k) {
                        *d = *b;
                    }
                }
            }
            4 => {
                v.drain(i..i + g.ate(resto.min(64) + 1));
            }
            // Repete um trecho (ou um especial) muitas vezes: aninhamento e custo quadrático.
            _ => {
                let trecho = if g.ate(2) == 0 && resto > 0 {
                    v[i..i + 1 + g.ate(resto.min(48))].to_vec()
                } else {
                    ESPECIAIS[g.ate(ESPECIAIS.len())].to_vec()
                };
                let cabe = MAXIMO.saturating_sub(v.len()) / trecho.len();
                let vezes = (1usize << g.ate(15)).min(cabe);
                v.splice(i..i, trecho.repeat(vezes));
            }
        }
        v.truncate(MAXIMO);
    }
    v
}

// ---- execução --------------------------------------------------------------------------------

type Leitor = Arc<dyn Fn(&[u8]) -> usize + Send + Sync>;

/// Uma semente e o leitor dela. O leitor devolve quantos itens leu (0 = não chegou a ler nada).
struct Alvo {
    nome: &'static str,
    semente: Vec<u8>,
    ler: Leitor,
}

fn alvo(
    nome: &'static str,
    semente: impl Into<Vec<u8>>,
    ler: impl Fn(&[u8]) -> usize + Send + Sync + 'static,
) -> Alvo {
    Alvo {
        nome,
        semente: semente.into(),
        ler: Arc::new(ler),
    }
}

/// Roda um caso numa thread com o nome dele (um estouro de pilha aborta e mostra o nome).
fn um_caso(rotulo: String, ler: Leitor, bytes: Vec<u8>) -> usize {
    let (tx, rx) = mpsc::channel();
    let t = std::thread::Builder::new()
        .name(rotulo.clone())
        .spawn(move || {
            let _ = tx.send(ler(&bytes));
        })
        .expect("criar a thread do caso");
    let ini = Instant::now();
    match rx.recv_timeout(TETO) {
        Ok(n) => {
            assert!(ini.elapsed() <= TETO, "caso lento: {rotulo}");
            n
        }
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("caso acima de {TETO:?}: {rotulo}"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let p = t.join().expect_err("a thread terminou sem resposta");
            let texto = p
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| p.downcast_ref::<&str>().copied())
                .unwrap_or("sem mensagem");
            panic!("pânico: {rotulo}: {texto}");
        }
    }
}

/// Primeiro cada semente intacta (tem de ler algo: prova que o caso alcança o leitor), depois `casos`
/// mutações de cada uma.
fn rodar(grupo: &str, alvos: Vec<Alvo>, casos: u64) {
    let ini = Instant::now();
    for (s, alvo) in alvos.iter().enumerate() {
        let rotulo =
            |caso: u64| format!("grupo={grupo} leitor={} semente={s} caso={caso}", alvo.nome);
        let lidos = um_caso(rotulo(0), alvo.ler.clone(), alvo.semente.clone());
        assert!(lidos > 0, "a semente intacta não foi lida: {}", rotulo(0));
        let mut pior = (Duration::ZERO, 0);
        for caso in 1..=casos {
            let mut g = Gerador::novo(grupo, s, caso);
            let bytes = mutar(&mut g, &alvo.semente);
            let t = Instant::now();
            um_caso(rotulo(caso), alvo.ler.clone(), bytes);
            pior = pior.max((t.elapsed(), caso));
        }
        if casos > CASOS {
            eprintln!("{} pior={:?} (caso {})", rotulo(casos), pior.0, pior.1);
        }
    }
    eprintln!("robustez {grupo}: {:?}", ini.elapsed());
}

// ---- validadores sobre uma pasta temporária ---------------------------------------------------

fn gravar(raiz: &Path, rel: &str, bytes: &[u8]) {
    let p = raiz.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

fn contexto(raiz: &Path, mut arquivos: Vec<String>) -> Contexto {
    arquivos.sort();
    let escopo = Escopo::para_teste(raiz.to_path_buf(), arquivos, vec![]);
    Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

/// Grava `rel` com os bytes do caso (mais os `fixos`) numa pasta própria e roda os validadores.
/// Devolve a soma de itens varridos e de achados.
fn validar(
    bytes: &[u8],
    rel: &str,
    fixos: &[(&str, &str)],
    validadores: &[&dyn Validador],
) -> usize {
    let d = tempfile::tempdir().unwrap();
    let mut arquivos = vec![rel.to_string()];
    gravar(d.path(), rel, bytes);
    for (r, c) in fixos.iter().filter(|(r, _)| *r != rel) {
        gravar(d.path(), r, c.as_bytes());
        arquivos.push(r.to_string());
    }
    let ctx = contexto(d.path(), arquivos);
    let mut n = 0;
    for v in validadores {
        if v.aplica(&ctx)
            && let Ok(s) = v.executar(&ctx)
        {
            n += s.cobertura.itens_varridos as usize + s.criticas.len();
        }
    }
    n
}

// ---- grupos -----------------------------------------------------------------------------------

fn grupo_config() -> Vec<Alvo> {
    fn carregar(b: &[u8]) -> usize {
        let d = tempfile::tempdir().unwrap();
        gravar(d.path(), ".repoguard.yml", b);
        let cfg = config::carregar_config(d.path()).is_ok();
        let _ = config::idioma_do_repo(d.path());
        usize::from(cfg)
    }
    fn lista(b: &[u8]) -> usize {
        let d = tempfile::tempdir().unwrap();
        gravar(d.path(), "lista.yml", b);
        match config::carregar_denylist_de(&d.path().join("lista.yml")) {
            Ok(Some(l)) => usize::from(repoguard::denylist::compilar(&l).is_ok()),
            _ => 0,
        }
    }
    vec![
        alvo(
            "repoguard.yml",
            "language: en\nprofile: standard\ndisabled: [hygiene]\nignored:\n  - \"docs/**\"\nwaivers:\n  - id: actions.unpinned-action\n    file: a.yml\n    line: 3\n    line_hash: abc\n    reason: motivo de teste\n    author: Teste\n    expires_on: 2030-01-01\n",
            carregar,
        ),
        alvo(
            "repoguard.yml vazio",
            "ignored: &a [x, y]\nprofile: standard\ngithub: {repo: dono/app}\n",
            carregar,
        ),
        alvo(
            "denylist",
            "literals:\n  - termo-interno\nregex:\n  - \"int-[0-9]+\"\nallowed_git_emails:\n  - a@exemplo.invalid\n",
            lista,
        ),
        alvo("yaml", "a: &x [1, 2]\nb: *x\nc: {d: e}\n", |b| {
            let t = String::from_utf8_lossy(b);
            usize::from(repoguard::yaml::ler::<serde_yaml_ng::Value>(&t).is_ok())
        }),
    ]
}

const WORKFLOW: &str = "name: ci\non:\n  pull_request_target:\n    types: [opened]\n  workflow_run:\n    workflows: [a]\npermissions: write-all\nenv: &e\n  A: b\njobs:\n  t:\n    runs-on: [self-hosted, linux]\n    env: *e\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: |\n          echo \"${{ github.event.issue.title }}\"\n  r:\n    uses: o/r/.github/workflows/x.yml@main\n    secrets: inherit\n";

fn grupo_workflow() -> Vec<Alvo> {
    fn ler(rel: &'static str) -> impl Fn(&[u8]) -> usize {
        move |b| {
            let t = String::from_utf8_lossy(b);
            let analise = workflow::analisar(rel, &t);
            let chaves = workflow::linhas_das_chaves(&t).len();
            let (c, m) = workflow::regras_proprias(rel, &t);
            drop(analise);
            chaves + c.len() + m.len()
        }
    }
    vec![
        alvo("workflow", WORKFLOW, ler(".github/workflows/ci.yml")),
        alvo(
            "action.yml",
            "name: a\ninputs:\n  x: {required: true}\nruns:\n  using: composite\n  steps:\n    - uses: o/r@v1\n    - run: echo ${{ inputs.x }}\n      shell: bash\n",
            ler("action.yml"),
        ),
    ]
}

const GRADLE_KTS: &str = "plugins {\n    id(\"com.android.application\")\n}\nandroid {\n    namespace = \"a.b\"\n    compileSdk = 35\n    defaultConfig {\n        applicationId = \"a.b\"\n        targetSdk = 34\n        versionCode = 3\n        versionName = \"1.0.${3}\"\n    }\n    signingConfigs {\n        create(\"release\") {\n            storeFile = file(\"k.jks\")\n            storePassword = \"valor-de-teste\"\n            keyPassword = System.getenv(\"X\") ?: \"\"\"y\"\"\"\n        }\n    }\n    buildTypes {\n        getByName(\"release\") {\n            isMinifyEnabled = false\n            isDebuggable = true\n            // comentário { \"\n        }\n    }\n}\ndependencies {\n    implementation(\"com.google.firebase:firebase-analytics:21.0.0\")\n}\n";
const GRADLE: &str = "apply plugin: 'com.android.application'\nandroid {\n  compileSdkVersion 34\n  defaultConfig { targetSdkVersion 33; versionCode 9; versionName '1.0' }\n  buildTypes { release { minifyEnabled true /* x */ } }\n}\n";
const MANIFESTO: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" xmlns:tools=\"http://schemas.android.com/tools\">\n  <uses-permission android:name=\"android.permission.CAMERA\"/>\n  <application android:allowBackup=\"true\" android:debuggable=\"false\" android:usesCleartextTraffic=\"true\" android:networkSecurityConfig=\"@xml/nsc\">\n    <!-- c -->\n    <activity android:name=\".A\" android:exported=\"true\">\n      <intent-filter><action android:name=\"android.intent.action.VIEW\"/><data android:scheme=\"x\"/></intent-filter>\n    </activity>\n    <provider android:name=\".P\" android:authorities=\"a\" android:exported=\"true\" android:grantUriPermissions=\"true\"/>\n  </application>\n</manifest>\n";

const APP_GRADLE: &str = "app/build.gradle.kts";
const APP_MANIFESTO: &str = "app/src/main/AndroidManifest.xml";

fn validar_android(bytes: &[u8], rel: &str) -> usize {
    validar(
        bytes,
        rel,
        &[(APP_GRADLE, GRADLE_KTS), (APP_MANIFESTO, MANIFESTO)],
        &[
            &AndroidBuild,
            &AndroidManifesto,
            &AndroidPipeline,
            &AndroidWebview,
            &Privacidade,
        ],
    )
}

fn leitor_gradle(b: &[u8]) -> usize {
    let t = String::from_utf8_lossy(b);
    let arquivo = gradle::Arquivo::novo(&t);
    let _ = gradle::target_sdk(&arquivo);
    let _ = arquivo.tipo();
    let (c, n) = versao::ler_default_config(&t);
    gradle::atribuicoes_de_target(&arquivo).len()
        + usize::from(c.is_some())
        + usize::from(n.is_some())
}

fn grupo_android() -> Vec<Alvo> {
    vec![
        alvo("gradle kts", GRADLE_KTS, leitor_gradle),
        alvo("gradle groovy", GRADLE, leitor_gradle),
        alvo("validadores com build.gradle.kts", GRADLE_KTS, |b| {
            validar_android(b, APP_GRADLE)
        }),
        alvo("validadores com AndroidManifest.xml", MANIFESTO, |b| {
            validar_android(b, APP_MANIFESTO)
        }),
        alvo(
            "network security config",
            "<network-security-config><base-config cleartextTrafficPermitted=\"true\"><trust-anchors><certificates src=\"user\"/></trust-anchors></base-config></network-security-config>",
            |b| validar_android(b, "app/src/main/res/xml/nsc.xml"),
        ),
        alvo(
            "webview",
            "package a.b\nclass A {\n  fun f(w: WebView) {\n    w.settings.javaScriptEnabled = true\n    w.settings.allowUniversalAccessFromFileURLs = true\n    w.addJavascriptInterface(this, \"x\")\n    w.loadUrl(\"file:///android_asset/a.html\") // \"\n  }\n}\n",
            |b| validar_android(b, "app/src/main/java/a/b/A.kt"),
        ),
        alvo(
            "html embarcado",
            "<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src *\"></head><body><script src=\"a.js\"></script></body></html>\n",
            |b| validar_android(b, "app/src/main/assets/a.html"),
        ),
    ]
}

fn dependencia(bytes: &[u8], rel: &'static str) -> usize {
    let plano = ecossistemas::planejar(&[rel.to_string()], &|_| Some(bytes.to_vec()));
    drop(plano);
    validar(bytes, rel, &[], &[&Licenses, &PadraoSeguro_]) + 1
}

/// `secure-defaults` sem o Opengrep: só os leitores de configuração.
struct PadraoSeguro_;

impl Validador for PadraoSeguro_ {
    fn id(&self) -> &'static str {
        PadraoSeguro.id()
    }
    fn aplica(&self, ctx: &Contexto) -> bool {
        PadraoSeguro.aplica(ctx)
    }
    fn executar(
        &self,
        ctx: &Contexto,
    ) -> Result<repoguard::validador::SaidaValidador, repoguard::i18n::Msg> {
        PadraoSeguro.executar_com(ctx, None)
    }
}

fn grupo_dependencias() -> Vec<Alvo> {
    macro_rules! dep {
        ($rel:literal, $conteudo:expr) => {
            alvo($rel, $conteudo, |b| dependencia(b, $rel))
        };
    }
    vec![
        dep!(
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"00\"\ndependencies = [\"b\"]\n"
        ),
        dep!(
            "Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"1.0.0\"\nlicense = \"MIT OR Apache-2.0\"\n\n[dependencies]\nb = { version = \"1\", default-features = false }\n\n[profile.release]\noverflow-checks = false\n"
        ),
        dep!(
            "package-lock.json",
            "{\"name\":\"a\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"a\",\"license\":\"MIT\"},\"node_modules/b\":{\"version\":\"1.0.0\",\"license\":\"GPL-3.0-only\"}}}\n"
        ),
        dep!(
            "package.json",
            "{\"name\":\"a\",\"license\":\"(MIT OR Apache-2.0)\",\"dependencies\":{\"b\":\"^1.0.0\"}}\n"
        ),
        dep!(
            "composer.lock",
            "{\"packages\":[{\"name\":\"a/b\",\"version\":\"1.0.0\",\"license\":[\"MIT\"]}],\"packages-dev\":[]}\n"
        ),
        dep!(
            "pom.xml",
            "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version><properties><v>2.0</v></properties><licenses><license><name>Apache License, Version 2.0</name></license></licenses><dependencies><dependency><groupId>c</groupId><artifactId>d</artifactId><version>${v}</version></dependency></dependencies></project>\n"
        ),
        dep!(
            "gradle.lockfile",
            "# comentario\na.b:c:1.0=compileClasspath,runtimeClasspath\nempty=\n"
        ),
        dep!(
            "requirements.txt",
            "a==1.0 \\\n    --hash=sha256:00\nb>=2 ; python_version < \"3\"\n-r outro.txt\n"
        ),
        dep!(
            "LICENSE",
            "MIT License\n\nCopyright (c) 2030 Teste\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\n"
        ),
        alvo(
            "licencas npm",
            "{\"lockfileVersion\":3,\"packages\":{\"node_modules/b\":{\"version\":\"1.0.0\",\"license\":\"MIT\"}}}",
            |b| dependencias::licencas_npm(b).map_or(0, |v| v.len()),
        ),
    ]
}

fn validar_configuracao(bytes: &[u8], rel: &'static str) -> usize {
    validar(bytes, rel, &[], &[&PadraoSeguro_])
}

fn grupo_configuracao() -> Vec<Alvo> {
    macro_rules! conf {
        ($rel:literal, $conteudo:expr) => {
            alvo($rel, $conteudo, |b| validar_configuracao(b, $rel))
        };
    }
    vec![
        conf!(
            "nginx.conf",
            "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1 TLSv1.3;\n    include conf.d/*.conf;\n    autoindex on;\n  }\n}\n"
        ),
        conf!(
            "httpd.conf",
            "<VirtualHost *:443>\n  SSLProtocol all -SSLv3\n  Options +Indexes \\\n    FollowSymLinks\n</VirtualHost>\n"
        ),
        conf!(
            "haproxy.cfg",
            "global\n  ssl-default-bind-options ssl-min-ver TLSv1.0\nfrontend f\n  bind :443 ssl crt a.pem\n"
        ),
        conf!(
            "Caddyfile",
            "{\n  admin off\n}\nexemplo.invalid {\n  tls {\n    protocols tls1.0 tls1.3\n  }\n  file_server browse\n}\n"
        ),
        conf!(
            "traefik.toml",
            "[api]\n  insecure = true\n[tls.options.default]\n  minVersion = \"VersionTLS10\"\n"
        ),
        conf!(
            "traefik.yml",
            "api:\n  insecure: true\ntls:\n  options:\n    default:\n      minVersion: VersionTLS10\n"
        ),
        conf!(
            "go.mod",
            "module a\n\ngo 1.22\n\ngodebug (\n  tls10server=1\n)\n"
        ),
    ]
}

fn chunk_png(tipo: &[u8; 4], dados: &[u8]) -> Vec<u8> {
    let mut v = (dados.len() as u32).to_be_bytes().to_vec();
    v.extend(tipo);
    v.extend(dados);
    v.extend([0; 4]);
    v
}

fn comprimir(b: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(b).unwrap();
    z.finish().unwrap()
}

const XMP: &str = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF><rdf:Description xmp:CreatorTool=\"t\"><dc:creator><rdf:Seq><rdf:li>Teste &amp; Cia</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>";

/// TIFF (little-endian) com um autor e um IFD de GPS.
fn exif() -> Vec<u8> {
    let mut t = b"II*\0".to_vec();
    t.extend(8u32.to_le_bytes());
    let entrada = |t: &mut Vec<u8>, tag: u16, tipo: u16, n: u32, valor: u32| {
        t.extend(tag.to_le_bytes());
        t.extend(tipo.to_le_bytes());
        t.extend(n.to_le_bytes());
        t.extend(valor.to_le_bytes());
    };
    // IFD0 em 8: 2 entradas, termina em 38. Autor em 38..44, GPS em 44.
    t.extend(2u16.to_le_bytes());
    entrada(&mut t, 0x013B, 2, 6, 38);
    entrada(&mut t, 0x8825, 4, 1, 44);
    t.extend(0u32.to_le_bytes());
    t.extend(b"Teste\0");
    // IFD de GPS em 44: 2 entradas, termina em 74, onde começam os racionais.
    t.extend(2u16.to_le_bytes());
    entrada(&mut t, 0x0001, 2, 2, u32::from(b'S'));
    entrada(&mut t, 0x0002, 5, 3, 74);
    t.extend(0u32.to_le_bytes());
    for x in [23u32, 1, 33, 1, 0, 1] {
        t.extend(x.to_le_bytes());
    }
    t
}

fn metadado(bytes: &[u8], rel: &'static str) -> usize {
    let f = formatos::formato(rel).expect("formato conhecido");
    let n = formatos::ler(f, bytes).map_or(0, |v| v.len());
    n + validar(bytes, rel, &[], &[&Metadados])
}

fn grupo_metadados() -> Vec<Alvo> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend(chunk_png(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
    png.extend(chunk_png(b"tEXt", b"Author\0Teste"));
    png.extend(chunk_png(
        b"zTXt",
        &[b"Comment\0\0".as_slice(), &comprimir(b"texto")].concat(),
    ));
    png.extend(chunk_png(
        b"iTXt",
        &[b"XML:com.adobe.xmp\0\0\0\0\0".as_slice(), XMP.as_bytes()].concat(),
    ));
    png.extend(chunk_png(b"eXIf", &exif()));
    png.extend(chunk_png(b"IEND", &[]));

    let mut jpeg = vec![0xFF, 0xD8];
    for dados in [
        [b"Exif\0\0".as_slice(), &exif()].concat(),
        [b"http://ns.adobe.com/xap/1.0/\0".as_slice(), XMP.as_bytes()].concat(),
    ] {
        jpeg.extend([0xFF, 0xE1]);
        jpeg.extend(((dados.len() + 2) as u16).to_be_bytes());
        jpeg.extend(dados);
    }
    jpeg.extend([
        0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x12, 0xFF, 0x00, 0xFF, 0xD9,
    ]);

    let mut webp = b"WEBP".to_vec();
    for (tipo, dados) in [(b"EXIF", exif()), (b"XMP ", XMP.as_bytes().to_vec())] {
        webp.extend(tipo);
        webp.extend((dados.len() as u32).to_le_bytes());
        webp.extend(&dados);
        if dados.len() % 2 == 1 {
            webp.push(0);
        }
    }
    let webp = [
        b"RIFF".as_slice(),
        &(webp.len() as u32).to_le_bytes(),
        &webp,
    ]
    .concat();

    let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Title (a \\(b\\) c) /Author 4 0 R >>\nendobj\n4 0 obj\n<FEFF0054>\nendobj\n".to_vec();
    let fluxo = comprimir(XMP.as_bytes());
    pdf.extend(
        format!(
            "2 0 obj\n<< /Type /Metadata /Subtype /XML /Filter /FlateDecode /Length {} >>\nstream\n",
            fluxo.len()
        )
        .into_bytes(),
    );
    pdf.extend(&fluxo);
    pdf.extend(b"\nendstream\nendobj\n");
    let objetos = comprimir(b"5 0 << /Author (Teste) >>");
    pdf.extend(
        format!(
            "3 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length {} >>\nstream\n",
            objetos.len()
        )
        .into_bytes(),
    );
    pdf.extend(&objetos);
    pdf.extend(b"\nendstream\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%EOF\n");

    let entrada = m::caixa(b"avc1", &[0; 8]);
    let stsd = m::caixa(b"stsd", &[&[0, 0, 0, 0, 0, 0, 0, 1][..], &entrada].concat());
    let sony = b"\0\0\0\0<Device modelName=\"a\" serialNo='1'/><Creator name=\"b\"/>";
    let filme = m::video(&[
        m::pai(
            b"udta",
            &[
                m::texto_udta(b"\xA9xyz", "-23.5505-046.6333/"),
                m::texto_udta(b"\xA9ART", "Teste"),
                m::caixa(
                    b"loci",
                    b"\0\0\0\0\x15\xC7a\0\0\0\x01\0\0\0\x02\0\0\0\0\0\0",
                ),
                m::meta_iso(&[m::pai(b"ilst", &[m::item(b"\xA9mod", "Teste")])]),
                vec![0; 4],
            ],
        ),
        m::pai(
            b"trak",
            &[m::meta_chaves(&[("com.apple.quicktime.make", "Teste")])],
        ),
        m::uuid_xmp(XMP),
        m::pai(
            b"trak",
            &[m::pai(
                b"mdia",
                &[m::pai(b"minf", &[m::pai(b"stbl", &[stsd])])],
            )],
        ),
        m::meta_iso(&[m::caixa(b"xml ", sony)]),
        m::pai(b"udta", &[m::caixa(b"auth", b"\0\0\0\0\x15\xC7Jo\0")]),
    ]);
    let mov = [
        m::caixa(b"wide", &[]),
        m::caixa_64(b"mdat", &[7; 16]),
        filme.clone(),
    ]
    .concat();
    let itens = [m::item_exif(&exif()), m::item_xmp(XMP)];
    // Foto em movimento: o vídeo vai no `mpvd`, depois da foto.
    let com_video = [m::heif(b"heic", &itens, 0), m::caixa(b"mpvd", &filme)].concat();

    let casa = ["file:///ho", "me/maria/a"].concat();
    let rels = format!(
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <Relationship Type=\"{}\" Target=\"word/document.xml\"/>\
         <Relationship Type=\"a/metadata/core-properties\" Target=\"docProps/core.xml\"/>\
         <Relationship Type=\"t\" Target=\"{casa}\"/></Relationships>",
        d::REL_DOCUMENTO
    );
    let core = d::core("Teste", "Outra");
    let comentarios = d::parte(d::NS_W, "<n:comment n:author=\"Teste\"/>");
    let docx = d::ooxml(&[
        ("_rels/.rels", &rels),
        ("docProps/core.xml", &core),
        ("word/comments.xml", &comentarios),
    ]);
    let autores = d::parte(d::NS_S, "<n:authors><n:author>Teste</n:author></n:authors>");
    let xlsx = d::ooxml_bytes(
        &[
            ("xl/comments1.xml", autores.as_bytes()),
            ("xl/media/a.png", &png),
        ],
        false,
    );
    let meta = d::odf_xml("<dc:creator>Teste</dc:creator>");
    let conteudo = d::odf_xml(&format!("<text:a xlink:href=\"{casa}\">x</text:a>"));
    let odt = d::odf(&[("meta.xml", &meta), ("content.xml", &conteudo)]);

    // As imagens vão nas saídas e nos anexos, em Base64.
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let ipynb = format!(
        "{{\"cells\":[{{\"outputs\":[{{\"data\":{{\"image/png\":\"{}\",\"image/jpeg\":[\"{}\"]}}}}]}},\
         {{\"attachments\":{{\"a\":{{\"application/pdf\":\"{}\"}}}}}}],\
         \"metadata\":{{\"authors\":[{{\"name\":\"Teste\"}}]}},\"nbformat\":4}}",
        b64(&png),
        b64(&jpeg),
        b64(&pdf)
    )
    .into_bytes();

    vec![
        alvo("ipynb", ipynb, |b| metadado(b, "a.ipynb")),
        alvo("mp4", filme.clone(), |b| metadado(b, "a.mp4")),
        alvo("mov", mov, |b| metadado(b, "a.mov")),
        alvo("m4a", filme, |b| metadado(b, "a.m4a")),
        alvo("heic", m::heif(b"heic", &itens, 0), |b| {
            metadado(b, "a.heic")
        }),
        alvo("avif", m::heif(b"avif", &itens, 1), |b| {
            metadado(b, "a.avif")
        }),
        alvo("foto em movimento", com_video, |b| metadado(b, "a.heic")),
        alvo("docx", docx, |b| metadado(b, "a.docx")),
        alvo("xlsx", xlsx, |b| metadado(b, "a.xlsx")),
        alvo("odt", odt, |b| metadado(b, "a.odt")),
        alvo("png", png, |b| metadado(b, "a.png")),
        alvo("jpeg", jpeg, |b| metadado(b, "a.jpg")),
        alvo("webp", webp, |b| metadado(b, "a.webp")),
        alvo("pdf", pdf, |b| metadado(b, "a.pdf")),
    ]
}

fn validar_texto(bytes: &[u8], rel: &'static str) -> usize {
    let _ = repoguard::texto_utf16::para_utf8(bytes);
    validar(
        bytes,
        rel,
        &[],
        &[
            &DadosPessoais,
            &RastroIa,
            &Higiene,
            &ArquivosProibidos,
            &IgnoresSoltos,
            &TextoInvisivel,
        ],
    )
}

fn grupo_texto() -> Vec<Alvo> {
    let frase = "contato: a@exemplo.invalid\n// nota\n<<<<<<< x\nTODO: nada\n# coding: x\n";
    let utf16 = |le: bool| -> Vec<u8> {
        std::iter::once(0xFEFFu16)
            .chain(frase.encode_utf16())
            .flat_map(|u| if le { u.to_le_bytes() } else { u.to_be_bytes() })
            .collect()
    };
    let invisivel = "a\u{202E}b\u{200D}c \u{1F3F4}\u{E0067}\u{E0062}\u{E007F} x\u{FE00}\u{FE01}\n";
    vec![
        alvo("invisiveis", invisivel, |b| validar_texto(b, "a.rs")),
        alvo("utf-8", frase, |b| validar_texto(b, "a.txt")),
        alvo("utf-16 le", utf16(true), |b| validar_texto(b, "a.txt")),
        alvo("utf-16 be", utf16(false), |b| validar_texto(b, "a.ps1")),
        alvo("gitignore", "target/\n!x\n*\n**/a[0-9]\n", |b| {
            validar_texto(b, ".gitignore")
        }),
    ]
}

fn pacotes<E>(r: Result<Vec<cadeia::pacote::Pacote>, E>) -> usize {
    r.map_or(0, |v| v.len())
}

/// Cada leitor de arquivo do `supply-chain`, direto e pelo conector.
fn grupo_cadeia() -> Vec<Alvo> {
    macro_rules! arq {
        ($nome:literal, $rel:literal, $conteudo:expr, $leitor:expr) => {
            alvo($nome, $conteudo, |b| {
                let ler: fn(&[u8]) -> usize = $leitor;
                ler(b) + validar(b, $rel, &[], &[&CadeiaDeSuprimentos])
            })
        };
    }
    let commit = "0123456789abcdef0123456789abcdef01234567";
    vec![
        arq!(
            "npm",
            "package-lock.json",
            "{\"lockfileVersion\":3,\"packages\":{\"\":{\"dependencies\":{\"b\":\"u/b\"}},\"node_modules/b\":{\"resolved\":\"git+ssh://git@h.invalid/u/b.git#main\",\"hasInstallScript\":true}}}",
            |b| pacotes(cadeia::npm::ler_npm(b))
        ),
        arq!(
            "pnpm",
            "pnpm-lock.yaml",
            "lockfileVersion: '6.0'\npackages:\n  /@a/b@1.0.0(c@1):\n    resolution: {integrity: sha512-x, tarball: https://h.invalid/b.tgz}\n    requiresBuild: true\n  c@1.0.0:\n    resolution: {type: git, repo: git://h.invalid/c, commit: x}\n",
            |b| pacotes(cadeia::npm::ler_pnpm(b))
        ),
        arq!(
            "cargo",
            "Cargo.lock",
            format!(
                "[[package]]\nname = \"a\"\nversion = \"1\"\nsource = \"git+https://h.invalid/a#{commit}\"\n[metadata]\n\"checksum a 1 (x)\" = \"<none>\"\n"
            ),
            |b| pacotes(cadeia::outros::ler_cargo(b))
        ),
        arq!(
            "composer",
            "composer.lock",
            "{\"packages\":[{\"name\":\"a/b\",\"dist\":{\"type\":\"zip\",\"url\":\"https://h.invalid/a.zip\",\"shasum\":\"\",\"reference\":\"x\"},\"source\":{\"type\":\"git\",\"url\":\"git@h.invalid:a/b.git\"}}],\"packages-dev\":[]}",
            |b| pacotes(cadeia::outros::ler_composer(b))
        ),
        arq!(
            "pip",
            "requirements.txt",
            "--index-url=https://u:${T}@h.invalid/s\n-r outro.txt\na[x]==1.0 ; python_version > \"3\" \\\n  --hash=sha256:00\nb @ git+https://h.invalid/b@v1#egg=b\n-e .\n--trusted-host h.invalid:80\n",
            |b| pacotes(cadeia::outros::ler_requirements(b)) + cadeia::outros::inclusoes(b).len()
        ),
        arq!(
            "gradle",
            "build.gradle.kts",
            "repositories {\n  maven { url = uri(\"https://u:$t@h.invalid/x\") ; isAllowInsecureProtocol = true }\n  maven(url = repo) /* c */\n  ivy { url '$rootDir/r' }\n}\npublishing.repositories.maven(\"x\")\n",
            |b| cadeia::gradle::repositorios(&String::from_utf8_lossy(b)).len()
        ),
        arq!(
            "wrapper",
            "gradle/wrapper/gradle-wrapper.properties",
            "# c\ndistributionUrl=https\\://u\\:s@h.invalid/g.zip\ndistribution\\u0053ha256Sum \\\n  00\n",
            |b| usize::from(cadeia::gradle::ler_wrapper(&String::from_utf8_lossy(b)).is_ok())
        ),
        arq!(
            "package.json",
            "package.json",
            "{\"scripts\":{\"postinstall\":\"node x.js\",\"test\":\"t\"}}",
            |_| 0
        ),
    ]
}

/// Lê o artefato e devolve o que saiu dele.
fn ler_artefato(b: &[u8], tipo: artefato::Tipo) -> usize {
    usize::from(artefato::ler(Cursor::new(b), b.len() as u64, tipo).leu_algo())
}

fn grupo_artefato() -> Vec<Alvo> {
    let m = a::manifesto(Some(true), Some(false));
    let axml_valido = a::axml(&m, false);
    let proto_valido = a::proto_manifesto(&m);
    let cert = a::certificado("Teste", "Teste");
    vec![
        alvo("apk", a::apk(&m, "Teste", true, true), |b| {
            ler_artefato(b, artefato::Tipo::Apk)
        }),
        alvo("aab", a::aab(&m, "Teste"), |b| {
            ler_artefato(b, artefato::Tipo::Aab)
        }),
        // O CRC do ZIP barra quase toda mutação de dentro: os leitores internos vão também direto.
        alvo("axml", axml_valido.clone(), |b| {
            axml::ler_axml(b).map_or(0, |e| {
                let _ = manifesto::manifesto_de(&e);
                e.len()
            })
        }),
        alvo("axml dentro de apk", axml_valido, |b| {
            let z = a::zip_deflate(&[("AndroidManifest.xml", b)]);
            ler_artefato(&z, artefato::Tipo::Apk)
        }),
        alvo("proto", proto_valido, |b| {
            proto::ler_xml_proto(b).map_or(0, |e| {
                let _ = manifesto::manifesto_de(&e);
                e.len()
            })
        }),
        alvo("certificado", cert.clone(), |b| {
            der::ler_certificado(b).map_or(0, |c| {
                let _ = (c.subject_texto(), c.issuer_texto(), c.e_debug());
                1
            })
        }),
        alvo("pkcs7", a::pkcs7(&[cert]), |b| {
            der::certificados_pkcs7(b).map_or(0, |v| v.len())
        }),
    ]
}

// ---- github content: o que estranhos escreveram --------------------------------------------------

/// Coleta um repositório falso preparado por `com` e devolve quantas partes foram gravadas.
fn coletar_conteudo(com: impl FnOnce(c::Falso) -> c::Falso) -> usize {
    let cliente = com(c::Falso::vazio());
    let token = Token::novo(c::TOKEN_FALSO);
    let api = Api::new(&cliente, token.as_ref());
    let dono = DonoDaArea::criar_com_prefixo(".repoguard-robustez-").unwrap();
    let limites = Limites {
        prazo: Instant::now() + TETO,
        por_arquivo: MAXIMO as u64,
        total: 1 << 20,
        runs: 5,
        releases: 5,
    };
    let alvo = Alvo_::ler("dono/repo").unwrap();
    let col = coletar(&api, &alvo, &dono.area(), &limites);
    col.itens.iter().map(|i| i.partes.len()).sum()
}

fn resposta(corpo: &[u8]) -> Resposta {
    Resposta {
        status: 200,
        corpo: String::from_utf8_lossy(corpo).into_owned(),
        ..Default::default()
    }
}

fn grupo_conteudo() -> Vec<Alvo> {
    let issues = serde_json::json!([c::issue(1, "t", "corpo\u{1b}[31m", true)]).to_string();
    let releases = serde_json::json!([c::release(
        1,
        "v1",
        "r",
        serde_json::json!([c::arquivo(9, "a.txt", 9)])
    )])
    .to_string();
    let log: &[u8] = b"\xef\xbb\xbf2026 \x1b[31mlinha\x1b[0m\r\nfim\n";
    let utf16: Vec<u8> = std::iter::once(0xfeffu16)
        .chain("linha um\nlinha dois\n".encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    let arquivo = |b: &[u8]| {
        let b = b.to_vec();
        coletar_conteudo(move |f| {
            f.com(
                c::RELEASES,
                200,
                serde_json::json!([c::release(
                    1,
                    "v1",
                    "",
                    serde_json::json!([c::arquivo(9, "a.txt", 9)])
                )]),
            )
            .baixa(&c::asset(9), b)
        })
    };
    vec![
        alvo("lista de issues", issues, |b| {
            coletar_conteudo(|f| f.com_resposta(c::ISSUES, resposta(b)))
        }),
        alvo("lista de releases", releases, |b| {
            coletar_conteudo(|f| f.com_resposta(c::RELEASES, resposta(b)))
        }),
        alvo("arquivo de texto", log, arquivo),
        alvo("arquivo em UTF-16", utf16, arquivo),
    ]
}

// ---- testes ------------------------------------------------------------------------------------

macro_rules! grupos {
    ($($teste:ident => $grupo:ident),+ $(,)?) => {
        $(
            #[test]
            fn $teste() {
                rodar(stringify!($teste), $grupo(), CASOS);
            }
        )+

        #[test]
        #[ignore = "versão longa: REPOGUARD_ROBUSTEZ_CASOS casos por semente"]
        fn longo() {
            let casos = std::env::var("REPOGUARD_ROBUSTEZ_CASOS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(2000);
            let so = std::env::var("REPOGUARD_ROBUSTEZ_GRUPO").unwrap_or_default();
            $(
                if so.is_empty() || so == stringify!($teste) {
                    rodar(stringify!($teste), $grupo(), casos);
                }
            )+
        }
    };
}

grupos!(
    config => grupo_config,
    workflow_yaml => grupo_workflow,
    android => grupo_android,
    dependencias_e_licencas => grupo_dependencias,
    configuracao => grupo_configuracao,
    metadados => grupo_metadados,
    texto_e_utf16 => grupo_texto,
    artefato => grupo_artefato,
    cadeia_de_suprimentos => grupo_cadeia,
    conteudo_do_github => grupo_conteudo,
);
