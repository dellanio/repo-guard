//! `supply-chain`: um leitor só aceita a forma que a ferramenta grava e que ele entende inteira. Cada caso
//! aqui trocava uma dependência de endereço sem achado, ou custava caro demais para ler.

mod comum;

use comum::RepoTeste;
use repoguard::conectores::CadeiaDeSuprimentos;
use repoguard::conectores::cadeia::varrer_com_prazo;
use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};
use std::time::Instant;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn sri() -> String {
    format!("sha512-{}==", "A".repeat(86))
}

/// Endereço sem criptografia, montado em tempo de execução.
fn http(resto: &str) -> String {
    ["http", "://", resto].concat()
}

fn contexto(r: &RepoTeste) -> Contexto {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

fn rodar(arquivos: &[(&str, &str)]) -> SaidaValidador {
    let r = RepoTeste::novo();
    for (nome, conteudo) in arquivos {
        r.escrever(nome, conteudo);
    }
    CadeiaDeSuprimentos.executar(&contexto(&r)).unwrap()
}

/// `regra: evidência` de cada achado.
fn achados(s: &SaidaValidador) -> Vec<String> {
    s.criticas
        .iter()
        .map(|c| {
            format!(
                "{}: {}",
                c.regra.trim_start_matches("supply-chain."),
                c.evidencia.em(Idioma::En)
            )
        })
        .collect()
}

fn tem(s: &SaidaValidador, regra: &str, trecho: &str) -> bool {
    achados(s)
        .iter()
        .any(|a| a.starts_with(regra) && a.contains(trecho))
}

fn nvs(s: &SaidaValidador) -> Vec<String> {
    s.nao_verificados
        .iter()
        .map(|n| format!("{}: {}", n.o_que.em(Idioma::En), n.motivo.chave()))
        .collect()
}

/// O caso não pode passar calado: tem de virar achado ou não verificado.
fn nao_passa(arquivos: &[(&str, &str)], caso: &str) -> SaidaValidador {
    let s = rodar(arquivos);
    assert!(
        !s.criticas.is_empty() || !s.nao_verificados.is_empty(),
        "passou sem nada: {caso}"
    );
    s
}

fn limpo(arquivos: &[(&str, &str)], caso: &str) {
    let s = rodar(arquivos);
    assert!(
        s.criticas.is_empty() && s.nao_verificados.is_empty(),
        "{caso}: {:?} {:?}",
        achados(&s),
        nvs(&s)
    );
}

// ---- pnpm ------------------------------------------------------------------------------------

/// Um lockfile 9 com um pacote do registro e o resto que o caso pedir.
fn pnpm(importadores: &str, pacotes: &str, instantaneos: &str) -> String {
    format!(
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1\n        version: 1.0.0\n{importadores}\npackages:\n\n  a@1.0.0:\n    resolution: {{integrity: {}}}\n{pacotes}\nsnapshots:\n\n  a@1.0.0: {{}}\n{instantaneos}",
        sri()
    )
}

fn importa(nome: &str, spec: &str, versao: &str) -> String {
    format!("      {nome}:\n        specifier: {spec}\n        version: {versao}\n")
}

fn roda_pnpm(t: &str) -> SaidaValidador {
    nao_passa(&[("pnpm-lock.yaml", t)], t)
}

#[test]
fn pnpm_o_controle_e_limpo() {
    let t = pnpm("", "", "");
    let s = rodar(&[("pnpm-lock.yaml", &t)]);
    assert!(s.criticas.is_empty(), "{:?}", achados(&s));
    assert!(s.nao_verificados.is_empty(), "{:?}", nvs(&s));
}

#[test]
fn pnpm_chave_de_juncao_ancora_apelido_e_tag_sao_recusados() {
    let i = sri();
    for pacotes in [
        "  b@1.0.0:\n    <<: {resolution: {tarball: https://mau.exemplo/b.tgz}}\n".to_string(),
        format!("  b@1.0.0: &x\n    resolution: {{integrity: {i}}}\n  c@1.0.0: *x\n"),
        format!("  b@1.0.0:\n    resolution: &r {{integrity: {i}}}\n"),
        format!("  b@1.0.0:\n    resolution: !!map {{integrity: {i}}}\n"),
        format!("  b@1.0.0:\n    resolution: {{integrity: {i}, tarball: *u}}\n"),
        "  b@1.0.0:\n    ? resolution\n    : {tarball: https://mau.exemplo/b.tgz}\n".to_string(),
    ] {
        let s = roda_pnpm(&pnpm("", &pacotes, ""));
        assert_eq!(nvs(&s).len(), 1, "{pacotes}");
    }
}

#[test]
fn pnpm_resolucao_em_snapshots_e_snapshot_sem_pacote() {
    for instantaneos in [
        "  b@1.0.0:\n    resolution: {tarball: https://mau.exemplo/b.tgz}\n",
        "  b@1.0.0: {}\n",
    ] {
        let s = roda_pnpm(&pnpm("", "", instantaneos));
        assert_eq!(nvs(&s).len(), 1, "{instantaneos}");
    }
    let par = format!("  b@1.0.0:\n    resolution: {{integrity: {}}}\n", sri());
    let t = pnpm("", &par, "  b@1.0.0(a@1.0.0): {}\n");
    limpo(&[("pnpm-lock.yaml", &t)], &t);
}

#[test]
fn pnpm_linha_de_comentario_dentro_de_cadeia_nao_muda_a_leitura() {
    for pacotes in [
        // Cadeia entre aspas em várias linhas.
        "  b@1.0.0:\n    deprecated: 'x\n# '\n    resolution: {tarball: https://mau.exemplo/b.tgz}\n# '\n",
        "  b@1.0.0:\n    deprecated: \"x\n    y\"\n    resolution: {tarball: https://mau.exemplo/b.tgz}\n",
    ] {
        roda_pnpm(&pnpm("", pacotes, ""));
    }
    // O bloco `|-` é lido como texto, e o que vem depois dele continua valendo.
    let pacotes = format!(
        "  b@1.0.0:\n    deprecated: |-\n      # não é comentário\n      resolution: {{tarball: https://x.exemplo/x}}\n\n      fim\n    resolution: {{integrity: {}, tarball: https://mau.exemplo/b.tgz}}\n",
        sri()
    );
    let s = roda_pnpm(&pnpm("", &pacotes, ""));
    assert!(
        tem(&s, "unknown-source", "mau.exemplo"),
        "{:?}",
        achados(&s)
    );
    assert!(nvs(&s).is_empty(), "{:?}", nvs(&s));
}

#[test]
fn pnpm_local_e_so_o_que_a_resolucao_diz() {
    let pacotes = format!(
        "  b@file:b:\n    resolution: {{integrity: {}, tarball: https://mau.exemplo/b.tgz}}\n",
        sri()
    );
    let s = roda_pnpm(&pnpm("", &pacotes, ""));
    assert!(
        tem(&s, "unknown-source", "mau.exemplo"),
        "{:?}",
        achados(&s)
    );
}

#[test]
fn pnpm_git_so_vale_declarado_por_um_importador() {
    let git = |repo: &str| {
        format!(
            "  g@https://codeload.github.com/{repo}/tar.gz/{SHA}:\n    resolution: {{tarball: https://codeload.github.com/{repo}/tar.gz/{SHA}}}\n    version: 1.0.0\n"
        )
    };
    let versao = format!("https://codeload.github.com/u/r/tar.gz/{SHA}");
    for spec in [
        "github:u/r",
        "u/r#v1",
        "git+https://github.com/U/R.git",
        "git@github.com:u/r.git",
    ] {
        let t = pnpm(&importa("g", spec, &versao), &git("u/r"), "");
        limpo(&[("pnpm-lock.yaml", &t)], spec);
    }
    for (spec, repo) in [("^1.0.0", "u/r"), ("github:u/r", "mau/r")] {
        let s = roda_pnpm(&pnpm(&importa("g", spec, &versao), &git(repo), ""));
        assert!(
            tem(&s, "unknown-source", "codeload.github.com"),
            "{spec} {repo}: {:?}",
            achados(&s)
        );
    }
    let t = format!(
        "  g@1.0.0:\n    resolution: {{type: git, repo: https://github.com/mau/r.git, commit: {SHA}}}\n"
    );
    let s = roda_pnpm(&pnpm(&importa("g", "github:u/r", "1.0.0"), &t, ""));
    assert!(tem(&s, "unknown-source", "github.com"), "{:?}", achados(&s));
}

#[test]
fn pnpm_documento_a_mais_e_secao_desconhecida() {
    let base = pnpm("", "", "");
    for t in [
        format!("{base}---\nlockfileVersion: '9.0'\npackages: {{}}\n"),
        format!("{base}  ---\n  packages: {{}}\n"),
        format!("{base}...\n"),
        format!("{base}outra:\n  b@1.0.0:\n    resolution: {{tarball: https://mau.exemplo/b}}\n"),
        format!("  solto: 1\n{base}"),
    ] {
        roda_pnpm(&t);
    }
}

#[test]
fn pnpm_tarball_de_outro_pacote_e_hash_invalido() {
    let pacotes = format!(
        "  b@1.0.0:\n    resolution: {{integrity: {}, tarball: https://registry.npmjs.org/mau/-/mau-1.0.0.tgz}}\n",
        sri()
    );
    let s = roda_pnpm(&pnpm("", &pacotes, ""));
    assert!(
        tem(&s, "unknown-source", "another package"),
        "{:?}",
        achados(&s)
    );
    for hash in ["x", "sha512-x", "sha256-AAAA", "md5-AAAA"] {
        let pacotes = format!("  b@1.0.0:\n    resolution: {{integrity: {hash}}}\n");
        let s = roda_pnpm(&pnpm("", &pacotes, ""));
        assert!(tem(&s, "missing-integrity", "1 package"), "{hash}");
    }
}

#[test]
fn pnpm_apelido_que_o_specifier_nao_pede() {
    let pacotes = format!("  mau@1.0.0:\n    resolution: {{integrity: {}}}\n", sri());
    let s = roda_pnpm(&pnpm(&importa("b", "^1.0.0", "mau@1.0.0"), &pacotes, ""));
    assert!(
        tem(&s, "unknown-source", "another package"),
        "{:?}",
        achados(&s)
    );
    let t = pnpm(&importa("b", "npm:mau@^1", "mau@1.0.0"), &pacotes, "");
    limpo(&[("pnpm-lock.yaml", &t)], "npm:");
}

// ---- npm -------------------------------------------------------------------------------------

fn lock(pacotes: &str) -> String {
    format!("{{\"lockfileVersion\":3,\"packages\":{{{pacotes}}}}}")
}

fn entrada(chave: &str, url: &str) -> String {
    format!(
        "\"{chave}\":{{\"resolved\":\"{url}\",\"integrity\":\"{}\"}}",
        sri()
    )
}

#[test]
fn npm_git_so_vale_declarado_na_raiz_ou_num_workspace_com_o_mesmo_repositorio() {
    let git = entrada(
        "node_modules/r",
        &format!("git+ssh://git@github.com/u/r.git#{SHA}"),
    );
    for raiz in ["", "packages/w"] {
        let t = lock(&format!(
            "\"{raiz}\":{{\"dependencies\":{{\"r\":\"github:u/r\"}}}},{git}"
        ));
        limpo(
            &[("package-lock.json", &t), ("packages/w/package.json", "{}")],
            raiz,
        );
    }
    for declaracao in [
        "\"\":{\"dependencies\":{\"r\":\"github:u/outro\"}}",
        "\"\":{\"dependencies\":{\"r\":\"gitlab:u/r\"}}",
        "\"node_modules/x\":{\"dependencies\":{\"r\":\"github:u/r\"}}",
    ] {
        let t = lock(&format!("{declaracao},{git}"));
        let s = nao_passa(&[("package-lock.json", &t)], declaracao);
        assert!(tem(&s, "unknown-source", "github.com"), "{declaracao}");
    }
}

#[test]
fn npm_no_registro_oficial_o_caminho_e_o_do_pacote() {
    for url in [
        "https://registry.npmjs.org/mau/-/mau-1.0.0.tgz",
        "https://registry.yarnpkg.com/mau/-/b-1.0.0.tgz",
        "https://registry.npmjs.org/b/-/../../mau/-/mau-1.0.0.tgz",
        "https://registry.npmjs.org/b/-/%2e%2e/%2e%2e/mau",
        "https://registry.npmjs.org/b",
    ] {
        let t = lock(&entrada("node_modules/b", url));
        let s = nao_passa(&[("package-lock.json", &t)], url);
        assert!(tem(&s, "unknown-source", "another package"), "{url}");
    }
    let escopo = lock(&entrada(
        "node_modules/a/node_modules/@s/b",
        "https://registry.npmjs.org/@s/b/-/b-1.0.0.tgz",
    ));
    limpo(&[("package-lock.json", &escopo)], "escopo");
    // Apelido: só com alguém pedindo `npm:<alvo>`.
    let apelido = format!(
        "\"node_modules/b\":{{\"name\":\"real\",\"resolved\":\"https://registry.npmjs.org/real/-/real-1.tgz\",\"integrity\":\"{}\"}}",
        sri()
    );
    let t = lock(&format!("\"\":{{}},{apelido}"));
    nao_passa(&[("package-lock.json", &t)], "apelido sem declaração");
    let t = lock(&format!(
        "\"\":{{\"dependencies\":{{\"b\":\"npm:real@^1\"}}}},{apelido}"
    ));
    limpo(&[("package-lock.json", &t)], "apelido declarado");
}

#[test]
fn hash_so_vale_inteiro() {
    for hash in ["x", "sha512-x", "sha1-AAAA", "md5-AAAAAAAAAAAAAAAAAAAAAA=="] {
        let t = lock(&format!(
            "\"node_modules/b\":{{\"resolved\":\"https://registry.npmjs.org/b/-/b-1.tgz\",\"integrity\":\"{hash}\"}}"
        ));
        let s = nao_passa(&[("package-lock.json", &t)], hash);
        assert!(tem(&s, "missing-integrity", "1 package"), "{hash}");
    }
    let origem = "registry+https://github.com/rust-lang/crates.io-index";
    let cargo = format!(
        "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"{origem}\"\nchecksum = \"00\"\n"
    );
    let s = nao_passa(&[("Cargo.lock", &cargo)], "cargo");
    assert!(tem(&s, "missing-integrity", "1 package"));
    for t in [
        "a==1.0 --hash=sha256:00\n".to_string(),
        "a==1.0 --hash\n".to_string(),
        format!("a==1.0 --hash=md5:{H64}\n"),
    ] {
        nao_passa(&[("requirements.txt", &t)], &t);
    }
}

#[test]
fn npm_chave_com_barra_invertida() {
    let t = lock(&entrada(
        "node_modules\\\\b",
        "https://registry.npmjs.org/b/-/b-1.tgz",
    ));
    let s = nao_passa(&[("package-lock.json", &t)], "barra");
    assert_eq!(nvs(&s).len(), 1);
}

// ---- Composer --------------------------------------------------------------------------------

fn composer(campos: &str) -> String {
    format!("{{\"packages\":[{{\"name\":\"v/p\",{campos}}}]}}")
}

const OFICIAL: &str = "\"notification-url\":\"https://packagist.org/downloads/\"";

fn dist(url: &str, resto: &str) -> String {
    format!("\"dist\":{{\"type\":\"zip\",\"url\":\"{url}\",\"reference\":\"{SHA}\"{resto}}}")
}

#[test]
fn composer_oficial_so_com_dist_de_uma_casa_conhecida() {
    for url in [
        format!("https://api.github.com/repos/v/p/zipball/{SHA}"),
        format!("https://gitlab.com/api/v4/projects/v%2Fp/repository/archive.zip?sha={SHA}"),
        format!("https://bitbucket.org/v/p/get/{SHA}.zip"),
        format!("https://codeberg.org/v/p/archive/{SHA}.zip"),
    ] {
        let t = composer(&format!("{},{OFICIAL}", dist(&url, "")));
        limpo(&[("composer.lock", &t)], &url);
    }
    let t = composer(&format!(
        "{},{OFICIAL}",
        dist("https://mau.exemplo/a.zip", "")
    ));
    let s = nao_passa(&[("composer.lock", &t)], "dist fora");
    assert!(
        tem(&s, "unknown-source", "mau.exemplo"),
        "{:?}",
        achados(&s)
    );
}

#[test]
fn composer_espelhos_e_source_sao_conferidos() {
    let boa = format!("https://api.github.com/repos/v/p/zipball/{SHA}");
    let espelho = |u: &str| format!(",\"mirrors\":[{{\"url\":\"{u}\",\"preferred\":true}}]");
    for campos in [
        dist(&boa, &espelho("https://mau.exemplo/%package%.zip")),
        format!(
            "{},\"source\":{{\"type\":\"git\",\"url\":\"https://github.com/v/p.git\"{}}}",
            dist(&boa, ""),
            espelho("https://mau.exemplo/p.git")
        ),
        format!(
            "{},\"source\":{{\"type\":\"git\",\"url\":\"https://mau.exemplo/p.git\"}}",
            dist(&boa, "")
        ),
    ] {
        let t = composer(&format!("{campos},{OFICIAL}"));
        let s = nao_passa(&[("composer.lock", &t)], &campos);
        assert!(tem(&s, "unknown-source", "mau.exemplo"), "{campos}");
    }
    // O achado de conexão insegura nomeia o host do endereço inseguro.
    let t = composer(&format!(
        "{},\"source\":{{\"type\":\"git\",\"url\":\"{}\"}},{OFICIAL}",
        dist(&boa, ""),
        http("mau.exemplo/p.git")
    ));
    let s = nao_passa(&[("composer.lock", &t)], "source inseguro");
    assert!(
        tem(&s, "insecure-source", "mau.exemplo"),
        "{:?}",
        achados(&s)
    );
}

#[test]
fn composer_path_so_pelo_dist_e_git_so_declarado() {
    for campos in [
        format!(
            "{},\"source\":{{\"type\":\"path\",\"url\":\"../p\"}}",
            dist("https://mau.exemplo/a.zip", "")
        ),
        "\"dist\":{\"type\":\"path\",\"url\":\"https://mau.exemplo/a.zip\"}".to_string(),
    ] {
        nao_passa(&[("composer.lock", &composer(&campos))], &campos);
    }
    let git = composer(&format!(
        "\"source\":{{\"type\":\"git\",\"url\":\"https://github.com/mau/p.git\",\"reference\":\"{SHA}\"}}"
    ));
    let s = nao_passa(&[("composer.lock", &git)], "git sem composer.json");
    assert!(tem(&s, "unknown-source", "github.com"));
    let manifesto = "{\"repositories\":[{\"type\":\"vcs\",\"url\":\"git@github.com:mau/p.git\"}]}";
    limpo(
        &[("composer.lock", &git), ("composer.json", manifesto)],
        "git declarado",
    );
}

// ---- pip -------------------------------------------------------------------------------------

fn roda_pip(t: &str) -> SaidaValidador {
    nao_passa(&[("requirements.txt", t)], t)
}

#[test]
fn pip_junta_e_divide_as_linhas_como_o_pip() {
    let h = format!("--hash=sha256:{H64}");
    for t in [
        // `\r`, `\x0c`, U+2028 e companhia também terminam linha.
        format!("# x\r--index-url https://mau.exemplo/s\na==1 {h}\n"),
        "# x\u{c}--index-url https://mau.exemplo/s\n".to_string(),
        "# x\u{2028}--index-url https://mau.exemplo/s\n".to_string(),
        "# x\u{85}--index-url https://mau.exemplo/s\n".to_string(),
        "# x\u{1c}--index-url https://mau.exemplo/s\n".to_string(),
        // Junta sem espaço.
        "--index-\\\nurl https://mau.exemplo/s\n".to_string(),
        "--index-url https://mau.\\\nexemplo/s\n".to_string(),
        // Um comentário encerra a continuação.
        "--index-url \\\n# c\n--extra-index-url https://mau.exemplo/s\n".to_string(),
        "--index-url \"https://mau.exemplo/s\"\n".to_string(),
        "--index-url https://mau.ex''emplo/s\n".to_string(),
        "-ihttps://mau.exemplo/s\n".to_string(),
        "--pypi-url=https://mau.exemplo/s\n".to_string(),
        "--pypi https://mau.exemplo/s\n".to_string(),
        "--ind https://mau.exemplo/s\n".to_string(),
    ] {
        let s = roda_pip(&t);
        assert!(
            tem(&s, "unknown-source", "mau.exemplo"),
            "{t:?}: {:?} {:?}",
            achados(&s),
            nvs(&s)
        );
    }
}

#[test]
fn pip_o_que_nao_se_entende_e_nao_verificado() {
    for t in [
        "--nao-existe x\n",
        "--index https://mau.exemplo/s --no\n",
        "-x\n",
        "--index-url mau.exemplo:8080\n",
        "--index-url $URL\n",
        "--index-url ${URL}\n",
        "--index-url \"https://mau.exemplo\n",
        "--index-url\n",
        "--pre=1\n",
        "${PACOTE}\n",
        "a@git+git@mau.exemplo:u/r\n",
        "-e git+git@mau.exemplo:u/r#egg=r\n",
        "a b\n",
        "# coding: utf-7\n+AC0-i https://mau.exemplo/s\n",
        "# -*- coding: rot13 -*-\n",
    ] {
        let s = roda_pip(t);
        assert!(!nvs(&s).is_empty(), "{t:?}: {:?}", achados(&s));
    }
    let r = RepoTeste::novo();
    r.escrever("requirements.txt", b"a==1\n\xff\xfe--x\n");
    let s = CadeiaDeSuprimentos.executar(&contexto(&r)).unwrap();
    assert_eq!(nvs(&s).len(), 1, "{:?}", nvs(&s));
}

#[test]
fn pip_formas_comuns_continuam_limpas() {
    let h = format!("--hash=sha256:{H64}");
    let t = format!(
        "# -*- coding: utf-8 -*-\n--index-url https://pypi.org/simple\n--find-links ./rodas\n--no-binary :all:\n--only-binary=numpy\n--prefer-binary\n--require-hashes\n--pre\nrequests\nflask>=2,<3 ; python_version >= \"3.8\"\nceleryy [redis] ~= 5.0\nDjango==4.2 {h} \\\n    {h}\n-e .\n./pacote[extra]\n-c restricoes-requirements.txt\n"
    );
    limpo(
        &[
            ("requirements.txt", &t),
            ("restricoes-requirements.txt", ""),
        ],
        "comuns",
    );
}

// ---- Gradle ----------------------------------------------------------------------------------

fn gradle(corpo: &str) -> String {
    format!("repositories {{\n    {corpo}\n}}\n")
}

#[test]
fn gradle_so_o_literal_inteiro_e_lido() {
    let bom = "https://repo1.maven.org/x";
    for corpo in [
        format!("maven {{ url '{bom}'.replace('repo1', 'mau') }}"),
        format!("maven {{ url '{bom}' + sufixo }}"),
        format!("maven {{ url '{bom}' +\n 'x' }}"),
        format!("maven {{ url = uri(\"{bom}\").resolve(\"//mau.exemplo\") }}"),
        format!("maven {{ url = \"{bom}\"\n .replace(\"repo1\", \"mau\") }}"),
        format!("maven {{ url = x ?: \"{bom}\" }}"),
        format!("maven {{ url = \"{bom}\"\n ?: y }}"),
        format!("maven {{ url '{bom}', x }}"),
        format!("maven(\"{bom}\", acao)"),
        "maven { url 'https://repo1.maven.org\\u002eexemplo/x' }".to_string(),
        "maven { url \"\"\"https://mau.exemplo\"\"\" }".to_string(),
        "maven { url = file(\"r\").toURI().resolve(x) }".to_string(),
        "maven { url = uri(rootDir).resolve(\"//mau.exemplo\") }".to_string(),
        "maven { url = \"$rootDir/r\".replace(a, b) }".to_string(),
        "mavenCentral { artifactUrls 'a', 'b' }".to_string(),
        "maven { url += x }".to_string(),
        "maven { setProperty('url', x) }".to_string(),
        "maven { url 'x' // \\u000a url 'y'\n }".to_string(),
    ] {
        let t = gradle(&corpo);
        let s = nao_passa(&[("build.gradle", &t)], &corpo);
        assert!(!nvs(&s).is_empty(), "{corpo}: {:?}", achados(&s));
    }
    for corpo in [
        "maven { url'https://mau.exemplo/x' }",
        "maven { 'url' 'https://mau.exemplo/x' }",
        "maven { \"url\"('https://mau.exemplo/x') }",
        "maven { url.value('https://mau.exemplo/x') }",
        "mavenCentral { artifactUrls 'https://mau.exemplo/x' }",
        "mavenCentral(artifactUrls: 'https://mau.exemplo/x')",
        "google { setArtifactUrls('https://mau.exemplo/x') }",
        "maven { url = project.uri('https://mau.exemplo/x') }",
    ] {
        let t = gradle(corpo);
        let s = nao_passa(&[("build.gradle", &t)], corpo);
        assert!(
            tem(&s, "unknown-source", "mau.exemplo"),
            "{corpo}: {:?}",
            nvs(&s)
        );
    }
    for corpo in [
        "maven { url = file(\"$rootDir/r\").toURI() }",
        "maven { url = rootProject.layout.buildDirectory.dir(\"r\").get().asFile.toURI() }",
        "maven { url = uri(layout.buildDirectory.dir(\"r\")) }",
        "maven { url new File(rootDir, \"r\") }",
        "maven { url \"$buildDir/r\" }",
        "maven(url = \"https://repo1.maven.org/x\") { name = \"c\" }",
        "maven { url = uri(\"https://repo1.maven.org/x\"); }",
    ] {
        let t = gradle(corpo);
        limpo(&[("build.gradle.kts", &t)], corpo);
    }
}

#[test]
fn gradle_repositorio_fora_de_repositories() {
    for t in [
        "def mais(h) { h.maven { url 'https://mau.exemplo/x' } }\n",
        "fun RepositoryHandler.mais() { maven(\"https://mau.exemplo/x\") }\n",
        "with(repositorios) { ivy { url = uri(\"https://mau.exemplo/x\") } }\n",
    ] {
        let s = nao_passa(&[("build.gradle", t)], t);
        assert_eq!(nvs(&s).len(), 1, "{t}");
    }
    for t in [
        "publishing { publications { maven(MavenPublication) { pom { url = 'https://p.exemplo' } } } }\n",
        "mavenPublishing { pom { url.set(\"https://p.exemplo\"); scm { url.set(\"https://p.exemplo\") } } }\n",
        "publications { maven(MavenPublication) { url = 'x' } }\n",
    ] {
        limpo(&[("build.gradle", t)], t);
    }
}

#[test]
fn wrapper_com_crlf_e_continuacao() {
    let base = "distributionUrl=https\\://services.gradle.org/g.zip\ndistributionSha256Sum=";
    for fim in ["\r\n", "\r", "\n"] {
        let t = format!("{base}{H64}\ndistributionUrl=https\\://\\\n  mau.exemplo/g.zip\n")
            .replace('\n', fim);
        let s = nao_passa(&[("gradle/wrapper/gradle-wrapper.properties", &t)], fim);
        assert!(
            tem(&s, "wrapper-unverified", "mau.exemplo"),
            "{fim:?}: {:?} {:?}",
            achados(&s),
            nvs(&s)
        );
    }
}

// ---- todos -----------------------------------------------------------------------------------

#[test]
fn git_preso_fora_das_casas_conhecidas() {
    let npm = lock(&format!(
        "\"\":{{\"dependencies\":{{\"r\":\"git+https://git.exemplo/u/r.git\"}}}},{}",
        entrada(
            "node_modules/r",
            &format!("git+https://git.exemplo/u/r.git#{SHA}")
        )
    ));
    let cargo = format!(
        "[[package]]\nname = \"g\"\nversion = \"1.0.0\"\nsource = \"git+https://git.exemplo/u/g#{SHA}\"\n"
    );
    let pip = format!("g @ git+https://git.exemplo/u/g@{SHA}\n");
    for (arquivo, t) in [
        ("package-lock.json", &npm),
        ("Cargo.lock", &cargo),
        ("requirements.txt", &pip),
    ] {
        let s = nao_passa(&[(arquivo, t)], arquivo);
        assert!(tem(&s, "unknown-source", "git.exemplo"), "{arquivo}");
        assert!(!tem(&s, "unpinned-git", ""), "{arquivo}");
    }
}

#[test]
fn o_achado_fica_quando_o_arquivo_tambem_e_nao_verificado() {
    let s = rodar(&[(
        "requirements.txt",
        "--index-url https://mau.exemplo/s\n--nao-existe\n",
    )]);
    assert!(tem(&s, "unknown-source", "mau.exemplo"));
    assert_eq!(nvs(&s).len(), 1);
}

#[test]
fn prazo_vencido_guarda_o_que_achou_e_declara_o_resto() {
    let r = RepoTeste::novo();
    r.escrever("a/requirements.txt", "--index-url https://mau.exemplo/s\n");
    r.escrever("b/requirements.txt", "x==1\n");
    r.escrever("c/requirements.txt", "x==1\n");
    let vistos = std::cell::Cell::new(0);
    let s = varrer_com_prazo(&contexto(&r), &|| {
        vistos.set(vistos.get() + 1);
        vistos.get() > 1
    });
    assert_eq!(s.criticas.len(), 1);
    assert_eq!(nvs(&s).len(), 1, "{:?}", nvs(&s));
    assert_eq!(s.nao_verificados[0].motivo.chave(), "supply-chain.time_up");
}

// ---- custo -----------------------------------------------------------------------------------

/// Arquivos hostis: cada um termina logo. Em `--release` o tempo é bem menor que o teto daqui.
#[test]
fn arquivos_hostis_nao_custam_caro() {
    let cabeca = "lockfileVersion: '9.0'\npackages:\n";
    let mut apelidos = format!("{cabeca}  a: &a [x, x, x, x, x, x, x, x, x, x, x, x]\n");
    for i in 0..10_000 {
        apelidos.push_str(&format!(
            "  p{i}: {{b: [*a, *a, *a, *a, *a, *a, *a, *a]}}\n"
        ));
    }
    let fundo = format!("{}{}", "[".repeat(900), "]".repeat(900));
    let mut listas = cabeca.to_string();
    let mut i = 0;
    while listas.len() < 24 << 20 {
        listas.push_str(&format!("  p{i}: {fundo}\n"));
        i += 1;
    }
    let mut tabelas = String::new();
    let mut i = 0;
    while tabelas.len() < 23 << 20 {
        tabelas.push_str(&format!("[a{i}.b.c.d]\n"));
        i += 1;
    }
    let pontilhadas: String = (0..200_000).map(|i| format!("a{i}.b.c.d = 1\n")).collect();
    let pequenas = format!(
        "{{\"lockfileVersion\":3,\"packages\":{{{}\"z\":{{}}}}}}",
        "\"a\":{},".repeat(3_000_000)
    );
    for (arquivo, t) in [
        ("pnpm-lock.yaml", &apelidos),
        ("pnpm-lock.yaml", &listas),
        ("Cargo.lock", &tabelas),
        ("Cargo.lock", &pontilhadas),
        ("package-lock.json", &pequenas),
    ] {
        let ini = Instant::now();
        let s = rodar(&[(arquivo, t)]);
        eprintln!(
            "{arquivo} hostil ({} KB): {:?}",
            t.len() / 1024,
            ini.elapsed()
        );
        assert_eq!(s.nao_verificados.len(), 1, "{arquivo}: {:?}", nvs(&s));
        assert!(ini.elapsed().as_secs() < 30, "{:?}", ini.elapsed());
    }
}

/// O npm não grava os `overrides` no lockfile: o apelido que eles criam é conferido no `package.json` ao
/// lado.
#[test]
fn npm_apelido_criado_por_overrides_nao_e_achado() {
    let lock = r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"^1"}},
"node_modules/has-flag":{"name":"is-number","version":"7.0.0",
"resolved":"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"}}}"#;
    for (manifesto, achados) in [
        (r#"{"overrides":{"has-flag":"npm:is-number@^7"}}"#, 0),
        (r#"{"overrides":{"a":{"has-flag":"npm:is-number@^7"}}}"#, 0),
        (r#"{"overrides":{"has-flag":"npm:outro@^7"}}"#, 1),
        ("{}", 1),
    ] {
        let s = rodar(&[("x/package-lock.json", lock), ("x/package.json", manifesto)]);
        let n = s
            .criticas
            .iter()
            .filter(|c| c.regra.as_str() == "supply-chain.unknown-source")
            .count();
        assert_eq!(n, achados, "{manifesto}");
    }
}

#[test]
fn gradle_nome_entre_aspas_quebra_antes_do_igual_e_caminho_com_dois_pontos() {
    for linha in [
        "url\n    = \"https://evil.exemplo/m\"",
        "\"setUrl\"(\"https://evil.exemplo/m\")",
        "`url` = uri(\"https://evil.exemplo/m\")",
        "url = \"https:${s}${s}evil.exemplo\"",
        "url = \"https:/${s}evil.exemplo\"",
        "url = \"http${x}\"",
    ] {
        let t = format!("repositories {{\n  maven {{\n    {linha}\n  }}\n}}\n");
        nao_passa(&[("build.gradle", &t)], linha);
    }
    for linha in [
        "url = \"libs/${x}\"",
        "url = \"C:/repo\"",
        "url = \"$rootDir/repo\"",
    ] {
        let t = format!("repositories {{\n  maven {{\n    {linha}\n  }}\n}}\n");
        let s = rodar(&[("build.gradle", &t)]);
        assert!(
            s.criticas.is_empty() && s.nao_verificados.is_empty(),
            "{linha}"
        );
    }
}
