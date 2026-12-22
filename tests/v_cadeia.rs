//! Conector `supply-chain`: leitores de lockfile, repositórios do Gradle, Gradle Wrapper e o conector.

mod comum;

use comum::RepoTeste;
use repoguard::conectores::cadeia::gradle::{ler_wrapper, repositorios};
use repoguard::conectores::cadeia::npm::{ler_npm, ler_pnpm};
use repoguard::conectores::cadeia::outros::{ler_cargo, ler_composer, ler_requirements};
use repoguard::conectores::cadeia::pacote::{Ecossistema, Pacote, Via, host_de, oficial};
use repoguard::conectores::{CadeiaDeSuprimentos, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::i18n::{Idioma, t};
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// URL insegura montada em tempo de execução, para a autoavaliação não acusar o próprio teste.
fn http(resto: &str) -> String {
    ["http", "://", resto].concat()
}

fn um(v: Vec<Pacote>) -> Pacote {
    assert_eq!(v.len(), 1, "{v:?}");
    v.into_iter().next().unwrap()
}

fn achar<'a>(v: &'a [Pacote], nome: &str) -> &'a Pacote {
    v.iter()
        .find(|p| p.nome == nome)
        .unwrap_or_else(|| panic!("{nome}: {v:?}"))
}

// ---- host ------------------------------------------------------------------------------------

#[test]
fn host_nunca_traz_credencial() {
    for (url, host) in [
        ("https://user:tok@h.exemplo:8443/x?k=1", Some("h.exemplo")),
        ("https://a@b:c@H.Exemplo./x", None),
        ("https://b:c@H.Exemplo./x", Some("h.exemplo")),
        ("https://evil.exemplo\\@registry.npmjs.org/x", None),
        (
            "https://evil.exemplo?@registry.npmjs.org",
            Some("evil.exemplo"),
        ),
        (
            "https://evil.exemplo#@registry.npmjs.org",
            Some("evil.exemplo"),
        ),
        ("git@github.com:org/repo.git", Some("github.com")),
        ("https://[::1]:80/x", Some("[::1]")),
        ("https://$HOST/x", None),
        ("https://h.exemplo:porta/x", None),
        ("https:///x", None),
        ("h.exemplo/x", None),
        ("./pasta", None),
    ] {
        assert_eq!(host_de(url).as_deref(), host, "{url}");
    }
}

#[test]
fn host_oficial_e_comparado_por_igualdade() {
    assert!(oficial(Ecossistema::Npm, "registry.npmjs.org"));
    assert!(oficial(Ecossistema::Npm, "registry.yarnpkg.com"));
    for h in [
        "registry.npmjs.org.evil.exemplo",
        "evilregistry.npmjs.org",
        "npmjs.org",
    ] {
        assert!(!oficial(Ecossistema::Npm, h), "{h}");
    }
    assert!(oficial(Ecossistema::Cargo, "index.crates.io"));
    assert!(!oficial(Ecossistema::Cargo, "github.com"));
    assert!(oficial(Ecossistema::Composer, "packagist.org"));
    assert!(oficial(Ecossistema::PyPi, "files.pythonhosted.org"));
    assert!(oficial(Ecossistema::Maven, "dl.google.com"));
}

// ---- npm -------------------------------------------------------------------------------------

fn npm(pacotes: &str) -> Vec<Pacote> {
    let t = format!("{{\"lockfileVersion\":3,\"packages\":{pacotes}}}");
    ler_npm(t.as_bytes()).unwrap()
}

#[test]
fn npm_pacote_normal_e_formas_inseguras_ou_desconhecidas() {
    let p = um(npm(
        r#"{"":{"name":"a"},"node_modules/b":{"version":"1.0.0","resolved":"https://registry.npmjs.org/b/-/b-1.0.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}"#,
    ));
    assert_eq!(p.nome, "b");
    assert_eq!(p.via, Via::Registro);
    assert_eq!(p.host.as_deref(), Some("registry.npmjs.org"));
    assert!(!p.inseguro && p.hash);
    assert_eq!(p.script, Some(false));

    let p = um(npm(&format!(
        r#"{{"node_modules/b":{{"resolved":"{}","integrity":"sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="}}}}"#,
        http("registry.npmjs.org/b/-/b-1.tgz")
    )));
    assert!(p.inseguro && p.hash);

    let p = um(npm(
        r#"{"node_modules/b":{"resolved":"https://mirror.exemplo/b/-/b-1.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}"#,
    ));
    assert_eq!(p.host.as_deref(), Some("mirror.exemplo"));
}

#[test]
fn npm_git_declarado_e_git_escondido() {
    let resolvido = format!("git+ssh://git@github.com/u/r.git#{SHA}");
    for spec in [
        "github:u/r",
        "u/r#v1",
        "git+https://github.com/u/r.git",
        "https://github.com/u/r.git",
        "git@github.com:u/r.git",
    ] {
        let v = npm(&format!(
            r#"{{"":{{"dependencies":{{"r":"{spec}"}}}},"node_modules/r":{{"resolved":"{resolvido}"}}}}"#
        ));
        assert_eq!(um(v).via, Via::Git { fixo: true }, "{spec}");
    }
    // Declarado como versão, resolvido como Git: troca escondida no lockfile.
    let v = npm(&format!(
        r#"{{"":{{"dependencies":{{"r":"^1.0.0"}}}},"node_modules/r":{{"resolved":"{resolvido}"}}}}"#
    ));
    let p = um(v);
    assert_eq!(p.via, Via::Url);
    assert_eq!(p.host.as_deref(), Some("github.com"));
}

#[test]
fn npm_git_sem_commit_git_inseguro_e_link() {
    let v = npm(
        r#"{"":{"devDependencies":{"r":"github:u/r","s":"git://h.exemplo/s"}},
            "node_modules/r":{"resolved":"git+ssh://git@github.com/u/r.git#main"},
            "node_modules/s":{"resolved":"git://h.exemplo/s#main"},
            "node_modules/w":{"resolved":"packages/w","link":true},
            "node_modules/f":{"resolved":"file:../f"},
            "packages/w":{"name":"w","version":"1.0.0"}}"#,
    );
    assert_eq!(achar(&v, "r").via, Via::Git { fixo: false });
    assert!(achar(&v, "s").inseguro);
    assert!(
        v.iter()
            .filter(|p| p.nome == "w")
            .all(|p| p.via == Via::Local)
    );
    assert_eq!(achar(&v, "f").via, Via::Local);
}

#[test]
fn npm_sem_resolved_empacotado_apelido_e_script() {
    let v = npm(r#"{"":{"dependencies":{"apelido":"npm:real@^1"}},
            "node_modules/a":{"integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="},
            "node_modules/b":{"version":"1.0.0"},
            "node_modules/d":{"bundleDependencies":["c"]},
            "node_modules/d/node_modules/c":{"version":"1.0.0","inBundle":true},
            "node_modules/apelido":{"name":"real","resolved":"https://registry.npmjs.org/real/-/real-1.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==","hasInstallScript":true},
            "node_modules/@x/y":{"integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}"#);
    let a = achar(&v, "a");
    assert_eq!(
        (a.via, a.host.as_deref(), a.hash),
        (Via::Registro, None, true)
    );
    assert!(!achar(&v, "b").hash);
    assert!(v.iter().all(|p| p.nome != "c" || p.via == Via::Local));
    assert_eq!(achar(&v, "real").script, Some(true));
    achar(&v, "@x/y");
}

#[test]
fn npm_versao_antiga_chave_repetida_e_bom() {
    assert!(ler_npm(br#"{"lockfileVersion":1,"dependencies":{}}"#).is_err());
    assert!(ler_npm(b"{").is_err());
    assert!(ler_npm(br#"{"lockfileVersion":3}"#).is_err());
    // Chave repetida na raiz não esconde pacote.
    assert!(ler_npm(br#"{"lockfileVersion":3,"packages":{},"packages":{}}"#).is_err());
    // Repetida dentro de `packages`: todas as ocorrências são lidas.
    let v = npm(
        r#"{"node_modules/a":{"resolved":"https://mau.exemplo/a.tgz","integrity":"x"},
            "node_modules/a":{"resolved":"https://registry.npmjs.org/a/-/a-1.tgz","integrity":"x"}}"#,
    );
    assert_eq!(v.len(), 2);
    let texto = "\u{FEFF}{\"lockfileVersion\":2,\"packages\":{}}";
    assert!(ler_npm(texto.as_bytes()).unwrap().is_empty());
    let utf16: Vec<u8> = texto.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert!(ler_npm(&utf16).unwrap().is_empty());
}

#[test]
fn nome_hostil_vira_marcador() {
    let v = npm(&format!(
        r#"{{"node_modules/a b<script>":{{}},"node_modules/{}":{{}}}}"#,
        "x".repeat(10_000)
    ));
    assert!(v.iter().all(|p| p.nome == "?"), "{v:?}");
}

// ---- pnpm ------------------------------------------------------------------------------------

fn pnpm(t: &str) -> Vec<Pacote> {
    ler_pnpm(t.as_bytes()).unwrap()
}

#[test]
fn pnpm_v6_diz_quem_roda_script_e_v9_nao() {
    let v = pnpm(
        "lockfileVersion: '6.0'\n\npackages:\n\n  /a@1.0.0:\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\n    requiresBuild: true\n    dev: false\n\n  /@x/y@2.0.0(a@1.0.0):\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\n",
    );
    let a = achar(&v, "a");
    assert_eq!((a.via, a.hash, a.script), (Via::Registro, true, Some(true)));
    assert_eq!(achar(&v, "@x/y").script, Some(false));

    let v = pnpm(
        "lockfileVersion: 5.4\npackages:\n  /a/1.0.0:\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\n    requiresBuild: true\n",
    );
    assert_eq!(um(v).nome, "a");

    let v = pnpm(
        "lockfileVersion: '9.0'\nsettings:\n  autoInstallPeers: true\npackages:\n  '@x/y@2.0.0':\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\nsnapshots:\n  '@x/y@2.0.0': {}\n",
    );
    let p = um(v);
    assert_eq!((p.nome.as_str(), p.script), ("@x/y", None));
}

#[test]
fn pnpm_tarball_de_outro_host_git_e_local() {
    let v = pnpm(&format!(
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      r:\n        specifier: github:u/r\n        version: r@https://codeload.github.com/u/r/tar.gz/{SHA}\n      g:\n        specifier: git://h.exemplo/g\n        version: g@git://h.exemplo/g#{SHA}\n      s:\n        specifier: gitlab:u/s\n        version: s@https://gitlab.com/u/s/-/archive/{SHA}/s-{SHA}.tar.gz\npackages:\n  a@1.0.0:\n    resolution: {{integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==, tarball: https://mau.exemplo/a.tgz}}\n  r@https://codeload.github.com/u/r/tar.gz/{SHA}:\n    resolution: {{tarball: https://codeload.github.com/u/r/tar.gz/{SHA}}}\n    version: 1.0.0\n  g@1.0.0:\n    resolution: {{type: git, repo: git://h.exemplo/g, commit: {SHA}}}\n  d@file:d:\n    resolution: {{directory: d, type: directory}}\n  l@file:l.tgz:\n    resolution: {{integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==, tarball: file:l.tgz}}\n  s@1.0.0:\n    resolution: {{tarball: https://gitlab.com/u/s/-/archive/{SHA}/s-{SHA}.tar.gz}}\n"
    ));
    let a = achar(&v, "a");
    assert_eq!(
        (a.via, a.host.as_deref()),
        (Via::Registro, Some("mau.exemplo"))
    );
    assert_eq!(achar(&v, "r").via, Via::Git { fixo: true });
    let g = achar(&v, "g");
    assert_eq!(g.via, Via::Git { fixo: true });
    assert!(g.inseguro);
    assert_eq!(achar(&v, "d").via, Via::Local);
    assert_eq!(achar(&v, "l").via, Via::Local);
    assert_eq!(achar(&v, "s").via, Via::Git { fixo: true });
}

#[test]
fn pnpm_o_que_nao_da_para_ler_e_recusado() {
    for t in [
        "lockfileVersion: '4.0'\npackages: {}\n",
        "packages: {}\n",
        "lockfileVersion: '9.0'\npackages:\n  a@1: {}\npackages:\n  b@1: {}\n",
        "lockfileVersion: '9.0'\n? packages\n: {a@1: {}}\n",
        "lockfileVersion: '9.0'\npackages:\n    a@1: {}\n  b@1: {}\n",
        "lockfileVersion: '9.0'\rpackages:\r  a@1: {}\r",
        "lockfileVersion: '9.0'\u{2028}packages:\u{2028}  a@1: {}\n",
        "lockfileVersion: '9.0'\npackages:\n  a@1:\n    resolution: [\n",
    ] {
        assert!(ler_pnpm(t.as_bytes()).is_err(), "{t:?}");
    }
    // Entre aspas ou entre chaves, `packages` é lido do mesmo jeito.
    for t in [
        "lockfileVersion: '9.0'\n\"packages\":\n  a@1: {}\n",
        "lockfileVersion: '9.0'\npackages: {a@1: {}}\n",
    ] {
        assert_eq!(pnpm(t).len(), 1, "{t:?}");
    }
    assert!(pnpm("lockfileVersion: '9.0'\npackages: {}\n").is_empty());
    assert!(pnpm("lockfileVersion: '9.0'\r\n").is_empty());
}

#[test]
fn pnpm_com_dois_documentos_le_os_dois() {
    // A forma que o pnpm 11 grava: primeiro o do próprio gerenciador, depois o do projeto.
    let ambiente = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n    packageManagerDependencies:\n      pnpm:\n        specifier: ^11.0.0\n        version: 11.0.0\n\npackages:\n\n  pnpm@11.0.0:\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\n";
    let projeto = "lockfileVersion: '9.0'\npackages:\n  b@1.0.0:\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\n";
    let v = pnpm(&format!("---\n{ambiente}\n---\n{projeto}"));
    assert_eq!(v.len(), 2);
}

#[test]
fn pnpm_grande_e_lido_e_aninhamento_hostil_e_recusado() {
    let mut t = String::from("lockfileVersion: '9.0'\npackages:\n");
    for i in 0..20_000 {
        t.push_str(&format!(
            "\n  p{i}@1.0.0:\n    resolution: {{integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}}\n    engines: {{node: '>=8'}}\n    cpu: [x64]\n"
        ));
    }
    let ini = std::time::Instant::now();
    assert_eq!(pnpm(&t).len(), 20_000);
    eprintln!(
        "pnpm com 20.000 pacotes ({} KB): {:?}",
        t.len() / 1024,
        ini.elapsed()
    );
    assert!(ini.elapsed().as_secs() < 60, "{:?}", ini.elapsed());

    let cabeca = "lockfileVersion: '9.0'\npackages:\n";
    for hostil in [
        format!("{cabeca}  a: {}\n", "{".repeat(2_000_000)),
        format!(
            "{cabeca}{}",
            format!("  a{{}}: {}\n", "[".repeat(900)).repeat(20_000)
        ),
        format!("{cabeca}{}", "  k: [x', [[[[[[[[ ']\n".repeat(100_000)),
        format!(
            "lockfileVersion: '9.0'\nimporters: {}\npackages: {{}}\n",
            "[".repeat(2_000_000)
        ),
    ] {
        let ini = std::time::Instant::now();
        let r = ler_pnpm(hostil.as_bytes());
        assert!(ini.elapsed().as_secs() < 10, "{:?}", ini.elapsed());
        // Só o último não é lido: o que está fora de `packages` não é interpretado.
        assert!(r.is_err() || r.unwrap().is_empty());
    }
}

// ---- Cargo -----------------------------------------------------------------------------------

fn cargo(t: &str) -> Vec<Pacote> {
    ler_cargo(t.as_bytes()).unwrap()
}

#[test]
fn cargo_registro_formato_antigo_git_e_workspace() {
    let v = cargo(&format!(
        "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{H64}\"\n\n[[package]]\nname = \"s\"\nversion = \"1.0.0\"\nsource = \"sparse+https://index.crates.io/\"\n\n[[package]]\nname = \"alt\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/outro/indice\"\nchecksum = \"{H64}\"\n\n[[package]]\nname = \"g\"\nversion = \"1.0.0\"\nsource = \"git+https://github.com/u/g?branch=main#{SHA}\"\n\n[[package]]\nname = \"meu\"\nversion = \"0.1.0\"\n"
    ));
    let a = achar(&v, "a");
    assert_eq!(
        (a.via, a.host.as_deref(), a.hash),
        (Via::Registro, Some("index.crates.io"), true)
    );
    assert!(!achar(&v, "s").hash);
    assert_eq!(achar(&v, "alt").host.as_deref(), Some("github.com"));
    assert_eq!(achar(&v, "g").via, Via::Git { fixo: true });
    assert_eq!(achar(&v, "meu").via, Via::Local);
}

#[test]
fn cargo_checksum_na_secao_metadata_e_entrada_invalida() {
    let origem = "registry+https://github.com/rust-lang/crates.io-index";
    let v = cargo(&format!(
        "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"{origem}\"\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"{origem}\"\n[metadata]\n\"checksum a 1.0.0 ({origem})\" = \"{H64}\"\n\"checksum b 1.0.0 ({origem})\" = \"<none>\"\n"
    ));
    assert!(achar(&v, "a").hash);
    assert!(!achar(&v, "b").hash);
    assert!(ler_cargo(b"[[package").is_err());
}

#[test]
fn cargo_de_5_mb_e_lido_rapido() {
    let mut t = String::new();
    let mut i = 0;
    while t.len() < 5 << 20 {
        t.push_str(&format!(
            "[[package]]\nname = \"p{i}\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{H64}\"\n\n"
        ));
        i += 1;
    }
    let ini = std::time::Instant::now();
    assert_eq!(cargo(&t).len(), i);
    eprintln!("Cargo.lock de 5 MB ({i} pacotes): {:?}", ini.elapsed());
    assert!(ini.elapsed().as_secs() < 30);
}

// ---- Composer --------------------------------------------------------------------------------

fn composer(pacotes: &str) -> Vec<Pacote> {
    let t = format!("{{\"packages\":{pacotes},\"packages-dev\":[]}}");
    ler_composer(t.as_bytes()).unwrap()
}

#[test]
fn composer_shasum_reference_path_e_git() {
    let v = composer(&format!(
        r#"[{{"name":"v/oficial","dist":{{"type":"zip","url":"https://api.github.com/repos/v/o/zipball/{SHA}","shasum":"","reference":"{SHA}"}},"notification-url":"https://packagist.org/downloads/"}},
            {{"name":"v/semhash","dist":{{"type":"zip","url":"https://mirror.exemplo/a.zip","shasum":""}}}},
            {{"name":"v/local","dist":{{"type":"path","url":"../l","reference":"x"}}}},
            {{"name":"v/git","source":{{"type":"git","url":"https://github.com/v/g.git","reference":"main"}}}},
            {{"name":"v/inseguro","source":{{"type":"git","url":"{}"}},"dist":{{"type":"zip","url":"{}","reference":"{SHA}"}},"notification-url":"https://packagist.org/downloads/"}},
            {{"name":"v/meta","type":"metapackage"}}]"#,
        http("h.exemplo/r.git"),
        http("h.exemplo/a.zip")
    ));
    let o = achar(&v, "v/oficial");
    assert_eq!(
        (o.via, o.host.as_deref(), o.hash),
        (Via::Registro, Some("packagist.org"), true)
    );
    let s = achar(&v, "v/semhash");
    assert_eq!(
        (s.via, s.host.as_deref(), s.hash),
        (Via::Url, Some("mirror.exemplo"), false)
    );
    assert_eq!(achar(&v, "v/local").via, Via::Local);
    assert_eq!(achar(&v, "v/git").via, Via::Git { fixo: false });
    assert!(achar(&v, "v/inseguro").inseguro);
    assert!(v.iter().all(|p| p.nome != "v/meta"));
    assert!(ler_composer(b"[]").is_err());
    assert!(ler_composer(br#"{"packages":[],"packages":[]}"#).is_err());
}

// ---- requirements ----------------------------------------------------------------------------

fn pip(t: &str) -> Vec<Pacote> {
    ler_requirements(t.as_bytes()).unwrap()
}

#[test]
fn requirements_fixado_sem_hash_e_com_hash() {
    let p = um(pip("a==1.0\nb>=2\n# c==1\n"));
    assert_eq!(
        (p.nome.as_str(), p.via, p.hash),
        ("a", Via::Registro, false)
    );
    let p = um(pip(&format!(
        "a[x]==1.0 ; python_version > \"3\" \\\n    --hash=sha256:{H64}\n"
    )));
    assert!(p.hash);
}

#[test]
fn requirements_indices_e_host_confiavel() {
    let v = pip(
        "--index-url https://u:${TOKEN}@pypi.interno.exemplo/simple\n--extra-index-url=https://outro.exemplo/simple\n-ihttps://curto.exemplo/s\n--find-links https://links.exemplo/\n--extra-index https://abrev.exemplo/\n--trusted-host h.exemplo:8080\n-r outro.txt\n-c constraints.txt\n",
    );
    let hosts: Vec<_> = v.iter().filter_map(|p| p.host.as_deref()).collect();
    assert_eq!(
        hosts,
        [
            "pypi.interno.exemplo",
            "outro.exemplo",
            "curto.exemplo",
            "links.exemplo",
            "abrev.exemplo",
            "h.exemplo"
        ]
    );
    assert!(v.last().unwrap().inseguro);
    assert!(v.iter().all(|p| p.hash));
    // Uma variável no lugar do endereço: não dá para saber para onde aponta.
    assert!(ler_requirements(b"--index-url ${PIP_INDEX}\n").is_err());
}

#[test]
fn requirements_url_git_e_local() {
    let v = pip(&format!(
        "pkg @ git+https://github.com/u/r@main\nfixo @ git+ssh://git@github.com/u/r@{SHA}#egg=fixo\nw @ https://h.exemplo/w.whl#sha256={H64}\nhttps://h.exemplo/s.tar.gz\n-e .\n./x\nfile:///tmp/y\n-e git+{}@v1#egg=e\n",
        http("h.exemplo/e")
    ));
    assert_eq!(achar(&v, "pkg").via, Via::Git { fixo: false });
    assert_eq!(achar(&v, "fixo").via, Via::Git { fixo: true });
    let w = achar(&v, "w");
    assert_eq!((w.via, w.hash), (Via::Url, true));
    assert!(v.iter().any(|p| p.via == Via::Url && !p.hash));
    assert_eq!(v.iter().filter(|p| p.via == Via::Local).count(), 3);
    assert!(achar(&v, "e").inseguro);
}

#[test]
fn requirements_em_utf16() {
    let t: Vec<u8> = "\u{FEFF}a==1.0\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(um(ler_requirements(&t).unwrap()).nome, "a");
}

// ---- Gradle ----------------------------------------------------------------------------------

fn em_repositorios(corpo: &str) -> String {
    format!("repositories {{\n{corpo}\n}}\n")
}

#[test]
fn formas_groovy_e_kotlin() {
    let u = http("h/x");
    for corpo in [
        format!("maven {{ url '{u}' }}"),
        format!("maven {{ url = uri(\"{u}\") }}"),
        format!("maven(\"{u}\")"),
        format!("maven(url = \"{u}\")"),
        format!("maven(uri(\"{u}\"))"),
        format!("maven {{ setUrl(\"{u}\") }}"),
        format!("maven {{ url.set(uri(\"{u}\")) }}"),
        format!("ivy {{ url '{u}' }}"),
        format!("maven {{ url = URI.create(\"{u}\") }}"),
        format!("maven {{\n url = URI(\"{u}\")\n }}"),
    ] {
        let v = repositorios(&em_repositorios(&corpo));
        assert_eq!(v.len(), 1, "{corpo}: {v:?}");
        assert_eq!(v[0].host.as_deref(), Some("h"), "{corpo}");
        assert!(v[0].inseguro, "{corpo}");
    }
    let v = repositorios(&format!("repositories.maven {{ url '{u}' }}\n"));
    assert_eq!((v.len(), v[0].linha), (1, 1));
}

#[test]
fn protocolo_inseguro_liberado() {
    for corpo in [
        "maven {\n url 'https://h/x'\n allowInsecureProtocol true\n }",
        "maven {\n url = uri(\"https://h/x\")\n isAllowInsecureProtocol = true\n }",
        "maven(\"https://h/x\") {\n isAllowInsecureProtocol = true\n }",
    ] {
        let v = repositorios(&em_repositorios(corpo));
        assert!(v.len() == 1 && v[0].inseguro, "{corpo}: {v:?}");
    }
    // A liberação vale só no repositório dela.
    let v = repositorios(&em_repositorios(
        "maven {\n url 'https://a/x'\n }\n maven {\n url 'https://b/x'\n allowInsecureProtocol = true\n }",
    ));
    assert_eq!(
        v.iter().map(|r| r.inseguro).collect::<Vec<_>>(),
        [false, true]
    );
}

#[test]
fn repositorio_local_e_de_publicacao_ficam_fora() {
    for corpo in [
        "maven { url \"$rootDir/../node_modules/react-native/android\" }",
        "maven { url(\"$rootDir/../node_modules/jsc-android/dist\") }",
        "maven { url = uri(layout.buildDirectory.dir(\"repo\")) }",
        "maven { url(new File(['node', '--print', \"require.resolve('react-native')\"].execute(null, rootDir).text.trim(), '../android')) }",
        "maven { url = uri(\"file://${projectDir}/repo\") }",
        "maven { url = uri(\"../repo\") }",
        "maven { url = rootProject.file(\"repo\") }",
        "maven { url \"$rootProject.projectDir/repo\" }",
        "maven { url \"${project(':react-native').projectDir}/../android\" }",
        "maven { url = uri(\"${rootProject.layout.buildDirectory.get()}/repo\") }",
        "mavenLocal()\n mavenCentral()\n google()\n gradlePluginPortal()\n jcenter()",
        "flatDir { dirs 'libs' }",
    ] {
        let v = repositorios(&em_repositorios(corpo));
        assert!(v.is_empty(), "{corpo}: {v:?}");
    }
    let u = http("h/x");
    for t in [
        format!("publishing {{\n repositories {{\n maven {{ url '{u}' }}\n }}\n }}\n"),
        format!("publishing.repositories {{ maven {{ url '{u}' }} }}\n"),
        format!("android {{ url '{u}' }}\n"),
    ] {
        assert!(repositorios(&t).is_empty(), "{t}");
    }
}

#[test]
fn url_interpolada() {
    let host = |corpo: &str| {
        let v = repositorios(&em_repositorios(corpo));
        assert_eq!(v.len(), 1, "{corpo}: {v:?}");
        v[0].host.clone()
    };
    assert_eq!(host("maven { url \"https://h/$v\" }").as_deref(), Some("h"));
    assert_eq!(
        host("maven { url \"https://u:$token@h/x\" }").as_deref(),
        Some("h")
    );
    for corpo in [
        "maven { url \"https://$h/x\" }",
        "maven { url = uri(repoUrl) }",
        "maven { url \"$repoUrl/maven\" }",
        "maven { url \"https://h\" + sufixo }",
        "maven(rootProject.ext.url)",
    ] {
        assert_eq!(host(corpo), None, "{corpo}");
    }
}

#[test]
fn comentario_nao_conta() {
    let u = http("h/x");
    let t = em_repositorios(&format!(
        "// maven {{ url '{u}' }}\n /* maven(\"{u}\") */\n println(\"url '{u}'\")"
    ));
    assert!(repositorios(&t).is_empty());
}

#[test]
fn gradle_hostil_termina_logo() {
    let ini = std::time::Instant::now();
    for t in [
        "repositories {".repeat(200_000),
        format!("repositories {{ {} }}", "maven { url x }\n".repeat(100_000)),
        format!("repositories {{ {} }}", "maven(".repeat(100_000)),
        format!(
            "repositories {{ {}{{ {} }} }}",
            "a.".repeat(1_000_000),
            "url x\n".repeat(10_000)
        ),
    ] {
        let _ = repositorios(&t);
    }
    assert!(ini.elapsed().as_secs() < 30, "{:?}", ini.elapsed());
}

// ---- wrapper ---------------------------------------------------------------------------------

const URL_GRADLE: &str =
    "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.0-bin.zip";

#[test]
fn wrapper_oficial_com_e_sem_sha() {
    let w = ler_wrapper(&format!("{URL_GRADLE}\ndistributionSha256Sum={H64}\n")).unwrap();
    assert_eq!(w.host.as_deref(), Some("services.gradle.org"));
    assert!(w.tem_sha256 && !w.inseguro);
    assert!(!ler_wrapper(URL_GRADLE).unwrap().tem_sha256);
    let curto = format!("{URL_GRADLE}\ndistributionSha256Sum=abc\n");
    assert!(!ler_wrapper(&curto).unwrap().tem_sha256);
}

#[test]
fn wrapper_outro_host_inseguro_e_sem_url() {
    let w = ler_wrapper("distributionUrl : https\\://u\\:s@mirror.exemplo/g.zip").unwrap();
    assert_eq!(w.host.as_deref(), Some("mirror.exemplo"));
    let w = ler_wrapper("distributionUrl=http\\://services.gradle.org/g.zip").unwrap();
    assert!(w.inseguro);
    assert!(ler_wrapper("distributionBase=GRADLE_USER_HOME\n").is_err());
    let w = ler_wrapper("distributionUrl=../gradle.zip").unwrap();
    assert!(w.local && w.host.is_none());
}

#[test]
fn wrapper_segue_as_regras_do_properties_do_java() {
    // Escapes, continuação, separador por espaço e a última repetição vence.
    let t = "# c\ndistributionUrl=https\\://services.gradle.org/g.zip\n  distribution\\u0055rl https\\://mau\\\n    .exemplo/g.zip\n";
    assert_eq!(ler_wrapper(t).unwrap().host.as_deref(), Some("mau.exemplo"));
    let t = "distributionUrl=x\rdistributionUrl\\\n=https\\://h.exemplo/g.zip";
    assert_eq!(ler_wrapper(t).unwrap().host.as_deref(), Some("h.exemplo"));
}

// ---- conector --------------------------------------------------------------------------------

fn rodar(r: &RepoTeste) -> SaidaValidador {
    CadeiaDeSuprimentos.executar(&contexto(r)).unwrap()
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

fn repo(arquivos: &[(&str, &str)]) -> RepoTeste {
    let r = RepoTeste::novo();
    for (nome, conteudo) in arquivos {
        r.escrever(nome, conteudo);
    }
    r
}

fn regras(s: &SaidaValidador) -> Vec<&str> {
    let mut v: Vec<&str> = s.criticas.iter().map(|c| c.regra.as_str()).collect();
    v.sort();
    v
}

fn evidencias(s: &SaidaValidador) -> Vec<String> {
    s.criticas
        .iter()
        .map(|c| c.evidencia.em(Idioma::En))
        .collect()
}

fn nvs(s: &SaidaValidador) -> Vec<(String, &'static str)> {
    s.nao_verificados
        .iter()
        .map(|n| (n.o_que.em(Idioma::En), n.motivo.chave()))
        .collect()
}

fn lock_npm(pacotes: &str) -> String {
    format!("{{\"lockfileVersion\":3,\"packages\":{{{pacotes}}}}}")
}

fn pacote_npm(nome: &str, url: &str, resto: &str) -> String {
    format!(
        "\"node_modules/{nome}\":{{\"resolved\":\"{url}\",\"integrity\":\"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\"{resto}}}"
    )
}

fn limpo_npm() -> String {
    lock_npm(&pacote_npm(
        "a",
        "https://registry.npmjs.org/a/-/a-1.tgz",
        "",
    ))
}

#[test]
fn registrado_em_todos() {
    assert!(todos().iter().any(|x| x.id() == "supply-chain"));
}

#[test]
fn cada_regra_tem_caso_que_falha_e_caso_limpo() {
    use repoguard::catalogo::{NivelRegra, buscar};
    use repoguard::modelo::Nivel;
    let ruim_git = lock_npm(&format!(
        "\"\":{{\"dependencies\":{{\"r\":\"github:u/r\"}}}},{}",
        pacote_npm("r", "git+ssh://git@github.com/u/r.git#main", "")
    ));
    type Caso<'a> = (&'a str, String);
    let casos: Vec<(&str, Nivel, Caso, Caso)> = vec![
        (
            "supply-chain.insecure-source",
            Nivel::Alto,
            (
                "package-lock.json",
                lock_npm(&pacote_npm(
                    "a",
                    &http("registry.npmjs.org/a/-/a-1.tgz"),
                    "",
                )),
            ),
            ("package-lock.json", limpo_npm()),
        ),
        (
            "supply-chain.unknown-source",
            Nivel::Medio,
            (
                "package-lock.json",
                lock_npm(&pacote_npm("a", "https://mirror.exemplo/a.tgz", "")),
            ),
            ("package-lock.json", limpo_npm()),
        ),
        (
            "supply-chain.unpinned-git",
            Nivel::Medio,
            ("package-lock.json", ruim_git.clone()),
            (
                "package-lock.json",
                ruim_git.replace("#main", &format!("#{SHA}")),
            ),
        ),
        (
            "supply-chain.missing-integrity",
            Nivel::Medio,
            ("requirements.txt", "a==1.0\n".to_string()),
            ("requirements.txt", format!("a==1.0 --hash=sha256:{H64}\n")),
        ),
        (
            "supply-chain.wrapper-unverified",
            Nivel::Medio,
            (
                "gradle/wrapper/gradle-wrapper.properties",
                format!("{URL_GRADLE}\n"),
            ),
            (
                "gradle/wrapper/gradle-wrapper.properties",
                format!("{URL_GRADLE}\ndistributionSha256Sum={H64}\n"),
            ),
        ),
        (
            "supply-chain.install-script",
            Nivel::Baixo,
            (
                "package-lock.json",
                lock_npm(&pacote_npm(
                    "a",
                    "https://registry.npmjs.org/a/-/a-1.tgz",
                    ",\"hasInstallScript\":true",
                )),
            ),
            ("package-lock.json", limpo_npm()),
        ),
    ];
    for (regra, nivel, ruim, limpo) in casos {
        assert_eq!(
            buscar(regra).unwrap().nivel,
            NivelRegra::Fixo(nivel),
            "{regra}"
        );
        let s = rodar(&repo(&[(ruim.0, &ruim.1)]));
        assert_eq!(regras(&s), [regra]);
        assert_eq!(s.criticas[0].local.arquivo.as_deref(), Some(ruim.0));
        assert!(s.nao_verificados.is_empty(), "{regra}: {:?}", nvs(&s));
        let s = rodar(&repo(&[(limpo.0, &limpo.1)]));
        assert!(s.criticas.is_empty(), "{regra}: {:?}", s.criticas);
        assert!(s.nao_verificados.is_empty(), "{regra}: {:?}", nvs(&s));
        assert_eq!(s.cobertura.itens_varridos, 1);
    }
}

#[test]
fn mil_pacotes_do_mesmo_espelho_sao_um_achado() {
    let p: Vec<String> = (0..1000)
        .map(|i| pacote_npm(&format!("p{i}"), "https://mirror.exemplo/a.tgz", ""))
        .collect();
    let s = rodar(&repo(&[("package-lock.json", &lock_npm(&p.join(",")))]));
    assert_eq!(regras(&s), ["supply-chain.unknown-source"]);
    let e = &evidencias(&s)[0];
    assert!(e.contains("mirror.exemplo") && e.contains("1000"), "{e}");
}

#[test]
fn pacote_inseguro_nao_sai_tambem_como_desconhecido() {
    let t = lock_npm(&pacote_npm("a", &http("mirror.exemplo/a.tgz"), ""));
    let s = rodar(&repo(&[("package-lock.json", &t)]));
    assert_eq!(regras(&s), ["supply-chain.insecure-source"]);
}

#[test]
fn achados_tem_teto_com_aviso() {
    let p: Vec<String> = (0..250)
        .map(|i| pacote_npm(&format!("p{i}"), &format!("https://h{i}.exemplo/a.tgz"), ""))
        .collect();
    let s = rodar(&repo(&[("package-lock.json", &lock_npm(&p.join(",")))]));
    assert_eq!(s.criticas.len(), 200);
    assert!(s.conferir_a_mao.is_empty(), "{:?}", s.conferir_a_mao);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", nvs(&s));
}

#[test]
fn script_de_instalacao_lista_ate_20_nomes() {
    let p: Vec<String> = (0..25)
        .map(|i| {
            pacote_npm(
                &format!("p{i:02}"),
                &format!("https://registry.npmjs.org/p{i:02}/-/p.tgz"),
                ",\"hasInstallScript\":true",
            )
        })
        .collect();
    let s = rodar(&repo(&[("package-lock.json", &lock_npm(&p.join(",")))]));
    let e = &evidencias(&s)[0];
    assert!(
        e.contains("25") && e.contains("p19") && !e.contains("p20") && e.contains("5 more"),
        "{e}"
    );

    for (script, achado) in [
        ("preinstall", true),
        ("install", true),
        ("postinstall", true),
        ("prepare", false),
    ] {
        let t = format!("{{\"scripts\":{{\"{script}\":\"node x.js\"}}}}");
        let s = rodar(&repo(&[("pkg/package.json", &t)]));
        assert_eq!(!s.criticas.is_empty(), achado, "{script}");
        assert_eq!(s.cobertura.itens_varridos, 1);
    }
    let t = "{\"scripts\":{\"postinstall\":\"x\"}}";
    let s = rodar(&repo(&[
        ("node_modules/a/package.json", t),
        ("package.json", "{}"),
    ]));
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn lockfile_sem_leitor_sai_nao_verificado_pelo_nome() {
    let v1 = "{\"lockfileVersion\":1,\"dependencies\":{}}";
    let s = rodar(&repo(&[
        ("yarn.lock", "x"),
        ("poetry.lock", "x"),
        ("uv.lock", "x"),
        ("package-lock.json", v1),
    ]));
    let mut nomes: Vec<String> = nvs(&s).into_iter().map(|(n, _)| n).collect();
    nomes.sort();
    assert_eq!(
        nomes,
        ["package-lock.json", "poetry.lock", "uv.lock", "yarn.lock"]
    );
    assert_eq!(s.cobertura.itens_varridos, 0);
}

#[test]
fn inclusao_que_nao_e_requirements_sai_nao_verificada() {
    let s = rodar(&repo(&[
        ("requirements.txt", "-r deps.txt\n-r requirements-dev.txt\n"),
        ("requirements-dev.txt", ""),
        ("deps.txt", ""),
    ]));
    assert_eq!(
        nvs(&s),
        [("deps.txt".to_string(), "supply-chain.include_not_read")]
    );
}

#[test]
fn inclusao_repetida_nao_multiplica_o_relatorio() {
    let repetidas = "-r deps.txt\n-r fora.txt\n".repeat(20_000);
    let s = rodar(&repo(&[("requirements.txt", &repetidas), ("deps.txt", "")]));
    assert_eq!(s.nao_verificados.len(), 2, "{}", s.nao_verificados.len());
}

#[test]
fn aninhamento_hostil_vira_erro_sem_estourar_a_pilha() {
    let ini = std::time::Instant::now();
    let fundo = "[".repeat(1_000_000);
    assert!(
        ler_npm(
            format!(
                "{{\"lockfileVersion\":3,\"packages\":{{\"a\":{{\"dependencies\":{{\"x\":{fundo}"
            )
            .as_bytes()
        )
        .is_err()
    );
    assert!(ler_composer(format!("{{\"packages\":{fundo}").as_bytes()).is_err());
    assert!(ler_cargo(format!("a = {fundo}").as_bytes()).is_err());
    let tracos = format!(
        "lockfileVersion: '9.0'\npackages:\n  a:\n    {}x\n",
        "- ".repeat(1_000_000)
    );
    assert!(ler_pnpm(tracos.as_bytes()).is_err());
    assert!(ini.elapsed().as_secs() < 20, "{:?}", ini.elapsed());
}

#[test]
fn pnpm_9_vira_item_para_conferir() {
    let t = "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\n";
    let s = rodar(&repo(&[("pnpm-lock.yaml", t)]));
    assert_eq!(s.conferir_a_mao.len(), 1, "{:?}", s.conferir_a_mao);
    assert!(s.nao_verificados.is_empty() && s.criticas.is_empty());
}

#[test]
fn url_do_gradle_nao_literal_sai_nao_verificada() {
    let t = "repositories {\n  maven { url = uri(repoUrl) }\n}\n";
    let s = rodar(&repo(&[("app/build.gradle.kts", t)]));
    assert_eq!(
        nvs(&s),
        [(
            "app/build.gradle.kts:2".to_string(),
            "supply-chain.gradle_url_unknown"
        )]
    );
    assert!(s.criticas.is_empty());
}

#[test]
fn gradle_vira_achado_na_linha() {
    let t = format!(
        "repositories {{\n  maven {{ url 'https://jitpack.io' }}\n  maven {{ url '{}' }}\n  maven {{ url 'https://repo1.maven.org/maven2' }}\n}}\n",
        http("h.exemplo/x")
    );
    let s = rodar(&repo(&[("settings.gradle", &t)]));
    let visto: Vec<(&str, Option<u32>)> = s
        .criticas
        .iter()
        .map(|c| (c.regra.as_str(), c.local.linha))
        .collect();
    assert_eq!(
        visto,
        [
            ("supply-chain.unknown-source", Some(2)),
            ("supply-chain.insecure-source", Some(3))
        ]
    );
}

#[test]
fn origem_sem_host_e_nao_verificada() {
    let t = lock_npm(&pacote_npm("a", "https://$$$/a.tgz", ""));
    let s = rodar(&repo(&[("package-lock.json", &t)]));
    assert_eq!(
        nvs(&s),
        [("package-lock.json".to_string(), "supply-chain.unknown_host")]
    );
}

#[test]
fn acima_do_limite_e_nao_verificado_e_lockfile_grande_e_lido() {
    let grande = format!("{}{}", limpo_npm(), " ".repeat(6 << 20));
    let s = rodar(&repo(&[("package-lock.json", &grande)]));
    assert!(s.nao_verificados.is_empty(), "{:?}", nvs(&s));
    assert_eq!(s.cobertura.itens_varridos, 1);
    let enorme = " ".repeat((32 << 20) + 1);
    let s = rodar(&repo(&[
        ("Cargo.lock", &enorme),
        ("build.gradle", &" ".repeat((5 << 20) + 1)),
    ]));
    let mut v = nvs(&s);
    v.sort();
    assert_eq!(
        v,
        [
            ("Cargo.lock".to_string(), "supply-chain.too_large"),
            ("build.gradle".to_string(), "supply-chain.too_large")
        ]
    );
}

#[test]
fn link_simbolico_nao_e_seguido() {
    let r = repo(&[("fora.txt", "a==1.0\n")]);
    if comum::link_arquivo(
        &r.caminho().join("fora.txt"),
        &r.caminho().join("requirements.txt"),
    ) {
        let s = rodar(&r);
        assert!(s.criticas.is_empty(), "{:?}", s.criticas);
        assert_eq!(s.nao_verificados.len(), 1, "{:?}", nvs(&s));
    }
}

#[test]
fn sem_nenhum_arquivo_conhecido_nao_se_aplica() {
    assert!(!CadeiaDeSuprimentos.aplica(&contexto(&repo(&[("a.rs", "")]))));
    for nome in [
        "package.json",
        "yarn.lock",
        "settings.gradle.kts",
        "requirements/base.txt",
    ] {
        assert!(
            CadeiaDeSuprimentos.aplica(&contexto(&repo(&[(nome, "")]))),
            "{nome}"
        );
    }
}

#[test]
fn credencial_na_url_nao_aparece() {
    let segredo = ["tok", "en-muito-secreto"].concat();
    let url = format!("https://usuario:{segredo}@mirror.exemplo/a.tgz?k={segredo}");
    let r = repo(&[
        ("package-lock.json", &lock_npm(&pacote_npm("a", &url, ""))),
        (
            "requirements.txt",
            &format!("--index-url {url}\n--trusted-host {segredo}@h\n"),
        ),
        (
            "gradle/wrapper/gradle-wrapper.properties",
            &format!("distributionUrl={url}\n"),
        ),
        (
            "build.gradle",
            &format!("repositories {{ maven {{ url '{url}' }} }}\n"),
        ),
    ]);
    r.commit("base");
    for formato in ["text", "json", "markdown"] {
        let saida = comum::repoguard()
            .current_dir(r.caminho())
            .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
            .args(["scan", "--format", formato])
            .output()
            .unwrap();
        let texto = String::from_utf8(saida.stdout).unwrap();
        assert!(
            texto.contains("supply-chain.unknown-source"),
            "{formato}: {texto}"
        );
        assert!(texto.contains("mirror.exemplo"), "{formato}");
        let de_fora: Vec<&str> = texto.lines().filter(|l| l.contains(&segredo)).collect();
        assert!(de_fora.is_empty(), "{formato}: {de_fora:?}");
    }
}

#[test]
fn todo_motivo_tem_texto_nos_idiomas() {
    let s = rodar(&repo(&[("yarn.lock", "x")]));
    for idioma in Idioma::TODOS {
        assert!(!t(idioma, &s.nao_verificados[0].motivo).is_empty());
    }
}
