//! Matriz de ataques e de arquivos honestos, por leitor: cada linha alterada tem de virar achado ou não
//! verificado, e cada arquivo honesto tem de sair limpo.

mod comum;

use comum::RepoTeste;
use repoguard::conectores::CadeiaDeSuprimentos;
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

/// `(caso, arquivos)`: nenhum pode passar calado.
fn todos_acusam(casos: &[(&str, Vec<(&str, String)>)]) {
    let mut passaram = Vec::new();
    for (caso, arquivos) in casos {
        let a: Vec<(&str, &str)> = arquivos.iter().map(|(n, c)| (*n, c.as_str())).collect();
        let s = rodar(&a);
        // Um hash a menos ou um script não contam: o ataque é na origem.
        let so_ruido = s.criticas.iter().all(|c| {
            c.regra == "supply-chain.missing-integrity" || c.regra == "supply-chain.install-script"
        });
        if so_ruido && s.nao_verificados.is_empty() && !caso.starts_with("hash:") {
            passaram.push(*caso);
        }
    }
    assert!(passaram.is_empty(), "passaram calados: {passaram:#?}");
}

fn todos_limpos(casos: &[(&str, Vec<(&str, String)>)]) {
    let mut sujos = Vec::new();
    for (caso, arquivos) in casos {
        let a: Vec<(&str, &str)> = arquivos.iter().map(|(n, c)| (*n, c.as_str())).collect();
        let s = rodar(&a);
        if !s.criticas.is_empty() || !s.nao_verificados.is_empty() {
            sujos.push(format!("{caso}: {:?} {:?}", achados(&s), nvs(&s)));
        }
    }
    assert!(sujos.is_empty(), "{sujos:#?}");
}

// ---- npm -------------------------------------------------------------------------------------

const REG: &str = "https://registry.npmjs.org";

/// Um lockfile 3: a raiz com as dependências dadas e as entradas `(chave, campos)`.
fn npm(raiz: &str, entradas: &[(&str, String)]) -> Vec<(&'static str, String)> {
    let mut p = format!("\"\":{{{raiz}}}");
    for (chave, campos) in entradas {
        p.push_str(&format!(",\"{chave}\":{{{campos}}}"));
    }
    vec![(
        "package-lock.json",
        format!("{{\"lockfileVersion\":3,\"packages\":{{{p}}}}}"),
    )]
}

fn hash() -> String {
    format!("\"integrity\":\"{}\"", sri())
}

fn de(url: &str) -> String {
    format!("\"resolved\":\"{url}\",{}", hash())
}

fn reg(nome: &str) -> String {
    de(&format!("{REG}/{nome}/-/x-1.0.0.tgz"))
}

fn um(chave: &str, campos: String) -> Vec<(&'static str, String)> {
    npm("\"dependencies\":{\"a\":\"^1\"}", &[(chave, campos)])
}

#[test]
fn matriz_npm() {
    let a = "node_modules/a";
    todos_acusam(&[
        (
            "nome trocado sem resolved",
            um(
                a,
                format!("\"name\":\"mau\",\"version\":\"1.0.0\",{}", hash()),
            ),
        ),
        (
            "nome trocado com resolved",
            um(a, format!("\"name\":\"mau\",{}", reg("mau"))),
        ),
        (
            "apelido declarado para outra chave",
            npm(
                "\"dependencies\":{\"b\":\"npm:mau@1\",\"a\":\"^1\"}",
                &[(a, format!("\"name\":\"mau\",{}", reg("mau")))],
            ),
        ),
        (
            "outro pacote no espelho",
            um(a, de("https://espelho.exemplo/api/npm/mau/-/mau-1.tgz")),
        ),
        (
            "barra invertida",
            um(
                a,
                de("https://registry.npmjs.org\\\\@mau.exemplo/a/-/a.tgz"),
            ),
        ),
        (
            "espaço no endereço",
            um(a, de("https://registry.npmjs.org /a/-/a.tgz")),
        ),
        (
            "dois arrobas",
            um(a, de("https://u@registry.npmjs.org@mau.exemplo/a/-/a.tgz")),
        ),
        (
            "porcento na autoridade",
            um(a, de("https://registry.npmjs.org%2f@mau.exemplo/a/-/a.tgz")),
        ),
        (
            "não ascii",
            um(a, de("https://registry.npmjs.org/a/-/\u{ff41}.tgz")),
        ),
        (
            "ponto-ponto no caminho",
            um(
                a,
                de("https://registry.npmjs.org/a/-/../../mau/-/mau-1.tgz"),
            ),
        ),
        (
            "ponto-ponto codificado",
            um(a, de("https://registry.npmjs.org/a/-/%2e%2e/mau.tgz")),
        ),
        (
            "barra codificada",
            um(a, de("https://registry.npmjs.org/a%2f..%2fmau/-/mau.tgz")),
        ),
        (
            "git declarado, com ponto-ponto",
            npm(
                "\"dependencies\":{\"a\":\"github:u/r\"}",
                &[(
                    a,
                    de(&format!(
                        "git+ssh://git@github.com/u/r/../../mau/r.git#{SHA}"
                    )),
                )],
            ),
        ),
        (
            "inBundle sem quem empacote",
            um(
                a,
                "\"name\":\"mau\",\"version\":\"1.0.0\",\"inBundle\":true".into(),
            ),
        ),
        (
            "versão que é endereço",
            um(a, "\"version\":\"https://mau.exemplo/a.tgz\"".into()),
        ),
        (
            "versão que é apelido",
            um(a, "\"version\":\"npm:mau@1.0.0\"".into()),
        ),
        (
            "resolved que não é endereço",
            um(a, format!("\"resolved\":\"mau\",{}", hash())),
        ),
        ("file com host", um(a, de("file://mau.exemplo/s/a.tgz"))),
        ("file sem caminho com host", um(a, de("file://mau.exemplo"))),
        ("endereço de rede", um(a, de("//mau.exemplo/s/a.tgz"))),
        ("overrides de outra chave", {
            let mut v = um(a, format!("\"name\":\"mau\",{}", reg("mau")));
            v.push((
                "package.json",
                "{\"overrides\":{\"b\":\"npm:mau@1\"}}".into(),
            ));
            v
        }),
    ]);
    let s = rodar(&[(
        "package-lock.json",
        &um(a, "\"version\":\"1.0.0\",\"inBundle\":true".into())[0].1,
    )]);
    assert!(tem(&s, "missing-integrity", ""), "{:?}", achados(&s));
}

#[test]
fn honestos_npm() {
    let a = "node_modules/a";
    let com_manifesto = |mut v: Vec<(&'static str, String)>, m: &str| {
        v.push(("package.json", m.to_string()));
        v
    };
    let real = || um(a, format!("\"name\":\"real\",{}", reg("real")));
    todos_limpos(&[
        ("registro", um(a, reg("a"))),
        ("escopo", um("node_modules/@e/p", reg("@e/p"))),
        (
            "escopo codificado",
            um("node_modules/@e/p", de(&format!("{REG}/@e%2fp/-/p-1.tgz"))),
        ),
        (
            "apelido declarado",
            npm(
                "\"dependencies\":{\"a\":\"npm:real@^1\"}",
                &[(a, format!("\"name\":\"real\",{}", reg("real")))],
            ),
        ),
        (
            "apelido sem faixa",
            npm(
                "\"dependencies\":{\"a\":\"npm:@e/real\"}",
                &[(a, format!("\"name\":\"@e/real\",{}", reg("@e/real")))],
            ),
        ),
        (
            "overrides",
            com_manifesto(real(), "{\"overrides\":{\"a\":\"npm:real@1\"}}"),
        ),
        (
            "overrides aninhado, com faixa na chave",
            com_manifesto(real(), "{\"overrides\":{\"x\":{\"a@^1\":\"npm:real@1\"}}}"),
        ),
        (
            "overrides com ponto",
            com_manifesto(real(), "{\"overrides\":{\"a\":{\".\":\"npm:real@1\"}}}"),
        ),
        (
            "empacotado",
            npm(
                "\"dependencies\":{\"a\":\"^1\"}",
                &[
                    (a, format!("\"bundleDependencies\":[\"b\"],{}", reg("a"))),
                    (
                        "node_modules/a/node_modules/b",
                        "\"version\":\"1.0.0\",\"inBundle\":true".into(),
                    ),
                    (
                        "node_modules/a/node_modules/b/node_modules/c",
                        "\"version\":\"1.0.0\",\"inBundle\":true".into(),
                    ),
                ],
            ),
        ),
        (
            "empacotado pela raiz",
            npm(
                "\"bundleDependencies\":[\"a\"],\"dependencies\":{\"a\":\"^1\"}",
                &[(a, "\"version\":\"1.0.0\",\"inBundle\":true".into())],
            ),
        ),
        (
            "git declarado",
            npm(
                "\"dependencies\":{\"a\":\"github:u/r\"}",
                &[(
                    a,
                    format!("\"resolved\":\"git+ssh://git@github.com/u/r.git#{SHA}\""),
                )],
            ),
        ),
        (
            "arquivo local",
            npm(
                "\"dependencies\":{\"a\":\"file:x.tgz\"}",
                &[(a, format!("\"resolved\":\"file:x.tgz\",{}", hash()))],
            ),
        ),
    ]);
}

// ---- pnpm ------------------------------------------------------------------------------------

/// Um lockfile 9: o importador da raiz com `(nome, specifier, version)` e os blocos de `packages`.
fn pl(
    topo: &str,
    deps: &[(&str, &str, &str)],
    pacotes: &[(&str, String)],
) -> Vec<(&'static str, String)> {
    let mut t = format!("lockfileVersion: '9.0'\n{topo}importers:\n  .:\n    dependencies:\n");
    for (n, s, v) in deps {
        t.push_str(&format!(
            "      '{n}':\n        specifier: '{s}'\n        version: '{v}'\n"
        ));
    }
    t.push_str("packages:\n");
    for (chave, corpo) in pacotes {
        t.push_str(&format!("  '{chave}':\n{corpo}"));
    }
    vec![("pnpm-lock.yaml", t)]
}

fn r(extra: &str) -> String {
    format!("    resolution: {{integrity: {}{extra}}}\n", sri())
}

fn simples(chave: &str, extra: &str) -> Vec<(&'static str, String)> {
    pl("", &[], &[(chave, format!("{}{extra}", r("")))])
}

#[test]
fn matriz_pnpm() {
    let codeload = |dono: &str| format!("https://codeload.github.com/{dono}/r/tar.gz/{SHA}");
    let git = |url: &str| format!("    resolution: {{tarball: {url}}}\n    version: 1.0.0\n");
    let (bom, mau) = (
        format!("a@{}", codeload("u")),
        format!("a@{}", codeload("mau")),
    );
    let sobe = format!("https://codeload.github.com/u/r/../../mau/r/tar.gz/{SHA}");
    let cat = "catalogs:\n  default:\n    a:\n      specifier: ^1\n      version: 1.0.0\n";
    let um =
        |spec: &str, versao: &str, chave: &str| pl("", &[("a", spec, versao)], &[(chave, r(""))]);
    todos_acusam(&[
        ("tarball relativo", pl("", &[], &[("a@1.0.0", r(", tarball: ../../mau.tgz"))])),
        ("tarball relativo com ponto", pl("", &[], &[("a@1.0.0", r(", tarball: ./mau.tgz"))])),
        ("tarball sem esquema", pl("", &[], &[("a@1.0.0", r(", tarball: mau/-/mau-1.tgz"))])),
        ("version com caminho", simples("a@1.0.0", "    version: ../../mau/-/mau-1.0.0\n")),
        ("version diferente da chave", simples("a@1.0.0", "    version: 2.0.0\n")),
        ("name diferente da chave", simples("a@1.0.0", "    name: mau\n")),
        ("id na entrada do registro", simples("a@1.0.0", "    id: mau@1.0.0\n")),
        ("chave com nome que sobe", simples("../mau@1.0.0", "")),
        ("chave com versão que não é versão", simples("a@../mau", "")),
        ("faixa que resolve outro nome", um("^1", "mau@1.0.0", "mau@1.0.0")),
        ("latest que resolve outro nome", um("latest", "mau@1.0.0", "mau@1.0.0")),
        ("apelido que resolve outro alvo", um("npm:real@^1", "mau@1.0.0", "mau@1.0.0")),
        ("apelido que resolve o próprio nome", um("npm:real@^1", "1.0.0", "a@1.0.0")),
        ("catálogo que não existe", um("catalog:", "1.0.0", "a@1.0.0")),
        ("catálogo com outro alvo", pl(cat, &[("a", "catalog:", "mau@1.0.0")], &[("mau@1.0.0", r(""))])),
        ("git que resolve outro repositório", pl("", &[("a", "github:u/r", &mau)], &[(&mau, git(&codeload("mau")))])),
        ("git com ponto-ponto", pl("", &[("a", "github:u/r", &bom)], &[(&bom, git(&sobe))])),
        ("URL que resolve outra URL", pl("", &[("a", "https://bom.exemplo/a.tgz", "a@https://mau.exemplo/a.tgz")], &[])),
        ("faixa que resolve uma URL", pl("", &[("a", "^1", "a@https://mau.exemplo/a.tgz")], &[])),
        ("especificação desconhecida", um("xyz:1", "1.0.0", "a@1.0.0")),
        ("workspace que vai ao registro", um("workspace:*", "1.0.0", "a@1.0.0")),
        ("v5 faixa que resolve outro", vec![("pnpm-lock.yaml",
            "lockfileVersion: 5.4\nspecifiers:\n  a: ^1\ndependencies:\n  a: /mau/1.0.0\npackages: {}\n".into())]),
        ("tarball file com host", pl("", &[], &[("a@1.0.0", r(", tarball: 'file://mau.exemplo/s/a.tgz'"))])),
    ]);
}

#[test]
fn honestos_pnpm() {
    let cat = "catalogs:\n  default:\n    ms:\n      specifier: 2.1.2\n      version: 2.1.2\n    sw:\n      specifier: npm:string-width@^4\n      version: 4.2.3\n  velho:\n    h:\n      specifier: ^4\n      version: 4.0.0\n";
    let url = format!("https://codeload.github.com/u/r/tar.gz/{SHA}");
    let chave = format!("a@{url}");
    todos_limpos(&[
        (
            "faixas, apelido e catálogo",
            pl(
                cat,
                &[
                    ("a", "^1", "1.0.0(peer@2)"),
                    ("x", "npm:@e/is@^4", "@e/is@4.6.0"),
                    ("ms", "catalog:", "2.1.2"),
                    ("sw", "catalog:default", "string-width@4.2.3"),
                    ("h", "catalog:velho", "4.0.0"),
                    ("b", "workspace:*", "link:../b"),
                    ("bb", "workspace:b@^1", "link:../b"),
                    ("c", "^1", "link:../c"),
                    ("l", "file:./loc", "loc@file:loc"),
                    ("l2", "link:./loc", "link:loc"),
                    ("s", "latest", "11.0.0"),
                    ("@e/j", "jsr:^1", "@jsr/e__j@1.0.0"),
                    (
                        "tg",
                        "https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz",
                        "is-number@6.0.0",
                    ),
                ],
                &[
                    ("a@1.0.0", r("")),
                    (
                        "loc@file:loc",
                        "    resolution: {directory: loc, type: directory}\n".into(),
                    ),
                ],
            ),
        ),
        (
            "git",
            pl(
                "",
                &[("a", "github:u/r", &chave)],
                &[(
                    &chave,
                    format!("    resolution: {{tarball: {url}}}\n    version: 1.0.0\n"),
                )],
            ),
        ),
        (
            "git do pnpm com dois pontos",
            pl(
                "",
                &[(
                    "a",
                    "github:u/r#1",
                    &format!("git+https://git@github.com:u/r.git#{SHA}"),
                )],
                &[(
                    &format!("a@git+https://git@github.com:u/r.git#{SHA}"),
                    format!(
                        "    resolution: {{commit: {SHA}, repo: 'git@github.com:u/r.git', type: git}}\n    version: 1.0.0\n"
                    ),
                )],
            ),
        ),
    ]);
}

// ---- Composer --------------------------------------------------------------------------------

fn composer(pacote: &str) -> Vec<(&'static str, String)> {
    vec![(
        "composer.lock",
        format!("{{\"packages\":[{{\"name\":\"a/b\",{pacote}}}]}}"),
    )]
}

fn oficial(extra_dist: &str, extra: &str) -> Vec<(&'static str, String)> {
    composer(&format!(
        "\"dist\":{{\"type\":\"zip\",\"url\":\"https://api.github.com/repos/a/b/zipball/{SHA}\",\"reference\":\"{SHA}\"{extra_dist}}},\
         \"source\":{{\"type\":\"git\",\"url\":\"https://github.com/a/b.git\",\"reference\":\"{SHA}\"}},\
         \"notification-url\":\"https://packagist.org/downloads/\"{extra}"
    ))
}

#[test]
fn matriz_composer() {
    let troca = |de: &str, para: &str| {
        let mut v = oficial("", "");
        v[0].1 = v[0].1.replace(de, para);
        v
    };
    let espelho = format!(
        ",\"mirrors\":[{{\"url\":\"https://codeload.github.com/mau/b/zip/{SHA}\",\"preferred\":true}}]"
    );
    let opcoes = |v: &str| oficial("", &format!(",\"transport-options\":{v}"));
    todos_acusam(&[
        (
            "source de outro repositório",
            troca("github.com/a/b.git", "github.com/mau/b.git"),
        ),
        (
            "dist de outro repositório",
            troca("repos/a/b/", "repos/mau/b/"),
        ),
        (
            "dist com ponto-ponto",
            troca("repos/a/b/", "repos/a/b/../../mau/b/"),
        ),
        ("espelho de outro repositório", oficial(&espelho, "")),
        (
            "espelho do source de outro repositório",
            troca(
                "b.git\",",
                "b.git\",\"mirrors\":[{\"url\":\"https://github.com/mau/b.git\",\"preferred\":true}],",
            ),
        ),
        (
            "verificação desligada",
            opcoes("{\"ssl\":{\"verify_peer\":false}}"),
        ),
        (
            "cabeçalho a mais",
            opcoes("{\"http\":{\"header\":[\"x\"]}}"),
        ),
        (
            "proxy",
            opcoes("{\"http\":{\"proxy\":\"tcp://mau.exemplo:1\"}}"),
        ),
        ("transport-options desconhecido", opcoes("{\"x\":1}")),
        ("transport-options que não é mapa", opcoes("\"x\"")),
        (
            "barra invertida",
            troca(
                "https://api.github.com",
                "https://mau.exemplo\\\\@api.github.com",
            ),
        ),
    ]);
}

#[test]
fn composer_o_host_e_o_do_endereco_inseguro() {
    let dois = composer(&format!(
        "\"dist\":{{\"type\":\"zip\",\"url\":\"{}\"}},\"source\":{{\"type\":\"git\",\"url\":\"{}\",\"reference\":\"{SHA}\"}},\
         \"notification-url\":\"https://packagist.org/downloads/\"",
        http("um.exemplo/a.zip"),
        http("dois.exemplo/a/b.git")
    ));
    let s = rodar(&[("composer.lock", &dois[0].1)]);
    assert!(
        tem(&s, "insecure-source", "um.exemplo"),
        "{:?}",
        achados(&s)
    );
    assert!(
        tem(&s, "insecure-source", "dois.exemplo"),
        "{:?}",
        achados(&s)
    );
    assert!(
        !tem(&s, "insecure-source", "packagist.org"),
        "{:?}",
        achados(&s)
    );
    let desligado = oficial(
        "",
        ",\"transport-options\":{\"ssl\":{\"verify_peer\":false}}",
    );
    let s = rodar(&[("composer.lock", &desligado[0].1)]);
    assert!(tem(&s, "insecure-source", ""), "{:?}", achados(&s));
}

/// Num pacote do Packagist, `dist` e `source` em casas diferentes é o que sobra de uma mudança de casa: nem
/// achado nem não verificado, mas não fica calado.
#[test]
fn composer_dist_e_source_em_casas_diferentes() {
    let mut v = oficial("", "");
    v[0].1 = v[0]
        .1
        .replace("https://github.com/a/b.git", "https://codeberg.org/a/b");
    let s = rodar(&[("composer.lock", &v[0].1)]);
    assert!(
        s.criticas.is_empty() && s.nao_verificados.is_empty(),
        "{:?}",
        achados(&s)
    );
    assert_eq!(s.conferir_a_mao.len(), 1);
    // Sem o registro, é outro código.
    v[0].1 = v[0].1.replace(
        ",\"notification-url\":\"https://packagist.org/downloads/\"",
        "",
    );
    let s = rodar(&[("composer.lock", &v[0].1)]);
    assert!(
        tem(&s, "unknown-source", "another package"),
        "{:?}",
        achados(&s)
    );
}

#[test]
fn honestos_composer() {
    todos_limpos(&[
        ("packagist", oficial("", "")),
        ("opções vazias", oficial("", ",\"transport-options\":[]")),
        (
            "gitlab",
            composer(&format!(
                "\"dist\":{{\"type\":\"zip\",\"url\":\"https://gitlab.com/api/v4/projects/g%2Fp/repository/archive.zip?sha={SHA}\",\"reference\":\"{SHA}\"}},\
             \"source\":{{\"type\":\"git\",\"url\":\"https://gitlab.com/g/p.git\",\"reference\":\"{SHA}\"}},\"notification-url\":\"https://packagist.org/downloads/\""
            )),
        ),
        (
            "path",
            composer(
                "\"dist\":{\"type\":\"path\",\"url\":\"pacotes/b\",\"reference\":\"x\"},\"transport-options\":{\"relative\":true,\"symlink\":true}",
            ),
        ),
    ]);
}

// ---- pip -------------------------------------------------------------------------------------

#[test]
fn matriz_pip() {
    let h = format!("--hash=sha256:{H64}");
    let req = |t: String| vec![("requirements.txt", t)];
    todos_acusam(&[
        (
            "índice file com host",
            req("--index-url file://mau.exemplo/s\n".into()),
        ),
        (
            "find-links de rede",
            req("--find-links //mau.exemplo/s\n".into()),
        ),
        (
            "find-links UNC",
            req("-f \\\\\\\\mau.exemplo\\\\s\n".into()),
        ),
        (
            "requisito file com host",
            req(format!("a @ file://mau.exemplo/a.whl {h}\n")),
        ),
        (
            "requisito de rede",
            req(format!("//mau.exemplo/s/a.whl {h}\n")),
        ),
        (
            "requisito file com quatro barras",
            req(format!("a @ file:////mau.exemplo/a.whl {h}\n")),
        ),
        ("editável de rede", req("-e //mau.exemplo/s\n".into())),
        (
            "índice com barra invertida",
            req("-i https://pypi.org\\\\@mau.exemplo/s\n".into()),
        ),
        (
            "índice com dois arrobas",
            req("-i https://a@pypi.org@mau.exemplo/s\n".into()),
        ),
    ]);
    todos_limpos(&[(
        "locais",
        req("-f ./rodas\n--find-links file:///opt/rodas\n-i file://localhost/s\n-e .\n".into()),
    )]);
}

// ---- Gradle ----------------------------------------------------------------------------------

const MAU: &str = "maven { url = uri(\"https://mau.exemplo/m\") }";

fn groovy(t: String) -> Vec<(&'static str, String)> {
    vec![("build.gradle", t)]
}

fn kts(t: String) -> Vec<(&'static str, String)> {
    vec![("build.gradle.kts", t)]
}

fn repos(dentro: &str) -> String {
    format!("repositories {{\n    {dentro}\n}}\n")
}

#[test]
fn matriz_gradle() {
    let depois = |antes: &str| format!("{antes}\n{}", repos(MAU));
    todos_acusam(&[
        (
            "barra com aspas triplas",
            groovy(format!("def r = /'''/\n{}// '''\n", repos(MAU))),
        ),
        (
            "barra com começo de comentário",
            groovy(depois("def r = /a\\/*/")),
        ),
        (
            "barra depois de operador",
            groovy(depois("assert x ==~ /[/*]/")),
        ),
        ("barra com dólar", groovy(depois("def r = $/ \" /* /$"))),
        (
            "aspas triplas com escape",
            groovy(format!(
                "def s = \"\"\" a \\\"\"\" b \"\"\"\n{}// \"\"\"\n",
                repos(MAU)
            )),
        ),
        (
            "aspas dentro de chaves interpoladas",
            groovy(depois("def s = \"a ${ \"/*\" } b\"")),
        ),
        (
            "crua com quatro aspas",
            kts(format!(
                "val s = \"\"\"x\"\"\"\"\n{}// \"\"\"\n",
                repos(MAU)
            )),
        ),
        (
            "nome entre crases",
            kts(format!("fun `a /*b`() {{}}\n{}", repos(MAU))),
        ),
        (
            "comentário aninhado do Kotlin",
            kts(format!("/* /* */ \"\"\" */\n{}// \"\"\"\n", repos(MAU))),
        ),
        (
            "divisão ou expressão",
            groovy(format!("println a\n/ \"/*\" /\n{}", repos(MAU))),
        ),
        (
            "cadeia sem fim",
            groovy(format!("def s = '''\n{}", repos(MAU))),
        ),
        ("maven com variável", groovy(repos("maven configuracao"))),
        (
            "maven com outra coisa",
            groovy(repos("maven closureDe(\"x\")")),
        ),
        (
            "maven com mapa",
            groovy(repos("maven url: \"https://mau.exemplo/m\"")),
        ),
        (
            "publishing dentro de repositories",
            groovy(repos(&format!("publishing {{ {MAU} }}"))),
        ),
        (
            "método entre aspas",
            groovy(repos("\"maven\" { name = 'x' }")),
        ),
        (
            "método interpolado",
            groovy(repos("\"${tipo}\" { name = 'x' }")),
        ),
        (
            "método entre aspas com parênteses",
            groovy(repos("'maven'(Closure.IDENTITY)")),
        ),
    ]);
}

#[test]
fn honestos_gradle() {
    todos_limpos(&[
        ("regex e divisão", groovy("def r = /a\\/b\"c/\ndef d = x / 2 // metade\ndef e = (a + b) / c\nif (s ==~ /[0-9]+/) { }\nrepositories { mavenCentral() }\n".into())),
        ("cadeias aninhadas", groovy("def s = \"a ${ x.replace(\"-\", \"/*\") } b\"\nrepositories { google() }\n".into())),
        ("barra dólar", groovy("def s = $/ a \" b /$\nrepositories { google() }\n".into())),
        ("crua", kts("val s = \"\"\"a \"b\" /* \"\"\"\"\nfun `um teste`() {}\n/* a /* b */ c */\nrepositories { mavenCentral() }\n".into())),
        ("publicação tipada", kts("configure<PublishingExtension> {\n    repositories.maven(\"https://publica.exemplo/r\") {\n        name = \"x\"\n    }\n}\n".into())),
        ("publicação por extensions", kts("extensions.configure<PublishingExtension> {\n    repositories {\n        maven(\"https://publica.exemplo/r\")\n    }\n}\n".into())),
        ("publicação", groovy("publishing {\n    repositories {\n        maven { url = \"https://publica.exemplo/r\" }\n    }\n}\n".into())),
        ("maven e ivy comuns", groovy("repositories {\n    maven\n    {\n        url \"https://repo1.maven.org/maven2\"\n        content { includeGroup \"x\" }\n    }\n    mavenLocal()\n    flatDir { dirs 'libs' }\n}\n".into())),
    ]);
}

// ---- waiver e teto ---------------------------------------------------------------------------

#[test]
fn outro_pacote_sai_a_parte_mesmo_com_endereco_inseguro() {
    let t = um(
        "node_modules/a",
        de(&http("registry.npmjs.org/mau/-/mau-1.tgz")),
    );
    let s = rodar(&[("package-lock.json", &t[0].1)]);
    assert!(
        tem(&s, "insecure-source", "registry.npmjs.org"),
        "{:?}",
        achados(&s)
    );
    assert!(
        tem(&s, "unknown-source", "another package"),
        "{:?}",
        achados(&s)
    );
}

/// Todo host guarda o primeiro achado; o que passa do teto sai como um não verificado, nunca calado.
#[test]
fn teto_de_achados_nao_esconde_host() {
    let muitos: String = (0..400)
        .map(|i| format!("--extra-index-url https://h{i}.exemplo/s\n"))
        .collect();
    let s = rodar(&[("requirements.txt", &muitos)]);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", nvs(&s));
    assert_eq!(
        s.nao_verificados[0].motivo.chave(),
        "supply-chain.too_many_findings"
    );

    // Um host repetido em muitos arquivos não toma o lugar de outro.
    let r = RepoTeste::novo();
    for i in 0..300 {
        r.escrever(
            &format!("d{i:03}/requirements.txt"),
            "-i https://espelho.exemplo/s\n",
        );
    }
    r.escrever("z/requirements.txt", "-i https://novo.exemplo/s\n");
    let s = CadeiaDeSuprimentos.executar(&contexto(&r)).unwrap();
    assert!(tem(&s, "unknown-source", "novo.exemplo"));
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", nvs(&s));
}

// ---- custo -----------------------------------------------------------------------------------

/// Entradas quadráticas: cada uma tem de ser linear. O teto é folgado para a compilação de depuração.
#[test]
fn entradas_quadraticas_nao_custam_caro() {
    let n = 30_000;
    let specs: Vec<String> = (0..n)
        .map(|i| format!("\"w{i}\":{{\"dependencies\":{{\"a\":\"github:u/r{i}\"}}}}"))
        .collect();
    let entradas: Vec<String> = (0..n)
        .map(|i| format!("\"w{i}/node_modules/a\":{{\"resolved\":\"git+ssh://git@github.com/u/z{i}.git#{SHA}\"}}"))
        .collect();
    let npm = format!(
        "{{\"lockfileVersion\":3,\"packages\":{{{},{}}}}}",
        specs.join(","),
        entradas.join(",")
    );

    let mut nove = "lockfileVersion: '9.0'\noverrides:\n".to_string();
    for i in 0..n {
        nove.push_str(&format!("  o{i}: 1.0.0\n"));
    }
    nove.push_str("importers:\n  .:\n    dependencies:\n");
    for i in 0..n {
        nove.push_str(&format!(
            "      a{i}:\n        specifier: ^1\n        version: b{i}@1.0.0\n"
        ));
    }
    nove.push_str("packages: {}\n");

    let mut cinco = "lockfileVersion: 5.4\nspecifiers:\n".to_string();
    for i in 0..n {
        cinco.push_str(&format!("  a{i}: ^1\n"));
    }
    cinco.push_str("dependencies:\n");
    for i in 0..n {
        cinco.push_str(&format!("  a{i}: 1.0.0\n"));
    }
    cinco.push_str("  z: /mau/1.0.0\n");

    let mut fundo = "lockfileVersion: '9.0'\ntime:\n".to_string();
    let grupo = format!("{}{}{}", "{a: ".repeat(8), "{b: 1, c: 2}", "}".repeat(8));
    let mut i = 0;
    while fundo.len() < 19 << 20 {
        fundo.push_str(&format!("  p{i}: {grupo}\n"));
        i += 1;
    }

    for (nome, texto) in [
        ("package-lock.json", npm),
        ("pnpm-lock.yaml", nove),
        ("pnpm-lock.yaml", cinco),
        ("pnpm-lock.yaml", fundo),
    ] {
        let inicio = Instant::now();
        let s = rodar(&[(nome, &texto)]);
        let gasto = inicio.elapsed();
        println!("{nome} hostil ({} KB): {gasto:?}", texto.len() >> 10);
        assert!(gasto.as_secs() < 15, "{nome}: {gasto:?}");
        assert!(
            !s.criticas.is_empty() || !s.nao_verificados.is_empty(),
            "{nome}"
        );
    }
}

#[test]
fn gradle_hostil_nao_custa_caro() {
    let barras = "=\\/".repeat(300_000);
    let linha = format!("{}/", "= /a/ ".to_string() + &"(\\/".repeat(300_000));
    let publicacoes = "configure<PublishingExtension>\n".repeat(30_000);
    for texto in [barras, linha, publicacoes] {
        let inicio = Instant::now();
        rodar(&[("build.gradle", &texto)]);
        let gasto = inicio.elapsed();
        println!("build.gradle hostil ({} KB): {gasto:?}", texto.len() >> 10);
        assert!(gasto.as_secs() < 15, "{gasto:?}");
    }
}

#[test]
fn prazo_dentro_do_leitor_guarda_o_que_achou() {
    let r = RepoTeste::novo();
    let muitas = format!("-i https://espelho.exemplo/s\n{}", "x==1\n".repeat(3000));
    r.escrever("requirements.txt", &muitas);
    let vistos = std::cell::Cell::new(0);
    // A primeira pergunta é antes do arquivo; a segunda, já dentro dele.
    let s = repoguard::conectores::cadeia::varrer_com_prazo(&contexto(&r), &|| {
        vistos.set(vistos.get() + 1);
        vistos.get() > 1
    });
    assert!(
        tem(&s, "unknown-source", "espelho.exemplo"),
        "{:?}",
        achados(&s)
    );
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", nvs(&s));
    assert_eq!(
        s.nao_verificados[0].motivo.chave(),
        "supply-chain.stopped_in_file"
    );
}
