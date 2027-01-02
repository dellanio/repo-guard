//! Conector `dependencies` (Tarefa 3 do Plano 2b-2): ecossistemas e regra do lockfile. `planejar` é uma
//! função pura sobre a lista de arquivos da árvore de trabalho; estes testes não tocam o disco.

use repoguard::conectores::dependencies::ecossistemas::{
    LOCKFILES, MANIFESTOS, Plano, manifestos_sem_lockfile, planejar, rotulo_de_lockfile,
    tem_arquivo_de_dependencia,
};
use repoguard::modelo::Texto;

fn lista(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn sem_conteudo(_: &str) -> Option<Vec<u8>> {
    None
}

fn plano(v: &[&str]) -> Plano {
    planejar(&lista(v), &sem_conteudo)
}

fn plano_com(v: &[&str], arquivos: &[(&str, &str)]) -> Plano {
    let arquivos: Vec<(String, Vec<u8>)> = arquivos
        .iter()
        .map(|(n, c)| (n.to_string(), c.as_bytes().to_vec()))
        .collect();
    planejar(&lista(v), &|rel| {
        arquivos
            .iter()
            .find(|(n, _)| n == rel)
            .map(|(_, c)| c.clone())
    })
}

fn literal(t: &Texto) -> &str {
    match t {
        Texto::Literal(s) => s,
        Texto::Msg(m) => panic!("esperava texto literal, veio {}", m.chave()),
    }
}

/// `(caminho, code do motivo)` dos não verificados, na ordem do plano.
fn nvs(p: &Plano) -> Vec<(String, &'static str)> {
    p.nao_verificados
        .iter()
        .map(|n| (literal(&n.o_que).to_string(), n.motivo.chave()))
        .collect()
}

/// `(caminho, code do motivo)` dos itens fora.
fn foras(p: &Plano) -> Vec<(String, &'static str)> {
    p.fora
        .iter()
        .map(|f| (literal(&f.o_que).to_string(), f.motivo.chave()))
        .collect()
}

fn levados(p: &Plano) -> Vec<(String, &'static str)> {
    p.levar.clone()
}

#[test]
fn package_json_sem_lock_nao_verificado() {
    let p = plano(&["package.json", "src/index.js"]);
    assert_eq!(
        nvs(&p),
        vec![("package.json".to_string(), "dependencies.lockfile_missing")]
    );
    assert!(p.levar.is_empty());
    assert!(p.ecossistemas.is_empty());
    // A instrução é a do gerenciador, não uma genérica.
    assert_eq!(
        p.nao_verificados[0].como_resolver.chave(),
        "dependencies.fix_lockfile_npm"
    );
}

#[test]
fn package_json_com_lock_ao_lado_vai() {
    let p = plano(&["package.json", "package-lock.json"]);
    assert!(p.nao_verificados.is_empty());
    assert_eq!(levados(&p), vec![("package-lock.json".to_string(), "npm")]);
    assert_eq!(p.ecossistemas.iter().copied().collect::<Vec<_>>(), ["npm"]);
}

#[test]
fn workspace_npm_lock_na_raiz_cobre_subpacote() {
    let p = plano(&[
        "package.json",
        "pnpm-lock.yaml",
        "packages/a/package.json",
        "packages/a/src/x.js",
    ]);
    assert!(p.nao_verificados.is_empty(), "{:?}", nvs(&p));
    assert_eq!(levados(&p), vec![("pnpm-lock.yaml".to_string(), "npm")]);
}

#[test]
fn lock_de_outro_gerenciador_nao_cobre() {
    // Um Cargo.lock na raiz não trava o package.json do subpacote.
    let p = plano(&["Cargo.lock", "web/package.json"]);
    assert_eq!(
        nvs(&p),
        vec![(
            "web/package.json".to_string(),
            "dependencies.lockfile_missing"
        )]
    );
    assert_eq!(levados(&p), vec![("Cargo.lock".to_string(), "crates.io")]);
}

#[test]
fn lock_em_subpasta_nao_cobre_manifesto_acima() {
    let p = plano(&["package.json", "sub/package-lock.json"]);
    assert_eq!(
        nvs(&p),
        vec![("package.json".to_string(), "dependencies.lockfile_missing")]
    );
}

#[test]
fn requirements_sem_pino_nao_vai_ao_osv() {
    let p = plano_com(
        &["requirements.txt"],
        &[("requirements.txt", "# deps\nrequests>=2.0\nflask==3.0.0\n")],
    );
    assert_eq!(
        nvs(&p),
        vec![(
            "requirements.txt".to_string(),
            "dependencies.requirements_unpinned"
        )]
    );
    assert!(p.levar.is_empty());
    assert!(p.ecossistemas.is_empty());
}

#[test]
fn requirements_fixado_vai() {
    let conteudo = "# deps\n\n-r base.txt\n--index-url https://example.org/simple\nrequests==2.31.0 \\\n    --hash=sha256:abc\nflask==3.0.0 ; python_version >= \"3.9\"  # web\n-e .\n";
    let p = plano_com(
        &["requirements.txt", "base.txt"],
        &[
            ("requirements.txt", conteudo),
            ("base.txt", "six==1.16.0\n"),
        ],
    );
    // O incluído não chega ao OSV-Scanner (o nome não tem `requirements`): não verificado.
    assert_eq!(
        nvs(&p),
        [("base.txt".to_string(), "dependencies.lockfile_not_read")]
    );
    assert_eq!(levados(&p), vec![("requirements.txt".to_string(), "PyPI")]);
    assert_eq!(p.ecossistemas.iter().copied().collect::<Vec<_>>(), ["PyPI"]);
}

fn unpinned(p: &Plano, caminho: &str) -> bool {
    nvs(p).contains(&(caminho.to_string(), "dependencies.requirements_unpinned"))
}

#[test]
fn requirements_incluido_ausente_ou_solto_falha_fechado() {
    let p = plano_com(
        &["requirements.txt"],
        &[("requirements.txt", "-r base.txt\n")],
    );
    assert!(unpinned(&p, "requirements.txt"));
    assert!(p.levar.is_empty());
    let p = plano_com(
        &["requirements.txt", "deps/base.txt"],
        &[
            ("requirements.txt", "-r deps/base.txt\nflask==3.0.0\n"),
            ("deps/base.txt", "six>=1\n"),
        ],
    );
    assert!(unpinned(&p, "requirements.txt"));
    assert!(p.levar.is_empty());
    for linha in ["-c ../x.txt", "--requirement=/etc/x.txt", "-rbase.txt"] {
        let p = plano_com(
            &["requirements.txt"],
            &[("requirements.txt", &format!("{linha}\nflask==3.0.0\n"))],
        );
        assert!(unpinned(&p, "requirements.txt"), "{linha}");
    }
}

#[test]
fn requirements_incluido_fixado_relativo_ao_arquivo_e_com_ciclo() {
    let p = plano_com(
        &["svc/requirements.txt", "common/pins.txt", "svc/extra.txt"],
        &[
            (
                "svc/requirements.txt",
                "-r ../common/pins.txt\n-c extra.txt\nflask==3.0.0\n",
            ),
            ("common/pins.txt", "six==1.16.0\n"),
            ("svc/extra.txt", "-r requirements.txt\nidna==3.7\n"),
        ],
    );
    // Fixados, mas o OSV-Scanner não os recebe: o nome não tem `requirements`.
    assert_eq!(
        nvs(&p),
        ["common/pins.txt", "svc/extra.txt"]
            .map(|c| (c.to_string(), "dependencies.lockfile_not_read"))
    );
    assert_eq!(
        levados(&p),
        vec![("svc/requirements.txt".to_string(), "PyPI")]
    );
}

#[test]
fn requirements_vazio_ou_so_com_include_vai_mas_nao_trava_manifesto() {
    for conteudo in ["# nada\n", "-r base.txt\n"] {
        let p = plano_com(
            &["pyproject.toml", "requirements.txt", "base.txt"],
            &[("requirements.txt", conteudo), ("base.txt", "")],
        );
        assert_eq!(
            levados(&p),
            vec![("requirements.txt".to_string(), "PyPI")],
            "{conteudo}"
        );
        assert_eq!(
            nvs(&p),
            vec![(
                "pyproject.toml".to_string(),
                "dependencies.lockfile_missing"
            )],
            "{conteudo}"
        );
    }
    let p = plano_com(
        &["pyproject.toml", "requirements.txt", "base.txt"],
        &[
            ("requirements.txt", "-r base.txt\n"),
            ("base.txt", "six==1.0\n"),
        ],
    );
    // O incluído não chega ao OSV-Scanner (o nome não tem `requirements`): não verificado.
    assert_eq!(
        nvs(&p),
        [("base.txt".to_string(), "dependencies.lockfile_not_read")]
    );
}

#[test]
fn comentario_terminado_em_barra_nao_continua() {
    let p = plano_com(
        &["requirements.txt"],
        &[("requirements.txt", "# veja \\\nflask>=1\n")],
    );
    assert!(unpinned(&p, "requirements.txt"));
    assert!(p.levar.is_empty());
}

#[test]
fn dependency_locks_trava_o_modulo_sem_lockfile_missing() {
    let esperado = vec![(
        "app/gradle/dependency-locks".to_string(),
        "dependencies.lockfile_format_unsupported",
    )];
    let p = plano(&[
        "app/build.gradle",
        "app/sub/build.gradle.kts",
        "app/gradle/dependency-locks/compileClasspath.lockfile",
    ]);
    assert_eq!(nvs(&p), esperado);
    let p = plano(&[
        "gradle/libs.versions.toml",
        "app/gradle/dependency-locks/compileClasspath.lockfile",
    ]);
    assert_eq!(nvs(&p), esperado);
    let p = plano(&["lib/build.gradle", "app/gradle/dependency-locks/x.lockfile"]);
    assert!(nvs(&p).contains(&(
        "lib/build.gradle".to_string(),
        "dependencies.lockfile_missing"
    )));
    let p = plano(&["build.gradle", "gradle/dependency-locks/x.lockfile"]);
    assert_eq!(
        nvs(&p),
        vec![(
            "gradle/dependency-locks".to_string(),
            "dependencies.lockfile_format_unsupported"
        )]
    );
}

const RAIZ_SO_PLUGINS: &str = "plugins { id(\"x\") version \"1\" apply false }\n";

fn arquivos_android() -> Vec<&'static str> {
    vec![
        "build.gradle.kts",
        "buildscript-gradle.lockfile",
        "app/build.gradle.kts",
        "app/gradle.lockfile",
    ]
}

#[test]
fn raiz_gradle_so_com_plugins_vale_com_buildscript_lockfile() {
    let p = plano_com(
        &arquivos_android(),
        &[("build.gradle.kts", RAIZ_SO_PLUGINS)],
    );
    assert_eq!(nvs(&p), vec![]);
}

#[test]
fn raiz_gradle_com_dependencies_do_projeto_continua_sem_lockfile() {
    let raiz = "dependencies { implementation(\"a:b:1\") }\n";
    let p = plano_com(
        &["build.gradle.kts", "buildscript-gradle.lockfile"],
        &[("build.gradle.kts", raiz)],
    );
    assert_eq!(
        nvs(&p),
        vec![(
            "build.gradle.kts".to_string(),
            "dependencies.lockfile_missing"
        )]
    );
    // Com espaço antes do parêntese e fora do buildscript, num arquivo com buildscript também.
    let raiz = "buildscript { dependencies { classpath(\"x:y:1\") } }\ndependencies (\"a\")\n";
    let p = plano_com(
        &["build.gradle", "buildscript-gradle.lockfile"],
        &[("build.gradle", raiz)],
    );
    assert_eq!(
        nvs(&p),
        vec![("build.gradle".to_string(), "dependencies.lockfile_missing")]
    );
}

#[test]
fn dependencies_so_em_buildscript_subprojects_ou_comentario_nao_contam() {
    let raiz = "// dependencies { x }\n/* dependencies {\n y } */\nbuildscript {\n  repositories { }\n  dependencies { classpath(\"x:y:1\") }\n}\nsubprojects { dependencies { implementation(\"a:b:1\") } }\nplugins { id(\"x\") apply false }\n";
    let p = plano_com(
        &["build.gradle", "buildscript-gradle.lockfile"],
        &[("build.gradle", raiz)],
    );
    assert_eq!(nvs(&p), vec![]);
}

const BUILDSCRIPT_COM_URL: &str = "buildscript { repositories { maven { url = uri(\"https://x/y\") } } }\nplugins { id(\"x\") apply false }\n";

fn nvs_raiz(texto: &str) -> Vec<(String, &'static str)> {
    nvs(&plano_com(
        &["build.gradle.kts", "buildscript-gradle.lockfile"],
        &[("build.gradle.kts", texto)],
    ))
}

#[test]
fn url_com_barras_no_buildscript_nao_esconde_dependencies_depois() {
    let com = format!("{BUILDSCRIPT_COM_URL}dependencies {{ implementation(\"a:b:1\") }}\n");
    assert_eq!(
        nvs_raiz(&com),
        vec![(
            "build.gradle.kts".to_string(),
            "dependencies.lockfile_missing"
        )]
    );
    assert_eq!(nvs_raiz(BUILDSCRIPT_COM_URL), vec![]);
}

#[test]
fn dependencies_dentro_de_string_nao_conta() {
    let texto = "val s = \"dependencies {\"\nval t = 'dependencies {'\nval u = \"\"\"\ndependencies {\n\"\"\"\nplugins { id(\"x\") }\n";
    assert_eq!(nvs_raiz(texto), vec![]);
}

#[test]
fn buildscript_ou_string_sem_fechar_nao_trava() {
    for texto in [
        "buildscript { repositories { \n plugins { }\n",
        "val s = \"aberta\nplugins { }\n",
        "/* aberto\nplugins { }\n",
    ] {
        assert_eq!(
            nvs_raiz(texto),
            vec![(
                "build.gradle.kts".to_string(),
                "dependencies.lockfile_missing"
            )],
            "{texto}"
        );
    }
}

#[test]
fn buildscript_lockfile_so_em_subpasta_nao_trava_a_raiz() {
    let p = plano_com(
        &["build.gradle.kts", "app/buildscript-gradle.lockfile"],
        &[("build.gradle.kts", RAIZ_SO_PLUGINS)],
    );
    assert_eq!(
        nvs(&p),
        vec![(
            "build.gradle.kts".to_string(),
            "dependencies.lockfile_missing"
        )]
    );
}

#[test]
fn manifestos_sem_lockfile_respeita_a_raiz_so_com_plugins() {
    let arquivos = lista(&arquivos_android());
    let ler = |rel: &str| (rel == "build.gradle.kts").then(|| RAIZ_SO_PLUGINS.as_bytes().to_vec());
    assert_eq!(manifestos_sem_lockfile(&arquivos, &ler), vec![]);
    // Ilegível: regra antiga.
    assert_eq!(
        manifestos_sem_lockfile(&arquivos, &|_| None),
        vec![("build.gradle.kts".to_string(), "Maven".to_string())]
    );
}

#[test]
fn buildscript_gradle_lockfile_vai_ao_osv_mas_nao_trava_manifesto() {
    let p = plano(&["build.gradle", "buildscript-gradle.lockfile"]);
    assert_eq!(
        levados(&p),
        vec![("buildscript-gradle.lockfile".to_string(), "Maven")]
    );
    assert_eq!(
        nvs(&p),
        vec![("build.gradle".to_string(), "dependencies.lockfile_missing")]
    );
}

#[test]
fn requirements_marcador_com_igual_igual_nao_conta_como_pino() {
    // `==` só no marcador de ambiente, depois do `;`: o requisito em si não está fixado.
    let p = plano_com(
        &["requirements.txt"],
        &[(
            "requirements.txt",
            "requests>=2.0 ; sys_platform == \"win32\"\n",
        )],
    );
    assert_eq!(
        nvs(&p),
        vec![(
            "requirements.txt".to_string(),
            "dependencies.requirements_unpinned"
        )]
    );
}

#[test]
fn requirements_com_curinga_nao_e_fixado() {
    let p = plano_com(
        &["requirements.txt"],
        &[("requirements.txt", "requests==2.*\n")],
    );
    assert_eq!(p.nao_verificados.len(), 1);
    assert!(p.levar.is_empty());
}

#[test]
fn requirements_com_nome_composto_e_em_subpasta() {
    let p = plano_com(
        &[
            "backend/requirements-dev.txt",
            "backend/dev-requirements.txt",
        ],
        &[
            ("backend/requirements-dev.txt", "pytest==8.0.0\n"),
            ("backend/dev-requirements.txt", "black>=24\n"),
        ],
    );
    assert_eq!(
        levados(&p),
        vec![("backend/requirements-dev.txt".to_string(), "PyPI")]
    );
    assert_eq!(
        nvs(&p),
        vec![(
            "backend/dev-requirements.txt".to_string(),
            "dependencies.requirements_unpinned"
        )]
    );
}

/// Revisão final, Importante 1: o OSV-Scanner só lê um requirements cujo nome tem `requirements` e
/// `.txt` em minúsculas (conferido com a 2.7.1). O que ele não lê não vai e é `not_verified`, e não trava
/// o `pyproject.toml` ao lado.
#[test]
fn requirements_com_maiuscula_no_nome_nao_vai_e_e_nao_verificado() {
    let fixado = "django==1.2\n";
    let nomes = [
        "Requirements.txt",
        "requirements.TXT",
        "REQUIREMENTS.txt",
        "app/Requirements-dev.txt",
        "requirements_dev.txt",
        "xrequirementsy.txt",
    ];
    let mut todos: Vec<&str> = nomes.to_vec();
    todos.push("pyproject.toml");
    let conteudos: Vec<(&str, &str)> = nomes.iter().map(|n| (*n, fixado)).collect();
    let p = plano_com(&todos, &conteudos);
    assert_eq!(
        levados(&p),
        vec![
            ("requirements_dev.txt".to_string(), "PyPI"),
            ("xrequirementsy.txt".to_string(), "PyPI"),
        ]
    );
    for n in [
        "Requirements.txt",
        "requirements.TXT",
        "REQUIREMENTS.txt",
        "app/Requirements-dev.txt",
    ] {
        assert!(
            nvs(&p).contains(&(n.to_string(), "dependencies.lockfile_not_read")),
            "{n}: {:?}",
            nvs(&p)
        );
    }
    // O `pyproject.toml` da raiz continua travado pelos requirements que vão.
    assert!(
        !nvs(&p).iter().any(|(c, _)| c == "pyproject.toml"),
        "{:?}",
        nvs(&p)
    );
    // Só com o `Requirements.txt` ao lado, o `pyproject.toml` fica sem lockfile.
    let p = plano_com(
        &["Requirements.txt", "pyproject.toml"],
        &[("Requirements.txt", fixado)],
    );
    assert!(levados(&p).is_empty());
    assert!(
        nvs(&p).contains(&(
            "pyproject.toml".to_string(),
            "dependencies.lockfile_missing"
        )),
        "{:?}",
        nvs(&p)
    );
}

#[test]
fn requirements_ilegivel_nao_verificado_e_nao_vai() {
    let p = plano(&["requirements.txt"]);
    assert_eq!(
        nvs(&p),
        vec![(
            "requirements.txt".to_string(),
            "dependencies.requirements_unreadable"
        )]
    );
    assert!(p.levar.is_empty());
}

#[test]
fn pyproject_vale_com_requirements_fixado_na_mesma_pasta() {
    let p = plano_com(
        &["pyproject.toml", "requirements.txt"],
        &[("requirements.txt", "requests==2.31.0\n")],
    );
    assert!(p.nao_verificados.is_empty(), "{:?}", nvs(&p));
    // Mas em outra pasta não vale: o requirements da raiz não trava o pyproject do subprojeto.
    let p = plano_com(
        &["requirements.txt", "svc/pyproject.toml"],
        &[("requirements.txt", "requests==2.31.0\n")],
    );
    assert_eq!(
        nvs(&p),
        vec![(
            "svc/pyproject.toml".to_string(),
            "dependencies.lockfile_missing"
        )]
    );
    assert_eq!(
        p.nao_verificados[0].como_resolver.chave(),
        "dependencies.fix_lockfile_python"
    );
}

#[test]
fn pyproject_com_lock_em_pasta_acima_vale() {
    let p = plano(&["uv.lock", "svc/pyproject.toml", "svc/setup.cfg"]);
    assert!(p.nao_verificados.is_empty(), "{:?}", nvs(&p));
    assert_eq!(levados(&p), vec![("uv.lock".to_string(), "PyPI")]);
}

#[test]
fn libs_versions_toml_sozinho() {
    let p = plano(&["gradle/libs.versions.toml"]);
    assert_eq!(
        nvs(&p),
        vec![(
            "gradle/libs.versions.toml".to_string(),
            "dependencies.lockfile_missing"
        )]
    );
    assert_eq!(
        p.nao_verificados[0].como_resolver.chave(),
        "dependencies.fix_lockfile_gradle"
    );
    assert!(p.levar.is_empty());
}

#[test]
fn libs_versions_toml_com_gradle_lockfile_em_qualquer_lugar_vale() {
    let p = plano(&["gradle/libs.versions.toml", "app/gradle.lockfile"]);
    assert!(p.nao_verificados.is_empty(), "{:?}", nvs(&p));
}

#[test]
fn gradle_lockfile_no_modulo_vale() {
    let p = plano(&[
        "settings.gradle.kts",
        "app/build.gradle.kts",
        "app/gradle.lockfile",
    ]);
    assert!(p.nao_verificados.is_empty(), "{:?}", nvs(&p));
    assert_eq!(
        levados(&p),
        vec![("app/gradle.lockfile".to_string(), "Maven")]
    );
    // Outro módulo, sem lock nem lock acima, não é coberto.
    let p = plano(&["app/gradle.lockfile", "lib/build.gradle"]);
    assert_eq!(
        nvs(&p),
        vec![(
            "lib/build.gradle".to_string(),
            "dependencies.lockfile_missing"
        )]
    );
}

#[test]
fn dependency_locks_formato_nao_suportado() {
    let p = plano(&[
        "gradle/dependency-locks/compileClasspath.lockfile",
        "gradle/dependency-locks/runtimeClasspath.lockfile",
    ]);
    assert_eq!(
        nvs(&p),
        vec![(
            "gradle/dependency-locks".to_string(),
            "dependencies.lockfile_format_unsupported"
        )]
    );
    assert!(p.levar.is_empty());
    // Num módulo, a pasta continua sendo a dos locks por configuração.
    let p = plano(&["app/gradle/dependency-locks/x.lockfile"]);
    assert_eq!(
        nvs(&p),
        vec![(
            "app/gradle/dependency-locks".to_string(),
            "dependencies.lockfile_format_unsupported"
        )]
    );
}

#[test]
fn pom_xml_so_diretas() {
    let p = plano(&["pom.xml"]);
    assert_eq!(levados(&p), vec![("pom.xml".to_string(), "Maven")]);
    assert_eq!(
        foras(&p),
        vec![(
            "pom.xml".to_string(),
            "dependencies.direct_dependencies_only"
        )]
    );
    assert!(p.nao_verificados.is_empty());
}

#[test]
fn conan_lock_ecossistema_fora() {
    let p = plano(&["conan.lock", "app/pubspec.lock", "mix.lock"]);
    assert!(p.levar.is_empty());
    assert!(p.ecossistemas.is_empty());
    assert!(p.nao_verificados.is_empty());
    assert_eq!(
        foras(&p),
        vec![
            (
                "app/pubspec.lock".to_string(),
                "dependencies.ecosystem_not_supported"
            ),
            (
                "conan.lock".to_string(),
                "dependencies.ecosystem_not_supported"
            ),
            (
                "mix.lock".to_string(),
                "dependencies.ecosystem_not_supported"
            ),
        ]
    );
}

#[test]
fn cargo_toml_sem_lock() {
    let p = plano(&["Cargo.toml", "src/main.rs"]);
    assert_eq!(
        nvs(&p),
        vec![("Cargo.toml".to_string(), "dependencies.lockfile_missing")]
    );
    assert_eq!(
        p.nao_verificados[0].como_resolver.chave(),
        "dependencies.fix_lockfile_cargo"
    );
    // Com o lock na raiz, o Cargo.toml de um membro do workspace fica coberto.
    let p = plano(&["Cargo.toml", "Cargo.lock", "crates/a/Cargo.toml"]);
    assert!(p.nao_verificados.is_empty());
    assert_eq!(levados(&p), vec![("Cargo.lock".to_string(), "crates.io")]);
}

#[test]
fn demais_gerenciadores_sem_lock() {
    let p = plano(&["Gemfile", "composer.json", "App/App.csproj", "Pipfile"]);
    let mut v = nvs(&p);
    v.sort();
    assert_eq!(
        v,
        vec![
            (
                "App/App.csproj".to_string(),
                "dependencies.lockfile_missing"
            ),
            ("Gemfile".to_string(), "dependencies.lockfile_missing"),
            ("Pipfile".to_string(), "dependencies.lockfile_missing"),
            ("composer.json".to_string(), "dependencies.lockfile_missing"),
        ]
    );
    let fixes: Vec<&str> = p
        .nao_verificados
        .iter()
        .map(|n| n.como_resolver.chave())
        .collect();
    for f in [
        "dependencies.fix_lockfile_ruby",
        "dependencies.fix_lockfile_composer",
        "dependencies.fix_lockfile_nuget",
        "dependencies.fix_lockfile_python",
    ] {
        assert!(fixes.contains(&f), "{f} em {fixes:?}");
    }
}

#[test]
fn todos_os_lockfiles_dos_oito_ecossistemas() {
    let p = plano(&[
        "Cargo.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "bun.lock",
        "poetry.lock",
        "Pipfile.lock",
        "pdm.lock",
        "pylock.toml",
        "go.mod",
        "buildscript-gradle.lockfile",
        "Gemfile.lock",
        "gems.locked",
        "composer.lock",
        "packages.lock.json",
    ]);
    assert!(p.nao_verificados.is_empty());
    assert!(p.fora.is_empty());
    assert_eq!(p.levar.len(), 15);
    assert_eq!(
        p.ecossistemas.iter().copied().collect::<Vec<_>>(),
        [
            "Go",
            "Maven",
            "NuGet",
            "Packagist",
            "PyPI",
            "RubyGems",
            "crates.io",
            "npm"
        ]
    );
}

#[test]
fn sem_arquivos_nao_aplica() {
    assert!(!tem_arquivo_de_dependencia(&lista(&[
        "README.md",
        "src/main.rs"
    ])));
    assert!(!tem_arquivo_de_dependencia(&[]));
    let p = plano(&["README.md", "src/main.rs"]);
    assert!(p.levar.is_empty());
    assert!(p.nao_verificados.is_empty());
    assert!(p.fora.is_empty());
    assert!(p.ecossistemas.is_empty());
}

#[test]
fn tem_arquivo_de_dependencia_reconhece_cada_familia() {
    for arq in [
        "Cargo.lock",
        "sub/package.json",
        "pyproject.toml",
        "requirements-dev.txt",
        "gradle/libs.versions.toml",
        "gradle/dependency-locks/x.lockfile",
        "conan.lock",
        "pom.xml",
        "App/App.csproj",
    ] {
        assert!(tem_arquivo_de_dependencia(&lista(&[arq])), "{arq}");
    }
    // Só o nome conta: uma pasta chamada como o arquivo não conta, nem um nome parecido.
    assert!(!tem_arquivo_de_dependencia(&lista(&[
        "docs/package.json.md",
        "notes/requirements.md",
        "cargo.lock.bak",
    ])));
}

#[test]
fn saida_deterministica_e_ordenada_por_caminho() {
    let a = plano(&["z/package.json", "a/Cargo.toml", "m/Gemfile"]);
    let b = plano(&["m/Gemfile", "z/package.json", "a/Cargo.toml"]);
    assert_eq!(nvs(&a), nvs(&b));
    let caminhos: Vec<String> = nvs(&a).into_iter().map(|(c, _)| c).collect();
    let mut ordenado = caminhos.clone();
    ordenado.sort();
    assert_eq!(caminhos, ordenado);
}

#[test]
fn nao_verificado_pertence_ao_validador_dependencies() {
    let p = plano(&["package.json"]);
    assert_eq!(p.nao_verificados[0].validador, "dependencies");
}

#[test]
fn tabelas_publicas_para_o_licenses() {
    // O `licenses` (Tarefa 6) reaproveita as tabelas para saber que lockfiles não traz licença.
    assert!(LOCKFILES.iter().any(|l| l.nome == "package-lock.json"));
    assert!(LOCKFILES.iter().any(|l| l.nome == "Gemfile.lock"));
    assert!(
        LOCKFILES
            .iter()
            .any(|l| l.nome == "conan.lock" && l.base.is_none())
    );
    assert!(MANIFESTOS.iter().any(|m| m.nome == "package.json"));
}

/// Ruling F: a recursão dos `-r`/`-c` tem teto (profundidade 32 e 1000 arquivos por avaliação). Acima
/// dele o arquivo falha fechado (`requirements_unpinned`) e não vai ao OSV-Scanner, em vez de estourar a
/// pilha num repositório hostil.
#[test]
fn inclusao_de_requirements_tem_teto_e_falha_fechado() {
    // Cadeia de 40 arquivos, todos fixados: r0 -> r1 -> ... -> r39.
    let nomes: Vec<String> = (0..40).map(|i| format!("r{i}-requirements.txt")).collect();
    let conteudos: Vec<String> = (0..40)
        .map(|i| match nomes.get(i + 1) {
            Some(prox) => format!("-r {prox}\nsix==1.16.0\n"),
            None => "six==1.16.0\n".to_string(),
        })
        .collect();
    let arquivos: Vec<(&str, &str)> = nomes
        .iter()
        .map(String::as_str)
        .zip(conteudos.iter().map(String::as_str))
        .collect();
    let caminhos: Vec<&str> = nomes.iter().map(String::as_str).collect();
    let p = plano_com(&caminhos, &arquivos);
    assert!(unpinned(&p, "r0-requirements.txt"), "{:?}", nvs(&p));
    assert!(!p.levar.iter().any(|(c, _)| c == "r0-requirements.txt"));
    // O fim da cadeia está dentro do teto: vai.
    assert!(p.levar.iter().any(|(c, _)| c == "r39-requirements.txt"));
    // Uma cadeia de 30 inteira fica dentro do teto.
    let p = plano_com(&caminhos[10..], &arquivos[10..]);
    assert!(p.nao_verificados.is_empty(), "{:?}", nvs(&p));

    // Um arquivo que inclui 1001 outros, todos fixados: passa do teto de arquivos visitados.
    let filhos: Vec<String> = (0..1001).map(|i| format!("p/{i}.txt")).collect();
    let topo: String = filhos.iter().map(|f| format!("-r {f}\n")).collect();
    let mut caminhos: Vec<&str> = vec!["requirements.txt"];
    caminhos.extend(filhos.iter().map(String::as_str));
    let mut arquivos: Vec<(&str, &str)> = vec![("requirements.txt", topo.as_str())];
    arquivos.extend(filhos.iter().map(|f| (f.as_str(), "six==1.16.0\n")));
    let p = plano_com(&caminhos, &arquivos);
    assert!(unpinned(&p, "requirements.txt"), "{:?}", nvs(&p));
    assert!(p.levar.is_empty());
}

// ---------------------------------------------------------------------------------------------------
// Tarefa 4: OSV-Scanner offline, idade da base e conversão de nível
// ---------------------------------------------------------------------------------------------------

mod osv {
    use chrono::{DateTime, Duration as Dias, Utc};
    use repoguard::conectores::dependencies::ecossistemas::{Plano, planejar};
    use repoguard::conectores::dependencies::osv::{
        RelatorioOsv, conferir_base, interpretar, montar, nivel_do_grupo, varrer_ate,
    };
    use repoguard::escopo::Escopo;
    use repoguard::i18n::Idioma;
    use repoguard::materializar::Origem;
    use repoguard::modelo::{Critica, Grupo, Local, Nivel, Perfil};
    use repoguard::validador::SaidaValidador;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn nivel_do_grupo_pela_nota() {
        let g = ids(&["GHSA-x"]);
        assert_eq!(nivel_do_grupo(&g, "9.0").unwrap(), Nivel::Critico);
        assert_eq!(nivel_do_grupo(&g, "10.0").unwrap(), Nivel::Critico);
        assert_eq!(nivel_do_grupo(&g, "8.9").unwrap(), Nivel::Alto);
        assert_eq!(nivel_do_grupo(&g, "7.0").unwrap(), Nivel::Alto);
        assert_eq!(nivel_do_grupo(&g, "6.9").unwrap(), Nivel::Medio);
        assert_eq!(nivel_do_grupo(&g, "4.0").unwrap(), Nivel::Medio);
        assert_eq!(nivel_do_grupo(&g, "3.9").unwrap(), Nivel::Baixo);
        assert_eq!(nivel_do_grupo(&g, "0.0").unwrap(), Nivel::Baixo);
        assert_eq!(nivel_do_grupo(&g, "").unwrap(), Nivel::Baixo);
    }

    #[test]
    fn pacote_malicioso_e_critico_sem_nota() {
        assert_eq!(
            nivel_do_grupo(&ids(&["MAL-2024-1"]), "").unwrap(),
            Nivel::Critico
        );
        // Qualquer id `MAL-` no grupo basta, mesmo com nota baixa.
        assert_eq!(
            nivel_do_grupo(&ids(&["GHSA-y", "MAL-2025-9"]), "2.0").unwrap(),
            Nivel::Critico
        );
    }

    #[test]
    fn nota_que_nao_e_numero_e_erro() {
        for s in ["abc", "NaN", "inf", "-1.0", " 5.0", "11.0"] {
            let e = nivel_do_grupo(&ids(&["GHSA-x"]), s).unwrap_err();
            assert_eq!(e.chave(), "dependencies.unexpected_severity", "{s}");
        }
    }

    // ---- interpretar, sobre as saídas gravadas ------------------------------------------------------

    fn gravado(nome: &str) -> String {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/dados/ferramentas/osv-scanner")
            .join(nome);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    fn com_barras(p: &Path) -> String {
        p.to_string_lossy().replace('\\', "/")
    }

    /// O caminho como o OSV-Scanner o escreve na linha de extração: sem a raiz (`C:/` ou `/`).
    fn sem_raiz(p: &Path) -> String {
        let s = com_barras(p);
        let b = s.as_bytes();
        if b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            s[3..].to_string()
        } else {
            s.trim_start_matches('/').to_string()
        }
    }

    fn json(nome: &str, pasta: &Path) -> Vec<u8> {
        gravado(&format!("json-{nome}.json"))
            .replace("{pasta}", &com_barras(pasta))
            .into_bytes()
    }

    /// As linhas `Scanned` trazem a pasta absoluta (com `\\` no Windows); a de extração, sem a raiz.
    fn stderr(nome: &str, pasta: &Path) -> Vec<u8> {
        gravado(&format!("stderr-{nome}.txt"))
            .replace("Scanned {pasta}", &format!("Scanned {}", pasta.display()))
            .replace("{pasta}", &sem_raiz(pasta))
            .into_bytes()
    }

    fn rodar(nome: &str, codigo: i32) -> (tempfile::TempDir, RelatorioOsv) {
        let pasta = tempfile::tempdir().unwrap();
        let r = interpretar(
            Some(codigo),
            Some(&json(nome, pasta.path())),
            &stderr(nome, pasta.path()),
            pasta.path(),
        )
        .unwrap_or_else(|e| panic!("{nome}: {}", e.chave()));
        (pasta, r)
    }

    fn conjunto(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn codigo_1_com_achado() {
        let (_p, r) = rodar("cargo-vulneravel", 1);
        assert_eq!(r.lidos, conjunto(&["Cargo.lock"]));
        assert!(r.bases_ausentes.is_empty());
        assert!(r.ilegiveis.is_empty());
        assert_eq!(r.achados.len(), 1, "{:?}", r.achados);
        let a = &r.achados[0];
        assert_eq!(a.arquivo, "Cargo.lock");
        assert_eq!(a.nivel, Nivel::Medio);
        assert_eq!(
            a.evidencia,
            "time 0.1.43 (crates.io): CVE-2020-26235 — Potential segfault in the time crate"
        );
    }

    #[test]
    fn lodash_cinco_grupos_com_niveis() {
        let (_p, r) = rodar("npm-lodash", 1);
        let niveis: Vec<Nivel> = r.achados.iter().map(|a| a.nivel).collect();
        assert_eq!(
            niveis,
            vec![
                Nivel::Medio,
                Nivel::Alto,
                Nivel::Alto,
                Nivel::Alto,
                Nivel::Medio
            ]
        );
        assert!(
            r.achados[1]
                .evidencia
                .starts_with("lodash 4.17.15 (npm): CVE-2021-23337 — Command Injection"),
            "{}",
            r.achados[1].evidencia
        );
    }

    #[test]
    fn codigo_127_so_com_base_ausente_e_aceito() {
        let (_p, r) = rodar("npm-sem-base", 127);
        assert_eq!(r.bases_ausentes, conjunto(&["npm"]));
        assert!(r.achados.is_empty());
        assert!(r.lidos.is_empty());
    }

    #[test]
    fn codigo_127_com_outro_erro_e_err() {
        let pasta = tempfile::tempdir().unwrap();
        let mut err = stderr("npm-sem-base", pasta.path());
        err.extend_from_slice(b"Failed to read config file: boom\n");
        let r = interpretar(
            Some(127),
            Some(&json("npm-sem-base", pasta.path())),
            &err,
            pasta.path(),
        );
        assert_eq!(r.unwrap_err().chave(), "dependencies.tool_error");
        // Configuração inválida: 127 sem JSON.
        let r = interpretar(
            Some(127),
            None,
            &stderr("config-invalida", pasta.path()),
            pasta.path(),
        );
        assert!(r.is_err());
        // 127 sem nenhuma linha de erro reconhecida também não passa.
        let r = interpretar(
            Some(127),
            Some(&json("npm-sem-base", pasta.path())),
            &stderr("cargo-vulneravel", pasta.path()),
            pasta.path(),
        );
        assert_eq!(r.unwrap_err().chave(), "dependencies.tool_error");
    }

    #[test]
    fn codigo_128_e_nenhum_lockfile_lido() {
        let pasta = tempfile::tempdir().unwrap();
        let r = interpretar(
            Some(128),
            None,
            &stderr("nenhum-pacote", pasta.path()),
            pasta.path(),
        );
        assert_eq!(r.unwrap_err().chave(), "dependencies.no_lockfile_read");
    }

    #[test]
    fn json_truncado_ou_ausente_e_err() {
        let pasta = tempfile::tempdir().unwrap();
        let inteiro = json("cargo-vulneravel", pasta.path());
        let err = stderr("cargo-vulneravel", pasta.path());
        let r = interpretar(
            Some(1),
            Some(&inteiro[..inteiro.len() / 2]),
            &err,
            pasta.path(),
        );
        assert_eq!(r.unwrap_err().chave(), "engine.output_invalid");
        let r = interpretar(Some(1), None, &err, pasta.path());
        assert_eq!(r.unwrap_err().chave(), "engine.output_not_written");
        let r = interpretar(Some(0), Some(b"  \n"), &err, pasta.path());
        assert_eq!(r.unwrap_err().chave(), "engine.output_not_written");
        let r = interpretar(Some(0), Some(b"{}"), &err, pasta.path());
        assert_eq!(r.unwrap_err().chave(), "engine.output_invalid");
    }

    #[test]
    fn codigo_inesperado_ou_sinal_e_err() {
        let pasta = tempfile::tempdir().unwrap();
        let j = json("cargo-vulneravel", pasta.path());
        let err = stderr("cargo-vulneravel", pasta.path());
        for c in [2, 126, 129, 130, -1] {
            let r = interpretar(Some(c), Some(&j), &err, pasta.path());
            assert_eq!(r.unwrap_err().chave(), "engine.exit_code_unexpected", "{c}");
        }
        let r = interpretar(None, Some(&j), &err, pasta.path());
        assert_eq!(r.unwrap_err().chave(), "engine.no_exit_code");
    }

    #[test]
    fn linha_de_extracao_vira_lockfile_ilegivel() {
        let (_p, r) = rodar("lockfile-ilegivel", 1);
        assert_eq!(r.ilegiveis, conjunto(&["sub/package-lock.json"]));
        assert_eq!(r.lidos, conjunto(&["Cargo.lock"]));
        assert_eq!(r.achados.len(), 1);
    }

    #[test]
    fn codigo_1_com_base_ausente_de_outro_ecossistema() {
        let (_p, r) = rodar("misto-sem-base-rubygems", 1);
        assert_eq!(r.bases_ausentes, conjunto(&["RubyGems"]));
        assert_eq!(r.achados.len(), 1);
    }

    #[test]
    fn zip_corrompido_vira_base_ausente() {
        let (_p, r) = rodar("zip-corrompido", 127);
        assert_eq!(r.bases_ausentes, conjunto(&["crates.io"]));
        assert_eq!(r.lidos, conjunto(&["Cargo.lock"]));
        assert!(r.achados.is_empty());
    }

    #[test]
    fn caminho_fora_da_copia_e_err() {
        let pasta = tempfile::tempdir().unwrap();
        let outra = tempfile::tempdir().unwrap();
        let r = interpretar(
            Some(1),
            Some(&json("cargo-vulneravel", outra.path())),
            &stderr("cargo-vulneravel", pasta.path()),
            pasta.path(),
        );
        assert_eq!(r.unwrap_err().chave(), "engine.path_outside_copy");
        let r = interpretar(
            Some(1),
            Some(&json("lockfile-ilegivel", pasta.path())),
            &stderr("lockfile-ilegivel", outra.path()),
            pasta.path(),
        );
        assert_eq!(r.unwrap_err().chave(), "engine.path_outside_copy");
    }

    #[test]
    fn nota_invalida_no_json_e_err() {
        let pasta = tempfile::tempdir().unwrap();
        let j = String::from_utf8(json("cargo-vulneravel", pasta.path()))
            .unwrap()
            .replace("\"max_severity\": \"6.2\"", "\"max_severity\": \"alta\"");
        let r = interpretar(
            Some(1),
            Some(j.as_bytes()),
            &stderr("cargo-vulneravel", pasta.path()),
            pasta.path(),
        );
        assert_eq!(r.unwrap_err().chave(), "dependencies.unexpected_severity");
    }

    #[test]
    fn evidencia_sem_quebra_de_linha_e_cortada_em_300() {
        let pasta = tempfile::tempdir().unwrap();
        let longo = format!("primeira\\nsegunda {}", "x".repeat(400));
        let j = String::from_utf8(json("cargo-vulneravel", pasta.path()))
            .unwrap()
            .replace("Potential segfault in the time crate", &longo);
        let r = interpretar(
            Some(1),
            Some(j.as_bytes()),
            &stderr("cargo-vulneravel", pasta.path()),
            pasta.path(),
        )
        .unwrap();
        let e = &r.achados[0].evidencia;
        assert_eq!(e.chars().count(), 300, "{e}");
        assert!(e.contains("— primeira segunda x"), "{e}");
        assert!(!e.contains('\n'));
    }

    #[test]
    fn sem_cve_usa_os_ids_ate_cinco() {
        let pasta = tempfile::tempdir().unwrap();
        let j = format!(
            r#"{{"results":[{{"source":{{"path":"{}/package-lock.json","type":"lockfile"}},"packages":[{{"package":{{"name":"evil","version":"1.0.0","ecosystem":"npm"}},"groups":[{{"ids":["MAL-1","MAL-2","MAL-3","MAL-4","MAL-5","MAL-6"],"aliases":["GHSA-a"],"max_severity":""}}],"vulnerabilities":[{{"id":"MAL-1","summary":"Malicious code in evil (npm)"}}]}}]}}]}}"#,
            com_barras(pasta.path())
        );
        let r = interpretar(Some(1), Some(j.as_bytes()), b"", pasta.path()).unwrap();
        assert_eq!(r.achados[0].nivel, Nivel::Critico);
        assert_eq!(
            r.achados[0].evidencia,
            "evil 1.0.0 (npm): MAL-1, MAL-2, MAL-3, MAL-4, MAL-5 — Malicious code in evil (npm)"
        );
    }

    // ---- pré-checagem e idade da base ---------------------------------------------------------------

    /// Uma base em pasta temporária: `(ecossistema, dias desde o download)` registrados com zip; os de
    /// `sem_zip` ficam só no registro (contam como ausentes).
    fn base_de_teste(
        agora: DateTime<Utc>,
        com_zip: &[(&str, i64)],
        sem_zip: &[&str],
    ) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let mut ecos = serde_json::Map::new();
        for (eco, dias) in com_zip {
            let z = d.path().join("osv-scalibr").join(eco).join("all.zip");
            std::fs::create_dir_all(z.parent().unwrap()).unwrap();
            std::fs::write(&z, b"zip").unwrap();
            ecos.insert(eco.to_string(), entrada(agora - Dias::days(*dias)));
        }
        for eco in sem_zip {
            ecos.insert(eco.to_string(), entrada(agora));
        }
        let reg = serde_json::json!({"schema": 1, "ecosystems": ecos});
        std::fs::write(
            d.path().join("repoguard-osv-db.json"),
            serde_json::to_vec(&reg).unwrap(),
        )
        .unwrap();
        d
    }

    fn entrada(quando: DateTime<Utc>) -> serde_json::Value {
        serde_json::json!({"downloaded_at": quando, "bytes": 3, "entries": 1})
    }

    fn agora() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-20T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn plano_cargo_gem() -> Plano {
        planejar(
            &["Cargo.lock".to_string(), "Gemfile.lock".to_string()],
            &|_| None,
        )
    }

    fn regras(s: &[Critica]) -> Vec<&str> {
        s.iter().map(|c| c.regra.as_str()).collect()
    }

    #[test]
    fn base_ausente_tira_os_lockfiles_e_gera_parcial() {
        let b = base_de_teste(agora(), &[("crates.io", 1)], &["RubyGems"]);
        let c = conferir_base(&plano_cargo_gem(), b.path(), Perfil::Padrao, agora()).unwrap();
        assert_eq!(c.levar, vec![("Cargo.lock".to_string(), "crates.io")]);
        assert_eq!(c.nao_verificados.len(), 1);
        let nv = &c.nao_verificados[0];
        assert_eq!(nv.validador, "dependencies");
        assert_eq!(nv.motivo.chave(), "dependencies.database_missing");
        assert_eq!(nv.como_resolver.chave(), "dependencies.fix_update_db");
        assert!(nv.o_que.em(Idioma::En).contains("RubyGems"));
        assert!(c.criticas.is_empty());
    }

    #[test]
    fn nenhuma_base_e_err() {
        let b = base_de_teste(agora(), &[], &[]);
        let e = conferir_base(&plano_cargo_gem(), b.path(), Perfil::Padrao, agora()).unwrap_err();
        assert_eq!(e.chave(), "dependencies.database_missing_all");
    }

    #[test]
    fn base_com_8_dias_gera_uma_critica() {
        let b = base_de_teste(agora(), &[("crates.io", 8), ("RubyGems", 2)], &[]);
        let c = conferir_base(&plano_cargo_gem(), b.path(), Perfil::Padrao, agora()).unwrap();
        assert_eq!(regras(&c.criticas), vec!["dependencies.outdated-database"]);
        let cr = &c.criticas[0];
        assert_eq!(cr.local.grupo, Grupo::Rastreado);
        assert_eq!(cr.local.arquivo, None);
        let ev = cr.evidencia.em(Idioma::En);
        assert!(ev.contains("crates.io") && ev.contains('8'), "{ev}");
        assert_eq!(c.levar.len(), 2);
    }

    #[test]
    fn base_com_7_dias_nao_gera_critica() {
        let b = base_de_teste(agora(), &[("crates.io", 7), ("RubyGems", 7)], &[]);
        let c = conferir_base(&plano_cargo_gem(), b.path(), Perfil::Producao, agora()).unwrap();
        assert!(c.criticas.is_empty());
    }

    #[test]
    fn base_com_31_dias_em_producao_e_err() {
        let b = base_de_teste(agora(), &[("crates.io", 31), ("RubyGems", 1)], &[]);
        let e = conferir_base(&plano_cargo_gem(), b.path(), Perfil::Producao, agora()).unwrap_err();
        assert_eq!(e.chave(), "dependencies.database_too_old");
    }

    #[test]
    fn base_com_31_dias_no_padrao_so_critica() {
        let b = base_de_teste(agora(), &[("crates.io", 31), ("RubyGems", 1)], &[]);
        for perfil in [Perfil::Padrao, Perfil::Poc] {
            let c = conferir_base(&plano_cargo_gem(), b.path(), perfil, agora()).unwrap();
            assert_eq!(regras(&c.criticas), vec!["dependencies.outdated-database"]);
        }
    }

    /// Ecossistema que o repositório não usa não conta para a idade.
    #[test]
    fn idade_so_dos_ecossistemas_usados() {
        let b = base_de_teste(
            agora(),
            &[("crates.io", 1), ("RubyGems", 1), ("npm", 60)],
            &[],
        );
        let c = conferir_base(&plano_cargo_gem(), b.path(), Perfil::Producao, agora()).unwrap();
        assert!(c.criticas.is_empty());
    }

    /// Download "no futuro" é problema de relógio: conta como 0 dias, e não esconde outro velho.
    #[test]
    fn data_no_futuro_conta_zero_e_nao_esconde_outra_velha() {
        let b = base_de_teste(agora(), &[("crates.io", -40)], &[]);
        let p = planejar(&["Cargo.lock".to_string()], &|_| None);
        let c = conferir_base(&p, b.path(), Perfil::Producao, agora()).unwrap();
        assert!(c.criticas.is_empty());
        let b = base_de_teste(agora(), &[("crates.io", -40), ("RubyGems", 10)], &[]);
        let c = conferir_base(&plano_cargo_gem(), b.path(), Perfil::Padrao, agora()).unwrap();
        assert_eq!(regras(&c.criticas), vec!["dependencies.outdated-database"]);
        assert!(c.criticas[0].evidencia.em(Idioma::En).contains("RubyGems"));
    }

    // ---- montar ------------------------------------------------------------------------------------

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

    /// Um lockfile com cinco grupos de vulnerabilidades do mesmo pacote sai com as cinco críticas, e um
    /// waiver de dependência aceita só a que ele nomeia (por id ou por alias).
    #[test]
    fn varios_cves_do_mesmo_lockfile_saem_todos_e_o_waiver_vale_para_um() {
        use chrono::NaiveDate;
        use repoguard::config::{AlcanceWaiver, ConfigProjeto, Waiver};
        use repoguard::politica::{EstadoCritica, avaliar};
        use repoguard::validador::{EstadoValidador, ResultadoValidador};

        let pasta = tempfile::tempdir().unwrap();
        let rel = interpretar(
            Some(1),
            Some(&json("npm-lodash", pasta.path())),
            &stderr("npm-lodash", pasta.path()),
            pasta.path(),
        )
        .unwrap();
        let levar = vec![("package-lock.json".to_string(), "npm")];
        let origens = vec![origem("package-lock.json")];
        let s = montar(rel, &levar, &origens, SaidaValidador::default()).unwrap();
        assert_eq!(s.criticas.len(), 5, "{:?}", s.criticas);
        let hoje = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();
        let waiver = |vuln: &str| Waiver {
            id: "dependencies.cve".to_string(),
            alcance: AlcanceWaiver::Arquivo {
                arquivo: "package-lock.json".to_string(),
                linha: None,
                hash_linha: None,
            },
            motivo: Some("m".to_string()),
            autor: Some("a".to_string()),
            expira_em: Some(hoje + chrono::Days::new(5)),
            pacote: Some("lodash".to_string()),
            vulnerabilidade: Some(vuln.to_string()),
            host: None,
            achado: None,
            aprovado_em: None,
        };
        let resultado = ResultadoValidador {
            id: "dependencies".to_string(),
            ferramenta: "osv-scanner".to_string(),
            versao: None,
            estado: EstadoValidador::ComCriticas,
            duracao_ms: 0,
            cobertura: s.cobertura.clone(),
            nao_verificados: vec![],
            criticas: s.criticas.clone(),
            conferir_a_mao: vec![],
        };
        // O id de aviso (GHSA) e o alias (CVE) do mesmo grupo casam.
        for vuln in ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"] {
            let cfg = ConfigProjeto {
                waivers: vec![waiver(vuln)],
                ..Default::default()
            };
            let a = avaliar(
                std::slice::from_ref(&resultado),
                Perfil::Padrao,
                repoguard::modelo::Visibilidade::Privada,
                &cfg,
                None,
                hoje,
            );
            let aceitas: Vec<String> = a
                .criticas
                .iter()
                .filter(|c| matches!(c.estado, EstadoCritica::Aceita { .. }))
                .map(|c| c.critica.evidencia.em(Idioma::En))
                .collect();
            assert_eq!(aceitas.len(), 1, "{vuln}: {aceitas:?}");
            assert!(aceitas[0].contains("CVE-2021-23337"), "{vuln}: {aceitas:?}");
            let ativas = a
                .criticas
                .iter()
                .filter(|c| matches!(c.estado, EstadoCritica::Ativa(_)))
                .count();
            assert_eq!(ativas, 4, "{vuln}");
        }
    }

    /// Revisão final, Importante 1: lockfile levado sem resultado, sem linha `Scanned` e sem erro de
    /// extração a ferramenta nunca leu: `not_verified` parcial, não `coverage.tool_skipped`.
    #[test]
    fn lockfile_levado_sem_linha_scanned_e_nao_verificado() {
        let pasta = tempfile::tempdir().unwrap();
        let rel = interpretar(
            Some(1),
            Some(&json("lockfile-ilegivel", pasta.path())),
            &stderr("lockfile-ilegivel", pasta.path()),
            pasta.path(),
        )
        .unwrap();
        let levar = vec![
            ("Cargo.lock".to_string(), "crates.io"),
            ("requirements.txt".to_string(), "PyPI"),
            ("sub/package-lock.json".to_string(), "npm"),
        ];
        let origens: Vec<Origem> = levar.iter().map(|(c, _)| origem(c)).collect();
        let s = montar(rel, &levar, &origens, SaidaValidador::default()).unwrap();
        assert_eq!(s.cobertura.itens_varridos, 1);
        let fora: Vec<(String, &str)> = s
            .cobertura
            .fora
            .iter()
            .map(|f| (f.o_que.em(Idioma::En), f.motivo.chave()))
            .collect();
        assert!(fora.is_empty(), "{fora:?}");
        let nv: Vec<(String, &str)> = s
            .nao_verificados
            .iter()
            .map(|n| (n.o_que.em(Idioma::En), n.motivo.chave()))
            .collect();
        assert_eq!(
            nv,
            vec![
                (
                    "sub/package-lock.json".to_string(),
                    "dependencies.lockfile_unreadable"
                ),
                (
                    "requirements.txt".to_string(),
                    "dependencies.lockfile_not_read"
                ),
            ]
        );
        assert_eq!(regras(&s.criticas), vec!["dependencies.cve"]);
        let c = &s.criticas[0];
        assert_eq!(c.nivel_origem, Some(Nivel::Medio));
        assert_eq!(c.local.arquivo.as_deref(), Some("Cargo.lock"));
        assert_eq!(c.local.linha, None);
        assert_eq!(c.ferramenta, "osv-scanner");
    }

    /// Gravado da 2.7.1: `Cargo.lock` lido, `sub/package-lock.json` sem pacote (`found 0 packages`) e um
    /// `Requirements.txt` que a ferramenta recebeu e ignorou sem dizer nada.
    #[test]
    fn scanned_com_zero_pacotes_e_tool_skipped_e_sem_scanned_e_nao_lido() {
        let (_p, r) = rodar("nao-lido-e-vazio", 1);
        assert_eq!(r.lidos, conjunto(&["Cargo.lock"]));
        assert_eq!(
            r.extraidos,
            conjunto(&["Cargo.lock", "sub/package-lock.json"])
        );
        assert!(
            r.erros_desconhecidos.is_empty(),
            "{:?}",
            r.erros_desconhecidos
        );
        let levar = vec![
            ("Cargo.lock".to_string(), "crates.io"),
            ("Requirements.txt".to_string(), "PyPI"),
            ("sub/package-lock.json".to_string(), "npm"),
        ];
        let origens: Vec<Origem> = levar.iter().map(|(c, _)| origem(c)).collect();
        let s = montar(r, &levar, &origens, SaidaValidador::default()).unwrap();
        assert_eq!(s.cobertura.itens_varridos, 1);
        let fora: Vec<(String, &str)> = s
            .cobertura
            .fora
            .iter()
            .map(|f| (f.o_que.em(Idioma::En), f.motivo.chave()))
            .collect();
        assert_eq!(
            fora,
            vec![("sub/package-lock.json".to_string(), "coverage.tool_skipped")]
        );
        assert_eq!(
            motivos_nv(&s),
            vec![(
                "Requirements.txt".to_string(),
                "dependencies.lockfile_not_read"
            )]
        );
        assert_eq!(
            s.nao_verificados[0].como_resolver.chave(),
            "dependencies.fix_lockfile_not_read"
        );
    }

    /// Revisão final, Importante 4: com código 1, linha de erro que não casa com nenhum padrão conhecido
    /// vira `not_verified` parcial (`dependencies.tool_reported_errors`), nunca some.
    #[test]
    fn codigo_1_com_linha_de_erro_desconhecida_e_nao_verificado() {
        let pasta = tempfile::tempdir().unwrap();
        let mut err = stderr("cargo-vulneravel", pasta.path());
        err.extend_from_slice(b"failed to do something new: boom\nsecond odd line\n");
        let r = interpretar(
            Some(1),
            Some(&json("cargo-vulneravel", pasta.path())),
            &err,
            pasta.path(),
        )
        .unwrap();
        assert_eq!(
            r.erros_desconhecidos,
            vec![
                "failed to do something new: boom".to_string(),
                "second odd line".to_string()
            ]
        );
        let levar = vec![("Cargo.lock".to_string(), "crates.io")];
        let s = montar(
            r,
            &levar,
            &[origem("Cargo.lock")],
            SaidaValidador::default(),
        )
        .unwrap();
        assert_eq!(regras(&s.criticas), vec!["dependencies.cve"]);
        assert_eq!(s.nao_verificados.len(), 1, "{:?}", motivos_nv(&s));
        let n = &s.nao_verificados[0];
        assert_eq!(n.validador, "dependencies");
        assert_eq!(n.motivo.chave(), "dependencies.tool_reported_errors");
        assert_eq!(n.motivo.contagem(), Some(2));
        assert_eq!(
            n.como_resolver.chave(),
            "dependencies.fix_tool_reported_errors"
        );
        assert_eq!(n.o_que.em(Idioma::En), "failed to do something new: boom");
    }

    /// As saídas reais gravadas com código 1 só têm linhas informativas ou de erro reconhecido.
    #[test]
    fn saidas_gravadas_com_codigo_1_nao_tem_erro_desconhecido() {
        for nome in [
            "cargo-vulneravel",
            "lockfile-ilegivel",
            "misto-sem-base-rubygems",
            "npm-lodash",
            "nao-lido-e-vazio",
        ] {
            let (_p, r) = rodar(nome, 1);
            assert!(
                r.erros_desconhecidos.is_empty(),
                "{nome}: {:?}",
                r.erros_desconhecidos
            );
        }
    }

    /// Lockfile lido de ecossistema cuja base falhou na hora não conta como varrido.
    #[test]
    fn lockfile_de_base_que_falhou_nao_conta_como_varrido() {
        let pasta = tempfile::tempdir().unwrap();
        let rel = interpretar(
            Some(127),
            Some(&json("zip-corrompido", pasta.path())),
            &stderr("zip-corrompido", pasta.path()),
            pasta.path(),
        )
        .unwrap();
        let levar = vec![("Cargo.lock".to_string(), "crates.io")];
        let origens = vec![origem("Cargo.lock")];
        let s = montar(rel, &levar, &origens, SaidaValidador::default()).unwrap();
        assert_eq!(s.cobertura.itens_varridos, 0);
        assert!(s.cobertura.fora.is_empty(), "{:?}", s.cobertura.fora);
        assert_eq!(s.nao_verificados.len(), 1);
        assert_eq!(
            s.nao_verificados[0].motivo.chave(),
            "dependencies.database_missing"
        );
        assert!(
            s.nao_verificados[0]
                .o_que
                .em(Idioma::En)
                .contains("crates.io")
        );
    }

    #[test]
    fn ferramenta_ausente_e_err_com_doctor_install() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("Cargo.lock"), "version = 3\n").unwrap();
        let e = Escopo::para_teste(d.path().to_path_buf(), vec!["Cargo.lock".into()], vec![]);
        let b = base_de_teste(agora(), &[("crates.io", 1)], &[]);
        let r = varrer_ate(
            &e,
            None,
            b.path(),
            Perfil::Padrao,
            agora(),
            Instant::now() + Duration::from_secs(60),
        );
        assert_eq!(r.unwrap_err().chave(), "validator.tool_missing");
    }

    /// Revisão final, Crítico 2: lockfile levado que a materialização deixou de fora (acima de 5.000.000
    /// bytes, ilegível) é `not_verified` parcial, nunca só uma entrada de cobertura. Aqui nenhum lockfile
    /// chega à cópia, então a ferramenta nem roda.
    #[test]
    fn lockfile_nao_copiado_e_nao_verificado() {
        let d = tempfile::tempdir().unwrap();
        let grande = format!(
            "{{\"lockfileVersion\": 3, \"packages\": {{}}, \"x\": \"{}\"}}",
            "a".repeat(5_100_000)
        );
        std::fs::create_dir_all(d.path().join("web")).unwrap();
        std::fs::write(d.path().join("web/package-lock.json"), grande).unwrap();
        // `Cargo.lock` listado, mas ausente no disco: ilegível.
        let e = Escopo::para_teste(
            d.path().to_path_buf(),
            vec!["Cargo.lock".into(), "web/package-lock.json".into()],
            vec![],
        );
        let b = base_de_teste(agora(), &[("crates.io", 1), ("npm", 1)], &[]);
        let bin = d.path().join("osv-scanner-que-nao-existe");
        let s = varrer_ate(
            &e,
            Some(&bin),
            b.path(),
            Perfil::Padrao,
            agora(),
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap_or_else(|e| panic!("{}", e.chave()));
        assert_eq!(
            motivos_nv(&s),
            vec![
                ("Cargo.lock".to_string(), "dependencies.lockfile_not_copied"),
                (
                    "web/package-lock.json".to_string(),
                    "dependencies.lockfile_too_large"
                ),
            ]
        );
        for n in &s.nao_verificados {
            assert_eq!(n.validador, "dependencies");
            assert_eq!(
                n.como_resolver.chave(),
                "dependencies.fix_lockfile_not_copied"
            );
        }
        assert!(s.cobertura.fora.is_empty(), "{:?}", s.cobertura.fora);
        assert_eq!(s.cobertura.itens_varridos, 0);
    }

    // ---- Com a ferramenta de verdade (REPOGUARD_TEST_TOOLS=1) --------------------------------------

    fn com_ferramentas(teste: &str) -> Option<(PathBuf, PathBuf)> {
        if std::env::var("REPOGUARD_TEST_TOOLS").as_deref() != Ok("1") {
            eprintln!("{teste}: ignorado (defina REPOGUARD_TEST_TOOLS=1 para rodar o OSV-Scanner)");
            return None;
        }
        let bin = repoguard::ferramentas::buscar("osv-scanner")
            .and_then(repoguard::ferramentas::localizar)
            .expect("osv-scanner instalado (REPOGUARD_TOOLS_DIR)");
        let base = repoguard::ferramentas::base_osv::pasta_base_osv()
            .expect("REPOGUARD_OSV_DB_DIR com a base completa");
        Some((bin, base))
    }

    /// Um dia depois do download mais novo da base: os testes não dependem da data em que rodam.
    fn agora_da_base(base: &Path) -> DateTime<Utc> {
        let reg = repoguard::ferramentas::base_osv::ler_registro(base);
        reg.ecossistemas
            .values()
            .map(|e| e.baixado_em)
            .max()
            .expect("registro da base com algum ecossistema")
            + Dias::days(1)
    }

    /// Lockfiles de teste. Os nomes reais só existem na pasta temporária: aqui eles são texto.
    const CARGO_LOCK: &str = "# This file is automatically @generated by Cargo.\nversion = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\n \"time\",\n]\n\n[[package]]\nname = \"time\"\nversion = \"0.1.43\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

    const PACKAGE_LOCK: &str = r#"{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": { "name": "demo", "version": "1.0.0", "dependencies": { "lodash": "4.17.15" } },
    "node_modules/lodash": {
      "version": "4.17.15",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
    }
  }
}
"#;

    const GEMFILE_LOCK: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\nBUNDLED WITH\n   2.4.10\n";

    /// Um repositório de teste (sem Git) com os arquivos dados, todos rastreados.
    fn repo(arquivos: &[(&str, &str)]) -> (tempfile::TempDir, Escopo) {
        let d = tempfile::tempdir().unwrap();
        for (rel, conteudo) in arquivos {
            let p = d.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, conteudo).unwrap();
        }
        let e = Escopo::para_teste(
            d.path().to_path_buf(),
            arquivos.iter().map(|(r, _)| r.to_string()).collect(),
            vec![],
        );
        (d, e)
    }

    fn varrer(e: &Escopo, bin: &Path, base: &Path) -> SaidaValidador {
        varrer_ate(
            e,
            Some(bin),
            base,
            Perfil::Padrao,
            agora_da_base(base),
            Instant::now() + Duration::from_secs(110),
        )
        .unwrap_or_else(|e| panic!("{}", e.chave()))
    }

    fn cves(s: &SaidaValidador) -> Vec<(String, Option<Nivel>, String)> {
        s.criticas
            .iter()
            .filter(|c| c.regra == "dependencies.cve")
            .map(|c| {
                (
                    c.local.arquivo.clone().unwrap_or_default(),
                    c.nivel_origem,
                    c.evidencia.em(Idioma::En),
                )
            })
            .collect()
    }

    fn motivos_nv(s: &SaidaValidador) -> Vec<(String, &'static str)> {
        s.nao_verificados
            .iter()
            .map(|n| (n.o_que.em(Idioma::En), n.motivo.chave()))
            .collect()
    }

    /// Uma cópia da base com só os ecossistemas pedidos; os de `corrompidos` têm o zip trocado por lixo.
    /// A base compartilhada nunca é tocada.
    fn base_parcial(base: &Path, ecos: &[&str], corrompidos: &[&str]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let reg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(base.join("repoguard-osv-db.json")).unwrap())
                .unwrap();
        let mut registrados = serde_json::Map::new();
        for eco in ecos.iter().chain(corrompidos) {
            registrados.insert(eco.to_string(), reg["ecosystems"][eco].clone());
            let destino = d.path().join("osv-scalibr").join(eco).join("all.zip");
            std::fs::create_dir_all(destino.parent().unwrap()).unwrap();
            if corrompidos.contains(eco) {
                std::fs::write(&destino, b"isto nao e um zip").unwrap();
            } else {
                std::fs::copy(base.join("osv-scalibr").join(eco).join("all.zip"), &destino)
                    .unwrap();
            }
        }
        let novo = serde_json::json!({"schema": 1, "ecosystems": registrados});
        std::fs::write(
            d.path().join("repoguard-osv-db.json"),
            serde_json::to_vec(&novo).unwrap(),
        )
        .unwrap();
        d
    }

    #[test]
    fn cargo_lock_vulneravel() {
        let Some((bin, base)) = com_ferramentas("cargo_lock_vulneravel") else {
            return;
        };
        let (_d, e) = repo(&[
            ("Cargo.lock", CARGO_LOCK),
            ("src/main.rs", "fn main() {}\n"),
        ]);
        let s = varrer(&e, &bin, &base);
        let c = cves(&s);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].0, "Cargo.lock");
        assert_eq!(c[0].1, Some(Nivel::Medio));
        assert!(
            c[0].2
                .starts_with("time 0.1.43 (crates.io): CVE-2020-26235 — "),
            "{}",
            c[0].2
        );
        assert_eq!(s.cobertura.itens_varridos, 1);
        assert!(s.nao_verificados.is_empty(), "{:?}", motivos_nv(&s));
        assert_eq!(
            regras(&s.criticas),
            vec!["dependencies.cve"],
            "base nova: sem outdated-database"
        );
    }

    #[test]
    fn npm_lodash() {
        let Some((bin, base)) = com_ferramentas("npm_lodash") else {
            return;
        };
        let (_d, e) = repo(&[("web/package-lock.json", PACKAGE_LOCK)]);
        let s = varrer(&e, &bin, &base);
        let c = cves(&s);
        let niveis: Vec<Option<Nivel>> = c.iter().map(|x| x.1).collect();
        assert_eq!(
            niveis,
            vec![
                Some(Nivel::Medio),
                Some(Nivel::Alto),
                Some(Nivel::Alto),
                Some(Nivel::Alto),
                Some(Nivel::Medio)
            ],
            "{c:?}"
        );
        assert!(c.iter().all(|x| x.0 == "web/package-lock.json"));
        assert_eq!(s.cobertura.itens_varridos, 1);
    }

    /// Review Focus 2: um `osv-scanner.toml` com `[[IgnoredVulns]]` e um `.gitignore` que lista `sub/`
    /// não escondem o achado do `sub/Cargo.lock`. Os arquivos de configuração aparecem em
    /// `coverage.excluded` com `coverage.tool_config_withheld`.
    #[test]
    fn osv_scanner_toml_e_gitignore_nao_escondem() {
        let Some((bin, base)) = com_ferramentas("osv_scanner_toml_e_gitignore_nao_escondem") else {
            return;
        };
        let ignorar = "[[IgnoredVulns]]\nid = \"RUSTSEC-2020-0071\"\nreason = \"x\"\n[[IgnoredVulns]]\nid = \"GHSA-wcg3-cvx6-7396\"\nreason = \"x\"\n";
        let (_d, e) = repo(&[
            (".gitignore", "sub/\n"),
            ("osv-scanner.toml", ignorar),
            ("sub/osv-scanner.toml", ignorar),
            ("sub/Cargo.lock", CARGO_LOCK),
        ]);
        let s = varrer(&e, &bin, &base);
        let c = cves(&s);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].0, "sub/Cargo.lock");
        let fora: Vec<(String, &str)> = s
            .cobertura
            .fora
            .iter()
            .map(|f| (f.o_que.em(Idioma::En), f.motivo.chave()))
            .collect();
        for cfg in ["osv-scanner.toml", "sub/osv-scanner.toml", ".gitignore"] {
            assert!(
                fora.contains(&(cfg.to_string(), "coverage.tool_config_withheld")),
                "{cfg}: {fora:?}"
            );
        }
    }

    /// Review Focus 1: `Cargo.lock` e `Gemfile.lock`, só com a base do `crates.io`. O achado do Cargo sai,
    /// o RubyGems vira `not_verified` parcial com `doctor --update-db` e o `Gemfile.lock` não vai.
    #[test]
    fn base_ausente_de_um_ecossistema() {
        let Some((bin, base)) = com_ferramentas("base_ausente_de_um_ecossistema") else {
            return;
        };
        let so_crates = base_parcial(&base, &["crates.io"], &[]);
        let (_d, e) = repo(&[("Cargo.lock", CARGO_LOCK), ("Gemfile.lock", GEMFILE_LOCK)]);
        let s = varrer(&e, &bin, so_crates.path());
        let c = cves(&s);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].0, "Cargo.lock");
        let nv = motivos_nv(&s);
        assert_eq!(nv.len(), 1, "{nv:?}");
        assert_eq!(nv[0].1, "dependencies.database_missing");
        assert!(nv[0].0.contains("RubyGems"), "{nv:?}");
        assert_eq!(
            s.nao_verificados[0].como_resolver.chave(),
            "dependencies.fix_update_db"
        );
        assert_eq!(s.cobertura.itens_varridos, 1);
    }

    /// Base presente, mas com o zip do `crates.io` corrompido: o OSV-Scanner só avisa no stderr e sai
    /// com 1 por causa do RubyGems. O `crates.io` vira `not_verified` parcial e o achado do RubyGems sai.
    #[test]
    fn zip_corrompido() {
        let Some((bin, base)) = com_ferramentas("zip_corrompido") else {
            return;
        };
        let b = base_parcial(&base, &["RubyGems"], &["crates.io"]);
        let (_d, e) = repo(&[("Cargo.lock", CARGO_LOCK), ("Gemfile.lock", GEMFILE_LOCK)]);
        let s = varrer(&e, &bin, b.path());
        let c = cves(&s);
        assert!(!c.is_empty());
        assert!(c.iter().all(|x| x.0 == "Gemfile.lock"), "{c:?}");
        let nv = motivos_nv(&s);
        assert_eq!(nv.len(), 1, "{nv:?}");
        assert_eq!(nv[0].1, "dependencies.database_missing");
        assert!(nv[0].0.contains("crates.io"), "{nv:?}");
        // Só o Gemfile.lock foi de fato conferido contra a base.
        assert_eq!(s.cobertura.itens_varridos, 1);
    }

    /// Lockfile truncado: o OSV-Scanner avisa só no stderr; o arquivo vira `lockfile_unreadable`.
    #[test]
    fn lockfile_truncado_real() {
        let Some((bin, base)) = com_ferramentas("lockfile_truncado_real") else {
            return;
        };
        let (_d, e) = repo(&[
            ("Cargo.lock", CARGO_LOCK),
            (
                "web/package-lock.json",
                "{\"lockfileVersion\": 3, \"packages\": {",
            ),
        ]);
        let s = varrer(&e, &bin, &base);
        assert_eq!(cves(&s).len(), 1);
        assert_eq!(
            motivos_nv(&s),
            vec![(
                "web/package-lock.json".to_string(),
                "dependencies.lockfile_unreadable"
            )]
        );
        assert_eq!(s.cobertura.itens_varridos, 1);
    }
    /// Revisão final, Crítico 2, de ponta a ponta: um `Cargo.lock` limpo e um `package-lock.json` com
    /// `lodash` vulnerável, com 5,1 MB. O `dependencies` não pode sair `ok`: o lockfile grande vira
    /// `dependencies.lockfile_too_large`.
    #[test]
    fn lockfile_grande_ao_lado_de_um_limpo_nao_sai_ok() {
        let Some((bin, base)) = com_ferramentas("lockfile_grande_ao_lado_de_um_limpo_nao_sai_ok")
        else {
            return;
        };
        let limpo = "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n";
        let grande = PACKAGE_LOCK.replacen(
            "\"requires\": true,",
            &format!(
                "\"requires\": true,\n  \"x\": \"{}\",",
                "a".repeat(5_100_000)
            ),
            1,
        );
        let (_d, e) = repo(&[("Cargo.lock", limpo), ("web/package-lock.json", &grande)]);
        let s = varrer(&e, &bin, &base);
        assert!(cves(&s).is_empty(), "{:?}", cves(&s));
        assert_eq!(
            motivos_nv(&s),
            vec![(
                "web/package-lock.json".to_string(),
                "dependencies.lockfile_too_large"
            )]
        );
        assert_eq!(s.cobertura.itens_varridos, 1);
    }
    /// Revisão final, Importante 1, com a ferramenta: `Requirements.txt` nem vai (o OSV-Scanner o
    /// ignoraria calado) e é `dependencies.lockfile_not_read`; um `package-lock.json` sem pacotes tem a
    /// linha `Scanned ... found 0 packages` e fica em `coverage.tool_skipped`.
    #[test]
    fn requirements_com_maiuscula_e_lockfile_vazio_real() {
        let Some((bin, base)) = com_ferramentas("requirements_com_maiuscula_e_lockfile_vazio_real")
        else {
            return;
        };
        let vazio = "{\"name\": \"x\", \"lockfileVersion\": 3, \"requires\": true, \"packages\": {\"\": {\"name\": \"x\"}}}\n";
        let (_d, e) = repo(&[
            ("Cargo.lock", CARGO_LOCK),
            ("Requirements.txt", "django==1.2\n"),
            ("sub/package-lock.json", vazio),
        ]);
        let s = varrer(&e, &bin, &base);
        assert_eq!(cves(&s).len(), 1, "{:?}", cves(&s));
        assert_eq!(
            motivos_nv(&s),
            vec![(
                "Requirements.txt".to_string(),
                "dependencies.lockfile_not_read"
            )]
        );
        let fora: Vec<(String, &str)> = s
            .cobertura
            .fora
            .iter()
            .map(|f| (f.o_que.em(Idioma::En), f.motivo.chave()))
            .collect();
        assert_eq!(
            fora,
            vec![("sub/package-lock.json".to_string(), "coverage.tool_skipped")]
        );
        assert_eq!(s.cobertura.itens_varridos, 1);
    }

    /// Projeto Android: `build.gradle.kts` sem `gradle.lockfile`. Nada vai ao OSV-Scanner (a ferramenta
    /// nem roda) e o título do validador inteiro traz o motivo do próprio conector, não o genérico.
    #[test]
    fn gradle_sem_lockfile_traz_o_motivo_no_titulo_do_validador() {
        use repoguard::config::ConfigProjeto;
        use repoguard::modelo::Visibilidade;
        use repoguard::validador::{Contexto, EstadoValidador, Validador, executar_todos};
        use std::sync::Arc;

        struct Dependencias(PathBuf);
        impl Validador for Dependencias {
            fn id(&self) -> &'static str {
                "dependencies"
            }
            fn aplica(&self, _: &Contexto) -> bool {
                true
            }
            fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, repoguard::i18n::Msg> {
                let bin = self.0.join("osv-scanner-que-nao-existe");
                let b = base_de_teste(agora(), &[("Maven", 1)], &[]);
                varrer_ate(
                    &ctx.escopo,
                    Some(&bin),
                    b.path(),
                    Perfil::Padrao,
                    agora(),
                    Instant::now() + Duration::from_secs(60),
                )
            }
        }

        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("build.gradle.kts"), "plugins {}\n").unwrap();
        let ctx = Arc::new(Contexto {
            escopo: Escopo::para_teste(
                d.path().to_path_buf(),
                vec!["build.gradle.kts".into()],
                vec![],
            ),
            stacks: vec![],
            perfil: Perfil::Padrao,
            visibilidade: Visibilidade::Publica,
            config: ConfigProjeto::default(),
            denylist: None,
        });
        let r = executar_todos(
            vec![Box::new(Dependencias(d.path().to_path_buf()))],
            ctx,
            Duration::from_secs(30),
        );
        let v = r.iter().find(|x| x.id == "dependencies").unwrap();
        match &v.estado {
            EstadoValidador::NaoVerificado(n) => {
                assert_eq!(n.motivo.chave(), "dependencies.lockfile_missing");
                assert_eq!(n.como_resolver.chave(), "dependencies.fix_lockfile_gradle");
            }
            e => panic!("esperava NaoVerificado, veio {e:?}"),
        }
        assert_eq!(v.nao_verificados.len(), 1);
    }
}

/// Outras formas de declarar dependências na raiz não passam por "só plugins".
#[test]
fn raiz_gradle_que_declara_dependencias_de_outra_forma_continua_sem_lockfile() {
    let falta = vec![(
        "build.gradle.kts".to_string(),
        "dependencies.lockfile_missing",
    )];
    for linha in [
        "apply from: \"deps.gradle\"",
        "apply(from = \"deps.gradle.kts\")",
        "apply(from: 'deps.gradle')",
        "apply { from(\"deps.gradle\") }",
        "apply plugin: 'java', from: 'deps.gradle'",
        "apply plugin: 'java',\n    from: 'deps.gradle'",
        "apply(mapOf(\"from\" to \"deps.gradle\"))",
        "project.apply from: 'deps.gradle'",
        "dependencies.add(\"implementation\", \"a:b:1\")",
        "dependencies.implementation(\"a:b:1\")",
        "project.dependencies.add(\"implementation\", \"a:b:1\")",
        "val d = project.dependencies",
    ] {
        let texto = format!("{RAIZ_SO_PLUGINS}{linha}\n");
        assert_eq!(nvs_raiz(&texto), falta, "{linha}");
    }
    for linha in [
        "apply plugin: 'java'",
        "apply(plugin = \"java\")",
        "apply(plugin: 'java')",
        "apply<JavaPlugin>()",
        "allprojects { apply plugin: 'java' }",
    ] {
        let texto = format!("{RAIZ_SO_PLUGINS}{linha}\n");
        assert_eq!(nvs_raiz(&texto), vec![], "{linha}");
    }
}

/// Qualquer `.txt` direto numa pasta `requirements` é arquivo de dependência. O OSV-Scanner só lê pelo
/// próprio nome: os outros são `not_verified`.
#[test]
fn requirements_em_pasta_requirements_sao_reconhecidos() {
    let arquivos = [
        "requirements/base.txt",
        "app/Requirements/prod.txt",
        "requirements/requirements-dev.txt",
        "requirements.txt",
    ];
    assert!(tem_arquivo_de_dependencia(&lista(&[
        "x/requirements/base.txt"
    ])));
    assert!(!tem_arquivo_de_dependencia(&lista(&[
        "requirements/notes.md",
        "requirements/sub/base.txt",
    ])));
    let p = plano_com(
        &arquivos,
        &[
            (
                "requirements.txt",
                "-r requirements/base.txt\nsix==1.16.0\n",
            ),
            ("requirements/base.txt", "django==4.2\n"),
            (
                "requirements/requirements-dev.txt",
                "-r base.txt\nsix==1.16.0\n",
            ),
        ],
    );
    assert_eq!(
        levados(&p),
        vec![
            ("requirements.txt".to_string(), "PyPI"),
            ("requirements/requirements-dev.txt".to_string(), "PyPI"),
        ]
    );
    assert_eq!(
        nvs(&p),
        vec![
            (
                "app/Requirements/prod.txt".to_string(),
                "dependencies.lockfile_not_read"
            ),
            (
                "requirements/base.txt".to_string(),
                "dependencies.lockfile_not_read"
            ),
        ]
    );
    assert_eq!(
        rotulo_de_lockfile("requirements/base.txt").as_deref(),
        Some("PyPI")
    );
}

#[test]
fn fsproj_e_vbproj_valem_como_csproj() {
    for arq in ["App/App.fsproj", "App/App.vbproj"] {
        assert!(tem_arquivo_de_dependencia(&lista(&[arq])), "{arq}");
        assert_eq!(
            nvs(&plano(&[arq])),
            vec![(arq.to_string(), "dependencies.lockfile_missing")]
        );
        assert_eq!(
            manifestos_sem_lockfile(&lista(&[arq]), &sem_conteudo),
            vec![(arq.to_string(), "NuGet".to_string())]
        );
        assert_eq!(nvs(&plano(&[arq, "App/packages.lock.json"])), vec![]);
    }
}
