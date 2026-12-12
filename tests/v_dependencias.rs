//! Conector `dependencies` (Tarefa 3 do Plano 2b-2): ecossistemas e regra do lockfile. `planejar` é uma
//! função pura sobre a lista de arquivos da árvore de trabalho; estes testes não tocam o disco.

use repoguard::conectores::dependencies::ecossistemas::{
    LOCKFILES, MANIFESTOS, Plano, planejar, tem_arquivo_de_dependencia,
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
    assert!(p.nao_verificados.is_empty(), "{:?}", nvs(&p));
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
    assert!(p.nao_verificados.is_empty(), "{:?}", nvs(&p));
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
    assert!(p.nao_verificados.is_empty(), "{:?}", nvs(&p));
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
