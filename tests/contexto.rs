//! Contexto de um caminho: segmento inteiro e sufixo, e na dúvida produção.

use repoguard::conectores::dados_pessoais::detectores::eh_fixture;
use repoguard::contexto::{ContextoArquivo as C, contexto_do_caminho};

#[test]
fn contexto_por_segmento_inteiro_e_sufixo() {
    for (caminho, esperado) in [
        ("tests/a.py", C::Teste),
        ("src/test/A.java", C::Teste),
        ("web/__tests__/a.js", C::Teste),
        ("spec/a.rb", C::Teste),
        ("src/a.test.ts", C::Teste),
        ("src/a.spec.ts", C::Teste),
        ("pkg/a_test.go", C::Teste),
        ("SRC\\Tests\\a.cs", C::Teste),
        ("tests/fixtures/a.json", C::Fixture),
        ("pkg/testdata/a.sql", C::Fixture),
        ("docs/guide.html", C::Documentacao),
        ("README.md", C::Documentacao),
        ("evidence/run.log", C::Evidencia),
        ("examples/app.js", C::Exemplo),
        ("web/app.min.js", C::Gerado),
        ("src/generated/api.ts", C::Gerado),
        ("node_modules/x/index.js", C::Terceiros),
        ("vendor/lib/a.php", C::Terceiros),
        (".github/workflows/ci.yml", C::Infraestrutura),
        ("deploy/main.tf", C::Infraestrutura),
        ("Dockerfile", C::Infraestrutura),
    ] {
        assert_eq!(contexto_do_caminho(caminho), esperado, "{caminho}");
    }
}

#[test]
fn na_duvida_e_producao() {
    for caminho in [
        "contest.py",
        "src/contest.py",
        "src/latest.py",
        "src/testing/a.py",
        "src/testimonials/a.js",
        "src/test_utils.py",
        "src/attest/a.go",
        "src/inspect/a.py",
        "src/protest.js",
        "tests.py",
        "fixtures",
        "src/docs.py",
        "src/build/a.js",
        "dist/a.js",
        "src/minify.js",
        "",
    ] {
        assert_eq!(contexto_do_caminho(caminho), C::Producao, "{caminho}");
    }
}

/// `eh_fixture` como era antes de usar o contexto: o resultado não pode mudar.
fn eh_fixture_anterior(caminho: &str) -> bool {
    let minusculo = caminho.to_lowercase();
    let segmentos: Vec<&str> = minusculo.split(['/', '\\']).collect();
    let (arquivo, pastas) = segmentos.split_last().unwrap_or((&"", &[]));
    pastas.iter().any(|s| {
        matches!(
            *s,
            "test" | "tests" | "__tests__" | "fixtures" | "testdata" | "spec"
        )
    }) || arquivo.contains(".test.")
        || arquivo.contains(".spec.")
        || arquivo.contains("_test.")
}

#[test]
fn eh_fixture_nao_muda_o_resultado() {
    let pastas = [
        "",
        "src",
        "test",
        "Tests",
        "__tests__",
        "fixtures",
        "testdata",
        "spec",
        "specs",
        "docs",
        "examples",
        "vendor",
        "node_modules",
        "generated",
        "evidence",
        ".github",
        "contest",
    ];
    let arquivos = [
        "a.py",
        "contest.py",
        "a.test.js",
        "A.SPEC.TS",
        "a_test.go",
        "test_a.py",
        "a.min.js",
        "a_test.md",
        "x.spec.md",
        "a.test.min.js",
        "Dockerfile",
        "test",
        "spec",
        "",
    ];
    for p in pastas {
        for q in pastas {
            for a in arquivos {
                for sep in ["/", "\\"] {
                    let c = [p, q, a].join(sep);
                    assert_eq!(eh_fixture(&c), eh_fixture_anterior(&c), "{c}");
                }
            }
        }
    }
}
