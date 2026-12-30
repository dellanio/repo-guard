//! Contexto de um caminho: onde, no projeto, está o arquivo de um achado. Função pura, só do caminho,
//! por segmento inteiro e sufixo. Na dúvida é produção: o arquivo avaliado não declara o próprio contexto.

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextoArquivo {
    #[serde(rename = "production")]
    Producao,
    #[serde(rename = "test")]
    Teste,
    Fixture,
    #[serde(rename = "documentation")]
    Documentacao,
    #[serde(rename = "evidence")]
    Evidencia,
    #[serde(rename = "example")]
    Exemplo,
    #[serde(rename = "generated")]
    Gerado,
    #[serde(rename = "third_party")]
    Terceiros,
    #[serde(rename = "infrastructure")]
    Infraestrutura,
}

impl ContextoArquivo {
    pub fn eh_teste_ou_fixture(self) -> bool {
        matches!(self, Self::Teste | Self::Fixture)
    }
}

/// O contexto de um caminho (`/` ou `\`, sem diferenciar maiúsculas). Teste e fixture vêm antes dos
/// demais: um teste dentro de `docs/` ou de `vendor/` continua sendo teste.
pub fn contexto_do_caminho(caminho: &str) -> ContextoArquivo {
    use ContextoArquivo as C;
    let minusculo = caminho.to_lowercase();
    let segmentos: Vec<&str> = minusculo.split(['/', '\\']).collect();
    let (arquivo, pastas) = segmentos.split_last().unwrap_or((&"", &[]));
    let em = |nomes: &[&str]| pastas.iter().any(|p| nomes.contains(p));
    let termina = |sufixos: &[&str]| sufixos.iter().any(|s| arquivo.ends_with(s));

    if em(&["fixtures", "testdata"]) {
        C::Fixture
    } else if em(&["test", "tests", "__tests__", "spec"])
        || [".test.", ".spec.", "_test."]
            .iter()
            .any(|m| arquivo.contains(m))
    {
        C::Teste
    } else if em(&["node_modules", "vendor", "third_party", "third-party"]) {
        C::Terceiros
    } else if em(&["generated", "__generated__"])
        || termina(&[".min.js", ".min.css", ".pb.go", "_pb2.py"])
        || arquivo.contains(".generated.")
    {
        C::Gerado
    } else if em(&["evidence", "evidences", "evidencias"]) {
        C::Evidencia
    } else if em(&["example", "examples", "samples"]) {
        C::Exemplo
    } else if em(&["docs", "doc", "documentation"]) || termina(&[".md", ".mdx", ".rst", ".adoc"]) {
        C::Documentacao
    } else if em(&[
        ".github",
        "terraform",
        "k8s",
        "kubernetes",
        "helm",
        "ansible",
        "infra",
    ]) || termina(&[".tf"])
        || matches!(
            *arquivo,
            "dockerfile" | "docker-compose.yml" | "compose.yaml"
        )
    {
        C::Infraestrutura
    } else {
        C::Producao
    }
}
