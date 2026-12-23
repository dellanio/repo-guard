//! Conectores (§4.2 do desenho): cada verificação é uma pasta `src/conectores/<id>/` com um
//! `conector.yml` (declaração e textos das regras) e, no sabor `rust`, um `mod.rs`. O `build.rs` lê as
//! declarações e gera o catálogo de regras e a lista de validadores esperados. Pastas que começam com
//! `_` (como `_template`) ficam de fora.

/// Sabor declarativo: o motor que roda uma ferramenta com regras embutidas e lê a saída JSON do
/// Opengrep. Público para os testes e para conectores `rust` que reaproveitam o motor.
pub mod declarativo;
pub mod esquema;

/// Público para os testes de `planejar` (ecossistemas e regra do lockfile) e para o `licenses`.
pub mod dependencies;

/// Público para os testes do reconhecimento da licença do projeto.
pub mod licenses;

/// Público para os testes das regras próprias e da leitura do zizmor e do actionlint.
#[path = "actions/mod.rs"]
pub mod actions;
/// Público para os testes dos leitores de APK e AAB.
#[path = "android-artifact/mod.rs"]
pub mod android_artifact;
/// Público para o `android-manifest` (leitura do `targetSdk`) e para os testes do leitor Gradle.
#[path = "android-build/mod.rs"]
pub mod android_build;
/// Público para o `patterns` (dono único dos achados `mobile.android-*`).
#[path = "android-manifest/mod.rs"]
pub mod android_manifest;
#[path = "android-pipeline/mod.rs"]
mod android_pipeline;
/// Público para o `patterns` (dono único dos achados `mobile.webview-*`).
#[path = "android-webview/mod.rs"]
pub mod android_webview;
#[path = "forbidden-files/mod.rs"]
mod arquivos_proibidos;
#[path = "authors/mod.rs"]
mod autores;
/// Dono de núcleo (`kind: core`): o que o repositório publica fora do Git, lido só pelo comando
/// `github content`.
#[path = "github-content/mod.rs"]
pub mod conteudo_github;
/// Público para os testes dos detectores puros de dados pessoais.
#[path = "personal-data/mod.rs"]
pub mod dados_pessoais;
/// Dono de núcleo (`kind: core`): não está em `todos()`; o `scan --github` e o `github check` o montam
/// com o alvo e o cliente HTTP.
pub mod github;
#[path = "hygiene/mod.rs"]
mod higiene;
#[path = "loose-suppressions/mod.rs"]
mod ignores_soltos;
/// Público para os testes dos leitores de metadados.
#[path = "metadata/mod.rs"]
pub mod metadados;
#[path = "secure-defaults/mod.rs"]
mod padrao_seguro;
/// Público para os testes do parser, do mapeamento e do ambiente do Safe Anything.
#[path = "patterns/mod.rs"]
pub mod padroes;
#[path = "privacy/mod.rs"]
mod privacidade;
/// Público para os testes dos detectores puros de rastro de IA.
#[path = "ai-traces/mod.rs"]
pub mod rastro_ia;
/// Público para os testes do parser e do mapeamento do relatório do Gitleaks.
#[path = "secrets/mod.rs"]
pub mod segredos;
/// Público para os testes do detector puro de caracteres invisíveis.
#[path = "hidden-text/mod.rs"]
pub mod texto_invisivel;

/// Público para os testes dos leitores de lockfile, do Gradle e do wrapper.
#[path = "supply-chain/mod.rs"]
pub mod cadeia;

/// O modelo só compila nos testes, para não envelhecer sem aviso; nunca é registrado.
#[cfg(test)]
#[path = "_template/mod.rs"]
mod modelo;

pub use actions::Actions;
pub use android_artifact::AndroidArtifact;
pub use android_build::AndroidBuild;
pub use android_manifest::AndroidManifesto;
pub use android_pipeline::AndroidPipeline;
pub use android_webview::AndroidWebview;
pub use arquivos_proibidos::ArquivosProibidos;
pub use autores::Autores;
pub use cadeia::CadeiaDeSuprimentos;
pub use dados_pessoais::DadosPessoais;
pub use dependencies::Dependencias;
pub use higiene::Higiene;
pub use ignores_soltos::IgnoresSoltos;
pub use licenses::Licenses;
pub use metadados::Metadados;
pub use padrao_seguro::PadraoSeguro;
pub use padroes::Padroes;
pub use privacidade::Privacidade;
pub use rastro_ia::RastroIa;
pub use segredos::Segredos;
pub use texto_invisivel::TextoInvisivel;

use crate::validador::Validador;

/// Catálogo e validadores esperados gerados pelo `build.rs`.
pub(crate) mod gerado {
    include!(concat!(env!("OUT_DIR"), "/catalogo_gerado.rs"));
}

/// Registro: uma linha por conector `rust` ativo, mais um `ValidadorDeclarativo` por conector
/// `declarative` ativo (a tabela `DECLARATIVOS` é gerada pelo build). Um teste confere que toda pasta
/// ativa está aqui e vice-versa.
pub fn todos() -> Vec<Box<dyn Validador>> {
    let mut v: Vec<Box<dyn Validador>> = vec![
        Box::new(Actions),
        Box::new(AndroidBuild),
        Box::new(AndroidManifesto),
        Box::new(AndroidPipeline),
        Box::new(AndroidWebview),
        Box::new(AndroidArtifact::padrao()),
        Box::new(ArquivosProibidos),
        Box::new(CadeiaDeSuprimentos),
        Box::new(Autores),
        Box::new(DadosPessoais),
        Box::new(Dependencias),
        Box::new(Higiene),
        Box::new(IgnoresSoltos),
        Box::new(Licenses),
        Box::new(Metadados),
        Box::new(PadraoSeguro),
        Box::new(Padroes),
        Box::new(Privacidade),
        Box::new(RastroIa),
        Box::new(Segredos),
        Box::new(TextoInvisivel),
    ];
    for d in declarativo::DECLARATIVOS {
        v.push(Box::new(declarativo::ValidadorDeclarativo(d)));
    }
    v
}
