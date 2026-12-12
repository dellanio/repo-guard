//! Ecossistemas de dependência e a regra do lockfile (§4.4 do desenho; Plano 2b-2, Tarefa 3).
//!
//! Parte pura do conector `dependencies`: decide, só pelos **nomes** dos arquivos da árvore de trabalho
//! (e pelo conteúdo dos `requirements*.txt`), quais lockfiles seguem para o OSV-Scanner, quais itens ficam
//! de fora da varredura e quais gerenciadores têm manifesto sem lockfile. A Tarefa 4 chama [`planejar`]
//! com a lista de arquivos do `Escopo` e roda a ferramenta sobre o que ele escolheu.
//!
//! Regras (resumo):
//! - Só os lockfiles dos 8 ecossistemas da base offline (`npm`, `PyPI`, `Go`, `Packagist`, `Maven`,
//!   `RubyGems`, `crates.io`, `NuGet`) vão ao OSV-Scanner. Os outros (Conan, Pub, Hex) ficam em
//!   `coverage.excluded`.
//! - Um manifesto numa pasta D conta como travado se houver um lockfile do mesmo gerenciador em D ou numa
//!   pasta acima (workspaces). Senão é `not_verified` parcial, com a instrução do gerenciador. No Python,
//!   um `requirements*.txt` fixado **na mesma pasta** também vale.
//! - `requirements*.txt` com algum requisito sem `==` não vai ao OSV-Scanner (daria CVE falso da menor
//!   versão do intervalo): `not_verified` parcial.
//! - `gradle/dependency-locks/*.lockfile` (um lock por configuração) o OSV-Scanner não lê.

use crate::i18n::{Msg, msg};
use crate::modelo::{ItemFora, NaoVerificado, Texto};
use std::collections::BTreeSet;

const ID: &str = "dependencies";

/// Um lockfile reconhecido pelo nome do arquivo.
#[derive(Debug)]
pub struct Lockfile {
    pub nome: &'static str,
    /// O gerenciador, a chave da regra do lockfile (`npm`, `python`, `gradle`, ...).
    pub gerenciador: &'static str,
    /// O ecossistema da base offline do OSV. `None`: o lockfile é reconhecido, mas a base não o cobre.
    pub base: Option<&'static str>,
}

/// Um manifesto de dependências reconhecido pelo nome. `*.csproj` casa por sufixo.
#[derive(Debug)]
pub struct Manifesto {
    pub nome: &'static str,
    pub gerenciador: &'static str,
}

const fn lock(
    nome: &'static str,
    gerenciador: &'static str,
    base: Option<&'static str>,
) -> Lockfile {
    Lockfile {
        nome,
        gerenciador,
        base,
    }
}

const fn manifesto(nome: &'static str, gerenciador: &'static str) -> Manifesto {
    Manifesto { nome, gerenciador }
}

/// Os lockfiles pelo nome exato. Os `*requirements*.txt` ficam fora da tabela: dependem do conteúdo.
pub const LOCKFILES: &[Lockfile] = &[
    lock("Cargo.lock", "cargo", Some("crates.io")),
    lock("package-lock.json", "npm", Some("npm")),
    lock("npm-shrinkwrap.json", "npm", Some("npm")),
    lock("pnpm-lock.yaml", "npm", Some("npm")),
    lock("yarn.lock", "npm", Some("npm")),
    lock("bun.lock", "npm", Some("npm")),
    lock("poetry.lock", "python", Some("PyPI")),
    lock("uv.lock", "python", Some("PyPI")),
    lock("Pipfile.lock", "python", Some("PyPI")),
    lock("pdm.lock", "python", Some("PyPI")),
    lock("pylock.toml", "python", Some("PyPI")),
    lock("go.mod", "go", Some("Go")),
    lock("gradle.lockfile", "gradle", Some("Maven")),
    lock("buildscript-gradle.lockfile", "gradle", Some("Maven")),
    lock("pom.xml", "maven", Some("Maven")),
    lock("Gemfile.lock", "ruby", Some("RubyGems")),
    lock("gems.locked", "ruby", Some("RubyGems")),
    lock("composer.lock", "composer", Some("Packagist")),
    lock("packages.lock.json", "nuget", Some("NuGet")),
    // Reconhecidos, mas fora dos 8 ecossistemas da base.
    lock("conan.lock", "conan", None),
    lock("pubspec.lock", "pub", None),
    lock("mix.lock", "hex", None),
];

/// Os manifestos de dependência (um `*.csproj` casa por sufixo).
pub const MANIFESTOS: &[Manifesto] = &[
    manifesto("package.json", "npm"),
    manifesto("pyproject.toml", "python"),
    manifesto("setup.py", "python"),
    manifesto("setup.cfg", "python"),
    manifesto("Pipfile", "python"),
    manifesto("build.gradle", "gradle"),
    manifesto("build.gradle.kts", "gradle"),
    manifesto("Cargo.toml", "cargo"),
    manifesto("Gemfile", "ruby"),
    manifesto("composer.json", "composer"),
    manifesto("*.csproj", "nuget"),
];

/// Catálogo de versões do Gradle: sozinho, sem `gradle.lockfile`, é manifesto sem lockfile.
const LIBS_VERSIONS: &str = "gradle/libs.versions.toml";
/// Pasta dos locks do Gradle por configuração, que o OSV-Scanner não lê.
const DEPENDENCY_LOCKS: &str = "gradle/dependency-locks";

/// Plano da varredura de dependências.
#[derive(Debug, Default)]
pub struct Plano {
    /// Lockfiles que vão ao OSV-Scanner: (caminho relativo com `/`, ecossistema da base). Ordenados.
    pub levar: Vec<(String, &'static str)>,
    /// Manifestos sem lockfile, requirements não fixados ou ilegíveis e locks que a ferramenta não lê.
    pub nao_verificados: Vec<NaoVerificado>,
    /// Itens reconhecidos que não são varridos (ou só em parte): `coverage.excluded`.
    pub fora: Vec<ItemFora>,
    /// Ecossistemas dos lockfiles levados: os que precisam de base offline.
    pub ecossistemas: BTreeSet<&'static str>,
}

fn nome_base(caminho: &str) -> &str {
    caminho.rsplit('/').next().unwrap_or(caminho)
}

fn pasta(caminho: &str) -> &str {
    caminho.rsplit_once('/').map_or("", |(p, _)| p)
}

/// A pasta e as de cima, da mais próxima à raiz (`""`).
fn com_ancestrais(pasta: &str) -> Vec<&str> {
    let mut v = vec![pasta];
    let mut atual = pasta;
    while let Some((pai, _)) = atual.rsplit_once('/') {
        v.push(pai);
        atual = pai;
    }
    if !pasta.is_empty() {
        v.push("");
    }
    v
}

fn lockfile_de(base: &str) -> Option<&'static Lockfile> {
    LOCKFILES.iter().find(|l| l.nome == base)
}

fn manifesto_de(base: &str) -> Option<&'static Manifesto> {
    MANIFESTOS.iter().find(|m| match m.nome.strip_prefix('*') {
        Some(sufixo) => base.len() > sufixo.len() && base.ends_with(sufixo),
        None => m.nome == base,
    })
}

/// `requirements.txt`, `requirements-dev.txt`, `dev-requirements.txt`...: nome com `requirements` e `.txt`.
fn e_requirements(base: &str) -> bool {
    let l = base.to_ascii_lowercase();
    l.ends_with(".txt") && l.contains("requirements")
}

fn e_libs_versions(caminho: &str) -> bool {
    caminho == LIBS_VERSIONS || caminho.ends_with(&format!("/{LIBS_VERSIONS}"))
}

/// A pasta de locks por configuração que contém `caminho` (`gradle/dependency-locks`, `app/gradle/...`).
fn pasta_de_locks_gradle(caminho: &str) -> Option<&str> {
    let p = pasta(caminho);
    let e = p == DEPENDENCY_LOCKS || p.ends_with(&format!("/{DEPENDENCY_LOCKS}"));
    (e && caminho.ends_with(".lockfile")).then_some(p)
}

/// `true` se algum arquivo da lista é manifesto, lockfile, `requirements*.txt`, catálogo de versões do
/// Gradle ou lock por configuração: o `aplica` do validador.
pub fn tem_arquivo_de_dependencia(arquivos: &[String]) -> bool {
    arquivos.iter().any(|c| {
        let base = nome_base(c);
        lockfile_de(base).is_some()
            || manifesto_de(base).is_some()
            || e_requirements(base)
            || e_libs_versions(c)
            || pasta_de_locks_gradle(c).is_some()
    })
}

/// `true` se todo requisito do arquivo está fixado com `==`. Comentários, linhas vazias e opções
/// (`-r`, `-c`, `-e`, `--hash`, `--index-url`...) não contam; o que vem depois de `;` (marcador de
/// ambiente) também não. `==` com curinga (`==2.*`) e referência direta (`nome @ url`) não fixam.
fn requirements_fixado(texto: &str) -> bool {
    let mut logicas: Vec<String> = Vec::new();
    let mut acumulada = String::new();
    for linha in texto.lines() {
        match linha.strip_suffix('\\') {
            Some(resto) => {
                acumulada.push_str(resto);
                acumulada.push(' ');
            }
            None => {
                acumulada.push_str(linha);
                logicas.push(std::mem::take(&mut acumulada));
            }
        }
    }
    if !acumulada.is_empty() {
        logicas.push(acumulada);
    }
    logicas.iter().all(|l| {
        let l = l.trim_start_matches('\u{feff}').trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with('-') {
            return true;
        }
        let l = l.split(" #").next().unwrap_or(l);
        let l = l.split(';').next().unwrap_or(l);
        let l = l.split(" --").next().unwrap_or(l).trim();
        if l.is_empty() {
            return true;
        }
        if l.contains(" @ ") || l.contains("://") {
            return false;
        }
        match l.split_once("==") {
            Some((_, versao)) => !versao.contains('*'),
            None => false,
        }
    })
}

/// A instrução do gerenciador para ter um lockfile.
fn como_resolver(gerenciador: &str) -> Msg {
    match gerenciador {
        "npm" => msg::dependencies_fix_lockfile_npm(),
        "python" => msg::dependencies_fix_lockfile_python(),
        "gradle" => msg::dependencies_fix_lockfile_gradle(),
        "cargo" => msg::dependencies_fix_lockfile_cargo(),
        "ruby" => msg::dependencies_fix_lockfile_ruby(),
        "composer" => msg::dependencies_fix_lockfile_composer(),
        _ => msg::dependencies_fix_lockfile_nuget(),
    }
}

fn nao_verificado(caminho: &str, motivo: Msg, como_resolver: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::literal(caminho),
        motivo,
        como_resolver,
    }
}

/// Lockfiles do gerenciador que travam um manifesto dele. No Gradle só o `gradle.lockfile` conta: o
/// `buildscript-gradle.lockfile` trava o classpath do build, não as dependências do projeto.
fn trava_manifesto(l: &Lockfile) -> bool {
    match l.gerenciador {
        "gradle" => l.nome == "gradle.lockfile",
        "maven" | "go" => false,
        _ => true,
    }
}

/// Planeja a varredura a partir dos arquivos da árvore de trabalho (relativos à raiz, com `/`). `ler`
/// devolve o conteúdo de um arquivo, e só é chamado para `requirements*.txt`.
pub fn planejar(arquivos: &[String], ler: &dyn Fn(&str) -> Option<Vec<u8>>) -> Plano {
    let mut plano = Plano::default();
    // (pasta, gerenciador) dos lockfiles que travam manifestos; pastas com requirements fixado.
    let mut travas: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut pastas_requirements: BTreeSet<&str> = BTreeSet::new();
    let mut pastas_locks_gradle: BTreeSet<&str> = BTreeSet::new();
    // (caminho, gerenciador) de cada manifesto, na ordem da lista.
    let mut manifestos: Vec<(&str, &'static str)> = Vec::new();
    let mut libs_versions: Vec<&str> = Vec::new();
    let mut gradle_lockfile_em_algum_lugar = false;

    for caminho in arquivos {
        let caminho = caminho.as_str();
        let base = nome_base(caminho);
        if let Some(p) = pasta_de_locks_gradle(caminho) {
            pastas_locks_gradle.insert(p);
        } else if let Some(l) = lockfile_de(base) {
            match l.base {
                Some(eco) => {
                    plano.levar.push((caminho.to_string(), eco));
                    plano.ecossistemas.insert(eco);
                    if trava_manifesto(l) {
                        travas.insert((pasta(caminho), l.gerenciador));
                    }
                    if l.nome == "gradle.lockfile" {
                        gradle_lockfile_em_algum_lugar = true;
                    }
                    if l.nome == "pom.xml" {
                        plano.fora.push(ItemFora {
                            o_que: Texto::literal(caminho),
                            motivo: msg::dependencies_direct_dependencies_only(),
                        });
                    }
                }
                None => plano.fora.push(ItemFora {
                    o_que: Texto::literal(caminho),
                    motivo: msg::dependencies_ecosystem_not_supported(),
                }),
            }
        } else if e_requirements(base) {
            match ler(caminho) {
                None => plano.nao_verificados.push(nao_verificado(
                    caminho,
                    msg::dependencies_requirements_unreadable(),
                    msg::dependencies_fix_requirements_unreadable(),
                )),
                Some(b) if requirements_fixado(&String::from_utf8_lossy(&b)) => {
                    plano.levar.push((caminho.to_string(), "PyPI"));
                    plano.ecossistemas.insert("PyPI");
                    pastas_requirements.insert(pasta(caminho));
                }
                Some(_) => plano.nao_verificados.push(nao_verificado(
                    caminho,
                    msg::dependencies_requirements_unpinned(),
                    msg::dependencies_fix_requirements_unpinned(),
                )),
            }
        } else if let Some(m) = manifesto_de(base) {
            manifestos.push((caminho, m.gerenciador));
        } else if e_libs_versions(caminho) {
            libs_versions.push(caminho);
        }
    }

    for (caminho, gerenciador) in manifestos {
        let travado = com_ancestrais(pasta(caminho))
            .into_iter()
            .any(|d| travas.contains(&(d, gerenciador)))
            || (gerenciador == "python" && pastas_requirements.contains(pasta(caminho)));
        if !travado {
            plano.nao_verificados.push(nao_verificado(
                caminho,
                msg::dependencies_lockfile_missing(),
                como_resolver(gerenciador),
            ));
        }
    }
    if !gradle_lockfile_em_algum_lugar {
        for caminho in libs_versions {
            plano.nao_verificados.push(nao_verificado(
                caminho,
                msg::dependencies_lockfile_missing(),
                como_resolver("gradle"),
            ));
        }
    }
    for p in pastas_locks_gradle {
        plano.nao_verificados.push(nao_verificado(
            p,
            msg::dependencies_lockfile_format_unsupported(),
            como_resolver("gradle"),
        ));
    }

    let chave = |t: &Texto| match t {
        Texto::Literal(s) => s.clone(),
        Texto::Msg(m) => m.chave().to_string(),
    };
    plano.levar.sort();
    plano
        .nao_verificados
        .sort_by_key(|n| (chave(&n.o_que), n.motivo.chave()));
    plano.fora.sort_by_key(|f| chave(&f.o_que));
    plano
}
