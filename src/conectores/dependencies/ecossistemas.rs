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
//! - Qualquer `.txt` direto numa pasta `requirements` também é requirements; o OSV-Scanner só lê pelo
//!   próprio nome, então os demais são `not_verified` parcial.
//! - `requirements*.txt` com algum requisito sem `==` não vai ao OSV-Scanner (daria CVE falso da menor
//!   versão do intervalo): `not_verified` parcial. O que tem maiúscula em `requirements` ou em `.txt` o
//!   OSV-Scanner não lê: também não vai e é `not_verified` parcial (`dependencies.lockfile_not_read`).
//! - `gradle/dependency-locks/*.lockfile` (um lock por configuração) o OSV-Scanner não lê.

use crate::i18n::{Msg, msg};
use crate::modelo::{ItemFora, NaoVerificado, Texto};
use std::collections::BTreeSet;

const ID: &str = "dependencies";

/// O gerenciador de dependências: a chave da regra do lockfile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gerenciador {
    Npm,
    Python,
    Gradle,
    Cargo,
    Ruby,
    Composer,
    Nuget,
    Go,
    Maven,
    Conan,
    Pub,
    Hex,
}

/// Um lockfile reconhecido pelo nome do arquivo.
#[derive(Debug)]
pub struct Lockfile {
    pub nome: &'static str,
    /// O gerenciador, a chave da regra do lockfile (`npm`, `python`, `gradle`, ...).
    pub gerenciador: Gerenciador,
    /// O ecossistema da base offline do OSV. `None`: o lockfile é reconhecido, mas a base não o cobre.
    pub base: Option<&'static str>,
}

/// Um manifesto de dependências reconhecido pelo nome. `*.csproj` (e afins) casa por sufixo.
#[derive(Debug)]
pub struct Manifesto {
    pub nome: &'static str,
    pub gerenciador: Gerenciador,
}

const fn lock(
    nome: &'static str,
    gerenciador: Gerenciador,
    base: Option<&'static str>,
) -> Lockfile {
    Lockfile {
        nome,
        gerenciador,
        base,
    }
}

const fn manifesto(nome: &'static str, gerenciador: Gerenciador) -> Manifesto {
    Manifesto { nome, gerenciador }
}

/// Os lockfiles pelo nome exato. Os `*requirements*.txt` ficam fora da tabela: dependem do conteúdo.
pub const LOCKFILES: &[Lockfile] = &[
    lock("Cargo.lock", Gerenciador::Cargo, Some("crates.io")),
    lock("package-lock.json", Gerenciador::Npm, Some("npm")),
    lock("npm-shrinkwrap.json", Gerenciador::Npm, Some("npm")),
    lock("pnpm-lock.yaml", Gerenciador::Npm, Some("npm")),
    lock("yarn.lock", Gerenciador::Npm, Some("npm")),
    lock("bun.lock", Gerenciador::Npm, Some("npm")),
    lock("poetry.lock", Gerenciador::Python, Some("PyPI")),
    lock("uv.lock", Gerenciador::Python, Some("PyPI")),
    lock("Pipfile.lock", Gerenciador::Python, Some("PyPI")),
    lock("pdm.lock", Gerenciador::Python, Some("PyPI")),
    lock("pylock.toml", Gerenciador::Python, Some("PyPI")),
    lock("go.mod", Gerenciador::Go, Some("Go")),
    lock("gradle.lockfile", Gerenciador::Gradle, Some("Maven")),
    lock(
        "buildscript-gradle.lockfile",
        Gerenciador::Gradle,
        Some("Maven"),
    ),
    lock("pom.xml", Gerenciador::Maven, Some("Maven")),
    lock("Gemfile.lock", Gerenciador::Ruby, Some("RubyGems")),
    lock("gems.locked", Gerenciador::Ruby, Some("RubyGems")),
    lock("composer.lock", Gerenciador::Composer, Some("Packagist")),
    lock("packages.lock.json", Gerenciador::Nuget, Some("NuGet")),
    // Reconhecidos, mas fora dos 8 ecossistemas da base.
    lock("conan.lock", Gerenciador::Conan, None),
    lock("pubspec.lock", Gerenciador::Pub, None),
    lock("mix.lock", Gerenciador::Hex, None),
];

/// Os manifestos de dependência (um `*.csproj`, `*.fsproj` ou `*.vbproj` casa por sufixo).
pub const MANIFESTOS: &[Manifesto] = &[
    manifesto("package.json", Gerenciador::Npm),
    manifesto("pyproject.toml", Gerenciador::Python),
    manifesto("setup.py", Gerenciador::Python),
    manifesto("setup.cfg", Gerenciador::Python),
    manifesto("Pipfile", Gerenciador::Python),
    manifesto("build.gradle", Gerenciador::Gradle),
    manifesto("build.gradle.kts", Gerenciador::Gradle),
    manifesto("Cargo.toml", Gerenciador::Cargo),
    manifesto("Gemfile", Gerenciador::Ruby),
    manifesto("composer.json", Gerenciador::Composer),
    manifesto("*.csproj", Gerenciador::Nuget),
    manifesto("*.fsproj", Gerenciador::Nuget),
    manifesto("*.vbproj", Gerenciador::Nuget),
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

/// `requirements.txt`, `requirements-dev.txt`, `dev-requirements.txt`...: nome com `requirements` e `.txt`,
/// sem diferenciar maiúsculas.
fn e_nome_de_requirements(base: &str) -> bool {
    let l = base.to_ascii_lowercase();
    l.ends_with(".txt") && l.contains("requirements")
}

/// Arquivo de dependência do pip: pelo nome ([`e_nome_de_requirements`]) ou qualquer `.txt` direto numa
/// pasta `requirements` (`requirements/base.txt`). Se o OSV-Scanner o lê, ver [`osv_le_requirements`].
pub(crate) fn e_requirements(caminho: &str) -> bool {
    let base = nome_base(caminho);
    e_nome_de_requirements(base)
        || base.to_ascii_lowercase().ends_with(".txt")
            && nome_base(pasta(caminho)).eq_ignore_ascii_case("requirements")
}

/// O OSV-Scanner 2.7.1 só extrai o requirements cujo nome tem `requirements` e termina em `.txt`, os dois
/// em minúsculas (conferido: `Requirements.txt` e `requirements.TXT` são ignorados sem aviso).
fn osv_le_requirements(base: &str) -> bool {
    base.ends_with(".txt") && base.contains("requirements")
}

/// O rótulo do ecossistema de um arquivo que a regra do lockfile trata como lockfile (qualquer item de
/// `LOCKFILES`, `requirements*.txt` e os locks do Gradle por configuração), ou `None`. Para o `licenses`,
/// que não lê as licenças desses ecossistemas.
pub fn rotulo_de_lockfile(caminho: &str) -> Option<String> {
    let base = nome_base(caminho);
    if pasta_de_locks_gradle(caminho).is_some() {
        return Some("Maven".to_string());
    }
    if e_requirements(caminho) {
        return Some("PyPI".to_string());
    }
    lockfile_de(base).map(|l| {
        l.base
            .map_or_else(|| format!("{:?}", l.gerenciador), str::to_string)
    })
}

fn e_libs_versions(caminho: &str) -> bool {
    caminho == LIBS_VERSIONS || caminho.ends_with(&format!("/{LIBS_VERSIONS}"))
}

/// A pasta de locks por configuração que contém `caminho` (`gradle/dependency-locks`, `app/gradle/...`).
pub fn pasta_de_locks_gradle(caminho: &str) -> Option<&str> {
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
            || e_requirements(c)
            || e_libs_versions(c)
            || pasta_de_locks_gradle(c).is_some()
    })
}

/// O que se lê de um `requirements*.txt`, sem seguir os `-r`/`-c`.
#[derive(Debug, Default)]
struct Requisitos {
    /// Linhas de requisito (fora comentários, opções e o que vem depois de `;`).
    quantos: usize,
    /// Alguma linha sem `==` (ou com `==` com curinga, ou referência direta).
    solto: bool,
    /// Alvos dos `-r`/`-c` (`--requirement`, `--constraint`), como escritos.
    inclui: Vec<String>,
}

/// O alvo de uma linha `-r x`, `-rx`, `-c x`, `--requirement=x` ou `--constraint x`.
fn alvo_de_inclusao(l: &str) -> Option<&str> {
    let resto = ["--requirement", "--constraint", "-r", "-c"]
        .iter()
        .find_map(|p| l.strip_prefix(p))?;
    let resto = resto.strip_prefix('=').unwrap_or(resto).trim();
    (!resto.is_empty()).then_some(resto)
}

/// Lê o arquivo. Comentários, linhas vazias e opções (`-e`, `--hash`, `--index-url`...) não são
/// requisito; o que vem depois de `;` (marcador de ambiente) também não. Só linhas que não são comentário
/// continuam na seguinte com `\`: o pip não junta comentários.
fn ler_requisitos(texto: &str) -> Requisitos {
    let mut logicas: Vec<String> = Vec::new();
    let mut acumulada = String::new();
    for linha in texto.lines() {
        let comentario = acumulada.is_empty() && linha.trim_start().starts_with('#');
        match linha.strip_suffix('\\').filter(|_| !comentario) {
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
    let mut r = Requisitos::default();
    for l in &logicas {
        let l = l.trim_start_matches('\u{feff}').trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l.starts_with('-') {
            if let Some(alvo) = alvo_de_inclusao(l) {
                let alvo = alvo.split(" #").next().unwrap_or(alvo).trim();
                r.inclui.push(alvo.to_string());
            }
            continue;
        }
        let l = l.split(" #").next().unwrap_or(l);
        let l = l.split(';').next().unwrap_or(l);
        let l = l.split(" --").next().unwrap_or(l).trim();
        if l.is_empty() {
            continue;
        }
        r.quantos += 1;
        let fixado = !l.contains(" @ ")
            && !l.contains("://")
            && l.split_once("==").is_some_and(|(_, v)| !v.contains('*'));
        r.solto |= !fixado;
    }
    r
}

/// O caminho de `alvo` relativo ao arquivo que o inclui, normalizado. `None` se sair da raiz, for
/// absoluto ou for URL.
pub(crate) fn resolver_inclusao(de: &str, alvo: &str) -> Option<String> {
    if alvo.contains("://") || alvo.starts_with('/') || alvo.contains('\\') || alvo.contains(':') {
        return None;
    }
    let mut partes: Vec<&str> = pasta(de).split('/').filter(|p| !p.is_empty()).collect();
    for p in alvo.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                partes.pop()?;
            }
            _ => partes.push(p),
        }
    }
    Some(partes.join("/"))
}

/// Resultado da análise de um requirements e dos arquivos que ele inclui.
enum Fixado {
    /// Todos fixados; `true` se há ao menos uma linha de requisito (no arquivo ou nos incluídos).
    Sim(bool),
    Nao,
    Ilegivel,
}

/// Profundidade máxima de `-r`/`-c` aninhados seguida numa avaliação (Ruling F).
const MAX_PROFUNDIDADE_INCLUSAO: usize = 32;
/// Arquivos distintos que uma avaliação visita, no máximo (Ruling F).
const MAX_ARQUIVOS_INCLUSAO: usize = 1000;

/// Fixado só se o arquivo e **todo** arquivo incluído (existente na árvore e dentro da raiz) forem
/// fixados. Falha fechado: não sabemos se o OSV-Scanner segue `-r`. Ciclos não acrescentam nada.
/// Inclusão mais funda que `MAX_PROFUNDIDADE_INCLUSAO` ou além de `MAX_ARQUIVOS_INCLUSAO` arquivos
/// visitados também falha fechado: um repositório hostil não estoura a pilha nem prende a varredura.
fn avaliar_requirements(
    caminho: &str,
    existentes: &BTreeSet<&str>,
    ler: &dyn Fn(&str) -> Option<Vec<u8>>,
    visitados: &mut BTreeSet<String>,
    profundidade: usize,
) -> Fixado {
    let principal = profundidade == 0;
    if visitados.contains(caminho) {
        return Fixado::Sim(false);
    }
    if profundidade > MAX_PROFUNDIDADE_INCLUSAO || visitados.len() >= MAX_ARQUIVOS_INCLUSAO {
        return Fixado::Nao;
    }
    visitados.insert(caminho.to_string());
    let Some(bytes) = ler(caminho) else {
        return if principal {
            Fixado::Ilegivel
        } else {
            Fixado::Nao
        };
    };
    let r = ler_requisitos(&String::from_utf8_lossy(&bytes));
    if r.solto {
        return Fixado::Nao;
    }
    let mut tem = r.quantos > 0;
    for alvo in &r.inclui {
        let Some(c) = resolver_inclusao(caminho, alvo).filter(|c| existentes.contains(c.as_str()))
        else {
            return Fixado::Nao;
        };
        match avaliar_requirements(&c, existentes, ler, visitados, profundidade + 1) {
            Fixado::Sim(t) => tem |= t,
            _ => return Fixado::Nao,
        }
    }
    Fixado::Sim(tem)
}

/// A instrução do gerenciador para ter um lockfile.
fn como_resolver(gerenciador: Gerenciador) -> Msg {
    match gerenciador {
        Gerenciador::Npm => msg::dependencies_fix_lockfile_npm(),
        Gerenciador::Python => msg::dependencies_fix_lockfile_python(),
        Gerenciador::Gradle => msg::dependencies_fix_lockfile_gradle(),
        Gerenciador::Cargo => msg::dependencies_fix_lockfile_cargo(),
        Gerenciador::Ruby => msg::dependencies_fix_lockfile_ruby(),
        Gerenciador::Composer => msg::dependencies_fix_lockfile_composer(),
        Gerenciador::Nuget => msg::dependencies_fix_lockfile_nuget(),
        // Nunca chamado: só os gerenciadores com manifesto chegam aqui (ver `MANIFESTOS`).
        Gerenciador::Go
        | Gerenciador::Maven
        | Gerenciador::Conan
        | Gerenciador::Pub
        | Gerenciador::Hex => msg::dependencies_fix_lockfile_generic(),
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
/// `buildscript-gradle.lockfile` trava o classpath do build, não as dependências do projeto (a exceção
/// é o manifesto que só declara plugins, ver [`gradle_so_plugins_travado`]).
fn trava_manifesto(l: &Lockfile) -> bool {
    match l.gerenciador {
        Gerenciador::Gradle => l.nome == "gradle.lockfile",
        Gerenciador::Maven | Gerenciador::Go => false,
        _ => true,
    }
}

/// A trava que um arquivo dá, só pelo nome: `(pasta, gerenciador)`. Um lockfile que trava manifesto
/// trava a própria pasta; um lock por configuração do Gradle trava o módulo (o pai de `gradle/`): para a
/// spec o formato trava, mesmo sem o OSV-Scanner lê-lo.
fn trava_por_nome(caminho: &str) -> Option<(&str, Gerenciador)> {
    if let Some(p) = pasta_de_locks_gradle(caminho) {
        let modulo = p
            .strip_suffix(DEPENDENCY_LOCKS)
            .unwrap_or("")
            .trim_end_matches('/');
        return Some((modulo, Gerenciador::Gradle));
    }
    lockfile_de(nome_base(caminho))
        .filter(|l| trava_manifesto(l))
        .map(|l| (pasta(caminho), l.gerenciador))
}

/// O manifesto em `caminho` tem lockfile do mesmo gerenciador na pasta dele ou numa acima (workspaces),
/// ou, no Python, um requirements que trava em `pastas_requirements` na mesma pasta.
fn travado(
    caminho: &str,
    gerenciador: Gerenciador,
    travas: &BTreeSet<(&str, Gerenciador)>,
    pastas_requirements: &BTreeSet<&str>,
) -> bool {
    com_ancestrais(pasta(caminho))
        .into_iter()
        .any(|d| travas.contains(&(d, gerenciador)))
        || (gerenciador == Gerenciador::Python && pastas_requirements.contains(pasta(caminho)))
}

/// Tira os comentários `//` e `/* */` de um manifesto Gradle e troca o conteúdo das strings (`"..."` e
/// `'...'` com escapes, `"""..."""` e `'''...'''`) por espaços, para que `//`, chaves e a palavra
/// `dependencies` dentro de uma string não contem. `None` se um comentário de bloco ou uma string ficar
/// sem fechar: o manifesto não é entendido e não deve valer como travado.
fn sem_comentarios_e_strings(texto: &str) -> Option<String> {
    let c: Vec<char> = texto.chars().collect();
    let mut saida = String::with_capacity(texto.len());
    let mut i = 0;
    while i < c.len() {
        let x = c[i];
        if x == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if x == '/' && c.get(i + 1) == Some(&'*') {
            i += 2;
            while !(i >= c.len() || c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            if i >= c.len() {
                return None;
            }
            i += 2;
            saida.push(' ');
        } else if x == '"' || x == '\'' {
            let triplo = c.get(i + 1) == Some(&x) && c.get(i + 2) == Some(&x);
            saida.push(x);
            if triplo {
                i += 3;
                loop {
                    if i >= c.len() {
                        return None;
                    }
                    if c[i] == x && c.get(i + 1) == Some(&x) && c.get(i + 2) == Some(&x) {
                        i += 3;
                        break;
                    }
                    saida.push(' ');
                    i += 1;
                }
            } else {
                i += 1;
                loop {
                    match c.get(i) {
                        None | Some('\n') => return None,
                        Some('\\') => {
                            saida.push_str("  ");
                            i += 2;
                        }
                        Some(&f) if f == x => {
                            i += 1;
                            break;
                        }
                        Some(_) => {
                            saida.push(' ');
                            i += 1;
                        }
                    }
                }
            }
            saida.push(x);
        } else {
            saida.push(x);
            i += 1;
        }
    }
    Some(saida)
}

/// Tira do texto os blocos `<palavra> { ... }` (por contagem de chaves), onde `palavra` é uma palavra
/// inteira. `None` se algum bloco não fecha.
fn sem_bloco(texto: &str, palavra: &str) -> Option<String> {
    let b = texto.as_bytes();
    let e_id = |x: u8| x.is_ascii_alphanumeric() || x == b'_' || x == b'.';
    let mut saida = String::with_capacity(texto.len());
    let mut i = 0;
    let mut copiado = 0;
    while let Some(rel) = texto[i..].find(palavra) {
        let ini = i + rel;
        let fim = ini + palavra.len();
        i = fim;
        if (ini > 0 && e_id(b[ini - 1])) || b.get(fim).is_some_and(|x| e_id(*x)) {
            continue;
        }
        let resto = texto[fim..].trim_start();
        if !resto.starts_with('{') {
            continue;
        }
        let abre = texto.len() - resto.len();
        let mut nivel = 0usize;
        let mut fecha = None;
        for (k, x) in b.iter().enumerate().skip(abre) {
            match x {
                b'{' => nivel += 1,
                b'}' => {
                    nivel -= 1;
                    if nivel == 0 {
                        fecha = Some(k + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        let fecha = fecha?;
        saida.push_str(&texto[copiado..ini]);
        saida.push(' ');
        copiado = fecha;
        i = fecha;
    }
    saida.push_str(&texto[copiado..]);
    Some(saida)
}

/// As posições logo depois de cada ocorrência de `palavra` como identificador inteiro (o `.` separa:
/// `project.dependencies` conta).
fn depois_da_palavra<'a>(texto: &'a str, palavra: &'a str) -> impl Iterator<Item = &'a str> {
    let e_id = |x: u8| x.is_ascii_alphanumeric() || x == b'_';
    texto.match_indices(palavra).filter_map(move |(ini, p)| {
        let b = texto.as_bytes();
        let fim = ini + p.len();
        let inteira = (ini == 0 || !e_id(b[ini - 1])) && !b.get(fim).is_some_and(|x| e_id(*x));
        inteira.then(|| &texto[fim..])
    })
}

/// O que vem depois de um `apply` não traz outro script: `false`/`true` (bloco `plugins`), `<Plugin>`, ou
/// `plugin:`/`plugin =` sem `from` na mesma instrução. Qualquer outra forma conta como `apply from`.
fn apply_inofensivo(resto: &str) -> bool {
    let r = resto.trim_start_matches([' ', '\t']);
    if r.starts_with('<') || r.starts_with("false") || r.starts_with("true") {
        return true;
    }
    let (args, instrucao) = match r.strip_prefix('(') {
        Some(a) => (a.trim_start(), &a[..a.find(')').unwrap_or(a.len())]),
        None => {
            // Até o fim da linha (ou `;`), seguindo as linhas que terminam em vírgula.
            let mut fim = r.len();
            for (i, c) in r.match_indices(['\n', ';']) {
                if c == ";" || !r[..i].trim_end().ends_with(',') {
                    fim = i;
                    break;
                }
            }
            (r, &r[..fim])
        }
    };
    args.strip_prefix("plugin")
        .is_some_and(|x| x.trim_start().starts_with([':', '=']))
        && depois_da_palavra(instrucao, "from").next().is_none()
}

/// O manifesto Gradle (já sem comentários, strings nem `buildscript`/`subprojects`) pode declarar
/// dependências do projeto: usa o identificador `dependencies` (bloco, `dependencies.add`,
/// `project.dependencies`...) ou aplica outro script (`apply from`). Na dúvida, declara.
fn declara_dependencias(texto: &str) -> bool {
    depois_da_palavra(texto, "dependencies").next().is_some()
        || depois_da_palavra(texto, "apply").any(|r| !apply_inofensivo(r))
}

/// Um `build.gradle(.kts)` que só declara plugins vale como travado quando o `buildscript-gradle.lockfile`
/// está na mesma pasta: os plugins são o classpath do build, que esse lockfile trava. Arquivo ilegível:
/// regra antiga (não travado).
fn gradle_so_plugins_travado(
    caminho: &str,
    existentes: &BTreeSet<&str>,
    ler: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> bool {
    if !matches!(nome_base(caminho), "build.gradle" | "build.gradle.kts") {
        return false;
    }
    let p = pasta(caminho);
    let irmao = if p.is_empty() {
        "buildscript-gradle.lockfile".to_string()
    } else {
        format!("{p}/buildscript-gradle.lockfile")
    };
    if !existentes.contains(irmao.as_str()) {
        return false;
    }
    let Some(bytes) = ler(caminho) else {
        return false;
    };
    let Some(texto) = sem_comentarios_e_strings(&String::from_utf8_lossy(&bytes))
        .and_then(|t| sem_bloco(&t, "buildscript"))
        .and_then(|t| sem_bloco(&t, "subprojects"))
    else {
        // Comentário, string ou bloco sem fechar: não dá para afirmar que só há plugins.
        return false;
    };
    !declara_dependencias(&texto)
}

/// O rótulo do ecossistema de um gerenciador, o mesmo de [`rotulo_de_lockfile`] para os lockfiles dele.
fn rotulo_do_gerenciador(g: Gerenciador) -> String {
    LOCKFILES
        .iter()
        .find(|l| l.gerenciador == g)
        .and_then(|l| l.base)
        .map_or_else(|| format!("{g:?}"), str::to_string)
}

/// Para o `licenses`: os manifestos (de [`MANIFESTOS`] e o catálogo de versões do Gradle) sem lockfile do
/// mesmo gerenciador na pasta deles ou acima, com o rótulo do ecossistema, na ordem da lista. Só pelos
/// nomes: qualquer `requirements*.txt` na mesma pasta trava um manifesto Python (o `licenses` não lê as
/// licenças de nenhum dos dois), e o catálogo do Gradle vale com um lock do Gradle em qualquer pasta. `ler`
/// só é chamado para um `build.gradle(.kts)` com `buildscript-gradle.lockfile` na pasta, para ver se ele só
/// declara plugins.
pub fn manifestos_sem_lockfile(
    arquivos: &[String],
    ler: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Vec<(String, String)> {
    let existentes: BTreeSet<&str> = arquivos.iter().map(String::as_str).collect();
    let travas: BTreeSet<(&str, Gerenciador)> =
        arquivos.iter().filter_map(|c| trava_por_nome(c)).collect();
    let pastas_requirements: BTreeSet<&str> = arquivos
        .iter()
        .filter(|c| e_nome_de_requirements(nome_base(c)))
        .map(|c| pasta(c))
        .collect();
    let gradle_travado = travas.iter().any(|(_, g)| *g == Gerenciador::Gradle);
    let mut v = Vec::new();
    for c in arquivos {
        if let Some(m) = manifesto_de(nome_base(c)) {
            if !travado(c, m.gerenciador, &travas, &pastas_requirements)
                && !gradle_so_plugins_travado(c, &existentes, ler)
            {
                v.push((c.clone(), rotulo_do_gerenciador(m.gerenciador)));
            }
        } else if e_libs_versions(c) && !gradle_travado {
            v.push((c.clone(), rotulo_do_gerenciador(Gerenciador::Gradle)));
        }
    }
    v
}

/// Planeja a varredura a partir dos arquivos da árvore de trabalho (relativos à raiz, com `/`). `ler`
/// devolve o conteúdo de um arquivo, e só é chamado para `requirements*.txt`.
pub fn planejar(arquivos: &[String], ler: &dyn Fn(&str) -> Option<Vec<u8>>) -> Plano {
    let mut plano = Plano::default();
    let existentes: BTreeSet<&str> = arquivos.iter().map(String::as_str).collect();
    // (pasta, gerenciador) dos lockfiles que travam manifestos; pastas com requirements fixado.
    let mut travas: BTreeSet<(&str, Gerenciador)> = BTreeSet::new();
    let mut pastas_requirements: BTreeSet<&str> = BTreeSet::new();
    let mut incluidos_fora: BTreeSet<String> = BTreeSet::new();
    let mut pastas_locks_gradle: BTreeSet<&str> = BTreeSet::new();
    // (caminho, gerenciador) de cada manifesto, na ordem da lista.
    let mut manifestos: Vec<(&str, Gerenciador)> = Vec::new();
    let mut libs_versions: Vec<&str> = Vec::new();
    let mut gradle_lockfile_em_algum_lugar = false;

    for caminho in arquivos {
        let caminho = caminho.as_str();
        let base = nome_base(caminho);
        if let Some(t) = trava_por_nome(caminho) {
            travas.insert(t);
        }
        if let Some(p) = pasta_de_locks_gradle(caminho) {
            pastas_locks_gradle.insert(p);
            gradle_lockfile_em_algum_lugar = true;
        } else if let Some(l) = lockfile_de(base) {
            match l.base {
                Some(eco) => {
                    plano.levar.push((caminho.to_string(), eco));
                    plano.ecossistemas.insert(eco);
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
        } else if e_requirements(caminho) && !osv_le_requirements(base) {
            plano.nao_verificados.push(nao_verificado(
                caminho,
                msg::dependencies_lockfile_not_read(),
                msg::dependencies_fix_lockfile_not_read(),
            ));
        } else if e_requirements(caminho) {
            let mut visitados = BTreeSet::new();
            match avaliar_requirements(caminho, &existentes, ler, &mut visitados, 0) {
                Fixado::Ilegivel => plano.nao_verificados.push(nao_verificado(
                    caminho,
                    msg::dependencies_requirements_unreadable(),
                    msg::dependencies_fix_requirements_unreadable(),
                )),
                Fixado::Sim(tem_requisito) => {
                    plano.levar.push((caminho.to_string(), "PyPI"));
                    plano.ecossistemas.insert("PyPI");
                    // Sem nenhum requisito provado fixado, o arquivo não trava o manifesto ao lado.
                    if tem_requisito {
                        pastas_requirements.insert(pasta(caminho));
                    }
                    // O OSV-Scanner recebe só os arquivos que lê pelo nome: um incluído com outro nome
                    // (`-r deps.txt`) não vai, e os requisitos dele não são checados.
                    incluidos_fora.extend(visitados.into_iter().filter(|c| {
                        !e_requirements(c)
                            && ler(c).is_none_or(|b| {
                                ler_requisitos(&String::from_utf8_lossy(&b)).quantos > 0
                            })
                    }));
                }
                Fixado::Nao => plano.nao_verificados.push(nao_verificado(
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

    for caminho in &incluidos_fora {
        plano.nao_verificados.push(nao_verificado(
            caminho,
            msg::dependencies_lockfile_not_read(),
            msg::dependencies_fix_lockfile_not_read(),
        ));
    }
    for (caminho, gerenciador) in manifestos {
        if !travado(caminho, gerenciador, &travas, &pastas_requirements)
            && !gradle_so_plugins_travado(caminho, &existentes, ler)
        {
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
                como_resolver(Gerenciador::Gradle),
            ));
        }
    }
    for p in pastas_locks_gradle {
        plano.nao_verificados.push(nao_verificado(
            p,
            msg::dependencies_lockfile_format_unsupported(),
            como_resolver(Gerenciador::Gradle),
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
