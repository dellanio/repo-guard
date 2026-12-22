//! Os repositórios declarados nos scripts do Gradle e o `gradle-wrapper.properties`, lidos sem executar
//! nada.
//!
//! Só vale o que está dentro de um `repositories { }` que não é de publicação. Repositório local fica de
//! fora; o que não é literal volta sem host, para sair como não verificado.

use super::gradle_mascara::mascarar;
use super::pacote::{PASSO_DO_PRAZO, Prazo, arquivo_de_rede, esquema, host_de, inseguro};
use crate::conectores::android_build::gradle::Arquivo;
use crate::i18n::{Msg, msg};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

/// Um repositório remoto. `host: None`: não é literal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repositorio {
    pub host: Option<String>,
    pub inseguro: bool,
    pub linha: u32,
    /// É o endereço de um script (`apply from`), não de um repositório.
    pub script: bool,
    /// Há um endereço escrito, num lugar que este leitor não lê.
    pub fora_de_alcance: bool,
}

/// Blocos de metadados, em que um `url` é a página de alguma coisa.
const METADADOS: &[&str] = &[
    "pom",
    "scm",
    "license",
    "licenses",
    "developer",
    "developers",
    "organization",
    "issueManagement",
    "ciManagement",
    "contributor",
    "contributors",
    "distributionManagement",
    "mailingList",
    "mailingLists",
];

/// `publishing { }` e o `uploadArchives { }` antigo.
fn bloco_de_envio(n: &str) -> bool {
    matches!(n, "publishing" | "uploadArchives" | "nexusPublishing")
}

/// Blocos aninhados, no máximo: perguntar em que bloco um ponto está custa a profundidade.
const MAX_PROFUNDIDADE: usize = 200;
/// Declarações de URL num arquivo, no máximo.
const MAX_CANDIDATOS: usize = 300;
/// Até onde uma expressão é lida.
const MAX_EXPRESSAO: usize = 4096;

/// Os repositórios do script. Vazio também quando ele é complexo demais; ver [`analisar`].
pub fn repositorios(texto: &str) -> Vec<Repositorio> {
    analisar(texto, false, &|| false).map_or_else(Vec::new, |l| l.repositorios)
}

/// Sem `://`: um `:` só vale em `file:` e na letra de um disco, e uma interpolação sem pasta antes dela
/// pode ser o endereço inteiro (as que começam o texto são conferidas à parte).
fn caminho_no_disco(p: &str) -> bool {
    let disco = p.len() > 1 && p.as_bytes()[1] == b':' && p.as_bytes()[0].is_ascii_alphabetic();
    let resto = if disco { &p[2..] } else { p };
    let interpolado_solto = p
        .find('$')
        .is_some_and(|i| i > 0 && !p[..i].contains(['/', '\\']));
    p.starts_with("file:")
        || !resto.starts_with('$') && !resto.contains(':') && !interpolado_solto
        || p.starts_with('$')
}

/// Membros de arquivo que não trocam o lugar para onde ele aponta.
const MEMBROS_SEGUROS: &[&str] = &[
    "toURI",
    "toURL",
    "toUri",
    "get",
    "asFile",
    "absolutePath",
    "getAbsolutePath",
    "canonicalPath",
    "path",
    "toString",
    "dir",
    "file",
    "buildDirectory",
    "projectDirectory",
    "rootDirectory",
    "layout",
    "rootDir",
    "projectDir",
    "buildDir",
    "settingsDir",
    "parentFile",
    "parent",
];

/// O que sobra depois do `)` ou `]` que fecha o que abre no começo de `s`, saltando cadeias.
fn depois_do_grupo(s: &str) -> Option<&str> {
    let mut prof = 0usize;
    let mut aspa = None;
    let mut escapado = false;
    for (i, c) in s.char_indices() {
        if let Some(a) = aspa {
            if c == a && !escapado {
                aspa = None;
            }
            escapado = c == '\\' && !escapado;
            continue;
        }
        match c {
            '"' | '\'' => aspa = Some(c),
            '(' | '[' => prof += 1,
            ')' | ']' => {
                prof = prof.checked_sub(1)?;
                if prof == 0 {
                    return Some(&s[i + 1..]);
                }
            }
            _ => {}
        }
    }
    None
}

fn identificador(s: &str) -> (&str, &str) {
    let fim = s.bytes().position(|c| !eh_ident(c)).unwrap_or(s.len());
    s.split_at(fim)
}

/// `.membro`, `.membro(…)`, …: só os que não mudam o endereço.
fn so_membros_seguros(mut s: &str) -> bool {
    loop {
        s = s.trim_start();
        if s.is_empty() {
            return true;
        }
        let Some(r) = s.strip_prefix("?.").or_else(|| s.strip_prefix('.')) else {
            return false;
        };
        let (nome, r) = identificador(r.trim_start());
        if !MEMBROS_SEGUROS.contains(&nome) {
            return false;
        }
        s = if r.starts_with('(') {
            match depois_do_grupo(r) {
                Some(d) => d,
                None => return false,
            }
        } else {
            r
        };
    }
}

/// `true` para `file(…)`, `new File(…)`, `rootDir`, `layout.…` e afins, com até `niveis` `uri(…)` em volta.
fn monta_arquivo(expr: &str, niveis: u8) -> bool {
    let mut s = expr.trim();
    for p in ["new ", "rootProject.", "project.", "java.io."] {
        s = s.strip_prefix(p).unwrap_or(s);
    }
    let (nome, resto) = identificador(s);
    if matches!(nome, "uri" | "URI") && resto.starts_with('(') {
        let Some(depois) = depois_do_grupo(resto) else {
            return false;
        };
        let dentro = &resto[1..resto.len() - depois.len() - 1];
        return niveis > 0 && so_membros_seguros(depois) && monta_arquivo(dentro, niveis - 1);
    }
    let raiz = matches!(
        nome,
        "file"
            | "File"
            | "files"
            | "layout"
            | "rootDir"
            | "projectDir"
            | "buildDir"
            | "settingsDir"
    );
    if !raiz {
        return false;
    }
    if resto.starts_with('(') {
        depois_do_grupo(resto).is_some_and(so_membros_seguros)
    } else {
        so_membros_seguros(resto)
    }
}

/// A expressão que segue um `$`: o miolo de `${…}` ou a cadeia de nomes.
fn interpolado(depois: &str) -> &str {
    match depois.strip_prefix('{') {
        Some(d) => d.split('}').next().unwrap_or(d),
        None => {
            let fim = depois.bytes().position(|c| !eh_ident(c) && c != b'.');
            &depois[..fim.unwrap_or(depois.len())]
        }
    }
}

/// A expressão fala de uma pasta do próprio projeto.
fn e_pasta_do_projeto(expr: &str) -> bool {
    let palavra = |p: &str| {
        expr.match_indices(p).any(|(i, _)| {
            let antes = i.checked_sub(1).map(|k| expr.as_bytes()[k]);
            let depois = expr.as_bytes().get(i + p.len()).copied();
            !antes.is_some_and(eh_ident) && !depois.is_some_and(eh_ident)
        })
    };
    ["rootDir", "projectDir", "buildDir", "settingsDir"]
        .iter()
        .any(|p| palavra(p))
        || expr.contains("layout.")
}

/// `true` se há um `\u000a`, `\u000d`, `\u0022` ou `\u0027`.
fn escape_estrutural(texto: &str) -> bool {
    texto.match_indices("\\u").any(|(i, _)| {
        let r = texto[i + 1..].trim_start_matches('u');
        r.get(..4).is_some_and(|h| {
            ["000a", "000d", "0022", "0027"]
                .iter()
                .any(|x| h.eq_ignore_ascii_case(x))
        })
    })
}

fn eh_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// O que a expressão de uma URL aponta.
enum Destino {
    Local,
    Remoto {
        host: Option<String>,
        inseguro: bool,
    },
}

struct Leitor<'a> {
    a: &'a Arquivo,
    b: &'a [u8],
    /// As expressões que um leitor de endereço consumiu.
    consumidas: RefCell<Vec<(usize, usize)>>,
    /// As variáveis já procuradas no arquivo.
    variaveis: RefCell<HashMap<&'a str, bool>>,
}

impl<'a> Leitor<'a> {
    fn fim_da_linha(&self, ini: usize) -> usize {
        let teto = (ini + MAX_EXPRESSAO).min(self.b.len());
        (ini..teto).find(|&i| self.b[i] == b'\n').unwrap_or(teto)
    }

    fn pular(&self, mut i: usize, linhas: bool) -> usize {
        while i < self.b.len()
            && (self.b[i] == b' '
                || self.b[i] == b'\t'
                || linhas && self.b[i].is_ascii_whitespace())
        {
            i += 1;
        }
        i
    }

    /// Onde termina a expressão que começa em `ini`, e o `)` que a fecha, se foi ele.
    fn fim_da_expressao(&self, ini: usize) -> (usize, Option<usize>) {
        let teto = (ini + MAX_EXPRESSAO).min(self.b.len());
        let mut prof = 0usize;
        for i in ini..teto {
            if !self.a.em_codigo(i) {
                continue;
            }
            match self.b[i] {
                b'(' | b'[' => prof += 1,
                b')' | b']' if prof > 0 => prof -= 1,
                b')' => return (i, Some(i)),
                b']' | b'{' | b'}' => return (i, None),
                b'\n' | b';' | b',' if prof == 0 => return (i, None),
                _ => {}
            }
        }
        (teto, None)
    }

    fn texto(&self, ini: usize, mut fim: usize) -> &'a str {
        let t = self.a.limpo();
        while !t.is_char_boundary(fim) {
            fim -= 1;
        }
        t.get(ini..fim).unwrap_or("")
    }

    /// O destino da expressão em `[ini, fim)`: só uma cadeia literal inteira, numa linha, com ou sem
    /// `uri(…)`, ou uma das formas que montam um arquivo do disco.
    fn destino(&self, ini: usize, fim: usize) -> Destino {
        self.consumidas.borrow_mut().push((ini, fim));
        let remoto = Destino::Remoto {
            host: None,
            inseguro: false,
        };
        let expr = self.texto(ini, fim).trim();
        let mut resto = expr;
        let mut abertos = 0usize;
        for _ in 0..4 {
            let sem = ["new ", "project.", "rootProject.", "java.net."]
                .iter()
                .find_map(|p| {
                    resto.strip_prefix(p).filter(|r| {
                        r.starts_with("uri(") || r.starts_with("URI") || r.starts_with("java.net.")
                    })
                })
                .unwrap_or(resto);
            let dentro = ["uri(", "URI(", "URI.create("]
                .iter()
                .find_map(|p| sem.strip_prefix(p));
            match dentro {
                Some(d) => {
                    resto = d.trim_start();
                    abertos += 1;
                }
                None => break,
            }
        }
        let aspa = resto.chars().next().filter(|c| matches!(c, '"' | '\''));
        let Some(aspa) = aspa else {
            return self.destino_sem_literal(expr);
        };
        if resto.starts_with("\"\"\"") || resto.starts_with("'''") {
            return remoto;
        }
        let corpo = &resto[1..];
        let Some(n) = corpo.find(aspa) else {
            return remoto;
        };
        let literal = &corpo[..n];
        if literal.contains(['\\', '\n']) {
            return remoto;
        }
        // Depois da cadeia, só os `)` dos `uri(` abertos.
        let mut depois = corpo[n + 1..].trim();
        for _ in 0..abertos {
            let Some(d) = depois.strip_prefix(')') else {
                return remoto;
            };
            depois = d.trim_start();
        }
        let local = match literal.split_once("://") {
            Some(_) => esquema(literal).is_some_and(|e| e.ends_with("file")),
            None => caminho_no_disco(literal),
        };
        if local {
            // Um caminho no disco, que só um membro seguro pode converter.
            let pasta = literal.strip_prefix('$').map(interpolado);
            let de_fora = pasta.is_some_and(|v| !e_pasta_do_projeto(v));
            return if !de_fora && (depois.is_empty() || so_membros_seguros(depois)) {
                Destino::Local
            } else {
                remoto
            };
        }
        if !depois.is_empty() {
            return remoto;
        }
        // Uma interpolação no caminho pode ter espaços: para o host, vale o que vem antes dela.
        let fim = literal
            .find("://")
            .and_then(|i| literal[i + 3..].find('/').map(|j| i + 3 + j))
            .and_then(|k| literal[k..].find('$').map(|l| k + l))
            .unwrap_or(literal.len());
        Destino::Remoto {
            host: host_de(&literal[..fim]),
            inseguro: inseguro(literal),
        }
    }

    /// Uma expressão que não começa por uma cadeia: local se monta um arquivo do disco e nada depois
    /// disso muda o endereço.
    fn destino_sem_literal(&self, expr: &str) -> Destino {
        let remoto = Destino::Remoto {
            host: None,
            inseguro: false,
        };
        // Um endereço remoto no meio (um ternário) tira a certeza de que é local.
        if expr
            .match_indices("://")
            .any(|(i, _)| !expr[..i].ends_with("file"))
        {
            return remoto;
        }
        if monta_arquivo(expr, 4) {
            Destino::Local
        } else {
            remoto
        }
    }

    /// `true` se o que vem depois da expressão a continua: um método, um ternário, um operador.
    fn continua(&self, fim: usize) -> bool {
        let mut i = self.pular(fim, true);
        // `maven("x")` e `url("x")`: o que importa é o que vem depois do `)`.
        if self.b.get(i) == Some(&b')') {
            i = self.pular(i + 1, true);
        }
        matches!(
            self.b.get(i),
            Some(b'.' | b'?' | b':' | b'+' | b'-' | b'*' | b'&' | b'|' | b',')
        ) || self.b.get(fim) == Some(&b')')
            && self
                .b
                .get(self.pular(fim + 1, false))
                .is_some_and(|&c| !matches!(c, b'\n' | b'\r' | b';' | b'}' | b'{' | b')'))
    }

    /// O `{` que vem logo depois do `)` em `fecha`.
    fn bloco_depois(&self, fecha: usize) -> Option<usize> {
        let i = self.pular(fecha + 1, true);
        (self.b.get(i) == Some(&b'{')).then_some(i)
    }

    /// Os blocos e o prefixo pontuado (`publishing.repositories.maven(…)`) em volta de `pos`, de fora
    /// para dentro.
    fn nomes_em_volta(&self, pos: usize) -> Vec<&'a str> {
        let mut ini = pos;
        while ini > 0
            && pos - ini < MAX_EXPRESSAO
            && (eh_ident(self.b[ini - 1]) || self.b[ini - 1] == b'.')
        {
            ini -= 1;
        }
        let prefixo = self.texto(ini, pos);
        let mut nomes = self.a.ancestrais(pos);
        nomes.extend(prefixo.split('.'));
        nomes
    }

    /// Só conta como publicação o bloco que está fora de `repositories`: dentro dele, uma chamada com esse
    /// nome não tira o repositório da resolução.
    fn de_publicacao(&self, pos: usize) -> bool {
        self.nomes_em_volta(pos)
            .iter()
            .take_while(|n| **n != "repositories")
            .any(|n| n.contains("ublish") || n.contains("ublication") || bloco_de_envio(n))
    }

    /// Dentro de um `patternLayout { }` ou `layout(…) { }`, em que `ivy` e `artifact` são padrões.
    fn em_padroes(&self, pos: usize) -> bool {
        self.a
            .ancestrais(pos)
            .iter()
            .any(|n| matches!(*n, "patternLayout" | "layout"))
    }

    /// `true` se nada além de espaço separa `ini` do começo de uma declaração.
    fn comeca_declaracao(&self, ini: usize) -> bool {
        let antes = self.b[..ini]
            .iter()
            .rev()
            .find(|c| !matches!(c, b' ' | b'\t' | b'\r'));
        matches!(antes, None | Some(b'\n' | b'{' | b';' | b'}'))
    }

    /// Um `url` fora de `repositories` que ainda pode ser o de um repositório: de uma variável
    /// (`r.url`, `it.url`) ou num bloco escolhido pelo tipo do repositório. Metadados ficam de fora.
    fn url_de_fora(&self, ini: usize) -> bool {
        let metadado = self.nomes_em_volta(ini).iter().any(|n| {
            METADADOS.contains(n)
                || n.contains("Pom")
                || n.contains("ublish")
                || n.contains("ublication")
                || bloco_de_envio(n)
        });
        if metadado {
            return false;
        }
        let receptor = self.b[..ini]
            .iter()
            .rev()
            .find(|c| !c.is_ascii_whitespace())
            == Some(&b'.');
        let por_tipo = self.a.abertura_interna(ini).is_some_and(|abre| {
            let linha = self.texto(0, abre).rsplit('\n').next().unwrap_or("");
            linha.contains("Repository") || linha.contains("repositories")
        });
        receptor || por_tipo
    }

    /// `repositories.maven.url`, `repositories["x"].url`: a declaração começa em `repositories`.
    fn sobre_repositories(&self, ini: usize) -> bool {
        let mut i = ini;
        while i > 0
            && ini - i < MAX_EXPRESSAO
            && !matches!(self.b[i - 1], b'\n' | b';' | b'{' | b'}')
        {
            i -= 1;
        }
        let mut linha = self
            .texto(i, ini)
            .trim_start_matches([' ', '\t', '\r', '(']);
        for p in ["project.", "rootProject."] {
            linha = linha.strip_prefix(p).unwrap_or(linha);
        }
        linha
            .strip_prefix("repositories")
            .is_some_and(|r| r.starts_with(['.', '[', '?']))
            && !self.de_publicacao(ini)
    }

    /// Dentro de um `maven { }` ou `ivy { }` fora de `repositories` e de publicação.
    fn de_repositorio_solto(&self, pos: usize) -> bool {
        matches!(self.a.ancestrais(pos).last(), Some(&("maven" | "ivy")))
            && !self.de_publicacao(pos)
    }

    /// `true` se `pos` está num `repositories` que não é de publicação.
    fn de_repositorio(&self, pos: usize) -> bool {
        let nomes = self.nomes_em_volta(pos);
        let fora = nomes.iter().take_while(|n| **n != "repositories");
        let mut publicacao = false;
        let n = fora.inspect(|n| publicacao |= bloco_de_envio(n)).count();
        n < nomes.len() && !publicacao
    }

    /// Uma cadeia no lugar do nome de um método, num `repositories`: `"maven" { }`, `'x'(…)`.
    fn metodo_entre_aspas(&self, ini: usize) -> bool {
        let aspa = self.b[ini];
        let antes = self.b[..ini]
            .iter()
            .rev()
            .find(|c| !matches!(c, b' ' | b'\t' | b'\r'));
        if !matches!(antes, None | Some(b'{' | b'}' | b';' | b'\n' | b'.')) {
            return false;
        }
        let teto = (ini + MAX_EXPRESSAO).min(self.b.len());
        let Some(fim) = (ini + 1..teto).find(|&i| self.b[i] == aspa && !self.a.em_codigo(i)) else {
            // A aspa que fecha é marcada como código pelo leitor de blocos.
            return (ini + 1..teto)
                .find(|&i| self.b[i] == aspa)
                .is_some_and(|f| self.abre_chamada(f));
        };
        self.abre_chamada(fim)
    }

    fn abre_chamada(&self, fim: usize) -> bool {
        matches!(self.b.get(self.pular(fim + 1, false)), Some(b'{' | b'('))
    }
}

impl<'a> Leitor<'a> {
    /// `true` para uma variável que o arquivo liga uma vez só, a um arquivo (`val x = file(…)`).
    fn variavel_de_arquivo(&self, nome: &'a str) -> bool {
        if let Some(&sabido) = self.variaveis.borrow().get(nome) {
            return sabido;
        }
        let de_arquivo = self.ligada_a_arquivo(nome);
        self.variaveis.borrow_mut().insert(nome, de_arquivo);
        de_arquivo
    }

    fn ligada_a_arquivo(&self, nome: &str) -> bool {
        if nome.is_empty() || !nome.bytes().all(eh_ident) {
            return false;
        }
        let mut ligacoes = 0;
        let texto = self.a.limpo();
        for (p, _) in texto.match_indices(nome) {
            let fim = p + nome.len();
            let inteiro = (p == 0 || !eh_ident(self.b[p - 1]))
                && !self.b.get(fim).is_some_and(|&c| eh_ident(c));
            if !inteiro || !self.a.em_codigo(p) {
                continue;
            }
            let depois = texto[fim..].trim_start();
            // Um parâmetro (`x: String`, `x ->`) ou outra atribuição pode trazer outra coisa.
            if depois.starts_with(':') || depois.starts_with("->") {
                return false;
            }
            if let Some(valor) = depois.strip_prefix('=').filter(|v| !v.starts_with('=')) {
                let valor = valor.trim_start();
                let de_arquivo = [
                    "file(",
                    "rootProject.file(",
                    "project.file(",
                    "File(",
                    "new File(",
                ]
                .iter()
                .any(|m| valor.starts_with(m));
                // `apply(from = x)` é o próprio uso, não uma ligação.
                if nome == "from" || !de_arquivo {
                    return false;
                }
                ligacoes += 1;
            }
        }
        ligacoes == 1
    }
}

/// Trechos do arquivo, pelo começo, para perguntar se um ponto está em algum.
#[derive(Default)]
struct Trechos(Vec<(usize, usize)>);

impl Trechos {
    /// Os começos chegam em ordem; guarda o fim mais distante até cada um.
    fn juntar(&mut self, ini: usize, fim: usize) {
        let fim = self.0.last().map_or(fim, |&(_, f)| f.max(fim));
        self.0.push((ini, fim));
    }

    fn contem(&self, pos: usize) -> bool {
        let n = self.0.partition_point(|&(ini, _)| ini <= pos);
        n > 0 && self.0[n - 1].1 > pos
    }
}

/// Onde fecha cada `(`, `[` e `{`.
fn pares_de_chaves(a: &Arquivo) -> HashMap<usize, usize> {
    let mut abertos = Vec::new();
    let mut pares = HashMap::new();
    for (i, c) in a.limpo().bytes().enumerate() {
        if !a.em_codigo(i) {
            continue;
        }
        match c {
            b'(' | b'[' | b'{' => abertos.push(i),
            b')' | b']' | b'}' => {
                if let Some(abre) = abertos.pop() {
                    pares.insert(abre, i);
                }
            }
            _ => {}
        }
    }
    pares
}

/// O que um `apply` abrange.
#[derive(Default)]
struct Aplicados {
    /// Chamadas e blocos do `apply` do Gradle: todo endereço escrito ali tem de ser lido.
    do_gradle: Trechos,
    /// Blocos `x.apply { }` e os de publicação, que são do Kotlin: só um `from` com endereço conta.
    de_escopo: Trechos,
}

impl Aplicados {
    fn contem(&self, pos: usize) -> bool {
        self.do_gradle.contem(pos)
    }
}

impl Leitor<'_> {
    /// Sem espaços nem fins de linha.
    fn adiante(&self, mut i: usize) -> usize {
        while self.b.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        i
    }

    /// `x.apply { }` é a função de escopo do Kotlin; `project.apply { }` é a do Gradle.
    fn apply_de_outro(&self, ini: usize) -> bool {
        let Some(ponto) = self.b[..ini].iter().rposition(|c| !c.is_ascii_whitespace()) else {
            return false;
        };
        if self.b[ponto] != b'.' {
            return false;
        }
        let nome = self.b[..ponto]
            .iter()
            .rposition(|&c| !eh_ident(c))
            .map_or(0, |i| i + 1);
        !matches!(
            &self.b[nome..ponto],
            b"project" | b"rootProject" | b"this" | b"it"
        )
    }

    /// `fun apply(…)` declara um método; não aplica nada.
    fn declara_apply(&self, ini: usize) -> bool {
        let fim = self.b[..ini]
            .iter()
            .rposition(|c| !c.is_ascii_whitespace())
            .map_or(0, |i| i + 1);
        [&b"fun"[..], b"void", b"def"].iter().any(|p| {
            self.b[..fim].ends_with(p) && (fim == p.len() || !eh_ident(self.b[fim - p.len() - 1]))
        })
    }

    /// Onde acaba um `apply a: x, b: y` sem parênteses: no fim de uma linha que não continua.
    fn fim_do_comando(&self, ini: usize, pares: &HashMap<usize, usize>) -> usize {
        let mut i = ini;
        let mut ultimo = b' ';
        while let Some(&c) = self.b.get(i) {
            if self.a.em_codigo(i) {
                match c {
                    b'(' | b'[' | b'{' => {
                        let Some(&fecha) = pares.get(&i) else {
                            return self.b.len();
                        };
                        i = fecha;
                        ultimo = self.b[i];
                        i += 1;
                        continue;
                    }
                    b')' | b']' | b'}' | b';' => return i,
                    b'\n' => {
                        let n = self.adiante(i);
                        if !matches!(ultimo, b',' | b':' | b'=') && self.b.get(n) != Some(&b',') {
                            return i;
                        }
                        i = n;
                        continue;
                    }
                    _ => {}
                }
            }
            if !c.is_ascii_whitespace() {
                ultimo = c;
            }
            i += 1;
        }
        i
    }

    /// Junta o que o `apply` que vai de `ini` a `i` abrange.
    fn abranger(
        &self,
        ini: usize,
        i: usize,
        pares: &HashMap<usize, usize>,
        aplicados: &mut Aplicados,
        comando: &mut usize,
    ) {
        if self.declara_apply(ini) {
            return;
        }
        let mut k = self.adiante(i);
        // `apply<JavaPlugin>()`.
        if self.b.get(k) == Some(&b'<') {
            let fim = self.fim_da_linha(k);
            k = (k..fim).find(|&p| self.b[p] == b'(').unwrap_or(fim);
        }
        let ate_fechar = |k: usize| pares.get(&k).copied().unwrap_or(self.b.len());
        match self.b.get(k) {
            Some(b'{') => {
                if self.apply_de_outro(ini) || self.de_publicacao(ini) {
                    aplicados.de_escopo.juntar(k, ate_fechar(k));
                } else {
                    aplicados.do_gradle.juntar(k, ate_fechar(k));
                }
            }
            Some(b'(') => aplicados.do_gradle.juntar(k, ate_fechar(k)),
            Some(_) => {
                // Um `apply` dentro de um comando anterior acaba onde ele acaba.
                if k >= *comando {
                    *comando = self.fim_do_comando(k, pares);
                }
                aplicados.do_gradle.juntar(k, *comando);
            }
            None => {}
        }
    }

    /// Onde começa o valor de cada `from` de um `apply`, e se ele está só num bloco de escopo:
    /// `from: x`, `from = x`, `'from': x`, `"from" to x`, `from(x)` e `from 'x'`.
    fn valores_de_from(&self, aplicados: &Aplicados) -> Vec<(usize, bool)> {
        let mut valores = Vec::new();
        for (p, _) in self.a.limpo().match_indices("from") {
            let gradle = aplicados.do_gradle.contem(p);
            if !gradle && !aplicados.de_escopo.contem(p) {
                continue;
            }
            let mut fim = p + 4;
            let antes = p.checked_sub(1).map(|k| self.b[k]);
            if self.b.get(fim).is_some_and(|&c| eh_ident(c)) || antes.is_some_and(eh_ident) {
                continue;
            }
            if !self.a.em_codigo(p) {
                // Só a cadeia que é o nome `from`, inteira.
                if !matches!(antes, Some(q @ (b'\'' | b'"')) if self.b.get(fim) == Some(&q)) {
                    continue;
                }
                fim += 1;
            }
            let s = self.adiante(fim);
            let comeco = match self.b.get(s) {
                Some(b':') => s + 1,
                Some(b'=') if self.b.get(s + 1) != Some(&b'=') => s + 1,
                Some(b'(') => s + 1,
                Some(b't')
                    if self.b[s..].starts_with(b"to")
                        && !self.b.get(s + 2).is_some_and(|&c| eh_ident(c)) =>
                {
                    s + 2
                }
                Some(&c) if s > fim && (eh_ident(c) || c == b'"' || c == b'\'') => s,
                _ => continue,
            };
            valores.push((self.adiante(comeco), !gradle));
        }
        valores
    }
}

/// `artifactPattern("…")` e afins. Um padrão relativo vale sobre o `url`, lido à parte.
fn ler_padrao(
    l: &Leitor,
    ini: usize,
    depois: usize,
    achados: &mut Vec<(Repositorio, Option<usize>)>,
) {
    let mut comeco = l.pular(depois, false);
    if matches!(l.b.get(comeco), Some(b'(' | b'=')) {
        comeco = l.pular(comeco + 1, true);
    }
    let (fim, _) = l.fim_da_expressao(comeco);
    let expr = l.texto(comeco, fim).trim();
    let relativo = expr.starts_with(['"', '\'']) && !expr.contains("://");
    if expr.is_empty() || relativo && expr.get(1..).is_some_and(|r| !r.starts_with('$')) {
        return;
    }
    if let Destino::Remoto { host, inseguro } = l.destino(comeco, fim) {
        let repositorio = Repositorio {
            host,
            inseguro,
            linha: l.a.linha(ini),
            script: false,
            fora_de_alcance: false,
        };
        achados.push((repositorio, l.a.abertura_interna(ini)));
    }
}

/// Um endereço escrito onde não se lê.
fn nao_lido(linha: u32) -> Repositorio {
    Repositorio {
        fora_de_alcance: true,
        ..sem_host(linha)
    }
}

/// Um repositório cujo endereço não se sabe.
fn sem_host(linha: u32) -> Repositorio {
    Repositorio {
        host: None,
        inseguro: false,
        linha,
        script: false,
        fora_de_alcance: false,
    }
}

/// O que segue `url`, `setUrl` ou `artifactUrls` (o nome vai de `ini` a `depois`). `Some(true)`: era
/// uma declaração.
fn ler_url(
    l: &Leitor,
    ini: usize,
    depois: usize,
    achados: &mut Vec<(Repositorio, Option<usize>)>,
    locais: &mut HashSet<usize>,
) -> Option<bool> {
    let b = l.b;
    let linha = l.a.linha(ini);
    let mut j = l.pular(depois, false);
    // O Groovy aceita o `=` e o `.` na linha seguinte.
    let adiante = l.pular(depois, true);
    if matches!(b.get(adiante), Some(b'=' | b'.')) {
        j = adiante;
    }
    // `url.set(x)`, `url.value(x)`, `url.convention(x)`.
    let por_metodo = [".set(", ".value(", ".convention("]
        .iter()
        .find(|m| b[j..].starts_with(m.as_bytes()));
    // `url += x`, `artifactUrls.add(x)`: acrescenta a algo que não se vê.
    let acrescenta = ["+=", "<<", ".add(", ".addAll(", ".from(", ".setFrom("]
        .iter()
        .any(|m| b[j..].starts_with(m.as_bytes()));
    if acrescenta {
        if l.de_repositorio(ini) {
            achados.push((sem_host(linha), None));
        }
        return Some(true);
    }
    let comeco = match (b.get(j), por_metodo) {
        (_, Some(m)) => l.pular(j + m.len(), true),
        (Some(b'='), _) if b.get(j + 1) != Some(&b'=') => l.pular(j + 1, true),
        // `artifactUrls: x`, o argumento nomeado do Groovy.
        (Some(b':'), _) => l.pular(j + 1, true),
        (Some(b'('), _) => {
            j = l.pular(j + 1, true);
            j
        }
        // Groovy: `url 'x'`, `url'x'`, `url uri(x)`.
        (Some(&c), _) if c == b'"' || c == b'\'' || j > depois && (eh_ident(c) || c == b'[') => j,
        _ => return Some(false),
    };
    if !l.de_repositorio(ini) {
        // Só dentro de um `maven`/`ivy` solto (numa função auxiliar) é um repositório; `pom` e
        // publicação não são.
        let linha_do_valor = || l.texto(comeco, l.fim_da_linha(comeco));
        let escrito = || linha_do_valor().contains("://");
        if l.de_repositorio_solto(ini) || l.url_de_fora(ini) && escrito() {
            let r = if escrito() {
                nao_lido(linha)
            } else {
                sem_host(linha)
            };
            achados.push((r, None));
        } else if l.sobre_repositories(ini) {
            achados.push((sem_host(linha), None));
        }
        return Some(true);
    }
    let (fim, _) = l.fim_da_expressao(comeco);
    let bloco = l.a.abertura_interna(ini);
    let destino = if b.get(fim) == Some(&b',') || l.continua(fim) {
        Destino::Remoto {
            host: None,
            inseguro: false,
        }
    } else {
        l.destino(comeco, fim)
    };
    match destino {
        Destino::Local => locais.extend(bloco),
        Destino::Remoto { host, inseguro } => achados.push((
            Repositorio {
                host,
                inseguro,
                linha,
                script: false,
                fora_de_alcance: false,
            },
            bloco,
        )),
    }
    Some(true)
}

/// O que se leu de um script. `parou`: o prazo acabou no meio dele.
pub(super) struct Leitura {
    pub repositorios: Vec<Repositorio>,
    pub parou: bool,
}

/// Como [`repositorios`], mas `None` quando o script é complexo demais para dizer que foi lido.
pub(super) fn analisar(texto: &str, kotlin: bool, prazo: Prazo) -> Option<Leitura> {
    let mascarado = mascarar(texto, kotlin)?;
    let a = Arquivo::novo(&mascarado);
    let l = Leitor {
        a: &a,
        b: a.limpo().as_bytes(),
        consumidas: RefCell::new(Vec::new()),
        variaveis: RefCell::default(),
    };
    let b = l.b;

    // O Groovy e o Java desfazem `\uXXXX` antes de ler: um fim de linha ou uma aspa escritos assim mudam o
    // que é comentário e cadeia.
    // Um `\r` sozinho termina a linha para o Gradle e não para quem a lê aqui.
    let retorno_solto = texto
        .match_indices('\r')
        .any(|(i, _)| texto.as_bytes().get(i + 1) != Some(&b'\n'));
    if retorno_solto || escape_estrutural(texto) {
        return None;
    }

    let mut prof = 0usize;
    for (i, &c) in b.iter().enumerate() {
        if a.em_codigo(i) {
            match c {
                b'{' => prof += 1,
                b'}' => prof = prof.saturating_sub(1),
                _ => {}
            }
            if prof > MAX_PROFUNDIDADE {
                return None;
            }
        }
    }

    // (repositório, bloco dele)
    let mut achados: Vec<(Repositorio, Option<usize>)> = Vec::new();
    // Blocos com repositório local, e blocos em que o protocolo inseguro foi liberado.
    let mut locais: HashSet<usize> = HashSet::new();
    let mut liberados: Vec<(usize, Option<usize>)> = Vec::new();
    let mut lidas: HashSet<usize> = HashSet::new();
    let mut candidatos = 0;

    // `'url' 'x'`, `"setUrl"(x)`, `` `url` = x `` e `setProperty('url', x)`: o nome entre aspas.
    for nome in ["url", "setUrl", "artifactUrls", "setArtifactUrls"] {
        for (ini, _) in a.limpo().match_indices(nome) {
            let aspa = ini.checked_sub(1).map(|k| (k, b[k]));
            let Some((k, q @ (b'\'' | b'"' | b'`'))) = aspa else {
                continue;
            };
            let fim = ini + nome.len();
            if b.get(fim) != Some(&q) || !l.de_repositorio(k) {
                continue;
            }
            if q != b'`' && !a.em_codigo(k) {
                continue;
            }
            candidatos += 1;
            if candidatos > MAX_CANDIDATOS {
                return None;
            }
            if b.get(l.pular(fim + 1, false)) == Some(&b',') {
                achados.push((sem_host(a.linha(k)), None));
            } else {
                ler_url(&l, k, fim + 1, &mut achados, &mut locais)?;
            }
        }
    }

    let mut fim_da_cadeia = 0;
    for (k, &c) in b.iter().enumerate() {
        if k < fim_da_cadeia || !matches!(c, b'"' | b'\'') || !a.em_codigo(k) {
            continue;
        }
        fim_da_cadeia = (k + 1..b.len())
            .find(|&i| b[i] == c || b[i] == b'\n')
            .map_or(b.len(), |i| i + 1);
        let nome = a.limpo().get(k + 1..fim_da_cadeia.saturating_sub(1));
        // As formas de `url` entre aspas já foram lidas acima.
        if nome.is_some_and(|n| n.ends_with("rl") || n.ends_with("Urls")) {
            continue;
        }
        if l.metodo_entre_aspas(k) && l.de_repositorio(k) {
            candidatos += 1;
            if candidatos > MAX_CANDIDATOS {
                return None;
            }
            achados.push((sem_host(a.linha(k)), None));
        }
    }

    let pares = pares_de_chaves(&a);
    let mut aplicados = Aplicados::default();
    let mut comando = 0;
    let mut palavras = 0usize;
    let mut parou = false;

    let mut i = 0;
    while i < b.len() {
        if !(b[i].is_ascii_alphabetic() || b[i] == b'_') || (i > 0 && eh_ident(b[i - 1])) {
            i += 1;
            continue;
        }
        let ini = i;
        while i < b.len() && eh_ident(b[i]) {
            i += 1;
        }
        if !a.em_codigo(ini) || lidas.contains(&ini) {
            continue;
        }
        palavras += 1;
        if palavras.is_multiple_of(PASSO_DO_PRAZO) && prazo() {
            parou = true;
            break;
        }
        let palavra = &a.limpo()[ini..i];
        let j = l.pular(i, false);
        match palavra {
            "allowInsecureProtocol" | "isAllowInsecureProtocol" | "setAllowInsecureProtocol" => {
                let k = if matches!(b.get(j), Some(b'=' | b'(')) {
                    l.pular(j + 1, true)
                } else {
                    j
                };
                if b[k..].starts_with(b"true") {
                    candidatos += 1;
                    if candidatos > MAX_CANDIDATOS {
                        return None;
                    }
                    if l.de_repositorio(ini) {
                        liberados.push((ini, a.abertura_interna(ini)));
                    }
                }
            }
            "url" | "setUrl" | "artifactUrls" | "setArtifactUrls" => {
                let lida = ler_url(&l, ini, i, &mut achados, &mut locais)?;
                candidatos += usize::from(lida);
                // `url` sozinho, ou seguido do que não se lê.
                if !lida
                    && matches!(palavra, "url" | "setUrl")
                    && b.get(j) != Some(&b'.')
                    && l.comeca_declaracao(ini)
                    && l.de_repositorio(ini)
                {
                    candidatos += 1;
                    achados.push((sem_host(a.linha(ini)), None));
                }
                if candidatos > MAX_CANDIDATOS {
                    return None;
                }
            }
            "artifactPattern" | "ivyPattern" | "artifact" | "ivy"
                if (palavra.ends_with("Pattern") || l.em_padroes(ini)) && l.de_repositorio(ini) =>
            {
                candidatos += 1;
                if candidatos > MAX_CANDIDATOS {
                    return None;
                }
                ler_padrao(&l, ini, i, &mut achados);
            }
            "apply" => l.abranger(ini, i, &pares, &mut aplicados, &mut comando),
            "maven" | "ivy"
                if b.get(j) != Some(&b'(')
                    && b.get(l.pular(i, true)) != Some(&b'{')
                    && l.de_repositorio(ini) =>
            {
                candidatos += 1;
                if candidatos > MAX_CANDIDATOS {
                    return None;
                }
                achados.push((sem_host(a.linha(ini)), None));
            }
            "maven" | "ivy" if b.get(j) == Some(&b'(') => {
                candidatos += 1;
                if candidatos > MAX_CANDIDATOS {
                    return None;
                }
                let mut comeco = l.pular(j + 1, true);
                // Argumento nomeado: `maven(url = x)`; outro nome (`name = …`) não é a URL.
                let mut nome_fim = comeco;
                while nome_fim < b.len() && eh_ident(b[nome_fim]) {
                    nome_fim += 1;
                }
                let igual = l.pular(nome_fim, true);
                if nome_fim > comeco && b.get(igual) == Some(&b'=') {
                    if &a.limpo()[comeco..nome_fim] != "url" {
                        continue;
                    }
                    lidas.insert(comeco);
                    comeco = l.pular(igual + 1, true);
                }
                let (fim, fecha) = l.fim_da_expressao(comeco);
                if fim == comeco {
                    continue;
                }
                if !l.de_repositorio(ini) {
                    // Numa função auxiliar: o endereço vale, mas não se sabe onde entra.
                    if !l.de_publicacao(ini) && l.texto(comeco, fim).contains("://") {
                        achados.push((nao_lido(a.linha(ini)), None));
                    }
                    continue;
                }
                let bloco = fecha.and_then(|f| l.bloco_depois(f));
                // `maven("x", acao)` ou `maven("x" …)` que continua: não é só um literal.
                let inteiro = fecha.is_some() || !l.continua(fim);
                let destino = if inteiro && b.get(fim) != Some(&b',') {
                    l.destino(comeco, fim)
                } else {
                    Destino::Remoto {
                        host: None,
                        inseguro: false,
                    }
                };
                match destino {
                    Destino::Local => locais.extend(bloco),
                    Destino::Remoto { host, inseguro } => achados.push((
                        Repositorio {
                            host,
                            inseguro,
                            linha: a.linha(ini),
                            script: false,
                            fora_de_alcance: false,
                        },
                        bloco,
                    )),
                }
            }
            _ => {}
        }
    }

    for (n, (comeco, escopo)) in l.valores_de_from(&aplicados).into_iter().enumerate() {
        if n % PASSO_DO_PRAZO == PASSO_DO_PRAZO - 1 && prazo() {
            parou = true;
            break;
        }
        let (fim, _) = l.fim_da_expressao(comeco);
        let expr = l.texto(comeco, fim).trim();
        if escopo && !expr.contains("://") || l.variavel_de_arquivo(expr) {
            continue;
        }
        if let Destino::Remoto { host, inseguro } = l.destino(comeco, fim) {
            candidatos += 1;
            if candidatos > MAX_CANDIDATOS {
                return None;
            }
            let repositorio = Repositorio {
                host,
                inseguro,
                linha: a.linha(comeco),
                script: true,
                fora_de_alcance: false,
            };
            achados.push((repositorio, None));
        }
    }

    // Todo endereço escrito num `repositories` tem de ter sido lido por alguém.
    let mut lidos = vec![false; b.len()];
    for &(ini, fim) in l.consumidas.borrow().iter() {
        for x in lidos.iter_mut().take(fim).skip(ini) {
            *x = true;
        }
    }
    let mut sem_leitura: HashSet<u32> = achados
        .iter()
        .filter(|(r, _)| r.host.is_none())
        .map(|(r, _)| r.linha)
        .collect();
    for (k, _) in a.limpo().match_indices("://") {
        if lidos[k] || a.em_codigo(k) || !l.de_repositorio(k) || !sem_leitura.insert(a.linha(k)) {
            continue;
        }
        candidatos += 1;
        if candidatos > MAX_CANDIDATOS {
            return None;
        }
        achados.push((nao_lido(a.linha(k)), None));
    }
    // O mesmo num `apply`: a chamada ou o bloco inteiro.
    for (k, _) in a.limpo().match_indices("://") {
        if lidos[k] || a.em_codigo(k) || !aplicados.contem(k) || !sem_leitura.insert(a.linha(k)) {
            continue;
        }
        candidatos += 1;
        if candidatos > MAX_CANDIDATOS {
            return None;
        }
        achados.push((
            Repositorio {
                script: true,
                ..nao_lido(a.linha(k))
            },
            None,
        ));
    }

    let com_repositorio: HashSet<usize> = achados.iter().filter_map(|(_, b)| *b).collect();
    let marcados: HashSet<usize> = liberados.iter().filter_map(|(_, b)| *b).collect();
    for (r, bloco) in &mut achados {
        r.inseguro |= bloco.is_some_and(|b| marcados.contains(&b));
    }
    let mut saida: Vec<Repositorio> = achados.into_iter().map(|(r, _)| r).collect();
    // Liberado sem uma URL no mesmo bloco (`all { … }`): vale o aviso, a menos que o bloco seja local.
    for (pos, bloco) in liberados {
        if !bloco.is_some_and(|b| com_repositorio.contains(&b) || locais.contains(&b)) {
            saida.push(Repositorio {
                host: None,
                inseguro: true,
                linha: a.linha(pos),
                script: false,
                fora_de_alcance: false,
            });
        }
    }
    saida.sort_by_key(|r| r.linha);
    Some(Leitura {
        repositorios: saida,
        parou,
    })
}

// ---- wrapper ---------------------------------------------------------------------------------

/// O `gradle-wrapper.properties`. `local`: a distribuição vem de um arquivo do próprio projeto.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wrapper {
    pub host: Option<String>,
    pub inseguro: bool,
    pub tem_sha256: bool,
    pub local: bool,
}

/// Desfaz os escapes de uma chave ou de um valor.
fn sem_escapes(s: &str) -> String {
    let mut saida = String::with_capacity(s.len());
    let mut c = s.chars();
    while let Some(x) = c.next() {
        if x != '\\' {
            saida.push(x);
            continue;
        }
        match c.next() {
            Some('t') => saida.push('\t'),
            Some('n') => saida.push('\n'),
            Some('r') => saida.push('\r'),
            Some('f') => saida.push('\u{c}'),
            Some('u') => {
                let hex: String = c.by_ref().take(4).collect();
                let lido = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32);
                saida.push(lido.unwrap_or('\u{fffd}'));
            }
            Some(outro) => saida.push(outro),
            None => {}
        }
    }
    saida
}

/// Chave e valor de uma linha lógica: a chave acaba no primeiro `=`, `:` ou espaço sem escape.
fn par(linha: &str) -> (String, String) {
    let espaco = |c: char| matches!(c, ' ' | '\t' | '\u{c}');
    let mut escapado = false;
    let fim = linha
        .char_indices()
        .find(|&(_, c)| {
            let acha = !escapado && (c == '=' || c == ':' || espaco(c));
            escapado = !escapado && c == '\\';
            acha
        })
        .map_or(linha.len(), |(i, _)| i);
    let resto = linha[fim..].trim_start_matches(espaco);
    let resto = resto.strip_prefix(['=', ':']).unwrap_or(resto);
    (
        sem_escapes(&linha[..fim]),
        sem_escapes(resto.trim_start_matches(espaco)),
    )
}

fn sha_valido(s: &str) -> bool {
    s.trim().len() == 64 && s.trim().bytes().all(|c| c.is_ascii_hexdigit())
}

/// A `distributionUrl` e o SHA-256, pelas regras do `java.util.Properties`: a última repetição vence.
pub fn ler_wrapper(texto: &str) -> Result<Wrapper, Msg> {
    let mut url = None;
    let mut sha = None;
    let mut logica = String::new();
    // `\r\n` e `\r` terminam a linha como `\n`, também no meio de uma continuação.
    let texto = texto.replace("\r\n", "\n");
    let linhas = texto
        .split(['\n', '\r'])
        .map(|l| l.trim_start_matches([' ', '\t', '\u{c}']))
        .chain(std::iter::once(""));
    for linha in linhas {
        if logica.is_empty() && (linha.is_empty() || linha.starts_with(['#', '!'])) {
            continue;
        }
        let barras = linha.len() - linha.trim_end_matches('\\').len();
        if barras % 2 == 1 {
            logica.push_str(&linha[..linha.len() - 1]);
            continue;
        }
        logica.push_str(linha);
        let (chave, valor) = par(&std::mem::take(&mut logica));
        match chave.as_str() {
            "distributionUrl" => url = Some(valor),
            "distributionSha256Sum" => sha = Some(valor),
            _ => {}
        }
    }
    let url = url
        .filter(|u| !u.trim().is_empty())
        .ok_or_else(msg::supply_chain_wrapper_without_url)?;
    let url = url.trim();
    // Um caminho de rede sai da máquina: com `file://host`, sem criptografia; sem esquema, nem o host se sabe.
    if arquivo_de_rede(url) {
        let host = url
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("file://"))
            .and_then(|_| host_de(url));
        return Ok(Wrapper {
            inseguro: host.is_some(),
            host,
            tem_sha256: sha.is_some_and(|s| sha_valido(&s)),
            local: false,
        });
    }
    let local = esquema(url).is_some_and(|e| e.ends_with("file"))
        || url.starts_with("file:")
        || !url.contains(':');
    Ok(Wrapper {
        host: if local { None } else { host_de(url) },
        inseguro: inseguro(url),
        tem_sha256: sha.is_some_and(|s| sha_valido(&s)),
        local,
    })
}
