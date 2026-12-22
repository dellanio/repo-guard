//! Os repositórios declarados nos scripts do Gradle e o `gradle-wrapper.properties`, lidos sem executar
//! nada.
//!
//! Só vale o que está dentro de um `repositories { }` que não é de publicação. Repositório local fica de
//! fora; o que não é literal volta sem host, para sair como não verificado.

use super::pacote::{esquema, host_de, inseguro};
use crate::conectores::android_build::gradle::Arquivo;
use crate::i18n::{Msg, msg};
use std::collections::HashSet;

/// Um repositório remoto. `host: None`: não é literal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repositorio {
    pub host: Option<String>,
    pub inseguro: bool,
    pub linha: u32,
}

/// Blocos aninhados, no máximo: perguntar em que bloco um ponto está custa a profundidade.
const MAX_PROFUNDIDADE: usize = 200;
/// Declarações de URL num arquivo, no máximo.
const MAX_CANDIDATOS: usize = 300;
/// Até onde uma expressão é lida.
const MAX_EXPRESSAO: usize = 4096;

/// Os repositórios do script. Vazio também quando ele é complexo demais; ver [`analisar`].
pub fn repositorios(texto: &str) -> Vec<Repositorio> {
    analisar(texto).unwrap_or_default()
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
}

impl<'a> Leitor<'a> {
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

    /// O destino da expressão em `[ini, fim)`.
    fn destino(&self, ini: usize, fim: usize) -> Destino {
        let expr = self.texto(ini, fim).trim();
        let mut resto = expr;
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
                Some(d) => resto = d.trim_start(),
                None => break,
            }
        }
        let aspa = resto.chars().next().filter(|c| matches!(c, '"' | '\''));
        let Some(aspa) = aspa else {
            return self.destino_sem_literal(expr);
        };
        let corpo = &resto[1..];
        let Some(n) = corpo.find(aspa) else {
            return Destino::Remoto {
                host: None,
                inseguro: false,
            };
        };
        let literal = &corpo[..n];
        let depois = corpo[n + 1..].trim_start_matches([')', ' ', '\t']);
        if let Some((_, caminho)) = literal.split_once("://") {
            let e = esquema(literal);
            if e.as_deref().is_some_and(|e| e.ends_with("file")) {
                return Destino::Local;
            }
            // `"https://h" + x`: o host pode continuar no que vem depois.
            let cortado = depois.starts_with('+') && !caminho.contains('/');
            return Destino::Remoto {
                host: host_de(literal).filter(|_| !cortado),
                inseguro: inseguro(literal),
            };
        }
        // Começando por variável, só é caminho se a variável for uma pasta do projeto.
        if let Some(variavel) = literal.strip_prefix('$')
            && !e_pasta_do_projeto(interpolado(variavel))
        {
            return Destino::Remoto {
                host: None,
                inseguro: false,
            };
        }
        // Sem esquema é um caminho.
        Destino::Local
    }

    /// Uma expressão que não começa por uma cadeia: local se monta um arquivo do disco.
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
        let local = e_pasta_do_projeto(expr)
            || ["file(", "File(", "files(", "file:"]
                .iter()
                .any(|p| expr.contains(p));
        if local { Destino::Local } else { remoto }
    }

    /// O `{` que vem logo depois do `)` em `fecha`.
    fn bloco_depois(&self, fecha: usize) -> Option<usize> {
        let i = self.pular(fecha + 1, true);
        (self.b.get(i) == Some(&b'{')).then_some(i)
    }

    /// `true` se `pos` está num `repositories` que não é de publicação, contando o prefixo pontuado
    /// (`publishing.repositories.maven(…)`).
    fn de_repositorio(&self, pos: usize) -> bool {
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
        nomes.contains(&"repositories") && !nomes.contains(&"publishing")
    }
}

/// Como [`repositorios`], mas `None` quando o script é complexo demais para dizer que foi lido.
pub(super) fn analisar(texto: &str) -> Option<Vec<Repositorio>> {
    let a = Arquivo::novo(texto);
    let l = Leitor {
        a: &a,
        b: a.limpo().as_bytes(),
    };
    let b = l.b;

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
            "url" | "setUrl" | "artifactUrls" => {
                let (comeco, _) = match b.get(j) {
                    Some(b'=') if b.get(j + 1) != Some(&b'=') => (l.pular(j + 1, true), false),
                    Some(b'(') => (l.pular(j + 1, true), true),
                    _ if b[j..].starts_with(b".set(") => (l.pular(j + 5, true), true),
                    // Groovy: `url 'x'`, `url uri(x)`.
                    Some(&c) if j > i && (c == b'"' || c == b'\'' || eh_ident(c)) => (j, false),
                    _ => continue,
                };
                candidatos += 1;
                if candidatos > MAX_CANDIDATOS {
                    return None;
                }
                if !l.de_repositorio(ini) {
                    continue;
                }
                let (fim, _) = l.fim_da_expressao(comeco);
                let bloco = a.abertura_interna(ini);
                match l.destino(comeco, fim) {
                    Destino::Local => locais.extend(bloco),
                    Destino::Remoto { host, inseguro } => achados.push((
                        Repositorio {
                            host,
                            inseguro,
                            linha: a.linha(ini),
                        },
                        bloco,
                    )),
                }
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
                if !l.de_repositorio(ini) {
                    continue;
                }
                let (fim, fecha) = l.fim_da_expressao(comeco);
                if fim == comeco {
                    continue;
                }
                let bloco = fecha.and_then(|f| l.bloco_depois(f));
                match l.destino(comeco, fim) {
                    Destino::Local => locais.extend(bloco),
                    Destino::Remoto { host, inseguro } => achados.push((
                        Repositorio {
                            host,
                            inseguro,
                            linha: a.linha(ini),
                        },
                        bloco,
                    )),
                }
            }
            _ => {}
        }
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
            });
        }
    }
    saida.sort_by_key(|r| r.linha);
    Some(saida)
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

/// A `distributionUrl` e o SHA-256, pelas regras do `java.util.Properties`: a última repetição vence.
pub fn ler_wrapper(texto: &str) -> Result<Wrapper, Msg> {
    let mut url = None;
    let mut sha = None;
    let mut logica = String::new();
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
    let local = esquema(url).is_some_and(|e| e.ends_with("file"))
        || url.starts_with("file:")
        || !url.contains(':');
    Ok(Wrapper {
        host: if local { None } else { host_de(url) },
        inseguro: inseguro(url),
        tem_sha256: sha.is_some_and(|s| {
            s.trim().len() == 64 && s.trim().bytes().all(|c| c.is_ascii_hexdigit())
        }),
        local,
    })
}
