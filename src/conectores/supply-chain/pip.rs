//! Os `requirements*.txt`, lidos como o pip os lê: a mesma decodificação, a mesma divisão e junção de
//! linhas, os comentários, e as opções como o `shlex` e o `optparse` as resolvem. O que o pip recusaria, ou
//! que depende de algo de fora, sai como não verificado.

use super::pacote::{
    Lido, Pacote, Prazo, Via, arquivo_de_rede, digesto_hex, e_commit, esquema, host_de, inseguro,
    nome_seguro,
};
use crate::i18n::{Msg, msg};
use crate::texto_utf16::para_utf8;

/// O texto como o pip o decodifica: BOM, depois um `# coding:` nas duas primeiras linhas, depois UTF-8.
fn decodificar(b: &[u8]) -> Option<String> {
    // UTF-32 começa como o UTF-16 e o pip o distingue.
    if b.starts_with(&[0xff, 0xfe, 0, 0]) || b.starts_with(&[0, 0, 0xfe, 0xff]) {
        return None;
    }
    if let Some(sem) = b.strip_prefix(b"\xef\xbb\xbf") {
        return String::from_utf8(sem.to_vec()).ok();
    }
    if b.starts_with(&[0xff, 0xfe]) || b.starts_with(&[0xfe, 0xff]) {
        return para_utf8(b).and_then(|t| String::from_utf8(t).ok());
    }
    let declarada = b
        .split(|&c| c == b'\n')
        .take(2)
        .filter(|l| l.first() == Some(&b'#'))
        .find_map(codificacao);
    match declarada.as_deref() {
        None | Some("utf-8" | "utf8") => String::from_utf8(b.to_vec()).ok(),
        Some("ascii" | "us-ascii") => b
            .is_ascii()
            .then(|| b.iter().map(|&c| char::from(c)).collect()),
        Some("latin-1" | "latin1" | "iso-8859-1" | "iso8859-1") => {
            Some(b.iter().map(|&c| char::from(c)).collect())
        }
        Some(_) => None,
    }
}

/// O nome depois de `coding:` ou `coding=` (PEP 263), em minúsculas.
fn codificacao(linha: &[u8]) -> Option<String> {
    let mut i = 0;
    while let Some(p) = linha[i..].windows(6).position(|w| w == b"coding") {
        i += p + 6;
        if !matches!(linha.get(i), Some(b':' | b'=')) {
            continue;
        }
        let nome: String = linha[i + 1..]
            .iter()
            .map(|&c| char::from(c))
            .skip_while(char::is_ascii_whitespace)
            .take_while(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
            .map(|c| match c {
                '_' => '-',
                c => c.to_ascii_lowercase(),
            })
            .collect();
        if !nome.is_empty() {
            return Some(nome);
        }
    }
    None
}

fn espaco(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Os fins de linha do `str.splitlines`.
fn fim_de_linha(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r'
            | '\u{b}'
            | '\u{c}'
            | '\u{1c}'
            | '\u{1d}'
            | '\u{1e}'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// A linha sem o comentário (`#` no começo ou depois de um espaço) e sem espaços em volta.
fn sem_comentario(linha: &str) -> &str {
    let mut antes_espaco = true;
    let fim = linha
        .char_indices()
        .find(|&(_, c)| {
            let acha = c == '#' && antes_espaco;
            antes_espaco = espaco(c);
            acha
        })
        .map_or(linha.len(), |(i, _)| i);
    linha[..fim].trim_matches(espaco)
}

/// As linhas lógicas: `\` no fim junta a seguinte, sem espaço; uma linha de comentário encerra a junção.
fn linhas_logicas(texto: &str) -> Vec<String> {
    let texto = texto.replace("\r\n", "\n");
    let mut logicas = Vec::new();
    let mut acumulada = String::new();
    let mut juntando = false;
    let mut entregar = |l: &str| {
        let l = sem_comentario(l);
        if !l.is_empty() {
            logicas.push(l.to_string());
        }
    };
    for linha in texto.split(fim_de_linha) {
        let comentario = linha.trim_start_matches(espaco).starts_with('#');
        if !linha.ends_with('\\') || comentario {
            if comentario {
                acumulada.push(' ');
            }
            acumulada.push_str(linha);
            entregar(&acumulada);
            acumulada.clear();
            juntando = false;
        } else {
            acumulada.push_str(linha.trim_matches('\\'));
            juntando = true;
        }
    }
    if juntando {
        entregar(&acumulada);
    }
    logicas
}

/// O `shlex.split` em modo POSIX. `None`: aspas ou escape sem fim.
fn pedacos(s: &str) -> Option<Vec<String>> {
    let mut v = Vec::new();
    let mut atual: Option<String> = None;
    let mut c = s.chars();
    while let Some(x) = c.next() {
        match x {
            ' ' | '\t' | '\r' | '\n' => v.extend(atual.take()),
            '\\' => atual.get_or_insert_default().push(c.next()?),
            '\'' => {
                let t = atual.get_or_insert_default();
                loop {
                    match c.next()? {
                        '\'' => break,
                        y => t.push(y),
                    }
                }
            }
            '"' => {
                let t = atual.get_or_insert_default();
                loop {
                    match c.next()? {
                        '"' => break,
                        '\\' => match c.next()? {
                            y @ ('"' | '\\') => t.push(y),
                            y => {
                                t.push('\\');
                                t.push(y);
                            }
                        },
                        y => t.push(y),
                    }
                }
            }
            y => atual.get_or_insert_default().push(y),
        }
    }
    v.extend(atual);
    Some(v)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Opcao {
    Indice,
    Confiavel,
    Editavel,
    Inclusao,
    Hash,
    /// Tem valor, mas não muda de onde vem o pacote.
    ComValor,
    Marca,
}

/// As opções que o pip aceita num requirements, com os apelidos (a união das versões).
const LONGAS: &[(&str, Opcao)] = &[
    ("index-url", Opcao::Indice),
    ("pypi-url", Opcao::Indice),
    ("extra-index-url", Opcao::Indice),
    ("find-links", Opcao::Indice),
    ("trusted-host", Opcao::Confiavel),
    ("editable", Opcao::Editavel),
    ("requirement", Opcao::Inclusao),
    ("constraint", Opcao::Inclusao),
    ("hash", Opcao::Hash),
    ("no-binary", Opcao::ComValor),
    ("only-binary", Opcao::ComValor),
    ("all-releases", Opcao::ComValor),
    ("only-final", Opcao::ComValor),
    ("use-feature", Opcao::ComValor),
    ("config-settings", Opcao::ComValor),
    ("global-option", Opcao::ComValor),
    ("install-option", Opcao::ComValor),
    ("no-index", Opcao::Marca),
    ("prefer-binary", Opcao::Marca),
    ("require-hashes", Opcao::Marca),
    ("no-require-hashes", Opcao::Marca),
    ("pre", Opcao::Marca),
];

/// As opções da linha com os valores, como o `optparse`. `None`: ele daria erro.
fn opcoes(args: Vec<String>) -> Option<Vec<(Opcao, String)>> {
    let mut v = Vec::new();
    let mut args = args.into_iter();
    while let Some(a) = args.next() {
        if a == "--" {
            break;
        }
        let (opcao, colado) = if let Some(longa) = a.strip_prefix("--") {
            let (nome, valor) = match longa.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (longa, None),
            };
            // O nome inteiro, ou um começo que só uma opção tem.
            let exata = LONGAS.iter().find(|(l, _)| *l == nome);
            let opcao = match exata {
                Some((_, o)) => *o,
                None => {
                    let mut comecam = LONGAS.iter().filter(|(l, _)| l.starts_with(nome));
                    let (_, o) = comecam.next()?;
                    if comecam.next().is_some() {
                        return None;
                    }
                    *o
                }
            };
            (opcao, valor)
        } else if let Some(curta) = a.strip_prefix('-')
            && !curta.is_empty()
        {
            let mut c = curta.chars();
            let opcao = match c.next()? {
                'i' | 'f' => Opcao::Indice,
                'e' => Opcao::Editavel,
                'r' | 'c' => Opcao::Inclusao,
                'C' => Opcao::ComValor,
                _ => return None,
            };
            let resto = c.as_str();
            (opcao, (!resto.is_empty()).then(|| resto.to_string()))
        } else {
            continue;
        };
        let valor = match (opcao, colado) {
            (Opcao::Marca, None) => String::new(),
            (Opcao::Marca, Some(_)) => return None,
            (_, Some(v)) => v,
            (_, None) => args.next()?,
        };
        v.push((opcao, valor));
    }
    Some(v)
}

/// Uma linha que aponta o pip para um lugar: índice, links ou host em que confiar.
fn fonte(host: Option<String>, inseguro: bool) -> Pacote {
    Pacote {
        nome: "?".to_string(),
        via: if host.is_some() {
            Via::Registro
        } else {
            Via::Url
        },
        host,
        inseguro,
        hash: true,
        script: None,
        alheio: false,
    }
}

fn e_url(p: &str) -> bool {
    p.contains("://") || p.starts_with("file:")
}

/// `true` se o texto não tem cara de endereço: sem esquema, sem variável (a letra de um disco vale).
fn caminho_simples(p: &str) -> bool {
    let disco = p.len() > 2
        && p.as_bytes()[0].is_ascii_alphabetic()
        && p.as_bytes()[1] == b':'
        && matches!(p.as_bytes()[2], b'/' | b'\\');
    let p = if disco { &p[2..] } else { p };
    !p.contains(':') && !p.contains('$')
}

/// Uma dependência por URL: repositório (`git+…`) ou arquivo.
fn direta(nome: &str, url: &str, com_hash: bool) -> Pacote {
    let egg = url
        .split_once("#egg=")
        .map(|(_, e)| e.split('&').next().unwrap_or(e));
    let nome = if nome.is_empty() {
        egg.unwrap_or("")
    } else {
        nome
    };
    let esquema = esquema(url).unwrap_or_default();
    let host = host_de(url);
    let via = if !arquivo_de_rede(url)
        && (url.starts_with("file:") || esquema.ends_with("+file") || !url.contains("://"))
    {
        Via::Local
    } else if ["git", "hg+", "svn", "bzr"]
        .iter()
        .any(|v| esquema.starts_with(v))
    {
        // A revisão vem depois do `@` do caminho (o da autoridade é o usuário).
        let sem_fragmento = url.split('#').next().unwrap_or(url);
        let caminho = sem_fragmento
            .split_once("://")
            .and_then(|(_, r)| r.split_once('/'))
            .map_or("", |(_, c)| c);
        let fixo = caminho.rsplit_once('@').is_some_and(|(_, r)| e_commit(r));
        Via::Git { fixo }
    } else {
        Via::Url
    };
    let digesto = url.split_once('#').is_some_and(|(_, f)| {
        f.split('&')
            .filter_map(|x| x.split_once('='))
            .any(|(a, v)| digesto_hex(a, v))
    });
    Pacote {
        nome: nome_seguro(nome),
        via,
        host,
        inseguro: via != Via::Local && inseguro(url),
        hash: com_hash || digesto,
        script: None,
        alheio: false,
    }
}

/// O que sobra de um requisito depois do primeiro pedaço só pode ser o marcador de ambiente.
fn so_marcador(resto: &str) -> bool {
    let resto = resto.trim_start_matches(espaco);
    resto.is_empty() || resto.starts_with(';')
}

fn primeiro_pedaco(s: &str) -> (&str, &str) {
    let fim = s.find(espaco).unwrap_or(s.len());
    s.split_at(fim)
}

/// `nome[extras]`, com `@ url` ou uma faixa de versões. `None`: não é essa forma.
fn requisito_com_nome(texto: &str, com_hash: bool, lido: &mut Lido) -> Option<()> {
    let fim = texto
        .find(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)))
        .unwrap_or(texto.len());
    let (nome, resto) = texto.split_at(fim);
    if !nome.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return None;
    }
    let mut resto = resto.trim_start_matches(espaco);
    if let Some(extras) = resto.strip_prefix('[') {
        resto = extras.split_once(']')?.1.trim_start_matches(espaco);
    }
    if let Some(url) = resto.strip_prefix('@') {
        let (url, sobra) = primeiro_pedaco(url.trim_start_matches(espaco));
        // O marcador pode vir colado depois de um espaço, nunca dentro da URL.
        if !e_url(url) || !so_marcador(sobra) {
            return None;
        }
        lido.pacotes.push(direta(nome, url, com_hash));
    } else if resto.starts_with(['<', '>', '=', '!', '~', '(']) {
        let faixa = resto.split(';').next().unwrap_or(resto);
        if !faixa
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " \t.*+!<>=~,()_-${}".contains(c))
        {
            return None;
        }
        if faixa.contains("==") && !faixa.contains('*') {
            lido.pacotes.push(Pacote {
                nome: nome_seguro(nome),
                via: Via::Registro,
                host: None,
                inseguro: false,
                hash: com_hash,
                script: None,
                alheio: false,
            });
        }
    } else if !so_marcador(resto) || fim == texto.len() && caminho_de_arquivo(nome) {
        return None;
    }
    Some(())
}

fn caminho_de_arquivo(p: &str) -> bool {
    [".whl", ".tar.gz", ".zip"].iter().any(|s| p.ends_with(s))
}

/// O que um requisito (ou o valor de um `-e`) pede.
fn requisito(texto: &str, editavel: bool, com_hash: bool, lido: &mut Lido) {
    if !editavel && requisito_com_nome(texto, com_hash, lido).is_some() {
        return;
    }
    let (primeiro, sobra) = primeiro_pedaco(texto);
    let primeiro = primeiro.split(';').next().unwrap_or(primeiro);
    let local = caminho_simples(primeiro)
        && (editavel
            || primeiro.starts_with('.')
            || primeiro.contains(['/', '\\'])
            || caminho_de_arquivo(primeiro));
    if arquivo_de_rede(primeiro) {
        lido.duvida(msg::supply_chain_unknown_line());
    } else if so_marcador(sobra) && (e_url(primeiro) || local && !primeiro.is_empty()) {
        lido.pacotes.push(direta("", primeiro, com_hash));
    } else {
        lido.duvida(msg::supply_chain_unknown_line());
    }
}

/// Um índice, links ou `-f`: URL ou caminho no disco.
fn indice(valor: &str, lido: &mut Lido) {
    if arquivo_de_rede(valor) {
        lido.duvida(msg::supply_chain_unknown_line());
    } else if e_url(valor) {
        if !valor.starts_with("file:") {
            lido.pacotes.push(fonte(host_de(valor), inseguro(valor)));
        }
    } else if !caminho_simples(valor) {
        lido.duvida(msg::supply_chain_unknown_line());
    }
}

fn linha(linha: &str, lido: &mut Lido, inclusoes: &mut Vec<String>) {
    // Os argumentos vão até o primeiro pedaço que começa com `-`; o resto são opções.
    let mut inicio = 0;
    for p in linha.split(' ') {
        if p.starts_with('-') {
            break;
        }
        inicio += p.len() + 1;
    }
    let inicio = inicio.min(linha.len());
    let (argumentos, resto) = linha.split_at(inicio);
    let argumentos = argumentos.trim_matches(espaco);
    let Some(opcoes) = pedacos(resto).and_then(opcoes) else {
        lido.duvida(msg::supply_chain_unknown_line());
        return;
    };
    let com_hash = opcoes.iter().any(|(o, v)| {
        *o == Opcao::Hash && v.split_once(':').is_some_and(|(a, d)| digesto_hex(a, d))
    });
    let editavel = opcoes.iter().find(|(o, _)| *o == Opcao::Editavel);
    for (o, valor) in &opcoes {
        match o {
            Opcao::Indice => indice(valor, lido),
            Opcao::Confiavel => lido
                .pacotes
                .push(fonte(host_de(&format!("https://{valor}")), true)),
            // Numa linha de requisito o pip não segue `-r`.
            Opcao::Inclusao if argumentos.is_empty() && editavel.is_none() => {
                inclusoes.push(valor.clone());
            }
            _ => {}
        }
    }
    if !argumentos.is_empty() {
        requisito(argumentos, false, com_hash, lido);
    } else if let Some((_, alvo)) = editavel {
        requisito(alvo, true, com_hash, lido);
    }
}

/// O que o arquivo pede e os `-r`/`-c`, como escritos.
pub(super) fn ler(b: &[u8], prazo: Prazo) -> Result<(Lido, Vec<String>), Msg> {
    let texto = decodificar(b).ok_or_else(msg::supply_chain_unknown_encoding)?;
    let mut lido = Lido::default();
    let mut inclusoes = Vec::new();
    for (i, l) in linhas_logicas(&texto).into_iter().enumerate() {
        if lido.vencido(i, prazo) {
            break;
        }
        linha(&l, &mut lido, &mut inclusoes);
    }
    Ok((lido, inclusoes))
}

/// Os pacotes fixados com `==`, as dependências por URL e os lugares para onde o arquivo aponta o pip. O
/// que não está fixado fica de fora (o `dependencies` já o acusa); os `-r`/`-c` são lidos como arquivos
/// próprios.
pub fn ler_requirements(b: &[u8]) -> Result<Vec<Pacote>, Msg> {
    ler(b, &|| false)?.0.inteiro()
}

/// Os alvos dos `-r` e `-c`, como escritos.
pub fn inclusoes(b: &[u8]) -> Vec<String> {
    ler(b, &|| false).map(|(_, i)| i).unwrap_or_default()
}
