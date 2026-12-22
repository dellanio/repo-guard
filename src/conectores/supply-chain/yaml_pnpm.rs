//! O YAML que o pnpm grava, e só ele: mapas e listas em blocos recuados, cadeias simples ou entre aspas
//! numa linha, coleções entre `{}` e `[]` numa linha e blocos de texto `|` e `>`.
//!
//! Âncora, apelido, tag, chave de junção, chave `?`, cadeia entre aspas em várias linhas e o que mais o
//! pnpm não escreve são recusados: outro leitor de YAML poderia ver neles outra coisa. A leitura é uma
//! passada, sem expandir nada, com teto de profundidade e de nós.

use std::borrow::Cow;
use std::collections::HashSet;

/// Recuos aninhados, no máximo (o pnpm usa cinco).
const MAX_BLOCOS: usize = 16;
/// Coleções `{}` e `[]` aninhadas, no máximo.
const MAX_FLUXO: usize = 10;
/// Nós no arquivo inteiro (um real com 20 mil pacotes tem menos de um milhão).
const MAX_NOS: usize = 1_500_000;

pub enum No<'a> {
    Texto(Cow<'a, str>),
    Mapa(Vec<(Cow<'a, str>, No<'a>)>),
    /// Os itens são conferidos e não guardados: nenhuma regra os lê.
    Lista,
}

impl<'a> No<'a> {
    pub fn texto(&self) -> Option<&str> {
        match self {
            No::Texto(t) => Some(t),
            _ => None,
        }
    }

    /// Os pares de um mapa; vazio para o que não é mapa.
    pub fn pares(&self) -> &[(Cow<'a, str>, No<'a>)] {
        match self {
            No::Mapa(m) => m,
            _ => &[],
        }
    }

    pub fn chave(&self, nome: &str) -> Option<&No<'a>> {
        self.pares().iter().find(|(c, _)| c == nome).map(|(_, v)| v)
    }
}

/// O texto não está na forma que o pnpm grava.
pub struct ForaDaForma;

type Lido<T> = Result<T, ForaDaForma>;

struct Leitor<'a> {
    linhas: std::iter::Peekable<std::str::Split<'a, char>>,
    nos: usize,
}

fn recuo(linha: &str) -> (usize, &str) {
    let resto = linha.trim_start_matches(' ');
    (linha.len() - resto.len(), resto)
}

impl<'a> Leitor<'a> {
    /// A próxima linha com conteúdo, sem consumi-la: recuo e o resto.
    fn espiar(&mut self) -> Lido<Option<(usize, &'a str)>> {
        while let Some(&linha) = self.linhas.peek() {
            let linha = linha.strip_suffix('\r').unwrap_or(linha);
            let (n, resto) = recuo(linha);
            if resto.trim().is_empty() || resto.starts_with('#') {
                self.linhas.next();
                continue;
            }
            if resto.starts_with('\t') {
                return Err(ForaDaForma);
            }
            return Ok(Some((n, resto.trim_end())));
        }
        Ok(None)
    }

    fn contar(&mut self) -> Lido<()> {
        self.nos += 1;
        if self.nos > MAX_NOS {
            return Err(ForaDaForma);
        }
        Ok(())
    }

    /// O bloco que começa na próxima linha, se ela está recuada ao menos `minimo`.
    fn bloco(&mut self, minimo: usize, nivel: usize) -> Lido<No<'a>> {
        match self.espiar()? {
            Some((n, resto)) if n >= minimo && resto != "---" => {
                if nivel >= MAX_BLOCOS {
                    return Err(ForaDaForma);
                }
                if resto == "-" || resto.starts_with("- ") {
                    self.lista(n)
                } else {
                    self.mapa(n, nivel)
                }
            }
            _ => Ok(No::Texto(Cow::Borrowed(""))),
        }
    }

    fn lista(&mut self, nivel_de_recuo: usize) -> Lido<No<'a>> {
        while let Some((n, resto)) = self.espiar()? {
            if n < nivel_de_recuo || resto == "---" {
                break;
            }
            let item = resto.strip_prefix("- ").ok_or(ForaDaForma)?;
            if n > nivel_de_recuo {
                return Err(ForaDaForma);
            }
            self.linhas.next();
            self.contar()?;
            self.em_linha(item.trim_start())?;
        }
        Ok(No::Lista)
    }

    fn mapa(&mut self, nivel_de_recuo: usize, nivel: usize) -> Lido<No<'a>> {
        let mut pares: Vec<(Cow<'a, str>, No<'a>)> = Vec::new();
        let mut vistas: HashSet<Cow<'a, str>> = HashSet::new();
        while let Some((n, resto)) = self.espiar()? {
            if n < nivel_de_recuo || resto == "---" {
                break;
            }
            if n > nivel_de_recuo {
                return Err(ForaDaForma);
            }
            self.linhas.next();
            self.contar()?;
            let (chave, valor) = chave_e_valor(resto)?;
            if !vistas.insert(chave.clone()) {
                return Err(ForaDaForma);
            }
            let valor = if valor.is_empty() {
                self.bloco(nivel_de_recuo + 1, nivel + 1)?
            } else if valor.starts_with(['|', '>']) {
                self.texto_em_bloco(valor, nivel_de_recuo)?
            } else {
                self.em_linha(valor)?
            };
            pares.push((chave, valor));
        }
        Ok(No::Mapa(pares))
    }

    /// `|`, `|-`, `>-`, …: as linhas mais recuadas que a chave são o texto, o que quer que digam.
    fn texto_em_bloco(&mut self, cabeca: &str, nivel_de_recuo: usize) -> Lido<No<'a>> {
        if !cabeca[1..]
            .bytes()
            .all(|c| matches!(c, b'-' | b'+' | b'1'..=b'9'))
        {
            return Err(ForaDaForma);
        }
        while let Some(&linha) = self.linhas.peek() {
            let (n, resto) = recuo(linha);
            if !resto.trim().is_empty() && n <= nivel_de_recuo {
                break;
            }
            self.linhas.next();
        }
        // O texto em si não interessa a nenhuma regra.
        Ok(No::Texto(Cow::Borrowed("")))
    }

    /// Um valor que acaba na própria linha.
    fn em_linha(&mut self, s: &'a str) -> Lido<No<'a>> {
        if s.starts_with(['{', '[', '\'', '"']) {
            let mut pos = 0;
            let no = self.fluxo(s, &mut pos, 0)?;
            if pos != s.len() {
                return Err(ForaDaForma);
            }
            return Ok(no);
        }
        simples_no_bloco(s).map(|t| No::Texto(Cow::Borrowed(t)))
    }

    fn fluxo(&mut self, s: &'a str, pos: &mut usize, nivel: usize) -> Lido<No<'a>> {
        self.contar()?;
        let b = s.as_bytes();
        match b.get(*pos) {
            Some(&abre @ (b'{' | b'[')) => {
                if nivel >= MAX_FLUXO {
                    return Err(ForaDaForma);
                }
                let fecha = if abre == b'{' { b'}' } else { b']' };
                *pos += 1;
                let mut pares = Vec::new();
                let mut vistas = HashSet::new();
                loop {
                    pular_espacos(b, pos);
                    if b.get(*pos) == Some(&fecha) {
                        *pos += 1;
                        break;
                    }
                    if abre == b'{' {
                        let chave = match b.get(*pos) {
                            Some(b'\'' | b'"') => entre_aspas(s, pos)?,
                            _ => {
                                let fim = s[*pos..].find(": ").ok_or(ForaDaForma)?;
                                let chave = &s[*pos..*pos + fim];
                                *pos += fim;
                                Cow::Borrowed(simples_no_fluxo(chave)?)
                            }
                        };
                        if chave == "<<"
                            || b.get(*pos) != Some(&b':')
                            || !vistas.insert(chave.clone())
                        {
                            return Err(ForaDaForma);
                        }
                        *pos += 1;
                        pular_espacos(b, pos);
                        let valor = self.fluxo(s, pos, nivel + 1)?;
                        pares.push((chave, valor));
                    } else {
                        self.fluxo(s, pos, nivel + 1)?;
                    }
                    pular_espacos(b, pos);
                    match b.get(*pos) {
                        Some(b',') => *pos += 1,
                        Some(&c) if c == fecha => {}
                        _ => return Err(ForaDaForma),
                    }
                }
                Ok(if abre == b'{' {
                    No::Mapa(pares)
                } else {
                    No::Lista
                })
            }
            Some(b'\'' | b'"') => entre_aspas(s, pos).map(No::Texto),
            _ => {
                let fim = s[*pos..]
                    .find([',', '}', ']'])
                    .map_or(s.len(), |i| *pos + i);
                let t = simples_no_fluxo(s[*pos..fim].trim_end())?;
                *pos = fim;
                Ok(No::Texto(Cow::Borrowed(t)))
            }
        }
    }
}

fn pular_espacos(b: &[u8], pos: &mut usize) {
    while b.get(*pos) == Some(&b' ') {
        *pos += 1;
    }
}

/// Uma cadeia entre aspas que abre em `pos` e fecha na mesma linha.
fn entre_aspas<'a>(s: &'a str, pos: &mut usize) -> Lido<Cow<'a, str>> {
    let aspa = s[*pos..].chars().next().ok_or(ForaDaForma)?;
    let mut saida = String::new();
    let mut c = s[*pos + 1..].char_indices();
    while let Some((i, x)) = c.next() {
        if x == aspa {
            let depois = *pos + 1 + i + 1;
            // `''` é uma aspa dentro da cadeia simples.
            if aspa == '\'' && s[depois..].starts_with('\'') {
                c.next();
                saida.push('\'');
                continue;
            }
            *pos = depois;
            return Ok(Cow::Owned(saida));
        }
        if x == '\\' && aspa == '"' {
            let (_, e) = c.next().ok_or(ForaDaForma)?;
            let digitos = match e {
                '\\' | '"' | '/' => {
                    saida.push(e);
                    continue;
                }
                'n' => {
                    saida.push('\n');
                    continue;
                }
                't' => {
                    saida.push('\t');
                    continue;
                }
                'r' => {
                    saida.push('\r');
                    continue;
                }
                'x' => 2,
                'u' => 4,
                'U' => 8,
                _ => return Err(ForaDaForma),
            };
            let hex: String = c.by_ref().take(digitos).map(|(_, h)| h).collect();
            let lido = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32);
            saida.push(lido.ok_or(ForaDaForma)?);
            continue;
        }
        saida.push(x);
    }
    Err(ForaDaForma)
}

/// `true` se a cadeia sem aspas começa como texto, não como indicador do YAML.
fn comeca_como_texto(t: &str) -> bool {
    let mut c = t.chars();
    match c.next() {
        None => false,
        Some(
            '&' | '*' | '!' | '%' | '@' | '`' | ',' | '[' | ']' | '{' | '}' | '#' | '|' | '>'
            | '\'' | '"',
        ) => false,
        Some('-' | '?' | ':') => !matches!(c.next(), None | Some(' ')),
        Some(_) => true,
    }
}

fn simples_no_bloco(t: &str) -> Lido<&str> {
    let ok = comeca_como_texto(t)
        && !t.contains(": ")
        && !t.contains(" #")
        && !t.contains('\t')
        && !t.ends_with(':');
    ok.then_some(t).ok_or(ForaDaForma)
}

fn simples_no_fluxo(t: &str) -> Lido<&str> {
    let t = simples_no_bloco(t)?;
    (!t.contains(['{', '[', '}', ']', ',']))
        .then_some(t)
        .ok_or(ForaDaForma)
}

/// `chave: valor` numa linha de bloco.
fn chave_e_valor(linha: &str) -> Lido<(Cow<'_, str>, &str)> {
    let (chave, resto) = if linha.starts_with(['\'', '"']) {
        let mut pos = 0;
        let chave = entre_aspas(linha, &mut pos)?;
        (chave, linha[pos..].strip_prefix(':').ok_or(ForaDaForma)?)
    } else {
        // A chave simples acaba no primeiro `: ` ou no `:` que fecha a linha.
        let fim = match linha.find(": ") {
            Some(i) => i,
            None => linha.len() - usize::from(linha.ends_with(':')),
        };
        let chave = &linha[..fim];
        let ok = comeca_como_texto(chave) && !chave.contains(" #") && !chave.contains('\t');
        if !ok || fim == linha.len() || chave == "<<" {
            return Err(ForaDaForma);
        }
        (Cow::Borrowed(chave), &linha[fim + 1..])
    };
    if !(resto.is_empty() || resto.starts_with(' ')) {
        return Err(ForaDaForma);
    }
    Ok((chave, resto.trim_start_matches(' ')))
}

/// Os documentos do arquivo, separados por `---`. Cada um é um mapa.
pub fn documentos(texto: &str) -> Lido<Vec<No<'_>>> {
    // Outros fins de linha do YAML dividiriam o texto de outro jeito.
    if texto.contains(['\u{85}', '\u{2028}', '\u{2029}'])
        || texto
            .match_indices('\r')
            .any(|(i, _)| texto.as_bytes().get(i + 1) != Some(&b'\n'))
    {
        return Err(ForaDaForma);
    }
    let mut l = Leitor {
        linhas: texto.split('\n').peekable(),
        nos: 0,
    };
    let mut v = Vec::new();
    while let Some((n, resto)) = l.espiar()? {
        if resto == "---" && n == 0 {
            l.linhas.next();
            continue;
        }
        if n != 0 || v.len() > 2 {
            return Err(ForaDaForma);
        }
        v.push(l.mapa(0, 0)?);
        // Só `---` separa: nada mais pode sobrar.
        if let Some((n, resto)) = l.espiar()?
            && !(n == 0 && resto == "---")
        {
            return Err(ForaDaForma);
        }
    }
    Ok(v)
}
