//! Leitura heurística de `build.gradle` e `build.gradle.kts`, sem executar o Gradle.
//!
//! 1. `limpar`: comentários (`//`, `/* */`) viram espaços, preservando posições e quebras de linha; as
//!    cadeias (`"…"`, `'…'`, `"""…"""`) ficam e são marcadas, para que nada dentro delas conte como código.
//! 2. Blocos: cada `{` fora de cadeia abre um bloco com nome. O nome é o identificador antes do `{`
//!    (`release {`), ou o da chamada (`android.buildTypes {` guarda `android`, `buildTypes`); em
//!    `getByName("release") {`, `named`, `create`, `register` e `maybeCreate`, o nome é a cadeia do argumento.
//! 3. Atribuições: `chave = valor`, `chave valor` (Groovy), `chave(valor)` e `setChave(valor)`. O valor é um
//!    literal (booleano, inteiro, cadeia sem interpolação), uma cadeia interpolada ou uma expressão. Só o
//!    literal é julgado; o resto é "não dá para saber sem executar".
//!
//! Público para o `android-manifest`, que lê daqui o `targetSdk` e o tipo do módulo, e para o
//! `android-webview`, que usa a mesma leitura em Kotlin e Java.
//!
//! Tudo é linear no tamanho do arquivo: as linhas têm índice (busca binária), os parênteses são casados numa
//! passada e cada bloco guarda o pai e os nomes que o envolvem, de modo que perguntar em que bloco um ponto
//! está não depende da profundidade. A leitura dos valores tem um orçamento por arquivo, porque valores de
//! atribuições na mesma linha se sobrepõem.

use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

/// O valor de uma atribuição.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Valor {
    Booleano(bool),
    Inteiro(u32),
    /// Cadeia literal sem interpolação (o conteúdo nunca vai para o relatório).
    Texto(String),
    /// Cadeia com `${…}` ou `$nome` (Kotlin ou Groovy com aspas duplas): o valor vem de fora.
    Interpolado,
    /// Variável, chamada, catálogo de versões, propriedade: não dá para saber sem executar.
    Expressao,
}

/// Uma atribuição achada: a chave como escrita, a posição (byte) da chave, o valor e onde o valor começa.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atribuicao {
    pub chave: String,
    pub pos: usize,
    pub valor: Valor,
    /// Byte onde o lado direito começa, e se ele veio entre parênteses (`chave(valor)`).
    pub inicio_valor: usize,
    pub entre_parenteses: bool,
}

/// O tipo do módulo pelo plugin que o arquivo aplica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TipoModulo {
    /// `com.android.application`, ou alias ou id de plugin com "application" no nome (convenção, catálogo).
    App,
    /// Biblioteca, `dynamic-feature`, `com.android.test`: entra num app, não é o app.
    NaoApp,
    /// Nenhum dos dois reconhecido.
    Indefinido,
}

#[derive(Clone, Debug)]
struct Bloco {
    /// Os nomes do bloco: o prefixo pontuado e o nome (`android.buildTypes {` → `android`, `buildTypes`).
    nomes: Vec<String>,
    abre: usize,
    fecha: usize,
    pai: Option<usize>,
    /// Um bit para cada nome de `NOMES_MARCADOS` que este bloco ou um ancestral tem.
    marcas: u8,
}

/// Um arquivo Gradle lido.
pub struct Arquivo {
    limpo: String,
    em_cadeia: Vec<bool>,
    blocos: Vec<Bloco>,
    /// Início (byte) de cada linha.
    linhas: Vec<usize>,
    /// Para cada `)` em código, o `(` que casa.
    parenteses: HashMap<usize, usize>,
    /// Para cada `,` em código cujo delimitador aberto mais próximo é um `(`, a posição dele.
    chamadas: HashMap<usize, usize>,
    /// A partir de cada posição, o bloco mais interno (muda em cada `{` e `}`).
    internos: Vec<(usize, Option<usize>)>,
}

/// Até onde o lado direito de uma atribuição é lido (um valor real é curto; isto evita custo quadrático).
const MAX_VALOR: usize = 4096;

/// Bytes que a leitura dos valores pode percorrer por arquivo (um arquivo real gasta uma fração disto).
pub const ORCAMENTO_VALORES: usize = 16 * 1024 * 1024;

/// Nomes de bloco que as regras procuram entre os ancestrais.
const NOMES_MARCADOS: &[&str] = &["debug", "lint", "lintOptions", "testOptions", "buildTypes"];

fn bit_de(nome: &str) -> u8 {
    NOMES_MARCADOS
        .iter()
        .position(|n| *n == nome)
        .map_or(0, |i| 1 << i)
}

/// Desconta `n` do orçamento; quando não cabe, zera e devolve `None`.
fn cobrar(orcamento: &mut usize, n: usize) -> Option<()> {
    let resta = orcamento.checked_sub(n);
    *orcamento = resta.unwrap_or(0);
    resta.map(|_| ())
}

/// Chamadas cujo argumento de cadeia dá nome ao bloco (`getByName("release") {`).
const CHAMADAS_COM_NOME: &[&str] = &["getByName", "named", "create", "register", "maybeCreate"];

fn eh_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `true` se o conteúdo de uma cadeia de aspas duplas interpola: `${` ou `$` seguido do começo de um
/// identificador, sem um número ímpar de `\` antes. `"abc$"` e `"Pa\$word"` são literais.
fn interpola(conteudo: &str) -> bool {
    conteudo.match_indices('$').any(|(i, _)| {
        let barras = conteudo[..i].len() - conteudo[..i].trim_end_matches('\\').len();
        barras.is_multiple_of(2)
            && conteudo[i + 1..]
                .chars()
                .next()
                .is_some_and(|c| c == '{' || c == '_' || c.is_alphabetic())
    })
}

/// Apaga os comentários (vira espaço, mantendo `\n`) e marca os bytes dentro de cadeias.
fn limpar(texto: &str) -> (String, Vec<bool>) {
    let b = texto.as_bytes();
    let mut out = b.to_vec();
    let mut marca = vec![false; b.len()];
    let mut i = 0;
    while i < b.len() {
        if !matches!(b[i], b'/' | b'"' | b'\'') {
            i += 1;
            continue;
        }
        if b[i..].starts_with(b"//") {
            while i < b.len() && b[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
        } else if b[i..].starts_with(b"/*") {
            while i < b.len() && !b[i..].starts_with(b"*/") {
                if b[i] != b'\n' {
                    out[i] = b' ';
                }
                i += 1;
            }
            for _ in 0..2 {
                if i < b.len() {
                    out[i] = b' ';
                    i += 1;
                }
            }
        } else if b[i..].starts_with(b"\"\"\"") || b[i..].starts_with(b"'''") {
            let fim: &[u8] = &b[i..i + 3];
            let fim = fim.to_vec();
            i += 3;
            while i < b.len() && !b[i..].starts_with(&fim) {
                marca[i] = true;
                i += 1;
            }
            i = (i + 3).min(b.len());
        } else if b[i] == b'"' || b[i] == b'\'' {
            let aspa = b[i];
            i += 1;
            while i < b.len() && b[i] != aspa && b[i] != b'\n' {
                marca[i] = true;
                if b[i] == b'\\' && i + 1 < b.len() {
                    marca[i + 1] = true;
                    i += 1;
                }
                i += 1;
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    // Só bytes ASCII de comentário viraram espaço; um caractere multibyte num comentário vira vários
    // espaços. O resultado é UTF-8 válido porque cada sequência foi trocada inteira.
    let limpo = String::from_utf8(out).unwrap_or_else(|e| {
        String::from_utf8_lossy(e.as_bytes())
            .chars()
            .map(|c| if c == '\u{fffd}' { ' ' } else { c })
            .collect()
    });
    (limpo, marca)
}

impl Arquivo {
    pub fn novo(texto: &str) -> Arquivo {
        let (limpo, em_cadeia) = limpar(texto);
        let linhas = std::iter::once(0)
            .chain(
                texto
                    .bytes()
                    .enumerate()
                    .filter(|(_, c)| *c == b'\n')
                    .map(|(i, _)| i + 1),
            )
            .collect();
        let mut a = Arquivo {
            limpo,
            em_cadeia,
            blocos: Vec::new(),
            linhas,
            parenteses: HashMap::new(),
            chamadas: HashMap::new(),
            internos: Vec::new(),
        };
        a.parenteses = a.casar_parenteses();
        a.chamadas = a.achar_chamadas();
        a.blocos = a.achar_blocos();
        a.internos = a.achar_internos();
        a
    }

    fn casar_parenteses(&self) -> HashMap<usize, usize> {
        let mut pilha = Vec::new();
        let mut m = HashMap::new();
        for (i, c) in self.limpo.bytes().enumerate() {
            if !self.em_codigo(i) {
                continue;
            }
            match c {
                b'(' => pilha.push(i),
                b')' => {
                    if let Some(a) = pilha.pop() {
                        m.insert(i, a);
                    }
                }
                _ => {}
            }
        }
        m
    }

    /// A chamada que envolve cada vírgula, numa passada: `(`, `[` e `{` empilham, qualquer fechamento
    /// desempilha.
    fn achar_chamadas(&self) -> HashMap<usize, usize> {
        let mut pilha: Vec<(usize, u8)> = Vec::new();
        let mut m = HashMap::new();
        for (i, c) in self.limpo.bytes().enumerate() {
            if !self.em_codigo(i) {
                continue;
            }
            match c {
                b'(' | b'[' | b'{' => pilha.push((i, c)),
                b')' | b']' | b'}' => {
                    pilha.pop();
                }
                b',' => {
                    if let Some(&(a, b'(')) = pilha.last() {
                        m.insert(i, a);
                    }
                }
                _ => {}
            }
        }
        m
    }

    /// Onde o bloco mais interno muda: depois de cada `{` e em cada `}`.
    fn achar_internos(&self) -> Vec<(usize, Option<usize>)> {
        let b = self.limpo.as_bytes();
        let mut v = Vec::new();
        let mut proximo = 0;
        let mut atual: Option<usize> = None;
        for (i, &c) in b.iter().enumerate() {
            if !self.em_codigo(i) {
                continue;
            }
            match c {
                b'{' => {
                    atual = Some(proximo);
                    proximo += 1;
                    v.push((i + 1, atual));
                }
                b'}' => {
                    if let Some(k) = atual {
                        atual = self.blocos[k].pai;
                        v.push((i, atual));
                    }
                }
                _ => {}
            }
        }
        v
    }

    /// O texto sem comentários (cadeias preservadas).
    pub fn limpo(&self) -> &str {
        &self.limpo
    }

    /// `true` se o byte `i` é código (fora de cadeia; comentário já virou espaço).
    pub fn em_codigo(&self, i: usize) -> bool {
        !self.em_cadeia.get(i).copied().unwrap_or(false)
    }

    /// Linha (a partir de 1) da posição `pos`.
    pub fn linha(&self, pos: usize) -> u32 {
        self.linhas.partition_point(|&s| s <= pos) as u32
    }

    /// O byte onde começa a linha de `pos`.
    pub fn inicio_da_linha(&self, pos: usize) -> usize {
        let n = self.linhas.partition_point(|&s| s <= pos);
        self.linhas[n.saturating_sub(1)]
    }

    fn achar_blocos(&self) -> Vec<Bloco> {
        let b = self.limpo.as_bytes();
        let mut pilha: Vec<usize> = Vec::new();
        let mut blocos: Vec<Bloco> = Vec::new();
        for i in 0..b.len() {
            if !self.em_codigo(i) {
                continue;
            }
            match b[i] {
                b'{' => {
                    let nomes = self.nome_antes(i);
                    let pai = pilha.last().copied();
                    let herdadas = pai.map_or(0, |p| blocos[p].marcas);
                    blocos.push(Bloco {
                        marcas: nomes.iter().fold(herdadas, |m, n| m | bit_de(n)),
                        nomes,
                        abre: i,
                        fecha: b.len(),
                        pai,
                    });
                    pilha.push(blocos.len() - 1);
                }
                b'}' => {
                    if let Some(k) = pilha.pop() {
                        blocos[k].fecha = i;
                    }
                }
                _ => {}
            }
        }
        blocos
    }

    /// Os nomes do bloco que abre em `i`.
    fn nome_antes(&self, i: usize) -> Vec<String> {
        let b = self.limpo.as_bytes();
        let mut j = i;
        while j > 0 && b[j - 1].is_ascii_whitespace() {
            j -= 1;
        }
        let mut argumento: Option<String> = None;
        if j > 0 && b[j - 1] == b')' && self.em_codigo(j - 1) {
            // O `(` que casa, fora de cadeia.
            let Some(&k) = self.parenteses.get(&(j - 1)) else {
                return Vec::new();
            };
            // Só o começo: blocos aninhados como argumentos releriam o mesmo texto a cada `{`.
            let mut teto = (j - 1).min(k + 1 + MAX_VALOR);
            while !self.limpo.is_char_boundary(teto) {
                teto -= 1;
            }
            let args = &self.limpo[k + 1..teto];
            argumento = PRIMEIRA_CADEIA
                .captures(args)
                .and_then(|c| c.get(1).or_else(|| c.get(2)))
                .map(|m| m.as_str().to_string());
            j = k;
            while j > 0 && b[j - 1].is_ascii_whitespace() {
                j -= 1;
            }
        }
        // Cadeia pontuada de identificadores terminando em `j`.
        let mut nomes = Vec::new();
        let mut fim = j;
        loop {
            let mut ini = fim;
            while ini > 0 && eh_ident(b[ini - 1]) {
                ini -= 1;
            }
            if ini == fim {
                break;
            }
            nomes.push(self.limpo[ini..fim].to_string());
            if ini > 0 && b[ini - 1] == b'.' {
                fim = ini - 1;
            } else {
                break;
            }
        }
        nomes.reverse();
        if let Some(ultimo) = nomes.last_mut()
            && CHAMADAS_COM_NOME.contains(&ultimo.as_str())
            && let Some(a) = argumento
        {
            *ultimo = a;
        }
        nomes
    }

    /// O índice do bloco mais interno que envolve `pos`.
    fn interno(&self, pos: usize) -> Option<usize> {
        let n = self.internos.partition_point(|&(p, _)| p <= pos);
        self.internos[n.checked_sub(1)?].1
    }

    /// `true` se algum bloco que envolve `pos` se chama `nome`.
    pub fn dentro_de(&self, pos: usize, nome: &str) -> bool {
        match bit_de(nome) {
            0 => self.ancestrais(pos).contains(&nome),
            bit => self
                .interno(pos)
                .is_some_and(|k| self.blocos[k].marcas & bit != 0),
        }
    }

    /// Os índices dos blocos que envolvem `pos`, do mais interno ao mais externo.
    fn envolventes(&self, pos: usize) -> Vec<usize> {
        let mut v = Vec::new();
        let mut k = self.interno(pos);
        while let Some(i) = k {
            v.push(i);
            k = self.blocos[i].pai;
        }
        v
    }

    /// As posições dos `{` dos blocos que envolvem `pos`, do mais interno ao mais externo.
    pub fn aberturas(&self, pos: usize) -> Vec<usize> {
        self.envolventes(pos)
            .into_iter()
            .map(|i| self.blocos[i].abre)
            .collect()
    }

    /// Onde fecha o bloco que abre em `abre` (o fim do texto se nunca fecha).
    pub fn fecha(&self, abre: usize) -> Option<usize> {
        let i = self.blocos.partition_point(|bl| bl.abre < abre);
        self.blocos
            .get(i)
            .filter(|bl| bl.abre == abre)
            .map(|bl| bl.fecha)
    }

    /// Os nomes dos blocos que envolvem `pos`, do mais externo ao mais interno, já achatados.
    pub fn ancestrais(&self, pos: usize) -> Vec<&str> {
        self.envolventes(pos)
            .into_iter()
            .rev()
            .flat_map(|i| self.blocos[i].nomes.iter().map(String::as_str))
            .collect()
    }

    /// A posição do `{` do bloco mais interno que envolve `pos`.
    pub fn abertura_interna(&self, pos: usize) -> Option<usize> {
        self.interno(pos).map(|i| self.blocos[i].abre)
    }

    /// As faixas `(abre, fecha)` dos blocos cujo último nome é `nome` e que estão dentro de um bloco (ou
    /// prefixo) chamado `dentro_de`, se houver.
    pub fn blocos(&self, nome: &str, dentro_de: Option<&str>) -> Vec<(usize, usize)> {
        self.blocos
            .iter()
            .filter(|bl| bl.nomes.last().is_some_and(|n| n == nome))
            .filter(|bl| {
                dentro_de.is_none_or(|d| {
                    bl.nomes[..bl.nomes.len() - 1].iter().any(|n| n == d)
                        || self.dentro_de(bl.abre, d)
                })
            })
            .map(|bl| (bl.abre, bl.fecha))
            .collect()
    }

    /// As atribuições das chaves `chaves` (e de `set<Chave>`) em código, na ordem do arquivo.
    pub fn atribuicoes(&self, chaves: &[&str]) -> Vec<Atribuicao> {
        let mut v = Vec::new();
        let b = self.limpo.as_bytes();
        let mut i = 0;
        while i < b.len() {
            // Identificadores achados à mão: a regex custa caro em arquivo grande nos builds de teste.
            if !(b[i].is_ascii_alphabetic() || b[i] == b'_') || (i > 0 && eh_ident(b[i - 1])) {
                i += 1;
                continue;
            }
            let ini = i;
            while i < b.len() && eh_ident(b[i]) {
                i += 1;
            }
            if !self.em_codigo(ini) {
                continue;
            }
            let palavra = &self.limpo[ini..i];
            let chave = chaves.iter().find(|c| {
                **c == palavra
                    || palavra.strip_prefix("set").is_some_and(|r| {
                        let mut cs = c.chars();
                        cs.next().is_some_and(|p| {
                            r.starts_with(p.to_ascii_uppercase()) && r[1..] == *cs.as_str()
                        })
                    })
            });
            let Some(chave) = chave else { continue };
            if let Some((valor, inicio_valor, entre_parenteses)) = self.valor_depois(i) {
                v.push(Atribuicao {
                    chave: (*chave).to_string(),
                    pos: ini,
                    valor,
                    inicio_valor,
                    entre_parenteses,
                });
            }
        }
        v
    }

    /// O valor atribuído a partir de `i` (logo depois da chave), com o byte onde ele começa e se veio entre
    /// parênteses, ou `None` se não é atribuição.
    fn valor_depois(&self, mut i: usize) -> Option<(Valor, usize, bool)> {
        let b = self.limpo.as_bytes();
        let espacos = |i: &mut usize| {
            while *i < b.len() && (b[*i] == b' ' || b[*i] == b'\t') {
                *i += 1;
            }
        };
        espacos(&mut i);
        let mut parenteses = false;
        let mut separador = false;
        if i < b.len() && b[i] == b'=' {
            if b.get(i + 1) == Some(&b'=') {
                return None;
            }
            i += 1;
            separador = true;
        } else if i < b.len() && b[i] == b'(' {
            i += 1;
            parenteses = true;
            separador = true;
        }
        espacos(&mut i);
        if i >= b.len() {
            return None;
        }
        let c = b[i];
        if !separador && !(c == b'"' || c == b'\'' || c.is_ascii_digit() || eh_ident(c)) {
            return None;
        }
        if matches!(c, b'\n' | b'\r' | b')' | b',' | b'.' | b'}' | b'{' | b';') {
            return None;
        }
        let inicio = i;
        let r = |v: Valor| Some((v, inicio, parenteses));
        // Onde o valor termina e o que vem depois decide se é literal simples.
        let termina_ok = |j: usize| -> bool {
            let mut k = j;
            while k < b.len() && (b[k] == b' ' || b[k] == b'\t') {
                k += 1;
            }
            k >= b.len()
                || matches!(b[k], b'\n' | b'\r' | b';' | b'}')
                || (parenteses && b[k] == b')')
        };
        if c == b'"' || c == b'\'' {
            let aspa = c;
            let ini = i + 1;
            let mut j = ini;
            while j < b.len() && self.em_cadeia[j] {
                j += 1;
            }
            if j >= b.len() || b[j] != aspa {
                return r(Valor::Expressao);
            }
            let conteudo = &self.limpo[ini..j];
            if !termina_ok(j + 1) {
                return r(Valor::Expressao);
            }
            if aspa == b'"' && interpola(conteudo) {
                return r(Valor::Interpolado);
            }
            return r(Valor::Texto(conteudo.to_string()));
        }
        let mut j = i;
        while j < b.len() && eh_ident(b[j]) {
            j += 1;
        }
        let token = &self.limpo[i..j];
        if !termina_ok(j) {
            return r(Valor::Expressao);
        }
        if let Ok(n) = token.parse::<u32>() {
            return r(Valor::Inteiro(n));
        }
        match token {
            "true" => r(Valor::Booleano(true)),
            "false" => r(Valor::Booleano(false)),
            _ => r(Valor::Expressao),
        }
    }

    /// O tipo do módulo pelos plugins aplicados: `id(...)`, `id '...'`, `alias(...)`, `apply plugin:` e
    /// `apply(plugin = ...)`. Declaração com `apply false` (a raiz que só fixa a versão) não conta. O
    /// `application` puro é o plugin da JVM, não o do Android.
    pub fn tipo(&self) -> TipoModulo {
        let mut nao_app = false;
        // Numa passada só: procurar o `apply false` e o fim da linha a cada plugin seria quadrático.
        let apply_false: Vec<(usize, usize)> = APPLY_FALSE
            .find_iter(&self.limpo)
            .map(|m| (m.start(), m.end()))
            .collect();
        let cortes: Vec<usize> = self
            .limpo
            .match_indices(['{', '}', '\n'])
            .map(|(i, _)| i)
            .collect();
        for c in PLUGIN.captures_iter(&self.limpo) {
            let m = c.get(0).expect("grupo 0");
            if !self.em_codigo(m.start()) {
                continue;
            }
            // Vale o `apply false` inteiro entre o plugin e a primeira chave ou o fim da linha.
            let corte = cortes
                .get(cortes.partition_point(|&i| i < m.end()))
                .map_or(self.limpo.len(), |&i| i);
            let proximo = apply_false.partition_point(|&(ini, _)| ini < m.end());
            if apply_false
                .get(proximo)
                .is_some_and(|&(_, fim)| fim <= corte)
            {
                continue;
            }
            let nome = c
                .get(1)
                .or_else(|| c.get(2))
                .or_else(|| c.get(3))
                .map_or("", |g| g.as_str())
                .to_ascii_lowercase();
            if nome == "application" {
                continue;
            }
            if nome.contains("application") {
                return TipoModulo::App;
            }
            if nome.contains("library")
                || nome.contains("dynamic-feature")
                || nome.contains("dynamicfeature")
                || nome == "com.android.test"
            {
                nao_app = true;
            }
        }
        if nao_app {
            TipoModulo::NaoApp
        } else {
            TipoModulo::Indefinido
        }
    }

    /// `true` se o arquivo tem um bloco `android { }` (no topo ou pontuado, como `android.buildTypes {`).
    pub fn tem_bloco_android(&self) -> bool {
        self.blocos
            .iter()
            .any(|bl| bl.pai.is_none() && bl.nomes.first().is_some_and(|n| n == "android"))
    }

    /// `true` se o lado direito da atribuição tem uma cadeia literal não vazia, sem interpolação, usada como
    /// valor: sozinha, como reserva (`?:`, `||`, `.orElse(...)`, `getOrElse { ... }`), concatenada (`+`), num
    /// ramo de `if/else`, `when` ou ternário, ou como padrão de `getProperty(chave, "lit")`. Cadeia que é a
    /// chave de uma leitura (a leitura de uma variável de ambiente, `props["x"]`) ou parte da condição não conta.
    ///
    /// `None` quando o `orcamento` do arquivo acaba antes da resposta.
    pub fn tem_literal_no_valor(&self, at: &Atribuicao, orcamento: &mut usize) -> Option<bool> {
        let b = self.limpo.as_bytes();
        let ini = at.inicio_valor;
        let teto = (ini + MAX_VALOR).min(b.len());
        let mut prof = 0i32;
        let mut i = ini;
        while i < teto {
            cobrar(orcamento, 1)?;
            if self.em_codigo(i) {
                match b[i] {
                    b'(' | b'[' | b'{' => prof += 1,
                    b')' | b']' | b'}' => {
                        prof -= 1;
                        if prof < 0 {
                            break;
                        }
                    }
                    b'\n' | b';' if prof == 0 => break,
                    b'"' | b'\'' => {
                        let aspa = b[i];
                        let mut j = i + 1;
                        while j < b.len() && self.em_cadeia[j] {
                            j += 1;
                        }
                        let fechou = j < b.len() && b[j] == aspa;
                        let conteudo = &self.limpo[i + 1..j.min(b.len())];
                        // A cadeia pode ir além do trecho lido: paga o tamanho dela.
                        cobrar(orcamento, j - i)?;
                        if fechou && !conteudo.is_empty() && !(aspa == b'"' && interpola(conteudo))
                        {
                            if self.antes_e_valor(ini, i) {
                                return Some(true);
                            }
                            let (concatena, espacos) = self.depois_concatena(j + 1);
                            cobrar(orcamento, espacos)?;
                            if concatena {
                                return Some(true);
                            }
                        }
                        i = j + 1;
                        continue;
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        Some(false)
    }

    /// `true` se o que vem antes de `q` (dentro do valor, que começa em `ini`) faz da cadeia um valor:
    /// início do valor; reserva (`?:`, `||`, `.orElse(`, `getOrElse {`); concatenação (`+`); ramo de
    /// `if (…) "lit"`, `else "lit"`, `-> "lit"` (`when`) ou do ternário (`? "lit"`, `: "lit"`); ou o padrão de
    /// `getProperty(chave, "lit")`.
    fn antes_e_valor(&self, ini: usize, q: usize) -> bool {
        let b = self.limpo.as_bytes();
        let mut k = q;
        while k > ini && b[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        if k <= ini {
            return true;
        }
        let antes = &self.limpo[ini..k];
        if antes.ends_with("?:")
            || antes.ends_with("||")
            || antes.ends_with('+')
            || antes.ends_with("->")
            || antes.ends_with('?')
            || antes.ends_with(':')
        {
            return true;
        }
        if self.identificador_antes(ini, k) == "else" {
            return true;
        }
        match b[k - 1] {
            // `if (cond) "lit"`: o `(` que casa vem depois de `if`.
            b')' => self
                .parenteses
                .get(&(k - 1))
                .is_some_and(|&abre| abre >= ini && self.identificador_antes(ini, abre) == "if"),
            // Segundo argumento de `getProperty(chave, "lit")` e afins.
            b',' => self.abre_da_chamada(ini, k - 1).is_some_and(|abre| {
                matches!(
                    self.identificador_antes(ini, abre),
                    "getProperty" | "getOrDefault"
                )
            }),
            b'(' | b'{' => {
                let abre = k - 1;
                let nome = self.identificador_antes(ini, abre);
                match nome {
                    "orElse" | "getOrElse" | "getOrDefault" | "else" => true,
                    "" if b[abre] == b'{' => {
                        // `-> { "lit" }`
                        self.limpo[ini..abre].trim_end().ends_with("->")
                    }
                    // Parêntese de agrupamento: vale o que vem antes dele.
                    "" => self.antes_e_valor(ini, abre),
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// O identificador que termina em `fim` (ignorando espaços antes de `fim`), dentro de `[ini, fim)`.
    fn identificador_antes(&self, ini: usize, fim: usize) -> &str {
        let b = self.limpo.as_bytes();
        let mut j = fim;
        while j > ini && b[j - 1].is_ascii_whitespace() {
            j -= 1;
        }
        let mut s = j;
        while s > ini && eh_ident(b[s - 1]) {
            s -= 1;
        }
        &self.limpo[s..j]
    }

    /// O `(` da chamada que envolve a vírgula em `pos`, se estiver em `[ini, pos)`.
    fn abre_da_chamada(&self, ini: usize, pos: usize) -> Option<usize> {
        self.chamadas.get(&pos).copied().filter(|&a| a >= ini)
    }

    /// Se depois de `j` (fim da cadeia) vem um `+`, e quantos espaços foram pulados até lá.
    fn depois_concatena(&self, j: usize) -> (bool, usize) {
        let resto = &self.limpo[j.min(self.limpo.len())..];
        let depois = resto.trim_start_matches([' ', '\t']);
        (depois.starts_with('+'), resto.len() - depois.len())
    }
}

static PRIMEIRA_CADEIA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""([^"]*)"|'([^']*)'"#).expect("regex fixa"));
static PLUGIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\bid\s*\(?\s*["']([^"'\n]+)["']|\balias\s*\(\s*([A-Za-z0-9_.\-]+)\s*\)|\bplugin\s*[:=]\s*["']([^"'\n]+)["']"#,
    )
    .expect("regex fixa")
});
static APPLY_FALSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bapply\s*\(?\s*false\b").expect("regex fixa"));

/// O `targetSdk` de um arquivo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sdk {
    /// O menor literal declarado (vários sabores), com a posição dele.
    Literal(u32, usize),
    /// Há declaração que não é literal (variável, catálogo): posição da primeira.
    NaoResolvido(usize),
    Ausente,
}

/// As chaves de `targetSdk`.
pub const CHAVES_TARGET: &[&str] = &["targetSdk", "targetSdkVersion"];

/// Blocos cujo `targetSdk` não é o do app (o do lint e o dos testes).
const BLOCOS_FORA_DO_TARGET: &[&str] = &["lint", "lintOptions", "testOptions"];

/// As atribuições de `targetSdk` do app: fora de `lint {}`, `lintOptions {}` e `testOptions {}`.
pub fn atribuicoes_de_target(a: &Arquivo) -> Vec<Atribuicao> {
    a.atribuicoes(CHAVES_TARGET)
        .into_iter()
        .filter(|at| !BLOCOS_FORA_DO_TARGET.iter().any(|n| a.dentro_de(at.pos, n)))
        .collect()
}

/// O `targetSdk` do arquivo: o menor literal, ou `NaoResolvido` se alguma declaração não é literal.
pub fn target_sdk(a: &Arquivo) -> Sdk {
    let mut menor: Option<(u32, usize)> = None;
    for at in atribuicoes_de_target(a) {
        let n = match &at.valor {
            Valor::Inteiro(n) => Some(*n),
            Valor::Texto(t) => t.trim().parse::<u32>().ok(),
            _ => None,
        };
        match n {
            Some(n) => {
                if menor.is_none_or(|(m, _)| n < m) {
                    menor = Some((n, at.pos));
                }
            }
            None => return Sdk::NaoResolvido(at.pos),
        }
    }
    menor.map_or(Sdk::Ausente, |(n, p)| Sdk::Literal(n, p))
}

#[cfg(test)]
mod testes {
    use super::*;

    /// Muitos plugins numa linha só: o `tipo` não pode reler o resto da linha a cada um.
    #[test]
    fn tipo_nao_e_quadratico_com_muitos_plugins_numa_linha() {
        let a = Arquivo::novo(&"id(\"a\") ".repeat(8000));
        let ini = std::time::Instant::now();
        assert_eq!(a.tipo(), TipoModulo::Indefinido);
        assert!(ini.elapsed().as_secs() < 3, "{:?}", ini.elapsed());
    }

    /// `apply false` vale só na linha do plugin e antes de uma chave.
    #[test]
    fn apply_false_so_na_mesma_linha_e_antes_de_chave() {
        let tipo = |t: &str| Arquivo::novo(t).tipo();
        let id = "id(\"com.android.application\")";
        for resto in [
            " apply false",
            " version \"1\" apply(false)",
            " apply false {}",
        ] {
            assert_eq!(
                tipo(&format!("{id}{resto}\n")),
                TipoModulo::Indefinido,
                "{resto}"
            );
        }
        for resto in [
            "\napply false",
            " apply\nfalse",
            " { } apply false",
            " } apply false",
        ] {
            assert_eq!(tipo(&format!("{id}{resto}\n")), TipoModulo::App, "{resto}");
        }
    }

    #[test]
    fn blocos_com_nome() {
        let a = Arquivo::novo(
            "android {\n buildTypes {\n  getByName(\"release\") {\n   x = 1\n  }\n }\n}\n",
        );
        let pos = a.limpo().find("x =").unwrap();
        assert_eq!(a.ancestrais(pos), vec!["android", "buildTypes", "release"]);
        assert_eq!(a.blocos("release", Some("buildTypes")).len(), 1);
    }

    #[test]
    fn atribuicoes_e_valores() {
        let a = Arquivo::novo(
            "a = false\nb true\nc(12)\nsetD(\"x\")\ne = \"$y\"\nf = g.h\nif (a == b) {}\n// a = true\n",
        );
        let v = a.atribuicoes(&["a", "b", "c", "d", "e", "f"]);
        let par: Vec<(&str, &Valor)> = v.iter().map(|x| (x.chave.as_str(), &x.valor)).collect();
        assert_eq!(
            par,
            vec![
                ("a", &Valor::Booleano(false)),
                ("b", &Valor::Booleano(true)),
                ("c", &Valor::Inteiro(12)),
                ("d", &Valor::Texto("x".into())),
                ("e", &Valor::Interpolado),
                ("f", &Valor::Expressao),
            ]
        );
    }
}
