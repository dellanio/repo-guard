//! Antes de ler um script do Gradle: apaga o que o leitor de blocos não modela, para que nada disso abra um
//! comentário ou uma cadeia que esconda o resto. O texto sai com o mesmo tamanho e as mesmas quebras de
//! linha.
//!
//! São apagados os comentários (no Kotlin eles se aninham), as cadeias `/…/` e `$/…/$` do Groovy, o miolo
//! das cadeias de três aspas e o nome entre crases com aspas, barra, chave ou parêntese; dentro de um
//! `${…}`, as aspas e as barras viram `_`. `None`: não dá para saber onde uma cadeia acaba ou se uma `/` é divisão.

/// `${…}` dentro de `${…}`, por cadeia ou por `/…/`, no máximo: toda recursão do passo passa por um.
const MAX_ANINHAMENTO: usize = 32;

/// Depois destas palavras uma `/` abre uma cadeia; depois de qualquer outro nome, é divisão.
const PALAVRAS: &[&str] = &["assert", "case", "else", "in", "return", "throw", "yield"];

/// O último sinal de código antes do ponto.
#[derive(Clone, Copy, PartialEq)]
enum Antes {
    /// Começo, operador, `(`, `{`, `,` e afins: ali só começa um valor.
    Operador,
    /// Nome, número, `)`, `]`, `}` ou cadeia: ali `/` divide.
    Valor,
}

struct Mascara<'a> {
    b: &'a [u8],
    saida: Vec<u8>,
    kotlin: bool,
    /// Até aqui a linha já foi vista sem aspas nem comentário.
    linha_limpa_ate: usize,
    /// Daqui em diante nenhuma `/` fecha.
    sem_barra_desde: usize,
}

fn e_de_nome(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || !c.is_ascii()
}

impl Mascara<'_> {
    fn apagar(&mut self, ini: usize, fim: usize) {
        for i in ini..fim.min(self.saida.len()) {
            if !matches!(self.saida[i], b'\n' | b'\r') {
                self.saida[i] = b' ';
            }
        }
    }

    /// `nome({ … })` é o mesmo que `nome { … }`: sem os parênteses, o bloco tem o nome de quem o recebe.
    fn sem_parenteses(&mut self, abre: usize, fecha: usize) {
        let antes = self.b[..abre].last().is_some_and(|&c| e_de_nome(c));
        let chave = self.saida[abre..fecha]
            .iter()
            .rev()
            .find(|c| !c.is_ascii_whitespace())
            == Some(&b'}');
        if antes && chave {
            self.saida[abre] = b' ';
            self.saida[fecha] = b' ';
        }
    }

    /// No miolo de um `${…}`: as aspas e as barras saem, os nomes ficam.
    fn neutralizar(&mut self, ini: usize, fim: usize) {
        for i in ini..fim.min(self.saida.len()) {
            if matches!(self.saida[i], b'"' | b'\'' | b'`' | b'/') {
                self.saida[i] = b'_';
            }
        }
    }

    /// `true` se o resto da linha, a partir de `ini`, traz aspas ou marcas de comentário.
    fn linha_ambigua(&mut self, ini: usize) -> bool {
        if ini < self.linha_limpa_ate {
            return false;
        }
        let resto = &self.b[ini..];
        let fim = resto
            .iter()
            .position(|&c| c == b'\n')
            .unwrap_or(resto.len());
        let l = &resto[..fim];
        let ambigua = l.iter().any(|c| matches!(c, b'"' | b'\'' | b'`'))
            || l.windows(2).any(|w| w == b"//" || w == b"/*");
        if !ambigua {
            self.linha_limpa_ate = ini + fim;
        }
        ambigua
    }

    fn comeca(&self, i: usize, com: &[u8]) -> bool {
        self.b[i..].starts_with(com)
    }

    /// Código a partir de `i`. Com `interpolado`, para depois da `}` que fecha o `${`.
    fn codigo(&mut self, mut i: usize, interpolado: bool, nivel: usize) -> Option<usize> {
        if nivel >= MAX_ANINHAMENTO {
            return None;
        }
        let mut antes = Antes::Operador;
        // Houve um valor na linha de cima: uma `/` no começo desta pode continuá-lo.
        let mut valor_acima = false;
        let mut chaves = 0usize;
        // Cada `(` aberto e se o primeiro sinal dentro dele é `{`.
        let mut parenteses: Vec<(usize, bool)> = Vec::new();
        while i < self.b.len() {
            let c = self.b[i];
            if c == b'\n' {
                valor_acima |= antes == Antes::Valor;
                antes = Antes::Operador;
                i += 1;
                continue;
            }
            if c.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if self.comeca(i, b"//") {
                let fim = self.b[i..]
                    .iter()
                    .position(|&x| x == b'\n')
                    .map_or(self.b.len(), |n| i + n);
                self.apagar(i, fim);
                i = fim;
                continue;
            }
            if self.comeca(i, b"/*") {
                i = self.comentario(i)?;
                continue;
            }
            let continua = std::mem::take(&mut valor_acima);
            match c {
                b'"' | b'\'' => {
                    i = self.cadeia(i, nivel)?;
                    antes = Antes::Valor;
                    continue;
                }
                b'`' => {
                    i = self.crases(i);
                    antes = Antes::Valor;
                    continue;
                }
                b'/' if !self.kotlin => {
                    if antes == Antes::Operador {
                        // No começo da linha, depois de um valor, pode ser a continuação da conta.
                        if continua && self.linha_ambigua(i + 1) {
                            return None;
                        }
                        if let Some(fim) = self.barras(i, nivel)? {
                            i = fim;
                            antes = Antes::Valor;
                            continue;
                        }
                    } else {
                        // `println /x/`: um argumento sem parênteses, e não uma conta.
                        let solto = i > 0
                            && self.b[i - 1].is_ascii_whitespace()
                            && !matches!(self.b.get(i + 1), Some(b' ' | b'\t' | b'='));
                        if solto && self.linha_ambigua(i + 1) {
                            return None;
                        }
                    }
                    antes = Antes::Operador;
                }
                b'$' if !self.kotlin && self.comeca(i, b"$/") => {
                    i = self.barra_com_dolar(i)?;
                    antes = Antes::Valor;
                    continue;
                }
                b'{' => {
                    chaves += 1;
                    antes = Antes::Operador;
                }
                b'}' => {
                    if interpolado && chaves == 0 {
                        return Some(i + 1);
                    }
                    chaves = chaves.saturating_sub(1);
                    antes = Antes::Valor;
                }
                b'(' => {
                    let chave =
                        self.b[i + 1..].iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{');
                    parenteses.push((i, chave));
                    antes = Antes::Operador;
                }
                b')' => {
                    if let Some((abre, true)) = parenteses.pop() {
                        self.sem_parenteses(abre, i);
                    }
                    antes = Antes::Valor;
                }
                b']' => antes = Antes::Valor,
                _ if e_de_nome(c) => {
                    let fim = self.b[i..]
                        .iter()
                        .position(|&x| !e_de_nome(x))
                        .map_or(self.b.len(), |n| i + n);
                    let palavra = PALAVRAS.iter().any(|p| p.as_bytes() == &self.b[i..fim]);
                    antes = if palavra {
                        Antes::Operador
                    } else {
                        Antes::Valor
                    };
                    i = fim;
                    continue;
                }
                _ => antes = Antes::Operador,
            }
            i += 1;
        }
        (!interpolado).then_some(i)
    }

    fn comentario(&mut self, ini: usize) -> Option<usize> {
        let mut i = ini + 2;
        let mut nivel = 1usize;
        while i < self.b.len() {
            if self.comeca(i, b"*/") {
                i += 2;
                nivel -= 1;
                if nivel == 0 {
                    self.apagar(ini, i);
                    return Some(i);
                }
            } else if self.kotlin && self.comeca(i, b"/*") {
                nivel += 1;
                i += 2;
            } else {
                i += 1;
            }
        }
        None
    }

    /// Uma cadeia entre aspas, simples ou triplas; devolve onde ela acaba.
    fn cadeia(&mut self, ini: usize, nivel: usize) -> Option<usize> {
        let aspa = self.b[ini];
        let tripla = self.comeca(ini, &[aspa; 3]);
        let interpola = aspa == b'"';
        // A cadeia crua do Kotlin não tem escapes.
        let escapa = !(tripla && self.kotlin);
        let mut i = ini + if tripla { 3 } else { 1 };
        let dentro = i;
        while i < self.b.len() {
            let c = self.b[i];
            if c == b'\\' && escapa {
                i += 2;
                continue;
            }
            if c == aspa && !tripla {
                return Some(i + 1);
            }
            if c == aspa && self.comeca(i, &[aspa; 3]) {
                // Numa cadeia crua, as três aspas que fecham são as últimas da sequência.
                let mut fim = i + 3;
                while self.kotlin && self.b.get(fim) == Some(&aspa) {
                    fim += 1;
                }
                self.apagar(dentro, fim - 3);
                return Some(fim);
            }
            if c == b'\n' && !tripla {
                return None;
            }
            if interpola && self.comeca(i, b"${") {
                let miolo = i + 2;
                let fim = self.codigo(miolo, true, nivel + 1)?;
                if !tripla {
                    self.neutralizar(miolo, fim - 1);
                }
                i = fim;
                continue;
            }
            i += 1;
        }
        None
    }

    /// `/…/` do Groovy; pode ter várias linhas. `Some(None)`: não fecha e não esconde nada, é só uma `/`.
    fn barras(&mut self, ini: usize, nivel: usize) -> Option<Option<usize>> {
        let mut i = if ini >= self.sem_barra_desde {
            self.b.len()
        } else {
            ini + 1
        };
        while i < self.b.len() {
            if self.comeca(i, b"\\/") {
                i += 2;
                continue;
            }
            if self.b[i] == b'/' {
                self.apagar(ini, i + 1);
                return Some(Some(i + 1));
            }
            if self.comeca(i, b"${") {
                i = self.codigo(i + 2, true, nivel + 1)?;
                continue;
            }
            i += 1;
        }
        self.sem_barra_desde = self.sem_barra_desde.min(ini);
        if self.linha_ambigua(ini + 1) {
            None
        } else {
            Some(None)
        }
    }

    /// `$/…/$`, em que `$$` e `$/` são os escapes.
    fn barra_com_dolar(&mut self, ini: usize) -> Option<usize> {
        let mut i = ini + 2;
        while i < self.b.len() {
            if self.comeca(i, b"$$") || self.comeca(i, b"$/") {
                i += 2;
            } else if self.comeca(i, b"/$") {
                self.apagar(ini, i + 2);
                return Some(i + 2);
            } else {
                i += 1;
            }
        }
        None
    }

    /// Um nome entre crases: fica como está, a não ser que traga aspas, barra, chave ou parêntese.
    fn crases(&mut self, ini: usize) -> usize {
        let fim = self.b[ini + 1..]
            .iter()
            .position(|&c| c == b'`' || c == b'\n')
            .map(|n| ini + 1 + n);
        let Some(fim) = fim.filter(|&f| self.b[f] == b'`') else {
            return ini + 1;
        };
        let sinais = b"\"'/{}()";
        if self.b[ini + 1..fim].iter().any(|c| sinais.contains(c)) {
            self.apagar(ini + 1, fim);
        }
        fim + 1
    }
}

/// `configure<PublishingExtension>` é o bloco `publishing`.
fn publicacao_tipada(texto: &mut String) {
    const TIPADA: &str = "configure<PublishingExtension>";
    let troca = format!("{:<largura$}", "publishing", largura = TIPADA.len());
    if texto.contains(TIPADA) {
        *texto = texto.replace(TIPADA, &troca);
    }
}

pub(super) fn mascarar(texto: &str, kotlin: bool) -> Option<String> {
    let mut m = Mascara {
        b: texto.as_bytes(),
        saida: texto.as_bytes().to_vec(),
        kotlin,
        linha_limpa_ate: 0,
        sem_barra_desde: usize::MAX,
    };
    // A primeira linha de um script executável.
    let ini = if texto.starts_with("#!") {
        let fim = texto.find('\n').unwrap_or(texto.len());
        m.apagar(0, fim);
        fim
    } else {
        0
    };
    m.codigo(ini, false, 0)?;
    // Só bytes ASCII e sequências inteiras são apagados.
    let mut saida = String::from_utf8_lossy(&m.saida).into_owned();
    publicacao_tipada(&mut saida);
    Some(saida)
}
