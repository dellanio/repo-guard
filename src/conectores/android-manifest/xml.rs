//! Leitor XML mínimo, puro Rust, para manifestos Android e `network_security_config.xml`.
//!
//! Só o que esses arquivos usam: elementos, atributos (com a linha de cada um), comentários, instruções de
//! processamento, `<!DOCTYPE>` sem subconjunto interno, CDATA e as cinco entidades predefinidas mais as
//! numéricas. Texto entre elementos é descartado. Qualquer coisa fora disso (tag não fechada, fechamento que
//! não casa, entidade desconhecida, DTD interno) é erro: quem chama transforma em `not_verified`.

/// Um elemento com os atributos em ordem e os filhos.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Elemento {
    /// Nome qualificado como escrito (`activity`, `android:name` fica nos atributos).
    pub nome: String,
    /// Linha (a partir de 1) do `<` que abre o elemento.
    pub linha: u32,
    /// `(nome qualificado, valor já decodificado, linha do nome do atributo)`.
    pub atributos: Vec<(String, String, u32)>,
    pub filhos: Vec<Elemento>,
}

impl Elemento {
    /// O valor do atributo de nome qualificado `nome`.
    pub fn atributo(&self, nome: &str) -> Option<&str> {
        self.atributos
            .iter()
            .find(|(n, _, _)| n == nome)
            .map(|(_, v, _)| v.as_str())
    }

    /// A linha do atributo `nome`, ou a do elemento.
    pub fn linha_de(&self, nome: &str) -> u32 {
        self.atributos
            .iter()
            .find(|(n, _, _)| n == nome)
            .map_or(self.linha, |(_, _, l)| *l)
    }

    /// Os filhos diretos de nome `nome`.
    pub fn filhos_de<'a>(&'a self, nome: &'a str) -> impl Iterator<Item = &'a Elemento> + 'a {
        self.filhos.iter().filter(move |f| f.nome == nome)
    }
}

/// O erro, sem trecho do arquivo (o texto pode ser dado do repositório).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErroXml;

struct Leitor<'a> {
    b: &'a [u8],
    i: usize,
    linha: u32,
}

impl Leitor<'_> {
    fn fim(&self) -> bool {
        self.i >= self.b.len()
    }

    fn ve(&self, s: &str) -> bool {
        self.b[self.i..].starts_with(s.as_bytes())
    }

    fn avanca(&mut self, n: usize) {
        for _ in 0..n {
            if self.i < self.b.len() {
                if self.b[self.i] == b'\n' {
                    self.linha += 1;
                }
                self.i += 1;
            }
        }
    }

    /// Avança até depois de `fim`; erro se não houver.
    fn pula_ate(&mut self, fim: &str) -> Result<(), ErroXml> {
        while !self.fim() {
            if self.ve(fim) {
                self.avanca(fim.len());
                return Ok(());
            }
            self.avanca(1);
        }
        Err(ErroXml)
    }

    fn espacos(&mut self) {
        while !self.fim() && self.b[self.i].is_ascii_whitespace() {
            self.avanca(1);
        }
    }

    fn nome(&mut self) -> Result<String, ErroXml> {
        let ini = self.i;
        while !self.fim() {
            let c = self.b[self.i];
            if c.is_ascii_whitespace() || matches!(c, b'=' | b'>' | b'/' | b'<' | b'"' | b'\'') {
                break;
            }
            self.avanca(1);
        }
        if self.i == ini {
            return Err(ErroXml);
        }
        String::from_utf8(self.b[ini..self.i].to_vec()).map_err(|_| ErroXml)
    }

    /// Pula comentários, instruções de processamento, DOCTYPE, CDATA e texto até o próximo `<` de
    /// elemento (abertura ou fechamento). Devolve `false` no fim do arquivo.
    fn ate_tag(&mut self) -> Result<bool, ErroXml> {
        loop {
            while !self.fim() && self.b[self.i] != b'<' {
                self.avanca(1);
            }
            if self.fim() {
                return Ok(false);
            }
            if self.ve("<!--") {
                self.pula_ate("-->")?;
            } else if self.ve("<?") {
                self.pula_ate("?>")?;
            } else if self.ve("<![CDATA[") {
                self.pula_ate("]]>")?;
            } else if self.ve("<!") {
                // DOCTYPE sem subconjunto interno: `[` declararia entidades que não lemos.
                let ini = self.i;
                self.pula_ate(">")?;
                if self.b[ini..self.i].contains(&b'[') {
                    return Err(ErroXml);
                }
            } else {
                return Ok(true);
            }
        }
    }

    fn valor(&mut self) -> Result<String, ErroXml> {
        let aspa = *self.b.get(self.i).ok_or(ErroXml)?;
        if aspa != b'"' && aspa != b'\'' {
            return Err(ErroXml);
        }
        self.avanca(1);
        let ini = self.i;
        while !self.fim() && self.b[self.i] != aspa {
            if self.b[self.i] == b'<' {
                return Err(ErroXml);
            }
            self.avanca(1);
        }
        if self.fim() {
            return Err(ErroXml);
        }
        let bruto = std::str::from_utf8(&self.b[ini..self.i]).map_err(|_| ErroXml)?;
        self.avanca(1);
        decodificar(bruto)
    }

    /// Lê um elemento a partir do `<` de abertura, com os filhos.
    fn elemento(&mut self, profundidade: usize) -> Result<Elemento, ErroXml> {
        if profundidade > 200 {
            return Err(ErroXml);
        }
        let linha = self.linha;
        self.avanca(1);
        let nome = self.nome()?;
        let mut e = Elemento {
            nome,
            linha,
            ..Default::default()
        };
        loop {
            self.espacos();
            if self.fim() {
                return Err(ErroXml);
            }
            if self.ve("/>") {
                self.avanca(2);
                return Ok(e);
            }
            if self.ve(">") {
                self.avanca(1);
                break;
            }
            let linha_attr = self.linha;
            let n = self.nome()?;
            self.espacos();
            if !self.ve("=") {
                return Err(ErroXml);
            }
            self.avanca(1);
            self.espacos();
            let v = self.valor()?;
            e.atributos.push((n, v, linha_attr));
        }
        loop {
            if !self.ate_tag()? {
                return Err(ErroXml);
            }
            if self.ve("</") {
                self.avanca(2);
                let fecha = self.nome()?;
                self.espacos();
                if fecha != e.nome || !self.ve(">") {
                    return Err(ErroXml);
                }
                self.avanca(1);
                return Ok(e);
            }
            e.filhos.push(self.elemento(profundidade + 1)?);
        }
    }
}

fn decodificar(s: &str) -> Result<String, ErroXml> {
    if !s.contains('&') {
        return Ok(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut resto = s;
    while let Some(p) = resto.find('&') {
        out.push_str(&resto[..p]);
        let depois = &resto[p + 1..];
        let fim = depois.find(';').ok_or(ErroXml)?;
        let ent = &depois[..fim];
        let c = match ent {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let n = if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                    u32::from_str_radix(h, 16).map_err(|_| ErroXml)?
                } else if let Some(d) = ent.strip_prefix('#') {
                    d.parse::<u32>().map_err(|_| ErroXml)?
                } else {
                    return Err(ErroXml);
                };
                char::from_u32(n).ok_or(ErroXml)?
            }
        };
        out.push(c);
        resto = &depois[fim + 1..];
    }
    out.push_str(resto);
    Ok(out)
}

/// Lê o documento e devolve o elemento raiz. Erro se não houver raiz ou houver outro elemento depois.
pub fn ler(texto: &str) -> Result<Elemento, ErroXml> {
    let texto = texto.strip_prefix('\u{feff}').unwrap_or(texto);
    let mut l = Leitor {
        b: texto.as_bytes(),
        i: 0,
        linha: 1,
    };
    if !l.ate_tag()? || l.ve("</") {
        return Err(ErroXml);
    }
    let raiz = l.elemento(0)?;
    if l.ate_tag()? {
        return Err(ErroXml);
    }
    Ok(raiz)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn le_elementos_atributos_e_linhas() {
        let x = "<?xml version=\"1.0\"?>\n<!-- c -->\n<a x=\"1\"\n  y='&amp;&#65;'>\n<b/><![CDATA[<z>]]>\n<c k=\"v\"></c></a>\n";
        let r = ler(x).unwrap();
        assert_eq!(r.nome, "a");
        assert_eq!(r.linha, 3);
        assert_eq!(r.atributo("y"), Some("&A"));
        assert_eq!(r.linha_de("y"), 4);
        assert_eq!(r.filhos.len(), 2);
        assert_eq!(r.filhos[1].atributo("k"), Some("v"));
    }

    #[test]
    fn recusa_xml_quebrado() {
        for x in [
            "",
            "<a>",
            "<a></b>",
            "<a x=1/>",
            "<a x=\"&foo;\"/>",
            "<a/><b/>",
            "<!DOCTYPE a [<!ENTITY e \"x\">]><a/>",
            "<a x=\"1\"</a>",
        ] {
            assert_eq!(ler(x), Err(ErroXml), "{x}");
        }
    }
}
