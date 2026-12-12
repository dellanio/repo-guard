//! Copyleft forte numa expressão de licença SPDX (`AND`, `OR`, `WITH`, parênteses e `+`), para a regra
//! `licenses.incompatible-dependency`.
//!
//! Uma alternativa de `OR` que tem copyleft forte não obriga a dependência: quem usa pode escolher outra.
//! Por isso a expressão só conta se **toda** alternativa de `OR` contiver copyleft forte (`AND` basta uma
//! parte). `LGPL` não é copyleft forte.

use super::spdx::{Tok, id_valido, tokens};

/// Copyleft forte: `GPL-2.0*`, `GPL-3.0*`, `AGPL-1.0*`, `AGPL-3.0*`, ou `GPL`/`AGPL` sem versão.
fn id_de_copyleft_forte(id: &str) -> bool {
    let id = id.to_ascii_uppercase();
    matches!(id.as_str(), "GPL" | "AGPL")
        || ["GPL-2.0", "GPL-3.0", "AGPL-1.0", "AGPL-3.0"]
            .iter()
            .any(|p| id.starts_with(p))
}

struct Analise<'a> {
    t: Vec<Tok<'a>>,
    i: usize,
}

impl Analise<'_> {
    /// `OR`: forte se todas as alternativas são fortes.
    fn expressao(&mut self) -> Option<bool> {
        let mut forte = self.termo()?;
        while self.t.get(self.i) == Some(&Tok::Ou) {
            self.i += 1;
            let outro = self.termo()?;
            forte = forte && outro;
        }
        Some(forte)
    }

    /// `AND`: forte se alguma parte é forte.
    fn termo(&mut self) -> Option<bool> {
        let mut forte = self.fator()?;
        while self.t.get(self.i) == Some(&Tok::E) {
            self.i += 1;
            let outro = self.fator()?;
            forte = forte || outro;
        }
        Some(forte)
    }

    fn fator(&mut self) -> Option<bool> {
        match self.t.get(self.i)? {
            Tok::Abre => {
                self.i += 1;
                let forte = self.expressao()?;
                if self.t.get(self.i) != Some(&Tok::Fecha) {
                    return None;
                }
                self.i += 1;
                Some(forte)
            }
            Tok::Id(p) if id_valido(p) => {
                let forte = id_de_copyleft_forte(p.strip_suffix('+').unwrap_or(p));
                self.i += 1;
                if self.t.get(self.i) == Some(&Tok::Com) {
                    self.i += 1;
                    match self.t.get(self.i)? {
                        Tok::Id(e) if id_valido(e) => self.i += 1,
                        _ => return None,
                    }
                }
                Some(forte)
            }
            _ => None,
        }
    }
}

/// `Some(true)` se **toda** alternativa de `OR` da expressão contém copyleft forte, `Some(false)` se
/// alguma não contém, `None` se a expressão não faz parse (vazia, parêntese aberto, texto livre).
pub fn copyleft_forte(expr: &str) -> Option<bool> {
    let mut a = Analise {
        t: tokens(expr),
        i: 0,
    };
    let forte = a.expressao()?;
    (a.i == a.t.len()).then_some(forte)
}
