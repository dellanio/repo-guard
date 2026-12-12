//! Copyleft forte numa expressão de licença SPDX (`AND`, `OR`, `WITH`, parênteses e `+`), para a regra
//! `licenses.incompatible-dependency`.
//!
//! Uma alternativa de `OR` que tem copyleft forte não obriga a dependência: quem usa pode escolher outra.
//! Por isso a expressão só conta se **toda** alternativa de `OR` contiver copyleft forte (`AND` basta uma
//! parte). `LGPL` não é copyleft forte.

use super::spdx::{Expressao, analisar};

/// Copyleft forte: `GPL-2.0*`, `GPL-3.0*`, `AGPL-1.0*`, `AGPL-3.0*`, `GPL`/`AGPL` sem versão, ou uma
/// grafia comum fora do SPDX ([`grafia_de_gpl`]). Sem diferenciar maiúsculas.
fn id_de_copyleft_forte(id: &str) -> bool {
    let id = id.to_ascii_uppercase();
    matches!(id.as_str(), "GPL" | "AGPL")
        || ["GPL-2.0", "GPL-3.0", "AGPL-1.0", "AGPL-3.0"]
            .iter()
            .any(|p| id.starts_with(p))
        || grafia_de_gpl(&id)
}

/// As grafias de GPL que o npm aceita (com aviso) e pacotes antigos usam: `GPLv2`, `GPLv3`, `GPL-2`,
/// `GPL-3`, `GPL2`, `GPL3` e `AGPLv3` (também com `.0`), com ou sem `-or-later` (o `+` o parser já tirou).
/// `id` já em maiúsculas. `LGPL` não começa por `GPL`: fica de fora.
fn grafia_de_gpl(id: &str) -> bool {
    let id = id.strip_suffix("-OR-LATER").unwrap_or(id);
    let (versoes, resto): (&[&str], &str) = if let Some(r) = id.strip_prefix("AGPL") {
        (&["3"], r)
    } else if let Some(r) = id.strip_prefix("GPL") {
        (&["2", "3"], r)
    } else {
        return false;
    };
    let resto = resto
        .strip_prefix('V')
        .or_else(|| resto.strip_prefix('-'))
        .unwrap_or(resto);
    let resto = resto.strip_suffix(".0").unwrap_or(resto);
    versoes.contains(&resto)
}

/// Forte se **toda** alternativa de `OR` é forte; num `AND` basta uma parte. A profundidade é limitada
/// pelo parser ([`super::spdx::MAX_ANINHAMENTO`]).
fn forte(e: &Expressao) -> bool {
    match e {
        Expressao::Licenca(id) => id_de_copyleft_forte(id),
        Expressao::E(v) => v.iter().any(forte),
        Expressao::Ou(v) => v.iter().all(forte),
    }
}

/// `Some(true)` se **toda** alternativa de `OR` da expressão contém copyleft forte, `Some(false)` se
/// alguma não contém, `None` se a expressão não faz parse (vazia, parêntese aberto, texto livre,
/// aninhamento demais).
pub fn copyleft_forte(expr: &str) -> Option<bool> {
    analisar(expr).map(|e| forte(&e))
}
