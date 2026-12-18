//! Copyleft forte numa expressão de licença SPDX (`AND`, `OR`, `WITH`, parênteses e `+`), para a regra
//! `licenses.incompatible-dependency`.
//!
//! Uma alternativa de `OR` que tem copyleft forte não obriga a dependência: quem usa pode escolher outra.
//! Por isso a expressão só conta se **toda** alternativa de `OR` contiver copyleft forte (`AND` basta uma
//! parte). `LGPL` não é copyleft forte.
//!
//! Um id que não é da lista do SPDX, nem `LicenseRef-*`, nem grafia conhecida de GPL/LGPL, é
//! desconhecido: pode ser qualquer coisa, então não conta como alternativa permissiva. Se o resultado
//! depende dele, a expressão fica sem leitura (falha fechada).

use super::spdx::{Expressao, analisar, id_de_licenca_spdx};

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

/// As grafias de LGPL fora do SPDX (`LGPLv2`, `LGPL-2.1`, `LGPL3`, com `.0` ou `-or-later`): conhecidas
/// e sem copyleft forte. `id` já em maiúsculas.
fn grafia_de_lgpl(id: &str) -> bool {
    let id = id.strip_suffix("-OR-LATER").unwrap_or(id);
    let Some(resto) = id.strip_prefix("LGPL") else {
        return false;
    };
    let resto = resto
        .strip_prefix('V')
        .or_else(|| resto.strip_prefix('-'))
        .unwrap_or(resto);
    let resto = resto.strip_suffix(".0").unwrap_or(resto);
    ["2", "2.1", "3"].contains(&resto)
}

/// `Some(true)` copyleft forte, `Some(false)` licença conhecida sem copyleft forte, `None` id
/// desconhecido.
fn licenca(id: &str) -> Option<bool> {
    if id_de_copyleft_forte(id) {
        Some(true)
    } else if id_de_licenca_spdx(id) || grafia_de_lgpl(&id.to_ascii_uppercase()) {
        Some(false)
    } else {
        None
    }
}

/// `AND`: forte se alguma parte é forte. `OR`: não forte se alguma alternativa é conhecida e não forte
/// (quem usa escolhe essa), forte se todas são fortes. Fora disso depende de um id desconhecido: `None`.
/// A profundidade é limitada pelo parser ([`super::spdx::MAX_ANINHAMENTO`]).
fn forte(e: &Expressao) -> Option<bool> {
    let (v, decide) = match e {
        Expressao::Licenca(id) => return licenca(id),
        // `GPL-2.0-only WITH Classpath-exception-2.0` não obriga quem linka; outra exceção não muda nada.
        Expressao::Com(id, excecao) => {
            let r = licenca(id);
            return if r == Some(true) && excecao.eq_ignore_ascii_case("Classpath-exception-2.0") {
                Some(false)
            } else {
                r
            };
        }
        Expressao::E(v) => (v, true),
        Expressao::Ou(v) => (v, false),
    };
    let r: Vec<Option<bool>> = v.iter().map(forte).collect();
    if r.contains(&Some(decide)) {
        Some(decide)
    } else if r.iter().all(|x| *x == Some(!decide)) {
        Some(!decide)
    } else {
        None
    }
}

/// `Some(true)` se **toda** alternativa de `OR` da expressão contém copyleft forte, `Some(false)` se
/// alguma alternativa conhecida não contém, `None` se a expressão não faz parse (vazia, parêntese aberto,
/// texto livre, aninhamento demais) ou se o resultado depende de um id desconhecido.
pub fn copyleft_forte(expr: &str) -> Option<bool> {
    forte(&analisar(expr)?)
}
