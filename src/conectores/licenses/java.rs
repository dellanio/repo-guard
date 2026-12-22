//! Licenças das dependências Java/Kotlin: lockfiles do Gradle (`gradle.lockfile` e
//! `gradle/dependency-locks/*.lockfile`) e `pom.xml` do Maven. O lockfile só diz **quais** coordenadas
//! entram; a licença de cada uma vem do `.pom` dela nos caches locais (`caches`), sem rede e sem executar
//! nada. Devolve as mesmas tuplas `(nome, versão, expressão)` de `dependencias.rs` e a contagem do que
//! não estava no cache. Nome de licença que não se traduz com certeza para SPDX deixa a expressão do
//! pacote vazia (licença não lida): nunca se chuta.

use super::caches::{Caches, pom_no_cache};
use crate::i18n::{Msg, msg};
use roxmltree::{Document, Node};
use std::collections::{BTreeMap, BTreeSet};

/// Níveis de `<parent>` seguidos atrás de uma licença.
const MAX_PAIS: usize = 8;
/// Tamanho máximo de um valor depois de trocar as `${propriedade}` (contra expansão em cascata).
const MAX_VALOR: usize = 10_000;

/// O que se leu de um arquivo de dependências: pacotes achados no cache e quantas coordenadas não estavam
/// lá (ou eram inválidas).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LidasDoCache {
    /// `(nome, versão, expressão)`; expressão vazia quando o `.pom` não traz licença que se traduza.
    pub pacotes: Vec<(String, String, String)>,
    pub fora_do_cache: u64,
}

// ---- tradução de licenças do POM para SPDX -----------------------------------------------------------

const CPE: &str = "GPL-2.0-only WITH Classpath-exception-2.0";

/// Nomes de licença como aparecem nos POMs (comparados normalizados: ver `normalizar_nome`).
const NOMES: &[(&str, &str)] = &[
    ("Apache License, Version 2.0", "Apache-2.0"),
    ("Apache License 2.0", "Apache-2.0"),
    ("Apache License v2.0", "Apache-2.0"),
    ("Apache License, Version 2", "Apache-2.0"),
    ("Apache 2.0", "Apache-2.0"),
    ("Apache 2", "Apache-2.0"),
    ("Apache-2.0", "Apache-2.0"),
    ("Apache Software License - Version 2.0", "Apache-2.0"),
    ("The Apache Software License, Version 2.0", "Apache-2.0"),
    ("Apache Public License 2.0", "Apache-2.0"),
    ("MIT", "MIT"),
    ("MIT License", "MIT"),
    ("The MIT License", "MIT"),
    ("The MIT License (MIT)", "MIT"),
    ("BSD-2-Clause", "BSD-2-Clause"),
    ("BSD 2-Clause License", "BSD-2-Clause"),
    ("The BSD 2-Clause License", "BSD-2-Clause"),
    ("Simplified BSD License", "BSD-2-Clause"),
    ("FreeBSD License", "BSD-2-Clause"),
    ("BSD-3-Clause", "BSD-3-Clause"),
    ("BSD 3-Clause License", "BSD-3-Clause"),
    ("The BSD 3-Clause License", "BSD-3-Clause"),
    ("New BSD License", "BSD-3-Clause"),
    ("Modified BSD License", "BSD-3-Clause"),
    ("Revised BSD License", "BSD-3-Clause"),
    ("Eclipse Public License - v 1.0", "EPL-1.0"),
    ("Eclipse Public License 1.0", "EPL-1.0"),
    ("Eclipse Public License, Version 1.0", "EPL-1.0"),
    ("Eclipse Public License v1.0", "EPL-1.0"),
    ("EPL-1.0", "EPL-1.0"),
    ("Eclipse Public License - v 2.0", "EPL-2.0"),
    ("Eclipse Public License 2.0", "EPL-2.0"),
    ("Eclipse Public License, Version 2.0", "EPL-2.0"),
    ("Eclipse Public License v2.0", "EPL-2.0"),
    ("EPL-2.0", "EPL-2.0"),
    ("Eclipse Distribution License - v 1.0", "BSD-3-Clause"),
    ("Eclipse Distribution License v. 1.0", "BSD-3-Clause"),
    ("Eclipse Distribution License 1.0", "BSD-3-Clause"),
    ("EDL 1.0", "BSD-3-Clause"),
    ("GNU Lesser General Public License, version 2.1", "LGPL-2.1"),
    ("GNU Lesser General Public License v2.1", "LGPL-2.1"),
    ("GNU Lesser General Public License, Version 2.1", "LGPL-2.1"),
    ("LGPL 2.1", "LGPL-2.1"),
    ("LGPL-2.1", "LGPL-2.1"),
    ("GNU Lesser General Public License, version 3", "LGPL-3.0"),
    ("GNU Lesser General Public License v3.0", "LGPL-3.0"),
    ("GNU Lesser General Public License, Version 3.0", "LGPL-3.0"),
    ("LGPL 3", "LGPL-3.0"),
    ("LGPL-3.0", "LGPL-3.0"),
    ("GNU General Public License, version 2", "GPL-2.0"),
    ("GNU General Public License v2.0", "GPL-2.0"),
    ("GNU General Public License, Version 2.0", "GPL-2.0"),
    ("GPL 2", "GPL-2.0"),
    ("GPL2", "GPL-2.0"),
    ("GPLv2", "GPL-2.0"),
    ("GPL-2.0", "GPL-2.0"),
    ("GNU General Public License, version 3", "GPL-3.0"),
    ("GNU General Public License v3.0", "GPL-3.0"),
    ("GNU General Public License, Version 3.0", "GPL-3.0"),
    ("GPL 3", "GPL-3.0"),
    ("GPL3", "GPL-3.0"),
    ("GPLv3", "GPL-3.0"),
    ("GPL-3.0", "GPL-3.0"),
    ("GNU Affero General Public License, version 3", "AGPL-3.0"),
    ("GNU Affero General Public License v3.0", "AGPL-3.0"),
    ("AGPL 3", "AGPL-3.0"),
    ("AGPL-3.0", "AGPL-3.0"),
    ("GPL2 w/ CPE", CPE),
    ("GPLv2 with classpath exception", CPE),
    ("GPL with classpath exception", CPE),
    (
        "GNU General Public License, version 2 with the Classpath Exception",
        CPE,
    ),
    ("GNU General Public License v2.0 w/Classpath exception", CPE),
    ("Mozilla Public License, Version 2.0", "MPL-2.0"),
    ("Mozilla Public License 2.0", "MPL-2.0"),
    ("MPL 2.0", "MPL-2.0"),
    ("MPL-2.0", "MPL-2.0"),
    (
        "Common Development and Distribution License 1.0",
        "CDDL-1.0",
    ),
    (
        "COMMON DEVELOPMENT AND DISTRIBUTION LICENSE (CDDL) Version 1.0",
        "CDDL-1.0",
    ),
    ("CDDL 1.0", "CDDL-1.0"),
    ("CDDL-1.0", "CDDL-1.0"),
    (
        "Common Development and Distribution License 1.1",
        "CDDL-1.1",
    ),
    (
        "COMMON DEVELOPMENT AND DISTRIBUTION LICENSE (CDDL) Version 1.1",
        "CDDL-1.1",
    ),
    ("CDDL 1.1", "CDDL-1.1"),
    ("CDDL-1.1", "CDDL-1.1"),
    ("The Unlicense", "Unlicense"),
    ("Unlicense", "Unlicense"),
    ("CC0 1.0 Universal", "CC0-1.0"),
    ("CC0", "CC0-1.0"),
    ("CC0-1.0", "CC0-1.0"),
    ("ISC License", "ISC"),
    ("ISC", "ISC"),
];

/// URLs de licença (comparadas normalizadas: ver `normalizar_url`).
const URLS: &[(&str, &str)] = &[
    ("apache.org/licenses/LICENSE-2.0", "Apache-2.0"),
    ("apache.org/licenses/LICENSE-2.0.txt", "Apache-2.0"),
    ("apache.org/licenses/LICENSE-2.0.html", "Apache-2.0"),
    ("opensource.org/licenses/Apache-2.0", "Apache-2.0"),
    ("opensource.org/licenses/mit", "MIT"),
    ("opensource.org/licenses/mit-license.php", "MIT"),
    ("opensource.org/license/mit", "MIT"),
    ("opensource.org/licenses/BSD-2-Clause", "BSD-2-Clause"),
    ("opensource.org/licenses/BSD-3-Clause", "BSD-3-Clause"),
    ("eclipse.org/legal/epl-v10.html", "EPL-1.0"),
    ("eclipse.org/legal/epl-v20.html", "EPL-2.0"),
    ("eclipse.org/legal/epl-2.0", "EPL-2.0"),
    ("eclipse.org/org/documents/edl-v10.php", "BSD-3-Clause"),
    ("eclipse.org/org/documents/edl-v10.html", "BSD-3-Clause"),
    ("gnu.org/licenses/gpl-2.0.html", "GPL-2.0"),
    ("gnu.org/licenses/old-licenses/gpl-2.0.html", "GPL-2.0"),
    ("gnu.org/licenses/gpl-3.0.html", "GPL-3.0"),
    ("gnu.org/licenses/gpl-3.0.txt", "GPL-3.0"),
    ("gnu.org/licenses/lgpl-2.1.html", "LGPL-2.1"),
    ("gnu.org/licenses/old-licenses/lgpl-2.1.html", "LGPL-2.1"),
    ("gnu.org/licenses/lgpl-3.0.html", "LGPL-3.0"),
    ("gnu.org/licenses/agpl-3.0.html", "AGPL-3.0"),
    ("mozilla.org/mpl/2.0", "MPL-2.0"),
    ("mozilla.org/en-US/MPL/2.0", "MPL-2.0"),
    ("opensource.org/licenses/CDDL-1.0", "CDDL-1.0"),
    ("opensource.org/licenses/ISC", "ISC"),
    ("unlicense.org", "Unlicense"),
    ("creativecommons.org/publicdomain/zero/1.0", "CC0-1.0"),
];

/// Minúsculas, sem pontuação e sem a palavra "the": "The Apache Software License, Version 2.0" vira
/// `apache software license version 2 0`.
fn normalizar_nome(s: &str) -> String {
    let limpo: String = s
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect();
    limpo
        .split_whitespace()
        .filter(|p| *p != "the")
        .collect::<Vec<_>>()
        .join(" ")
}

/// Minúsculas, sem esquema, sem `www.`, sem `?`/`#` e sem `/` final.
fn normalizar_url(s: &str) -> String {
    let mut u = s.trim().to_lowercase();
    if let Some(i) = u.find(['?', '#']) {
        u.truncate(i);
    }
    for esquema in ["https://", "http://"] {
        if let Some(r) = u.strip_prefix(esquema) {
            u = r.to_string();
            break;
        }
    }
    if let Some(r) = u.strip_prefix("www.") {
        u = r.to_string();
    }
    u.trim_end_matches('/').to_string()
}

/// O id SPDX de uma licença de POM, pelo nome e, se o nome não traduz, pela URL. `None` se não há
/// certeza: nome desconhecido não vira palpite.
pub fn spdx_de_licenca_maven(nome: &str, url: &str) -> Option<&'static str> {
    let n = normalizar_nome(nome);
    if !n.is_empty()
        && let Some((_, id)) = NOMES.iter().find(|(raw, _)| normalizar_nome(raw) == n)
    {
        return Some(id);
    }
    let u = normalizar_url(url);
    if u.is_empty() {
        return None;
    }
    URLS.iter()
        .find(|(raw, _)| normalizar_url(raw) == u)
        .map(|(_, id)| *id)
}

// ---- leitura do POM ----------------------------------------------------------------------------------

fn filho<'a, 'b>(n: Node<'a, 'b>, nome: &str) -> Option<Node<'a, 'b>> {
    n.children()
        .find(|c| c.is_element() && c.tag_name().name() == nome)
}

fn texto_de(n: Node, nome: &str) -> Option<String> {
    let t = filho(n, nome)?.text()?.trim().to_string();
    (!t.is_empty()).then_some(t)
}

/// As licenças declaradas no próprio POM como expressão SPDX (várias viram `OR`): `None` se o POM não
/// declara nenhuma (segue o POM pai); `Some("")` se alguma não se traduz.
fn licencas_declaradas(raiz: Node) -> Option<String> {
    let licencas = filho(raiz, "licenses")?;
    let itens: Vec<Node> = licencas
        .children()
        .filter(|c| c.is_element() && c.tag_name().name() == "license")
        .collect();
    if itens.is_empty() {
        return None;
    }
    let mut ids: Vec<&'static str> = Vec::new();
    for l in itens {
        let nome = texto_de(l, "name").unwrap_or_default();
        let url = texto_de(l, "url").unwrap_or_default();
        match spdx_de_licenca_maven(&nome, &url) {
            Some(id) => {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            None => return Some(String::new()),
        }
    }
    Some(ids.join(" OR "))
}

/// A licença (expressão SPDX) do `.pom` da coordenada nos caches locais, subindo pelos `<parent>` (até
/// [`MAX_PAIS`] níveis) quando o POM não declara licença. `None`: o POM da coordenada não está no cache.
/// `Some("")`: o POM está, mas a licença não foi lida (não declarada, não traduzida, POM pai ausente ou
/// inválido). Nunca chuta.
pub fn licenca_do_pom(
    c: &Caches,
    grupo: &str,
    artefato: &str,
    versao: &str,
    gradle_primeiro: bool,
) -> Option<String> {
    let (mut g, mut a, mut v) = (grupo.to_string(), artefato.to_string(), versao.to_string());
    for nivel in 0..=MAX_PAIS {
        let Some(bytes) = pom_no_cache(c, &g, &a, &v, gradle_primeiro) else {
            return if nivel == 0 {
                None
            } else {
                Some(String::new())
            };
        };
        let Ok(texto) = std::str::from_utf8(&bytes) else {
            return Some(String::new());
        };
        let Ok(doc) = Document::parse(texto) else {
            return Some(String::new());
        };
        let raiz = doc.root_element();
        if raiz.tag_name().name() != "project" {
            return Some(String::new());
        }
        if let Some(l) = licencas_declaradas(raiz) {
            return Some(l);
        }
        let Some(pai) = filho(raiz, "parent") else {
            return Some(String::new());
        };
        let (Some(pg), Some(pa), Some(pv)) = (
            texto_de(pai, "groupId"),
            texto_de(pai, "artifactId"),
            texto_de(pai, "version"),
        ) else {
            return Some(String::new());
        };
        (g, a, v) = (pg, pa, pv);
    }
    Some(String::new())
}

// ---- lockfile do Gradle ------------------------------------------------------------------------------

/// As palavras de um nome em camelCase (`debugUnitTestRuntimeClasspath`, `XMLTest`); o que não é letra
/// nem número também separa.
fn palavras_camel(nome: &str) -> Vec<&str> {
    let c = nome.as_bytes();
    let mut palavras = Vec::new();
    let mut ini = 0;
    for i in 1..=c.len() {
        let corta = i == c.len()
            || !c[i].is_ascii_alphanumeric()
            || !c[i - 1].is_ascii_alphanumeric()
            || c[i].is_ascii_uppercase()
                && (!c[i - 1].is_ascii_uppercase()
                    || c.get(i + 1).is_some_and(u8::is_ascii_lowercase));
        if corta {
            palavras.extend(nome.get(ini..i));
            ini = i;
        }
    }
    palavras
}

/// Configuração de produção: o nome tem `classpath` e nenhuma palavra dele é `test`. Só a palavra inteira
/// conta: `testnet`, `latest` e `contest` são variantes de produção.
fn configuracao_de_producao(conf: &str) -> bool {
    conf.to_ascii_lowercase().contains("classpath")
        && !palavras_camel(conf)
            .iter()
            .any(|p| p.eq_ignore_ascii_case("test"))
}

/// As coordenadas de produção de um `gradle.lockfile` (`grupo:artefato:versão=conf1,conf2`) ou de um
/// `gradle/dependency-locks/<conf>.lockfile` (`grupo:artefato:versão`, `conf_do_arquivo` = nome do arquivo
/// sem `.lockfile`), com a licença de cada uma lida do cache. Coordenada mal formada, inválida ou sem POM
/// no cache conta em `fora_do_cache`: nada é lido fora da raiz do cache.
pub fn licencas_gradle_lockfile(
    texto: &[u8],
    conf_do_arquivo: Option<&str>,
    c: &Caches,
) -> LidasDoCache {
    let texto = String::from_utf8_lossy(texto);
    let mut saida = LidasDoCache::default();
    let mut coordenadas: BTreeSet<(String, String, String)> = BTreeSet::new();
    for linha in texto.lines() {
        let l = linha.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with("empty=") {
            continue;
        }
        let (coord, confs) = match l.split_once('=') {
            Some((a, b)) => (a.trim(), Some(b)),
            None => (l, None),
        };
        let producao = match (conf_do_arquivo, confs) {
            (Some(conf), _) => configuracao_de_producao(conf),
            (None, Some(cs)) => cs.split(',').any(|x| configuracao_de_producao(x.trim())),
            (None, None) => {
                // Linha sem configurações num `gradle.lockfile`: formato inesperado, não dá para saber.
                saida.fora_do_cache += 1;
                continue;
            }
        };
        if !producao {
            continue;
        }
        let partes: Vec<&str> = coord.split(':').collect();
        if let [g, a, v] = partes[..] {
            coordenadas.insert((g.to_string(), a.to_string(), v.to_string()));
        } else {
            saida.fora_do_cache += 1;
        }
    }
    for (g, a, v) in coordenadas {
        match licenca_do_pom(c, &g, &a, &v, true) {
            None => saida.fora_do_cache += 1,
            Some(l) => saida.pacotes.push((format!("{g}:{a}"), v, l)),
        }
    }
    saida
}

// ---- pom.xml do Maven --------------------------------------------------------------------------------

/// Troca as `${propriedade}` pelo valor; `None` se alguma não existe ou o resultado passa de
/// [`MAX_VALOR`] (propriedade que se referencia).
fn resolver(s: &str, props: &BTreeMap<String, String>) -> Option<String> {
    let mut atual = s.trim().to_string();
    for _ in 0..8 {
        let Some(ini) = atual.find("${") else {
            return Some(atual);
        };
        let fim = ini + atual[ini..].find('}')?;
        let valor = props.get(&atual[ini + 2..fim])?;
        atual = format!("{}{}{}", &atual[..ini], valor, &atual[fim + 1..]);
        if atual.len() > MAX_VALOR {
            return None;
        }
    }
    atual.find("${").is_none().then_some(atual)
}

fn versao_em_intervalo(v: &str) -> bool {
    v.starts_with(['[', '(']) || v.contains(',')
}

/// As dependências diretas de `project/dependencies` de um `pom.xml` (fora `dependencyManagement` e
/// plugins; escopo `test`, `provided` e `system` fora), com a licença de cada uma lida do cache (Maven
/// local primeiro, depois o do Gradle). Versão: literal, `${propriedade}` do mesmo POM (também
/// `project.version`/`project.parent.version`) ou a do `dependencyManagement` do mesmo POM; intervalo ou
/// não resolvida vira pacote com licença não lida. XML inválido: `Err`.
pub fn licencas_pom_xml(xml: &[u8], c: &Caches) -> Result<LidasDoCache, Msg> {
    let texto = std::str::from_utf8(xml).map_err(|_| msg::licenses_lockfile_unreadable())?;
    let doc = Document::parse(texto).map_err(|_| msg::licenses_lockfile_unreadable())?;
    let raiz = doc.root_element();
    if raiz.tag_name().name() != "project" {
        return Err(msg::licenses_lockfile_unreadable());
    }
    let pai = filho(raiz, "parent");
    let mut props: BTreeMap<String, String> = BTreeMap::new();
    if let Some(p) = filho(raiz, "properties") {
        for n in p.children().filter(|n| n.is_element()) {
            if let Some(t) = n.text() {
                props.insert(n.tag_name().name().to_string(), t.trim().to_string());
            }
        }
    }
    let versao_do_projeto =
        texto_de(raiz, "version").or_else(|| pai.and_then(|p| texto_de(p, "version")));
    let grupo_do_projeto =
        texto_de(raiz, "groupId").or_else(|| pai.and_then(|p| texto_de(p, "groupId")));
    for chave in ["project.version", "version", "pom.version"] {
        if let Some(v) = &versao_do_projeto {
            props.insert(chave.to_string(), v.clone());
        }
    }
    for chave in ["project.groupId", "groupId", "pom.groupId"] {
        if let Some(g) = &grupo_do_projeto {
            props.insert(chave.to_string(), g.clone());
        }
    }
    if let Some(p) = pai {
        if let Some(v) = texto_de(p, "version") {
            props.insert("project.parent.version".to_string(), v);
        }
        if let Some(g) = texto_de(p, "groupId") {
            props.insert("project.parent.groupId".to_string(), g);
        }
    }

    let dependencias_de = |n: Node| -> Vec<(String, String, Option<String>, Option<String>)> {
        let Some(deps) = filho(n, "dependencies") else {
            return Vec::new();
        };
        deps.children()
            .filter(|d| d.is_element() && d.tag_name().name() == "dependency")
            .filter_map(|d| {
                Some((
                    texto_de(d, "groupId")?,
                    texto_de(d, "artifactId")?,
                    texto_de(d, "version"),
                    texto_de(d, "scope"),
                ))
            })
            .collect()
    };

    let mut gerenciadas: BTreeMap<(String, String), String> = BTreeMap::new();
    if let Some(dm) = filho(raiz, "dependencyManagement") {
        for (g, a, v, _) in dependencias_de(dm) {
            if let (Some(g), Some(a), Some(v)) = (resolver(&g, &props), resolver(&a, &props), v)
                && let Some(v) = resolver(&v, &props)
            {
                gerenciadas.insert((g, a), v);
            }
        }
    }

    let mut saida = LidasDoCache::default();
    let mut vistos: BTreeSet<(String, String, Option<String>)> = BTreeSet::new();
    for (g, a, v, escopo) in dependencias_de(raiz) {
        if let Some(e) = escopo
            && matches!(
                e.to_ascii_lowercase().as_str(),
                "test" | "provided" | "system"
            )
        {
            continue;
        }
        if !vistos.insert((g.clone(), a.clone(), v.clone())) {
            continue;
        }
        let (Some(rg), Some(ra)) = (resolver(&g, &props), resolver(&a, &props)) else {
            saida
                .pacotes
                .push((format!("{g}:{a}"), String::new(), String::new()));
            continue;
        };
        let versao = match v {
            Some(v) => resolver(&v, &props),
            None => gerenciadas.get(&(rg.clone(), ra.clone())).cloned(),
        };
        match versao {
            Some(v) if !versao_em_intervalo(&v) => match licenca_do_pom(c, &rg, &ra, &v, false) {
                None => saida.fora_do_cache += 1,
                Some(l) => saida.pacotes.push((format!("{rg}:{ra}"), v, l)),
            },
            _ => saida
                .pacotes
                .push((format!("{rg}:{ra}"), String::new(), String::new())),
        }
    }
    Ok(saida)
}
