//! Reconhecimento da licença do projeto por comparação com os textos oficiais do SPDX embutidos no
//! binário (`src/conectores/licenses/spdx/<id>.texto`, ver `ORIGEM.md`), sem ferramenta externa.
//!
//! Método: o texto é normalizado (minúsculas; só letras e dígitos; espaços colapsados; linhas do aviso de
//! titular (que começam por `copyright`, `(c)` ou `©`) removidas antes) e comparado ao de cada modelo pelo coeficiente de
//! Sørensen–Dice sobre bigramas de palavras. Vale o maior coeficiente, desde que chegue a
//! [`LIMIAR`]. O `Apache-2.0` é comparado com e sem o apêndice. Um arquivo cujas linhas não vazias
//! são todas `SPDX-License-Identifier: <expressão válida>` também é reconhecido.

use crate::escopo::Escopo;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/spdx_gerado.rs"));

/// Menor coeficiente que ainda conta como o mesmo texto.
pub const LIMIAR: f64 = 0.90;

/// Id devolvido para um identificador SPDX válido que não está entre os textos embutidos (inclusive um
/// `LicenseRef-*`): reconhecido, mas nunca permissivo.
pub const OUTRA_LICENCA: &str = "other";

/// Licenças permissivas (§ licenças do desenho): o projeto só é permissivo se todas as suas licenças
/// reconhecidas estão aqui.
const PERMISSIVAS: &[&str] = &[
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "0BSD",
    "Zlib",
    "BSL-1.0",
    "Unlicense",
    "CC0-1.0",
];

/// Os 21 textos embutidos: `(id SPDX, texto oficial)`.
pub fn textos_embutidos() -> &'static [(&'static str, &'static str)] {
    TEXTOS_SPDX
}

// ---- normalização e Dice -------------------------------------------------------------------------

/// A linha do aviso de direitos autorais ("Copyright (c) 2026 Fulano"): começa por `copyright`, `(c)`
/// ou `©`. Linhas que só citam a palavra no meio do texto da licença ("The above copyright notice...")
/// ficam, porque a quebra de linha muda de uma cópia para outra e apagá-las tiraria texto da licença.
fn e_linha_de_titular(minuscula: &str) -> bool {
    let l = minuscula.trim_start();
    l.starts_with("copyright") || l.starts_with('©') || l.starts_with("(c) ")
}

fn palavras(texto: &str) -> Vec<String> {
    let mut v = Vec::new();
    for linha in texto.lines() {
        let l = linha.to_lowercase();
        if e_linha_de_titular(&l) {
            continue;
        }
        let limpa: String = l
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { ' ' })
            .collect();
        v.extend(limpa.split_whitespace().map(str::to_string));
    }
    v
}

fn bigramas(texto: &str) -> HashSet<u64> {
    let p = palavras(texto);
    p.windows(2)
        .map(|par| {
            let mut h = DefaultHasher::new();
            par[0].hash(&mut h);
            par[1].hash(&mut h);
            h.finish()
        })
        .collect()
}

fn dice(a: &HashSet<u64>, b: &HashSet<u64>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let comuns = a.intersection(b).count();
    2.0 * comuns as f64 / (a.len() + b.len()) as f64
}

struct Modelo {
    id: &'static str,
    bigramas: HashSet<u64>,
}

/// Os modelos, com os bigramas calculados uma vez. O `Apache-2.0` entra duas vezes: inteiro e sem o
/// apêndice ("APPENDIX: How to apply the Apache License to your work").
fn modelos() -> &'static [Modelo] {
    static M: OnceLock<Vec<Modelo>> = OnceLock::new();
    M.get_or_init(|| {
        let mut v = Vec::new();
        for (id, texto) in TEXTOS_SPDX {
            v.push(Modelo {
                id,
                bigramas: bigramas(texto),
            });
            if *id == "Apache-2.0" {
                const FIM: &str = "END OF TERMS AND CONDITIONS";
                if let Some(i) = texto.find(FIM) {
                    v.push(Modelo {
                        id,
                        bigramas: bigramas(&texto[..i + FIM.len()]),
                    });
                }
            }
        }
        v
    })
}

/// O coeficiente do texto contra cada id embutido (o maior entre as variantes do modelo), do maior
/// para o menor; empate pelo id.
pub fn pontuacoes(texto: &str) -> Vec<(&'static str, f64)> {
    let b = bigramas(texto);
    let mut melhor: Vec<(&'static str, f64)> = Vec::new();
    for m in modelos() {
        let d = dice(&b, &m.bigramas);
        match melhor.iter_mut().find(|(id, _)| *id == m.id) {
            Some(e) => e.1 = e.1.max(d),
            None => melhor.push((m.id, d)),
        }
    }
    melhor.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(b.0)));
    melhor
}

// ---- SPDX-License-Identifier ---------------------------------------------------------------------

#[derive(Debug, PartialEq)]
pub(super) enum Tok<'a> {
    Abre,
    Fecha,
    E,
    Ou,
    Com,
    Id(&'a str),
}

fn fechar_token<'a>(s: &'a str, v: &mut Vec<Tok<'a>>, ini: &mut Option<usize>, fim: usize) {
    if let Some(i) = ini.take() {
        let p = &s[i..fim];
        v.push(match p.to_ascii_uppercase().as_str() {
            "AND" => Tok::E,
            "OR" => Tok::Ou,
            "WITH" => Tok::Com,
            _ => Tok::Id(p),
        });
    }
}

pub(super) fn tokens(s: &str) -> Vec<Tok<'_>> {
    let mut v = Vec::new();
    let mut ini: Option<usize> = None;
    for (i, c) in s.char_indices() {
        match c {
            '(' | ')' => {
                fechar_token(s, &mut v, &mut ini, i);
                v.push(if c == '(' { Tok::Abre } else { Tok::Fecha });
            }
            c if c.is_whitespace() => fechar_token(s, &mut v, &mut ini, i),
            _ => {
                ini.get_or_insert(i);
            }
        }
    }
    fechar_token(s, &mut v, &mut ini, s.len());
    v
}

pub(super) fn id_valido(p: &str) -> bool {
    let p = p.strip_suffix('+').unwrap_or(p);
    !p.is_empty()
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
}

/// Nível máximo de parênteses aninhados numa expressão. Acima disso a expressão não faz parse: um
/// repositório hostil (`(((...MIT...)))` com milhares de níveis) não estoura a pilha do validador.
pub const MAX_ANINHAMENTO: usize = 64;

/// Uma expressão de licença SPDX já analisada. Os ids saem sem o `+`; a exceção (`WITH`) fica à parte do id.
#[derive(Debug, PartialEq)]
pub(super) enum Expressao {
    Licenca(String),
    /// `id WITH exceção`: a licença e o id da exceção.
    Com(String, String),
    E(Vec<Expressao>),
    Ou(Vec<Expressao>),
}

impl Expressao {
    fn coletar_ids(&self, ids: &mut Vec<String>) {
        match self {
            Expressao::Licenca(id) | Expressao::Com(id, _) => ids.push(id.clone()),
            Expressao::E(v) | Expressao::Ou(v) => v.iter().for_each(|e| e.coletar_ids(ids)),
        }
    }
}

/// Análise descendente da gramática `OR` > `AND` > (`(` expressão `)` | id [`WITH` id]), com o nível de
/// parênteses limitado a [`MAX_ANINHAMENTO`]. Compartilhada pela licença do projeto e pela das
/// dependências (`expressao`).
struct Parser<'a> {
    t: Vec<Tok<'a>>,
    i: usize,
    nivel: usize,
}

impl<'a> Parser<'a> {
    fn proximo(&self) -> Option<&Tok<'a>> {
        self.t.get(self.i)
    }

    fn expressao(&mut self) -> Option<Expressao> {
        let mut v = vec![self.termo()?];
        while self.proximo() == Some(&Tok::Ou) {
            self.i += 1;
            v.push(self.termo()?);
        }
        Some(if v.len() == 1 {
            v.remove(0)
        } else {
            Expressao::Ou(v)
        })
    }

    fn termo(&mut self) -> Option<Expressao> {
        let mut v = vec![self.fator()?];
        while self.proximo() == Some(&Tok::E) {
            self.i += 1;
            v.push(self.fator()?);
        }
        Some(if v.len() == 1 {
            v.remove(0)
        } else {
            Expressao::E(v)
        })
    }

    fn fator(&mut self) -> Option<Expressao> {
        match self.t.get(self.i)? {
            Tok::Abre => {
                if self.nivel >= MAX_ANINHAMENTO {
                    return None;
                }
                self.i += 1;
                self.nivel += 1;
                let e = self.expressao()?;
                self.nivel -= 1;
                if self.proximo() != Some(&Tok::Fecha) {
                    return None;
                }
                self.i += 1;
                Some(e)
            }
            Tok::Id(p) if id_valido(p) => {
                let id = p.strip_suffix('+').unwrap_or(p).to_string();
                self.i += 1;
                let mut excecao = None;
                if self.proximo() == Some(&Tok::Com) {
                    self.i += 1;
                    match self.t.get(self.i)? {
                        Tok::Id(e) if id_valido(e) => {
                            excecao = Some(e.to_string());
                            self.i += 1;
                        }
                        _ => return None,
                    }
                }
                // `GPLv3 or later`: "later" não é id SPDX, e quem escreve assim quer dizer `GPLv3+`. Sem
                // isso o `OR` viraria uma alternativa de licença e esconderia o copyleft.
                if self.proximo() == Some(&Tok::Ou)
                    && matches!(self.t.get(self.i + 1), Some(Tok::Id(l)) if l.eq_ignore_ascii_case("later"))
                {
                    self.i += 2;
                }
                Some(match excecao {
                    Some(e) => Expressao::Com(id, e),
                    None => Expressao::Licenca(id),
                })
            }
            _ => None,
        }
    }
}

/// A expressão SPDX analisada, ou `None` se ela não é válida (vazia, parêntese sem par, texto livre,
/// mais de [`MAX_ANINHAMENTO`] níveis de parênteses).
pub(super) fn analisar(expressao: &str) -> Option<Expressao> {
    let mut p = Parser {
        t: tokens(expressao),
        i: 0,
        nivel: 0,
    };
    let e = p.expressao()?;
    (p.i == p.t.len()).then_some(e)
}

/// Os ids de licença de uma expressão SPDX (`AND`, `OR`, `WITH`, parênteses e `+`), ou `None` se ela
/// não é válida. Os ids de exceção (depois de `WITH`) não entram.
pub fn ids_da_expressao(expressao: &str) -> Option<Vec<String>> {
    let mut ids = Vec::new();
    analisar(expressao)?.coletar_ids(&mut ids);
    Some(ids)
}

/// O id embutido (com a grafia do SPDX) para um identificador, sem diferenciar maiúsculas.
fn id_embutido(id: &str) -> &'static str {
    TEXTOS_SPDX
        .iter()
        .map(|(i, _)| *i)
        .find(|i| i.eq_ignore_ascii_case(id))
        .unwrap_or(OUTRA_LICENCA)
}

/// Os ids de licença da lista do SPDX (`spdx/ids-licencas.lista`), em minúsculas e sem o `+` do fim.
fn ids_da_lista_spdx() -> &'static HashSet<String> {
    static IDS: OnceLock<HashSet<String>> = OnceLock::new();
    IDS.get_or_init(|| {
        IDS_LICENCAS_SPDX
            .lines()
            .map(|l| l.trim().trim_end_matches('+').to_ascii_lowercase())
            .filter(|l| !l.is_empty())
            .collect()
    })
}

/// `LicenseRef-<id>` ou `DocumentRef-<doc>:LicenseRef-<id>`: licença definida fora da lista do SPDX.
fn e_license_ref(id: &str) -> bool {
    /// `texto` começa por `prefixo` (sem diferenciar maiúsculas) e tem algo depois.
    fn com_prefixo<'a>(texto: &'a str, prefixo: &str) -> Option<&'a str> {
        let resto = texto.get(prefixo.len()..)?;
        (texto[..prefixo.len()].eq_ignore_ascii_case(prefixo) && !resto.is_empty()).then_some(resto)
    }
    let licenca = match id.split_once(':') {
        Some((doc, resto)) if com_prefixo(doc, "DocumentRef-").is_some() => resto,
        Some(_) => return false,
        None => id,
    };
    com_prefixo(licenca, "LicenseRef-").is_some_and(|r| !r.contains(':'))
}

/// Um id de licença de verdade: da lista do SPDX (sem diferenciar maiúsculas, `+` à parte) ou um
/// `LicenseRef-*`. Qualquer outra palavra (`MyOwnLicense`, `GPLv3`) não é id SPDX.
pub fn id_de_licenca_spdx(id: &str) -> bool {
    let sem_mais = id.strip_suffix('+').unwrap_or(id);
    ids_da_lista_spdx().contains(&sem_mais.to_ascii_lowercase()) || e_license_ref(id)
}

/// Se todas as linhas não vazias são `SPDX-License-Identifier: <expressão válida>` e cada id da expressão
/// é um id SPDX de verdade ([`id_de_licenca_spdx`]), os ids delas.
fn ids_so_de_identificadores(texto: &str) -> Option<Vec<&'static str>> {
    const PREFIXO: &str = "SPDX-License-Identifier:";
    let mut ids = Vec::new();
    for linha in texto.trim_start_matches('\u{feff}').lines() {
        let l = linha.trim();
        if l.is_empty() {
            continue;
        }
        let expr = l.strip_prefix(PREFIXO)?;
        let da_linha = ids_da_expressao(expr)?;
        if !da_linha.iter().all(|i| id_de_licenca_spdx(i)) {
            return None;
        }
        ids.extend(da_linha.iter().map(|i| id_embutido(i)));
    }
    (!ids.is_empty()).then_some(ids)
}

// ---- API ----------------------------------------------------------------------------------------

/// Os ids SPDX reconhecidos em um texto de licença: o melhor modelo (coeficiente ≥ [`LIMIAR`]) ou, num
/// arquivo só de `SPDX-License-Identifier`, os ids da expressão. Vazio se nada foi reconhecido.
pub fn reconhecer_todos(texto: &str) -> Vec<&'static str> {
    if let Some(ids) = ids_so_de_identificadores(texto) {
        return ids;
    }
    match pontuacoes(texto).first() {
        Some((id, d)) if *d >= LIMIAR => vec![*id],
        _ => Vec::new(),
    }
}

/// O id SPDX de um texto de licença (o primeiro, se o arquivo cita mais de um), ou `None`.
pub fn reconhecer(texto: &str) -> Option<&'static str> {
    reconhecer_todos(texto).into_iter().next()
}

/// Os arquivos de licença da raiz (nome-base, sem diferenciar maiúsculas, igual a `LICENSE`, `LICENCE`,
/// `COPYING` ou `UNLICENSE`, ou começando por `LICENSE.`, `LICENSE-`, `LICENCE.`, `LICENCE-` ou
/// `COPYING.`), ordenados.
pub fn arquivos_de_licenca(arquivos: &[String]) -> Vec<String> {
    let mut v: Vec<String> = arquivos
        .iter()
        .filter(|a| !a.contains('/') && e_arquivo_de_licenca(a))
        .cloned()
        .collect();
    v.sort();
    v.dedup();
    v
}

fn e_arquivo_de_licenca(nome: &str) -> bool {
    let l = nome.to_ascii_lowercase();
    matches!(l.as_str(), "license" | "licence" | "copying" | "unlicense")
        || ["license.", "license-", "licence.", "licence-", "copying."]
            .iter()
            .any(|p| l.starts_with(p))
}

/// A licença do projeto: o que os arquivos de licença da raiz dizem.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LicencaProjeto {
    /// Os ids reconhecidos, de todos os arquivos.
    pub ids: BTreeSet<&'static str>,
    /// Arquivos de licença lidos cujo texto não foi reconhecido.
    pub nao_reconhecidos: Vec<String>,
    /// Arquivos de licença que não puderam ser lidos (link, grande demais, ausente).
    pub ilegiveis: Vec<String>,
    /// Os arquivos de licença lidos (reconhecidos ou não).
    pub lidos: Vec<String>,
}

impl LicencaProjeto {
    /// Há ao menos uma licença reconhecida e todas são permissivas.
    pub fn permissiva(&self) -> bool {
        !self.ids.is_empty() && self.ids.iter().all(|i| PERMISSIVAS.contains(i))
    }
}

pub fn licenca_do_projeto(escopo: &Escopo) -> LicencaProjeto {
    let todos: Vec<String> = escopo
        .rastreados
        .iter()
        .chain(&escopo.nao_rastreados)
        .cloned()
        .collect();
    let mut l = LicencaProjeto::default();
    for arq in arquivos_de_licenca(&todos) {
        let Some(bytes) = escopo.ler(&arq) else {
            l.ilegiveis.push(arq);
            continue;
        };
        let ids = reconhecer_todos(&String::from_utf8_lossy(&bytes));
        if ids.is_empty() {
            l.nao_reconhecidos.push(arq.clone());
        }
        l.ids.extend(ids);
        l.lidos.push(arq);
    }
    l
}
