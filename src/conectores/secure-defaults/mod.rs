//! Validador `secure-defaults` (§4.4): regressão explícita de padrão seguro na configuração de
//! servidores (nginx, Apache, HAProxy, Caddy, Traefik), no `go.mod`/`go.work`/`//go:debug` e no
//! `Cargo.toml`. Sem configuração vale o padrão do runtime e não há crítica.
//!
//! Cada leitor devolve `Achado`s com a linha da diretiva. Valor de diretiva de segurança que vem de
//! fora do repositório (variável de ambiente, modelo) nunca vira crítica nem `ok` daquele item: vai
//! para `conferir_a_mao`. Um `include` de caminho fora do repositório é limite de escopo, não valor
//! externo: o alvo vai para `cobertura.fora` ("include fora do repositório: não analisado"). A
//! evidência é só o nome da diretiva e o valor que a torna crítica, sem caracteres de controle e com
//! tamanho limitado. Os arquivos só são lidos por `Escopo::ler` (sem seguir link, com limite de
//! tamanho).

mod apache;
mod caddy;
mod cargo;
mod go;
mod haproxy;
mod nginx;
mod traefik;

use crate::escopo::Escopo;
use crate::i18n::{Idioma, Msg, msg};
use crate::modelo::{Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, Texto};
use crate::validador::{Contexto, SaidaValidador, Validador};
use crate::valor_externo;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

const ID: &str = "secure-defaults";

pub const VERIFICACAO_TLS: &str = "secure-defaults.tls-verification-disabled";
pub const PROTOCOLO_ANTIGO: &str = "secure-defaults.legacy-tls-protocol";
pub const LISTA_FIXA: &str = "secure-defaults.fixed-key-exchange-groups";
pub const GODEBUG: &str = "secure-defaults.weakening-godebug";
pub const RUSTLS: &str = "secure-defaults.rustls-without-post-quantum";

/// Grupos híbridos pós-quânticos (RFC 10024), comparados sem diferenciar maiúsculas.
const HIBRIDOS: [&str; 3] = ["x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"];

const MAX_EVIDENCIA: usize = 120;

pub struct PadraoSeguro;

/// O que um leitor encontrou.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Achado {
    Critica {
        regra: &'static str,
        linha: u32,
        evidencia: Evidencia,
    },
    Conferir {
        o_que: Texto,
        motivo: Msg,
        linha: u32,
    },
    /// Fora do escopo (vai para `cobertura.fora`).
    Fora { o_que: String },
}

impl Achado {
    pub(crate) fn critica(regra: &'static str, linha: u32, partes: &[&str]) -> Self {
        Achado::Critica {
            regra,
            linha,
            evidencia: Evidencia::texto(evidencia(partes)),
        }
    }

    /// Lista de protocolos sem TLSv1.3: a diretiva e os valores, mais a nota traduzida.
    pub(crate) fn sem_tls13(regra: &'static str, linha: u32, partes: &[&str]) -> Self {
        Achado::Critica {
            regra,
            linha,
            evidencia: Evidencia::msg(msg::secure_defaults_no_tls13(evidencia(partes))),
        }
    }

    /// Valor que vem de fora do repositório: não dá para julgar.
    pub(crate) fn externo(diretiva: &str, linha: u32) -> Self {
        Achado::Conferir {
            o_que: Texto::Msg(msg::secure_defaults_external_value(limpar(diretiva))),
            motivo: msg::secure_defaults_value_resolved_at_runtime(),
            linha,
        }
    }

    /// `include` de caminho fora da raiz: não é seguido nem julgado; é limite de escopo. `alvo` sai
    /// como escrito, sem aspas, sem caracteres de controle e com tamanho limitado.
    pub(crate) fn include_fora(alvo: &str) -> Self {
        Achado::Fora {
            o_que: limpar(alvo.trim_matches(|c: char| matches!(c, '"' | '\''))),
        }
    }
}

/// Sem caracteres de controle e com no máximo `MAX_EVIDENCIA` caracteres.
fn limpar(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_EVIDENCIA)
        .collect()
}

pub(crate) fn evidencia(partes: &[&str]) -> String {
    limpar(&partes.join(" "))
}

/// Valor que vem de fora: `$VAR`, `${VAR}`, `{env.VAR}`, `{$VAR}`, `%VAR%` ou modelo `{{ ... }}`.
pub(crate) fn externo(valor: &str) -> bool {
    valor_externo::detectar(valor).is_some() || valor.contains("{{")
}

/// Um grupo de uma lista do OpenSSL 3.5, já sem aspas e espaços: `Some((removido, nome))`, com os
/// prefixos `?` (ignorar se desconhecido) e `*` (enviar key share) tirados e `-` (remover da lista)
/// marcado em `removido`. `None` se não sobrar nome.
fn grupo(item: &str) -> Option<(bool, String)> {
    let n = item.trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
    let (removido, n) = match n.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, n),
    };
    let n = n.trim_start_matches(['?', '*']).trim();
    (!n.is_empty()).then(|| (removido, n.to_ascii_lowercase()))
}

/// Julga uma lista de grupos de troca de chaves. Só critica lista fixa explícita, toda literal,
/// sem nenhum híbrido. Itens externos viram `conferir` (e a lista deixa de poder ser julgada).
///
/// Cada item ainda é dividido em `/` (tuplas do OpenSSL 3.5, como `X25519MLKEM768 / X25519`) e `:`.
/// `DEFAULT` conta como o híbrido padrão do OpenSSL 3.5 (`X25519MLKEM768`); um grupo com `-` na frente
/// sai da lista e não conta como presente.
pub(crate) fn avaliar_grupos(
    diretiva: &str,
    itens: &[&str],
    sep: &str,
    linha: u32,
    saida: &mut Vec<Achado>,
) {
    let itens: Vec<&str> = itens
        .iter()
        .map(|i| i.trim())
        .filter(|i| !i.is_empty())
        .collect();
    if itens.is_empty() {
        return;
    }
    let mut tem_externo = false;
    let mut hibridos: BTreeSet<String> = BTreeSet::new();
    for parte in itens.iter().flat_map(|i| i.split(['/', ':'])) {
        if externo(parte) {
            tem_externo = true;
            continue;
        }
        let Some((removido, nome)) = grupo(parte) else {
            continue;
        };
        let nome = if nome == "default" {
            HIBRIDOS[0].to_string()
        } else {
            nome
        };
        if !HIBRIDOS.contains(&nome.as_str()) {
            continue;
        }
        if removido {
            hibridos.remove(&nome);
        } else {
            hibridos.insert(nome);
        }
    }
    if tem_externo {
        saida.push(Achado::externo(diretiva, linha));
    } else if hibridos.is_empty() {
        saida.push(Achado::critica(
            LISTA_FIXA,
            linha,
            &[diretiva, &itens.join(sep)],
        ));
    }
}

/// `include` de caminho absoluto fora da raiz, ou com `..`.
pub(crate) fn caminho_fora_da_raiz(raiz: &str, caminho: &str) -> bool {
    let c = caminho
        .trim_matches(|ch: char| matches!(ch, '"' | '\''))
        .replace('\\', "/");
    let absoluto = c.starts_with('/')
        || c.as_bytes().get(1) == Some(&b':')
            && c.as_bytes().first().is_some_and(u8::is_ascii_alphabetic);
    if absoluto {
        let r = raiz.replace('\\', "/");
        let r = r.trim_end_matches('/');
        return !(c == r || c.starts_with(&format!("{r}/")));
    }
    c.split('/').any(|p| p == "..")
}

/// Divide uma linha em tokens: espaço separa; aspas (`"`, `'` e crase) agrupam; `#` no começo de um
/// token inicia comentário até o fim da linha. Nunca falha.
pub(crate) fn tokens_da_linha(linha: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut atual = String::new();
    let mut tem = false;
    let mut aspas: Option<char> = None;
    let mut it = linha.chars().peekable();
    while let Some(c) = it.next() {
        if let Some(q) = aspas {
            if c == q {
                aspas = None;
            } else if c == '\\' && q != '`' && it.peek().is_some() {
                atual.push(it.next().unwrap_or('\\'));
            } else {
                atual.push(c);
            }
            continue;
        }
        match c {
            '#' if !tem => break,
            '"' | '\'' | '`' => {
                aspas = Some(c);
                tem = true;
            }
            c if c.is_whitespace() => {
                if tem {
                    tokens.push(std::mem::take(&mut atual));
                    tem = false;
                }
            }
            c => {
                atual.push(c);
                tem = true;
            }
        }
    }
    if tem {
        tokens.push(atual);
    }
    tokens
}

/// Linhas lógicas: com `continuacao`, uma linha terminada em `\` junta com a seguinte. Devolve a
/// linha física inicial (a partir de 1) e os tokens; linhas sem token somem.
pub(crate) fn linhas_logicas(texto: &str, continuacao: bool) -> Vec<(u32, Vec<String>)> {
    let mut saida = Vec::new();
    let mut acumulado = String::new();
    let mut inicio = 0u32;
    for (i, bruta) in texto.lines().enumerate() {
        let n = i as u32 + 1;
        let l = bruta.trim_end_matches('\r');
        if acumulado.is_empty() {
            inicio = n;
        }
        if continuacao && let Some(sem) = l.strip_suffix('\\') {
            acumulado.push_str(sem);
            acumulado.push(' ');
            continue;
        }
        acumulado.push_str(l);
        let tokens = tokens_da_linha(&acumulado);
        if !tokens.is_empty() {
            saida.push((inicio, tokens));
        }
        acumulado.clear();
    }
    if !acumulado.is_empty() {
        let tokens = tokens_da_linha(&acumulado);
        if !tokens.is_empty() {
            saida.push((inicio, tokens));
        }
    }
    saida
}

// ---- Candidatos ----------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tipo {
    Nginx,
    Apache,
    Haproxy,
    Caddy,
    Traefik,
    GoMod,
    GoWork,
    GoFonte,
    Cargo,
}

fn conjunto(padroes: &[&str]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for p in padroes {
        if let Ok(g) = Glob::new(p) {
            b.add(g);
        }
    }
    b.build().unwrap_or_else(|_| GlobSet::empty())
}

static GLOBS: LazyLock<Vec<(Tipo, GlobSet)>> = LazyLock::new(|| {
    vec![
        (
            Tipo::Nginx,
            conjunto(&[
                "**/nginx.conf",
                "**/nginx/**/*.conf",
                "**/conf.d/*.conf",
                "**/sites-available/*",
                "**/sites-enabled/*",
            ]),
        ),
        (
            Tipo::Apache,
            conjunto(&[
                "**/httpd.conf",
                "**/apache2.conf",
                "**/apache*/**/*.conf",
                "**/conf.d/*.conf",
                "**/sites-available/*",
                "**/sites-enabled/*",
            ]),
        ),
        (Tipo::Haproxy, conjunto(&["**/haproxy.cfg"])),
        (Tipo::Caddy, conjunto(&["**/Caddyfile"])),
        (
            Tipo::Traefik,
            conjunto(&[
                "**/traefik.yml",
                "**/traefik.yaml",
                "**/traefik.toml",
                "**/traefik/**/*.yml",
                "**/traefik/**/*.yaml",
            ]),
        ),
        (Tipo::GoMod, conjunto(&["**/go.mod"])),
        (Tipo::GoWork, conjunto(&["**/go.work"])),
        (Tipo::Cargo, conjunto(&["**/Cargo.toml"])),
    ]
});

/// Pastas cujos `.go` o Go não compila como o projeto (ou que são código de terceiros).
fn go_ignorado(caminho: &str) -> bool {
    caminho
        .split('/')
        .any(|p| matches!(p, "vendor" | "testdata" | "node_modules"))
}

fn tipos_do_caminho(caminho: &str) -> Vec<Tipo> {
    let mut v: Vec<Tipo> = GLOBS
        .iter()
        .filter(|(_, g)| g.is_match(caminho))
        .map(|(t, _)| *t)
        .collect();
    if caminho.ends_with(".go") && !go_ignorado(caminho) {
        v.push(Tipo::GoFonte);
    }
    v
}

/// Há `go.work` no diretório do `go.mod` ou acima, dentro da raiz?
fn tem_go_work_acima(go_mod: &str, arquivos: &HashSet<&str>) -> bool {
    let mut dir = go_mod.rsplit_once('/').map(|(d, _)| d);
    loop {
        let candidato = match dir {
            Some(d) => format!("{d}/go.work"),
            None => "go.work".to_string(),
        };
        if arquivos.contains(candidato.as_str()) {
            return true;
        }
        match dir {
            Some(d) => dir = d.rsplit_once('/').map(|(p, _)| p),
            None => return false,
        }
    }
}

fn local(grupo: Grupo, arquivo: &str, linha: u32) -> Local {
    Local {
        grupo,
        arquivo: Some(arquivo.to_string()),
        linha: Some(linha),
        commit: None,
    }
}

impl Validador for PadraoSeguro {
    fn id(&self) -> &'static str {
        ID
    }

    fn motivo_nao_aplica(&self) -> Msg {
        msg::secure_defaults_not_applicable()
    }

    fn aplica(&self, ctx: &Contexto) -> bool {
        ctx.escopo
            .rastreados
            .iter()
            .chain(ctx.escopo.nao_rastreados.iter())
            .any(|c| !tipos_do_caminho(c).is_empty())
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let escopo: &Escopo = &ctx.escopo;
        let raiz = escopo.raiz.to_string_lossy().into_owned();
        let todos: HashSet<&str> = escopo
            .rastreados
            .iter()
            .chain(escopo.nao_rastreados.iter())
            .map(String::as_str)
            .collect();
        let candidatos = escopo
            .rastreados
            .iter()
            .map(|c| (Grupo::Rastreado, c))
            .chain(
                escopo
                    .nao_rastreados
                    .iter()
                    .map(|c| (Grupo::NaoRastreado, c)),
            );

        let mut saida = SaidaValidador::default();
        let mut varridos = 0u64;
        let mut fora: Vec<ItemFora> = Vec::new();
        let mut vistos: BTreeSet<(String, String, u32, String)> = BTreeSet::new();
        let mut vistos_conferir: BTreeSet<(String, u32, String)> = BTreeSet::new();
        let mut vistos_fora: BTreeSet<String> = BTreeSet::new();

        for (grupo, caminho) in candidatos {
            let tipos = tipos_do_caminho(caminho);
            if tipos.is_empty() {
                continue;
            }
            let Some(bytes) = escopo.ler(caminho) else {
                fora.push(ItemFora {
                    o_que: Texto::literal(caminho),
                    motivo: msg::secure_defaults_unreadable(),
                });
                continue;
            };
            varridos += 1;
            let texto = String::from_utf8_lossy(&bytes);
            let mut achados: Vec<Achado> = Vec::new();
            for tipo in tipos {
                match tipo {
                    Tipo::Nginx => achados.extend(nginx::analisar(&texto, &raiz)),
                    Tipo::Apache => achados.extend(apache::analisar(&texto, &raiz)),
                    Tipo::Haproxy => achados.extend(haproxy::analisar(&texto)),
                    Tipo::Caddy => achados.extend(caddy::analisar(&texto, &raiz)),
                    Tipo::Traefik => achados.extend(traefik::analisar(&texto)),
                    // Com `go.work` no diretório ou acima, o Go ignora o `godebug` do `go.mod`:
                    // valem as linhas do `go.work`, que é candidato por si.
                    Tipo::GoMod => {
                        if !tem_go_work_acima(caminho, &todos) {
                            achados.extend(go::analisar_godebug(&texto));
                        }
                    }
                    Tipo::GoWork => achados.extend(go::analisar_godebug(&texto)),
                    Tipo::GoFonte => achados.extend(go::analisar_fonte(caminho, &texto)),
                    Tipo::Cargo => match cargo::analisar(&texto) {
                        Ok(a) => achados.extend(a),
                        Err(motivo) => fora.push(ItemFora {
                            o_que: Texto::literal(caminho),
                            motivo,
                        }),
                    },
                }
            }
            for a in achados {
                match a {
                    Achado::Critica {
                        regra,
                        linha,
                        evidencia,
                    } => {
                        if vistos.insert((
                            regra.to_string(),
                            caminho.clone(),
                            linha,
                            evidencia.para_id(),
                        )) {
                            saida.criticas.push(Critica {
                                regra: regra.to_string(),
                                nivel_origem: None,
                                local: local(grupo, caminho, linha),
                                evidencia,
                                ferramenta: "repo-guard".to_string(),
                            });
                        }
                    }
                    Achado::Conferir {
                        o_que,
                        motivo,
                        linha,
                    } => {
                        if vistos_conferir.insert((caminho.clone(), linha, o_que.em(Idioma::En))) {
                            saida.conferir_a_mao.push(ConferirAMao {
                                validador: ID.to_string(),
                                o_que,
                                motivo,
                                arquivo: Some(caminho.clone()),
                                linha: Some(linha),
                            });
                        }
                    }
                    Achado::Fora { o_que } => {
                        if vistos_fora.insert(o_que.clone()) {
                            fora.push(ItemFora {
                                o_que: Texto::Literal(o_que),
                                motivo: msg::secure_defaults_include_outside(),
                            });
                        }
                    }
                }
            }
        }

        saida.cobertura = Cobertura {
            itens_varridos: varridos,
            fora,
        };
        Ok(saida)
    }
}
