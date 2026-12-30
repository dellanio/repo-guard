//! Validador `secure-defaults` (§4.4): regressão explícita de padrão seguro na configuração de
//! servidores (nginx, Apache, HAProxy, Caddy, Traefik), no `go.mod`/`go.work`/`//go:debug`, no
//! `Cargo.toml` e no código de aplicação. Sem configuração vale o padrão do runtime e não há crítica.
//!
//! Duas partes:
//! - **configuração:** os leitores deste módulo, sem ferramenta externa;
//! - **código:** o Opengrep com as regras próprias de `rules/tls-code.yml` (TLS sem verificação,
//!   protocolo antigo e lista fixa de grupos sem híbrido em Go, Python, JavaScript/TypeScript,
//!   Java/Kotlin e C#), pelo mesmo motor do sabor declarativo e com os mesmos argumentos fixos do `sast`.
//!   Sem arquivo de código, essa parte não roda e o Opengrep não faz falta. Sem o Opengrep, ou com ele
//!   falhando, a parte de código vira um `not_verified` parcial e as críticas da configuração continuam
//!   saindo; se não há nada de configuração, o validador inteiro fica `not_verified`.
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

use crate::conectores::declarativo::{
    self, DECLARATIVOS, Declarativo, Rodada, regras_embutidas, rodar_motor,
};
use crate::escopo::Escopo;
use crate::ferramentas::checagem::pronta;
use crate::ferramentas::{self, Ferramenta};
use crate::i18n::{Idioma, Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto,
};
use crate::validador::requisitos_com;
use crate::validador::{Contexto, SaidaValidador, Validador};
use crate::valor_externo;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::LazyLock;
use std::time::Instant;

const ID: &str = "secure-defaults";
/// A ferramenta da parte de código.
const OPENGREP: &str = "opengrep";
/// O conector de quem a parte de código lê os argumentos fixos do Opengrep (`run.args`) e os códigos de
/// saída aceitos (`run.exit_codes`), para as duas execuções nunca divergirem.
const ARGS_DE: &str = "sast";

/// O código que a parte com o Opengrep confere: Go, Python, JavaScript/TypeScript, Java/Kotlin e C#.
const ARQUIVOS_DE_CODIGO: [&str; 14] = [
    "**/*.go",
    "**/*.py",
    "**/*.js",
    "**/*.mjs",
    "**/*.cjs",
    "**/*.jsx",
    "**/*.ts",
    "**/*.tsx",
    "**/*.mts",
    "**/*.cts",
    "**/*.java",
    "**/*.kt",
    "**/*.kts",
    "**/*.cs",
];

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

/// `true` se algum leitor de configuração deste módulo lê `caminho` (nginx, Apache, HAProxy, Caddy,
/// Traefik, `go.mod`, `go.work`, fonte Go e `Cargo.toml`). O `patterns` usa para saber se o
/// `secure-defaults` cobre o arquivo de um achado do Safe Anything.
pub(crate) fn configuracao_lida(caminho: &str) -> bool {
    !tipos_do_caminho(caminho).is_empty()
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

static CODIGO: LazyLock<GlobSet> = LazyLock::new(|| conjunto(&ARQUIVOS_DE_CODIGO));

/// `true` se `caminho` é código que a parte com o Opengrep confere (o filtro dela). O `patterns` usa para
/// saber se o `secure-defaults` cobre o arquivo de um achado do Safe Anything.
pub(crate) fn codigo_conferido(caminho: &str) -> bool {
    CODIGO.is_match(caminho)
}

/// Algum arquivo do escopo é código que a parte com o Opengrep confere?
fn tem_codigo(escopo: &Escopo) -> bool {
    escopo
        .rastreados
        .iter()
        .chain(escopo.nao_rastreados.iter())
        .any(|c| CODIGO.is_match(c))
}

fn opengrep() -> Option<&'static Ferramenta> {
    ferramentas::buscar(OPENGREP)
}

/// O `run:` do `sast`, de onde saem os argumentos e os códigos de saída do Opengrep.
fn execucao_do_opengrep() -> Option<&'static Declarativo> {
    DECLARATIVOS
        .iter()
        .find(|d| d.id == ARGS_DE && d.ferramenta == OPENGREP)
}

/// Roda o Opengrep `bin` com as regras próprias sobre o código do escopo.
fn rodar_codigo(bin: &Path, escopo: &Escopo, prazo: Instant) -> Result<SaidaValidador, Msg> {
    // Sem o `run:` do `sast` (um erro interno que um teste impede), não há com que rodar.
    let d = execucao_do_opengrep().ok_or_else(msg::engine_embedded_rules_failed)?;
    let r = Rodada {
        validador: ID,
        ferramenta: OPENGREP,
        args: d.args,
        codigos: d.codigos,
        arquivos: &CODIGO,
        regras: regras_embutidas(ID),
    };
    rodar_motor(&r, bin, escopo, prazo)
}

/// Junta à saída dos leitores de configuração a da parte de código. Um arquivo que os leitores leram
/// (um `.go`, pelo `//go:debug`) e que o Opengrep varreu conta uma vez em `itens_varridos`: só não foi
/// varrido o que a parte de código pôs em `cobertura.fora`.
fn juntar(saida: &mut SaidaValidador, codigo: SaidaValidador, lidos: &BTreeSet<String>) {
    let fora_do_codigo: HashSet<&str> = codigo
        .cobertura
        .fora
        .iter()
        .filter_map(|i| match &i.o_que {
            Texto::Literal(c) => Some(c.as_str()),
            Texto::Msg(_) => None,
        })
        .collect();
    let nos_dois = lidos
        .iter()
        .filter(|c| CODIGO.is_match(c.as_str()) && !fora_do_codigo.contains(c.as_str()))
        .count() as u64;
    saida.cobertura.itens_varridos += codigo.cobertura.itens_varridos.saturating_sub(nos_dois);
    saida.cobertura.fora.extend(codigo.cobertura.fora);
    saida.criticas.extend(codigo.criticas);
    saida.nao_verificados.extend(codigo.nao_verificados);
    saida.conferir_a_mao.extend(codigo.conferir_a_mao);
}

fn local(grupo: Grupo, arquivo: &str, linha: u32) -> Local {
    Local {
        grupo,
        arquivo: Some(arquivo.to_string()),
        linha: Some(linha),
        commit: None,
    }
}

/// O que os leitores de configuração devolvem: a saída, os caminhos lidos e quantos candidatos havia
/// (lidos ou não).
struct Configuracao {
    saida: SaidaValidador,
    lidos: BTreeSet<String>,
    candidatos: usize,
}

/// O `not_verified` parcial da parte de código.
fn parte_de_codigo(motivo: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::Msg(msg::secure_defaults_code_part()),
        motivo,
        como_resolver: msg::validator_fix_cause(),
    }
}

impl PadraoSeguro {
    /// Como `executar`, com o executável do Opengrep em `bin` (`None`: ausente). Público para os testes.
    pub fn executar_com(&self, ctx: &Contexto, bin: Option<&Path>) -> Result<SaidaValidador, Msg> {
        let prazo = Instant::now() + declarativo::ORCAMENTO;
        let Configuracao {
            mut saida,
            lidos,
            candidatos,
        } = configuracoes(&ctx.escopo);
        if !tem_codigo(&ctx.escopo) {
            return Ok(saida);
        }
        let codigo = match bin {
            Some(bin) => rodar_codigo(bin, &ctx.escopo, prazo),
            None => Err(msg::secure_defaults_code_needs_opengrep(
                opengrep().map_or("", |f| f.versao),
            )),
        };
        match codigo {
            Ok(c) => juntar(&mut saida, c, &lidos),
            // Sem nada de configuração, a parte de código é o validador inteiro.
            Err(motivo) if candidatos == 0 => return Err(motivo),
            Err(motivo) => saida.nao_verificados.push(parte_de_codigo(motivo)),
        }
        Ok(saida)
    }
}

impl Validador for PadraoSeguro {
    fn id(&self) -> &'static str {
        ID
    }

    /// Os leitores do repo-guard e, na parte de código, o Opengrep.
    fn ferramenta(&self) -> &'static str {
        "repo-guard, opengrep"
    }

    /// A versão do Opengrep no manifesto (os leitores não têm versão própria além da do repo-guard).
    fn versao(&self) -> Option<String> {
        opengrep().map(|f| f.versao.to_string())
    }

    fn motivo_nao_aplica(&self) -> Msg {
        msg::secure_defaults_not_applicable()
    }

    fn aplica(&self, ctx: &Contexto) -> bool {
        tem_codigo(&ctx.escopo)
            || ctx
                .escopo
                .rastreados
                .iter()
                .chain(ctx.escopo.nao_rastreados.iter())
                .any(|c| !tipos_do_caminho(c).is_empty())
    }

    fn conferir_requisitos(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        if !tem_codigo(&ctx.escopo) {
            return Ok(requisitos_com(Vec::new()));
        }
        let Err(motivo) = pronta(opengrep(), || {
            msg::secure_defaults_code_needs_opengrep(opengrep().map_or("", |f| f.versao))
        }) else {
            return Ok(requisitos_com(Vec::new()));
        };
        // Como em `executar_com`: sem nada de configuração, a parte de código é o conector inteiro.
        let tem_configuracao = ctx
            .escopo
            .rastreados
            .iter()
            .chain(ctx.escopo.nao_rastreados.iter())
            .any(|c| !tipos_do_caminho(c).is_empty());
        if !tem_configuracao {
            return Err(motivo);
        }
        Ok(requisitos_com(vec![parte_de_codigo(motivo)]))
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let bin = opengrep().and_then(ferramentas::localizar);
        self.executar_com(ctx, bin.as_deref())
    }
}

/// Os leitores de configuração sobre os candidatos do escopo.
fn configuracoes(escopo: &Escopo) -> Configuracao {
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
    let mut lidos: BTreeSet<String> = BTreeSet::new();
    let mut candidatos_vistos = 0usize;
    let mut fora: Vec<ItemFora> = Vec::new();
    let mut vistos: BTreeSet<(String, String, u32, String)> = BTreeSet::new();
    let mut vistos_conferir: BTreeSet<(String, u32, String)> = BTreeSet::new();
    let mut vistos_fora: BTreeSet<String> = BTreeSet::new();

    for (grupo, caminho) in candidatos {
        let tipos = tipos_do_caminho(caminho);
        if tipos.is_empty() {
            continue;
        }
        candidatos_vistos += 1;
        let Some(bytes) = escopo.ler(caminho) else {
            fora.push(ItemFora {
                o_que: Texto::literal(caminho),
                motivo: msg::secure_defaults_unreadable(),
            });
            continue;
        };
        lidos.insert(caminho.clone());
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
                            ajuste: Default::default(),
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
        itens_varridos: lidos.len() as u64,
        fora,
    };
    Configuracao {
        saida,
        lidos,
        candidatos: candidatos_vistos,
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    /// A parte de código roda o Opengrep com os argumentos e os códigos de saída do `sast`, lidos do
    /// `run:` dele: as flags fixas (supressão inline e lista de ignorados desligadas) valem para as duas.
    #[test]
    fn opengrep_roda_com_o_run_do_sast() {
        let d = execucao_do_opengrep().expect("o sast é declarativo e roda o opengrep");
        for flag in [
            "--config",
            "{config}",
            "--no-rewrite-rule-ids",
            "--disable-nosem",
            "--x-ignore-semgrepignore-files",
            "--json",
            "{saida}",
            "{pasta}",
        ] {
            assert!(d.args.contains(&flag), "{flag}: {:?}", d.args);
        }
        assert_eq!(d.codigos, &[0]);
        assert_eq!(
            regras_embutidas(ID)
                .iter()
                .map(|(n, _)| *n)
                .collect::<Vec<_>>(),
            vec!["tls-code.yml"]
        );
    }

    #[test]
    fn codigo_das_linguagens_da_parte_de_codigo() {
        for c in [
            "a.go", "b/a.py", "a.js", "a.mjs", "a.cjs", "a.jsx", "a.ts", "a.tsx", "a.mts", "a.cts",
            "A.java", "A.kt", "a.kts", "A.cs",
        ] {
            assert!(CODIGO.is_match(c), "{c}");
        }
        for c in ["a.rs", "a.php", "a.rb", "nginx.conf", "a.go.fixture"] {
            assert!(!CODIGO.is_match(c), "{c}");
        }
    }
}
