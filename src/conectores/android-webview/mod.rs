//! Conector `android-webview` (§4.4, "Android (stack)"): heurísticas simples sobre Kotlin e Java (sem
//! comentários, fora de cadeias) e sobre o HTML que a WebView do app carrega (`assets/`, `res/raw/`).
//!
//! - `javascript-bridge`: cada chamada da ponte JavaScript (a API `addJavascriptInterface`), listando os
//!   métodos `@JavascriptInterface` da classe passada quando ela é resolvida no mesmo arquivo ou num arquivo
//!   da mesma pasta (mesmo pacote). Sem resolver, a crítica sai do mesmo jeito e um item vai para
//!   `conferir_a_mao`.
//! - `allow-file-access`: acesso a arquivo ligado com `true` (as três variantes, por método ou por
//!   propriedade Kotlin).
//! - `debugging-outside-debug`: depuração da WebView ligada com `true` sem guarda: nenhum bloco que a
//!   envolve (nem a própria linha, nem a linha anterior de um `if` sem chaves) testa `BuildConfig.DEBUG` sem
//!   negação ou `FLAG_DEBUGGABLE` sem `== 0`.
//! - `file-scheme`: `loadUrl`/`loadDataWithBaseURL` com uma cadeia que começa pelo esquema `file:`.
//! - `weak-csp`: `<meta http-equiv="Content-Security-Policy">` fora de comentário HTML, com `'unsafe-inline'`,
//!   `'unsafe-eval'` ou a fonte `*` em `default-src`, `script-src`, `connect-src` ou `frame-src`.
//!
//! Linear no tamanho do arquivo: linhas e blocos vêm do índice do `gradle::Arquivo`, os argumentos de uma
//! chamada são lidos até um teto e a classe de cada objeto da ponte é resolvida uma vez por arquivo.
//!
//! Conjuntos de debug e de teste são lidos e contados, sem crítica. Limites (documentados no README):
//! guarda por retorno antecipado não é vista; a classe da ponte só é achada no mesmo arquivo ou pacote; HTML
//! sem nenhuma CSP não é crítica.

use crate::conectores::android_build::gradle::Arquivo;
use crate::conectores::android_manifest::{em_conjunto_nao_entregue, em_pasta_gerada};
use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, Texto};
use crate::stack::Stack;
use crate::validador::{Contexto, SaidaValidador, Validador};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

const ID: &str = "android-webview";
const PONTE: &str = "android-webview.javascript-bridge";
const ARQUIVO: &str = "android-webview.allow-file-access";
const DEPURACAO: &str = "android-webview.debugging-outside-debug";
const ESQUEMA: &str = "android-webview.file-scheme";
const CSP: &str = "android-webview.weak-csp";

/// Quantos métodos da ponte entram na evidência.
const MAX_METODOS: usize = 20;

pub struct AndroidWebview;

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("regex fixa do android-webview")
}

static CHAMADA_PONTE: LazyLock<Regex> = LazyLock::new(|| rx(r"\baddJavascriptInterface\s*\("));
static ACESSO_METODO: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"\b(setAllowFileAccess|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs)\s*\(\s*true\s*\)",
    )
});
static ACESSO_PROPRIEDADE: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"\b(allowFileAccess|allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs)\s*=\s*true\b",
    )
});
static DEPURA: LazyLock<Regex> =
    LazyLock::new(|| rx(r"\bsetWebContentsDebuggingEnabled\s*\(\s*true\s*\)"));
static CARREGA_FILE: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"\b(loadUrl|loadDataWithBaseURL)\s*\(\s*"file:"#));
static NEGADO: LazyLock<Regex> =
    LazyLock::new(|| rx(r"!\s*BuildConfig\.DEBUG\b|BuildConfig\.DEBUG\s*==\s*false"));
static DEBUG: LazyLock<Regex> = LazyLock::new(|| rx(r"\bBuildConfig\.DEBUG\b"));
static FLAG_NEGADA: LazyLock<Regex> =
    LazyLock::new(|| rx(r"FLAG_DEBUGGABLE\s*\)*\s*==\s*0\b|\b0\s*==\s*\(?[^)=]*FLAG_DEBUGGABLE"));
static COMENTARIO_HTML: LazyLock<Regex> = LazyLock::new(|| rx(r"(?s)<!--.*?-->"));
static CLASSE_CONSTRUIDA: LazyLock<Regex> =
    LazyLock::new(|| rx(r"^(?:new\s+)?([A-Z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("));
static IDENTIFICADOR: LazyLock<Regex> =
    LazyLock::new(|| rx(r"^(?:this\.)?([A-Za-z_][A-Za-z0-9_]*)$"));
static METODO_PONTE: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"@(?:android\.webkit\.)?JavascriptInterface\b\s*(?:@[A-Za-z_][A-Za-z0-9_.]*\s*(?:\([^)]*\))?\s*)*(?:[^(@]*?\bfun\s+([A-Za-z_][A-Za-z0-9_]*)|[^(@]*?\b([A-Za-z_][A-Za-z0-9_]*)\s*\()",
    )
});
static META: LazyLock<Regex> = LazyLock::new(|| rx(r"(?is)<meta\b[^>]*>"));
static EQUIV_CSP: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"(?i)http-equiv\s*=\s*["']?content-security-policy["']?"#));
static CONTEUDO: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"(?is)\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')"#));

/// Kotlin ou Java fora das pastas geradas. É o que o `patterns` consulta para descartar os achados
/// `mobile.webview-*` (dono único).
pub fn codigo_lido(caminho: &str) -> bool {
    (caminho.ends_with(".kt") || caminho.ends_with(".java")) && !em_pasta_gerada(caminho)
}

/// HTML que a WebView do app pode carregar: em `src/<conjunto>/assets/` ou em `res/raw/`.
fn html_do_app(caminho: &str) -> bool {
    let l = caminho.to_ascii_lowercase();
    if !(l.ends_with(".html") || l.ends_with(".htm")) || em_pasta_gerada(caminho) {
        return false;
    }
    let seg: Vec<&str> = caminho.split('/').collect();
    seg.windows(3).any(|w| w[0] == "src" && w[2] == "assets")
        || seg.windows(2).any(|w| w[0] == "res" && w[1] == "raw")
}

fn pasta(caminho: &str) -> &str {
    caminho.rsplit_once('/').map_or("", |(p, _)| p)
}

struct Fonte {
    caminho: String,
    arquivo: Arquivo,
}

/// Até onde os argumentos de uma chamada são lidos.
const MAX_ARGUMENTOS: usize = 4096;

/// Quantos objetos e quantas classes distintas são resolvidos por arquivo (cada um relê o arquivo). Além
/// disso a ponte fica não resolvida: continua acusada e vai para conferir à mão.
const MAX_RESOLUCOES: usize = 64;

/// Janela lida depois de cada ocorrência da palavra-chave de um padrão.
const JANELA: usize = 256;

/// Os casamentos de `re` que começam numa ocorrência de uma das `chaves` (com fronteira de palavra antes):
/// início, fim e o identificador do início (o nome da API). A busca da palavra-chave usa a biblioteca
/// padrão; a regex só roda numa janela curta, para o custo ficar linear e baixo mesmo em arquivo grande.
fn ocorrencias<'t>(t: &'t str, chaves: &[&str], re: &Regex) -> Vec<(usize, usize, &'t str)> {
    let b = t.as_bytes();
    let mut v = Vec::new();
    for chave in chaves {
        for (i, _) in t.match_indices(chave) {
            if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') {
                continue;
            }
            let mut fim = (i + JANELA).min(t.len());
            while !t.is_char_boundary(fim) {
                fim -= 1;
            }
            if let Some(m) = re.find(&t[i..fim])
                && m.start() == 0
            {
                let nome_fim = i + t[i..]
                    .bytes()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                    .count();
                v.push((i, i + m.end(), &t[i..nome_fim]));
            }
        }
    }
    v.sort_by_key(|(i, _, _)| *i);
    v
}

/// Os argumentos de primeiro nível da chamada cujo `(` está em `abre`.
fn argumentos(a: &Arquivo, abre: usize) -> Vec<String> {
    let t = a.limpo();
    let b = t.as_bytes();
    let mut prof = 0i32;
    let mut ini = abre + 1;
    let mut v = Vec::new();
    for i in abre..b.len().min(abre + MAX_ARGUMENTOS) {
        if !a.em_codigo(i) {
            continue;
        }
        match b[i] {
            b'(' | b'[' | b'{' => prof += 1,
            b')' | b']' | b'}' => {
                prof -= 1;
                if prof == 0 {
                    v.push(t[ini..i].trim().to_string());
                    return v;
                }
            }
            b',' if prof == 1 => {
                v.push(t[ini..i].trim().to_string());
                ini = i + 1;
            }
            _ => {}
        }
    }
    v
}

/// `true` se o texto testa a compilação de debug sem negação.
fn guarda(t: &str) -> bool {
    if !t.contains("BuildConfig.DEBUG") && !t.contains("FLAG_DEBUGGABLE") {
        return false;
    }
    (DEBUG.is_match(t) && !NEGADO.is_match(t))
        || (t.contains("FLAG_DEBUGGABLE") && !FLAG_NEGADA.is_match(t))
}

/// `true` se a chamada em `pos` está protegida por um teste de debug.
fn protegido(a: &Arquivo, pos: usize) -> bool {
    let t = a.limpo();
    // O cabeçalho de cada bloco que envolve: do fim da instrução anterior até o `{`.
    for abre in a.aberturas(pos) {
        let ini = t[..abre].rfind([';', '{', '}']).map_or(0, |i| i + 1);
        if guarda(&t[ini..abre]) {
            return true;
        }
    }
    // `if (...) chamada` na mesma linha, ou `if (...)` sozinho na linha anterior.
    let ini_linha = a.inicio_da_linha(pos);
    // Sem o receptor (`WebView.`, `android.webkit.WebView.`) antes da chamada.
    let antes = t[ini_linha..pos]
        .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '?'));
    if antes.trim().is_empty() {
        if ini_linha > 0 {
            let ini_ant = a.inicio_da_linha(ini_linha - 1);
            let anterior = t[ini_ant..ini_linha - 1].trim();
            return anterior.starts_with("if") && anterior.ends_with(')') && guarda(anterior);
        }
        return false;
    }
    antes.trim_start().starts_with("if") && guarda(antes)
}

/// Os métodos `@JavascriptInterface` do corpo da classe `classe` em `a`, se a classe estiver nele.
fn metodos_da_classe(a: &Arquivo, classe: &str) -> Option<BTreeSet<String>> {
    let t = a.limpo();
    let decl = rx(&format!(
        r"\b(?:class|object)\s+{}\b",
        regex::escape(classe)
    ));
    for m in decl.find_iter(t) {
        if !a.em_codigo(m.start()) {
            continue;
        }
        let Some(rel) = t[m.end()..].find('{') else {
            continue;
        };
        let abre = m.end() + rel;
        // Entre o nome e o `{` não pode haver fim de instrução (outra declaração).
        if t[m.end()..abre].contains(';') {
            continue;
        }
        let fecha = a.fecha(abre).unwrap_or(t.len());
        let corpo = &t[abre..fecha];
        let nomes = METODO_PONTE
            .captures_iter(corpo)
            .filter(|c| a.em_codigo(abre + c.get(0).map_or(0, |g| g.start())))
            .filter_map(|c| c.get(1).or_else(|| c.get(2)))
            .map(|g| g.as_str().to_string())
            .collect();
        return Some(nomes);
    }
    None
}

/// As declarações de classe do arquivo, na ordem: onde cada uma termina e o nome.
fn classes_declaradas(a: &Arquivo) -> Vec<(usize, String)> {
    let classe = rx(r"\b(?:class|object)\s+([A-Z][A-Za-z0-9_]*)");
    classe
        .captures_iter(a.limpo())
        .map(|c| (c.get(0).map_or(0, |g| g.end()), c[1].to_string()))
        .collect()
}

/// A classe do objeto passado à ponte, pelo primeiro argumento. `this` (resolvido pelo chamador, com
/// `classes_declaradas`) não passa por aqui.
fn classe_do_objeto(a: &Arquivo, arg: &str) -> Option<String> {
    if let Some(c) = CLASSE_CONSTRUIDA.captures(arg) {
        return Some(c[1].to_string());
    }
    if let Some(r) = arg.strip_prefix("this@") {
        return Some(r.trim().to_string());
    }
    let t = a.limpo();
    let id = IDENTIFICADOR.captures(arg)?.get(1)?.as_str();
    let e = regex::escape(id);
    let padroes = [
        format!(r"\b(?:val|var)\s+{e}\b[^=\n]*=\s*(?:new\s+)?([A-Z][A-Za-z0-9_]*)\s*\("),
        format!(r"\b{e}\s*=\s*new\s+([A-Z][A-Za-z0-9_]*)\s*\("),
        format!(r"\b{e}\s*:\s*([A-Z][A-Za-z0-9_]*)"),
        format!(r"\b([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?\s+{e}\s*[=;,)]"),
    ];
    padroes
        .iter()
        .find_map(|p| rx(p).captures(t).map(|c| c[1].to_string()))
}

fn cadeia(arg: &str) -> String {
    let a = arg.trim();
    if a.len() >= 2 && a.starts_with('"') && a.ends_with('"') {
        a[1..a.len() - 1].to_string()
    } else {
        "?".to_string()
    }
}

struct Execucao<'a> {
    rastreados: &'a [String],
    saida: SaidaValidador,
}

impl Execucao<'_> {
    fn critica(&mut self, regra: &str, arquivo: &str, linha: u32, evidencia: Evidencia) {
        let grupo = if self.rastreados.iter().any(|c| c == arquivo) {
            Grupo::Rastreado
        } else {
            Grupo::NaoRastreado
        };
        self.saida.criticas.push(Critica {
            regra: regra.to_string(),
            nivel_origem: None,
            local: Local {
                grupo,
                arquivo: Some(arquivo.to_string()),
                linha: Some(linha),
                commit: None,
            },
            evidencia,
            ferramenta: "repo-guard".to_string(),
            ajuste: Default::default(),
        });
    }

    fn codigo(&mut self, f: &Fonte, mesma_pasta: &[&Fonte]) {
        let a = &f.arquivo;
        let t = a.limpo();
        let c = f.caminho.as_str();

        // A classe de cada argumento e os métodos de cada classe são resolvidos uma vez por arquivo.
        let mut classes: HashMap<String, Option<String>> = HashMap::new();
        let mut metodos_de: HashMap<String, Option<BTreeSet<String>>> = HashMap::new();
        // Lidas na primeira ponte com `this`: reler o arquivo a cada uma seria quadrático.
        let mut declaradas: Option<Vec<(usize, String)>> = None;
        for (m_start, fim, _) in ocorrencias(t, &["addJavascriptInterface"], &CHAMADA_PONTE)
            .into_iter()
            .filter(|(i, _, _)| a.em_codigo(*i))
        {
            let args = argumentos(a, fim - 1);
            let nome = args.get(1).map_or_else(|| "?".to_string(), |x| cadeia(x));
            let linha = a.linha(m_start);
            let classe = args.first().and_then(|x| {
                if x == "this" {
                    // A última classe declarada antes da chamada.
                    let d = declaradas.get_or_insert_with(|| classes_declaradas(a));
                    let n = d.partition_point(|&(fim, _)| fim <= m_start);
                    return n.checked_sub(1).map(|i| d[i].1.clone());
                }
                if !classes.contains_key(x) && classes.len() >= MAX_RESOLUCOES {
                    return None;
                }
                classes
                    .entry(x.clone())
                    .or_insert_with(|| classe_do_objeto(a, x))
                    .clone()
            });
            let metodos = classe.as_ref().and_then(|k| {
                if !metodos_de.contains_key(k) && metodos_de.len() >= MAX_RESOLUCOES {
                    return None;
                }
                metodos_de
                    .entry(k.clone())
                    .or_insert_with(|| {
                        metodos_da_classe(a, k).or_else(|| {
                            mesma_pasta
                                .iter()
                                .find_map(|o| metodos_da_classe(&o.arquivo, k))
                        })
                    })
                    .clone()
            });
            let evidencia = match (classe, metodos) {
                (Some(k), Some(ms)) if !ms.is_empty() => {
                    let mut lista: Vec<String> = ms.into_iter().take(MAX_METODOS).collect();
                    if lista.len() == MAX_METODOS {
                        lista.push("…".to_string());
                    }
                    msg::android_webview_bridge_methods(&k, lista.join(", "), &nome)
                }
                (Some(k), Some(_)) => msg::android_webview_bridge_no_methods(&k, &nome),
                _ => {
                    self.saida.conferir_a_mao.push(ConferirAMao {
                        validador: ID.to_string(),
                        o_que: Texto::Msg(msg::android_webview_bridge_unresolved(&nome)),
                        motivo: msg::android_webview_check_bridge(),
                        arquivo: Some(c.to_string()),
                        linha: Some(linha),
                    });
                    msg::android_webview_bridge_unresolved(&nome)
                }
            };
            self.critica(PONTE, c, linha, Evidencia::msg(evidencia));
        }

        for (i, _, nome) in ocorrencias(t, &["setAllow"], &ACESSO_METODO) {
            if a.em_codigo(i) {
                self.critica(
                    ARQUIVO,
                    c,
                    a.linha(i),
                    Evidencia::texto(format!("{nome}(true)")),
                );
            }
        }
        for (i, _, nome) in ocorrencias(
            t,
            &["allowFileAccess", "allowUniversalAccessFromFileURLs"],
            &ACESSO_PROPRIEDADE,
        ) {
            if a.em_codigo(i) {
                self.critica(
                    ARQUIVO,
                    c,
                    a.linha(i),
                    Evidencia::texto(format!("{nome} = true")),
                );
            }
        }
        let depura = concat!("setWebContents", "DebuggingEnabled");
        for (i, _, _) in ocorrencias(t, &[depura], &DEPURA) {
            if a.em_codigo(i) && !protegido(a, i) {
                self.critica(
                    DEPURACAO,
                    c,
                    a.linha(i),
                    Evidencia::texto(concat!("setWebContents", "DebuggingEnabled(true)")),
                );
            }
        }
        for (i, _, nome) in ocorrencias(t, &["loadUrl", "loadDataWithBaseURL"], &CARREGA_FILE) {
            if a.em_codigo(i) {
                self.critica(
                    ESQUEMA,
                    c,
                    a.linha(i),
                    Evidencia::texto(format!("{nome}(\"file://…\")")),
                );
            }
        }
    }

    fn html(&mut self, caminho: &str, texto: &str) {
        // Comentários HTML viram espaços, mantendo as quebras de linha (e as linhas dos achados).
        let sem_comentario = COMENTARIO_HTML.replace_all(texto, |c: &regex::Captures| {
            c[0].chars()
                .map(|x| if x == '\n' { '\n' } else { ' ' })
                .collect::<String>()
        });
        let texto: &str = &sem_comentario;
        for m in META.find_iter(texto) {
            let tag = m.as_str();
            if !EQUIV_CSP.is_match(tag) {
                continue;
            }
            let Some(c) = CONTEUDO.captures(tag) else {
                continue;
            };
            let politica = c.get(1).or_else(|| c.get(2)).map_or("", |g| g.as_str());
            let mut fracos: Vec<&str> = Vec::new();
            for diretiva in politica.split(';') {
                let mut toks = diretiva.split_ascii_whitespace();
                let nome = toks.next().unwrap_or("").to_ascii_lowercase();
                // `*` só pesa onde decide o código e a rede; em `img-src` ou `style-src` é comum e menor.
                let estrela_pesa = matches!(
                    nome.as_str(),
                    "default-src" | "script-src" | "connect-src" | "frame-src"
                );
                for tok in toks {
                    let l = tok.to_ascii_lowercase();
                    let fraco = match l.as_str() {
                        "'unsafe-inline'" => Some("'unsafe-inline'"),
                        "'unsafe-eval'" => Some("'unsafe-eval'"),
                        "*" if estrela_pesa => Some("*"),
                        _ => None,
                    };
                    if let Some(f) = fraco
                        && !fracos.contains(&f)
                    {
                        fracos.push(f);
                    }
                }
            }
            if !fracos.is_empty() {
                let linha = texto[..m.start()].matches('\n').count() as u32 + 1;
                self.critica(
                    CSP,
                    caminho,
                    linha,
                    Evidencia::msg(msg::android_webview_weak_csp(fracos.join(", "))),
                );
            }
        }
    }
}

impl Validador for AndroidWebview {
    fn id(&self) -> &'static str {
        ID
    }

    /// O núcleo deixa a stack a cargo do `aplica` de um conector implementado.
    fn aplica(&self, ctx: &Contexto) -> bool {
        ctx.stacks.contains(&Stack::Android)
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let escopo = &ctx.escopo;
        let caminhos: Vec<&String> = escopo
            .rastreados
            .iter()
            .chain(&escopo.nao_rastreados)
            .collect();
        let mut fora = Vec::new();
        let mut varridos = 0u64;
        let mut ler = |c: &str| -> Option<String> {
            match escopo.ler(c) {
                Some(b) => {
                    varridos += 1;
                    Some(String::from_utf8_lossy(&b).into_owned())
                }
                None => {
                    fora.push(ItemFora {
                        o_que: Texto::literal(c),
                        motivo: msg::coverage_unreadable(),
                    });
                    None
                }
            }
        };
        let mut fontes: Vec<Fonte> = Vec::new();
        let mut htmls: Vec<(String, String)> = Vec::new();
        for c in &caminhos {
            if codigo_lido(c) {
                if let Some(t) = ler(c) {
                    fontes.push(Fonte {
                        caminho: (*c).clone(),
                        arquivo: Arquivo::novo(&t),
                    });
                }
            } else if html_do_app(c)
                && let Some(t) = ler(c)
            {
                htmls.push(((*c).clone(), t));
            }
        }
        let mut por_pasta: BTreeMap<&str, Vec<&Fonte>> = BTreeMap::new();
        for f in &fontes {
            por_pasta.entry(pasta(&f.caminho)).or_default().push(f);
        }
        let mut e = Execucao {
            rastreados: &escopo.rastreados,
            saida: SaidaValidador::default(),
        };
        for f in &fontes {
            if em_conjunto_nao_entregue(&f.caminho) {
                continue;
            }
            let vizinhos: Vec<&Fonte> = por_pasta
                .get(pasta(&f.caminho))
                .map(|v| {
                    v.iter()
                        .copied()
                        .filter(|o| o.caminho != f.caminho)
                        .collect()
                })
                .unwrap_or_default();
            e.codigo(f, &vizinhos);
        }
        for (c, t) in &htmls {
            if !em_conjunto_nao_entregue(c) {
                e.html(c, t);
            }
        }
        let mut saida = e.saida;
        saida.cobertura = Cobertura {
            itens_varridos: varridos,
            fora,
        };
        Ok(saida)
    }
}
