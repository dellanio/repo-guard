//! Detectores puros de rastro de IA sobre um texto inteiro (arquivo, blob, mensagem ou nota).
//!
//! Nenhum trecho do texto sai daqui: a evidência é montada só com constantes deste módulo e a parte
//! variável vira `[REDACTED]`. A chave é o SHA-256 da linha (ou das linhas) do achado e serve só para
//! deduplicar em memória.
//!
//! Os marcadores são montados por concatenação para que nenhuma linha deste fonte contenha um deles
//! inteiro: a auto-varredura do repo-guard não pode acusar o próprio detector.

use regex::bytes::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::LazyLock;

pub const TRANSCRIPT: &str = "ai-traces.transcript";
pub const ENVELOPE: &str = "ai-traces.prompt-envelope";
pub const DIALOGUE: &str = "ai-traces.dialogue";
pub const LINK: &str = "ai-traces.conversation-link";
pub const PHRASE: &str = "ai-traces.chat-phrase";
pub const NOTE: &str = "ai-traces.conversation-note";
pub const TRAILER: &str = "ai-traces.agent-trailer";

/// Um rastro encontrado. `linha` começa em 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Achado {
    pub regra: &'static str,
    pub linha: u32,
    /// Texto fixo deste módulo, com a parte variável mascarada.
    pub evidencia: String,
    /// SHA-256 da linha (ou das linhas) do achado.
    pub chave: [u8; 32],
}

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("regex fixa dos detectores de rastro de IA")
}

/// `a` e `b` juntos. Só existe para que o marcador nunca apareça inteiro neste fonte.
fn j(a: &str, b: &str) -> String {
    [a, b].concat()
}

const RED: &str = "[REDACTED]";

// ---- marcadores ----------------------------------------------------------------------------------

static NOMES_ENVELOPE: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        j("USER", "_REQUEST"),
        j("SYSTEM", "_MESSAGE"),
        j("EXTREMELY", "_IMPORTANT"),
        j("system", "-reminder"),
        j("pasted", "_content"),
    ]
});

static ENVELOPE_RX: LazyLock<Regex> = LazyLock::new(|| {
    let nomes: Vec<String> = NOMES_ENVELOPE.iter().map(|n| regex::escape(n)).collect();
    rx(&format!(r"<(/?)({})(?:[ \t][^>\n]*)?>", nomes.join("|")))
});
static URI_CONVERSA: LazyLock<Regex> =
    LazyLock::new(|| rx(&format!(r"{}://[A-Za-z0-9]", j("conver", "sation"))));
static DISPATCH: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r"{}[ \t]*:[ \t]*[A-Za-z0-9_\-]{{6,}}",
        j("Dispatch", " ID")
    ))
});

/// (padrão do host e do caminho, rótulo da evidência).
static LINKS: LazyLock<Vec<(Regex, String)>> = LazyLock::new(|| {
    let servicos: [(String, String); 7] = [
        (j("chat", r"gpt\.com/share/"), j("chat", "gpt.com/share/")),
        (
            j(r"chat\.open", r"ai\.com/share/"),
            j("chat.open", "ai.com/share/"),
        ),
        (j("cla", r"ude\.ai/share/"), j("cla", "ude.ai/share/")),
        (j("cla", r"ude\.ai/chat/"), j("cla", "ude.ai/chat/")),
        (j(r"g\.co/gem", "ini/share/"), j("g.co/gem", "ini/share/")),
        (
            j(r"gemini\.goo", r"gle\.com/share/"),
            j("gemini.goo", "gle.com/share/"),
        ),
        (
            j(r"aistudio\.goo", r"gle\.com/(?:app/)?prompts/"),
            j("aistudio.goo", "gle.com/prompts/"),
        ),
    ];
    servicos
        .into_iter()
        .map(|(p, rotulo)| {
            (
                rx(&format!(
                    r"(?i)(?:^|[^A-Za-z0-9.\-]){p}[A-Za-z0-9_\-]{{8,}}"
                )),
                rotulo,
            )
        })
        .collect()
});

/// Frases típicas de resposta de chat, em partes.
const FRASES_CHAT: &[(&str, &str)] = &[
    ("As an AI ", "language model"),
    ("As a large ", "language model"),
    ("I'm sorry, but ", "as an AI"),
    ("Certainly! ", "Here's"),
    ("Certainly! ", "Here is"),
    ("Of course! ", "Here's"),
    ("Of course! ", "Here is"),
    ("Sure! ", "Here's"),
    ("Sure! ", "Here is"),
    ("I hope this helps! ", "Let me know if"),
    ("Claro! Aqui ", "está"),
    ("Claro! Aqui ", "estão"),
    ("Claro! ", "Segue"),
    ("Como um modelo ", "de linguagem"),
    ("Como modelo ", "de linguagem"),
    ("Espero que isso ajude! ", "Se precisar"),
    ("¡Claro! Aquí ", "está"),
    ("¡Claro! Aquí ", "tienes"),
    ("Como modelo ", "de lenguaje"),
    ("Bien sûr ! ", "Voici"),
    ("Bien sûr! ", "Voici"),
    ("En tant que modèle ", "de langage"),
    ("作为一个AI", "语言模型"),
    ("作为AI", "语言模型"),
    ("作为一个人工智能", "语言模型"),
    ("当然！", "以下是"),
];

/// Notas internas de conversa, em partes.
const FRASES_NOTA: &[(&str, &str)] = &[
    ("decidiu ", "na conversa"),
    ("decidido ", "na conversa"),
    ("decidida ", "na conversa"),
    ("decidimos ", "na conversa"),
    ("colado ", "na sessão"),
    ("colada ", "na sessão"),
    ("colei ", "na sessão"),
    ("conforme ", "conversamos"),
    ("como conversamos ", "no chat"),
    ("decided ", "in the conversation"),
    ("decided ", "in our conversation"),
    ("pasted ", "in the session"),
    ("pasted ", "from the session"),
    ("pasted ", "from the chat"),
    ("as we discussed ", "in the chat"),
    ("as discussed ", "in our chat"),
    ("as discussed ", "in the conversation"),
    ("decidido ", "en la conversación"),
    ("pegado ", "en la sesión"),
    ("como hablamos ", "en el chat"),
    ("décidé ", "dans la conversation"),
    ("collé ", "dans la session"),
    ("comme convenu ", "dans la conversation"),
    ("在对话中", "决定"),
    ("粘贴在", "会话中"),
    ("在会话中", "粘贴"),
];

fn padrao_de_frase(a: &str, b: &str) -> String {
    regex::escape(&j(a, b))
        .replace(' ', r"[ \t\u{a0}\u{202f}]+")
        .replace('\'', "['’]")
}

fn conjunto(frases: &[(&str, &str)]) -> (Regex, Vec<Regex>) {
    let individuais: Vec<Regex> = frases
        .iter()
        .map(|(a, b)| rx(&format!("(?i){}", padrao_de_frase(a, b))))
        .collect();
    let todas: Vec<String> = frases.iter().map(|(a, b)| padrao_de_frase(a, b)).collect();
    (rx(&format!("(?i){}", todas.join("|"))), individuais)
}

static CHAT: LazyLock<(Regex, Vec<Regex>)> = LazyLock::new(|| conjunto(FRASES_CHAT));
static NOTA: LazyLock<(Regex, Vec<Regex>)> = LazyLock::new(|| conjunto(FRASES_NOTA));

const HUMANOS: &[&str] = &["User", "USER", "Usuário", "Usuario", "Human", "HUMAN"];
const IAS: &[&str] = &[
    "Assistant",
    "ASSISTANT",
    "Claude",
    "Codex",
    "Antigravity",
    "Hermes",
    "ChatGPT",
    "Gemini",
];

/// Rótulo de turno só no início da linha: espaços, uma `>` de citação opcional, o rótulo e dois-pontos.
/// Título, marcador de lista e negrito não contam.
static ROTULO: LazyLock<Regex> = LazyLock::new(|| {
    let todos: Vec<String> = HUMANOS
        .iter()
        .chain(IAS)
        .map(|r| regex::escape(r))
        .collect();
    rx(&format!(
        r"(?m)^[ \t]*(?:>[ \t]*)?({})[ \t]*:",
        todos.join("|")
    ))
});

/// Linha de título Markdown, que separa blocos de diálogo.
static TITULO: LazyLock<Regex> =
    LazyLock::new(|| rx(r"(?m)^[ \t]*(?:>[ \t]*)?\#{1,6}(?:[ \t]|\r?$)"));

/// Máximo de linhas sem rótulo entre dois turnos do mesmo diálogo.
const LINHAS_ENTRE_TURNOS: u32 = 6;

static PAPEL: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r#""{}"\s*:\s*"(user|human|assistant|model|system|tool)""#,
        j("ro", "le")
    ))
});
static TIPO_FERRAMENTA: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r#""{}"\s*:\s*"(tool_{}|tool_{})""#,
        j("ty", "pe"),
        "use",
        "result"
    ))
});

/// Nomes de exibição de agente: o nome inteiro do coautor precisa ser um deles. Um sobrenome ou um
/// prenome igual ao de um produto ("Claude Dupont", "Mark Cursor") não conta.
static NOME_AGENTE: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r"(?i)^(?:{}|{}(?:[ \t]+code)?|{}[ \t]+(?:opus|sonnet|haiku|fable)[ \t]+v?[0-9][0-9.]*|(?:github[ \t]+)?{}|{}|{}(?:[ \t]+code[ \t]+assist)?|{}[ \t]+agent|{}|{}|amazon[ \t]+q|{})$",
        j("cla", "ude[ \t]+code"),
        j("cla", "ude"),
        j("cla", "ude"),
        j("copi", "lot"),
        j("co", "dex"),
        j("gem", "ini"),
        j("cur", "sor"),
        j("dev", "in"),
        j("ai", "der"),
        j("ju", "les"),
    ))
});

/// Endereços de agente: o noreply da Anthropic, os bots de agente no GitHub e os noreply do Copilot e
/// do Cursor. Um funcionário com e-mail do domínio da empresa não conta.
static EMAIL_AGENTE: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r"(?i)^(?:{}|(?:[0-9]+\+)?(?:{})\[bot\]@{}|(?:[0-9]+\+)?{}@{}|{})$",
        j(r"noreply@anthro", r"pic\.com"),
        [
            j("devin-ai-", "integration"),
            j("copi", "lot-swe-agent"),
            j("copi", "lot"),
            j("google-labs-", "jules"),
            j("cur", "sor"),
            j("cur", "soragent"),
            j("cla", "ude"),
            j("chatgpt-", "codex-connector"),
            j("gemini-code-", "assist"),
            j("amazon-q-", "developer"),
        ]
        .join("|"),
        j(r"users\.nore", r"ply\.github\.com"),
        j("Copi", "lot"),
        j(r"users\.nore", r"ply\.github\.com"),
        j(r"cursoragent@cur", r"sor\.com"),
    ))
});

static COAUTOR: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r"(?i)^[ \t]*{}[ \t]*:[ \t]*([^<]*?)[ \t]*(?:<([^>]*)>)?[ \t]*$",
        j("co-authored", "-by")
    ))
});

/// "Generated with/by <ferramenta>" no início da linha (depois de emoji ou pontuação), com o nome de uma
/// ferramenta de agente logo em seguida e nada que pareça continuar um nome de pessoa.
static GERADO: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r"(?i)^[^A-Za-z0-9]*(?:{}|{}|{}|{})[ \t]*:?[ \t]*\[?((?:{})|(?:{})|(?:github[ \t]+)?{}|{}|{}(?:[ \t]+code[ \t]+assist)?|{}(?:[ \t]+agent)?|{}|{}|amazon[ \t]+q|{}|{})(?:\]|[ \t]*(?:$|\(|[.,;:!]|v?[0-9]))",
        j("generated", r"[ \t\-]+(?:with|by)"),
        j("gerado", r"[ \t\-]+(?:com|por)"),
        j("generado", r"[ \t\-]+(?:con|por)"),
        j("généré", r"[ \t\-]+(?:avec|par)"),
        j("cla", "ude[ \t]+code"),
        j("cla", "ude"),
        j("copi", "lot"),
        j("co", "dex"),
        j("gem", "ini"),
        j("cur", "sor"),
        j("dev", "in"),
        j("ai", "der"),
        j("ju", "les"),
        j("chat", "gpt"),
    ))
});

/// Rótulo do agente de um coautor (o nome dele, que é um da lista, ou um texto fixo quando só o
/// endereço é de agente), ou `None` para pessoa.
fn agente_coautor(nome: &[u8], email: Option<&[u8]>) -> Option<String> {
    if NOME_AGENTE.is_match(nome) {
        return Some(String::from_utf8_lossy(nome).to_lowercase());
    }
    if email.is_some_and(|e| EMAIL_AGENTE.is_match(e)) {
        return Some("agent address".to_owned());
    }
    None
}

// ---- linhas --------------------------------------------------------------------------------------

/// Posições das quebras de linha, calculadas só quando algum padrão casa.
struct Linhas<'a> {
    texto: &'a [u8],
    quebras: Option<Vec<usize>>,
    /// SHA-256 de cada linha já calculado, pelo início dela: vários achados na mesma linha longa não
    /// pagam o hash de novo.
    hashes: HashMap<usize, [u8; 32]>,
}

impl<'a> Linhas<'a> {
    fn new(texto: &'a [u8]) -> Self {
        Self {
            texto,
            quebras: None,
            hashes: HashMap::new(),
        }
    }

    fn quebras(&mut self) -> &[usize] {
        let t = self.texto;
        self.quebras.get_or_insert_with(|| {
            t.iter()
                .enumerate()
                .filter(|(_, b)| **b == b'\n')
                .map(|(i, _)| i)
                .collect()
        })
    }

    /// (número da linha a partir de 1, início, fim sem `\r\n`).
    fn de(&mut self, pos: usize) -> (u32, usize, usize) {
        let t = self.texto;
        let q = self.quebras();
        let idx = q.partition_point(|&x| x < pos);
        let ini = if idx == 0 { 0 } else { q[idx - 1] + 1 };
        let mut fim = q.get(idx).copied().unwrap_or(t.len());
        if fim > ini && t[fim - 1] == b'\r' {
            fim -= 1;
        }
        (u32::try_from(idx + 1).unwrap_or(u32::MAX), ini, fim)
    }

    /// SHA-256 da linha `ini..fim`, calculado uma vez só por linha.
    fn sha(&mut self, ini: usize, fim: usize) -> [u8; 32] {
        let t = self.texto;
        *self.hashes.entry(ini).or_insert_with(|| sha(&t[ini..fim]))
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// A aspa que fecha a citação aberta por `abre`.
fn par_de(abre: char) -> Option<char> {
    Some(match abre {
        '`' => '`',
        '"' => '"',
        '\'' => '\'',
        '“' => '”',
        '‘' => '’',
        '«' => '»',
        '「' => '」',
        '『' => '』',
        _ => return None,
    })
}

/// Recuo máximo antes do achado e alcance máximo depois dele, em bytes. A janela limitada mantém o
/// custo por achado constante, mesmo numa linha de vários MiB.
const RECUO: usize = 16;
const ALCANCE: usize = 256;

/// O trecho `ini..fim` está citado: logo antes vem uma aspa ou crase (com espaços e uma `\` opcionais)
/// e, depois dele, ainda na mesma linha e a no máximo `ALCANCE` bytes, vem a aspa par dela. Um apóstrofo
/// entre duas letras (`don't`) não fecha citação.
fn citado(linha: &[u8], ini: usize, fim: usize) -> bool {
    let ini = ini.min(linha.len());
    let fim = fim.clamp(ini, linha.len());
    let antes = String::from_utf8_lossy(&linha[ini.saturating_sub(RECUO)..ini]);
    // Espaços entre a aspa e o trecho são comuns nas aspas francesas (`« texto »`).
    let mut antes = antes
        .chars()
        .rev()
        .skip_while(|c| matches!(c, ' ' | '\u{a0}' | '\u{202f}'));
    let abre = match antes.next() {
        Some('\\') => antes.next(),
        c => c,
    };
    let Some(fecha) = abre.and_then(par_de) else {
        return false;
    };
    let depois = String::from_utf8_lossy(&linha[fim..linha.len().min(fim + ALCANCE)]);
    let cs: Vec<char> = depois.chars().collect();
    cs.iter().enumerate().any(|(i, &c)| {
        if c != fecha {
            return false;
        }
        if c == '\'' || c == '’' {
            let letra = |x: Option<&char>| x.is_some_and(|x| x.is_alphanumeric());
            let anterior = if i == 0 { None } else { cs.get(i - 1) };
            return !(letra(anterior) && letra(cs.get(i + 1)));
        }
        true
    })
}

// ---- detectores ----------------------------------------------------------------------------------

fn achado(regra: &'static str, linha: u32, evidencia: String, chave: [u8; 32]) -> Achado {
    Achado {
        regra,
        linha,
        evidencia,
        chave,
    }
}

fn eh_dado(caminho: Option<&str>) -> bool {
    let Some(c) = caminho else {
        return true;
    };
    let nome = c
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match nome.rsplit_once('.') {
        None => true,
        Some((_, ext)) => matches!(
            ext,
            "json" | "jsonl" | "ndjson" | "log" | "txt" | "md" | "markdown"
        ),
    }
}

fn eh_conversations_json(caminho: Option<&str>) -> bool {
    caminho.is_some_and(|c| {
        c.rsplit(['/', '\\'])
            .next()
            .is_some_and(|n| n.eq_ignore_ascii_case("conversations.json"))
    })
}

fn transcricao(caminho: Option<&str>, texto: &[u8], l: &mut Linhas, saida: &mut Vec<Achado>) {
    if !eh_dado(caminho) {
        return;
    }
    let mut humano = false;
    let mut ia = false;
    let mut primeiro: Option<usize> = None;
    for c in PAPEL.captures_iter(texto) {
        let m = c.get(0).expect("grupo 0");
        primeiro.get_or_insert(m.start());
        match c.get(1).map(|g| g.as_bytes()) {
            Some(b"user" | b"human") => humano = true,
            Some(b"assistant" | b"model") => ia = true,
            _ => {}
        }
        if humano && ia {
            break;
        }
    }
    let ferramenta = TIPO_FERRAMENTA.find(texto).map(|m| m.start());
    let (pos, evidencia) =
        if (humano && ia) || (eh_conversations_json(caminho) && primeiro.is_some()) {
            (primeiro, format!("\"{}\": \"{RED}\"", j("ro", "le")))
        } else if ferramenta.is_some() {
            (ferramenta, format!("\"{}\": \"tool_{RED}\"", j("ty", "pe")))
        } else {
            return;
        };
    let Some(pos) = pos else { return };
    let (n, ini, fim) = l.de(pos);
    saida.push(achado(TRANSCRIPT, n, evidencia, l.sha(ini, fim)));
}

fn envelopes(texto: &[u8], l: &mut Linhas, saida: &mut Vec<Achado>) {
    // Um envelope aberto e depois fechado é um achado só: o fechamento de uma tag já acusada é pulado.
    let mut abertas: Vec<String> = Vec::new();
    for c in ENVELOPE_RX.captures_iter(texto) {
        let m = c.get(0).expect("grupo 0");
        let (n, ini, fim) = l.de(m.start());
        let linha = &texto[ini..fim];
        if citado(linha, m.start() - ini, m.end() - ini) {
            continue;
        }
        let nome = String::from_utf8_lossy(c.get(2).expect("grupo 2").as_bytes()).into_owned();
        let fecha = c.get(1).is_some_and(|g| !g.is_empty());
        if fecha && abertas.contains(&nome) {
            continue;
        }
        if !fecha {
            abertas.push(nome.clone());
        }
        let barra = if fecha { "/" } else { "" };
        saida.push(achado(
            ENVELOPE,
            n,
            format!("<{barra}{nome}>"),
            l.sha(ini, fim),
        ));
    }
    for (re, rotulo) in [
        (&*URI_CONVERSA, j("conver", "sation://")),
        (&*DISPATCH, j("Dispatch", " ID: ")),
    ] {
        for m in re.find_iter(texto) {
            let (n, ini, fim) = l.de(m.start());
            let linha = &texto[ini..fim];
            if citado(linha, m.start() - ini, m.end() - ini) {
                continue;
            }
            saida.push(achado(
                ENVELOPE,
                n,
                format!("{rotulo}{RED}"),
                l.sha(ini, fim),
            ));
        }
    }
}

fn dialogo(texto: &[u8], l: &mut Linhas, saida: &mut Vec<Achado>) {
    // (lado: true = IA, rótulo, posição) dos turnos do bloco atual.
    let mut turnos: Vec<(bool, String, usize)> = Vec::new();
    let titulos: Vec<usize> = TITULO.find_iter(texto).map(|m| m.start()).collect();
    // (posição, linha) do último rótulo visto.
    let mut ultimo: Option<(usize, u32)> = None;
    for c in ROTULO.captures_iter(texto) {
        let pos = c.get(0).expect("grupo 0").start();
        let (n, _, _) = l.de(pos);
        if let Some((p, ln)) = ultimo {
            let titulo_no_meio =
                titulos.partition_point(|&t| t < pos) > titulos.partition_point(|&t| t <= p);
            if titulo_no_meio || n.saturating_sub(ln).saturating_sub(1) > LINHAS_ENTRE_TURNOS {
                turnos.clear();
            }
        }
        ultimo = Some((pos, n));
        let g = c.get(1).expect("grupo 1");
        let rotulo = String::from_utf8_lossy(g.as_bytes()).into_owned();
        let ia = IAS.contains(&rotulo.as_str());
        if turnos.last().is_none_or(|t| t.0 != ia) {
            turnos.push((ia, rotulo, pos));
        }
        if turnos.len() >= 3 {
            break;
        }
    }
    // Três turnos alternados = duas alternâncias.
    if turnos.len() < 3 {
        return;
    }
    let humano = turnos.iter().find(|t| !t.0).map(|t| t.1.clone());
    let ia = turnos.iter().find(|t| t.0).map(|t| t.1.clone());
    let (Some(humano), Some(ia)) = (humano, ia) else {
        return;
    };
    let mut chave = Sha256::new();
    for t in &turnos {
        let (_, ini, fim) = l.de(t.2);
        chave.update(&texto[ini..fim]);
        chave.update(b"\n");
    }
    let (n, _, _) = l.de(turnos[0].2);
    saida.push(achado(
        DIALOGUE,
        n,
        format!("{humano}: {RED} / {ia}: {RED}"),
        chave.finalize().into(),
    ));
}

fn links(texto: &[u8], l: &mut Linhas, saida: &mut Vec<Achado>) {
    for (re, rotulo) in LINKS.iter() {
        for m in re.find_iter(texto) {
            let (n, ini, fim) = l.de(m.start());
            saida.push(achado(LINK, n, format!("{rotulo}{RED}"), l.sha(ini, fim)));
        }
    }
}

fn frases(
    regra: &'static str,
    conj: &(Regex, Vec<Regex>),
    frases: &[(&str, &str)],
    texto: &[u8],
    l: &mut Linhas,
    saida: &mut Vec<Achado>,
) {
    for m in conj.0.find_iter(texto) {
        let (n, ini, fim) = l.de(m.start());
        let linha = &texto[ini..fim];
        if citado(linha, m.start() - ini, m.end() - ini) {
            continue;
        }
        let qual = conj
            .1
            .iter()
            .position(|r| r.is_match(m.as_bytes()))
            .unwrap_or(0);
        let (a, b) = frases[qual];
        saida.push(achado(regra, n, j(a, b), l.sha(ini, fim)));
    }
}

/// Todos os rastros de conteúdo de um texto: transcrição, envelope, diálogo, link, frase de chat e
/// nota de conversa. `caminho` decide se o texto é um arquivo de dados (`None` = nota ou mensagem,
/// que conta como dado).
pub fn detectar_conteudo(caminho: Option<&str>, texto: &[u8]) -> Vec<Achado> {
    let mut l = Linhas::new(texto);
    let mut v = Vec::new();
    transcricao(caminho, texto, &mut l, &mut v);
    envelopes(texto, &mut l, &mut v);
    dialogo(texto, &mut l, &mut v);
    links(texto, &mut l, &mut v);
    frases(PHRASE, &CHAT, FRASES_CHAT, texto, &mut l, &mut v);
    frases(NOTE, &NOTA, FRASES_NOTA, texto, &mut l, &mut v);
    v
}

/// Rastros de uma mensagem de commit ou de tag: trailers de agente e, nas demais linhas, os rastros de
/// conteúdo. As linhas de trailer não passam pelos detectores de conteúdo.
pub fn detectar_mensagem(mensagem: &[u8]) -> Vec<Achado> {
    let mut v = Vec::new();
    let mut resto: Vec<u8> = Vec::with_capacity(mensagem.len());
    for (i, linha) in mensagem.split(|&b| b == b'\n').enumerate() {
        let linha = linha.strip_suffix(b"\r").unwrap_or(linha);
        let n = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let coautor = COAUTOR.captures(linha).and_then(|c| {
            agente_coautor(
                c.get(1).map_or(&b""[..], |g| g.as_bytes()),
                c.get(2).map(|g| g.as_bytes()),
            )
        });
        let gerado = if coautor.is_none() {
            GERADO
                .captures(linha)
                .and_then(|c| c.get(1))
                .map(|g| String::from_utf8_lossy(g.as_bytes()).to_lowercase())
        } else {
            None
        };
        if i > 0 {
            resto.push(b'\n');
        }
        match (coautor, gerado) {
            (Some(a), _) => v.push(achado(
                TRAILER,
                n,
                format!("{}: {RED} ({a})", j("Co-Authored", "-By")),
                sha(linha),
            )),
            (None, Some(a)) => v.push(achado(
                TRAILER,
                n,
                format!("{} {RED} ({a})", j("Generated ", "with")),
                sha(linha),
            )),
            (None, None) => resto.extend_from_slice(linha),
        }
    }
    v.extend(detectar_conteudo(None, &resto));
    v
}

/// Conteúdo binário (byte nulo nos primeiros 8 KiB): não passa pelos detectores de texto.
pub fn eh_binario(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8192)].contains(&0)
}

/// Texto UTF-16 com BOM (o `>` do PowerShell 5.1 grava UTF-16LE), convertido para UTF-8.
fn utf16(bytes: &[u8]) -> Option<Vec<u8>> {
    let (le, resto) = if let Some(r) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        (true, r)
    } else if let Some(r) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        (false, r)
    } else {
        return None;
    };
    let unidades: Vec<u16> = resto
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            if le {
                u16::from_le_bytes(*p)
            } else {
                u16::from_be_bytes(*p)
            }
        })
        .collect();
    Some(String::from_utf16_lossy(&unidades).into_bytes())
}

/// Rastros de conteúdo de um arquivo ou blob: UTF-16 com BOM é convertido; binário é pulado.
pub fn detectar_arquivo(caminho: Option<&str>, bytes: &[u8]) -> Vec<Achado> {
    if let Some(t) = utf16(bytes) {
        return detectar_conteudo(caminho, &t);
    }
    if eh_binario(bytes) {
        return Vec::new();
    }
    detectar_conteudo(caminho, bytes)
}
