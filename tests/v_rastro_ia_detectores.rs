//! Detectores puros de rastro de IA. Todo marcador é montado em tempo de execução, para que a
//! auto-varredura do repo-guard não acuse este arquivo.

use repoguard::conectores::rastro_ia::detectores::*;

const TRANSCRIPT: &str = "ai-traces.transcript";
const ENVELOPE: &str = "ai-traces.prompt-envelope";
const DIALOGUE: &str = "ai-traces.dialogue";
const LINK: &str = "ai-traces.conversation-link";
const PHRASE: &str = "ai-traces.chat-phrase";
const NOTE: &str = "ai-traces.conversation-note";
const TRAILER: &str = "ai-traces.agent-trailer";

fn regras(caminho: Option<&str>, texto: &str) -> Vec<&'static str> {
    detectar_conteudo(caminho, texto.as_bytes())
        .iter()
        .map(|a| a.regra)
        .collect()
}

fn acusa(caminho: Option<&str>, texto: &str, regra: &str) {
    let r = regras(caminho, texto);
    assert!(
        r.contains(&regra),
        "esperava {regra} em {texto:?}, veio {r:?}"
    );
}

fn ignora(caminho: Option<&str>, texto: &str) {
    let r = regras(caminho, texto);
    assert!(r.is_empty(), "nao esperava achado em {texto:?}, veio {r:?}");
}

fn tag(nome: &str) -> String {
    ["<", nome, ">"].concat()
}
fn fecha(nome: &str) -> String {
    ["</", nome, ">"].concat()
}
fn papel(p: &str) -> String {
    ["{\"ro", "le\": \"", p, "\", \"content\": \"oi\"}"].concat()
}
fn rotulo(r: &str) -> String {
    [r, ":"].concat()
}

#[test]
fn transcricao_json_com_os_dois_lados() {
    let t = format!("[{},\n{}]\n", papel("user"), papel("assistant"));
    acusa(Some("dump/sessao.json"), &t, TRANSCRIPT);
    acusa(Some("sessao.jsonl"), &t, TRANSCRIPT);
    acusa(Some("LOG"), &t, TRANSCRIPT);
    acusa(None, &t, TRANSCRIPT);
}

#[test]
fn transcricao_com_tool_use() {
    let t = ["{\"ty", "pe\": \"tool", "_use\", \"name\": \"x\"}"].concat();
    acusa(Some("a.jsonl"), &t, TRANSCRIPT);
}

#[test]
fn transcricao_um_lado_so_ou_em_codigo_nao_acusa() {
    ignora(Some("a.json"), &papel("user"));
    let t = format!("msgs = [{}, {}]\n", papel("user"), papel("assistant"));
    ignora(Some("cliente.py"), &t);
    ignora(Some("src/chat.ts"), &t);
}

#[test]
fn conversations_json_com_um_lado_acusa() {
    acusa(
        Some("export/conversations.json"),
        &papel("user"),
        TRANSCRIPT,
    );
}

#[test]
fn envelope_de_prompt_colado() {
    for nome in [
        ["USER", "_REQUEST"].concat(),
        ["SYSTEM", "_MESSAGE"].concat(),
        ["EXTREMELY", "_IMPORTANT"].concat(),
        ["system", "-reminder"].concat(),
        ["pasted", "_content"].concat(),
    ] {
        let t = format!("texto\n{}\nconteudo\n{}\n", tag(&nome), fecha(&nome));
        acusa(Some("notas.md"), &t, ENVELOPE);
    }
    acusa(
        Some("a.txt"),
        &["ver ", "conversation", "://abc123"].concat(),
        ENVELOPE,
    );
    acusa(
        Some("a.txt"),
        &["Dispatch", " ID: d-12345678"].concat(),
        ENVELOPE,
    );
}

#[test]
fn envelope_citado_entre_crases_ou_aspas_nao_acusa() {
    let nome = ["system", "-reminder"].concat();
    ignora(
        Some("README.md"),
        &format!("Marcadores como `{}` mostram texto colado.", tag(&nome)),
    );
    ignora(
        Some("conector.yml"),
        &format!("why: \"Markers such as \\\"{}\\\" show\"", tag(&nome)),
    );
    ignora(Some("a.txt"), &["conver", "sation:// sozinho"].concat());
}

#[test]
fn envelope_evidencia_e_so_a_tag() {
    let nome = ["EXTREMELY", "_IMPORTANT"].concat();
    let segredo = "conteudo-que-nao-pode-sair";
    let t = format!("{}\n{segredo}\n{}\n", tag(&nome), fecha(&nome));
    let a = detectar_conteudo(Some("a.md"), t.as_bytes());
    assert!(!a.is_empty());
    for x in &a {
        assert!(!x.evidencia.contains(segredo), "{}", x.evidencia);
    }
    assert_eq!(a[0].linha, 1);
    assert_eq!(a[0].evidencia, tag(&nome));
}

#[test]
fn dialogo_com_duas_alternancias() {
    let t = format!(
        "{} oi\n{} ola\n{} tudo bem?\n",
        rotulo("User"),
        rotulo("Assistant"),
        rotulo("User")
    );
    acusa(Some("conversa.md"), &t, DIALOGUE);
    let t = format!(
        "{} a\n\n{} b\n\n{} c\n",
        rotulo("Usuário"),
        rotulo("Claude"),
        rotulo("Usuário")
    );
    acusa(Some("x.md"), &t, DIALOGUE);
    let t = format!(
        "> {} a\n> {} b\n> {} c\n> {} d\n",
        rotulo("Human"),
        rotulo("Codex"),
        rotulo("Human"),
        rotulo("Hermes")
    );
    acusa(Some("x.md"), &t, DIALOGUE);
}

#[test]
fn dialogo_com_uma_troca_so_ou_no_meio_da_linha_nao_acusa() {
    ignora(
        Some("x.md"),
        &format!("{} a\n{} b\n", rotulo("User"), rotulo("Assistant")),
    );
    ignora(
        Some("x.md"),
        &format!(
            "Trocas entre `{}` e `{}` e `{}`.\n",
            rotulo("User"),
            rotulo("Assistant"),
            rotulo("User")
        ),
    );
    ignora(
        Some("x.yml"),
        &format!(
            "{} a\n{} b\n{} c\n",
            rotulo("user"),
            rotulo("assistant"),
            rotulo("user")
        ),
    );
}

#[test]
fn dialogo_evidencia_mascarada() {
    let t = format!(
        "{} segredo1\n{} segredo2\n{} segredo3\n",
        rotulo("User"),
        rotulo("Assistant"),
        rotulo("User")
    );
    let a = detectar_conteudo(Some("x.md"), t.as_bytes());
    let d: Vec<_> = a.iter().filter(|x| x.regra == DIALOGUE).collect();
    assert_eq!(d.len(), 1);
    assert!(!d[0].evidencia.contains("segredo"));
    assert_eq!(d[0].linha, 1);
}

#[test]
fn links_de_conversa() {
    for base in [
        ["https://chat", "gpt.com/share/"].concat(),
        ["https://chat.open", "ai.com/share/"].concat(),
        ["https://cla", "ude.ai/share/"].concat(),
        ["https://cla", "ude.ai/chat/"].concat(),
        ["https://g.co/gem", "ini/share/"].concat(),
        ["https://gemini.goo", "gle.com/share/"].concat(),
        ["https://aistudio.goo", "gle.com/app/prompts/"].concat(),
    ] {
        let t = format!("veja {base}0a1b2c3d4e5f6789\n");
        acusa(Some("README.md"), &t, LINK);
        let a = detectar_conteudo(Some("README.md"), t.as_bytes());
        assert!(!a[0].evidencia.contains("0a1b2c3d"), "{}", a[0].evidencia);
    }
}

#[test]
fn link_sem_id_ou_so_dominio_nao_acusa() {
    ignora(
        Some("README.md"),
        &[
            "links como `cla",
            "ude.ai/share/` e https://aistudio.goo",
            "gle.com/",
        ]
        .concat(),
    );
    ignora(
        Some("README.md"),
        &["https://notchat", "gpt.com/share/0a1b2c3d4e5f"].concat(),
    );
}

#[test]
fn frases_de_chat() {
    for f in [
        ["As an AI ", "language model, I cannot"].concat(),
        ["Claro! Aqui ", "está o código"].concat(),
        ["Certainly! Here's ", "the fix"].concat(),
        ["Bien sûr ! ", "Voici le code"].concat(),
        ["作为一个AI", "语言模型"].concat(),
    ] {
        acusa(Some("a.md"), &f, PHRASE);
    }
}

#[test]
fn frase_citada_nao_acusa() {
    ignora(
        Some("conector.yml"),
        &[
            "why: \"Text like \\\"Of course! ",
            "Here is...\\\" suggests\"",
        ]
        .concat(),
    );
    ignora(
        Some("texts.yml"),
        &["Texto como \"Claro! ", "Aqui está...\" sugere"].concat(),
    );
}

#[test]
fn nota_de_conversa() {
    acusa(
        Some("docs/a.md"),
        &["Isso foi decidiu ", "na conversa de ontem"].concat(),
        NOTE,
    );
    acusa(
        Some("a.md"),
        &["texto colado ", "na sessão anterior"].concat(),
        NOTE,
    );
    acusa(
        Some("a.md"),
        &["We decided ", "in the conversation to drop it"].concat(),
        NOTE,
    );
    ignora(
        Some("README.md"),
        &[
            "Internal notes such as \"decided ",
            "in the conversation\".",
        ]
        .concat(),
    );
    ignora(
        Some("README.pt-BR.md"),
        &["Notas como “decidiu ", "na conversa”."].concat(),
    );
}

#[test]
fn trailers_de_agente() {
    let msg = [
        "fix: algo\n\nCo-Authored-By: Cla",
        "ude Opus <noreply@anthro",
        "pic.com>\n",
    ]
    .concat();
    let a = detectar_mensagem(msg.as_bytes());
    assert!(a.iter().any(|x| x.regra == TRAILER), "{a:?}");
    assert!(!a.iter().any(|x| x.evidencia.contains("noreply")));
    let msg = ["feat\n\n🤖 Generated ", "with [Claude Code](https://x)\n"].concat();
    assert!(
        detectar_mensagem(msg.as_bytes())
            .iter()
            .any(|x| x.regra == TRAILER)
    );
    let msg = [
        "feat\n\nCo-authored-by: ",
        "Copilot <1+Copilot@users.noreply.github.com>\n",
    ]
    .concat();
    assert!(
        detectar_mensagem(msg.as_bytes())
            .iter()
            .any(|x| x.regra == TRAILER)
    );
}

#[test]
fn trailer_humano_ou_generated_sem_agente_nao_acusa() {
    let msg = "fix\n\nCo-authored-by: Maria <maria@users.noreply.github.com>\n";
    assert!(detectar_mensagem(msg.as_bytes()).is_empty());
    let msg = "chore\n\nGenerated with cargo-dist\n";
    assert!(detectar_mensagem(msg.as_bytes()).is_empty());
    let msg = "docs: CONTRIBUTING proíbe Co-Authored-By e Generated with nas mensagens\n";
    assert!(detectar_mensagem(msg.as_bytes()).is_empty());
}

#[test]
fn mensagem_com_frase_de_chat() {
    let msg = ["Of course! Here ", "is the updated function.\n"].concat();
    let a = detectar_mensagem(msg.as_bytes());
    assert!(a.iter().any(|x| x.regra == PHRASE), "{a:?}");
}

#[test]
fn chave_muda_com_a_linha() {
    let l1 = ["https://cla", "ude.ai/share/0a1b2c3d4e5f6789\n"].concat();
    let l2 = ["https://cla", "ude.ai/share/ffffffff4e5f6789\n"].concat();
    let a = detectar_conteudo(Some("a"), l1.as_bytes());
    let b = detectar_conteudo(Some("a"), l2.as_bytes());
    assert_ne!(a[0].chave, b[0].chave);
}

#[test]
fn texto_limpo() {
    ignora(
        Some("README.md"),
        "# Projeto\n\nUse `cargo test`. User: admin\nO assistente de instalação.\n",
    );
}

#[test]
fn citacao_com_aspas_francesas_e_espaco_nao_acusa() {
    ignora(
        Some("texts.fr.yml"),
        &[
            "Des phrases comme « décidé ",
            "dans la conversation » révèlent",
        ]
        .concat(),
    );
    ignora(
        Some("texts.fr.yml"),
        &[
            "Un texte comme «\u{a0}Bien sûr ! ",
            "Voici...\u{a0}» suggère",
        ]
        .concat(),
    );
}

#[test]
fn envelope_aberto_e_fechado_vira_um_achado() {
    let nome = ["system", "-reminder"].concat();
    let t = format!("{}\nx\n{}\n", tag(&nome), fecha(&nome));
    let a: Vec<_> = detectar_conteudo(Some("a.md"), t.as_bytes())
        .into_iter()
        .filter(|x| x.regra == ENVELOPE)
        .collect();
    assert_eq!(a.len(), 1, "{a:?}");
    let so_fecha = format!("x\n{}\n", fecha(&nome));
    assert_eq!(regras(Some("a.md"), &so_fecha), vec![ENVELOPE]);
}

#[test]
fn achado_que_atravessa_a_linha_nao_entra_em_panico() {
    let casos = [
        [
            "The bot replied \"Sure!\nHere",
            "'s the plan\" and we moved on.\n",
        ]
        .concat(),
        ["x \"Dispatch", " ID:\nabcdef12\" y\n"].concat(),
        ["'decided\nin the ", "conversation' z\n"].concat(),
        ["\"Certainly!\n", "Here is\" w\n"].concat(),
    ];
    for t in &casos {
        // Não pode entrar em pânico em nenhum dos caminhos.
        let _ = detectar_conteudo(Some("NOTES.md"), t.as_bytes());
        let _ = detectar_mensagem(t.as_bytes());
        let _ = detectar_mensagem(format!("fix: x\n\n{t}").as_bytes());
    }
}

#[test]
fn frase_quebrada_entre_linhas_nao_e_achado() {
    // Um achado nunca atravessa uma quebra de linha.
    ignora(Some("NOTES.md"), &["Sure!\nHere", "'s the plan\n"].concat());
    ignora(Some("NOTES.md"), &["Dispatch", " ID:\nabcdef12\n"].concat());
    ignora(
        Some("NOTES.md"),
        &["decided\nin the ", "conversation\n"].concat(),
    );
}

#[test]
fn linha_longa_com_muitos_achados_e_linear() {
    let nome = ["system", "-reminder"].concat();
    let un = format!("\"{}\" ", tag(&nome));
    let t = un.repeat(800_000 / un.len());
    let ini = std::time::Instant::now();
    let _ = detectar_conteudo(Some("a.txt"), t.as_bytes());
    let gasto = ini.elapsed();
    assert!(gasto.as_secs_f64() < 2.0, "levou {gasto:?}");

    let un = ["x Sure! ", "Here's "].concat();
    let t = un.repeat(600_000 / un.len());
    let ini = std::time::Instant::now();
    let _ = detectar_conteudo(Some("a.txt"), t.as_bytes());
    let gasto = ini.elapsed();
    assert!(gasto.as_secs_f64() < 2.0, "levou {gasto:?}");
}

#[test]
fn apostrofo_dentro_de_palavra_nao_fecha_citacao() {
    let nome = ["system", "-reminder"].concat();
    acusa(
        Some("a.md"),
        &format!("'{} pasted stuff, don't share\n", tag(&nome)),
        ENVELOPE,
    );
    // A aspa que fecha precisa ser o par da que abriu.
    acusa(
        Some("a.md"),
        &format!("“{} pasted\" e mais\n", tag(&nome)),
        ENVELOPE,
    );
}

fn tem_trailer(msg: &str) -> bool {
    detectar_mensagem(msg.as_bytes())
        .iter()
        .any(|x| x.regra == TRAILER)
}

#[test]
fn trailer_de_agente_pelo_nome_inteiro_ou_pelo_endereco() {
    for coautor in [
        ["Cla", "ude <x@example.com>"].concat(),
        ["Cla", "ude Code <x@example.com>"].concat(),
        ["Cla", "ude Opus 4.5 <x@example.com>"].concat(),
        ["cla", "ude sonnet 4 <x@example.com>"].concat(),
        ["GitHub Copi", "lot <x@example.com>"].concat(),
        ["Co", "dex <x@example.com>"].concat(),
        ["Gemini Code ", "Assist <x@example.com>"].concat(),
        ["Cursor ", "Agent <x@example.com>"].concat(),
        ["Dev", "in <x@example.com>"].concat(),
        ["Ai", "der <x@example.com>"].concat(),
        ["Amazon ", "Q <x@example.com>"].concat(),
        ["Ju", "les <x@example.com>"].concat(),
        ["Fulano <noreply@anthro", "pic.com>"].concat(),
        [
            "bot <158243242+devin-ai-integration[bot]@users.nore",
            "ply.github.com>",
        ]
        .concat(),
        ["x <198982749+Copi", "lot@users.noreply.github.com>"].concat(),
        ["x <cursoragent@cur", "sor.com>"].concat(),
    ] {
        let msg = format!("fix: x\n\n{}: {coautor}\n", ["Co-Authored", "-By"].concat());
        assert!(tem_trailer(&msg), "esperava trailer em {msg:?}");
    }
    assert!(tem_trailer(
        &["feat\n\nGenerated", "-by: Copilot\n"].concat()
    ));
}

#[test]
fn trailer_de_pessoa_nao_acusa() {
    for coautor in [
        ["Cla", "ude Dupont <claude.dupont@example.org>"].concat(),
        ["Ana Souza <ana@open", "ai.com>"].concat(),
        ["Lena <lena@anthro", "pic.com>"].concat(),
        ["Jean O", "pus <jean@example.org>"].concat(),
        ["Mark Cur", "sor <mark@example.com>"].concat(),
        ["Bob <bob+gr", "ok@example.com>"].concat(),
        ["Maria <maria[bot]@users.nore", "ply.github.com>"].concat(),
    ] {
        let msg = format!("fix: x\n\n{}: {coautor}\n", ["Co-Authored", "-By"].concat());
        assert!(!tem_trailer(&msg), "nao esperava trailer em {msg:?}");
    }
    assert!(!tem_trailer(
        &["files generated by the co", "dex build step\n"].concat()
    ));
    assert!(!tem_trailer(
        &["fix\n\nGenerated with Cla", "ude Dupont's script\n"].concat()
    ));
}

#[test]
fn dialogo_em_titulos_ou_listas_nao_acusa() {
    let t = format!(
        "## {} setup\nSet key.\n\n**{}** the account\n\n## {} setup\n",
        rotulo("Gemini"),
        rotulo("User"),
        rotulo("Claude")
    );
    ignora(Some("docs/setup.md"), &t);
    let t = format!(
        "- **{}** login screen\n- **{}** JS engine enabled\n- **{}** profile\n",
        rotulo("User"),
        rotulo("Hermes"),
        rotulo("User")
    );
    ignora(Some("README.md"), &t);
    let t = format!(
        "**{}** a\n\n**{}** b\n\n**{}** c\n",
        rotulo("Usuário"),
        rotulo("Claude"),
        rotulo("Usuário")
    );
    ignora(Some("x.md"), &t);
}

#[test]
fn dialogo_precisa_de_turnos_proximos_sem_titulo_no_meio() {
    let longe = "texto\n".repeat(7);
    let t = format!(
        "{} a\n{longe}{} b\n{longe}{} c\n",
        rotulo("User"),
        rotulo("Assistant"),
        rotulo("User")
    );
    ignora(Some("x.md"), &t);
    let t = format!(
        "{} a\n{} b\n# Outra parte\n{} c\n",
        rotulo("User"),
        rotulo("Assistant"),
        rotulo("User")
    );
    ignora(Some("x.md"), &t);
    // Um diálogo real, com respostas de várias linhas, continua acusado.
    let perto = "linha\n".repeat(5);
    let t = format!(
        "# Sessão\n\n{} como faço o deploy?\n\n{} Rode o script.\n{perto}\n{} e depois?\n",
        rotulo("User"),
        rotulo("Assistant"),
        rotulo("User")
    );
    acusa(Some("notas.md"), &t, DIALOGUE);
}

#[test]
fn texto_utf16_com_bom_e_lido() {
    let t = format!("[{},\n{}]\n", papel("user"), papel("assistant"));
    for (bom, le) in [([0xFFu8, 0xFE], true), ([0xFE, 0xFF], false)] {
        let mut b = bom.to_vec();
        for u in t.encode_utf16() {
            b.extend(if le { u.to_le_bytes() } else { u.to_be_bytes() });
        }
        let a = detectar_arquivo(Some("chat.txt"), &b);
        assert!(a.iter().any(|x| x.regra == TRANSCRIPT), "{a:?}");
    }
    // Binário sem BOM continua pulado.
    assert!(detectar_arquivo(Some("x.bin"), b"\0\0\0\0").is_empty());
}

/// O link depois de uma linha em branco é da linha dele, não da linha em branco anterior, e dois links
/// diferentes assim têm chaves diferentes.
#[test]
fn link_depois_de_linha_em_branco_tem_linha_e_chave_proprias() {
    let base = ["https://cla", "ude.ai/share/"].concat();
    let achar = |t: String| {
        let a = detectar_conteudo(Some("README.md"), t.as_bytes());
        assert_eq!(a.len(), 1, "{a:?}");
        a[0].clone()
    };
    let um = achar(format!("a\n\n{base}0a1b2c3d4e5f\n"));
    let dois = achar(format!("a\n\n{base}ffff0000aaaa\n"));
    assert_eq!(um.linha, 3);
    assert_ne!(um.chave, dois.chave);
    // Sem esquema, o link começa logo depois da quebra de linha.
    let sem = achar(format!(
        "a\n\n{}0a1b2c3d4e5f\n",
        ["cla", "ude.ai/share/"].concat()
    ));
    assert_eq!(sem.linha, 3);
}
