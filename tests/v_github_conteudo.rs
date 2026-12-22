//! `repoguard github content`: coleta, busca de segredos e termos, e o relatório, sempre contra um
//! cliente montado. Nenhum teste toca a rede. Os que rodam o Gitleaks de verdade exigem
//! `REPOGUARD_TEST_TOOLS=1` (e o Gitleaks na pasta de `REPOGUARD_TOOLS_DIR`).

mod comum;

use comum::conteudo::*;
use repoguard::area_temporaria::DonoDaArea;
use repoguard::conectores::conteudo_github::coleta::{Coleta, Item, Limites, TipoItem, coletar};
use repoguard::conectores::github::alvo::Alvo;
use repoguard::conectores::github::api::Api;
use repoguard::conectores::github::http::{ErroDownload, Resposta, Token};
use repoguard::i18n::Idioma;
use serde_json::json;
use std::time::{Duration, Instant};

fn limites() -> Limites {
    Limites {
        prazo: Instant::now() + Duration::from_secs(120),
        por_arquivo: 100_000_000,
        total: 1 << 30,
        runs: 50,
        releases: 20,
    }
}

struct Colhido {
    c: Coleta,
    registro: Registro,
    dono: DonoDaArea,
}

fn colher_com(f: Falso, l: &Limites, com_token: bool) -> Colhido {
    let registro = f.registro.clone();
    let token = Token::novo(TOKEN_FALSO).unwrap();
    let api = Api::new(&f, com_token.then_some(&token));
    let dono = DonoDaArea::criar_com_prefixo(".repoguard-conteudo-").unwrap();
    let c = coletar(&api, &Alvo::ler("dono/repo").unwrap(), &dono.area(), l);
    Colhido { c, registro, dono }
}

fn colher(f: Falso) -> Colhido {
    colher_com(f, &limites(), true)
}

fn texto_de(i: &Item) -> String {
    i.partes
        .iter()
        .filter(|p| p.nome.is_none())
        .map(|p| {
            let t = std::fs::read_to_string(&p.arquivo).unwrap();
            t.split_once('\n').unwrap().1.to_string()
        })
        .collect()
}

fn motivos(c: &Coleta) -> Vec<String> {
    c.falhas
        .iter()
        .map(|n| {
            format!(
                "{} | {}",
                n.o_que.em(Idioma::En),
                repoguard::i18n::t(Idioma::En, &n.motivo)
            )
        })
        .collect()
}

#[test]
fn coleta_todos_os_tipos() {
    let r = colher(um_de_cada("MARCA"));
    assert!(r.c.falhas.is_empty(), "{:?}", motivos(&r.c));
    assert!(r.c.de_fora.is_empty(), "{:?}", r.c.de_fora);
    assert!(r.c.compactados.is_empty());
    assert!(r.c.listas_lidas >= 7, "{}", r.c.listas_lidas);
    let mut vistos: Vec<(TipoItem, String)> =
        r.c.itens
            .iter()
            .map(|i| (i.tipo, i.local.clone()))
            .collect();
    vistos.sort();
    let mut esperado: Vec<(TipoItem, String)> = [
        (TipoItem::Issue, "issues/12"),
        (TipoItem::Pr, "pull/13"),
        (TipoItem::Comentario, "issues/12#issuecomment-34"),
        (TipoItem::Comentario, "pull/13#issuecomment-35"),
        (TipoItem::Comentario, "pull/13#discussion_r36"),
        (
            TipoItem::ComentarioDeCommit,
            &format!("commit/{SHA}#commitcomment-37"),
        ),
        (TipoItem::Revisao, "pull/13#pullrequestreview-38"),
        (TipoItem::Release, "releases/tag/v1.0"),
        (TipoItem::ArquivoDeRelease, "releases/assets/9"),
        (TipoItem::Log, "actions/runs/70/job/80"),
    ]
    .iter()
    .map(|(t, l)| (*t, l.to_string()))
    .collect();
    esperado.sort();
    assert_eq!(vistos, esperado);
    for i in &r.c.itens {
        let link = match i.tipo {
            TipoItem::ArquivoDeRelease => "https://github.com/dono/repo/releases/tag/v1.0".into(),
            _ => format!("https://github.com/dono/repo/{}", i.local),
        };
        assert_eq!(i.link, link, "{}", i.local);
        assert!(
            texto_de(i).contains("MARCA"),
            "{}: {}",
            i.local,
            texto_de(i)
        );
    }
    // O token vai em todo pedido à API.
    assert!(
        r.registro
            .pedidos
            .lock()
            .unwrap()
            .iter()
            .all(|(_, t)| t.as_deref() == Some(TOKEN_FALSO))
    );
    // Nem o texto de um item nem o nome de um arquivo aparecem no Debug.
    let d = format!("{:?}", r.c);
    assert!(!d.contains("MARCA") && !d.contains("SHA256SUMS"), "{d}");
}

#[test]
fn link_de_outro_lugar_e_refeito() {
    // As respostas trazem `html_url` para outros lugares: nenhum chega aos itens.
    let r = colher(um_de_cada("x"));
    for i in &r.c.itens {
        assert!(
            i.link.starts_with("https://github.com/dono/repo/"),
            "{}",
            i.link
        );
        assert!(!i.link.contains("mal.example") && !i.link.contains("javascript"));
    }
}

#[test]
fn tag_estranha_e_rascunho_usam_o_id() {
    let mut rascunho = release(6, "v2", "texto", json!([]));
    rascunho["draft"] = json!(true);
    let f = Falso::vazio().com(
        RELEASES,
        200,
        json!([release(5, "v1/../x y", "texto", json!([])), rascunho]),
    );
    let r = colher(f);
    let v: Vec<(&str, &str)> =
        r.c.itens
            .iter()
            .map(|i| (i.local.as_str(), i.link.as_str()))
            .collect();
    let releases = "https://github.com/dono/repo/releases";
    assert_eq!(v, [("releases/5", releases), ("releases/6", releases)]);
}

#[test]
fn id_ou_numero_estranho_fica_de_fora_contado() {
    let f = Falso::vazio()
        .com(ISSUES, 200, json!([{"number": "1; rm", "title": "t"}]))
        .com(
            COMENTARIOS,
            200,
            json!([{"id": 1, "body": "b", "issue_url": "https://api.github.com/x/../y"}]),
        )
        .com(
            COMENTARIOS_DE_COMMIT,
            200,
            json!([{"id": 2, "body": "b", "commit_id": "../../etc"}]),
        );
    let r = colher(f);
    assert!(r.c.itens.is_empty(), "{:?}", r.c.itens);
    assert_eq!(r.c.de_fora[&TipoItem::Issue], 1);
    assert_eq!(r.c.de_fora[&TipoItem::Comentario], 1);
    assert_eq!(r.c.de_fora[&TipoItem::ComentarioDeCommit], 1);
}

/// Um repositório com uma issue, um PR, dois jobs e dois arquivos.
fn com_downloads() -> Falso {
    Falso::vazio()
        .com(
            RELEASES,
            200,
            json!([release(
                5,
                "v1",
                "r",
                json!([arquivo(9, "a.txt", 100), arquivo(10, "b.txt", 100_000_001)])
            )]),
        )
        .com(ISSUES, 200, json!([issue(13, "t", "b", true)]))
        .com(&revisoes(13), 200, json!([{"id": 1, "body": "ok"}]))
        .com(RUNS, 200, runs(&[70], 1))
        .com(
            &jobs(70),
            200,
            json!({"jobs": [job(80, "success"), job(81, "success")]}),
        )
        .baixa(&log(80), vec![b'a'; 100])
        .baixa(&log(81), vec![b'b'; 100])
        .baixa(&asset(9), vec![b'c'; 100])
}

#[test]
fn limites_de_arquivo_total_e_prazo() {
    // Arquivo de 100 MB + 1 (pelo tamanho anunciado): não é nem pedido.
    let r = colher(com_downloads());
    assert_eq!(r.c.de_fora[&TipoItem::ArquivoDeRelease], 1);
    assert!(!r.registro.pediu(&asset(10)));
    assert_eq!(r.c.de_fora.len(), 1, "{:?}", r.c.de_fora);

    // Total: os textos e o primeiro log cabem; o resto é contado.
    let mut l = limites();
    l.total = 150;
    let r = colher_com(com_downloads(), &l, true);
    assert_eq!(r.c.de_fora[&TipoItem::Log], 1, "{:?}", r.c.de_fora);
    assert_eq!(r.c.de_fora[&TipoItem::ArquivoDeRelease], 2);

    // Prazo vencido: os textos das listas são lidos; revisões, logs e arquivos ficam de fora, contados.
    let mut l = limites();
    l.prazo = Instant::now() - Duration::from_secs(1);
    let r = colher_com(com_downloads(), &l, true);
    assert_eq!(r.c.de_fora[&TipoItem::Revisao], 1, "{:?}", r.c.de_fora);
    assert_eq!(r.c.de_fora[&TipoItem::Log], 1, "1 run sem os jobs lidos");
    assert_eq!(r.c.de_fora[&TipoItem::ArquivoDeRelease], 2);
    assert!(!r.registro.pediu(&jobs(70)) && !r.registro.pediu(&asset(9)));
    assert!(r.c.itens.iter().any(|i| i.local == "pull/13"));

    // O prazo vence durante um download: o que vem depois é contado.
    let mut l = limites();
    l.prazo = Instant::now() + Duration::from_millis(1500);
    let f = com_downloads().pausa(&log(80), Duration::from_secs(2));
    let r = colher_com(f, &l, true);
    assert_eq!(r.c.de_fora[&TipoItem::Log], 1, "{:?}", r.c.de_fora);
    assert_eq!(r.c.de_fora[&TipoItem::ArquivoDeRelease], 2);
    assert!(!r.registro.pediu(&log(81)) && !r.registro.pediu(&asset(9)));
}

#[test]
fn runs_e_releases_alem_do_pedido_sao_contados() {
    let f = || {
        Falso::vazio()
            .com(
                RELEASES,
                200,
                json!([
                    release(1, "v1", "a", json!([])),
                    release(2, "v0", "b", json!([arquivo(3, "x", 1)]))
                ]),
            )
            .com(RUNS, 200, runs(&[70, 71], 9))
            .com("/actions/runs?per_page=1", 200, runs(&[70], 9))
            .com(&jobs(70), 200, json!({"jobs": []}))
    };
    let mut l = limites();
    l.releases = 1;
    l.runs = 1;
    let r = colher_com(f(), &l, true);
    assert_eq!(r.c.de_fora[&TipoItem::Release], 1);
    assert_eq!(r.c.de_fora[&TipoItem::ArquivoDeRelease], 1);
    assert_eq!(r.c.de_fora[&TipoItem::Log], 8);
    assert!(!r.registro.pediu(&jobs(71)) && !r.registro.pediu(&asset(3)));

    // `--runs 0`: só a contagem.
    l.runs = 0;
    l.releases = 20;
    let r = colher_com(f(), &l, true);
    assert_eq!(r.c.de_fora[&TipoItem::Log], 9);
    assert!(!r.registro.pediu(&jobs(70)));
}

/// Um run com um job `conclusion`, cujo log falha com `e`.
fn log_que_falha(conclusao: serde_json::Value, e: ErroDownload) -> Colhido {
    let j = json!({"id": 80, "status": "completed", "conclusion": conclusao,
                   "started_at": "2026-12-01T00:00:00Z"});
    colher(
        Falso::vazio()
            .com(RUNS, 200, runs(&[70], 1))
            .com(&jobs(70), 200, json!({"jobs": [j]}))
            .falha(&log(80), e),
    )
}

#[test]
fn log_expirado_nao_e_lacuna() {
    for (conclusao, status) in [("success", 410), ("skipped", 404)] {
        let r = log_que_falha(json!(conclusao), ErroDownload::Status(status));
        assert!(r.c.falhas.is_empty() && r.c.de_fora.is_empty(), "{status}");
        assert!(r.c.itens.is_empty());
    }
    // Nunca começou.
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com(
            &jobs(70),
            200,
            json!({"jobs": [{"id": 80, "status": "completed", "conclusion": "cancelled", "started_at": null}]}),
        );
    let r = colher(f);
    assert!(r.c.falhas.is_empty() && r.c.de_fora.is_empty());
}

#[test]
fn log_que_nao_veio_e_contado() {
    for e in [
        ErroDownload::Status(404),
        ErroDownload::Status(500),
        ErroDownload::AcimaDoLimite,
    ] {
        let r = log_que_falha(json!("success"), e);
        assert_eq!(r.c.de_fora[&TipoItem::Log], 1, "{e:?}");
    }
    let r = log_que_falha(json!("success"), ErroDownload::Redirecionamento);
    assert_eq!(r.c.de_fora[&TipoItem::Log], 1);
    let m = motivos(&r.c).join("\n");
    assert!(m.contains("redirect") && !m.contains("http"), "{m}");
    // Job que não terminou.
    let f = Falso::vazio().com(RUNS, 200, runs(&[70], 1)).com(
        &jobs(70),
        200,
        json!({"jobs": [{"id": 80, "status": "in_progress"}]}),
    );
    let r = colher(f);
    assert_eq!(r.c.de_fora[&TipoItem::Log], 1);
    assert!(!r.registro.pediu(&log(80)));
}

#[test]
fn log_sem_permissao() {
    let f = com_downloads().falha(&log(80), ErroDownload::Status(403));
    let r = colher(f);
    let m = motivos(&r.c).join("\n");
    assert!(m.contains("Actions: read"), "{m}");
    assert_eq!(r.c.de_fora[&TipoItem::Log], 2, "o resto dos logs é contado");
    assert!(!r.registro.pediu(&log(81)));
    // A rede não para: os arquivos ainda são pedidos.
    assert!(r.registro.pediu(&asset(9)));
}

#[test]
fn limite_da_api_para_a_rede_e_conta_o_resto() {
    for e in [ErroDownload::Limite(403), ErroDownload::Limite(429)] {
        let r = colher(com_downloads().falha(&log(80), e));
        assert_eq!(r.c.de_fora[&TipoItem::Log], 2, "{:?}", r.c.de_fora);
        assert_eq!(r.c.de_fora[&TipoItem::ArquivoDeRelease], 2);
        assert!(!r.registro.pediu(&log(81)) && !r.registro.pediu(&asset(9)));
        assert!(motivos(&r.c).join("\n").contains("rate limit"));
    }
    // Numa lista: as seguintes não são pedidas e cada uma sai como não lida.
    let f = com_downloads().com_resposta(
        ISSUES,
        Resposta {
            status: 403,
            corpo: r#"{"message":"API rate limit exceeded"}"#.to_string(),
            limite_esgotado: true,
            ..Default::default()
        },
    );
    let r = colher(f);
    assert!(!r.registro.pediu(COMENTARIOS) && !r.registro.pediu(RUNS));
    assert!(!r.registro.pediu(&asset(9)));
    let m = motivos(&r.c).join("\n");
    for lista in [
        "issues",
        "issues/comments",
        "pulls/comments",
        "comments",
        "actions/runs",
    ] {
        assert!(
            m.contains(&format!("GitHub content: {lista} |")),
            "{lista}: {m}"
        );
    }
    assert_eq!(r.c.de_fora[&TipoItem::ArquivoDeRelease], 2);
}

#[test]
fn lista_recusada_ou_cortada_nao_e_lida_por_inteiro() {
    let proximo = Resposta {
        status: 200,
        corpo: "[]".to_string(),
        link: Some(r#"<https://evil.example/x?page=2>; rel="next""#.to_string()),
        ..Default::default()
    };
    let f = Falso::vazio()
        .com(
            COMENTARIOS,
            403,
            json!({"message": "Resource not accessible"}),
        )
        .com_resposta(COMENTARIOS_DE_COMMIT, proximo)
        .com(COMENTARIOS_DE_REVISAO, 200, json!({"nao": "lista"}));
    let r = colher(f);
    let m = motivos(&r.c);
    assert_eq!(m.len(), 3, "{m:?}");
    let m = m.join("\n");
    assert!(m.contains("Issues: read"), "{m}");
    assert!(m.contains("GitHub content: comments |"), "{m}");
    assert!(m.contains("GitHub content: pulls/comments |"), "{m}");
}

#[test]
fn sem_token() {
    let r = colher_com(um_de_cada("x"), &limites(), false);
    assert!(r.c.itens.iter().any(|i| i.tipo == TipoItem::Issue));
    assert!(!r.c.itens.iter().any(|i| i.tipo == TipoItem::Log));
    assert!(!r.registro.pediu(&jobs(70)) && !r.registro.pediu(&log(80)));
    let m = motivos(&r.c).join("\n");
    assert!(
        m.contains("actions/runs") && m.contains("Actions: read"),
        "{m}"
    );
}

#[test]
fn compactado_e_binario_so_nome_e_tamanho() {
    let mut nulo = b"texto".to_vec();
    nulo.push(0);
    let arquivos = [
        (1, "a.zip", b"PK\x03\x04resto".to_vec()),
        (2, "b.tar.gz", vec![0x1f, 0x8b, 8, 8]),
        (3, "c.apk", b"PK\x03\x04".to_vec()),
        (4, "d.bin", nulo),
        (5, "e.txt", b"PK\x03\x04disfarce".to_vec()),
        (6, "f.pdf", b"%PDF-1.7 conteudo".to_vec()),
        (7, "g.zip", b"apesar do nome, e texto\n".to_vec()),
    ];
    let json_assets: Vec<_> = arquivos
        .iter()
        .map(|(i, n, b)| arquivo(*i, n, b.len() as u64))
        .collect();
    let mut f = Falso::vazio().com(
        RELEASES,
        200,
        json!([release(1, "v1", "r", json!(json_assets))]),
    );
    for (i, _, b) in &arquivos {
        f = f.baixa(&asset(*i), b.clone());
    }
    let r = colher(f);
    let ids: Vec<u64> = r.c.compactados.iter().map(|c| c.id).collect();
    assert_eq!(ids, [1, 2, 3, 4, 5, 6]);
    assert_eq!(r.c.compactados[0].nome, "a.zip");
    assert_eq!(r.c.compactados[0].tamanho, 9);
    let lidos: Vec<&str> =
        r.c.itens
            .iter()
            .filter(|i| i.tipo == TipoItem::ArquivoDeRelease)
            .map(|i| i.local.as_str())
            .collect();
    assert_eq!(lidos, ["releases/assets/7"]);
}

#[test]
fn texto_de_release_e_lido() {
    let sums = "0123  repoguard.tar.gz\n";
    let f = Falso::vazio()
        .com(
            RELEASES,
            200,
            json!([release(
                1,
                "v1",
                "r",
                json!([arquivo(2, "SHA256SUMS", sums.len() as u64)])
            )]),
        )
        .baixa(&asset(2), sums);
    let r = colher(f);
    let i =
        r.c.itens
            .iter()
            .find(|i| i.tipo == TipoItem::ArquivoDeRelease)
            .unwrap();
    assert_eq!(texto_de(i), sums);
}

#[test]
fn texto_grande_vira_partes_com_sobreposicao() {
    // Linhas numeradas com cor ANSI: 9 MB depois de tirada a cor.
    let mut bruto = vec![0xEF, 0xBB, 0xBF];
    let mut limpo = String::new();
    let mut i = 0u64;
    while limpo.len() < 9_000_000 {
        let linha = format!("linha {i:012} {}\n", "x".repeat(79));
        bruto.extend_from_slice(b"\x1b[31;1m");
        bruto.extend_from_slice(linha.as_bytes());
        limpo.push_str(&linha);
        i += 1;
    }
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(&log(80), bruto);
    let r = colher(f);
    let item = r.c.itens.iter().find(|i| i.tipo == TipoItem::Log).unwrap();
    assert_eq!(item.partes.len(), 3);
    let mut fim_anterior = 0usize;
    for (n, p) in item.partes.iter().enumerate() {
        let conteudo = std::fs::read_to_string(&p.arquivo).unwrap();
        assert_eq!(p.arquivo.extension().unwrap(), "txt");
        let (primeira, corpo) = conteudo.split_once('\n').unwrap();
        assert!(primeira.bytes().all(|b| b == b'#') && primeira.len() >= 600);
        assert!(corpo.len() <= 4_000_000, "{}", corpo.len());
        let inicio = limpo.find(corpo).unwrap();
        assert!(inicio == 0 || limpo.as_bytes()[inicio - 1] == b'\n');
        assert_eq!(
            p.linha_base,
            limpo[..inicio].bytes().filter(|&b| b == b'\n').count() as u64
        );
        if n > 0 {
            assert!(fim_anterior - inicio >= 64 << 10, "sobreposição");
        }
        fim_anterior = inicio + corpo.len();
    }
    assert_eq!(fim_anterior, limpo.len());
    // O download não fica no disco.
    for d in r.registro.destinos.lock().unwrap().iter() {
        assert!(!d.exists(), "{}", d.display());
    }
    drop(r.dono);
}

#[test]
fn utf16_e_convertido_e_o_original_tambem_vai() {
    let mut le = vec![0xFF, 0xFE];
    for u in "chave são 😀\nfim\n".encode_utf16() {
        le.extend_from_slice(&u.to_le_bytes());
    }
    let f = Falso::vazio()
        .com(
            RELEASES,
            200,
            json!([release(
                1,
                "v1",
                "r",
                json!([arquivo(2, "a.log", le.len() as u64)])
            )]),
        )
        .baixa(&asset(2), le);
    let r = colher(f);
    assert!(r.c.compactados.is_empty(), "UTF-16 não é binário");
    let i =
        r.c.itens
            .iter()
            .find(|i| i.tipo == TipoItem::ArquivoDeRelease)
            .unwrap();
    assert_eq!(i.partes.len(), 2);
    let convertido = std::fs::read_to_string(&i.partes[1].arquivo).unwrap();
    assert!(
        convertido.ends_with("chave são 😀\nfim\n"),
        "{convertido:?}"
    );
}
