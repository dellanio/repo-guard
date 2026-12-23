//! `repoguard github content`: coleta, busca de segredos e termos, e o relatório, sempre contra um
//! cliente montado. Nenhum teste toca a rede. Os que rodam o Gitleaks de verdade exigem
//! `REPOGUARD_TEST_TOOLS=1` (e o Gitleaks na pasta de `REPOGUARD_TOOLS_DIR`).

mod comum;

use comum::conteudo::*;
use repoguard::area_temporaria::DonoDaArea;
use repoguard::conectores::conteudo_github::coleta::{Coleta, Item, Limites, TipoItem, coletar};
use repoguard::conectores::github::alvo::Alvo;
use repoguard::conectores::github::api::Api;
use repoguard::conectores::github::http::{ErroDownload, ErroHttp, Resposta, Token};
use repoguard::i18n::Idioma;
use repoguard::politica::Veredito;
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
        .filter(|p| p.nome.is_none() && !p.inteiro)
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
    assert_eq!(r.c.de_fora[&TipoItem::Run], 1, "1 run sem os jobs lidos");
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
    assert_eq!(r.c.de_fora[&TipoItem::Run], 8);
    assert!(!r.registro.pediu(&jobs(71)) && !r.registro.pediu(&asset(3)));

    // `--runs 0`: só a contagem.
    l.runs = 0;
    l.releases = 20;
    let r = colher_com(f(), &l, true);
    assert_eq!(r.c.de_fora[&TipoItem::Run], 9);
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
}

#[test]
fn log_404_de_job_que_nunca_rodou_nao_conta() {
    let de = |conclusao: &str, extra: serde_json::Value| {
        let mut j = json!({"id": 80, "status": "completed", "conclusion": conclusao,
                           "started_at": "2026-12-01T00:00:00Z",
                           "steps": [{"name": "a"}], "runner_id": 7});
        for (k, v) in extra.as_object().unwrap() {
            j[k] = v.clone();
        }
        colher(Falso::vazio().com(RUNS, 200, runs(&[70], 1)).com(
            &jobs(70),
            200,
            json!({"jobs": [j]}),
        ))
    };
    for conclusao in ["cancelled", "failure", "success"] {
        for runner in [json!(0), json!(null)] {
            let r = de(conclusao, json!({"steps": [], "runner_id": runner}));
            assert!(r.c.de_fora.is_empty(), "{conclusao}: {:?}", r.c.de_fora);
        }
    }
    assert!(de("skipped", json!({})).c.de_fora.is_empty());
    // Com passos, ou num runner, o log devia existir.
    for extra in [
        json!({}),
        json!({"runner_id": 0}),
        json!({"runner_id": null}),
        json!({"steps": []}),
    ] {
        let r = de("cancelled", extra.clone());
        assert_eq!(r.c.de_fora[&TipoItem::Log], 1, "{extra}");
    }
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
        (7, "g.conf", b"apesar da lista, e texto\n".to_vec()),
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
    assert!(item.partes.len() > 100, "{}", item.partes.len());
    let mut fim_anterior = 0usize;
    for (n, p) in item.partes.iter().enumerate() {
        let conteudo = std::fs::read_to_string(&p.arquivo).unwrap();
        assert_eq!(p.arquivo.extension().unwrap(), "txt");
        let (primeira, corpo) = conteudo.split_once('\n').unwrap();
        assert!(primeira.bytes().all(|b| b == b'#') && primeira.len() >= 300);
        assert!(conteudo.len() <= 100_000, "{}", conteudo.len());
        let inicio = limpo.find(corpo).unwrap();
        assert!(inicio == 0 || limpo.as_bytes()[inicio - 1] == b'\n');
        assert_eq!(
            p.linha_base,
            limpo[..inicio].bytes().filter(|&b| b == b'\n').count() as u64
        );
        if n > 0 {
            assert!(fim_anterior - inicio >= 16 << 10, "sobreposição");
            assert_eq!(p.inicio, inicio as u64);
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

// ---- O comando: segredos, termos e o relatório ----

use chrono::NaiveDate;
use repoguard::conectores::github::Acesso;
use repoguard::conectores::github::http::ClienteHttp;
use repoguard::config::Denylist;
use repoguard::ferramentas::{self};
use repoguard::politica::{EstadoCritica, PodePublicar, Tipo};
use repoguard::relatorio::{Formato, Relatorio, renderizar};
use repoguard::scan::{OpcoesGithub, RecursosDoConteudo, executar_github_content_com};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// O Gitleaks instalado, ou `None` (com aviso) sem `REPOGUARD_TEST_TOOLS=1`.
fn gitleaks(teste: &str) -> Option<PathBuf> {
    if std::env::var("REPOGUARD_TEST_TOOLS").as_deref() != Ok("1") {
        eprintln!("{teste}: ignorado (defina REPOGUARD_TEST_TOOLS=1 para rodar o Gitleaks)");
        return None;
    }
    let f = ferramentas::buscar("gitleaks").unwrap();
    Some(ferramentas::localizar(f).expect("REPOGUARD_TEST_TOOLS=1 exige o Gitleaks instalado"))
}

/// Um token de mentira, montado só em tempo de execução.
fn segredo(semente: u64) -> String {
    let alfabeto = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut x = semente.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let cauda: String = (0..36)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            alfabeto[(x % alfabeto.len() as u64) as usize] as char
        })
        .collect();
    ["gh", "p_", &cauda].concat()
}

/// Um termo privado, também montado em tempo de execução.
fn termo() -> String {
    ["Projeto", "Jabuticaba"].concat()
}

fn lista(termos: &[&str]) -> Option<Denylist> {
    Some(Denylist {
        literais: termos.iter().map(|t| t.to_string()).collect(),
        ..Default::default()
    })
}

fn hoje() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 13).unwrap()
}

fn rodar_em(
    pasta: &Path,
    f: Falso,
    gitleaks: Option<PathBuf>,
    denylist: Option<Denylist>,
) -> (Relatorio, Registro) {
    rodar_com_prazo(pasta, f, gitleaks, denylist, Duration::from_secs(60))
}

/// Como [`rodar_em`], com o tempo da busca de termos dado.
fn rodar_com_prazo(
    pasta: &Path,
    f: Falso,
    gitleaks: Option<PathBuf>,
    denylist: Option<Denylist>,
    prazo_termos: Duration,
) -> (Relatorio, Registro) {
    let registro = f.registro.clone();
    let cliente: Arc<dyn ClienteHttp> = Arc::new(f);
    let o = OpcoesGithub {
        pasta: pasta.to_path_buf(),
        alvo: Some("dono/repo".to_string()),
        perfil: None,
        visibilidade: None,
        fail_on: None,
        idioma: Idioma::En,
    };
    let recursos = RecursosDoConteudo {
        gitleaks,
        denylist,
        prazo_termos,
    };
    let r = executar_github_content_com(
        &o,
        50,
        hoje(),
        &|| Acesso {
            cliente: Arc::clone(&cliente),
            token: Token::novo(TOKEN_FALSO),
        },
        recursos,
    )
    .unwrap();
    (r, registro)
}

fn rodar(f: Falso, gitleaks: Option<PathBuf>, denylist: Option<Denylist>) -> Relatorio {
    let d = tempfile::tempdir().unwrap();
    rodar_em(d.path(), f, gitleaks, denylist).0
}

fn saidas(r: &Relatorio) -> Vec<String> {
    let mut v: Vec<String> = [Formato::Texto, Formato::Json, Formato::Markdown]
        .into_iter()
        .map(|f| renderizar(r, f))
        .collect();
    v.push(format!("{:?}", r.resultados));
    v
}

/// `(regra, arquivo, evidência)` de cada crítica.
fn achados(r: &Relatorio) -> Vec<(String, String, String)> {
    let mut v: Vec<_> = r
        .avaliacao
        .criticas
        .iter()
        .map(|c| {
            (
                c.critica.regra.clone(),
                c.critica.local.arquivo.clone().unwrap_or_default(),
                c.critica.evidencia.em(Idioma::En),
            )
        })
        .collect();
    v.sort();
    v
}

fn nao_verificados(r: &Relatorio) -> String {
    r.avaliacao
        .nao_verificados
        .iter()
        .map(|n| {
            format!(
                "{} | {} | {}\n",
                n.validador,
                n.o_que.em(Idioma::En),
                repoguard::i18n::t(Idioma::En, &n.motivo)
            )
        })
        .collect()
}

#[test]
fn segredo_em_cada_lugar() {
    let Some(bin) = gitleaks("segredo_em_cada_lugar") else {
        return;
    };
    let valor = segredo(1);
    let r = rodar(
        um_de_cada(&format!("token: {valor}")),
        Some(bin),
        lista(&[&termo()]),
    );
    let v = achados(&r);
    let locais: Vec<&str> = v.iter().map(|(_, l, _)| l.as_str()).collect();
    let mut esperado = vec![
        "actions/runs/70/job/80",
        "issues/12",
        "issues/12#issuecomment-34",
        "pull/13",
        "pull/13#discussion_r36",
        "pull/13#issuecomment-35",
        "pull/13#pullrequestreview-38",
        "releases/assets/9",
        "releases/tag/v1.0",
        &format!("commit/{SHA}#commitcomment-37"),
    ]
    .into_iter()
    .map(str::to_string)
    .collect::<Vec<_>>();
    esperado.sort();
    assert_eq!(locais, esperado, "{v:?}\n{}", nao_verificados(&r));
    for (regra, local, evidencia) in &v {
        assert_eq!(regra, "github-content.secret");
        assert!(
            evidencia.contains("https://github.com/dono/repo/"),
            "{evidencia}"
        );
        assert!(evidencia.contains("github-pat"), "{evidencia}");
        assert!(evidencia.contains("1 line"), "{local}: {evidencia}");
    }
    let linha = v
        .iter()
        .find(|a| a.1 == "issues/12#issuecomment-34")
        .unwrap();
    assert!(linha.2.contains("comment"), "{}", linha.2);
    assert!(r.avaliacao.criticas.iter().all(|c| {
        c.nivel == repoguard::modelo::Nivel::Critico
            && c.estado == EstadoCritica::Ativa(Tipo::Erro)
            && c.critica.local.grupo == repoguard::modelo::Grupo::Github
    }));
    assert_eq!(r.avaliacao.codigo_saida, 1);
    for s in saidas(&r) {
        assert!(!s.contains(&valor), "o valor vazou:\n{s}");
        assert!(!s.contains(TOKEN_FALSO));
    }
}

#[test]
fn segredo_na_divisa_de_duas_partes_sai_uma_vez() {
    let Some(bin) = gitleaks("segredo_na_divisa") else {
        return;
    };
    let valor = segredo(2);
    // A linha do segredo cai na sobreposição: está inteira nas duas partes.
    let enche = "a".repeat(99) + "\n";
    let mut texto = enche.repeat(39_700);
    texto.push_str(&format!("token: {valor}\n"));
    texto.push_str(&enche.repeat(2_000));
    // Uma linha só, maior que uma parte, com o segredo atravessando o corte.
    let mut sem_quebra = "b ".repeat(2_500_000);
    let outro = segredo(3);
    sem_quebra.replace_range(
        3_999_980..3_999_980 + outro.len() + 2,
        &format!(" {outro} "),
    );
    for (texto, valor) in [(texto, valor), (sem_quebra, outro)] {
        let f = Falso::vazio()
            .com(RUNS, 200, runs(&[70], 1))
            .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
            .baixa(&log(80), texto);
        let r = rodar(f, Some(bin.clone()), lista(&["nada-disso"]));
        let v = achados(&r);
        assert_eq!(v.len(), 1, "{v:?}\n{}", nao_verificados(&r));
        assert!(v[0].2.contains("1 line"), "{}", v[0].2);
        for s in saidas(&r) {
            assert!(!s.contains(&valor));
        }
    }
}

#[test]
fn termo_privado() {
    let t = termo();
    let arquivo_com_termo = format!("{t}.zip");
    let f = Falso::vazio()
        .com(
            ISSUES,
            200,
            json!([issue(
                12,
                "x",
                &format!("sobre o {t}\ne o {}", t.to_lowercase()),
                false
            )]),
        )
        .com(
            RELEASES,
            200,
            json!([release(
                5,
                "v1",
                "r",
                json!([arquivo(9, &arquivo_com_termo, 4)])
            )]),
        )
        .baixa(&asset(9), b"PK\x03\x04".to_vec());
    let r = rodar(f, None, lista(&[&t]));
    let v = achados(&r);
    let locais: Vec<&str> = v.iter().map(|(_, l, _)| l.as_str()).collect();
    // Sem Gitleaks a tag não foi conferida para segredo: o Release sai pelo id.
    assert_eq!(locais, ["issues/12", "releases/5"], "{v:?}");
    for (regra, _, evidencia) in &v {
        assert_eq!(regra, "github-content.private-term");
        assert!(evidencia.contains("https://github.com/dono/repo/"));
    }
    assert!(v[0].2.contains("2 lines"), "{}", v[0].2);
    assert!(
        r.avaliacao
            .criticas
            .iter()
            .all(|c| c.nivel == repoguard::modelo::Nivel::Alto
                && c.categoria == repoguard::modelo::Categoria::Publicacao)
    );
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::Nao));
    assert_eq!(r.avaliacao.codigo_saida, 1);
    // O nome com o termo sai pelo id.
    let conferir = conferir(&r);
    assert!(conferir.contains("releases/assets/9"), "{conferir}");
    for s in saidas(&r) {
        assert!(!s.to_lowercase().contains(&t.to_lowercase()), "{s}");
    }
}

fn conferir(r: &Relatorio) -> String {
    r.conferir_a_mao
        .iter()
        .map(|c| {
            format!(
                "{} | {}\n",
                c.o_que.em(Idioma::En),
                repoguard::i18n::t(Idioma::En, &c.motivo)
            )
        })
        .collect()
}

#[test]
fn a_tag_so_vai_no_link_quando_as_duas_buscas_nao_a_pegaram() {
    let Some(bin) = gitleaks("a_tag_so_vai_no_link") else {
        return;
    };
    let (valor, t) = (segredo(4), termo());
    let tag_termo = format!("v-{t}");
    let f = Falso::vazio()
        .com(
            RELEASES,
            200,
            json!([
                release(1, "v1.2.0", &format!("token: {valor}"), json!([])),
                release(
                    2,
                    &valor,
                    "r",
                    json!([arquivo(7, "SHA256SUMS", t.len() as u64 + 1)])
                ),
                release(3, &tag_termo, "r", json!([])),
                release(
                    4,
                    "v3",
                    "r",
                    json!([
                        arquivo(8, &format!("{valor}.zip"), 4),
                        arquivo(9, "app.zip", 4),
                        arquivo(10, "<b>x.zip", 4)
                    ])
                ),
            ]),
        )
        .baixa(&asset(7), format!("{t}\n"))
        .baixa(&asset(8), b"PK\x03\x04".to_vec())
        .baixa(&asset(9), b"PK\x03\x04".to_vec())
        .baixa(&asset(10), b"PK\x03\x04".to_vec());
    let r = rodar(f, Some(bin), lista(&[&t]));
    let v = achados(&r);
    let locais: Vec<(&str, &str)> = v
        .iter()
        .map(|(regra, l, _)| (regra.as_str(), l.as_str()))
        .collect();
    let (s, p) = ("github-content.secret", "github-content.private-term");
    assert_eq!(
        locais,
        [
            (p, "releases/3"),
            (p, "releases/assets/7"),
            (s, "releases/2"),
            (s, "releases/tag/v1.2.0"),
            (s, "releases/tag/v3"),
        ],
        "{v:?}\n{}",
        nao_verificados(&r)
    );
    // O arquivo do Release de tag escondida aponta para a lista de Releases.
    let do_arquivo = v.iter().find(|a| a.1 == "releases/assets/7").unwrap();
    assert!(
        do_arquivo
            .2
            .contains("https://github.com/dono/repo/releases:")
            || do_arquivo
                .2
                .contains("https://github.com/dono/repo/releases "),
        "{}",
        do_arquivo.2
    );
    let c = conferir(&r);
    assert!(c.contains("app.zip"), "{c}");
    assert!(
        c.contains("releases/assets/8") && c.contains("releases/assets/10"),
        "{c}"
    );
    assert!(!c.contains("<b>"), "{c}");
    for s in saidas(&r) {
        assert!(
            !s.contains(&valor) && !s.to_lowercase().contains(&t.to_lowercase()),
            "{s}"
        );
    }
}

#[test]
fn sem_lista_privada() {
    let r = rodar(um_de_cada("limpo"), None, None);
    let n = nao_verificados(&r);
    assert!(n.contains("github-content | owner-denylist.yml"), "{n}");
    assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::NaoVerificado));
    assert_eq!(r.avaliacao.codigo_saida, 2);

    // Só a lista falta: o lado de publicação fica sem verificar, a segurança não.
    let Some(bin) = gitleaks("sem_lista_privada") else {
        return;
    };
    for denylist in [None, lista(&[])] {
        let r = rodar(um_de_cada("limpo"), Some(bin.clone()), denylist);
        assert_eq!(r.avaliacao.codigo_saida, 2, "{}", nao_verificados(&r));
        assert_eq!(r.avaliacao.pode_publicar, Some(PodePublicar::NaoVerificado));
        assert_eq!(
            r.avaliacao.veredito,
            repoguard::politica::Veredito::Seguro,
            "{}",
            nao_verificados(&r)
        );
    }
    // Em repositório privado, como no `personal-data`: item para conferir, código 0.
    let privado = json!({"visibility": "private", "private": true, "default_branch": "main"});
    let r = rodar(um_de_cada("limpo").com("", 200, privado), Some(bin), None);
    assert_eq!(r.avaliacao.codigo_saida, 0, "{}", nao_verificados(&r));
    assert!(conferir(&r).contains("owner-denylist.yml"));
    assert_eq!(r.avaliacao.veredito, repoguard::politica::Veredito::Seguro);
}

#[test]
fn sem_gitleaks() {
    for f in [um_de_cada("limpo"), Falso::vazio()] {
        let r = rodar(f, None, lista(&["nada-disso"]));
        let n = nao_verificados(&r);
        assert!(n.contains("secret search") && n.contains("gitleaks"), "{n}");
        assert_eq!(r.avaliacao.codigo_saida, 2);
        assert_ne!(r.avaliacao.veredito, repoguard::politica::Veredito::Seguro);
    }
    // Gitleaks que não roda também não vira `ok`.
    let r = rodar(
        um_de_cada("limpo"),
        Some(PathBuf::from("nao-existe-gitleaks")),
        lista(&["nada-disso"]),
    );
    let n = nao_verificados(&r);
    assert!(n.contains("secret search"), "{n}");
    assert_eq!(r.avaliacao.codigo_saida, 2);
}

#[test]
fn repositorio_sem_conteudo_sai_ok() {
    let Some(bin) = gitleaks("repositorio_sem_conteudo") else {
        return;
    };
    let r = rodar(Falso::vazio(), Some(bin), lista(&["nada-disso"]));
    assert_eq!(r.avaliacao.codigo_saida, 0, "{}", nao_verificados(&r));
    assert!(r.avaliacao.criticas.is_empty());
    assert!(r.conferir_a_mao.is_empty(), "{}", conferir(&r));
    let json: serde_json::Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    assert_eq!(json["github"]["validated"], true);
    let nota = json["github"]["note"].as_str().unwrap();
    assert!(
        nota.contains("dono/repo") && nota.contains("settings were not checked"),
        "{nota}"
    );
    assert_eq!(json["coverage"]["history"], "not_scanned");
    let texto = renderizar(&r, Formato::Texto);
    assert!(texto.contains("`github content` reads only"), "{texto}");
}

#[test]
fn o_que_ficou_de_fora_vira_um_nao_verificado_que_pesa_em_todo_perfil() {
    let Some(bin) = gitleaks("o_que_ficou_de_fora") else {
        return;
    };
    let f = muitos_runs;
    let d = tempfile::tempdir().unwrap();
    for perfil in ["poc", "standard", "production"] {
        std::fs::write(
            d.path().join(".repoguard.yml"),
            format!("profile: {perfil}\n"),
        )
        .unwrap();
        let r = rodar_em(d.path(), f(), Some(bin.clone()), lista(&["nada-disso"])).0;
        let n = nao_verificados(&r);
        assert_eq!(r.avaliacao.nao_verificados.len(), 1, "{n}");
        assert!(
            n.contains("60 items") && n.contains("actions-run=60"),
            "{n}"
        );
        assert_eq!(r.avaliacao.codigo_saida, 2, "{perfil}");
        assert_eq!(
            r.avaliacao.veredito,
            repoguard::politica::Veredito::NaoVerificado,
            "{perfil}"
        );
    }
    // Um waiver de `github-content` aceita.
    std::fs::write(
        d.path().join(".repoguard.yml"),
        "profile: poc\nwaivers:\n  - id: github-content\n    scope: repository\n    reason: conferido à mão\n    author: dono\n    expires_on: 2027-01-01\n",
    )
    .unwrap();
    let r = rodar_em(d.path(), f(), Some(bin), lista(&["nada-disso"])).0;
    assert_eq!(r.avaliacao.codigo_saida, 0, "{}", nao_verificados(&r));
    assert_eq!(r.avaliacao.nao_verificados_aceitos.len(), 1);
}

#[test]
fn pasta_temporaria_e_apagada() {
    let base = || {
        Falso::vazio()
            .com(
                RELEASES,
                200,
                json!([release(5, "v1", "r", json!([arquivo(9, "a.txt", 2)]))]),
            )
            .baixa(&asset(9), "a\n")
    };
    let apagada = |registro: &Registro| {
        let d = registro.destinos.lock().unwrap();
        assert_eq!(d.len(), 1, "o arquivo foi baixado");
        let area = d[0].parent().unwrap();
        assert!(
            area.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".repoguard-conteudo-"),
            "{}",
            area.display()
        );
        assert!(!area.exists(), "{}", area.display());
    };
    let d = tempfile::tempdir().unwrap();
    // Gitleaks que não roda.
    let (r, registro) = rodar_em(
        d.path(),
        base(),
        Some(PathBuf::from("nao-existe-gitleaks")),
        None,
    );
    assert_eq!(r.avaliacao.codigo_saida, 2);
    apagada(&registro);
    // Pânico no meio da coleta, depois de um download.
    let privado_com_dois = base().com(
        RELEASES,
        200,
        json!([release(
            5,
            "v1",
            "r",
            json!([arquivo(9, "a.txt", 2), arquivo(10, "b.txt", 2)])
        )]),
    );
    let (r, registro) = rodar_em(d.path(), privado_com_dois.panico(&asset(10)), None, None);
    let n = nao_verificados(&r);
    assert!(n.contains("panicked"), "{n}");
    assert_eq!(r.avaliacao.codigo_saida, 2);
    apagada(&registro);
    // Sucesso.
    if let Some(bin) = gitleaks("pasta_temporaria_e_apagada") {
        let (_, registro) = rodar_em(d.path(), base(), Some(bin), lista(&["nada-disso"]));
        apagada(&registro);
    }
}

#[test]
fn waiver_de_um_item_nao_cobre_os_outros() {
    let t = termo();
    let f = Falso::vazio().com(
        COMENTARIOS,
        200,
        json!([comentario(34, 12, &t), comentario(35, 12, &t)]),
    );
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join(".repoguard.yml"),
        "waivers:\n  - id: github-content.private-term\n    file: issues/12#issuecomment-34\n    reason: citação pública\n    author: dono\n    expires_on: 2027-01-01\n",
    )
    .unwrap();
    let (r, _) = rodar_em(d.path(), f, None, lista(&[&t]));
    let estados: Vec<(String, bool)> = r
        .avaliacao
        .criticas
        .iter()
        .map(|c| {
            (
                c.critica.local.arquivo.clone().unwrap(),
                matches!(c.estado, EstadoCritica::Aceita { .. }),
            )
        })
        .collect();
    assert_eq!(r.avaliacao.criticas.len(), 2, "{estados:?}");
    assert!(estados.contains(&("issues/12#issuecomment-34".to_string(), true)));
    assert!(estados.contains(&("issues/12#issuecomment-35".to_string(), false)));
}

#[test]
fn historico_de_edicoes_e_item_para_conferir() {
    let r = rodar(um_de_cada("x"), None, lista(&["nada-disso"]));
    let c = conferir(&r);
    assert!(c.contains("edit history"), "{c}");
    // Não baixa o veredito de quem está limpo.
    if let Some(bin) = gitleaks("historico_de_edicoes") {
        let r = rodar(um_de_cada("x"), Some(bin), lista(&["nada-disso"]));
        assert_eq!(
            r.avaliacao.veredito,
            repoguard::politica::Veredito::Seguro,
            "{}",
            nao_verificados(&r)
        );
        assert_eq!(r.avaliacao.codigo_saida, 0, "{}", nao_verificados(&r));
    }
}

#[test]
fn repositorio_que_nao_le_e_igual_ao_github_check() {
    // 404 sem prova de que não existe.
    let f = Falso::vazio().com("", 404, json!({"message": "Not Found"}));
    let (r, registro) = {
        let d = tempfile::tempdir().unwrap();
        rodar_em(d.path(), f, None, None)
    };
    let n = nao_verificados(&r);
    assert!(n.contains("github-content"), "{n}");
    assert_eq!(r.avaliacao.codigo_saida, 2);
    assert!(!registro.pediu(RELEASES));
    let json: serde_json::Value = serde_json::from_str(&renderizar(&r, Formato::Json)).unwrap();
    assert_eq!(json["github"]["validated"], false);
    assert!(
        json["github"]["note"]
            .as_str()
            .unwrap()
            .contains("does not exist or the token cannot see it")
    );
}

#[test]
fn waiver_do_conteudo_nao_e_invalido_nos_outros_comandos() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join(".repoguard.yml"),
        "waivers:\n  - id: github-content.secret\n    file: issues/12\n    reason: exemplo\n    author: dono\n    expires_on: 2027-01-01\n  - id: github-content\n    scope: repository\n    reason: conferido\n    author: dono\n    expires_on: 2027-01-01\n",
    )
    .unwrap();
    let cfg = repoguard::config::carregar_config(d.path()).unwrap();
    let a = repoguard::politica::avaliar(
        &[],
        repoguard::modelo::Perfil::Padrao,
        repoguard::modelo::Visibilidade::Publica,
        &cfg,
        None,
        hoje(),
    );
    assert!(
        !a.criticas
            .iter()
            .any(|c| c.critica.regra.starts_with("waivers.")),
        "{:?}",
        a.criticas
            .iter()
            .map(|c| &c.critica.regra)
            .collect::<Vec<_>>()
    );
}

#[test]
fn lista_recusada_sai_no_relatorio() {
    let f = Falso::vazio().com(
        COMENTARIOS,
        403,
        json!({"message": "Resource not accessible"}),
    );
    let r = rodar(f, None, lista(&["nada-disso"]));
    let n = nao_verificados(&r);
    assert!(n.contains("GitHub content: issues/comments |"), "{n}");
    assert_eq!(r.avaliacao.codigo_saida, 2);
}

// ---- O que não foi lido é sempre contado ----

/// 50 runs lidos, sem jobs, de 110: 60 ficam além de `--runs`.
fn muitos_runs() -> Falso {
    let ids: Vec<u64> = (1..=50).collect();
    ids.iter()
        .fold(Falso::vazio().com(RUNS, 200, runs(&ids, 110)), |f, &id| {
            f.com(&jobs(id), 200, json!({"jobs": []}))
        })
}

fn proxima_fora(corpo: serde_json::Value) -> Resposta {
    Resposta {
        status: 200,
        corpo: corpo.to_string(),
        link: Some(r#"<https://evil.example/x?page=2>; rel="next""#.to_string()),
        ..Default::default()
    }
}

/// Uma página cujo `next` é ela mesma: a lista só para no teto de páginas.
fn proxima_na_api(resto: &str, corpo: serde_json::Value) -> Resposta {
    Resposta {
        status: 200,
        corpo: corpo.to_string(),
        link: Some(format!(
            r#"<https://api.github.com/repos/dono/repo{resto}>; rel="next""#
        )),
        ..Default::default()
    }
}

fn de_revisoes(r: Resposta) -> Falso {
    Falso::vazio()
        .com(ISSUES, 200, json!([issue(13, "t", "b", true)]))
        .com_resposta(&revisoes(13), r)
}

fn de_jobs(r: Resposta) -> Falso {
    Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com_resposta(&jobs(70), r)
}

#[test]
fn lista_de_revisoes_ou_de_jobs_cortada_e_contada() {
    let r = colher(de_revisoes(proxima_na_api(&revisoes(13), json!([]))));
    assert_eq!(r.c.de_fora[&TipoItem::Revisao], 1);
    assert_eq!(r.c.por_limite[&TipoItem::Revisao], 1);
    let r = colher(de_jobs(proxima_na_api(&jobs(70), json!({"jobs": []}))));
    assert_eq!(r.c.de_fora[&TipoItem::Run], 1);
    assert_eq!(r.c.por_limite[&TipoItem::Run], 1);
}

#[test]
fn next_fora_da_api_e_erro_e_nao_limite() {
    let runs_fora = Falso::vazio().com_resposta(RUNS, proxima_fora(runs(&[], 3)));
    for (f, tipo, n) in [
        (
            de_revisoes(proxima_fora(json!([]))),
            Some(TipoItem::Revisao),
            1,
        ),
        (
            de_jobs(proxima_fora(json!({"jobs": []}))),
            Some(TipoItem::Run),
            1,
        ),
        (runs_fora, Some(TipoItem::Run), 3),
        (
            Falso::vazio().com_resposta(COMENTARIOS, proxima_fora(json!([]))),
            None,
            0,
        ),
    ] {
        let r = colher(f);
        if let Some(t) = tipo {
            assert_eq!(r.c.de_fora[&t], n, "{t:?}");
        }
        assert!(r.c.por_limite.is_empty(), "{:?}", r.c.por_limite);
        let m = motivos(&r.c).join("\n");
        assert!(m.contains("outside api.github.com"), "{m}");
    }
}

#[test]
fn parada_no_meio_das_revisoes_ou_dos_jobs_e_contada() {
    let proxima = |corpo: serde_json::Value| Resposta {
        status: 200,
        corpo: corpo.to_string(),
        link: Some(r#"<https://api.github.com/x?page=2>; rel="next""#.to_string()),
        ..Default::default()
    };
    let rodar = |f: Falso, resto: &str| {
        let dono = DonoDaArea::criar_com_prefixo(".repoguard-conteudo-").unwrap();
        let area = dono.area();
        let f = f.cancela(resto, area.cancelar.clone());
        let t = Token::novo(TOKEN_FALSO).unwrap();
        let api = Api::new(&f, Some(&t));
        coletar(&api, &Alvo::ler("dono/repo").unwrap(), &area, &limites())
    };
    let f = Falso::vazio()
        .com(ISSUES, 200, json!([issue(13, "t", "b", true)]))
        .com_resposta(&revisoes(13), proxima(json!([])));
    assert_eq!(rodar(f, &revisoes(13)).de_fora[&TipoItem::Revisao], 1);
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com_resposta(&jobs(70), proxima(json!({"jobs": []})));
    assert_eq!(rodar(f, &jobs(70)).de_fora[&TipoItem::Run], 1);
}

#[test]
fn recusa_de_revisoes_ou_de_jobs_conta_o_resto() {
    let negado = json!({"message": "Resource not accessible"});
    let f = Falso::vazio()
        .com(
            ISSUES,
            200,
            json!([issue(14, "t", "b", true), issue(13, "t", "b", true)]),
        )
        .com(&revisoes(14), 403, negado.clone());
    let r = colher(f);
    assert_eq!(r.c.de_fora[&TipoItem::Revisao], 2, "{:?}", r.c.de_fora);
    assert!(motivos(&r.c).join("\n").contains("Pull requests: read"));
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[71, 70], 2))
        .com(&jobs(71), 403, negado);
    let r = colher(f);
    assert_eq!(r.c.de_fora[&TipoItem::Run], 2, "{:?}", r.c.de_fora);
    assert!(motivos(&r.c).join("\n").contains("Actions: read"));
}

#[test]
fn jobs_404_de_um_run_conta_e_segue() {
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[71, 70], 2))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(&log(80), "ok\n");
    let r = colher(f);
    assert_eq!(r.c.de_fora[&TipoItem::Run], 1, "{:?}", r.c.de_fora);
    assert!(r.registro.pediu(&log(80)));
    assert!(r.c.falhas.is_empty(), "{:?}", motivos(&r.c));
}

#[test]
fn runs_e_jobs_repetidos_ou_faltando() {
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70, 70], 2))
        .com(
            &jobs(70),
            200,
            json!({"total_count": 3, "jobs": [job(80, "success"), job(80, "success")]}),
        )
        .baixa(&log(80), "ok\n");
    let r = colher(f);
    assert_eq!(r.c.itens.len(), 1);
    assert_eq!(r.c.de_fora[&TipoItem::Run], 1, "{:?}", r.c.de_fora);
    assert_eq!(r.c.de_fora[&TipoItem::Log], 2, "{:?}", r.c.de_fora);
}

#[test]
fn arquivo_que_nao_veio_inteiro_e_contado() {
    let f = |anunciado: u64| {
        Falso::vazio().com(
            RELEASES,
            200,
            json!([release(
                5,
                "v1",
                "r",
                json!([arquivo(9, "a.txt", anunciado)])
            )]),
        )
    };
    // Download que falha.
    let r = colher(f(2).falha(&asset(9), ErroDownload::Status(500)));
    assert_eq!(r.c.de_fora[&TipoItem::ArquivoDeRelease], 1);
    // Tamanho diferente do anunciado.
    let r = colher(f(5).baixa(&asset(9), "a\n"));
    assert_eq!(r.c.de_fora[&TipoItem::ArquivoDeRelease], 1);
    assert!(
        !r.c.itens
            .iter()
            .any(|i| i.tipo == TipoItem::ArquivoDeRelease)
    );
}

#[test]
fn texto_da_api_acima_do_total_ou_pela_metade_e_contado() {
    let grande = "a".repeat(400_000);
    let f = || Falso::vazio().com(ISSUES, 200, json!([issue(12, "t", &grande, false)]));
    let mut l = limites();
    l.total = 1000;
    let r = colher_com(f(), &l, true);
    assert_eq!(r.c.de_fora[&TipoItem::Issue], 1);
    assert!(r.c.itens.is_empty());
    // Prazo vencido: o texto grande é cortado, e isso conta.
    let mut l = limites();
    l.prazo = Instant::now() - Duration::from_secs(1);
    let r = colher_com(f(), &l, true);
    assert_eq!(r.c.de_fora[&TipoItem::Issue], 1, "{:?}", r.c.de_fora);
}

#[test]
fn arquivo_baixado_pela_metade_e_contado() {
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(&log(80), "a\n".repeat(300_000))
        .pausa(&log(80), Duration::from_secs(2));
    let mut l = limites();
    l.prazo = Instant::now() + Duration::from_millis(1500);
    let r = colher_com(f, &l, true);
    assert_eq!(r.c.de_fora[&TipoItem::Log], 1, "{:?}", r.c.de_fora);
}

#[test]
fn a_linha_neutra_nunca_deixa_a_assinatura_iso_no_lugar() {
    let mut texto = "a\n".repeat(20_000).into_bytes();
    // A primeira linha tem 300 `#` e a quebra: o byte 32468 do texto cai em 32769 do arquivo.
    texto[32_769 - 301..32_769 - 301 + 5].copy_from_slice(b"CD001");
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(&log(80), texto);
    let r = colher(f);
    let parte = std::fs::read(&r.c.itens[0].partes[0].arquivo).unwrap();
    assert_ne!(&parte[32_769..32_774], b"CD001");
}

#[test]
fn cada_parte_cabe_numa_leitura_do_gitleaks() {
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(&log(80), "linha de log sem nada\n".repeat(50_000));
    let r = colher(f);
    let partes = &r.c.itens[0].partes;
    assert!(partes.len() > 10);
    for p in partes {
        assert!(std::fs::metadata(&p.arquivo).unwrap().len() < 100_000);
    }
}

#[test]
fn a_pasta_apagada_nao_e_recriada() {
    let dono = DonoDaArea::criar_com_prefixo(".repoguard-conteudo-").unwrap();
    let area = dono.area();
    std::fs::remove_dir_all(&area.pasta).unwrap();
    let f = um_de_cada("x");
    let token = Token::novo(TOKEN_FALSO).unwrap();
    let api = Api::new(&f, Some(&token));
    let c = coletar(&api, &Alvo::ler("dono/repo").unwrap(), &area, &limites());
    assert!(!area.pasta.exists(), "a pasta voltou");
    assert!(!c.de_fora.is_empty(), "o que não foi gravado é contado");
}

#[test]
fn ansi_sem_parametro_nao_come_a_primeira_letra() {
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(
            &log(80),
            "\u{1b}[Projeto um\n\u{1b}Projeto dois\n\u{1b}[31mcor\u{1b}[0m\n",
        );
    let r = colher(f);
    let t = texto_de(&r.c.itens[0]);
    assert!(
        t.contains("Projeto um") && t.contains("Projeto dois"),
        "{t:?}"
    );
    assert!(!t.contains('\u{1b}') && t.contains("cor\n"), "{t:?}");
}

#[test]
fn utf32_latin1_compactado_por_extensao_e_bytes_soltos() {
    let utf32: Vec<u8> = std::iter::once('\u{feff}')
        .chain("segredo em utf32\n".chars())
        .flat_map(|c| u32::from(c).to_le_bytes())
        .collect();
    let latin1: Vec<u8> = b"configura\xe7\xe3o do servi\xe7o em portugu\xeas\n".to_vec();
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let soltos: Vec<u8> = (0..4000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8 | 1
        })
        .collect();
    let casos: [(&str, Vec<u8>); 4] = [
        ("a.txt", utf32),
        ("b.txt", latin1),
        ("c.br", b"parece texto\n".to_vec()),
        ("d.dat", soltos),
    ];
    let assets: Vec<_> = casos
        .iter()
        .enumerate()
        .map(|(i, (n, b))| arquivo(i as u64 + 1, n, b.len() as u64))
        .collect();
    let mut f = Falso::vazio().com(RELEASES, 200, json!([release(5, "v1", "r", json!(assets))]));
    for (i, (_, b)) in casos.iter().enumerate() {
        f = f.baixa(&asset(i as u64 + 1), b.clone());
    }
    let r = colher(f);
    let nao_lidos: Vec<u64> = r.c.compactados.iter().map(|c| c.id).collect();
    assert_eq!(nao_lidos, [3, 4]);
    let lido = |id: u64| {
        r.c.itens
            .iter()
            .filter(|i| i.local == format!("releases/assets/{id}"))
            .flat_map(|i| &i.partes)
            .map(|p| String::from_utf8_lossy(&std::fs::read(&p.arquivo).unwrap()).into_owned())
            .collect::<String>()
    };
    assert!(lido(1).contains("segredo em utf32"));
    assert!(lido(2).contains("configura"));
}

#[test]
fn releases_pedem_contents_read_e_comentarios_de_commit_metadata() {
    for (lista, permissao) in [
        (RELEASES, "Contents: read"),
        (COMENTARIOS_DE_COMMIT, "Metadata: read"),
    ] {
        let f = Falso::vazio().com(lista, 403, json!({"message": "Resource not accessible"}));
        let m = motivos(&colher(f).c).join("\n");
        assert!(m.contains(permissao), "{m}");
    }
}

#[test]
fn termos_ancorados_em_issue_crlf_e_log() {
    let t = termo();
    let regex = Some(Denylist {
        regex: vec![format!("^{t}$")],
        ..Default::default()
    });
    let f = Falso::vazio()
        .com(
            ISSUES,
            200,
            json!([
                issue(12, "t", &format!("antes\n{t}\ndepois"), false),
                issue(14, "t", &format!("antes\r\n{t}\r\ndepois"), false),
            ]),
        )
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(
            &log(80),
            format!("2026-12-22T17:27:59.1234567Z inicio\r\n2026-12-22T17:27:59.1234567Z {t}\r\n"),
        );
    let r = rodar(f, None, regex);
    let locais: Vec<String> = achados(&r).into_iter().map(|a| a.1).collect();
    assert_eq!(
        locais,
        ["actions/runs/70/job/80", "issues/12", "issues/14"],
        "{}",
        nao_verificados(&r)
    );
}

#[test]
fn linha_cortada_por_uma_parte_conta_uma_vez_e_inteira() {
    let t = termo();
    // Uma linha longa atravessa o corte das partes, e o termo cai na sobreposição.
    let enche = "a".repeat(99) + "\n";
    let mut texto = enche.repeat(940);
    texto.push_str(&format!("inicio {} {t} fim\n", "b".repeat(5_000)));
    texto.push_str(&enche.repeat(2_000));
    let d = Some(Denylist {
        regex: vec![t.clone(), format!("^inicio b+ {t} fim$"), "^b".to_string()],
        ..Default::default()
    });
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(&log(80), texto);
    let r = rodar(f, None, d);
    let v = achados(&r);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].2.contains("1 line"), "{}", v[0].2);
}

#[test]
fn waiver_do_conteudo_so_aceita_o_que_um_limite_deixou_de_fora() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join(".repoguard.yml"),
        "waivers:\n  - id: github-content\n    scope: repository\n    reason: conferido\n    author: dono\n    expires_on: 2027-01-01\n",
    )
    .unwrap();
    let roda = |f: Falso, denylist| rodar_em(d.path(), f, None, denylist).0;
    let termos = || lista(&["nada-disso"]);
    let negado = json!({"message": "Resource not accessible"});
    let limite = Resposta {
        status: 429,
        corpo: "{}".to_string(),
        ..Default::default()
    };
    let aceitos = |r: &Relatorio| {
        r.avaliacao
            .nao_verificados_aceitos
            .iter()
            .map(|n| n.o_que.em(Idioma::En))
            .collect::<Vec<_>>()
    };
    // Aceitos: o que um limite deixou de fora, e uma lista cortada no teto.
    let r = roda(muitos_runs(), termos());
    assert_eq!(
        aceitos(&r),
        ["60 items left out"],
        "{}",
        nao_verificados(&r)
    );
    let r = roda(
        Falso::vazio().com_resposta(
            COMENTARIOS_DE_COMMIT,
            proxima_na_api(COMENTARIOS_DE_COMMIT, json!([])),
        ),
        termos(),
    );
    assert_eq!(aceitos(&r).len(), 1, "{}", nao_verificados(&r));
    // Recusados: Gitleaks ausente, lista privada ausente, lista recusada, rede e limite da API,
    // download que falhou, redirecionamento.
    let r = roda(Falso::vazio(), None);
    let n = nao_verificados(&r);
    assert!(
        n.contains("secret search") && n.contains("owner-denylist"),
        "{n}"
    );
    assert!(aceitos(&r).is_empty());
    let com_log = |e| {
        Falso::vazio()
            .com(RUNS, 200, runs(&[70], 1))
            .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
            .falha(&log(80), e)
    };
    for f in [
        Falso::vazio().com_resposta(COMENTARIOS, proxima_fora(json!([]))),
        Falso::vazio().com(COMENTARIOS, 403, negado),
        Falso::vazio().com_resposta(COMENTARIOS, limite),
        com_log(ErroDownload::Status(500)),
        com_log(ErroDownload::Redirecionamento),
        com_log(ErroDownload::Rede(ErroHttp::Conexao)),
    ] {
        let r = roda(f, termos());
        let a = aceitos(&r);
        assert!(a.is_empty(), "{a:?}\n{}", nao_verificados(&r));
        assert_eq!(r.avaliacao.codigo_saida, 2, "{}", nao_verificados(&r));
    }
}

// ---- Gitleaks falso: o que o verdadeiro não deixa provocar ----

#[cfg(unix)]
fn gitleaks_falso(pasta: &Path, corpo: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = pasta.join("gitleaks-falso");
    // A pasta atual é a varrida ($2 é `.`), e $6 o relatório.
    std::fs::write(&p, format!("#!/bin/sh\n{corpo}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[cfg(unix)]
#[test]
fn achado_sem_item_e_dito_e_nenhum_nome_aparece() {
    let d = tempfile::tempdir().unwrap();
    let bin = gitleaks_falso(
        d.path(),
        r#"echo '[{"RuleID":"x","File":"/outro/lugar.txt","StartLine":2}]' > "$6"; exit 2"#,
    );
    let f = Falso::vazio()
        .com(
            RELEASES,
            200,
            json!([release(5, "v1", "r", json!([arquivo(9, "app.zip", 4)]))]),
        )
        .baixa(&asset(9), b"PK\x03\x04".to_vec());
    let r = rodar(f, Some(bin), lista(&["nada-disso"]));
    assert_eq!(r.avaliacao.codigo_saida, 2, "{}", nao_verificados(&r));
    assert!(!r.avaliacao.nao_verificados.is_empty());
    let c = conferir(&r);
    assert!(
        c.contains("releases/assets/9") && !c.contains("app.zip"),
        "{c}"
    );
}

#[cfg(unix)]
#[test]
fn um_lote_que_falha_nao_esconde_os_outros() {
    let d = tempfile::tempdir().unwrap();
    // O primeiro lote falha; nos outros, um achado no primeiro arquivo de cada um.
    let bin = gitleaks_falso(
        d.path(),
        r#"case "$(pwd)" in */0000) exit 1;; esac
f=$(find "$2" -name '*.txt' | sort | head -n 1)
printf '[{"RuleID":"regra","File":"%s","StartLine":2}]' "$f" > "$6"; exit 2"#,
    );
    // Cada comentário é uma parte de 20.301 bytes: o primeiro lote, de 7.200.000, leva 354.
    let corpo = "x".repeat(19_999) + "\n";
    let comentarios: Vec<_> = (1..=1500).map(|i| comentario(i, 12, &corpo)).collect();
    let f = Falso::vazio().com(COMENTARIOS, 200, json!(comentarios));
    let r = rodar(f, Some(bin), lista(&["nada-disso"]));
    assert!(!r.avaliacao.criticas.is_empty(), "{}", nao_verificados(&r));
    let n = nao_verificados(&r);
    assert!(n.contains("354 items not searched"), "{n}");
    let como = repoguard::i18n::t(Idioma::En, &r.avaliacao.nao_verificados[0].como_resolver);
    assert!(
        como.contains("run the command again") && !como.contains("doctor"),
        "{como}"
    );
    assert_eq!(r.avaliacao.nao_verificados.len(), 1, "{n}");
}

#[test]
fn um_log_com_um_segredo_por_linha_nao_perde_nenhum() {
    let Some(bin) = gitleaks("um_segredo_por_linha") else {
        return;
    };
    // 1 MB sem linha em branco.
    let n = 20_000u64;
    let texto: String = (1..=n)
        .map(|i| format!("token: {}\n", segredo(1000 + i)))
        .collect();
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(&log(80), texto);
    let r = rodar(f, Some(bin), lista(&["nada-disso"]));
    let v = achados(&r);
    let pat = v.iter().find(|a| a.2.contains("github-pat")).unwrap();
    assert!(
        pat.2.ends_with(&format!(": {n} lines")),
        "{}\n{}",
        pat.2,
        nao_verificados(&r)
    );
}

#[test]
fn um_download_nao_dura_alem_do_prazo() {
    let mut l = limites();
    l.prazo = Instant::now() + Duration::from_secs(30);
    let r = colher_com(com_downloads(), &l, true);
    let t = r.registro.tempos.lock().unwrap();
    assert_eq!(t.len(), 3, "dois logs e um arquivo");
    assert!(t.iter().all(|t| *t <= Duration::from_secs(30)), "{t:?}");
}

#[test]
fn erro_do_armazenamento_nao_e_falta_de_permissao() {
    let f = com_downloads().falha(&log(80), ErroDownload::Armazenamento(403));
    let r = colher(f);
    let m = motivos(&r.c).join("\n");
    assert!(m.contains("403") && !m.contains("Actions: read"), "{m}");
    assert_eq!(r.c.de_fora[&TipoItem::Log], 1, "{:?}", r.c.de_fora);
    assert!(r.registro.pediu(&log(81)), "os outros seguem");
}

#[test]
fn arquivo_compactado_nao_lido_deixa_ressalva_e_saida_zero() {
    let Some(bin) = gitleaks("compactado_com_ressalva") else {
        return;
    };
    let f = Falso::vazio()
        .com(
            RELEASES,
            200,
            json!([release(1, "v1", "nota", json!([arquivo(9, "a.zip", 4)]))]),
        )
        .baixa("/releases/assets/9", b"PK\x03\x04".to_vec());
    let r = rodar(f, Some(bin), lista(&["nada-disso"]));
    assert_eq!(r.avaliacao.veredito, Veredito::ComRessalvas);
    assert_eq!(r.avaliacao.codigo_saida, 0, "{}", nao_verificados(&r));
    assert!(conferir(&r).contains("a.zip"), "{}", conferir(&r));
}

#[cfg(unix)]
#[test]
fn prazo_da_busca_de_termos_vencido_e_dito_e_nenhum_nome_passa_por_conferido() {
    let d = tempfile::tempdir().unwrap();
    let bin = gitleaks_falso(d.path(), r#"echo '[]' > "$6""#);
    let t = termo();
    let f = || {
        Falso::vazio()
            .com(ISSUES, 200, json!([issue(12, "t", &t, false)]))
            .com(
                RELEASES,
                200,
                json!([release(5, "v1", "r", json!([arquivo(9, "app.zip", 4)]))]),
            )
            .baixa(&asset(9), b"PK\x03\x04".to_vec())
    };
    let denylist = || lista(&[t.as_str()]);
    // Com tempo: o termo é achado e o nome limpo aparece.
    let r = rodar(f(), Some(bin.clone()), denylist());
    assert_eq!(r.avaliacao.criticas.len(), 1, "{}", nao_verificados(&r));
    assert!(conferir(&r).contains("app.zip"), "{}", conferir(&r));
    // Sem tempo: nada buscado é dado por conferido.
    let vazio = tempfile::tempdir().unwrap();
    let r = rodar_com_prazo(vazio.path(), f(), Some(bin), denylist(), Duration::ZERO).0;
    let n = nao_verificados(&r);
    assert!(
        n.contains("the downloaded texts") && n.contains("the time for the search ran out"),
        "{n}"
    );
    assert_eq!(r.avaliacao.codigo_saida, 2);
    let c = conferir(&r);
    assert!(
        c.contains("releases/assets/9") && !c.contains("app.zip"),
        "{c}"
    );
}

#[test]
fn sequencia_com_parametros_sem_letra_valida_devolve_o_texto() {
    let documento = ["123", "456", "789"].join(".") + "-09";
    let corrido = "5299".to_string() + "8224725";
    let e = "\u{1b}[";
    let casos = [
        format!("{e}{documento}\n"),
        format!("{e}{documento} fim\n"),
        format!("{e}{documento}"),
        // O texto acaba no meio da sequência.
        format!("{e}{corrido}"),
        // Fechada por uma letra: a segunda passagem a vê inteira.
        format!("{e}{corrido}Z resto\n"),
    ];
    for (texto, esperado) in casos
        .iter()
        .zip([&documento, &documento, &documento, &corrido, &corrido])
    {
        let f = Falso::vazio()
            .com(RUNS, 200, runs(&[70], 1))
            .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
            .baixa(&log(80), texto.clone());
        let r = rodar(f, None, lista(&[esperado.as_str()]));
        assert_eq!(achados(&r).len(), 1, "{texto:?}");
    }
    // Cores comuns continuam a sair, sem segunda passagem.
    let f = Falso::vazio()
        .com(RUNS, 200, runs(&[70], 1))
        .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
        .baixa(
            &log(80),
            format!("{e}38;2;255;255;255mcor{e}0m {e}1000;1000Hfim\n"),
        );
    let r = colher(f);
    assert_eq!(texto_de(&r.c.itens[0]), "cor fim\n");
}

/// A pasta temporária sob um `node_modules/`, que o Gitleaks ignora pelo caminho: o segredo aparece
/// mesmo assim. Roda em outro processo, para o `TMPDIR` não valer para os outros testes.
#[test]
fn pasta_temporaria_sob_node_modules_nao_esconde_nada() {
    const FILHO: &str = "REPOGUARD_TESTE_TMPDIR";
    let Some(bin) = gitleaks("pasta_temporaria_sob_node_modules") else {
        return;
    };
    if std::env::var_os(FILHO).is_some() {
        assert!(std::env::temp_dir().ends_with("node_modules/tmp"));
        let chave = segredo(42);
        let f = Falso::vazio().com(
            ISSUES,
            200,
            json!([issue(12, "t", &format!("token: {chave}"), false)]),
        );
        let r = rodar(f, Some(bin), lista(&["nada-disso"]));
        assert_eq!(achados(&r).len(), 1, "{}", nao_verificados(&r));
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let tmp = d.path().join("node_modules").join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let s = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "pasta_temporaria_sob_node_modules_nao_esconde_nada",
        ])
        .env(FILHO, "1")
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .output()
        .unwrap();
    let saida = String::from_utf8_lossy(&s.stdout);
    assert!(s.status.success() && saida.contains("1 passed"), "{saida}");
}

// ---- Os cortes do `secrets`, também aqui ----

fn base64(dados: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in dados.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            s.push(if i <= c.len() {
                A[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    s
}

fn enchimento(n: usize, quebra: bool) -> String {
    (0..n)
        .map(|i| {
            if quebra && i % 80 == 79 {
                '\n'
            } else if i % 2 == 0 {
                'x'
            } else {
                ' '
            }
        })
        .collect()
}

/// Uma issue por texto, na ordem; devolve a evidência dos segredos de cada número.
fn varrer_issues(bin: PathBuf, textos: &[String]) -> Vec<Vec<String>> {
    let issues: Vec<_> = textos
        .iter()
        .enumerate()
        .map(|(i, t)| issue(i as u64 + 1, "t", t, false))
        .collect();
    let f = Falso::vazio().com(ISSUES, 200, json!(issues));
    let r = rodar(f, Some(bin), lista(&["nada-disso"]));
    let v = achados(&r);
    (1..=textos.len())
        .map(|i| {
            v.iter()
                .filter(|a| a.1 == format!("issues/{i}"))
                .map(|a| a.2.clone())
                .collect()
        })
        .collect()
}

/// Os números das issues em que o segredo não saiu numa linha só.
fn sem_uma_linha(achadas: &[Vec<String>]) -> Vec<(usize, &Vec<String>)> {
    achadas
        .iter()
        .enumerate()
        .filter(|(_, a)| a.is_empty() || !a.iter().all(|e| e.ends_with(": 1 line")))
        .map(|(i, a)| (i + 1, a))
        .collect()
}

#[test]
fn segredo_codificado_numa_linha_longa_cortada_e_achado() {
    let Some(bin) = gitleaks("codificado_na_linha_longa") else {
        return;
    };
    let mut textos = Vec::new();
    for i in 0..8u64 {
        let recuo = "a".repeat(i as usize % 4);
        // Base64 e base64 de base64 atravessando o corte.
        let claro = format!(
            "{} {} {}",
            enchimento(77_999, false),
            segredo(7_000 + i),
            enchimento(2_000, false)
        );
        let mut bloco = base64(claro.as_bytes());
        if i >= 4 {
            bloco = base64(bloco.as_bytes());
        }
        textos.push(format!("{recuo}{{\"d\":\"{bloco}\"}}"));
        // Aninhado num JSON, e com `%2B`/`%2F`.
        let claro = format!("{recuo}{} {} fim", "u ".repeat(20_000), segredo(8_000 + i));
        let dentro = base64(
            format!(
                "{{\"k\":\"{recuo}\",\"b\":\"{}\"}}",
                base64(claro.as_bytes())
            )
            .as_bytes(),
        );
        let fora = "v ".repeat(10_000 + i as usize * 1_000);
        textos.push(format!(
            "{{\"v\":\"{fora}\",\"a\":\"{dentro}\",\"w\":\"{fora}\"}}"
        ));
        let claro = format!(
            "{recuo}{} {} fim",
            "~>?".repeat(9_000 + i as usize * 100),
            segredo(8_100 + i)
        );
        let por_cento = base64(claro.as_bytes())
            .replace('+', "%2B")
            .replace('/', "%2F");
        textos.push(format!("{recuo}{fora} d={por_cento} {fora}"));
    }
    let achadas = varrer_issues(bin, &textos);
    let errados = sem_uma_linha(&achadas);
    assert!(errados.is_empty(), "{errados:?}");
}

#[test]
fn chave_privada_maior_que_a_sobreposicao_e_achada_no_conteudo() {
    let Some(bin) = gitleaks("chave_maior_que_a_sobreposicao") else {
        return;
    };
    let chave = |linhas: u64, quebra: &str| {
        let corpo: String = (0..linhas)
            .map(|i| format!("{}{}{quebra}", &segredo(i)[4..], &segredo(i + 900)[4..]))
            .collect();
        format!(
            "-----BEGIN {0} KEY-----{quebra}{corpo}-----END {0} KEY-----",
            "PRIVATE"
        )
    };
    let mut textos = Vec::new();
    // ~18 KB e ~55 KB.
    for tamanho in [250u64, 750] {
        for posicao in [5_000, 20_000, 40_000, 60_000, 82_000, 90_000] {
            for quebra in ["\n", "\\n"] {
                textos.push(format!(
                    "{} {} {}",
                    enchimento(posicao, quebra == "\n"),
                    chave(tamanho, quebra),
                    enchimento(90_000, quebra == "\n")
                ));
            }
        }
    }
    let achadas = varrer_issues(bin, &textos);
    let errados = sem_uma_linha(&achadas);
    assert!(errados.is_empty(), "{errados:?}");
}

#[test]
fn assinatura_no_deslocamento_da_parte_nao_a_esconde() {
    let Some(bin) = gitleaks("assinatura_no_deslocamento") else {
        return;
    };
    let mut pdf = format!("%PDF\n{}", enchimento(60_000, true)).into_bytes();
    pdf[32_468..32_473].copy_from_slice(b"CD001");
    pdf.extend(format!(" {} ", segredo(7_100)).bytes());
    // A segunda parte começa na quebra de linha antes de `fim_da_primeira - 16 KiB`.
    let mut grande = enchimento(150_000, true).into_bytes();
    let inicio = (99_697 / 80 * 80 - (16 << 10)) / 80 * 80;
    grande[inicio + 32_468..inicio + 32_473].copy_from_slice(b"CD001");
    grande.splice(130_000..130_000, format!(" {} ", segredo(7_101)).bytes());
    let textos = [pdf, grande].map(|t| String::from_utf8(t).unwrap());
    let achadas = varrer_issues(bin, &textos);
    let errados = sem_uma_linha(&achadas);
    assert!(errados.is_empty(), "{errados:?}");
}

#[test]
fn a_copia_inteira_nao_muda_linhas_nem_contagens() {
    let Some(bin) = gitleaks("copia_inteira") else {
        return;
    };
    let com_token = |de: u64, n: u64| -> String {
        (de..de + n)
            .map(|i| format!("linha token: {}\n", segredo(i)))
            .collect()
    };
    // 3.000 linhas, uma linha longa com 3 segredos (o corte cai nela), mais 3.000 linhas.
    let e = enchimento(60_000, false);
    let longa = format!(
        "{e} {} {e} {e} {} {e} {} {e}\n",
        segredo(1),
        segredo(2),
        segredo(3)
    );
    let texto = com_token(10_000, 3_000) + &longa + &com_token(20_000, 3_000);
    let f = Falso::vazio().com(ISSUES, 200, json!([issue(12, "t", &texto, false)]));
    let colhido = colher(f);
    let partes = &colhido.c.itens[0].partes;
    assert_eq!(partes.iter().filter(|p| p.inteiro).count(), 1);
    let achadas = varrer_issues(bin, &[texto]);
    let pat = achadas[0]
        .iter()
        .find(|e| e.contains("github-pat"))
        .unwrap();
    assert!(pat.ends_with(": 6001 lines"), "{achadas:?}");
}

#[test]
fn copia_inteira_so_ate_o_limite_do_gitleaks_e_so_com_corte_no_meio_da_linha() {
    let inteiras = |texto: String| {
        let f = Falso::vazio()
            .com(RUNS, 200, runs(&[70], 1))
            .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
            .baixa(&log(80), texto);
        let r = colher(f);
        let partes = &r.c.itens[0].partes;
        assert!(partes.len() > 1);
        partes.iter().filter(|p| p.inteiro).count()
    };
    assert_eq!(inteiras("y".repeat(5_000_000)), 1);
    assert_eq!(inteiras("y".repeat(5_000_001)), 0);
    assert_eq!(inteiras("y\n".repeat(100_000)), 0);
}

/// A cópia inteira custa ao Gitleaks a memória do texto sem partir: vai em lotes dela, de no máximo um
/// arquivo dele ao todo, procurados depois das partes. Um lote de cópia que falha não leva as partes junto.
#[test]
fn as_copias_vao_em_lotes_separados_e_depois_das_partes() {
    let jobs_feitos: Vec<_> = (80..83).map(|i| job(i, "success")).collect();
    let mut f = Falso::vazio().com(RUNS, 200, runs(&[70], 1)).com(
        &jobs(70),
        200,
        json!({ "jobs": jobs_feitos }),
    );
    for (i, tamanho) in [(80, 3_000_000), (81, 3_000_000), (82, 1_000_000)] {
        f = f.baixa(&log(i), "y".repeat(tamanho));
    }
    let r = colher(f);
    let partes: Vec<_> = r.c.itens.iter().flat_map(|i| &i.partes).collect();
    let pasta = |p: &&repoguard::conectores::conteudo_github::coleta::Parte| {
        p.arquivo.parent().unwrap().to_path_buf()
    };
    let de_partes: std::collections::BTreeSet<_> =
        partes.iter().filter(|p| !p.inteiro).map(pasta).collect();
    let mut de_copias = std::collections::BTreeMap::new();
    for p in partes.iter().filter(|p| p.inteiro) {
        *de_copias.entry(pasta(p)).or_insert(0) += std::fs::metadata(&p.arquivo).unwrap().len();
    }
    assert_eq!(de_copias.len(), 2, "{de_copias:?}");
    assert!(de_copias.values().all(|&n| n <= 5_000_000), "{de_copias:?}");
    let ultima = de_partes.iter().next_back().unwrap();
    assert!(de_copias.keys().all(|c| c > ultima), "{de_copias:?}");
}

// ---- A memória do Gitleaks com textos cheios de achados ----

/// Com `--redact`, o Gitleaks guarda uma cópia da linha inteira para cada achado: numa linha longa cheia
/// deles, gigabytes. O relatório é pedido sem isso, num modelo que não leva o valor, o trecho nem a linha.
#[cfg(unix)]
#[test]
fn o_relatorio_do_gitleaks_nao_leva_valor_nem_linha() {
    let Some(bin) = gitleaks("relatorio_sem_valor") else {
        return;
    };
    let d = tempfile::tempdir().unwrap();
    let guardado = d.path().join("relatorios");
    let pedidos = d.path().join("pedidos");
    let falso = gitleaks_falso(
        d.path(),
        &format!(
            r#"echo "$*" >> '{pedidos}'
'{bin}' "$@"; c=$?; cat "$6" >> '{guardado}'; exit $c"#,
            bin = bin.display(),
            pedidos = pedidos.display(),
            guardado = guardado.display(),
        ),
    );
    let valor = segredo(12_345);
    let f = Falso::vazio().com(
        ISSUES,
        200,
        json!([
            issue(1, "t", &format!("x={valor}\n"), false),
            issue(2, "t", "nada\n", false)
        ]),
    );
    let r = rodar(f, Some(falso), lista(&["nada-disso"]));
    assert!(
        achados(&r).iter().any(|a| a.1 == "issues/1"),
        "{}",
        nao_verificados(&r)
    );
    let pedidos = std::fs::read_to_string(pedidos).unwrap();
    assert!(!pedidos.contains("--redact"), "{pedidos}");
    let relatorios = std::fs::read_to_string(guardado).unwrap();
    for proibido in [valor.as_str(), "REDACTED", "Match", "Secret", "\"Line\""] {
        assert!(!relatorios.contains(proibido), "{proibido}");
    }
}

/// Um lote sem achado nenhum: o modelo escreve uma lista vazia, e o lote conta como buscado.
#[test]
fn lote_sem_achado_nao_e_falha() {
    let Some(bin) = gitleaks("lote_sem_achado") else {
        return;
    };
    let f = Falso::vazio().com(ISSUES, 200, json!([issue(1, "t", "nada\n", false)]));
    let r = rodar(f, Some(bin), lista(&["nada-disso"]));
    assert!(
        r.avaliacao.nao_verificados.is_empty(),
        "{}",
        nao_verificados(&r)
    );
}

/// O texto inteiro que o Gitleaks pularia pelos primeiros bytes (parece uma aplicação) vai depois da mesma
/// linha neutra das partes: uma chave maior que uma parte não se perde, e as linhas continuam certas.
#[test]
fn a_copia_de_um_texto_que_parece_aplicacao_vai_depois_da_linha_neutra() {
    let Some(bin) = gitleaks("copia_de_aplicacao") else {
        return;
    };
    let corpo: String = (0..1_600u64)
        .map(|i| format!("{}{}\\n", &segredo(i)[4..], &segredo(i + 5_000)[4..]))
        .collect();
    let chave = format!(
        "-----BEGIN {0} KEY-----\\n{corpo}-----END {0} KEY-----",
        "PRIVATE"
    );
    assert!(chave.len() > 100_000);
    let mut textos: Vec<String> = ["MZ", "%!", "BZh", "CWS"]
        .iter()
        .map(|m| format!("{m} {chave}"))
        .collect();
    // No limite por arquivo do Gitleaks, a linha neutra não o passa para fora.
    let mut cheio = format!("MZ {chave} ");
    cheio.push_str(&"y".repeat(5_000_000 - cheio.len()));
    textos.push(cheio);
    // Um segredo que as partes e a cópia veem conta uma vez.
    let e = enchimento(60_000, false);
    textos.push(format!("MZ\n\n{e} {} {e} {e}\n", segredo(91_000)));
    // Um log por texto: o que se grava é o texto, do primeiro byte.
    let ids: Vec<u64> = (0..textos.len() as u64).map(|i| 80 + i).collect();
    let feitos: Vec<_> = ids.iter().map(|&i| job(i, "success")).collect();
    let mut f = Falso::vazio().com(RUNS, 200, runs(&[70], 1)).com(
        &jobs(70),
        200,
        json!({ "jobs": feitos }),
    );
    for (&id, texto) in ids.iter().zip(&textos) {
        f = f.baixa(&log(id), texto.clone());
    }
    let r = rodar(f, Some(bin), lista(&["nada-disso"]));
    let v = achados(&r);
    for (i, id) in ids.iter().enumerate() {
        let regra = if i < 5 { "private-key" } else { "github-pat" };
        let a = v
            .iter()
            .find(|a| a.1.ends_with(&format!("/job/{id}")) && a.2.contains(regra));
        assert!(a.is_some_and(|a| a.2.ends_with(": 1 line")), "{id}: {a:?}");
    }
}

/// Uma sequência quebrada pode comer a primeira letra de um segredo: com uma letra final incomum seguida
/// de texto, a passagem que preserva a devolve. Uma cor comum continua numa passagem só.
#[test]
fn sequencia_quebrada_antes_de_um_segredo_nao_come_a_primeira_letra() {
    let token = segredo(77);
    let colhido = |antes: &str| {
        let f = Falso::vazio()
            .com(RUNS, 200, runs(&[70], 1))
            .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
            .baixa(&log(80), format!("x {antes}{token} fim\n"));
        colher(f)
    };
    for antes in [
        "\u{1b}[36",
        "\u{1b}[0;36",
        "\u{1b} ",
        "\u{1b}(",
        "\u{1b}#",
        "\u{1b}[36 ",
    ] {
        let r = colhido(antes);
        assert!(texto_de(&r.c.itens[0]).contains(&token), "{antes:?}");
    }
    for antes in [
        "\u{1b}[36m",
        "\u{1b}[0;36m",
        "\u{1b}[2K",
        "\u{1b}(B",
        "\u{1b}(B\u{1b}[m ",
    ] {
        let r = colhido(antes);
        assert_eq!(r.c.itens[0].partes.len(), 1, "{antes:?}");
        assert!(texto_de(&r.c.itens[0]).contains(&token), "{antes:?}");
    }
}

#[test]
fn modo_privado_de_terminal_sai_numa_passagem_so() {
    let token = segredo(78);
    for antes in [
        "\u{1b}[?25l",
        "\u{1b}[?25h",
        "\u{1b}[?2004h",
        "\u{1b}[?1049l",
    ] {
        let f = Falso::vazio()
            .com(RUNS, 200, runs(&[70], 1))
            .com(&jobs(70), 200, json!({"jobs": [job(80, "success")]}))
            .baixa(&log(80), format!("x {antes}{token} fim\n"));
        let r = colher(f);
        assert_eq!(r.c.itens[0].partes.len(), 1, "{antes:?}");
        assert_eq!(
            texto_de(&r.c.itens[0]),
            format!("x {token} fim\n"),
            "{antes:?}"
        );
    }
}

/// Com `REPOGUARD_DEBUG`, o stderr do Gitleaks não sai quando o relatório é o sem valores: ele pode citar o
/// que foi lido. A variável é do processo, então o teste se roda de novo num processo filho.
#[cfg(unix)]
#[test]
fn o_stderr_do_gitleaks_nao_sai_nem_com_depuracao() {
    if std::env::var_os("REPOGUARD_TESTE_DEPURAR").is_none() {
        let s = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "o_stderr_do_gitleaks_nao_sai_nem_com_depuracao",
                "--nocapture",
            ])
            .env("REPOGUARD_TESTE_DEPURAR", "1")
            .env("REPOGUARD_DEBUG", "1")
            .output()
            .unwrap();
        let saida = String::from_utf8_lossy(&s.stdout);
        assert!(s.status.success() && saida.contains("1 passed"), "{saida}");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let bin = gitleaks_falso(d.path(), r#"cat *.txt >&2; echo lixo > "$6"; exit 2"#);
    let valor = segredo(79);
    let f = Falso::vazio().com(ISSUES, 200, json!([issue(1, "t", &valor, false)]));
    let r = rodar(f, Some(bin), lista(&["nada-disso"]));
    let saida = nao_verificados(&r) + &renderizar(&r, Formato::Json);
    assert!(!saida.contains(&valor), "o valor saiu");
    assert!(saida.contains("left out"), "não disse que ficou de fora");
}
