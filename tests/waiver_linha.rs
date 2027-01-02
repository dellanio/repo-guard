//! Waiver com `line_hash`: o que casa e o que não casa, contra a árvore e contra o histórico.

mod comum;

use chrono::{Days, NaiveDate};
use comum::RepoTeste;
use repoguard::config::{AlcanceWaiver, ConfigProjeto, Waiver};
use repoguard::escopo::{Escopo, EstadoHistorico, ROTULO_INDICE, montar_escopo};
use repoguard::linha_waiver::{conferir_linhas, hash_da_linha_n};
use repoguard::modelo::{Cobertura, Critica, Evidencia, Grupo, Local, Perfil, Visibilidade};
use repoguard::politica::{Avaliacao, EstadoCritica, avaliar, avaliar_com_linhas};
use repoguard::validador::{EstadoValidador, ResultadoValidador};

const REGRA: &str = "secrets.secret-in-code";

fn hoje() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 10).unwrap()
}

fn hash(linha: &str) -> String {
    hash_da_linha_n(linha.as_bytes(), 1).unwrap()
}

fn config(linha: Option<u32>, hash_linha: Option<String>) -> ConfigProjeto {
    let mut c = ConfigProjeto::default();
    c.waivers.push(Waiver {
        id: REGRA.to_string(),
        alcance: AlcanceWaiver::Arquivo {
            arquivo: "a.txt".into(),
            linha,
            hash_linha,
        },
        motivo: Some("motivo".into()),
        autor: Some("autor".into()),
        expira_em: Some(hoje() + Days::new(5)),
        pacote: None,
        vulnerabilidade: None,
        host: None,
        achado: None,
        aprovado_em: None,
    });
    c
}

fn achado(linha: u32, commit: Option<&str>) -> Critica {
    Critica {
        regra: REGRA.to_string(),
        nivel_origem: None,
        local: Local {
            grupo: if commit.is_some() {
                Grupo::Historico
            } else {
                Grupo::Rastreado
            },
            arquivo: Some("a.txt".to_string()),
            linha: Some(linha),
            commit: commit.map(str::to_string),
        },
        evidencia: Evidencia::texto("x"),
        ferramenta: "repo-guard".to_string(),
        ajuste: Default::default(),
    }
}

fn resultados(criticas: Vec<Critica>) -> Vec<ResultadoValidador> {
    vec![ResultadoValidador {
        id: "secrets".to_string(),
        ferramenta: "repo-guard".to_string(),
        versao: None,
        estado: EstadoValidador::ComCriticas,
        duracao_ms: 0,
        cobertura: Cobertura::default(),
        nao_verificados: vec![],
        criticas,
        conferir_a_mao: vec![],
    }]
}

/// Para cada crítica da regra, se foi aceita; o número de observações; se o waiver aparece como ativo.
fn avaliar_em(
    r: &RepoTeste,
    cfg: &ConfigProjeto,
    criticas: Vec<Critica>,
) -> (Vec<bool>, usize, bool) {
    let escopo: Escopo = montar_escopo(r.caminho(), &[]).unwrap();
    let historico = match &escopo.historico {
        EstadoHistorico::Completo(h) => Some(h),
        _ => None,
    };
    let rs = resultados(criticas);
    let linhas = conferir_linhas(&rs, cfg, hoje(), &escopo.raiz, historico);
    let a = avaliar_com_linhas(
        &rs,
        Perfil::Padrao,
        Visibilidade::Privada,
        cfg,
        None,
        hoje(),
        &[],
        &linhas,
    );
    (
        aceitas(&a),
        linhas.observacoes(cfg).len(),
        !a.waivers_ativos.is_empty(),
    )
}

fn aceitas(a: &Avaliacao) -> Vec<bool> {
    a.criticas
        .iter()
        .filter(|c| c.critica.regra == REGRA)
        .map(|c| matches!(c.estado, EstadoCritica::Aceita { .. }))
        .collect()
}

fn repo_com(conteudo: impl AsRef<[u8]>) -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("a.txt", conteudo);
    r.commit("base");
    r
}

#[test]
fn hash_certo_aceita() {
    let r = repo_com("um\n  chave-falsa-um  \ntres\n");
    let c = config(Some(2), Some(hash("chave-falsa-um")));
    assert_eq!(
        avaliar_em(&r, &c, vec![achado(2, None)]),
        (vec![true], 0, true)
    );
}

#[test]
fn linha_trocada_nao_aceita_e_desativa_o_waiver() {
    let r = repo_com("um\nchave-falsa-dois\ntres\n");
    let c = config(Some(2), Some(hash("chave-falsa-um")));
    assert_eq!(
        avaliar_em(&r, &c, vec![achado(2, None)]),
        (vec![false], 1, false)
    );
}

#[test]
fn linha_deslocada_nao_casa() {
    let r = repo_com("um\nnova\nchave-falsa-um\n");
    let c = config(Some(2), Some(hash("chave-falsa-um")));
    // O achado foi junto com a linha: outra posição, o waiver não alcança e não há o que avisar.
    assert_eq!(
        avaliar_em(&r, &c, vec![achado(3, None)]),
        (vec![false], 0, true)
    );
    // Um achado na posição antiga, onde agora há outra linha.
    assert_eq!(
        avaliar_em(&r, &c, vec![achado(2, None)]),
        (vec![false], 1, false)
    );
}

#[test]
fn sem_hash_casa_e_sem_conferencia_o_hash_nao_casa() {
    let r = repo_com("um\nqualquer\n");
    assert_eq!(
        avaliar_em(&r, &config(Some(2), None), vec![achado(2, None)]),
        (vec![true], 0, true)
    );
    let a = avaliar(
        &resultados(vec![achado(2, None)]),
        Perfil::Padrao,
        Visibilidade::Privada,
        &config(Some(2), Some(hash("qualquer"))),
        None,
        hoje(),
    );
    assert_eq!(aceitas(&a), [false]);
}

#[test]
fn crlf_e_byte_invalido() {
    let r = repo_com(b"um\r\nchave \xff falsa\r\ntres\r\n");
    let h = hash_da_linha_n(b"chave \xff falsa\n", 1).unwrap();
    assert_eq!(
        avaliar_em(&r, &config(Some(2), Some(h.clone())), vec![achado(2, None)]),
        (vec![true], 0, true)
    );
    r.escrever("a.txt", b"um\r\noutra \xff falsa\r\n");
    assert_eq!(
        avaliar_em(&r, &config(Some(2), Some(h)), vec![achado(2, None)]),
        (vec![false], 1, false)
    );
}

#[test]
fn arquivo_apagado_linha_alem_do_fim_e_linha_zero() {
    let r = repo_com("um\n");
    let h = Some(hash("um"));
    for linha in [0, 9] {
        assert_eq!(
            avaliar_em(
                &r,
                &config(Some(linha), h.clone()),
                vec![achado(linha, None)]
            ),
            (vec![false], 1, false)
        );
    }
    r.remover("a.txt");
    assert_eq!(
        avaliar_em(&r, &config(Some(1), h), vec![achado(1, None)]),
        (vec![false], 1, false)
    );
}

#[test]
fn historico_confere_contra_o_blob_do_commit() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "chave-falsa-um\n");
    let um = r.commit("um");
    r.escrever("a.txt", "chave-falsa-dois\n");
    let dois = r.commit("dois");
    r.remover("a.txt");
    r.commit("apaga");
    let c = config(Some(1), Some(hash("chave-falsa-um")));
    assert_eq!(
        avaliar_em(&r, &c, vec![achado(1, Some(&um))]),
        (vec![true], 0, true)
    );
    assert_eq!(
        avaliar_em(&r, &c, vec![achado(1, Some(&dois))]),
        (vec![false], 1, false)
    );
    // Aceita um e recusa o outro: continua ativo, e avisa. A ordem das críticas é a de entrada.
    assert_eq!(
        avaliar_em(&r, &c, vec![achado(1, Some(&um)), achado(1, Some(&dois))]),
        (vec![true, false], 1, true)
    );
    // Commit que não existe: não dá para ler o blob.
    let falso = "0".repeat(40);
    assert_eq!(
        avaliar_em(&r, &c, vec![achado(1, Some(&falso))]),
        (vec![false], 1, false)
    );
}

#[test]
fn indice_confere_contra_o_blob_preparado() {
    let r = repo_com("base\n");
    r.escrever("a.txt", "chave-falsa-um\n");
    r.git(&["add", "a.txt"]);
    r.escrever("a.txt", "outra coisa\n");
    let c = config(Some(1), Some(hash("chave-falsa-um")));
    assert_eq!(
        avaliar_em(&r, &c, vec![achado(1, Some(ROTULO_INDICE))]),
        (vec![true], 0, true)
    );
}
