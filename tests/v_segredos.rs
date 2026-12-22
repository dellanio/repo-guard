//! Conector `secrets` (Gitleaks). Os testes do parser e do mapeamento rodam sempre, com JSON fixo; os
//! que rodam o Gitleaks de verdade exigem `REPOGUARD_TEST_TOOLS=1` (e o Gitleaks instalado na
//! pasta de `REPOGUARD_TOOLS_DIR`) e, sem a variável, terminam cedo dizendo por quê.
//!
//! Os segredos de teste são montados em tempo de execução: o código-fonte não contém nenhum valor que
//! um scanner reconheça (o repo-guard se varre no CI).

mod comum;

use comum::RepoTeste;
use repoguard::catalogo::{self, NivelRegra};
use repoguard::conectores::segredos::{
    Segredos, interpretar_relatorio, mapear, mapear_ate, varrer, varrer_ate,
};
use repoguard::escopo::{Escopo, montar_escopo};
use repoguard::ferramentas;
use repoguard::i18n::{Idioma, msg, t};
use repoguard::materializar::Origem;
use repoguard::modelo::{Critica, Grupo, Local, Nivel, Texto};
use repoguard::validador::{SaidaValidador, Validador};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Instant;

// ---------------------------------------------------------------------------------------------------
// Apoio
// ---------------------------------------------------------------------------------------------------

/// Token no formato de um token pessoal do GitHub, montado em tempo de execução a partir de uma
/// semente (cada semente dá um valor diferente, com entropia alta).
fn token(semente: u64) -> String {
    const ALFABETO: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut x = semente
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let corpo: String = (0..36)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ALFABETO[((x >> 33) % ALFABETO.len() as u64) as usize] as char
        })
        .collect();
    format!("{}{}_{corpo}", "gh", "p")
}

fn com_ferramentas() -> bool {
    std::env::var("REPOGUARD_TEST_TOOLS").as_deref() == Ok("1")
}

/// O Gitleaks instalado, ou `None` (com aviso) sem `REPOGUARD_TEST_TOOLS=1`.
fn gitleaks(teste: &str) -> Option<PathBuf> {
    if !com_ferramentas() {
        eprintln!("{teste}: ignorado (defina REPOGUARD_TEST_TOOLS=1 para rodar o Gitleaks)");
        return None;
    }
    let g = ferramentas::buscar("gitleaks").unwrap();
    Some(ferramentas::localizar(g).expect(
        "REPOGUARD_TEST_TOOLS=1 exige o Gitleaks instalado: rode `repoguard doctor --install` \
         com REPOGUARD_TOOLS_DIR apontando para a pasta das ferramentas",
    ))
}

fn escopo_de(r: &RepoTeste) -> Escopo {
    montar_escopo(r.caminho(), &[]).unwrap()
}

fn criticas<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

/// Nada da saída (críticas, cobertura, não verificados) contém o valor.
fn sem_valor(s: &SaidaValidador, valor: &str) {
    let tudo = format!("{s:?}");
    assert!(!tudo.contains(valor), "o valor do segredo vazou: {tudo}");
}

const NO_CODIGO: &str = "secrets.secret-in-code";
const NO_HISTORICO: &str = "secrets.secret-in-history";

// ---------------------------------------------------------------------------------------------------
// Declaração e identidade (sempre)
// ---------------------------------------------------------------------------------------------------

#[test]
fn identidade_e_regras() {
    assert_eq!(Segredos.id(), "secrets");
    assert_eq!(Segredos.ferramenta(), "gitleaks");
    assert_eq!(Segredos.versao().as_deref(), Some("8.30.1"));
    for regra in [NO_CODIGO, NO_HISTORICO] {
        let r = catalogo::buscar(regra).unwrap();
        assert_eq!(r.dono, "secrets");
        assert_eq!(r.nivel, NivelRegra::Fixo(Nivel::Critico), "{regra}");
        assert!(!r.fontes.is_empty(), "{regra} sem fonte");
        assert!(r.fontes.iter().all(|f| f.starts_with("https://")));
    }
    let e = repoguard::validador::esperado("secrets").unwrap();
    assert_eq!(e.estado, repoguard::validador::Estado::Ativo);
    assert_eq!(e.ferramentas, &["gitleaks"]);
}

// ---------------------------------------------------------------------------------------------------
// Parser e mapeamento com JSON fixo (sempre)
// ---------------------------------------------------------------------------------------------------

const EXEMPLO: &str = include_str!("../src/conectores/secrets/fixtures/relatorio-exemplo.json");

fn origem(rel: &str, grupo: Grupo, arquivo: &str, commit: Option<&str>) -> Origem {
    Origem {
        relativo_na_pasta: rel.to_string(),
        local: Local {
            grupo,
            arquivo: Some(arquivo.to_string()),
            linha: None,
            commit: commit.map(String::from),
        },
    }
}

fn origens_exemplo() -> Vec<Origem> {
    vec![
        origem(
            "arvore/000001/config.txt",
            Grupo::Rastreado,
            "app/config.txt",
            None,
        ),
        origem(
            "historico/000002/antigo.env",
            Grupo::Historico,
            "antigo.env",
            Some("c1"),
        ),
        origem(
            "notes/000003.txt",
            Grupo::Notes,
            "refs/notes/commits",
            Some("c2"),
        ),
    ]
}

#[test]
fn parser_ignora_campos_extras_e_nunca_le_secret() {
    let achados = interpretar_relatorio(Some(2), Some(EXEMPLO.as_bytes())).unwrap();
    assert_eq!(achados.len(), 3);
    assert_eq!(achados[0].rule_id, "github-pat");
    assert_eq!(achados[0].start_line, Some(3));
    let depuracao = format!("{achados:?}");
    for valor in ["valor-secreto", "valor-de-match", "valor-de-fragmento"] {
        assert!(
            !depuracao.contains(valor),
            "{valor} entrou na struct: {depuracao}"
        );
    }

    let (crit, nv) = mapear(&achados, &origens_exemplo(), Path::new("inexistente"));
    assert!(nv.is_empty(), "{nv:?}");
    assert_eq!(crit.len(), 3);
    let tudo = format!("{crit:?}");
    assert!(!tudo.contains("valor-"), "{tudo}");
    assert!(
        !tudo.contains("Temp"),
        "caminho da pasta temporária vazou: {tudo}"
    );

    assert_eq!(crit[0].regra, NO_CODIGO);
    assert_eq!(crit[0].local.grupo, Grupo::Rastreado);
    assert_eq!(crit[0].local.arquivo.as_deref(), Some("app/config.txt"));
    assert_eq!(crit[0].local.linha, Some(3));
    assert_eq!(crit[0].local.commit, None);
    assert_eq!(
        crit[0].evidencia.em(Idioma::En),
        "[REDACTED:gitleaks:github-pat]"
    );
    assert!(
        crit[0]
            .evidencia
            .em(Idioma::En)
            .starts_with("[REDACTED:gitleaks:")
    );
    assert!(!tudo.contains("MASCARADO"), "{tudo}");
    assert_eq!(crit[0].ferramenta, "gitleaks");
    assert_eq!(crit[0].nivel_origem, None);

    assert_eq!(crit[1].regra, NO_HISTORICO);
    assert_eq!(crit[1].local.grupo, Grupo::Historico);
    assert_eq!(crit[1].local.commit.as_deref(), Some("c1"));
    assert_eq!(
        crit[1].evidencia.em(Idioma::En),
        "[REDACTED:gitleaks:generic-api-key]"
    );

    assert_eq!(crit[2].regra, NO_HISTORICO);
    assert_eq!(crit[2].local.grupo, Grupo::Notes);
    assert_eq!(crit[2].local.arquivo.as_deref(), Some("refs/notes/commits"));
    assert_eq!(crit[2].local.commit.as_deref(), Some("c2"));
}

fn achado_json(file: &str, regra: &str, linha: u32) -> String {
    serde_json::json!([{ "RuleID": regra, "File": file, "StartLine": linha, "Secret": "REDACTED" }])
        .to_string()
}

#[test]
fn file_e_mapeado_em_qualquer_forma() {
    let origens = origens_exemplo();
    // `DRV:` vira a unidade do Windows só em tempo de execução (a auto-varredura não acusa este arquivo).
    for file in [
        "arvore/000001/config.txt",
        "arvore\\000001\\config.txt",
        "DRV:/x/.repoguard-mat/arvore/000001/config.txt",
        "DRV:\\x\\.repoguard-mat\\arvore\\000001\\config.txt",
        "\\\\?\\DRV:\\x\\.repoguard-mat\\arvore\\000001\\config.txt",
        "/tmp/.repoguard-mat/arvore/000001/config.txt",
        "./arvore/000001/config.txt",
        "DRV:/U~/USUARI~1/AppData/Local/Temp/.repoguard-mat/arvore/000001/config.txt",
    ]
    .map(|f| f.replace("DRV:", "C:").replace("U~", "Users"))
    {
        let file = file.as_str();
        let a = interpretar_relatorio(Some(2), Some(achado_json(file, "r", 7).as_bytes())).unwrap();
        let (crit, nv) = mapear(&a, &origens, Path::new("inexistente"));
        assert!(nv.is_empty(), "{file}: {nv:?}");
        assert_eq!(crit.len(), 1, "{file}");
        assert_eq!(crit[0].local.arquivo.as_deref(), Some("app/config.txt"));
        assert_eq!(crit[0].local.linha, Some(7));
    }
}

#[test]
fn achado_sem_origem_vira_nao_verificado() {
    let origens = origens_exemplo();
    for file in [
        "DRV:/x/outra/config.txt",
        "arvore/000009/config.txt",
        "config.txt",
        "000001/config.txt",
        "",
    ]
    .map(|f| f.replace("DRV:", "C:"))
    {
        let file = file.as_str();
        let a = interpretar_relatorio(Some(2), Some(achado_json(file, "github-pat", 1).as_bytes()))
            .unwrap();
        let (crit, nv) = mapear(&a, &origens, Path::new("inexistente"));
        assert!(crit.is_empty(), "{file}");
        assert_eq!(nv.len(), 1, "{file}");
        assert_eq!(nv[0].validador, "secrets");
        assert_eq!(
            nv[0].o_que,
            Texto::Msg(msg::secrets_finding_without_origin())
        );
        assert_eq!(
            nv[0].motivo,
            msg::secrets_findings_outside_origin_table(1, "github-pat")
        );
        let motivo = t(Idioma::En, &nv[0].motivo);
        assert!(motivo.contains("github-pat"), "{motivo}");
        if !file.is_empty() {
            assert!(!motivo.contains(file), "caminho no motivo: {motivo}");
        }
    }
}

#[test]
fn rule_id_estranho_e_neutralizado_na_evidencia() {
    let a = interpretar_relatorio(
        Some(2),
        Some(achado_json("arvore/000001/config.txt", "x]\n\u{1b}[31m<b>", 1).as_bytes()),
    )
    .unwrap();
    let (crit, _) = mapear(&a, &origens_exemplo(), Path::new("inexistente"));
    let ev = crit[0].evidencia.em(Idioma::En);
    assert!(
        ev.strip_prefix("[REDACTED:gitleaks:")
            .and_then(|r| r.strip_suffix(']'))
            .is_some_and(|r| r
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))),
        "{ev}"
    );
}

/// Monta uma pasta como a materializada: `(relativo_na_pasta, conteúdo)`.
fn pasta_com(arquivos: &[(&str, String)]) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for (rel, conteudo) in arquivos {
        let p = rel
            .split('/')
            .fold(d.path().to_path_buf(), |p, c| p.join(c));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, conteudo).unwrap();
    }
    d
}

fn resumo(crit: &[Critica]) -> Vec<(&str, Option<u32>, &str)> {
    crit.iter()
        .map(|c| {
            (
                c.local.arquivo.as_deref().unwrap(),
                c.local.linha,
                c.local.commit.as_deref().unwrap(),
            )
        })
        .collect()
}

#[test]
fn historico_repetido_fica_no_commit_mais_antigo() {
    // O mesmo segredo, na mesma linha (byte a byte) do mesmo arquivo, em três versões do histórico: uma
    // crítica só, no commit mais antigo (a primeira origem: a materialização vai dos pais para os filhos).
    let t = token(10);
    let v = |extra: &str| format!("A=1\nK={t}\n{extra}");
    let pasta = pasta_com(&[
        ("historico/000001/a.env", v("")),
        ("historico/000002/a.env", v("B=2\nx\nx\nx\nx\nx\nOUTRO\n")),
        ("historico/000003/a.env", v("C=3\n")),
        ("historico/000004/b.env", v("")),
    ]);
    let origens = vec![
        origem(
            "historico/000001/a.env",
            Grupo::Historico,
            "a.env",
            Some("c1"),
        ),
        origem(
            "historico/000002/a.env",
            Grupo::Historico,
            "a.env",
            Some("c2"),
        ),
        origem(
            "historico/000003/a.env",
            Grupo::Historico,
            "a.env",
            Some("c3"),
        ),
        origem(
            "historico/000004/b.env",
            Grupo::Historico,
            "b.env",
            Some("c3"),
        ),
    ];
    // O Gitleaks devolve os achados em qualquer ordem.
    let json = serde_json::json!([
        { "RuleID": "r", "File": "historico/000003/a.env", "StartLine": 2 },
        { "RuleID": "r", "File": "historico/000001/a.env", "StartLine": 2 },
        { "RuleID": "r", "File": "historico/000002/a.env", "StartLine": 2 },
        { "RuleID": "r", "File": "historico/000002/a.env", "StartLine": 9 },
        { "RuleID": "r", "File": "historico/000004/b.env", "StartLine": 2 },
    ])
    .to_string();
    let a = interpretar_relatorio(Some(2), Some(json.as_bytes())).unwrap();
    let (crit, _) = mapear(&a, &origens, pasta.path());
    assert_eq!(
        resumo(&crit),
        vec![
            ("a.env", Some(2), "c1"),
            ("a.env", Some(9), "c2"),
            ("b.env", Some(2), "c3"),
        ]
    );
    sem_valor_em(&crit, &t);
}

#[test]
fn segredo_girado_na_mesma_linha_nao_some() {
    // `.env` com a chave A na linha 2 no commit 1; depois de girada, a chave B na mesma linha no commit 5.
    // Mesmo arquivo, mesma regra, mesma linha, valores diferentes: duas críticas, uma por commit.
    let (a, b) = (token(11), token(12));
    let pasta = pasta_com(&[
        ("historico/000001/.env", format!("A=1\nK={a}\n")),
        ("historico/000002/.env", format!("A=1\nK={b}\n")),
    ]);
    let origens = vec![
        origem(
            "historico/000001/.env",
            Grupo::Historico,
            ".env",
            Some("c1"),
        ),
        origem(
            "historico/000002/.env",
            Grupo::Historico,
            ".env",
            Some("c5"),
        ),
    ];
    let json = serde_json::json!([
        { "RuleID": "github-pat", "File": "historico/000002/.env", "StartLine": 2 },
        { "RuleID": "github-pat", "File": "historico/000001/.env", "StartLine": 2 },
    ])
    .to_string();
    let achados = interpretar_relatorio(Some(2), Some(json.as_bytes())).unwrap();
    let (crit, nv) = mapear(&achados, &origens, pasta.path());
    assert!(nv.is_empty(), "{nv:?}");
    assert_eq!(
        resumo(&crit),
        vec![(".env", Some(2), "c1"), (".env", Some(2), "c5")]
    );
    sem_valor_em(&crit, &a);
    sem_valor_em(&crit, &b);
}

#[test]
fn linha_ilegivel_nao_agrupa() {
    // Sem os arquivos materializados (ou com a linha fora do arquivo), nada é agrupado.
    let origens = vec![
        origem(
            "historico/000001/a.env",
            Grupo::Historico,
            "a.env",
            Some("c1"),
        ),
        origem(
            "historico/000002/a.env",
            Grupo::Historico,
            "a.env",
            Some("c2"),
        ),
    ];
    let json = serde_json::json!([
        { "RuleID": "r", "File": "historico/000001/a.env", "StartLine": 2 },
        { "RuleID": "r", "File": "historico/000002/a.env", "StartLine": 2 },
    ])
    .to_string();
    let achados = interpretar_relatorio(Some(2), Some(json.as_bytes())).unwrap();
    let vazia = tempfile::tempdir().unwrap();
    let (crit, _) = mapear(&achados, &origens, vazia.path());
    assert_eq!(crit.len(), 2, "{crit:?}");

    let curta = pasta_com(&[
        ("historico/000001/a.env", "só uma linha".to_string()),
        ("historico/000002/a.env", "só uma linha".to_string()),
    ]);
    let (crit, _) = mapear(&achados, &origens, curta.path());
    assert_eq!(crit.len(), 2, "{crit:?}");
}

#[test]
fn prazo_vencido_no_mapeamento_nao_le_arquivos_nem_esconde_achados() {
    // Mesmo cenário de três versões iguais: com o prazo vencido nenhum arquivo é lido e cada achado sai
    // como crítica própria (mais críticas, nunca menos).
    let t = token(13);
    let pasta = pasta_com(&[
        (
            "historico/000001/a.env",
            format!(
                "A=1
K={t}
"
            ),
        ),
        (
            "historico/000002/a.env",
            format!(
                "A=1
K={t}
"
            ),
        ),
    ]);
    let origens = vec![
        origem(
            "historico/000001/a.env",
            Grupo::Historico,
            "a.env",
            Some("c1"),
        ),
        origem(
            "historico/000002/a.env",
            Grupo::Historico,
            "a.env",
            Some("c2"),
        ),
    ];
    let json = serde_json::json!([
        { "RuleID": "r", "File": "historico/000001/a.env", "StartLine": 2 },
        { "RuleID": "r", "File": "historico/000002/a.env", "StartLine": 2 },
    ])
    .to_string();
    let achados = interpretar_relatorio(Some(2), Some(json.as_bytes())).unwrap();
    let (agrupado, _) = mapear_ate(&achados, &origens, pasta.path(), None);
    assert_eq!(resumo(&agrupado), vec![("a.env", Some(2), "c1")]);
    let (crit, nv) = mapear_ate(&achados, &origens, pasta.path(), Some(Instant::now()));
    assert!(nv.is_empty(), "{nv:?}");
    assert_eq!(
        resumo(&crit),
        vec![("a.env", Some(2), "c1"), ("a.env", Some(2), "c2")]
    );
    sem_valor_em(&crit, &t);
}

#[test]
fn prazo_vencido_na_materializacao_nao_roda_o_gitleaks() {
    let r = RepoTeste::novo();
    r.escrever(
        "a.txt", "x
",
    );
    r.commit("um");
    // Binário inexistente: se o Gitleaks fosse chamado, o erro seria outro.
    let bin = r.caminho().join("nao-existe-gitleaks");
    let e = varrer_ate(&escopo_de(&r), Some(&bin), Instant::now()).unwrap_err();
    assert_eq!(e, msg::secrets_materialization_timeout());
}

fn sem_valor_em(crit: &[Critica], valor: &str) {
    let tudo = format!("{crit:?}");
    assert!(!tudo.contains(valor), "o valor do segredo vazou: {tudo}");
}

#[test]
fn codigo_de_saida_e_relatorio_precisam_concordar() {
    let um = achado_json("arvore/000001/config.txt", "r", 1);
    // Concordam.
    assert!(
        interpretar_relatorio(Some(0), Some(b"[]"))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        interpretar_relatorio(Some(2), Some(um.as_bytes()))
            .unwrap()
            .len(),
        1
    );
    // Não concordam, ou falha.
    for (codigo, relatorio) in [
        (Some(0), Some(um.as_bytes())),
        (Some(2), Some(&b"[]"[..])),
        (Some(2), Some(&b"isto nao e json"[..])),
        (Some(2), Some(&b"{\"RuleID\":\"r\"}"[..])),
        (Some(2), None),
        (Some(0), None),
        (Some(0), Some(&b""[..])),
        (Some(1), Some(&b"[]"[..])),
        (Some(1), Some(um.as_bytes())),
        (Some(126), Some(&b"[]"[..])),
        (None, Some(&b"[]"[..])),
    ] {
        let r = interpretar_relatorio(codigo, relatorio);
        assert!(
            r.is_err(),
            "{codigo:?} {:?} deveria falhar",
            relatorio.map(String::from_utf8_lossy)
        );
    }
}

#[test]
fn sem_gitleaks_e_nao_verificado_com_instrucao() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.txt"), "x").unwrap();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec!["a.txt".into()], vec![]);
    let e = varrer(&escopo, None).unwrap_err();
    assert_eq!(e.chave(), "secrets.gitleaks_missing");
    let e = t(Idioma::En, &e);
    assert!(e.contains("repoguard doctor --install"), "{e}");
    assert!(e.contains("gitleaks"), "{e}");

    // Pelo CLI, com a pasta de ferramentas vazia: o validador sai `nao_verificado` com a instrução.
    let r = RepoTeste::novo();
    r.escrever("a.txt", "x\n");
    r.commit("um");
    let ferramentas_vazia = tempfile::tempdir().unwrap();
    let o = comum::repoguard()
        .current_dir(r.caminho())
        .env("REPOGUARD_TOOLS_DIR", ferramentas_vazia.path())
        .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let s = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "secrets")
        .unwrap();
    assert_eq!(s["status"], "not_verified", "{s}");
    assert_eq!(s["tool"], "gitleaks");
    assert!(
        s["reason"]
            .as_str()
            .unwrap()
            .contains("repoguard doctor --install"),
        "{s}"
    );
}

// ---------------------------------------------------------------------------------------------------
// Com o Gitleaks real (REPOGUARD_TEST_TOOLS=1)
// ---------------------------------------------------------------------------------------------------

#[test]
fn segredo_no_codigo_e_critica_critico_mascarada() {
    let Some(bin) = gitleaks("segredo_no_codigo_e_critica_critico_mascarada") else {
        return;
    };
    let t = token(1);
    let t2 = token(2);
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.escrever(
        "app/config.txt",
        format!("linha1\nlinha2\ntoken = \"{t}\"\n"),
    );
    r.commit("um");
    r.escrever("rascunho.txt", format!("outro = \"{t2}\"\n"));

    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    sem_valor(&s, &t);
    sem_valor(&s, &t2);
    let c = criticas(&s, NO_CODIGO);
    assert_eq!(c.len(), 2, "{:?}", s.criticas);
    let rastreado = c
        .iter()
        .find(|c| c.local.grupo == Grupo::Rastreado)
        .unwrap();
    assert_eq!(rastreado.local.arquivo.as_deref(), Some("app/config.txt"));
    assert_eq!(rastreado.local.linha, Some(3));
    assert_eq!(rastreado.local.commit, None);
    assert_eq!(
        rastreado.evidencia.em(Idioma::En),
        "[REDACTED:gitleaks:github-pat]"
    );
    assert_eq!(rastreado.ferramenta, "gitleaks");
    let solto = c
        .iter()
        .find(|c| c.local.grupo == Grupo::NaoRastreado)
        .unwrap();
    assert_eq!(solto.local.arquivo.as_deref(), Some("rascunho.txt"));
    assert_eq!(solto.local.linha, Some(1));
    // O blob do histórico é igual ao arquivo atual: nenhuma crítica de histórico repetida.
    assert!(criticas(&s, NO_HISTORICO).is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    assert!(s.cobertura.itens_varridos >= 3);
    assert_eq!(
        catalogo::buscar(NO_CODIGO).unwrap().nivel,
        NivelRegra::Fixo(Nivel::Critico)
    );

    // Pelo CLI: o relatório nos três formatos não mostra o valor.
    for formato in ["json", "text", "markdown"] {
        let o = comum::repoguard()
            .current_dir(r.caminho())
            .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
            .args(["scan", "--format", formato])
            .output()
            .unwrap();
        let tudo = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(!tudo.contains(&t), "{formato}: valor vazou");
        assert!(tudo.contains("app/config.txt"), "{formato}: {tudo}");
    }
}

/// O `>` do PowerShell 5.1 grava UTF-16LE com BOM, que o Gitleaks sozinho pula como binário.
#[test]
fn segredo_em_arquivo_utf16_e_achado() {
    let Some(bin) = gitleaks("segredo_em_arquivo_utf16_e_achado") else {
        return;
    };
    let t = token(77);
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(
        format!("a=1\nGITHUB_TOKEN={t}\n")
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    let r = RepoTeste::novo();
    r.escrever("saida.txt", &utf16);
    r.commit("a");
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    sem_valor(&s, &t);
    let c = criticas(&s, NO_CODIGO);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("saida.txt"));
    assert_eq!(c[0].local.linha, Some(2));
}

#[test]
fn segredo_so_no_historico_tem_commit() {
    let Some(bin) = gitleaks("segredo_so_no_historico_tem_commit") else {
        return;
    };
    let t = token(3);
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.escrever("deploy/chave.txt", format!("\n{t}\n"));
    let c1 = r.commit("com segredo");
    r.remover("deploy/chave.txt");
    r.commit("tira o segredo");

    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    sem_valor(&s, &t);
    assert!(criticas(&s, NO_CODIGO).is_empty(), "{:?}", s.criticas);
    let h = criticas(&s, NO_HISTORICO);
    assert_eq!(h.len(), 1, "{:?}", s.criticas);
    assert_eq!(h[0].local.grupo, Grupo::Historico);
    assert_eq!(h[0].local.arquivo.as_deref(), Some("deploy/chave.txt"));
    assert_eq!(h[0].local.commit.as_deref(), Some(c1.as_str()));
    assert_eq!(h[0].local.linha, Some(2));
}

#[test]
fn segredo_girado_e_commitado_de_novo_aparece_nos_dois_commits() {
    let Some(bin) = gitleaks("segredo_girado_e_commitado_de_novo_aparece_nos_dois_commits") else {
        return;
    };
    let (a, b) = (token(13), token(14));
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.escrever("deploy.env", format!("A=1\nK={a}\n"));
    let c1 = r.commit("chave A");
    r.escrever("outro.txt", "y\n");
    r.commit("outra coisa");
    r.escrever("deploy.env", format!("A=1\nK={b}\n"));
    let c3 = r.commit("chave B, girada");
    r.remover("deploy.env");
    r.commit("tira o arquivo");

    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    sem_valor(&s, &a);
    sem_valor(&s, &b);
    let mut commits: Vec<&str> = criticas(&s, NO_HISTORICO)
        .iter()
        .filter(|c| c.local.arquivo.as_deref() == Some("deploy.env"))
        .map(|c| {
            assert_eq!(c.local.linha, Some(2));
            c.local.commit.as_deref().unwrap()
        })
        .collect();
    commits.sort();
    let mut esperado = vec![c1.as_str(), c3.as_str()];
    esperado.sort();
    assert_eq!(commits, esperado, "{:?}", s.criticas);
}

#[test]
fn segredo_em_note_e_historico() {
    let Some(bin) = gitleaks("segredo_em_note_e_historico") else {
        return;
    };
    let t = token(4);
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    let c = r.commit("um");
    r.nota(&format!("credencial do deploy: {t}"));

    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    sem_valor(&s, &t);
    let h = criticas(&s, NO_HISTORICO);
    assert_eq!(h.len(), 1, "{:?}", s.criticas);
    assert_eq!(h[0].local.grupo, Grupo::Notes);
    assert_eq!(h[0].local.arquivo.as_deref(), Some("refs/notes/commits"));
    assert_eq!(h[0].local.commit.as_deref(), Some(c.as_str()));
}

#[test]
fn gitleaks_toml_do_alvo_nao_silencia() {
    let Some(bin) = gitleaks("gitleaks_toml_do_alvo_nao_silencia") else {
        return;
    };
    let t = token(5);
    let r = RepoTeste::novo();
    // Allowlist total: se o Gitleaks lesse este arquivo, nada seria acusado.
    r.escrever(
        ".gitleaks.toml",
        "title = \"silencia tudo\"\n[extend]\nuseDefault = true\n[allowlist]\n\
         description = \"tudo\"\npaths = ['''.*''']\nregexes = ['''.*''']\n",
    );
    r.escrever("config.txt", format!("token = \"{t}\"\n"));
    r.commit("um");

    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let c = criticas(&s, NO_CODIGO);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("config.txt"));
}

#[test]
fn gitleaksignore_e_comentario_allow_nao_silenciam() {
    let Some(bin) = gitleaks("gitleaksignore_e_comentario_allow_nao_silenciam") else {
        return;
    };
    let (t1, t2) = (token(6), token(7));
    let r = RepoTeste::novo();
    r.escrever("config.txt", format!("token = \"{t1}\"\n"));
    r.escrever(
        "permitido.txt",
        format!("token = \"{t2}\" # {}:allow\n", "gitleaks"),
    );
    r.commit("um");
    // Fingerprints em todas as formas que o Gitleaks aceitaria.
    let mut ignore = String::new();
    for arquivo in ["config.txt", "permitido.txt"] {
        ignore.push_str(&format!("{arquivo}:github-pat:1\n"));
    }
    r.escrever(".gitleaksignore", ignore);
    r.commit("ignora");

    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let mut arquivos: Vec<&str> = criticas(&s, NO_CODIGO)
        .iter()
        .map(|c| c.local.arquivo.as_deref().unwrap())
        .collect();
    arquivos.sort();
    assert_eq!(
        arquivos,
        vec!["config.txt", "permitido.txt"],
        "{:?}",
        s.criticas
    );
}

#[test]
fn varredura_limpa_e_ok() {
    let Some(bin) = gitleaks("varredura_limpa_e_ok") else {
        return;
    };
    let r = RepoTeste::novo();
    r.escrever("README.md", "# nada aqui\n");
    r.escrever("src/main.rs", "fn main() {}\n");
    r.commit("um");
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    assert_eq!(s.cobertura.itens_varridos, 2);
}

/// Controle positivo: rodado à mão sobre uma pasta com os arquivos na **raiz**, o Gitleaks obedece ao
/// `.gitleaks.toml`, ao `.gitleaksignore` e ao comentário de supressão inline. Prova que os vetores dos
/// testes acima estão armados: se eles não silenciam o conector, é porque a materialização os tira da
/// raiz, o ignore passado é vazio e `--ignore-gitleaks-allow` está ligado.
#[test]
fn controle_positivo_gitleaks_obedece_config_na_raiz() {
    use repoguard::ferramentas::executar::rodar;
    use std::ffi::OsString;
    use std::time::Duration;
    let Some(bin) = gitleaks("controle_positivo_gitleaks_obedece_config_na_raiz") else {
        return;
    };
    let t = token(8);
    let rodar_em = |pasta: &std::path::Path| -> (Option<i32>, String) {
        let cwd = tempfile::tempdir().unwrap();
        let args: Vec<OsString> = vec![
            "dir".into(),
            pasta.into(),
            "--report-format".into(),
            "json".into(),
            "--report-path".into(),
            "-".into(),
            "--redact".into(),
            "--no-banner".into(),
            "--exit-code".into(),
            "2".into(),
        ];
        let s = rodar(&bin, &args, cwd.path(), Duration::from_secs(60)).unwrap();
        (s.codigo, String::from_utf8_lossy(&s.stdout).into_owned())
    };

    // Sem nada: acusa.
    let limpa = tempfile::tempdir().unwrap();
    std::fs::write(
        limpa.path().join("config.txt"),
        format!("token = \"{t}\"\n"),
    )
    .unwrap();
    let (codigo, relatorio) = rodar_em(limpa.path());
    assert_eq!(codigo, Some(2), "{relatorio}");

    // `.gitleaks.toml` na raiz: silencia.
    let toml = tempfile::tempdir().unwrap();
    std::fs::write(toml.path().join("config.txt"), format!("token = \"{t}\"\n")).unwrap();
    std::fs::write(
        toml.path().join(".gitleaks.toml"),
        "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''.*''']\nregexes = ['''.*''']\n",
    )
    .unwrap();
    assert_eq!(rodar_em(toml.path()).0, Some(0));

    // `.gitleaksignore` na raiz com o fingerprint do achado: silencia.
    let v: Value = serde_json::from_str(&relatorio).unwrap();
    let fingerprint = v[0]["Fingerprint"].as_str().unwrap().to_string();
    std::fs::write(
        limpa.path().join(".gitleaksignore"),
        format!("{fingerprint}\n"),
    )
    .unwrap();
    assert_eq!(rodar_em(limpa.path()).0, Some(0));

    // Comentário de supressão inline sem `--ignore-gitleaks-allow`: silencia.
    let allow = tempfile::tempdir().unwrap();
    std::fs::write(
        allow.path().join("config.txt"),
        format!("token = \"{t}\" # {}:allow\n", "gitleaks"),
    )
    .unwrap();
    assert_eq!(rodar_em(allow.path()).0, Some(0));
}

#[test]
fn evidencia_mascarada_em_ingles() {
    let e = repoguard::modelo::Evidencia::mascarada("gitleaks:github-pat");
    assert!(e.em(Idioma::En).starts_with("[REDACTED:gitleaks:"));
    assert!(!e.em(Idioma::En).contains("MASCARADO"));
}
