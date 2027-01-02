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
use repoguard::materializar::{Origem, Parte};
use repoguard::modelo::{Critica, Grupo, Local, MotivoAjuste, Nivel, Texto};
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
        parte: None,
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

/// As duas primeiras partes de um mesmo conteúdo: a segunda começa 10 linhas depois (ou, numa linha só,
/// 1.000 bytes depois) e tem a linha de cabeçalho.
fn duas_partes(grupo: Grupo, numa_linha: bool) -> Vec<Origem> {
    (0..2u32)
        .map(|i| {
            let mut o = origem(
                &format!("x/00000{}/a", i + 1),
                grupo,
                "a",
                (grupo == Grupo::Historico).then_some("c1"),
            );
            o.parte = Some(Parte {
                conteudo: 1,
                linhas_antes: if numa_linha { 0 } else { i * 10 },
                bytes_antes_na_linha: if numa_linha { u64::from(i) * 1_000 } else { 0 },
                com_cabecalho: i > 0,
                inteiro: false,
            });
            o
        })
        .collect()
}

fn achados_de(
    linhas: &[(u32, u32, u32, &str)],
) -> Vec<repoguard::conectores::segredos::AchadoGitleaks> {
    let json: Vec<Value> = linhas
        .iter()
        .map(|(parte, linha, coluna, regra)| {
            serde_json::json!({ "RuleID": regra, "File": format!("x/00000{parte}/a"),
                "StartLine": linha, "StartColumn": coluna })
        })
        .collect();
    interpretar_relatorio(Some(2), Some(Value::from(json).to_string().as_bytes())).unwrap()
}

/// A cópia inteira de um conteúdo partido (coluna sem conversão) soma só o que passa do que as partes
/// já deram para a mesma regra e linha.
#[test]
fn copia_inteira_so_soma_o_que_as_partes_nao_deram() {
    let mut origens = duas_partes(Grupo::NaoRastreado, true);
    let mut inteira = origem("x/000003/a", Grupo::NaoRastreado, "a", None);
    inteira.parte = Some(Parte {
        conteudo: 1,
        linhas_antes: 0,
        bytes_antes_na_linha: 0,
        com_cabecalho: false,
        inteiro: true,
    });
    origens.push(inteira);
    let achados = achados_de(&[
        (1, 1, 1_501, "r"),
        (2, 2, 502, "r"),
        // O mesmo, mais um que só a cópia inteira viu, e uma regra que só ela viu.
        (3, 1, 7, "r"),
        (3, 1, 90, "r"),
        (3, 1, 90, "s"),
    ]);
    let (crit, nao) = mapear(&achados, &origens, Path::new("."));
    assert!(nao.is_empty());
    assert_eq!(linhas_mapeadas(&crit), [1, 1, 1]);
}

fn linhas_mapeadas(crit: &[Critica]) -> Vec<u32> {
    crit.iter().map(|c| c.local.linha.unwrap()).collect()
}

#[test]
fn sobreposicao_sai_uma_vez_e_na_linha_do_original() {
    // Linha 12 do original: linha 12 da parte 1 e linha 3 da parte 2 (cabeçalho + 10 antes). Dois
    // segredos nela continuam dois; o que só uma das partes viu também sai.
    let achados = achados_de(&[
        (1, 12, 5, "r"),
        (1, 12, 50, "r"),
        (2, 3, 5, "r"),
        (2, 3, 50, "r"),
        (2, 3, 90, "r"),
        (2, 3, 5, "outra"),
        (2, 8, 5, "r"),
    ]);
    let (crit, nv) = mapear(
        &achados,
        &duas_partes(Grupo::Rastreado, false),
        Path::new("nada"),
    );
    assert!(nv.is_empty(), "{nv:?}");
    let mut linhas = linhas_mapeadas(&crit);
    linhas.sort_unstable();
    assert_eq!(linhas, [12, 12, 12, 12, 17]);

    // Dois achados na mesma posição numa parte (segredos decodificados do mesmo trecho) continuam dois.
    let achados = achados_de(&[(1, 12, 5, "r"), (1, 12, 5, "r"), (2, 3, 5, "r")]);
    let (crit, _) = mapear(
        &achados,
        &duas_partes(Grupo::Rastreado, false),
        Path::new("nada"),
    );
    assert_eq!(linhas_mapeadas(&crit), [12, 12]);
}

#[test]
fn linha_longa_partida_nao_junta_segredos_diferentes() {
    // Uma linha só: a parte 1 começa no byte 0 (coluna = posição + 1); a parte 2 começa no byte 1.000,
    // depois do cabeçalho (linha 2, coluna = posição na parte + 2). Byte 1.500 visto nas duas sai uma
    // vez; bytes 10 e 5.000, um em cada parte, são dois.
    let achados = achados_de(&[
        (1, 1, 11, "r"),
        (1, 1, 1_501, "r"),
        (2, 2, 502, "r"),
        (2, 2, 4_002, "r"),
    ]);
    let (crit, _) = mapear(
        &achados,
        &duas_partes(Grupo::Rastreado, true),
        Path::new("nada"),
    );
    assert_eq!(linhas_mapeadas(&crit), [1, 1, 1]);
}

#[test]
fn historico_em_partes_agrupa_com_a_versao_inteira() {
    // A versão 1 é pequena (inteira); a 2 cresceu e foi partida: o segredo está na mesma linha (12), que
    // na parte 2 é a linha 3 do arquivo da pasta. Uma crítica só, na versão mais antiga.
    let t = token(900);
    let linha = format!("K={t}");
    let inteira = format!("{}{linha}\n", "a\n".repeat(11));
    let pasta = pasta_com(&[
        ("x/000000/a", inteira),
        ("x/000001/a", "a\n".repeat(11)),
        ("x/000002/a", format!("###\na\n{linha}\n")),
    ]);
    let mut origens = vec![origem("x/000000/a", Grupo::Historico, "a", Some("c0"))];
    origens.extend(duas_partes(Grupo::Historico, false));
    let json = serde_json::json!([
        { "RuleID": "r", "File": "x/000000/a", "StartLine": 12, "StartColumn": 2 },
        { "RuleID": "r", "File": "x/000002/a", "StartLine": 3, "StartColumn": 2 },
    ])
    .to_string();
    let achados = interpretar_relatorio(Some(2), Some(json.as_bytes())).unwrap();
    let (crit, _) = mapear(&achados, &origens, pasta.path());
    assert_eq!(resumo(&crit), vec![("a", Some(12), "c0")]);
    sem_valor_em(&crit, &t);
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

// ---------------------------------------------------------------------------------------------------
// Na emenda dos blocos do Gitleaks (REPOGUARD_TEST_TOOLS=1). O Gitleaks 8.30.1 lê em blocos de
// 100.000 bytes, estendidos até uma linha em branco ou 25.000 bytes a mais, sem sobreposição: o
// repo-guard entrega o conteúdo grande em partes.
// ---------------------------------------------------------------------------------------------------

/// `n` bytes sem segredo: linhas de 80 bytes (`x x x …`), ou uma linha só quando `quebra` é `false`.
/// Termina sem quebra de linha só se `n` não for múltiplo de 80.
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

/// Conteúdo em que `trecho` começa exatamente no byte `posicao`, seguido de mais enchimento. Devolve
/// também a linha (1-based) em que ele começa.
fn na_posicao(posicao: usize, trecho: &str, quebra: bool) -> (String, u32) {
    let mut s = enchimento(posicao - 1, quebra);
    s.push(' ');
    let linha = s.matches('\n').count() as u32 + 1;
    s.push_str(trecho);
    s.push(' ');
    s.push_str(&enchimento(3_000, quebra));
    (s, linha)
}

/// Linhas das críticas de `arquivo`, em ordem.
fn linhas_de(s: &SaidaValidador, regra: &str, arquivo: &str) -> Vec<u32> {
    let mut l: Vec<u32> = criticas(s, regra)
        .iter()
        .filter(|c| c.local.arquivo.as_deref() == Some(arquivo))
        .map(|c| c.local.linha.unwrap())
        .collect();
    l.sort_unstable();
    l
}

/// Um arquivo por posição do token, byte a byte, em volta de cada emenda: a do Gitleaks (100.000, e
/// 125.000 sem linha em branco) e as das partes do repo-guard.
fn token_em_cada_byte(teste: &str, quebra: bool) {
    let Some(bin) = gitleaks(teste) else {
        return;
    };
    let r = RepoTeste::novo();
    let mut esperado = Vec::new();
    for emenda in [83_314, 99_698, 100_000, 125_000] {
        for posicao in emenda - 42..=emenda + 2 {
            let nome = format!("t{posicao}.txt");
            let (s, linha) = na_posicao(posicao, &token(posicao as u64), quebra);
            r.escrever(&nome, s);
            esperado.push((nome, linha));
        }
    }
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let errados: Vec<_> = esperado
        .iter()
        .map(|(n, l)| (n, *l, linhas_de(&s, NO_CODIGO, n)))
        .filter(|(_, l, achadas)| *achadas != [*l])
        .collect();
    assert!(
        errados.is_empty(),
        "{} de {} (arquivo, linha, achadas): {:?}",
        errados.len(),
        esperado.len(),
        &errados[..errados.len().min(8)]
    );
}

#[test]
fn token_em_cada_byte_da_emenda_com_linhas() {
    token_em_cada_byte("token_em_cada_byte_da_emenda_com_linhas", true);
}

#[test]
fn token_em_cada_byte_da_emenda_numa_linha_so() {
    token_em_cada_byte("token_em_cada_byte_da_emenda_numa_linha_so", false);
}

/// Log sem linha em branco, um token por linha, com LF e com CRLF: todos achados, na linha certa. Uma
/// linha só de 1 MB: todos achados, na linha 1.
#[test]
fn um_megabyte_de_tokens_e_achado_inteiro() {
    let Some(bin) = gitleaks("um_megabyte_de_tokens_e_achado_inteiro") else {
        return;
    };
    let linhas = |fim: &str| -> String {
        (1..=11_000u64)
            .map(|i| {
                format!(
                    "2026-12-22T18:09:28.4920911Z linha {i:06} token={} fim{fim}",
                    token(i)
                )
            })
            .collect()
    };
    let uma: String = (1..=5_000u64)
        .map(|i| format!("{} {} ", token(20_000 + i), "y ".repeat(80)))
        .collect();
    assert!(linhas("\n").len() > 1_000_000 && uma.len() > 1_000_000);
    let r = RepoTeste::novo();
    r.escrever("lf.log", linhas("\n"));
    r.escrever("crlf.log", linhas("\r\n"));
    r.escrever("uma.txt", &uma);
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let todas: Vec<u32> = (1..=11_000).collect();
    for nome in ["lf.log", "crlf.log"] {
        let achadas = linhas_de(&s, NO_CODIGO, nome);
        assert_eq!(achadas.len(), 11_000, "{nome}");
        assert_eq!(achadas, todas, "{nome}");
    }
    assert_eq!(linhas_de(&s, NO_CODIGO, "uma.txt"), vec![1; 5_000]);
    assert_eq!(s.cobertura.itens_varridos, 3);
}

/// Chave privada de várias linhas atravessando a emenda, e dois tokens na mesma linha dentro da
/// sobreposição (continuam dois).
#[test]
fn chave_de_varias_linhas_e_dois_tokens_na_sobreposicao() {
    let Some(bin) = gitleaks("chave_de_varias_linhas_e_dois_tokens_na_sobreposicao") else {
        return;
    };
    let corpo: String = (0..30u64)
        .map(|i| format!("{}{}\n", &token(i)[4..], &token(i + 100)[4..]))
        .collect();
    let chave = format!(
        "\n-----BEGIN {0} KEY-----\n{corpo}-----END {0} KEY-----",
        "PRIVATE"
    );
    let r = RepoTeste::novo();
    let mut esperado = Vec::new();
    for emenda in [99_698, 100_000, 125_000] {
        for antes in [10, 1_000, 2_000] {
            let nome = format!("chave-{}.pem.txt", emenda - antes);
            let (s, linha) = na_posicao(emenda - antes, &chave, true);
            r.escrever(&nome, s);
            esperado.push((nome, vec![linha + 1]));
        }
    }
    let (s, linha) = na_posicao(90_000, &format!("a={} b={}", token(500), token(501)), true);
    r.escrever("dois.txt", s + &enchimento(40_000, true));
    esperado.push(("dois.txt".to_string(), vec![linha, linha]));
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    for (nome, linhas) in &esperado {
        assert_eq!(&linhas_de(&s, NO_CODIGO, nome), linhas, "{nome}");
    }
}

/// Os tamanhos exatos (um bloco, um byte a mais, o limite por arquivo), o UTF-16, o histórico e as
/// notes: o token na emenda ou no fim é achado, na linha do arquivo original.
#[test]
fn grande_nos_limites_em_utf16_no_historico_e_em_note() {
    let Some(bin) = gitleaks("grande_nos_limites_em_utf16_no_historico_e_em_note") else {
        return;
    };
    let r = RepoTeste::novo();
    let mut esperado = Vec::new();
    for tamanho in [99_999, 100_000, 100_001, 5_000_000] {
        let mut s = enchimento(tamanho - 42, true);
        s.push(' ');
        let linha = s.matches('\n').count() as u32 + 1;
        s.push_str(&token(tamanho as u64));
        s.push('\n');
        assert_eq!(s.len(), tamanho);
        let nome = format!("limite-{tamanho}.txt");
        r.escrever(&nome, s);
        esperado.push((nome, linha));
    }
    let (texto, linha) = na_posicao(125_000 - 20, &token(1), true);
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(texto.encode_utf16().flat_map(u16::to_le_bytes));
    r.escrever("utf16.txt", utf16);
    esperado.push(("utf16.txt".to_string(), linha));
    let (antigo, linha_antiga) = na_posicao(125_000 - 20, &token(2), true);
    r.escrever("antigo.log", &antigo);
    r.commit("com o antigo");
    r.remover("antigo.log");
    r.commit("sem o antigo");
    let (nota, linha_da_nota) = na_posicao(125_000 - 20, &token(3), true);
    // Pela entrada padrão: a nota não cabe na linha de comando.
    r.git_entrada(&["notes", "add", "-f", "-F", "-"], nota.as_bytes());

    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    for (nome, linha) in &esperado {
        assert_eq!(linhas_de(&s, NO_CODIGO, nome), [*linha], "{nome}");
    }
    assert_eq!(linhas_de(&s, NO_HISTORICO, "antigo.log"), [linha_antiga]);
    assert_eq!(
        linhas_de(&s, NO_HISTORICO, "refs/notes/commits"),
        [linha_da_nota]
    );
}

// ---------------------------------------------------------------------------------------------------
// Arquivos que o Gitleaks 8.30.1 ignora pelo nome ou pelos primeiros bytes (REPOGUARD_TEST_TOOLS=1)
// ---------------------------------------------------------------------------------------------------

/// Um nome por padrão de caminho de `[allowlist] paths` (config/gitleaks.toml da v8.30.1) que um
/// nome de arquivo pode casar, e um por extensão que `archives.Identify` toma por compactado. Ao subir
/// a versão do Gitleaks: releia as duas listas, atualize `src/nomes_gitleaks.rs` e esta.
const IGNORADOS_PELO_NOME: &[&str] = &[
    "x.gitleaks.toml",
    "a.bmp",
    "b.gif",
    "c.jpg",
    "d.jpeg",
    "e.png",
    "LOGO.SVG",
    "f.tif",
    "g.tiff",
    "h.eot",
    "i.otf",
    "j.ttf",
    "k.woff",
    "l.woff2",
    "m.doc",
    "n.docx",
    "o.xls",
    "p.xlsx",
    "notas.pdf",
    "config.bin",
    "q.socket",
    "r.vsidx",
    "s.v2",
    "t.suo",
    "u.wsuo",
    "v.xdll",
    "w.pdb",
    "x.exe",
    "y.gltf",
    "go.mod",
    "go.work",
    "gradlew",
    "gradlew.bat",
    "gradle.lockfile",
    "mvnw",
    "mvnw.cmd",
    "node_modules",
    "deno.lock",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bower_components",
    "angular-config.js",
    "bootstrap.min.js",
    "jquery-ui.js",
    "jquery.min.js.map",
    "plotly.js",
    "swagger-ui.js",
    "javascript.json",
    "Pipfile.lock",
    "poetry.lock",
    "pacote-1.0.dist-info",
    "z.gem",
    "Database.refactorlog",
    "a.br",
    ".browserslistrc",
    "a.bz2",
    "dados.gz",
    "a.lz4",
    "a.lz",
    "a.mz",
    "a.sz",
    "a.s2",
    "a.xz",
    "a.zz",
    "a.zst",
    "a.rar",
    "a.7z",
    "a.tar.txt",
    "a.zip",
];

#[test]
fn texto_com_nome_que_o_gitleaks_ignora_e_varrido() {
    let Some(bin) = gitleaks("texto_com_nome_que_o_gitleaks_ignora_e_varrido") else {
        return;
    };
    let r = RepoTeste::novo();
    for (i, nome) in IGNORADOS_PELO_NOME.iter().enumerate() {
        r.escrever(nome, format!("token={}\n", token(3_000 + i as u64)));
    }
    // UTF-16: a cópia em UTF-8 também muda de nome.
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(
        format!("a=1\nb={}\n", token(2_999))
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    r.escrever("utf16.svg", utf16);
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let perdidos: Vec<&&str> = IGNORADOS_PELO_NOME
        .iter()
        .filter(|n| linhas_de(&s, NO_CODIGO, n) != [1])
        .collect();
    assert!(perdidos.is_empty(), "perdidos: {perdidos:?}");
    assert_eq!(linhas_de(&s, NO_CODIGO, "utf16.svg"), [2]);
}

/// Regras do Gitleaks que dependem do caminho continuam valendo, mesmo quando o nome também é um dos
/// ignorados (`.tar.` e `.br` no meio do nome).
#[test]
fn regras_que_olham_o_caminho_nao_se_perdem() {
    let Some(bin) = gitleaks("regras_que_olham_o_caminho_nao_se_perdem") else {
        return;
    };
    let aleatorio = &token(4_000)[4..];
    let senha = format!("password = \"{}\"\n", aleatorio[..16].to_lowercase());
    let k8s = format!("kind: Secret\ndata:\n  password: {}\n", &aleatorio[..24]);
    let nuget = format!("<add key=\"Password\" value=\"{}\" />\n", &aleatorio[..20]);
    let php = format!("\"secret_key\" => \"sk_{}\"\n", &aleatorio[..29]);
    let casos = [
        ("main.tf", &senha, "hashicorp-tf-password"),
        ("a.br.tf", &senha, "hashicorp-tf-password"),
        ("main.tar.hcl", &senha, "hashicorp-tf-password"),
        ("deploy.yml", &k8s, "kubernetes-secret-yaml"),
        ("deploy.tar.yaml", &k8s, "kubernetes-secret-yaml"),
        ("nuget.config", &nuget, "nuget-config-password"),
        ("a.br.nuget.config", &nuget, "nuget-config-password"),
        ("index.php", &php, "freemius-secret-key"),
        ("a.zip.php", &php, "freemius-secret-key"),
        ("cert.p12", &senha, "pkcs12-file"),
        ("cert.tar.pfx", &senha, "pkcs12-file"),
    ];
    let r = RepoTeste::novo();
    for (nome, conteudo, _) in casos {
        r.escrever(nome, conteudo);
    }
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let perdidos: Vec<&str> = casos
        .iter()
        .filter(|(nome, _, regra)| {
            !criticas(&s, NO_CODIGO).iter().any(|c| {
                c.local.arquivo.as_deref() == Some(nome)
                    && c.evidencia.em(Idioma::En) == format!("[REDACTED:gitleaks:{regra}]")
            })
        })
        .map(|c| c.0)
        .collect();
    assert!(perdidos.is_empty(), "perdidos: {perdidos:?}");
}

/// O Gitleaks pula, pelos primeiros bytes, o que toma por `application/*`: o texto é varrido assim
/// mesmo, na linha certa, pequeno, grande ou em note.
#[test]
fn texto_que_parece_binario_pelos_primeiros_bytes_e_varrido() {
    let Some(bin) = gitleaks("texto_que_parece_binario_pelos_primeiros_bytes_e_varrido") else {
        return;
    };
    let inicios = [
        "%PDF-1.4",
        "PK\u{3}\u{4}",
        "{\\rtf1",
        "MZ",
        "%!PS",
        "BZh9",
        "SQLi",
        "CWS",
        "Cr24",
        "MSCF",
        "!<arch>",
        "LZIP",
    ];
    let r = RepoTeste::novo();
    for (i, inicio) in inicios.iter().enumerate() {
        let t = token(5_000 + i as u64);
        r.escrever(&format!("{i}.txt"), format!("{inicio}\nx={t}\n"));
    }
    r.escrever(
        "grande.txt",
        format!("MZ\n{}x={}\n", "a b\n".repeat(40_000), token(5_100)),
    );
    r.commit("um");
    r.nota(&format!("%PDF\nx={}", token(5_200)));
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let perdidos: Vec<&&str> = inicios
        .iter()
        .enumerate()
        .filter(|(i, _)| linhas_de(&s, NO_CODIGO, &format!("{i}.txt")) != [2])
        .map(|(_, p)| p)
        .collect();
    assert!(perdidos.is_empty(), "perdidos: {perdidos:?}");
    assert_eq!(linhas_de(&s, NO_CODIGO, "grande.txt"), [40_002]);
    assert_eq!(linhas_de(&s, NO_HISTORICO, "refs/notes/commits"), [2]);
}

/// O que não é varrido é dito: binário e os tipos que só dão achado falso saem na cobertura, por
/// grupo, sem mudar o veredito.
#[test]
fn binario_e_tipo_com_achado_falso_saem_na_cobertura() {
    let Some(bin) = gitleaks("binario_e_tipo_com_achado_falso_saem_na_cobertura") else {
        return;
    };
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.escrever("a.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR");
    r.escrever("img/b.PNG", b"\0\0");
    let t = token(6_000);
    r.escrever("go.sum", format!("{t}\n"));
    r.escrever("sub/go.work.sum", format!("{t}\n"));
    r.escrever("gradle/verification-metadata.xml", format!("{t}\n"));
    r.commit("um");
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    assert_eq!(s.cobertura.itens_varridos, 3);
    let fora: Vec<(String, &str)> = s
        .cobertura
        .fora
        .iter()
        .map(|f| (f.o_que.em(Idioma::En), f.motivo.chave()))
        .collect();
    let esperado = [
        ("*.png (2 files)", "secrets.binary_content"),
        ("go.sum (1 file)", "secrets.noisy_kind"),
        ("go.work.sum (1 file)", "secrets.noisy_kind"),
        ("verification-metadata.xml (1 file)", "secrets.noisy_kind"),
    ];
    assert_eq!(fora, esperado.map(|(o, m)| (o.to_string(), m)).to_vec());

    let o = comum::repoguard()
        .current_dir(r.caminho())
        .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
        .args(["scan", "--private", "--format", "json"])
        .output()
        .unwrap();
    let j: Value = serde_json::from_slice(&o.stdout).unwrap();
    let conector = j["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "secrets")
        .unwrap();
    assert_eq!(conector["status"], "ok", "{conector}");
}

// ---------------------------------------------------------------------------------------------------
// Cortes em conteúdo difícil: nunca menos achados que sem partir, e o que não se varre é dito.
// ---------------------------------------------------------------------------------------------------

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

/// Base64 (e base64 de base64) numa linha longa: o corte no meio do bloco não desalinha a
/// decodificação.
#[test]
fn base64_numa_linha_longa_cortada_e_decodificado() {
    let Some(bin) = gitleaks("base64_numa_linha_longa_cortada_e_decodificado") else {
        return;
    };
    let r = RepoTeste::novo();
    let mut nomes = Vec::new();
    for (i, camadas) in [1, 1, 1, 1, 2, 2, 2, 2].into_iter().enumerate() {
        let antes = i % 4;
        let mut claro = enchimento(78_000 - 1, false);
        claro.push(' ');
        claro.push_str(&token(7_000 + i as u64));
        claro.push(' ');
        claro.push_str(&enchimento(2_000, false));
        let mut bloco = base64(claro.as_bytes());
        if camadas == 2 {
            bloco = base64(bloco.as_bytes());
        }
        let nome = format!("b{camadas}-{antes}.json");
        r.escrever(
            &nome,
            format!("{}{{\"d\":\"{bloco}\"}}", "\n".repeat(antes)),
        );
        nomes.push((nome, antes as u32 + 1));
    }
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let errados: Vec<_> = nomes
        .iter()
        .map(|(n, l)| (n, *l, linhas_de(&s, NO_CODIGO, n)))
        .filter(|(_, l, a)| *a != [*l])
        .collect();
    assert!(errados.is_empty(), "{errados:?}");
}

/// Uma assinatura que só aparece no lugar certo depois do cabeçalho (`CD001` no byte 32.769 da parte
/// escrita) não faz o Gitleaks pular a parte.
#[test]
fn parte_que_vira_aplicacao_depois_do_cabecalho_e_varrida() {
    let Some(bin) = gitleaks("parte_que_vira_aplicacao_depois_do_cabecalho_e_varrida") else {
        return;
    };
    let r = RepoTeste::novo();
    let mut pdf = format!("%PDF\n{}", enchimento(60_000, true)).into_bytes();
    pdf[32_468..32_473].copy_from_slice(b"CD001");
    pdf.extend(format!(" {} ", token(7_100)).bytes());
    r.escrever("pequeno.txt", pdf);
    // A segunda parte começa numa quebra de linha perto de 83.000.
    let grande = enchimento(150_000, true);
    r.escrever("grande.txt", &grande);
    let m = repoguard::materializar::materializar(&escopo_de(&r), 1 << 30).unwrap();
    let segunda = m
        .origens
        .iter()
        .filter(|o| o.local.arquivo.as_deref() == Some("grande.txt"))
        .filter_map(|o| o.parte)
        .nth(1)
        .unwrap();
    let inicio = segunda.linhas_antes as usize * 80;
    let mut grande = grande.into_bytes();
    grande[inicio + 32_468..inicio + 32_473].copy_from_slice(b"CD001");
    grande.splice(130_000..130_000, format!(" {} ", token(7_101)).bytes());
    r.escrever("grande.txt", grande);
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    assert_eq!(linhas_de(&s, NO_CODIGO, "pequeno.txt").len(), 1);
    assert_eq!(linhas_de(&s, NO_CODIGO, "grande.txt").len(), 1);
}

/// Com a pasta temporária dentro de `node_modules/` ou `vendor/github.com/`, que o Gitleaks ignora
/// pelo caminho, a varredura acha o mesmo.
#[test]
fn pasta_temporaria_em_caminho_ignorado_pelo_gitleaks() {
    if gitleaks("pasta_temporaria_em_caminho_ignorado_pelo_gitleaks").is_none() {
        return;
    }
    let r = RepoTeste::novo();
    r.escrever("a.txt", format!("x={}\n", token(7_200)));
    r.commit("um");
    let fora = tempfile::tempdir().unwrap();
    for pasta in ["node_modules", "vendor/github.com/x"] {
        let tmp = fora.path().join(pasta).join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        let o = comum::repoguard()
            .current_dir(r.caminho())
            .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
            .env("TMPDIR", &tmp)
            .env("TMP", &tmp)
            .env("TEMP", &tmp)
            .args(["scan", "--private", "--format", "json"])
            .output()
            .unwrap();
        let j: Value = serde_json::from_slice(&o.stdout).unwrap();
        let achados = j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule"] == NO_CODIGO && f["file"] == "a.txt")
            .count();
        assert_eq!(achados, 1, "{pasta}: {}", j["findings"]);
    }
}

/// Chave privada maior que a sobreposição, em linhas e numa linha só (`\n` escapado, como numa conta
/// de serviço), em várias posições em volta dos cortes.
#[test]
fn chave_privada_maior_que_a_sobreposicao_e_achada() {
    let Some(bin) = gitleaks("chave_privada_maior_que_a_sobreposicao_e_achada") else {
        return;
    };
    let chave = |linhas: u64, quebra: &str| {
        let corpo: String = (0..linhas)
            .map(|i| format!("{}{}{quebra}", &token(i)[4..], &token(i + 900)[4..]))
            .collect();
        format!(
            "-----BEGIN {0} KEY-----{quebra}{corpo}-----END {0} KEY-----",
            "PRIVATE"
        )
    };
    let r = RepoTeste::novo();
    let mut nomes = Vec::new();
    // ~18 KB e ~55 KB.
    for tamanho in [250u64, 750] {
        for posicao in [5_000, 20_000, 40_000, 60_000, 82_000, 90_000] {
            for (sufixo, quebra) in [("linhas", "\n"), ("uma", "\\n")] {
                let nome = format!("{tamanho}-{posicao}-{sufixo}.txt");
                let (mut s, linha) = na_posicao(posicao, &chave(tamanho, quebra), quebra == "\n");
                s.push_str(&enchimento(90_000, quebra == "\n"));
                r.escrever(&nome, s);
                nomes.push((nome, linha));
            }
        }
    }
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let errados: Vec<_> = nomes
        .iter()
        .map(|(n, l)| (n, *l, linhas_de(&s, NO_CODIGO, n)))
        .filter(|(_, l, a)| *a != [*l])
        .collect();
    assert!(errados.is_empty(), "{errados:?}");
}

/// Regra que olha só o caminho (`.p12`): o achado não tem linha e sai uma vez, como sem partir.
#[test]
fn achado_sem_linha_de_um_conteudo_partido_sai_uma_vez() {
    let Some(bin) = gitleaks("achado_sem_linha_de_um_conteudo_partido_sai_uma_vez") else {
        return;
    };
    let r = RepoTeste::novo();
    r.escrever("cert.p12", enchimento(270_000, true));
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let c = criticas(&s, NO_CODIGO);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, None);
}

/// `İ` vira `i` na minúscula do Go: `a.zİp` é compactado para o Gitleaks.
#[test]
fn nome_com_i_maiusculo_turco_e_varrido() {
    let Some(bin) = gitleaks("nome_com_i_maiusculo_turco_e_varrido") else {
        return;
    };
    let r = RepoTeste::novo();
    r.escrever("a.z\u{130}p", format!("x={}\n", token(7_300)));
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    assert_eq!(linhas_de(&s, NO_CODIGO, "a.z\u{130}p"), [1]);
}

/// Cada assinatura `application/*`, também as de bytes fora do ASCII e as que ficam no meio: o texto
/// é varrido.
#[test]
fn cada_assinatura_de_aplicacao_e_varrida() {
    let Some(bin) = gitleaks("cada_assinatura_de_aplicacao_e_varrida") else {
        return;
    };
    let r = RepoTeste::novo();
    for (i, (_, inicio)) in comum::assinaturas().into_iter().enumerate() {
        let mut c = inicio;
        c.extend(format!("\nx={}\n", token(7_400 + i as u64)).bytes());
        r.escrever(&format!("{i:02}.txt"), c);
    }
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let perdidos: Vec<&str> = comum::assinaturas()
        .iter()
        .enumerate()
        .filter(|(i, _)| linhas_de(&s, NO_CODIGO, &format!("{i:02}.txt")).len() != 1)
        .map(|(_, a)| a.0)
        .collect();
    assert!(perdidos.is_empty(), "perdidos: {perdidos:?}");
}

/// Só há `go.sum`: nada foi lido, então `secrets` fica não verificado (saída 2).
#[test]
fn so_go_sum_e_nao_verificado() {
    if gitleaks("so_go_sum_e_nao_verificado").is_none() {
        return;
    }
    let r = RepoTeste::novo();
    r.escrever("go.sum", "x\n");
    r.commit("um");
    let o = comum::repoguard()
        .current_dir(r.caminho())
        .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
        .args(["scan", "--private", "--format", "json"])
        .output()
        .unwrap();
    let j: Value = serde_json::from_slice(&o.stdout).unwrap();
    let conector = j["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "secrets")
        .unwrap();
    assert_eq!(conector["status"], "not_verified", "{conector}");
    assert_eq!(o.status.code(), Some(2));
}

/// A sobreposição repete achados no relatório: ele pode passar do limite da saída de um processo sem
/// que o mesmo conteúdo, inteiro, passasse.
#[cfg(unix)]
#[test]
fn relatorio_maior_que_o_limite_de_saida_de_processo_e_lido() {
    use std::os::unix::fs::PermissionsExt;
    // Um Gitleaks de mentira que grava 70 MiB de relatório com um achado.
    let d = tempfile::tempdir().unwrap();
    let falso = d.path().join("gitleaks-falso");
    std::fs::write(
        &falso,
        "#!/bin/sh\nwhile [ \"$1\" != --report-path ]; do shift; done\n\
         { printf '['; head -c 73400320 /dev/zero | tr '\\0' ' ';\n\
           printf '{\"RuleID\":\"r\",\"File\":\"arvore/000001/a.txt\",\"StartLine\":1}]'; } > \"$2\"\n\
         exit 2\n",
    )
    .unwrap();
    std::fs::set_permissions(&falso, std::fs::Permissions::from_mode(0o755)).unwrap();
    let r = RepoTeste::novo();
    r.escrever("a.txt", "x\n");
    let s = varrer(&escopo_de(&r), Some(&falso)).unwrap();
    assert_eq!(criticas(&s, NO_CODIGO).len(), 1, "{:?}", s.nao_verificados);
}

/// Um arquivo de uma linha só com um bloco codificado maior que 24 KB que tem outro bloco dentro, fora
/// de fase, ou `%2B`/`%2F` no meio: os cortes da linha não perdem o que o Gitleaks acha no inteiro.
#[test]
fn formas_codificadas_dentro_de_outra_numa_linha_longa_sao_achadas() {
    let Some(bin) = gitleaks("formas_codificadas_dentro_de_outra_numa_linha_longa_sao_achadas")
    else {
        return;
    };
    let r = RepoTeste::novo();
    let mut nomes = Vec::new();
    for i in 0..8u64 {
        let recuo = "a".repeat(i as usize % 4);
        let claro = format!("{}{} {} fim", recuo, "u ".repeat(20_000), token(8_000 + i));
        let dentro = base64(
            format!(
                "{{\"k\":\"{recuo}\",\"b\":\"{}\"}}",
                base64(claro.as_bytes())
            )
            .as_bytes(),
        );
        let nome = format!("aninhado{i}.json");
        let fora = "v ".repeat(10_000 + i as usize * 1_000);
        r.escrever(
            &nome,
            format!("{{\"v\":\"{fora}\",\"a\":\"{dentro}\",\"w\":\"{fora}\"}}"),
        );
        nomes.push(nome);
        // `>>>` e `???` em base64 são cheios de `+` e `/`.
        let claro = format!(
            "{}{} {} fim",
            recuo,
            "~>?".repeat(9_000 + i as usize * 100),
            token(8_100 + i)
        );
        let por_cento = base64(claro.as_bytes())
            .replace('+', "%2B")
            .replace('/', "%2F");
        let nome = format!("porcento{i}.txt");
        let fora = "v ".repeat(10_000 + i as usize * 1_000);
        r.escrever(&nome, format!("{recuo}{fora} d={por_cento} {fora}"));
        nomes.push(nome);
    }
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let errados: Vec<_> = nomes
        .iter()
        .map(|n| (n, linhas_de(&s, NO_CODIGO, n)))
        .filter(|(_, a)| a.is_empty())
        .collect();
    assert!(errados.is_empty(), "{errados:?}");
}

/// Uma linha longa com a cópia inteira: o que ela e as partes veem sai uma vez, também além do primeiro
/// bloco do Gitleaks (onde a coluna dele recomeça) e no histórico.
#[test]
fn linha_longa_com_copia_inteira_nao_repete_achado() {
    let Some(bin) = gitleaks("linha_longa_com_copia_inteira_nao_repete_achado") else {
        return;
    };
    let linha = |fim: &str| {
        let e = enchimento(60_000, false);
        format!(
            "{e} {} {} {e} {e} {} {e} {} {e}{fim}",
            token(1),
            token(2),
            token(3),
            token(4)
        )
    };
    let r = RepoTeste::novo();
    r.escrever("a.txt", linha(""));
    r.commit("um");
    r.escrever("outro.txt", "y\n");
    r.commit("dois");
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    assert_eq!(
        linhas_de(&s, NO_CODIGO, "a.txt"),
        [1, 1, 1, 1],
        "{:?}",
        s.criticas
    );
    // Uma versão antiga idêntica não aparece de novo; uma que muda longe dos segredos é outra linha,
    // como sem partir.
    r.escrever("a.txt", linha(" mudou"));
    r.commit("tres");
    r.escrever("a.txt", "limpo\n");
    r.commit("quatro");
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    let commits: std::collections::BTreeSet<_> = criticas(&s, NO_HISTORICO)
        .iter()
        .map(|c| c.local.commit.clone())
        .collect();
    assert_eq!(commits.len(), 2, "{:?}", s.criticas);
    assert_eq!(criticas(&s, NO_HISTORICO).len(), 2, "{:?}", s.criticas);
}

/// Mais achados do que um relatório de 64 MiB comporta: o mesmo erro de relatório grande demais, e até
/// esse número o resultado sai.
#[cfg(unix)]
#[test]
fn achados_demais_sao_relatorio_grande_demais() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let r = RepoTeste::novo();
    r.escrever("a.txt", "x\n");
    for (n, cabe) in [(170_000, true), (170_001, false)] {
        let falso = d.path().join(format!("gitleaks-falso-{n}"));
        std::fs::write(
            &falso,
            format!(
                "#!/bin/sh\nwhile [ \"$1\" != --report-path ]; do shift; done\n\
                 awk 'BEGIN {{ printf \"[\"; for (i = 1; i <= {n}; i++) printf \
                 \"%s{{\\\"RuleID\\\":\\\"r\\\",\\\"File\\\":\\\"arvore/000001/a.txt\\\",\\\"StartLine\\\":%d}}\", \
                 (i > 1 ? \",\" : \"\"), i; printf \"]\" }}' > \"$2\"\nexit 2\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&falso, std::fs::Permissions::from_mode(0o755)).unwrap();
        match varrer(&escopo_de(&r), Some(&falso)) {
            Ok(s) => {
                assert!(cabe);
                assert_eq!(criticas(&s, NO_CODIGO).len(), n);
            }
            Err(e) => {
                assert!(!cabe);
                assert_eq!(e.chave(), "secrets.report_too_large");
                assert!(t(Idioma::En, &e).contains("64 MiB"));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// A memória do Gitleaks: o relatório sem valores e os lotes
// ---------------------------------------------------------------------------------------------------

/// Um Gitleaks de mentira em `pasta`: `corpo` recebe o relatório em `$rel`, e a pasta atual é a varrida.
#[cfg(unix)]
fn gitleaks_falso(pasta: &Path, corpo: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = pasta.join("gitleaks-falso");
    std::fs::write(
        &p,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{d}/pedidos'\n\
             while [ \"$1\" != --report-path ]; do shift; done\nrel=\"$2\"\n{corpo}\n",
            d = pasta.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// Repositório com mais do que um lote: `a.txt` pequeno, que vem primeiro, e três textos de 4 MB.
#[cfg(unix)]
fn repo_de_varios_lotes() -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "x\n");
    for nome in ["b.txt", "c.txt", "d.txt"] {
        r.escrever(nome, "uma linha comum\n".repeat(250_000));
    }
    r.commit("um");
    r
}

#[cfg(unix)]
fn chamadas(d: &Path) -> usize {
    std::fs::read_to_string(d.join("pedidos"))
        .unwrap()
        .lines()
        .count()
}

/// Cada lote é uma chamada, sem `--redact`; a raiz dele só tem as nossas pastas; todo arquivo vai em um
/// lote e um só; e o achado de qualquer lote volta à sua origem, também o da nota.
#[cfg(unix)]
#[test]
fn a_pasta_vai_em_lotes_com_a_raiz_so_com_as_nossas_pastas() {
    let d = tempfile::tempdir().unwrap();
    let r = repo_de_varios_lotes();
    r.escrever(".gitleaks.toml", "x\n");
    r.escrever(".gitleaksignore", "x\n");
    r.escrever("d.txt", "outra linha\n");
    r.commit("dois");
    r.nota("uma nota");
    let falso = gitleaks_falso(
        d.path(),
        &format!(
            r#"ls -A >> '{d}/raizes'
ls -A .. > '{d}/lotes.$$'
find . -type f | sed 's|^\./||' >> '{d}/vistos'
find . -type f | sed 's|^\./||' | awk 'BEGIN {{ printf "[" }} {{ printf "%s{{\"RuleID\":\"r\",\"File\":\"%s\",\"StartLine\":1}}", (NR > 1 ? "," : ""), $0 }} END {{ printf "]" }}' > "$rel"
du -sbL --apparent-size . | cut -f1 >> '{d}/tamanhos'
exit 2"#,
            d = d.path().display()
        ),
    );
    let s = varrer(&escopo_de(&r), Some(&falso)).unwrap();
    assert!(chamadas(d.path()) > 1);
    let pedidos = std::fs::read_to_string(d.path().join("pedidos")).unwrap();
    assert!(!pedidos.contains("--redact"), "{pedidos}");
    let raizes = std::fs::read_to_string(d.path().join("raizes")).unwrap();
    for n in raizes.lines() {
        assert!(["arvore", "historico", "notes"].contains(&n), "{n}");
    }
    // Cada lote foi gravado no lugar dele antes da primeira chamada: nada muda de pasta depois.
    let todos: Vec<String> = (1..=chamadas(d.path()))
        .map(|i| format!("{i:04}"))
        .collect();
    for e in std::fs::read_dir(d.path()).unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with("lotes.") {
            let lidos = std::fs::read_to_string(e.path()).unwrap();
            assert_eq!(lidos.lines().collect::<Vec<_>>(), todos);
        }
    }
    let vistos = std::fs::read_to_string(d.path().join("vistos")).unwrap();
    let unicos: std::collections::BTreeSet<_> = vistos.lines().collect();
    assert_eq!(unicos.len(), vistos.lines().count());
    for tamanho in std::fs::read_to_string(d.path().join("tamanhos"))
        .unwrap()
        .lines()
    {
        // Folga para o tamanho das próprias pastas.
        assert!(tamanho.parse::<u64>().unwrap() < 12_000_000, "{tamanho}");
    }
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
    for arquivo in [
        "a.txt",
        "b.txt",
        "c.txt",
        "d.txt",
        ".gitleaks.toml",
        ".gitleaksignore",
    ] {
        assert!(
            !linhas_de(&s, NO_CODIGO, arquivo).is_empty(),
            "{arquivo}: {:?}",
            s.criticas.len()
        );
    }
    assert!(!linhas_de(&s, NO_HISTORICO, "d.txt").is_empty());
    assert!(!linhas_de(&s, NO_HISTORICO, "refs/notes/commits").is_empty());
}

/// Um lote que falha derruba o resultado inteiro: nunca um `ok` pela metade.
#[cfg(unix)]
#[test]
fn um_lote_que_falha_derruba_a_busca_inteira() {
    let d = tempfile::tempdir().unwrap();
    let r = repo_de_varios_lotes();
    let falso = gitleaks_falso(
        d.path(),
        &format!(
            r#"if [ "$(wc -l < '{d}/pedidos')" -gt 1 ]; then exit 1; fi
echo '[]' > "$rel"; exit 0"#,
            d = d.path().display()
        ),
    );
    let e = varrer(&escopo_de(&r), Some(&falso)).unwrap_err();
    assert_eq!(e.chave(), "secrets.exit_code_failure");
}

/// O relatório com `n` achados, todos no arquivo `arquivo`, cada um numa linha.
#[cfg(unix)]
fn relatorio_de(n: usize, arquivo: &str) -> String {
    format!(
        "awk 'BEGIN {{ printf \"[\"; for (i = 1; i <= {n}; i++) printf \
         \"%s{{\\\"RuleID\\\":\\\"r\\\",\\\"File\\\":\\\"{arquivo}\\\",\\\"StartLine\\\":%d}}\", \
         (i > 1 ? \",\" : \"\"), i; printf \"]\" }}' > \"$rel\"\nexit 2"
    )
}

/// Com achados que já bastam para a recusa, os lotes que faltam não são lidos.
#[cfg(unix)]
#[test]
fn achados_demais_param_nos_lotes_que_faltam() {
    let d = tempfile::tempdir().unwrap();
    let r = repo_de_varios_lotes();
    let falso = gitleaks_falso(d.path(), &relatorio_de(170_001, "arvore/000001/a.txt"));
    let e = varrer(&escopo_de(&r), Some(&falso)).unwrap_err();
    assert_eq!(e.chave(), "secrets.report_too_large");
    assert!(t(Idioma::En, &e).contains("64 MiB"));
    assert_eq!(chamadas(d.path()), 1);
}

/// Quem decide a recusa são os achados mapeados, não os do relatório: os que não viram crítica não a
/// antecipam.
#[cfg(unix)]
#[test]
fn achados_sem_origem_nao_antecipam_a_recusa() {
    let d = tempfile::tempdir().unwrap();
    let r = repo_de_varios_lotes();
    let falso = gitleaks_falso(d.path(), &relatorio_de(170_001, "/fora"));
    let s = varrer(&escopo_de(&r), Some(&falso)).unwrap();
    assert!(chamadas(d.path()) > 1);
    assert_eq!(s.nao_verificados.len(), 1);
}

/// O limite do relatório vale para a soma dos lotes.
#[cfg(unix)]
#[test]
fn o_limite_do_relatorio_vale_para_a_soma_dos_lotes() {
    let d = tempfile::tempdir().unwrap();
    let r = repo_de_varios_lotes();
    let falso = gitleaks_falso(
        d.path(),
        "{ printf '['; head -c 110000000 /dev/zero | tr '\\0' ' '; printf ']'; } > \"$rel\"; exit 0",
    );
    let e = varrer(&escopo_de(&r), Some(&falso)).unwrap_err();
    assert_eq!(e.chave(), "secrets.report_too_large");
    assert!(t(Idioma::En, &e).contains("192 MiB"));
}

/// Com o Gitleaks de verdade: os segredos de todos os lotes saem, na linha certa, a configuração do
/// repositório não vale em lote nenhum, e a versão antiga igual no histórico não se repete.
#[test]
fn segredos_de_todos_os_lotes_saem() {
    let Some(bin) = gitleaks("segredos_de_todos_os_lotes_saem") else {
        return;
    };
    let r = RepoTeste::novo();
    let comum = "uma linha comum\n".repeat(250_000);
    let nomes = ["b.txt", "c.txt", "d.txt"];
    for (i, nome) in nomes.iter().enumerate() {
        r.escrever(nome, format!("{comum}t = {}\n", token(70 + i as u64)));
    }
    r.commit("um");
    r.escrever(
        ".gitleaks.toml",
        "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''.*''']\n",
    );
    r.escrever("d.txt", format!("{comum}limpo\n"));
    r.commit("dois");
    r.nota(&format!("t = {}", token(80)));
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    assert_eq!(linhas_de(&s, NO_CODIGO, "b.txt"), [250_001]);
    assert_eq!(linhas_de(&s, NO_CODIGO, "c.txt"), [250_001]);
    assert_eq!(linhas_de(&s, NO_HISTORICO, "d.txt"), [250_001]);
    assert_eq!(linhas_de(&s, NO_HISTORICO, "refs/notes/commits"), [1]);
    assert_eq!(s.criticas.len(), 4, "{:?}", s.criticas);
}

/// O tempo que `varrer` pede ao executor: um segundo por lote além do primeiro. Com um prazo de quem chama,
/// nada é pedido.
#[cfg(unix)]
#[test]
fn cada_lote_a_mais_pede_mais_tempo_ao_executor() {
    use repoguard::validador::receber_pedidos_de_tempo;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    let pedido = Arc::new(AtomicU64::new(0));
    receber_pedidos_de_tempo(Arc::clone(&pedido));
    let limpo = r#"echo '[]' > "$rel"; exit 0"#;

    let d = tempfile::tempdir().unwrap();
    let r = RepoTeste::novo();
    r.escrever("a.txt", "x\n");
    r.commit("um");
    varrer(&escopo_de(&r), Some(&gitleaks_falso(d.path(), limpo))).unwrap();
    assert_eq!(pedido.load(Ordering::SeqCst), 0);

    let r = repo_de_varios_lotes();
    let d = tempfile::tempdir().unwrap();
    let falso = gitleaks_falso(d.path(), limpo);
    let prazo = Instant::now() + Duration::from_secs(60);
    varrer_ate(&escopo_de(&r), Some(&falso), prazo).unwrap();
    assert_eq!(pedido.load(Ordering::SeqCst), 0);

    let d = tempfile::tempdir().unwrap();
    let falso = gitleaks_falso(d.path(), limpo);
    varrer(&escopo_de(&r), Some(&falso)).unwrap();
    assert!(chamadas(d.path()) > 1);
    // Um segundo por chamada a mais, e a folga que cada chamada exige para começar.
    let esperado = (chamadas(d.path()) as u64 - 1) * 1_000 + 5_000;
    assert_eq!(pedido.load(Ordering::SeqCst), esperado);
}

/// Um Gitleaks que passa do limite de memória é morto, e a busca falha, mesmo com o código de "achados":
/// nunca um resultado.
#[cfg(target_os = "linux")]
#[test]
fn gitleaks_acima_do_limite_de_memoria_derruba_a_busca() {
    use repoguard::conectores::segredos::varrer_com_memoria;
    let d = tempfile::tempdir().unwrap();
    let r = RepoTeste::novo();
    r.escrever("a.txt", "x\n");
    r.commit("um");
    let falso = gitleaks_falso(
        d.path(),
        r#"echo '[]' > "$rel"
x=$(head -c 300000000 /dev/zero | tr '\0' a); sleep 5; exit 0"#,
    );
    let e = varrer_com_memoria(&escopo_de(&r), Some(&falso), 100 << 20).unwrap_err();
    assert_eq!(e.chave(), "secrets.memory_over_limit");
    assert!(t(Idioma::En, &e).contains("100 MiB"));
}

/// Um cookie de sessão sintético, montado em tempo de execução.
fn cookie(valor: &str) -> String {
    format!(
        "Set-Cookie: session_{}={valor}; Path=/; HttpOnly\n",
        "token"
    )
}

#[test]
fn cookie_com_marcador_sintetico_nao_dispara() {
    let Some(bin) = gitleaks("cookie_com_marcador_sintetico_nao_dispara") else {
        return;
    };
    let r = RepoTeste::novo();
    r.escrever("fixtures/a.txt", cookie("<cookie>"));
    r.escrever("fixtures/b.txt", cookie(&"x".repeat(32)));
    r.commit("um");
    r.remover("fixtures/a.txt");
    r.commit("dois");
    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn cookie_no_historico_e_critico_diz_se_o_arquivo_existe_e_pede_revisao() {
    let Some(bin) =
        gitleaks("cookie_no_historico_e_critico_diz_se_o_arquivo_existe_e_pede_revisao")
    else {
        return;
    };
    let (a, b) = (token(31)[4..].to_string(), token(32)[4..].to_string());
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.escrever("fixtures/apagado.txt", cookie(&a));
    r.escrever("fixtures/trocado.txt", cookie(&b));
    r.commit("com cookies");
    r.remover("fixtures/apagado.txt");
    r.escrever("fixtures/trocado.txt", cookie("<cookie>"));
    r.commit("tira os cookies");

    let s = varrer(&escopo_de(&r), Some(&bin)).unwrap();
    sem_valor(&s, &a);
    sem_valor(&s, &b);
    let h = criticas(&s, NO_HISTORICO);
    assert_eq!(h.len(), 2, "{:?}", s.criticas);
    for c in h {
        let esperado = match c.local.arquivo.as_deref() {
            Some("fixtures/apagado.txt") => MotivoAjuste::HistoricoArquivoRemovido,
            _ => MotivoAjuste::HistoricoArquivoPresente,
        };
        assert_eq!(c.ajuste.motivo, Some(esperado), "{c:?}");
        assert_eq!(c.ajuste.nivel, None, "o nível não muda");
    }

    for (idioma, trechos) in [
        ("en", ["still exists", "no longer exists", "revoke"]),
        ("pt-BR", ["ainda existe", "não existe mais", "revogue"]),
    ] {
        for formato in ["text", "markdown", "json"] {
            let o = comum::repoguard()
                .current_dir(r.caminho())
                .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
                .args(["scan", "--format", formato, "--lang", idioma])
                .output()
                .unwrap();
            assert_eq!(o.status.code(), Some(1), "{idioma} {formato}");
            let tudo = String::from_utf8_lossy(&o.stdout);
            assert!(!tudo.contains(&a) && !tudo.contains(&b), "valor vazou");
            for t in trechos {
                assert!(tudo.contains(t), "{idioma} {formato}: falta {t}: {tudo}");
            }
            if formato == "json" {
                let v: Value = serde_json::from_str(&tudo).unwrap();
                let achados = v["findings"].as_array().unwrap();
                let h: Vec<_> = achados
                    .iter()
                    .filter(|f| f["rule"] == NO_HISTORICO)
                    .collect();
                assert_eq!(h.len(), 2);
                for f in h {
                    assert_eq!(f["level"], "critical", "{f}");
                    assert_eq!(f["blocking"], true, "{f}");
                    assert_eq!(f["needs_review"], true, "{f}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// Referência a variável de ambiente: só o `generic-api-key`, só a referência pura
// ---------------------------------------------------------------------------------------------------

/// Uma referência de ambiente, montada em tempo de execução: escrita no código-fonte, a auto-varredura a
/// acusaria (em `.rs` ela é só texto).
fn referencia() -> String {
    format!("env.{}_{}", "QZ7", "J4X_W8K")
}

/// Um valor literal sintético que o `generic-api-key` acusa.
fn literal(semente: u64) -> String {
    token(semente)[4..24].to_string()
}

fn motivo_env(c: &Critica) -> bool {
    c.ajuste.motivo == Some(MotivoAjuste::ReferenciaDeAmbiente)
}

/// Varre uma árvore com estes arquivos.
fn varrer_arvore(bin: &Path, arquivos: &[(&str, String)]) -> SaidaValidador {
    let r = RepoTeste::novo();
    for (rel, conteudo) in arquivos {
        r.escrever(rel, conteudo.as_str());
    }
    r.commit("um");
    varrer(&escopo_de(&r), Some(bin)).unwrap()
}

/// Estas formas não disparam no Gitleaks fixado (as palavras de parada dele as liberam), e por isso o
/// repo-guard não tem código para elas. Se passarem a disparar, este teste avisa.
#[test]
fn formas_de_referencia_que_o_gitleaks_ja_libera() {
    let Some(bin) = gitleaks("formas_de_referencia_que_o_gitleaks_ja_libera") else {
        return;
    };
    let s = varrer_arvore(
        &bin,
        &[
            (
                "a.ts",
                "const password = process.env.E2E_PASSWORD;\n\
                 const secret = import.meta.env.VITE_S3_SECRET;\n\
                 const apiKey = process.env[\"K8S_X9Q_APIKEY_V2\"];\n"
                    .to_string(),
            ),
            (
                "a.py",
                "password = os.environ[\"QZ7_J4X_W8K\"]\npassword = os.getenv(\"QZ7_J4X_W8K\")\n"
                    .to_string(),
            ),
            ("a.sh", "PASSWORD=${QZ7_J4X_W8K}\n".to_string()),
        ],
    );
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn referencia_pura_a_variavel_de_ambiente_vira_info() {
    let Some(bin) = gitleaks("referencia_pura_a_variavel_de_ambiente_vira_info") else {
        return;
    };
    // Montada aqui: escrita por extenso, os detectores de segredo acusariam este arquivo.
    let chave = ["pass", "word"].concat();
    // Os nomes não têm palavra de parada do Gitleaks (com `E2E_PASSWORD`, por exemplo, ele nem acusa).
    let re = referencia();
    let arquivos = [
        ("a.ts", format!("const {chave} = {re};\n")),
        ("b.js", format!("export const {chave} = Bun.{re};\r\n")),
        ("c.ts", format!("const x = {{\n  {chave}: c.{re}\n}};\n")),
        ("d.js", format!("const x = {{\n  \"{chave}\": {re}\n}};\n")),
        ("e.mjs", format!("this.{chave} = {re};\n")),
    ];
    let s = varrer_arvore(&bin, &arquivos);
    assert_eq!(s.criticas.len(), 5, "{:?}", s.criticas);
    for c in &s.criticas {
        assert!(motivo_env(c), "{c:?}");
        assert_eq!(c.ajuste.nivel, Some(Nivel::Info), "{c:?}");
        assert_eq!(
            c.evidencia.em(Idioma::En),
            "[REDACTED:gitleaks:generic-api-key]"
        );
    }
}

#[test]
fn referencia_com_valor_literal_continua_critica() {
    let Some(bin) = gitleaks("referencia_com_valor_literal_continua_critica") else {
        return;
    };
    // Montada aqui: escrita por extenso, os detectores de segredo acusariam este arquivo.
    let chave = ["pass", "word"].concat();
    let maiuscula = chave.to_uppercase();
    let v = literal(41);
    let r = referencia();
    let base64 = format!("{}=", literal(42));
    let casos: Vec<(&str, String)> = vec![
        ("ou.ts", format!("const {chave} = {r} || \"{v}\";\n")),
        ("nulo.ts", format!("const {chave} = {r} ?? \"{v}\";\n")),
        ("e.ts", format!("const {chave} = {r} && \"{v}\";\n")),
        ("soma.ts", format!("const {chave} = {r} + \"{v}\";\n")),
        (
            "ternario.ts",
            format!("const {chave} = x ? {r} : \"{v}\";\n"),
        ),
        ("depois.ts", format!("const {chave} = {r}\n  || \"{v}\";\n")),
        (
            "comentado.ts",
            format!("const {chave} = {r}\n  // x\n  || \"{v}\";\n"),
        ),
        ("par.ts", format!("const {chave} = ({r});\n")),
        ("comentario.ts", format!("const {chave} = {r}; // {v}\n")),
        ("aspas.ts", format!("const {chave} = \"{r}\";\n")),
        ("contem.ts", format!("const {chave} = \"env.{v}\";\n")),
        ("minusculo.ts", format!("const {chave} = env.{v};\n")),
        ("outro.ts", format!("const {chave} = cfg.{v};\n")),
        ("base64.ts", format!("const {chave} = \"{base64}\";\n")),
        // Fora de JavaScript e TypeScript o mesmo texto é um valor literal.
        ("valor.yml", format!("{chave}: {r}\n")),
        ("valor.env", format!("{maiuscula}={r}\n")),
    ];
    let s = varrer_arvore(&bin, &casos);
    sem_valor(&s, &v);
    for (arquivo, _) in &casos {
        let dele: Vec<_> = s
            .criticas
            .iter()
            .filter(|c| c.local.arquivo.as_deref() == Some(*arquivo))
            .collect();
        // Os que o Gitleaks não acusa hoje não têm o que rebaixar.
        for c in dele {
            assert_eq!(c.ajuste.nivel, None, "{arquivo}: {c:?}");
            assert!(!motivo_env(c), "{arquivo}: {c:?}");
        }
    }
    let acusados: std::collections::BTreeSet<&str> = s
        .criticas
        .iter()
        .filter_map(|c| c.local.arquivo.as_deref())
        .collect();
    for arquivo in [
        "ou.ts",
        "nulo.ts",
        "depois.ts",
        "aspas.ts",
        "contem.ts",
        "minusculo.ts",
        "valor.yml",
    ] {
        assert!(acusados.contains(arquivo), "{arquivo}: {acusados:?}");
    }
}

#[test]
fn segundo_segredo_na_linha_continua_critico() {
    let Some(bin) = gitleaks("segundo_segredo_na_linha_continua_critico") else {
        return;
    };
    let v = literal(43);
    let t = token(44);
    let s = varrer_arvore(
        &bin,
        &[(
            "a.ts",
            format!(
                "const password = {}; const token = \"{v}\";\nconst password = \"{t}\";\n",
                referencia()
            ),
        )],
    );
    sem_valor(&s, &v);
    sem_valor(&s, &t);
    assert!(s.criticas.len() >= 3, "{:?}", s.criticas);
    for c in &s.criticas {
        assert_eq!(c.ajuste.nivel, None, "{c:?}");
    }
}

/// Um achado como o Gitleaks o daria para `linha`, com o trecho de `inicio` a `fim` (bytes).
fn achado_no_trecho(
    file: &str,
    regra: &str,
    linha: u32,
    inicio: usize,
    fim: usize,
) -> repoguard::conectores::segredos::AchadoGitleaks {
    let base = if linha == 1 { 1 } else { 2 };
    serde_json::from_value(serde_json::json!({
        "RuleID": regra, "File": file, "StartLine": linha, "StartColumn": inicio + base,
        "EndLine": linha, "EndColumn": fim + base,
    }))
    .unwrap()
}

#[test]
fn referencia_so_na_regra_generica_na_coluna_certa_e_com_a_linha_legivel() {
    // "const password = env.X1_PASSWORD;": o trecho vai de `password` (6) ao `;` (32).
    let linha = "const password = env.X1_PASSWORD;\n";
    let pasta = pasta_com(&[("arvore/000001/a.ts", linha.to_string())]);
    let origens = vec![origem("arvore/000001/a.ts", Grupo::Rastreado, "a.ts", None)];
    let rebaixa = |regra: &str, inicio, fim, onde: &Path, origens: &[Origem]| {
        let a = achado_no_trecho("arvore/000001/a.ts", regra, 1, inicio, fim);
        let (crit, _) = mapear(&[a], origens, onde);
        assert_eq!(crit.len(), 1);
        crit[0].ajuste.nivel == Some(Nivel::Info)
    };
    let p = pasta.path();
    assert!(rebaixa("generic-api-key", 6, 32, p, &origens));
    assert!(!rebaixa("github-pat", 6, 32, p, &origens));
    // Coluna que não bate: começa depois da referência, ou termina antes ou depois dela.
    assert!(!rebaixa("generic-api-key", 20, 32, p, &origens));
    assert!(!rebaixa("generic-api-key", 6, 25, p, &origens));
    assert!(!rebaixa("generic-api-key", 6, 40, p, &origens));
    // Linha que não pode ser relida.
    let vazia = tempfile::tempdir().unwrap();
    assert!(!rebaixa("generic-api-key", 6, 32, vazia.path(), &origens));
    // Numa parte de um conteúdo grande a linha pode estar cortada: nada muda.
    let mut partida = origens.clone();
    partida[0].parte = Some(Parte {
        conteudo: 1,
        linhas_antes: 0,
        bytes_antes_na_linha: 0,
        com_cabecalho: false,
        inteiro: false,
    });
    assert!(!rebaixa("generic-api-key", 6, 32, p, &partida));
    // Sem as colunas de fim, nada muda.
    let sem_fim = serde_json::from_value(serde_json::json!({
        "RuleID": "generic-api-key", "File": "arvore/000001/a.ts", "StartLine": 1, "StartColumn": 7,
    }))
    .unwrap();
    let (crit, _) = mapear(&[sem_fim], &origens, p);
    assert_eq!(crit[0].ajuste.nivel, None);
}

#[test]
fn versao_do_historico_com_valor_padrao_na_linha_de_baixo_nao_se_perde() {
    let pasta = pasta_com(&[
        (
            "historico/000001/a.ts",
            "const password = env.X1_PASSWORD\n".to_string(),
        ),
        (
            "historico/000002/a.ts",
            "const password = env.X1_PASSWORD\n  || \"padrao\";\n".to_string(),
        ),
    ]);
    let origens = vec![
        origem(
            "historico/000001/a.ts",
            Grupo::Historico,
            "a.ts",
            Some("c1"),
        ),
        origem(
            "historico/000002/a.ts",
            Grupo::Historico,
            "a.ts",
            Some("c2"),
        ),
    ];
    let achados = [
        achado_no_trecho("historico/000001/a.ts", "generic-api-key", 1, 6, 31),
        achado_no_trecho("historico/000002/a.ts", "generic-api-key", 1, 6, 31),
    ];
    let (crit, _) = mapear(&achados, &origens, pasta.path());
    let niveis: Vec<_> = crit
        .iter()
        .map(|c| (c.local.commit.as_deref().unwrap(), c.ajuste.nivel))
        .collect();
    assert_eq!(niveis, [("c1", Some(Nivel::Info)), ("c2", None)]);
}

#[test]
fn referencia_no_historico_sai_no_relatorio_como_informacao() {
    let Some(_) = gitleaks("referencia_no_historico_sai_no_relatorio_como_informacao") else {
        return;
    };
    // Montada aqui: escrita por extenso, os detectores de segredo acusariam este arquivo.
    let chave = ["pass", "word"].concat();
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.escrever("a.ts", format!("const {chave} = {};\n", referencia()));
    r.commit("um");
    r.remover("a.ts");
    r.commit("dois");
    let o = comum::repoguard()
        .current_dir(r.caminho())
        .env("REPOGUARD_DENYLIST", r.caminho().join("nao-existe.yml"))
        .args(["scan", "--format", "json", "--lang", "pt-BR"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == NO_HISTORICO)
        .expect("o achado continua no relatório");
    assert_eq!(f["level"], "info", "{f}");
    assert_eq!(f["type"], "info", "{f}");
    assert_eq!(f["blocking"], false, "{f}");
    assert_eq!(f["reason_code"], "env_reference", "{f}");
    assert!(
        f["note"].as_str().unwrap().contains("variável de ambiente"),
        "{f}"
    );
    assert_ne!(v["verdict"], "unsafe", "{v}");
}
