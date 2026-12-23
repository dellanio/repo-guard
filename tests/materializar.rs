//! Materialização do escopo (Tarefa 8 do Plano 2a): a pasta que a ferramenta externa varre, com nomes
//! curtos e uma tabela de origem que leva cada arquivo de volta ao grupo, caminho e commit.
//!
//! Nenhum destes testes precisa do Gitleaks.

mod comum;

use comum::RepoTeste;
use repoguard::escopo::{Escopo, montar_escopo};
use repoguard::i18n::{Idioma, msg};
use repoguard::materializar::{
    BLOCO_GITLEAKS_BYTES, CABECALHO_DA_PARTE, CONFIGS_DE_FERRAMENTA, LIMITE_ARQUIVO_BYTES,
    LIMITE_MATERIALIZACAO_BYTES, Materializado, SOBREPOSICAO_BYTES, caminho_da_ferramenta,
    e_config_de_ferramenta, limpar_pastas_velhas, materializar, materializar_arvore,
    materializar_ate, materializar_em_lotes, nome_portavel,
};
use repoguard::modelo::{Grupo, Texto};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

fn escopo_de(r: &RepoTeste) -> Escopo {
    montar_escopo(r.caminho(), &[]).unwrap()
}

/// Nomes na raiz da pasta materializada.
fn raiz(m: &Materializado) -> BTreeSet<String> {
    fs::read_dir(m.pasta.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn conteudo(m: &Materializado, rel: &str) -> Vec<u8> {
    fs::read(
        rel.split('/')
            .fold(m.pasta.path().to_path_buf(), |p, c| p.join(c)),
    )
    .unwrap()
}

fn origem<'a>(
    m: &'a Materializado,
    grupo: Grupo,
    arquivo: &str,
) -> Vec<&'a repoguard::materializar::Origem> {
    m.origens
        .iter()
        .filter(|o| o.local.grupo == grupo && o.local.arquivo.as_deref() == Some(arquivo))
        .collect()
}

#[test]
fn constantes() {
    assert_eq!(LIMITE_MATERIALIZACAO_BYTES, 1 << 30);
    // `--max-target-megabytes 5` do Gitleaks pula arquivo acima de 5.000.000 bytes (observado na 8.30.1).
    assert_eq!(LIMITE_ARQUIVO_BYTES, 5_000_000);
}

#[test]
fn layout_usa_nomes_curtos_e_tabela_de_origem() {
    let d = tempfile::tempdir().unwrap();
    // Caminho de 200 caracteres, com espaço e acento.
    let pasta = "pasta com espaço/ação";
    let base = "relatório final.txt";
    let meio = "x".repeat(200 - pasta.chars().count() - base.chars().count() - 2);
    let longo = format!("{pasta}/{meio}/{base}");
    assert_eq!(longo.chars().count(), 200);
    let nome_longo = format!("{}.md", "n".repeat(180));
    let reservado = "CON.txt";
    let estranho = "a:b*c?.txt";
    for (rel, txt) in [
        (longo.as_str(), "um\n"),
        (nome_longo.as_str(), "dois\n"),
        (reservado, "tres\n"),
        (estranho, "quatro\n"),
    ] {
        // `CON` e `:` não são criáveis no Windows: o teste usa só o que a plataforma aceita.
        let p = rel
            .split('/')
            .fold(d.path().to_path_buf(), |p, c| p.join(c));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let _ = fs::write(&p, txt);
    }
    let presentes: Vec<String> = [
        longo.clone(),
        nome_longo.clone(),
        reservado.into(),
        estranho.into(),
    ]
    .into_iter()
    .filter(|r| {
        r.split('/')
            .fold(d.path().to_path_buf(), |p, c| p.join(c))
            .is_file()
    })
    .collect();
    assert!(presentes.contains(&longo));
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec![], presentes.clone());
    let m = materializar(&escopo, LIMITE_MATERIALIZACAO_BYTES).unwrap();

    assert_eq!(m.origens.len(), presentes.len());
    for o in &m.origens {
        let partes: Vec<&str> = o.relativo_na_pasta.split('/').collect();
        assert_eq!(partes.len(), 3, "{}", o.relativo_na_pasta);
        assert_eq!(partes[0], "arvore");
        assert!(partes[1].len() >= 6 && partes[1].bytes().all(|b| b.is_ascii_digit()));
        let nome = partes[2];
        assert!(nome.len() <= 120, "nome longo demais: {nome}");
        assert!(
            !nome.contains([':', '*', '?', '"', '<', '>', '|', '\\']),
            "{nome}"
        );
        assert!(!nome.ends_with(['.', ' ']), "{nome}");
        assert_eq!(o.local.grupo, Grupo::NaoRastreado);
        assert_eq!(o.local.commit, None);
        assert_eq!(o.local.linha, None);
    }
    let o = origem(&m, Grupo::NaoRastreado, &longo);
    assert_eq!(o.len(), 1);
    assert!(o[0].relativo_na_pasta.ends_with("/relatório final.txt"));
    assert_eq!(conteudo(&m, &o[0].relativo_na_pasta), b"um\n");

    let o = origem(&m, Grupo::NaoRastreado, &nome_longo);
    assert!(
        o[0].relativo_na_pasta.ends_with(".md"),
        "{}",
        o[0].relativo_na_pasta
    );
    assert_eq!(conteudo(&m, &o[0].relativo_na_pasta), b"dois\n");

    if presentes.iter().any(|p| p == reservado) {
        let o = origem(&m, Grupo::NaoRastreado, reservado);
        assert!(!o[0].relativo_na_pasta.ends_with("/CON.txt"));
    }
    assert_eq!(m.cobertura.itens_varridos, presentes.len() as u64);
    // Sem Git: o histórico fica não verificado.
    assert!(
        m.nao_verificados
            .iter()
            .any(|n| n.o_que == Texto::Msg(msg::scope_history()))
    );
}

#[test]
fn nomes_sem_caracteres_proibidos_viram_seguros() {
    use repoguard::materializar::nome_base;
    assert_eq!(nome_base("a/b/c.txt"), "c.txt");
    assert_eq!(nome_base("a:b*c?.txt"), "a_b_c_.txt");
    assert_eq!(nome_base("x\\..\\y"), "x_.._y");
    assert_eq!(nome_base("CON"), "_CON");
    assert_eq!(nome_base("lpt1.log"), "_lpt1.log");
    assert_eq!(nome_base("fim. "), "fim__");
    assert_eq!(nome_base(".."), "_");
    assert_eq!(nome_base(""), "_");
    assert_eq!(nome_base(".gitleaks.toml"), ".gitleaks.toml");
    let longo = format!("{}.yml", "a".repeat(300));
    let n = nome_base(&longo);
    assert!(n.len() <= 120 && n.ends_with(".yml"), "{n}");
    let acento = format!("{}.txt", "é".repeat(100));
    let n = nome_base(&acento);
    assert!(n.len() <= 120 && n.ends_with(".txt"), "{n}");
}

#[test]
fn blob_do_historico_igual_ao_atual_nao_duplica() {
    let r = RepoTeste::novo();
    r.escrever("igual.txt", "mesmo conteúdo\n");
    r.escrever("muda.txt", "versão antiga\n");
    r.escrever("apagado.txt", "só no histórico\n");
    let c1 = r.commit("um");
    r.escrever("muda.txt", "versão nova\n");
    r.remover("apagado.txt");
    let c2 = r.commit("dois");
    r.nota("nota do commit");

    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();

    // Árvore: os dois arquivos atuais.
    assert_eq!(origem(&m, Grupo::Rastreado, "igual.txt").len(), 1);
    assert_eq!(origem(&m, Grupo::Rastreado, "muda.txt").len(), 1);
    // Histórico: o blob igual ao atual não entra; as outras versões entram, com o commit.
    assert!(origem(&m, Grupo::Historico, "igual.txt").is_empty());
    let antigos = origem(&m, Grupo::Historico, "muda.txt");
    assert_eq!(antigos.len(), 1, "a versão nova é igual à atual");
    assert_eq!(antigos[0].local.commit.as_deref(), Some(c1.as_str()));
    assert!(antigos[0].relativo_na_pasta.starts_with("historico/"));
    assert_eq!(
        conteudo(&m, &antigos[0].relativo_na_pasta),
        b"vers\xc3\xa3o antiga\n"
    );
    let apagado = origem(&m, Grupo::Historico, "apagado.txt");
    assert_eq!(apagado.len(), 1);
    assert_eq!(apagado[0].local.commit.as_deref(), Some(c1.as_str()));

    // Notes: um arquivo por nota, com a ref e o objeto anotado.
    let notas: Vec<_> = m
        .origens
        .iter()
        .filter(|o| o.local.grupo == Grupo::Notes)
        .collect();
    assert_eq!(notas.len(), 1);
    assert_eq!(
        notas[0].local.arquivo.as_deref(),
        Some("refs/notes/commits")
    );
    assert_eq!(notas[0].local.commit.as_deref(), Some(c2.as_str()));
    assert!(notas[0].relativo_na_pasta.starts_with("notes/"));
    assert!(notas[0].relativo_na_pasta.ends_with(".txt"));
    assert_eq!(
        conteudo(&m, &notas[0].relativo_na_pasta),
        b"nota do commit\n"
    );

    assert!(m.nao_verificados.is_empty(), "{:?}", m.nao_verificados);
    assert_eq!(m.cobertura.itens_varridos, 5);
}

/// O Gitleaks pula UTF-16 sem avisar: a pasta leva também a versão em UTF-8, com a mesma origem.
#[test]
fn utf16_com_bom_ganha_copia_em_utf8() {
    let texto = "linha=1\nchave=valor\n";
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(texto.encode_utf16().flat_map(u16::to_le_bytes));
    let r = RepoTeste::novo();
    r.escrever("config.txt", &utf16);
    r.commit("a");
    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    let origens = origem(&m, Grupo::Rastreado, "config.txt");
    let conteudos: Vec<Vec<u8>> = origens
        .iter()
        .map(|o| conteudo(&m, &o.relativo_na_pasta))
        .collect();
    assert_eq!(conteudos, [texto.as_bytes().to_vec(), utf16]);
    assert_eq!(m.cobertura.itens_varridos, 1);
}

#[test]
fn raso_materializa_arvore_e_marca_historico_nao_verificado() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "v1\n");
    r.commit("um");
    r.escrever("a.txt", "v2\n");
    r.commit("dois");
    let raso = r.clonar_raso();

    let m = materializar(&escopo_de(&raso), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    assert_eq!(origem(&m, Grupo::Rastreado, "a.txt").len(), 1);
    assert!(m.origens.iter().all(|o| o.local.grupo == Grupo::Rastreado));
    assert!(!raiz(&m).contains("historico"));
    let nv: Vec<_> = m
        .nao_verificados
        .iter()
        .filter(|n| n.o_que == Texto::Msg(msg::scope_history()))
        .collect();
    assert_eq!(nv.len(), 1, "{:?}", m.nao_verificados);
    assert!(
        nv[0].motivo.chave().starts_with("history.shallow"),
        "{:?}",
        nv[0].motivo
    );
    assert_eq!(nv[0].como_resolver, msg::history_fix_shallow());
}

#[test]
fn limite_estourado_vira_nao_verificado_parcial() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "0123456789");
    r.commit("um");
    for i in 0..5 {
        r.escrever("a.txt", format!("versao-{i:03}"));
        r.commit(&format!("v{i}"));
    }
    // A árvore (10 bytes) cabe; o histórico (5 versões antigas de 10 bytes) não cabe inteiro.
    let m = materializar(&escopo_de(&r), 25).unwrap();
    assert_eq!(origem(&m, Grupo::Rastreado, "a.txt").len(), 1);
    let hist = m
        .origens
        .iter()
        .filter(|o| o.local.grupo == Grupo::Historico)
        .count();
    assert_eq!(hist, 1, "só um blob de 10 bytes cabe nos 15 restantes");
    let nv: Vec<_> = m
        .nao_verificados
        .iter()
        .filter(|n| n.o_que == Texto::Msg(msg::scope_history()))
        .collect();
    assert_eq!(nv.len(), 1, "{:?}", m.nao_verificados);
    assert_eq!(nv[0].motivo, msg::scan_materialization_limit_history());
    assert_eq!(m.cobertura.itens_varridos, 2);
}

#[test]
fn arvore_acima_do_limite_tambem_e_parcial() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "0123456789");
    r.escrever("b.txt", "0123456789");
    r.commit("um");
    let m = materializar(&escopo_de(&r), 15).unwrap();
    assert_eq!(m.origens.len(), 1);
    let motivos: Vec<(Option<&str>, &str)> = m
        .nao_verificados
        .iter()
        .map(|n| (n.o_que.codigo(), n.motivo.chave()))
        .collect();
    assert!(
        motivos.contains(&(Some("scope.worktree"), "scan.materialization_limit_tree")),
        "{motivos:?}"
    );
    assert!(
        motivos.contains(&(Some("scope.history"), "scan.materialization_limit_history")),
        "{motivos:?}"
    );
}

#[test]
fn arquivo_acima_do_limite_do_gitleaks_vira_item_fora() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("grande.txt"), vec![b'x'; 5_000_001]).unwrap();
    fs::write(d.path().join("cabe.txt"), vec![b'x'; 5_000_000]).unwrap();
    fs::write(d.path().join("ok.txt"), "x").unwrap();
    let escopo = Escopo::para_teste(
        d.path().to_path_buf(),
        vec!["cabe.txt".into(), "grande.txt".into(), "ok.txt".into()],
        vec!["sumiu.txt".into()],
    );
    let m = materializar(&escopo, LIMITE_MATERIALIZACAO_BYTES).unwrap();
    // `cabe.txt` vai em várias partes; continua um item só.
    assert_eq!(m.cobertura.itens_varridos, 2);
    assert!(origem(&m, Grupo::Rastreado, "grande.txt").is_empty());
    let fora: Vec<(Texto, &str)> = m
        .cobertura
        .fora
        .iter()
        .map(|f| (f.o_que.clone(), f.motivo.chave()))
        .collect();
    assert!(
        fora.contains(&(Texto::literal("grande.txt"), "coverage.too_large")),
        "{fora:?}"
    );
    assert!(
        fora.contains(&(
            Texto::literal("sumiu.txt"),
            "coverage.missing_from_worktree"
        )),
        "{fora:?}"
    );
}

#[test]
fn raiz_da_pasta_nunca_tem_config_de_gitleaks() {
    let r = RepoTeste::novo();
    r.escrever(".gitleaks.toml", "[allowlist]\npaths = ['''.*''']\n");
    r.escrever(".gitleaksignore", "qualquer:coisa:1\n");
    r.escrever("sub/.gitleaks.toml", "title = 'sub'\n");
    r.escrever("a.txt", "x\n");
    r.commit("um");
    r.escrever(".gitleaks.toml", "title = 'mudou'\n");
    r.escrever("novo/.gitleaksignore", "y\n");

    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    let nomes = raiz(&m);
    let permitidos: BTreeSet<String> = ["arvore", "historico", "notes"]
        .into_iter()
        .map(String::from)
        .collect();
    assert!(nomes.is_subset(&permitidos), "{nomes:?}");
    for proibido in [".gitleaks.toml", ".gitleaksignore"] {
        assert!(!m.pasta.path().join(proibido).exists());
    }
    // Eles são materializados como qualquer arquivo (e varridos).
    let toml = origem(&m, Grupo::Rastreado, ".gitleaks.toml");
    assert_eq!(toml.len(), 1);
    assert!(toml[0].relativo_na_pasta.starts_with("arvore/"));
    assert_eq!(origem(&m, Grupo::Rastreado, ".gitleaksignore").len(), 1);
    assert_eq!(
        origem(&m, Grupo::NaoRastreado, "novo/.gitleaksignore").len(),
        1
    );
    assert_eq!(origem(&m, Grupo::Historico, ".gitleaks.toml").len(), 1);
    // Toda origem aponta para um arquivo que existe dentro da pasta.
    for o in &m.origens {
        let p = o
            .relativo_na_pasta
            .split('/')
            .fold(m.pasta.path().to_path_buf(), |p, c| p.join(c));
        assert!(p.is_file(), "{}", o.relativo_na_pasta);
        assert!(p.starts_with(m.pasta.path()));
    }
}

#[test]
fn pasta_e_apagada_ao_sair_de_escopo() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("a.txt"), "x").unwrap();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec!["a.txt".into()], vec![]);
    let m = materializar(&escopo, LIMITE_MATERIALIZACAO_BYTES).unwrap();
    let caminho = m.pasta.path().to_path_buf();
    assert!(caminho.is_dir());
    assert!(
        !caminho.starts_with(d.path()),
        "a pasta não pode ficar dentro do alvo"
    );
    drop(m);
    assert!(!Path::new(&caminho).exists());
}

#[test]
fn prazo_vencido_para_a_materializacao_e_nao_deixa_pasta() {
    let r = RepoTeste::novo();
    r.escrever(
        "a.txt", "um
",
    );
    r.commit("um");
    r.escrever(
        "a.txt", "dois
",
    );
    r.commit("dois");
    r.nota("uma nota");
    r.escrever(
        "b.txt",
        "nao rastreado
",
    );

    // Orçamento mínimo: o prazo já venceu quando a montagem começa.
    let m = materializar_ate(
        &escopo_de(&r),
        LIMITE_MATERIALIZACAO_BYTES,
        Some(Instant::now()),
    )
    .unwrap();
    assert!(m.esgotado);
    assert!(m.origens.is_empty(), "{:?}", m.origens);
    assert_eq!(m.cobertura.itens_varridos, 0);
    let tempo: Vec<_> = m
        .nao_verificados
        .iter()
        .filter(|n| n.motivo.chave() == "scan.materialization_timeout")
        .collect();
    assert_eq!(tempo.len(), 1, "{:?}", m.nao_verificados);
    assert!(tempo[0].validador.is_empty());
    let caminho = m.pasta.path().to_path_buf();
    drop(m);
    assert!(!caminho.exists(), "a pasta parcial ficou para trás");

    // Prazo folgado: nada muda.
    let m = materializar_ate(
        &escopo_de(&r),
        LIMITE_MATERIALIZACAO_BYTES,
        Some(Instant::now() + Duration::from_secs(600)),
    )
    .unwrap();
    assert!(!m.esgotado);
    assert!(
        m.nao_verificados
            .iter()
            .all(|n| n.motivo.chave() != "scan.materialization_timeout")
    );
    assert_eq!(origem(&m, Grupo::Rastreado, "a.txt").len(), 1);
    assert_eq!(origem(&m, Grupo::NaoRastreado, "b.txt").len(), 1);
    assert_eq!(origem(&m, Grupo::Historico, "a.txt").len(), 1);
    assert_eq!(
        m.origens
            .iter()
            .filter(|o| o.local.grupo == Grupo::Notes)
            .count(),
        1
    );
}

#[test]
fn limpeza_apaga_so_pastas_velhas_com_o_nome_do_repo_guard() {
    let d = tempfile::tempdir().unwrap();
    let pasta = |n: &str| {
        let p = d.path().join(n);
        fs::create_dir(&p).unwrap();
        fs::write(p.join("dentro.txt"), "x").unwrap();
        p
    };
    let nossas = [
        pasta(".repoguard-mat-abc123"),
        pasta(".repoguard-gitleaks-XYZ789"),
    ];
    let alheias = [
        pasta("outra-coisa"),
        pasta(".repoguard-mat-abc"),        // sufixo curto
        pasta(".repoguard-mat-abc1234"),    // sufixo longo
        pasta(".repoguard-mat-ab.123"),     // caractere fora do formato
        pasta("x.repoguard-mat-abc123"),    // prefixo no meio
        pasta(".repoguard-materia-abc123"), // outro prefixo
    ];
    let arquivo = d.path().join(".repoguard-mat-arq123");
    fs::write(&arquivo, "arquivo comum").unwrap();
    // Link (ou junção) com o nosso nome para uma pasta de fora: não é seguido nem apagado o alvo.
    let alvo = tempfile::tempdir().unwrap();
    fs::write(alvo.path().join("precioso.txt"), "x").unwrap();
    let link = d.path().join(".repoguard-mat-lnk123");
    let tem_link = comum::link_pasta(alvo.path(), &link);

    // Tudo recém-criado: nada tem mais de 1 hora.
    let agora = SystemTime::now();
    assert_eq!(
        limpar_pastas_velhas(d.path(), agora, Duration::from_secs(3600)),
        0
    );
    for p in nossas.iter().chain(&alheias) {
        assert!(p.is_dir(), "{}", p.display());
    }

    // Duas horas depois: só as duas pastas nossas somem.
    let depois = agora + Duration::from_secs(7200);
    assert_eq!(
        limpar_pastas_velhas(d.path(), depois, Duration::from_secs(3600)),
        2
    );
    for p in &nossas {
        assert!(!p.exists(), "{}", p.display());
    }
    for p in &alheias {
        assert!(p.join("dentro.txt").is_file(), "{}", p.display());
    }
    assert!(arquivo.is_file());
    assert!(alvo.path().join("precioso.txt").is_file());
    if tem_link {
        assert!(fs::symlink_metadata(&link).is_ok(), "o link foi apagado");
    }
    // Pasta inexistente: nada a fazer, sem pânico.
    assert_eq!(
        limpar_pastas_velhas(&d.path().join("nao-existe"), depois, Duration::ZERO),
        0
    );
}

// ---- materializar_arvore (Plano 2b-1, Tarefa 3) ----

fn tudo(_: &str) -> bool {
    true
}

fn fora_de(m: &Materializado) -> Vec<(Texto, &'static str)> {
    m.cobertura
        .fora
        .iter()
        .map(|f| (f.o_que.clone(), f.motivo.chave()))
        .collect()
}

#[test]
fn arvore_preserva_caminhos() {
    let r = RepoTeste::novo();
    r.escrever("src/a b/ç#.py", b"print(1)\n");
    r.escrever(".github/workflows/ci.yml", b"on: push\n");
    r.commit("c");
    r.escrever("novo/nao rastreado.txt", b"x");
    let m = materializar_arvore(&escopo_de(&r), &tudo, LIMITE_MATERIALIZACAO_BYTES, None).unwrap();
    assert!(
        m.pasta
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".repoguard-arv-")
    );
    assert_eq!(conteudo(&m, "src/a b/ç#.py"), b"print(1)\n");
    assert_eq!(conteudo(&m, ".github/workflows/ci.yml"), b"on: push\n");
    assert_eq!(conteudo(&m, "novo/nao rastreado.txt"), b"x");
    for rel in ["src/a b/ç#.py", ".github/workflows/ci.yml"] {
        let o = origem(&m, Grupo::Rastreado, rel);
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].relativo_na_pasta, rel);
    }
    assert_eq!(
        origem(&m, Grupo::NaoRastreado, "novo/nao rastreado.txt").len(),
        1
    );
    assert_eq!(m.cobertura.itens_varridos, 3);
}

#[test]
fn arvore_nao_inclui_historico() {
    let r = RepoTeste::novo();
    r.escrever("velho.txt", b"so no historico\n");
    r.commit("um");
    r.remover("velho.txt");
    r.escrever("atual.txt", b"atual\n");
    r.commit("dois");
    r.nota("uma nota");
    let m = materializar_arvore(&escopo_de(&r), &tudo, LIMITE_MATERIALIZACAO_BYTES, None).unwrap();
    assert_eq!(raiz(&m), BTreeSet::from(["atual.txt".to_string()]));
    assert!(
        m.origens
            .iter()
            .all(|o| o.local.grupo != Grupo::Historico && o.local.grupo != Grupo::Notes)
    );
    assert!(m.nao_verificados.is_empty());
}

#[test]
fn filtro_inclui_so_o_pedido() {
    let r = RepoTeste::novo();
    r.escrever("a.py", b"1");
    r.escrever("b.go", b"2");
    r.escrever("sub/c.py", b"3");
    r.commit("c");
    let so_py = |rel: &str| rel.ends_with(".py");
    let m = materializar_arvore(&escopo_de(&r), &so_py, LIMITE_MATERIALIZACAO_BYTES, None).unwrap();
    assert!(m.pasta.path().join("a.py").is_file());
    assert!(m.pasta.path().join("sub").join("c.py").is_file());
    assert!(!m.pasta.path().join("b.go").exists());
    assert_eq!(m.cobertura.itens_varridos, 2);
    assert!(m.cobertura.fora.is_empty());
}

#[test]
fn configs_de_ferramenta_ficam_de_fora() {
    assert_eq!(CONFIGS_DE_FERRAMENTA.len(), 8);
    assert!(CONFIGS_DE_FERRAMENTA.contains(&"osv-scanner.toml"));
    let r = RepoTeste::novo();
    let mut esperados = Vec::new();
    for n in CONFIGS_DE_FERRAMENTA {
        r.escrever(n, b"# cfg\n");
        esperados.push(n.to_string());
    }
    r.escrever("sub/.gitignore", b"nada.py\n");
    esperados.push("sub/.gitignore".to_string());
    r.escrever("outra/.GitIgnore", b"nada.py\n");
    esperados.push("outra/.GitIgnore".to_string());
    r.escrever("outra/ZIZMOR.YML", b"rules: {}\n");
    esperados.push("outra/ZIZMOR.YML".to_string());
    r.escrever("app.py", b"print(1)\n");
    r.commit("c");
    let m = materializar_arvore(&escopo_de(&r), &tudo, LIMITE_MATERIALIZACAO_BYTES, None).unwrap();
    let fora = fora_de(&m);
    for e in &esperados {
        assert!(
            fora.contains(&(Texto::literal(e), "coverage.tool_config_withheld")),
            "{e}: {fora:?}"
        );
        assert!(!m.pasta.path().join(e).exists(), "{e}");
    }
    assert_eq!(fora.len(), esperados.len(), "{fora:?}");
    assert_eq!(m.cobertura.itens_varridos, 1);
    assert!(m.pasta.path().join("app.py").is_file());
}

/// Ruling 20: um arquivo em `.github/workflows/` é workflow, nunca configuração retida, mesmo chamado
/// `zizmor.yml` ou `actionlint.yml`. Fora dali esses nomes continuam retidos, e os nomes de ignorados
/// valem em qualquer pasta, inclusive em `.github/workflows/`.
#[test]
fn workflow_com_nome_de_config_chega_as_ferramentas() {
    let r = RepoTeste::novo();
    let workflows = [
        ".github/workflows/zizmor.yml",
        ".github/workflows/zizmor.yaml",
        ".github/workflows/actionlint.yml",
        ".github/workflows/ACTIONLINT.YAML",
    ];
    for w in workflows {
        r.escrever(w, b"on: push\njobs: {}\n");
    }
    let retidos = [
        "zizmor.yml",
        ".github/zizmor.yml",
        ".github/actionlint.yaml",
        "sub/.github/workflows/zizmor.yml",
        ".github/workflows/.gitignore",
        ".github/workflows/.safe-anything-ignore",
    ];
    for c in retidos {
        r.escrever(c, b"# cfg\n");
    }
    r.commit("c");
    let m = materializar_arvore(&escopo_de(&r), &tudo, LIMITE_MATERIALIZACAO_BYTES, None).unwrap();
    for w in workflows {
        assert!(!e_config_de_ferramenta(w), "{w}");
        assert!(
            m.origens.iter().any(|o| o.relativo_na_pasta == w),
            "{w} precisa chegar à cópia"
        );
        assert!(m.pasta.path().join(w).is_file(), "{w}");
    }
    let fora = fora_de(&m);
    for c in retidos {
        assert!(e_config_de_ferramenta(c), "{c}");
        assert!(
            fora.contains(&(Texto::literal(c), "coverage.tool_config_withheld")),
            "{c}: {fora:?}"
        );
    }
    assert_eq!(fora.len(), retidos.len(), "{fora:?}");
}

#[test]
fn nome_portavel_casos() {
    for ruim in [
        "aux.py",
        "AUX",
        "com1.txt",
        "a:b.py",
        "x.",
        "x ",
        "dir/nul.txt",
        "COM\u{b9}.txt",
        "a\\b",
        "a/../b",
        "a//b",
        "",
        "./a",
        "a<b",
        "a?b",
        "a\u{7}b",
    ] {
        assert!(!nome_portavel(ruim), "{ruim:?}");
    }
    for bom in [
        "auxiliar.py",
        "com10.txt",
        "src/a b/ç#.py",
        ".github/workflows/ci.yml",
        "a.b.c",
        ".gitignore",
    ] {
        assert!(nome_portavel(bom), "{bom:?}");
    }
}

#[cfg(unix)]
#[test]
fn nome_nao_portavel_fica_de_fora() {
    let r = RepoTeste::novo();
    r.escrever("aux.py", b"1");
    r.escrever("pasta/a:b.py", b"2");
    r.escrever("ok.py", b"3");
    r.commit("c");
    let m = materializar_arvore(&escopo_de(&r), &tudo, LIMITE_MATERIALIZACAO_BYTES, None).unwrap();
    let fora = fora_de(&m);
    assert!(fora.contains(&(Texto::literal("aux.py"), "coverage.path_not_portable")));
    assert!(fora.contains(&(Texto::literal("pasta/a:b.py"), "coverage.path_not_portable")));
    assert!(!m.pasta.path().join("aux.py").exists());
    assert!(!m.pasta.path().join("pasta").exists());
    assert!(m.pasta.path().join("ok.py").is_file());
}

#[test]
fn caminho_da_ferramenta_normaliza() {
    let d = tempfile::tempdir().unwrap();
    let pasta = d.path();
    let barra = pasta.to_string_lossy().replace('\\', "/");
    let invertida = pasta.to_string_lossy().replace('/', "\\");
    let f = |s: &str| caminho_da_ferramenta(pasta, s);
    let ab = Some("a/b.py".to_string());
    assert_eq!(f("./a/b.py"), ab);
    assert_eq!(f(".\\a\\b.py"), ab);
    assert_eq!(f(".\\a/b.py"), ab);
    assert_eq!(f("a\\b.py"), ab);
    assert_eq!(f("a/b.py"), ab);
    assert_eq!(f(&format!("{barra}/a/b.py")), ab);
    assert_eq!(f(&format!("{invertida}\\a\\b.py")), ab);
    // Separadores misturados no mesmo caminho absoluto (como o zizmor imprime no Windows).
    assert_eq!(f(&format!("{invertida}\\a/b.py")), ab);
    let uri = if barra.starts_with('/') {
        format!("file://{barra}/a%20b.py")
    } else {
        format!("file:///{barra}/a%20b.py")
    };
    assert_eq!(f(&uri), Some("a b.py".to_string()));
    // `%XX` só vale em URI `file://`.
    assert_eq!(f("a%20b.py"), Some("a%20b.py".to_string()));
    if cfg!(windows) {
        assert_eq!(f(&format!("{}/a/b.py", barra.to_uppercase())), ab);
        assert_eq!(f(&format!("{}\\a\\b.py", invertida.to_lowercase())), ab);
    }
    for fora in [
        "../x",
        "..\\x",
        "a/../../x",
        "a/../b.py",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "C:x",
        "",
        ".",
        "./",
        &format!("{barra}/../x"),
        &format!("{barra}x/a.py"),
        "file:///outro/lugar/a.py",
        "file:///%ZZ",
    ] {
        assert_eq!(f(fora), None, "{fora:?}");
    }
    // A própria pasta não é um arquivo.
    assert_eq!(f(&barra), None);
}

#[test]
fn prazo_vencido_marca_esgotado() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", b"1");
    r.commit("c");
    let prazo = Instant::now() - Duration::from_secs(1);
    let m = materializar_arvore(
        &escopo_de(&r),
        &tudo,
        LIMITE_MATERIALIZACAO_BYTES,
        Some(prazo),
    )
    .unwrap();
    assert!(m.esgotado);
    assert!(m.origens.is_empty());
    assert!(
        m.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "scan.materialization_timeout")
    );
}

#[test]
fn arvore_respeita_limite_total() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", vec![b'x'; 100]);
    r.commit("c");
    let m = materializar_arvore(&escopo_de(&r), &tudo, 10, None).unwrap();
    assert!(m.origens.is_empty());
    assert_eq!(m.nao_verificados.len(), 1);
}

#[test]
fn config_de_ferramenta_aparece_mesmo_que_o_filtro_recuse() {
    let r = RepoTeste::novo();
    r.escrever(".semgrepignore", b"# cfg\n");
    r.escrever("sub/.gitignore", b"nada.py\n");
    r.escrever("a.py", b"1");
    r.escrever("b.go", b"2");
    r.commit("c");
    let so_py = |rel: &str| rel.ends_with(".py");
    let m = materializar_arvore(&escopo_de(&r), &so_py, LIMITE_MATERIALIZACAO_BYTES, None).unwrap();
    let fora = fora_de(&m);
    for e in [".semgrepignore", "sub/.gitignore"] {
        assert!(
            fora.contains(&(Texto::literal(e), "coverage.tool_config_withheld")),
            "{e}: {fora:?}"
        );
        assert!(!m.pasta.path().join(e).exists(), "{e}");
    }
    assert_eq!(fora.len(), 2, "{fora:?}");
    assert!(m.pasta.path().join("a.py").is_file());
    assert!(!m.pasta.path().join("b.go").exists());
}

#[test]
fn conteudo_preparado_no_indice_e_materializado() {
    let r = RepoTeste::novo();
    r.escrever("secret.txt", "SEGREDO preparado");
    r.git(&["add", "secret.txt"]);
    r.escrever("secret.txt", "limpo");
    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    let origem = m
        .origens
        .iter()
        .find(|o| o.local.commit.as_deref() == Some("index"))
        .expect("o blob do índice é materializado");
    assert_eq!(origem.local.grupo, Grupo::Historico);
    assert_eq!(origem.local.arquivo.as_deref(), Some("secret.txt"));
    assert_eq!(
        conteudo(&m, &origem.relativo_na_pasta),
        b"SEGREDO preparado"
    );
}

// Conteúdo maior que um bloco do Gitleaks (100.000 bytes): vai em partes com sobreposição.

/// `n` bytes de linhas numeradas de 39 bytes (todas diferentes).
fn linhas_numeradas(n: usize) -> Vec<u8> {
    let mut s: String = (0..n / 39 + 1)
        .map(|i| format!("linha {i:032}\n"))
        .collect();
    s.truncate(n);
    assert_eq!(s.len(), n);
    s.into_bytes()
}

/// Confere as partes de `original`: cada uma menor que um bloco, o mesmo nome em pastas diferentes, a
/// sobreposição, o começo (linhas e bytes da linha que ficaram antes) e o fim no fim do original.
fn conferir_partes(
    m: &Materializado,
    origens: &[&repoguard::materializar::Origem],
    original: &[u8],
) {
    type Origens<'a> = Vec<&'a repoguard::materializar::Origem>;
    let (inteiras, origens): (Origens, Origens) = origens
        .iter()
        .copied()
        .partition(|o| o.parte.unwrap().inteiro);
    for o in inteiras {
        assert_eq!(conteudo(m, &o.relativo_na_pasta), original);
    }
    assert!(origens.len() > 1, "{origens:?}");
    let (mut fim, mut inicio_anterior) = (0, 0);
    let mut pastas = BTreeSet::new();
    let ids: BTreeSet<u64> = origens.iter().map(|o| o.parte.unwrap().conteudo).collect();
    assert_eq!(ids.len(), 1);
    for (n, o) in origens.iter().enumerate() {
        let parte = o.parte.unwrap();
        let bytes = conteudo(m, &o.relativo_na_pasta);
        assert!(bytes.len() < BLOCO_GITLEAKS_BYTES, "{}", bytes.len());
        assert_eq!(parte.com_cabecalho, n > 0);
        let corpo = if n > 0 {
            bytes.strip_prefix(CABECALHO_DA_PARTE).unwrap()
        } else {
            &bytes
        };
        // O começo sai das linhas e dos bytes que a parte diz ter antes dela.
        let linha: usize = original
            .split_inclusive(|&b| b == b'\n')
            .take(parte.linhas_antes as usize)
            .map(<[u8]>::len)
            .sum();
        let inicio = linha + parte.bytes_antes_na_linha as usize;
        assert_eq!(corpo, &original[inicio..inicio + corpo.len()], "parte {n}");
        assert!(!original[linha..inicio].contains(&b'\n'));
        if n == 0 {
            assert_eq!(inicio, 0);
        } else {
            assert!(inicio > inicio_anterior);
            assert!(
                fim - inicio >= SOBREPOSICAO_BYTES,
                "parte {n}: {}",
                fim - inicio
            );
        }
        inicio_anterior = inicio;
        fim = inicio + corpo.len();
        let (pasta, nome) = o.relativo_na_pasta.rsplit_once('/').unwrap();
        assert!(pastas.insert(pasta.to_string()), "{pasta} repetida");
        assert_eq!(
            nome,
            origens[0].relativo_na_pasta.rsplit_once('/').unwrap().1
        );
    }
    assert_eq!(fim, original.len());
}

#[test]
fn conteudo_maior_que_um_bloco_vai_em_partes_com_sobreposicao() {
    let linhas = linhas_numeradas(300_000);
    let uma_linha: Vec<u8> = (0..1_000_000u32).map(|i| b'a' + (i % 23) as u8).collect();
    let r = RepoTeste::novo();
    r.escrever("linhas.log", &linhas);
    r.escrever("uma.txt", &uma_linha);
    let commit = r.commit("um");
    r.remover("linhas.log");
    r.commit("dois");
    r.escrever("linhas.log", &linhas[1..]);

    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    let solto = origem(&m, Grupo::NaoRastreado, "linhas.log");
    conferir_partes(&m, &solto, &linhas[1..]);
    // Com linhas curtas, todo corte é numa quebra de linha.
    assert!(
        solto
            .iter()
            .all(|o| o.parte.unwrap().bytes_antes_na_linha == 0)
    );
    for o in &solto[..solto.len() - 1] {
        assert!(conteudo(&m, &o.relativo_na_pasta).ends_with(b"\n"));
    }
    conferir_partes(&m, &origem(&m, Grupo::Rastreado, "uma.txt"), &uma_linha);
    let antigo = origem(&m, Grupo::Historico, "linhas.log");
    conferir_partes(&m, &antigo, &linhas);
    assert!(
        antigo
            .iter()
            .all(|o| o.local.commit.as_deref() == Some(commit.as_str()))
    );
    // A cobertura conta arquivos, não partes.
    assert_eq!(m.cobertura.itens_varridos, 3);
}

#[test]
fn so_passa_do_bloco_e_nao_binario_e_partido() {
    let mut nul_na_amostra = linhas_numeradas(200_000);
    nul_na_amostra[8 * 1024 - 1] = 0;
    let mut nul_depois = linhas_numeradas(200_000);
    nul_depois[8 * 1024] = 0;
    let r = RepoTeste::novo();
    r.escrever("cheio.txt", linhas_numeradas(BLOCO_GITLEAKS_BYTES));
    r.escrever("um-a-mais.txt", linhas_numeradas(BLOCO_GITLEAKS_BYTES + 1));
    r.escrever("binario.bin", &nul_na_amostra);
    r.escrever("texto.bin", &nul_depois);
    r.commit("um");
    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    for (nome, original) in [
        ("cheio.txt", linhas_numeradas(BLOCO_GITLEAKS_BYTES)),
        ("binario.bin", nul_na_amostra),
    ] {
        let o = origem(&m, Grupo::Rastreado, nome);
        assert_eq!(o.len(), 1, "{nome}");
        assert_eq!(o[0].parte, None);
        assert_eq!(conteudo(&m, &o[0].relativo_na_pasta), original, "{nome}");
    }
    assert_eq!(origem(&m, Grupo::Rastreado, "um-a-mais.txt").len(), 2);
    assert_eq!(origem(&m, Grupo::Rastreado, "texto.bin").len(), 3);
    assert_eq!(m.cobertura.itens_varridos, 4);
}

/// A cópia em UTF-8 de um UTF-16 grande e a nota grande também vão em partes; o UTF-16 original (tem
/// NUL) vai inteiro.
#[test]
fn utf16_e_note_grandes_vao_em_partes() {
    let texto = linhas_numeradas(150_000);
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(texto.iter().flat_map(|&b| [b, 0]));
    let r = RepoTeste::novo();
    r.escrever("saida.txt", &utf16);
    r.commit("a");
    r.git_entrada(&["notes", "add", "-f", "-F", "-"], &texto);
    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    let origens = origem(&m, Grupo::Rastreado, "saida.txt");
    let (inteiro, copia): (Vec<_>, Vec<_>) = origens.into_iter().partition(|o| o.parte.is_none());
    assert_eq!(inteiro.len(), 1);
    assert_eq!(conteudo(&m, &inteiro[0].relativo_na_pasta), utf16);
    conferir_partes(&m, &copia, &texto);
    let notas: Vec<_> = m
        .origens
        .iter()
        .filter(|o| o.local.grupo == Grupo::Notes)
        .collect();
    assert_eq!(notas.len(), 2);
    assert!(notas[0].parte.unwrap().conteudo != copia[0].parte.unwrap().conteudo);
    assert_eq!(m.cobertura.itens_varridos, 2);
}

/// O limite total conta os bytes do original, não a sobreposição nem o cabeçalho.
#[test]
fn limite_total_nao_conta_a_sobreposicao() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", linhas_numeradas(300_000));
    r.escrever("b.txt", "0123456789");
    let m = materializar(&escopo_de(&r), 300_010).unwrap();
    assert!(
        m.nao_verificados
            .iter()
            .all(|n| n.motivo.chave() != "scan.materialization_limit_tree")
    );
    assert_eq!(origem(&m, Grupo::NaoRastreado, "b.txt").len(), 1);
    assert_eq!(m.cobertura.itens_varridos, 2);
}

// O que o Gitleaks pularia calado: nome neutro, primeira linha neutra, ou dito em `fora`.

/// Nome-base do arquivo materializado da primeira origem de `arquivo` na árvore.
fn nome_na_pasta(m: &Materializado, arquivo: &str) -> String {
    let o = origem(m, Grupo::Rastreado, arquivo);
    o[0].relativo_na_pasta
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn texto_ignorado_pelo_nome_ganha_nome_neutro() {
    let casos = [
        ("web/package-lock.json", "arquivo.txt"),
        ("logo.SVG", "arquivo.txt"),
        ("dados.gz", "arquivo.txt"),
        ("a.tar.yml", "arquivo.yml"),
        ("a.br.tf", "arquivo.tf"),
        ("a.br.nuget.config", "nuget.config"),
        // O nome serve: fica como está.
        ("src/a.txt", "a.txt"),
        ("nuget.config", "nuget.config"),
        ("jquery.md", "jquery.md"),
    ];
    let r = RepoTeste::novo();
    for (rel, _) in casos {
        r.escrever(rel, "x\n");
    }
    r.commit("um");
    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    for (rel, nome) in casos {
        assert_eq!(nome_na_pasta(&m, rel), nome, "{rel}");
    }
    assert!(m.cobertura.fora.is_empty(), "{:?}", m.cobertura.fora);
}

#[test]
fn texto_que_parece_aplicacao_ganha_primeira_linha_neutra() {
    // Cabe num bloco sozinho, mas não com o cabeçalho: duas partes.
    let mut no_limite = b"MZ\n".to_vec();
    no_limite.extend(linhas_numeradas(99_900));
    let mut grande = b"%PDF\n".to_vec();
    grande.extend(linhas_numeradas(150_000));
    let r = RepoTeste::novo();
    r.escrever("pequeno.txt", "%PDF\nx\n");
    r.escrever("no-limite.txt", &no_limite);
    r.escrever("grande.txt", &grande);
    r.commit("um");
    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    let pequeno = origem(&m, Grupo::Rastreado, "pequeno.txt");
    assert_eq!(pequeno.len(), 1);
    assert!(pequeno[0].parte.unwrap().com_cabecalho);
    assert_eq!(
        conteudo(&m, &pequeno[0].relativo_na_pasta),
        [CABECALHO_DA_PARTE, b"%PDF\nx\n"].concat()
    );
    for (nome, original, partes) in [("no-limite.txt", no_limite, 2), ("grande.txt", grande, 2)] {
        let o = origem(&m, Grupo::Rastreado, nome);
        assert_eq!(o.len(), partes, "{nome}");
        for o in o {
            let bytes = conteudo(&m, &o.relativo_na_pasta);
            assert!(bytes.len() < BLOCO_GITLEAKS_BYTES);
            assert!(bytes.starts_with(CABECALHO_DA_PARTE), "{nome}");
            assert!(o.parte.unwrap().com_cabecalho);
        }
        let ultima = origem(&m, Grupo::Rastreado, nome).pop().unwrap();
        assert!(
            original
                .ends_with(&conteudo(&m, &ultima.relativo_na_pasta)[CABECALHO_DA_PARTE.len()..])
        );
    }
    assert_eq!(m.cobertura.itens_varridos, 3);
}

#[test]
fn binario_vai_como_esta_e_o_que_nao_e_varrido_sai_em_fora() {
    let png = b"\x89PNG\0\0x".to_vec();
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend("a=1\n".encode_utf16().flat_map(u16::to_le_bytes));
    let r = RepoTeste::novo();
    r.escrever("a.png", &png);
    r.escrever("sem-extensao", &png);
    r.escrever("u.svg", &utf16);
    r.escrever("go.sum", "x\n");
    r.escrever("sub/go.sum", "y\n");
    r.commit("um");
    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    let o = origem(&m, Grupo::Rastreado, "a.png");
    assert_eq!(nome_na_pasta(&m, "a.png"), "a.png");
    assert_eq!(conteudo(&m, &o[0].relativo_na_pasta), png);
    // O UTF-16 original é binário e mantém o nome; a cópia em UTF-8 é texto e ganha o neutro.
    let nomes: Vec<&str> = origem(&m, Grupo::Rastreado, "u.svg")
        .iter()
        .map(|o| o.relativo_na_pasta.rsplit('/').next().unwrap())
        .collect();
    assert_eq!(nomes, ["arquivo.txt", "u.svg"]);
    assert!(origem(&m, Grupo::Rastreado, "go.sum").is_empty());
    let fora: Vec<(String, &str)> = m
        .cobertura
        .fora
        .iter()
        .map(|f| (f.o_que.em(Idioma::En), f.motivo.chave()))
        .collect();
    assert_eq!(
        fora,
        [
            ("*.png (1 file)".to_string(), "secrets.binary_content"),
            (
                "sem-extensao (1 file)".to_string(),
                "secrets.binary_content"
            ),
            ("go.sum (2 files)".to_string(), "secrets.noisy_kind"),
        ]
    );
    assert_eq!(m.cobertura.itens_varridos, 3);
}

/// As partes de um arquivo da árvore, como `(início no original, bytes da parte sem o cabeçalho)`, para
/// um original numa linha só.
fn trechos_de_uma_linha(m: &Materializado, arquivo: &str) -> Vec<(usize, usize)> {
    origem(m, Grupo::Rastreado, arquivo)
        .iter()
        .filter(|o| !o.parte.unwrap().inteiro)
        .map(|o| {
            let parte = o.parte.unwrap();
            let bytes = conteudo(m, &o.relativo_na_pasta);
            let cabecalho = if parte.com_cabecalho {
                CABECALHO_DA_PARTE.len()
            } else {
                0
            };
            (parte.bytes_antes_na_linha as usize, bytes.len() - cabecalho)
        })
        .collect()
}

fn materializar_um(nome: &str, conteudo: &[u8]) -> (RepoTeste, Materializado) {
    let r = RepoTeste::novo();
    r.escrever(nome, conteudo);
    r.commit("um");
    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    (r, m)
}

/// Numa linha longa as partes são de ~40 KB (o Gitleaks guarda a linha inteira de cada achado), e o
/// corte dentro de um bloco base64 ou hexadecimal cai num múltiplo de 1.024 do começo dele.
#[test]
fn linha_longa_vai_em_partes_menores_e_alinhadas() {
    for (prefixo, c) in [("{\"d\":\"", b'Q'), ("{\"sk_", b'f')] {
        let mut s = prefixo.as_bytes().to_vec();
        s.resize(1_000_000, c);
        let (_r, m) = materializar_um("uma.txt", &s);
        let trechos = trechos_de_uma_linha(&m, "uma.txt");
        let comeco_do_bloco = if c == b'f' { 5 } else { 6 };
        let mut fim_anterior = 0;
        for (i, &(inicio, n)) in trechos.iter().enumerate() {
            // A última parte leva o que sobrou, até um bloco.
            if i + 1 < trechos.len() {
                assert!(n <= 40_000, "{n}");
            }
            if i > 0 {
                assert_eq!((inicio - comeco_do_bloco) % 1_024, 0, "{inicio}");
                assert!(fim_anterior - inicio >= SOBREPOSICAO_BYTES);
            }
            fim_anterior = inicio + n;
            if i + 1 < trechos.len() {
                assert_eq!((fim_anterior - comeco_do_bloco) % 1_024, 0);
            }
        }
        assert_eq!(fim_anterior, s.len());
        assert!(trechos.len() < 60, "{}", trechos.len());
    }
}

/// Um `BEGIN … PRIVATE KEY` sem fim antes do corte: a parte seguinte começa nele. Com um `BEGIN` em
/// cada linha, ou um só no começo, cada passo ainda avança e o número de partes fica pequeno.
#[test]
fn chave_aberta_puxa_o_comeco_da_parte_sem_travar() {
    let begin = format!("-----BEGIN {} KEY-----", "PRIVATE");
    let mut s = vec![b'x'; 300_000];
    s[60_000..60_000 + begin.len()].copy_from_slice(begin.as_bytes());
    let (_r, m) = materializar_um("uma.txt", &s);
    let trechos = trechos_de_uma_linha(&m, "uma.txt");
    assert!(trechos.iter().any(|t| t.0 == 60_000), "{trechos:?}");

    for hostil in [
        format!("{begin}\n").repeat(5_000_000 / (begin.len() + 1)),
        begin.repeat(5_000_000 / begin.len()),
        format!("{begin}{}", "y".repeat(19_000)).repeat(250),
    ] {
        let (_r, m) = materializar_um("hostil.txt", hostil.as_bytes());
        let escritos: usize = m
            .origens
            .iter()
            .map(|o| conteudo(&m, &o.relativo_na_pasta).len())
            .sum();
        assert!(
            m.origens.len() <= hostil.len() / 16_384,
            "{}",
            m.origens.len()
        );
        assert!(escritos <= 6 * hostil.len(), "{escritos}");
    }
}

/// Assinaturas que só ficam no lugar depois do cabeçalho: a linha neutra ganha um `#` a mais.
#[test]
fn cabecalho_cresce_quando_a_parte_ainda_parece_aplicacao() {
    let mut pdf = b"%PDF\n".to_vec();
    pdf.extend(linhas_numeradas(60_000));
    pdf[32_468..32_473].copy_from_slice(b"CD001");
    let (_r, m) = materializar_um("a.txt", &pdf);
    let bytes = conteudo(&m, &m.origens[0].relativo_na_pasta);
    assert_eq!(m.origens.len(), 1);
    assert!(!repoguard::nomes_gitleaks::parece_aplicacao(&bytes));
    assert_eq!(bytes, [b"#", CABECALHO_DA_PARTE, &pdf].concat());
}

#[test]
fn assinaturas_de_aplicacao() {
    use repoguard::nomes_gitleaks::parece_aplicacao;
    for (nome, inicio) in comum::assinaturas() {
        assert!(parece_aplicacao(&inicio), "{nome}");
    }
    for texto in ["", "P", "PK", "PKx", "dex\n", " %PDF", "x = 1\n"] {
        assert!(!parece_aplicacao(texto.as_bytes()), "{texto:?}");
    }
    assert!(!parece_aplicacao(&[b'x'; 40_000]));
}

/// O que parece comprimido ou codificado, e o UTF-32 (a cópia convertida é binária), saem na
/// cobertura.
#[test]
fn conteudo_codificado_sai_em_fora() {
    let utf32: Vec<u8> = [0xFF, 0xFE, 0, 0]
        .into_iter()
        .chain("x=1\n".chars().flat_map(|c| (c as u32).to_le_bytes()))
        .collect();
    let r = RepoTeste::novo();
    r.escrever("doc.pdf", "%PDF-1.4\nx\n");
    r.escrever("u.txt", &utf32);
    r.commit("um");
    r.nota("MZ nota");
    let m = materializar(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES).unwrap();
    let fora: Vec<(String, &str)> = m
        .cobertura
        .fora
        .iter()
        .map(|f| (f.o_que.em(Idioma::En), f.motivo.chave()))
        .collect();
    let motivo = "secrets.encoded_content";
    assert_eq!(
        fora,
        [
            ("*.pdf (1 file)".to_string(), motivo),
            ("*.txt (1 file)".to_string(), motivo),
            ("refs/notes/commits (1 file)".to_string(), motivo),
        ]
    );
}

/// O prazo é conferido entre as partes de um arquivo só.
#[test]
fn prazo_vence_entre_as_partes_de_um_arquivo() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("a.txt"), linhas_numeradas(5_000_000)).unwrap();
    let escopo = Escopo::para_teste(d.path().to_path_buf(), vec!["a.txt".into()], vec![]);
    let todas = materializar(&escopo, LIMITE_MATERIALIZACAO_BYTES)
        .unwrap()
        .origens
        .len();
    for _ in 0..20 {
        let mut orcamento = Duration::from_micros(500);
        loop {
            let m = materializar_ate(
                &escopo,
                LIMITE_MATERIALIZACAO_BYTES,
                Some(Instant::now() + orcamento),
            )
            .unwrap();
            let n = m.origens.len();
            if n > 0 && n < todas {
                assert!(m.esgotado);
                return;
            }
            if n == todas {
                break;
            }
            orcamento = orcamento.mul_f64(1.2);
        }
    }
    panic!("o prazo nunca venceu entre as partes");
}

/// Corte no meio de uma linha: o conteúdo vai também inteiro uma vez, com o mesmo nome e id, sem
/// cabeçalho. Cortes só em quebras de linha, e o que o Gitleaks pularia inteiro, não.
#[test]
fn linha_partida_no_meio_leva_tambem_o_conteudo_inteiro() {
    let uma = vec![b'x'; 300_000];
    let mista = [linhas_numeradas(200_000), vec![b'x'; 300_000]].concat();
    for (nome, c, inteiros) in [
        ("uma.txt", uma.clone(), 1),
        ("mista.txt", mista, 1),
        ("linhas.txt", linhas_numeradas(300_000), 0),
        ("pdf.txt", [&b"%PDF "[..], &uma].concat(), 0),
    ] {
        let (_r, m) = materializar_um(nome, &c);
        let o = origem(&m, Grupo::Rastreado, nome);
        let inteiro: Vec<_> = o.iter().filter(|o| o.parte.unwrap().inteiro).collect();
        assert_eq!(inteiro.len(), inteiros, "{nome}");
        for i in inteiro {
            let p = i.parte.unwrap();
            assert_eq!((p.linhas_antes, p.bytes_antes_na_linha), (0, 0));
            assert!(!p.com_cabecalho);
            assert_eq!(p.conteudo, o[0].parte.unwrap().conteudo);
            assert_eq!(conteudo(&m, &i.relativo_na_pasta), c);
        }
    }
    let r = RepoTeste::novo();
    r.escrever("uma.min.js", &uma);
    r.commit("um");
    let m = materializar(&escopo_de(&r), uma.len() as u64).unwrap();
    assert_eq!(m.cobertura.itens_varridos, 1);
    assert!(m.origens.iter().any(|o| o.parte.unwrap().inteiro));
}

/// O primeiro bloco base64 começa no byte 0 e termina entre o começo da segunda parte e o fim da
/// primeira: o alinhamento volta a medir a corrida desde o começo.
#[test]
fn bloco_no_byte_zero_que_termina_na_sobreposicao() {
    let mut s = vec![b'Q'; 30_000];
    s.push(b' ');
    s.resize(300_000, b'Q');
    let (_r, m) = materializar_um("uma.txt", &s);
    let trechos = trechos_de_uma_linha(&m, "uma.txt");
    assert_eq!(trechos[1].0 % 1_024, 0, "{trechos:?}");
}

/// Em lotes, cada arquivo já é gravado na pasta do seu lote, pelos bytes gravados: a raiz de cada lote só
/// tem as nossas pastas, o número do arquivo continua único no total, e o caminho da origem leva o lote.
#[test]
fn em_lotes_cada_arquivo_e_gravado_na_pasta_do_seu_lote() {
    let r = RepoTeste::novo();
    for i in 0..5 {
        r.escrever(&format!("{i}.txt"), "x".repeat(400));
    }
    r.escrever("grande.txt", "y".repeat(2_500));
    r.escrever(".gitleaksignore", "z\n");
    r.commit("um");
    r.nota("uma nota");
    let m =
        materializar_em_lotes(&escopo_de(&r), LIMITE_MATERIALIZACAO_BYTES, None, 1_000).unwrap();
    let mut bytes = std::collections::BTreeMap::new();
    let mut numeros = BTreeSet::new();
    for o in &m.origens {
        let (lote, resto) = o.relativo_na_pasta.split_once('/').unwrap();
        assert!(lote.bytes().all(|b| b.is_ascii_digit()), "{lote}");
        let mut partes = resto.split('/');
        assert!(["arvore", "historico", "notes"].contains(&partes.next().unwrap()));
        assert!(numeros.insert(partes.next().unwrap().trim_end_matches(".txt").to_string()));
        let n = conteudo(&m, &o.relativo_na_pasta).len();
        bytes
            .entry(lote.to_string())
            .or_insert_with(Vec::new)
            .push(n);
    }
    assert!(bytes.len() > 2, "{bytes:?}");
    for tamanhos in bytes.values() {
        // Um arquivo maior que o lote vai sozinho.
        assert!(
            tamanhos.iter().sum::<usize>() <= 1_000 || tamanhos.len() == 1,
            "{bytes:?}"
        );
    }
    assert_eq!(raiz(&m), bytes.keys().cloned().collect());
}
