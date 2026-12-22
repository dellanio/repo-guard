mod comum;

use comum::{Isolamento, RepoTeste, git_em};
use repoguard::escopo::{
    BlobIntroduzido, Escopo, EstadoHistorico, Historico, LIMITE_BLOB_BYTES, LimiteArvores,
    descobrir_raiz, montar_escopo, montar_escopo_com_limite,
};
use repoguard::i18n::{Idioma, msg};
use repoguard::modelo::Texto;
use repoguard::padroes_proibidos::nunca_ignoravel;
use std::fs;
use std::ops::ControlFlow;
use std::path::Path;

fn sem_ignorados(p: &Path) -> Escopo {
    montar_escopo(p, &[]).expect("montar_escopo deve funcionar")
}

fn historico(e: &Escopo) -> &Historico {
    match &e.historico {
        EstadoHistorico::Completo(h) => h,
        EstadoHistorico::Raso => panic!("esperava histórico completo, veio Raso"),
        EstadoHistorico::SemGit => panic!("esperava histórico completo, veio SemGit"),
    }
}

fn todos_blobs(h: &Historico) -> (Vec<BlobIntroduzido>, Vec<repoguard::modelo::ItemFora>) {
    let mut v = Vec::new();
    let fora = h
        .blobs_introduzidos(&mut |b| {
            v.push(b);
            ControlFlow::Continue(())
        })
        .unwrap();
    (v, fora)
}

fn canon(p: &Path) -> std::path::PathBuf {
    fs::canonicalize(p).unwrap()
}

#[test]
fn escopo_e_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Escopo>();
}

#[test]
fn sem_git_lista_arquivos_e_historico_sem_git() {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir_all(d.path().join("pasta/sub")).unwrap();
    fs::write(d.path().join("a.txt"), "a").unwrap();
    fs::write(d.path().join("pasta/sub/b.txt"), "b").unwrap();
    let e = sem_ignorados(d.path());
    assert!(matches!(e.historico, EstadoHistorico::SemGit));
    assert!(e.rastreados.is_empty());
    assert_eq!(e.nao_rastreados, vec!["a.txt", "pasta/sub/b.txt"]);
    assert_eq!(canon(&e.raiz), canon(d.path()));
    assert_eq!(e.ler("pasta/sub/b.txt").as_deref(), Some(&b"b"[..]));
}

#[test]
fn repo_sem_commits_tem_historico_completo_vazio() {
    let r = RepoTeste::novo();
    r.escrever("novo.txt", "ainda sem commit");
    let e = sem_ignorados(r.caminho());
    let h = historico(&e);
    assert_eq!(h.contagem().commits, 0);
    assert!(h.commits().unwrap().is_empty());
    assert!(h.caminhos_historicos().unwrap().is_empty());
    assert_eq!(e.nao_rastreados, vec!["novo.txt"]);
    assert!(e.rastreados.is_empty());
}

#[test]
fn rastreados_e_nao_rastreados_respeitam_gitignore() {
    let r = RepoTeste::novo();
    r.escrever(".gitignore", "*.log\n");
    r.escrever("a.txt", "a");
    r.commit("primeiro");
    r.escrever("b.txt", "b");
    r.escrever("c.log", "c");
    let e = sem_ignorados(r.caminho());
    assert_eq!(e.rastreados, vec![".gitignore", "a.txt"]);
    assert_eq!(e.nao_rastreados, vec!["b.txt"]);
    assert!(!e.rastreados.iter().any(|c| c == "c.log"));
    assert!(!e.nao_rastreados.iter().any(|c| c == "c.log"));
}

#[test]
fn info_exclude_tambem_vale() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("primeiro");
    fs::create_dir_all(r.caminho().join(".git/info")).unwrap();
    fs::write(r.caminho().join(".git/info/exclude"), "segredo.txt\n").unwrap();
    r.escrever("segredo.txt", "x");
    r.escrever("solto.txt", "y");
    let e = sem_ignorados(r.caminho());
    assert_eq!(e.nao_rastreados, vec!["solto.txt"]);
}

#[test]
fn subpasta_usa_raiz_do_repo() {
    let r = RepoTeste::novo();
    r.escrever("sub/x.txt", "x");
    r.escrever("raiz.txt", "r");
    r.commit("primeiro");
    let pedido = r.caminho().join("sub");
    let e = sem_ignorados(&pedido);
    assert_eq!(canon(&e.raiz), canon(r.caminho()));
    assert_eq!(canon(&e.pedido), canon(&pedido));
    assert_eq!(e.rastreados, vec!["raiz.txt", "sub/x.txt"]);
}

#[test]
fn clone_raso_e_raso() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "1");
    r.commit("um");
    r.escrever("a.txt", "2");
    r.commit("dois");
    let raso = r.clonar_raso();
    let e = sem_ignorados(raso.caminho());
    assert!(matches!(e.historico, EstadoHistorico::Raso));
    assert_eq!(e.rastreados, vec!["a.txt"]);
}

#[test]
fn caminho_apagado_continua_no_historico() {
    let r = RepoTeste::novo();
    r.escrever(".env", "SEGREDO=1");
    r.escrever("a.txt", "a");
    r.commit("com env");
    r.remover(".env");
    r.commit("sem env");
    let e = sem_ignorados(r.caminho());
    assert!(!e.rastreados.iter().any(|c| c == ".env"));
    let h = historico(&e);
    let caminhos = h.caminhos_historicos().unwrap();
    assert!(caminhos.contains(".env"));
    assert!(caminhos.contains("a.txt"));
    assert_eq!(h.contagem().commits, 2);
}

#[test]
fn todas_as_refs_e_tags() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("base");
    r.tag_anotada("v1", "versão um");
    r.git(&["checkout", "-q", "-b", "outra"]);
    r.escrever("b.txt", "b");
    let so_na_outra = r.commit("só na outra");
    r.git(&["checkout", "-q", "main"]);
    let e = sem_ignorados(r.caminho());
    let h = historico(&e);
    let commits = h.commits().unwrap();
    assert!(commits.iter().any(|c| c.id == so_na_outra));
    assert_eq!(commits.len(), 2, "sem repetir commits");
    let c = commits.iter().find(|c| c.id == so_na_outra).unwrap();
    assert_eq!(c.autor_email, "teste@exemplo.invalid");
    assert_eq!(c.committer_email, "teste@exemplo.invalid");
    assert!(c.mensagem.contains("só na outra"));
    let tags = h.tags_anotadas().unwrap();
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0].nome, "v1");
    assert_eq!(
        tags[0].tagger_email.as_deref(),
        Some("teste@exemplo.invalid")
    );
    assert!(tags[0].mensagem.contains("versão um"));
    // O caminho que só existe na outra branch também está no histórico.
    assert!(h.caminhos_historicos().unwrap().contains("b.txt"));
}

#[test]
fn notas_sao_lidas() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    let id = r.commit("base");
    r.nota("transcrição da conversa");
    let e = sem_ignorados(r.caminho());
    let h = historico(&e);
    let notas = h.notas().unwrap();
    assert_eq!(notas.len(), 1);
    assert!(notas[0].texto.contains("transcrição"));
    assert_eq!(notas[0].alvo, id);
    assert_eq!(notas[0].referencia, "refs/notes/commits");
    assert_eq!(h.contagem().notas, 1);
    // Commits de notas não entram em commits().
    assert_eq!(h.commits().unwrap().len(), 1);
}

#[test]
fn blob_grande_fica_fora() {
    let r = RepoTeste::novo();
    let grande = vec![b'a'; 6 * 1024 * 1024];
    assert!(grande.len() as u64 > LIMITE_BLOB_BYTES);
    r.escrever("grande.bin", &grande);
    r.escrever("pequeno.txt", "ok");
    r.commit("grande");
    let e = sem_ignorados(r.caminho());
    assert!(e.fora.iter().any(
        |f| f.o_que == Texto::literal("grande.bin") && f.motivo.chave() == "coverage.too_large"
    ));
    assert!(e.ler("grande.bin").is_none());
    let h = historico(&e);
    let (blobs, fora) = todos_blobs(h);
    assert!(!blobs.iter().any(|b| b.caminho == "grande.bin"));
    assert!(
        blobs
            .iter()
            .any(|b| b.caminho == "pequeno.txt" && b.conteudo == b"ok")
    );
    assert!(fora.iter().any(
        |f| f.o_que == Texto::literal("grande.bin") && f.motivo.chave() == "coverage.too_large"
    ));
}

#[test]
fn blobs_introduzidos_uma_vez_por_par() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "v1");
    let c1 = r.commit("um");
    r.escrever("b.txt", "outro");
    r.commit("dois");
    r.escrever("a.txt", "v2");
    let c3 = r.commit("três");
    // Mesmo conteúdo em outro caminho conta como outro par.
    r.escrever("copia/a.txt", "v2");
    r.commit("quatro");
    let e = sem_ignorados(r.caminho());
    let (blobs, fora) = todos_blobs(historico(&e));
    assert!(fora.is_empty());
    let pares: Vec<(&str, &[u8])> = blobs
        .iter()
        .map(|b| (b.caminho.as_str(), b.conteudo.as_slice()))
        .collect();
    assert_eq!(pares.len(), 4, "{pares:?}");
    let a1 = blobs
        .iter()
        .find(|b| b.caminho == "a.txt" && b.conteudo == b"v1")
        .unwrap();
    assert_eq!(a1.commit, c1);
    let a2 = blobs
        .iter()
        .find(|b| b.caminho == "a.txt" && b.conteudo == b"v2")
        .unwrap();
    assert_eq!(a2.commit, c3);
    assert!(blobs.iter().any(|b| b.caminho == "copia/a.txt"));
}

#[test]
fn blobs_introduzidos_para_no_break() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.escrever("b.txt", "b");
    r.commit("um");
    let e = sem_ignorados(r.caminho());
    let mut n = 0;
    historico(&e)
        .blobs_introduzidos(&mut |_| {
            n += 1;
            ControlFlow::Break(())
        })
        .unwrap();
    assert_eq!(n, 1);
}

#[test]
fn caminho_normalizado_com_barra() {
    let r = RepoTeste::novo();
    r.escrever("pasta/sub/x.txt", "x");
    r.commit("um");
    r.escrever("outra/sub/y.txt", "y");
    let e = sem_ignorados(r.caminho());
    assert_eq!(e.rastreados, vec!["pasta/sub/x.txt"]);
    assert_eq!(e.nao_rastreados, vec!["outra/sub/y.txt"]);
    let h = historico(&e);
    assert!(h.caminhos_historicos().unwrap().contains("pasta/sub/x.txt"));
    let (blobs, _) = todos_blobs(h);
    assert_eq!(blobs[0].caminho, "pasta/sub/x.txt");
    assert_eq!(e.ler("pasta/sub/x.txt").as_deref(), Some(&b"x"[..]));
}

#[test]
fn acentos_e_espacos_no_caminho() {
    let r = RepoTeste::novo();
    r.escrever("pasta com espaço/ação.txt", "x");
    r.commit("um");
    let e = sem_ignorados(r.caminho());
    assert_eq!(e.rastreados, vec!["pasta com espaço/ação.txt"]);
    assert!(
        historico(&e)
            .caminhos_historicos()
            .unwrap()
            .contains("pasta com espaço/ação.txt")
    );
}

#[test]
fn ignorados_saem_do_escopo_e_ficam_visiveis() {
    let r = RepoTeste::novo();
    r.escrever("fixtures/a.txt", "a");
    r.escrever("src/b.txt", "b");
    r.commit("um");
    r.escrever("fixtures/solto.txt", "s");
    let e = montar_escopo(r.caminho(), &["fixtures/**".to_string()]).unwrap();
    assert_eq!(e.rastreados, vec!["src/b.txt"]);
    assert!(e.nao_rastreados.is_empty());
    let h = historico(&e);
    let caminhos = h.caminhos_historicos().unwrap();
    assert!(!caminhos.contains("fixtures/a.txt"));
    assert!(caminhos.contains("src/b.txt"));
    let (blobs, _) = todos_blobs(h);
    assert!(!blobs.iter().any(|b| b.caminho.starts_with("fixtures/")));
    assert_eq!(e.ignorados.len(), 1);
    assert_eq!(e.ignorados[0].glob, "fixtures/**");
    assert!(
        e.ignorados[0]
            .caminhos
            .iter()
            .any(|c| c == "fixtures/a.txt")
    );
    assert!(
        e.ignorados[0]
            .caminhos
            .iter()
            .any(|c| c == "fixtures/solto.txt")
    );
    assert!(e.ignorados[0].nao_ignoraveis.is_empty());
    assert!(e.fora.iter().any(
        |f| f.o_que == Texto::literal("fixtures/**") && f.motivo.chave() == "coverage.ignored"
    ));
}

#[test]
fn ignorados_nao_escondem_rastro_de_agente() {
    let r = RepoTeste::novo();
    r.escrever(".claude/x.json", "{}");
    r.escrever(".env", "A=1");
    r.escrever("a.txt", "a");
    r.commit("um");
    let globs = vec![".claude/**".to_string(), ".env".to_string()];
    let e = montar_escopo(r.caminho(), &globs).unwrap();
    assert!(e.rastreados.iter().any(|c| c == ".claude/x.json"));
    assert!(e.rastreados.iter().any(|c| c == ".env"));
    let h = historico(&e);
    assert!(h.caminhos_historicos().unwrap().contains(".claude/x.json"));
    let (blobs, _) = todos_blobs(h);
    assert!(blobs.iter().any(|b| b.caminho == ".claude/x.json"));
    let ig = e.ignorados.iter().find(|i| i.glob == ".claude/**").unwrap();
    assert!(ig.caminhos.iter().any(|c| c == ".claude/x.json"));
    assert_eq!(ig.nao_ignoraveis, vec![".claude/x.json"]);
}

#[test]
fn padroes_nunca_ignoraveis_basicos() {
    for c in [
        ".claude/x.json",
        "sub/.claude/settings.json",
        ".env",
        "app/.env",
        ".env.local",
        "release.jks",
        "app/upload.keystore",
        "cert.p12",
        "local.properties",
        "app/google-services.json",
        "CLAUDE.md",
        "AGENTS.md",
        ".mcp.json",
        "brain/x.md",
        "docs/superpowers/plano.md",
        "prompt-1.txt",
        "transcript-2.jsonl",
        ".aider.chat.history.md",
        "owner-denylist.yml",
    ] {
        assert!(nunca_ignoravel(c), "{c} deveria ser nunca ignorável");
    }
    for c in [
        "src/main.rs",
        "fixtures/a.txt",
        "sub/brain/x.md",
        "README.md",
    ] {
        assert!(!nunca_ignoravel(c), "{c} não deveria ser nunca ignorável");
    }
}

#[test]
fn repo_bare_e_erro_claro() {
    let d = tempfile::tempdir().unwrap();
    let iso = Isolamento::novo();
    git_em(d.path(), &iso.hooks, &iso.global, &["init", "-q", "--bare"]);
    let r = montar_escopo(d.path(), &[]);
    match r {
        Err(m) => {
            let m = repoguard::i18n::t(repoguard::i18n::Idioma::En, &m);
            assert!(m.contains("bare"), "mensagem: {m}");
        }
        Ok(_) => panic!("repositório bare deveria ser erro"),
    }
}

#[test]
fn ler_nao_sai_da_raiz() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("um");
    let e = sem_ignorados(r.caminho());
    assert!(e.ler("../fora.txt").is_none());
    assert!(e.ler("pasta/../../fora.txt").is_none());
    assert!(e.ler("/etc/passwd").is_none());
    assert!(e.ler("C:/Windows/win.ini").is_none());
    assert!(e.ler("inexistente.txt").is_none());
}

/// Cria um link simbólico; devolve `false` se o sistema não deixar (Windows sem modo desenvolvedor).
fn criar_link(alvo: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(alvo, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(alvo, link).is_ok()
    }
}

#[test]
fn link_simbolico_para_fora_fica_fora_e_nao_e_lido() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("um");
    let externo = tempfile::tempdir().unwrap();
    let alvo = externo.path().join("segredo.txt");
    fs::write(&alvo, "conteúdo de fora").unwrap();
    if !criar_link(&alvo, &r.caminho().join("link.txt")) {
        eprintln!("pulado: o sistema não permite criar link simbólico");
        return;
    }
    if !criar_link(Path::new("a.txt"), &r.caminho().join("link_dentro.txt")) {
        return;
    }
    let e = sem_ignorados(r.caminho());
    assert!(e.nao_rastreados.iter().any(|c| c == "link.txt"));
    assert!(e.ler("link.txt").is_none());
    assert!(e.ler("link_dentro.txt").is_none());
    assert!(
        e.fora.iter().any(|f| f.o_que == Texto::literal("link.txt")
            && f.motivo.chave() == "coverage.symlink_outside")
    );
    // Link para dentro também não é seguido, e isso fica registrado.
    assert_eq!(
        motivos_de(&e, "link_dentro.txt"),
        ["coverage.symlink_not_followed"]
    );
}

#[test]
fn link_simbolico_rastreado_nao_e_seguido() {
    let r = RepoTeste::novo();
    // Cria o link pelo índice, sem depender de permissão de symlink no sistema.
    let alvo = r.git_entrada(&["hash-object", "-w", "--stdin"], b"../../fora/segredo");
    r.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("120000,{alvo},link"),
    ]);
    r.git(&["commit", "-q", "-m", "link"]);
    r.git(&["checkout", "--", "link"]);
    let e = sem_ignorados(r.caminho());
    assert_eq!(e.rastreados, vec!["link"]);
    assert!(e.ler("link").is_none());
    let (blobs, _) = todos_blobs(historico(&e));
    assert!(blobs.is_empty(), "blob de link simbólico não é entregue");
    assert!(
        historico(&e)
            .caminhos_historicos()
            .unwrap()
            .contains("link")
    );
}

#[test]
fn desempenho_com_200_commits() {
    let r = RepoTeste::novo();
    // fast-import monta 200 commits com 20 arquivos cada, em pastas, sem 200 processos.
    let mut s = String::new();
    for i in 1..=200 {
        s.push_str("commit refs/heads/main\n");
        s.push_str(&format!(
            "committer Teste <teste@exemplo.invalid> {} +0000\n",
            1_700_000_000 + i
        ));
        let msg = format!("commit {i}");
        s.push_str(&format!("data {}\n{}\n", msg.len(), msg));
        for f in 0..20 {
            // Só um arquivo muda por commit; os demais repetem o conteúdo.
            let conteudo = if f == i % 20 {
                format!("arquivo {f} versão {i}")
            } else {
                format!("arquivo {f}")
            };
            s.push_str(&format!(
                "M 100644 inline pasta{}/sub/arq{f}.txt\ndata {}\n{}\n",
                f % 4,
                conteudo.len(),
                conteudo
            ));
        }
        s.push('\n');
    }
    r.git_entrada(&["fast-import", "--quiet"], s.as_bytes());
    r.git(&["reset", "-q", "--hard", "main"]);
    let inicio = std::time::Instant::now();
    let e = sem_ignorados(r.caminho());
    let h = historico(&e);
    let commits = h.commits().unwrap();
    let caminhos = h.caminhos_historicos().unwrap();
    let (blobs, _) = todos_blobs(h);
    let tempo = inicio.elapsed();
    eprintln!(
        "desempenho: {} commits, {} caminhos, {} blobs em {:?}",
        commits.len(),
        caminhos.len(),
        blobs.len(),
        tempo
    );
    assert_eq!(commits.len(), 200);
    assert_eq!(h.contagem().commits, 200);
    assert_eq!(caminhos.len(), 20);
    // 20 iniciais + 200 versões novas (uma por commit; o commit 20k reescreve o mesmo arquivo).
    assert!(blobs.len() >= 200 && blobs.len() <= 240, "{}", blobs.len());
}

/// No Windows, junção de pasta não exige privilégio: serve para testar link que sai da raiz.
#[cfg(windows)]
#[test]
fn juncao_para_fora_nao_e_seguida() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("um");
    let externo = tempfile::tempdir().unwrap();
    fs::write(externo.path().join("segredo.txt"), "de fora").unwrap();
    let juncao = r.caminho().join("juncao");
    let ok = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&juncao)
        .arg(externo.path())
        .output()
        .map(|s| s.status.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("pulado: não foi possível criar junção");
        return;
    }
    let e = sem_ignorados(r.caminho());
    assert!(
        !e.nao_rastreados.iter().any(|c| c.starts_with("juncao/")),
        "{:?}",
        e.nao_rastreados
    );
    assert!(e.ler("juncao/segredo.txt").is_none());
    assert!(e.ler("juncao").is_none());
    assert!(e.nao_rastreados.iter().any(|c| c == "juncao"));
    assert!(
        e.fora.iter().any(|f| f.o_que == Texto::literal("juncao")
            && f.motivo.chave() == "coverage.symlink_outside")
    );
}

/// `core.excludesFile` é o mecanismo do excludes global; aqui ele vem da config local do repositório,
/// porque os testes não podem mudar variáveis de ambiente do próprio processo.
#[test]
fn excludes_file_da_config_vale() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("um");
    let externo = tempfile::tempdir().unwrap();
    let arquivo = externo.path().join("ignore-global");
    fs::write(&arquivo, "*.tmp\n").unwrap();
    r.git(&[
        "config",
        "core.excludesFile",
        &arquivo.to_string_lossy().replace('\\', "/"),
    ]);
    r.escrever("x.tmp", "t");
    r.escrever("y.txt", "y");
    let e = sem_ignorados(r.caminho());
    assert_eq!(e.nao_rastreados, vec!["y.txt"]);
}

#[test]
fn ignorado_so_no_historico_tambem_aparece() {
    let r = RepoTeste::novo();
    r.escrever("velho/a.txt", "a");
    r.escrever("b.txt", "b");
    r.commit("um");
    r.remover("velho/a.txt");
    r.commit("dois");
    let e = montar_escopo(r.caminho(), &["velho/**".to_string()]).unwrap();
    assert_eq!(e.ignorados[0].caminhos, vec!["velho/a.txt"]);
    assert!(e.fora.iter().any(|f| f.o_que == Texto::literal("velho/**")));
    assert!(
        !historico(&e)
            .caminhos_historicos()
            .unwrap()
            .contains("velho/a.txt")
    );
}

#[test]
fn arquivo_grande_nao_rastreado_fica_fora() {
    let r = RepoTeste::novo();
    r.escrever("grande.dat", vec![0u8; (LIMITE_BLOB_BYTES + 1) as usize]);
    let e = sem_ignorados(r.caminho());
    assert_eq!(e.nao_rastreados, vec!["grande.dat"]);
    assert!(e.fora.iter().any(
        |f| f.o_que == Texto::literal("grande.dat") && f.motivo.chave() == "coverage.too_large"
    ));
    assert!(e.ler("grande.dat").is_none());
}

#[test]
fn nota_grande_fica_fora() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("base");
    let externo = tempfile::tempdir().unwrap();
    let arquivo = externo.path().join("nota.txt");
    fs::write(&arquivo, vec![b'n'; 6 * 1024 * 1024]).unwrap();
    r.git(&[
        "notes",
        "add",
        "-f",
        "-F",
        &arquivo.to_string_lossy(),
        "HEAD",
    ]);
    let e = sem_ignorados(r.caminho());
    let h = historico(&e);
    assert!(h.notas().unwrap().is_empty());
    assert!(
        e.fora.iter().any(
            |f| f.o_que.em(Idioma::En).starts_with("refs/notes/commits:")
                && f.motivo.chave() == "history.note_too_large"
        ),
        "{:?}",
        e.fora
    );
}

#[test]
fn tag_para_arvore_e_ref_para_blob_sao_varridas() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("base");
    let blob_arvore = r.git_entrada(&["hash-object", "-w", "--stdin"], b"segredo na arvore");
    let arvore = r.git_entrada(
        &["mktree"],
        format!("100644 blob {blob_arvore}\tsolto.txt\n").as_bytes(),
    );
    r.git(&["tag", "-a", "t", "-m", "tag de árvore", &arvore]);
    let blob = r.git_entrada(&["hash-object", "-w", "--stdin"], b"segredo no blob");
    r.git(&["update-ref", "refs/tags/b", &blob]);
    let e = sem_ignorados(r.caminho());
    let h = historico(&e);
    assert!(h.caminhos_historicos().unwrap().contains("solto.txt"));
    let (blobs, fora) = todos_blobs(h);
    assert!(fora.is_empty(), "{fora:?}");
    let da_arvore = blobs.iter().find(|b| b.caminho == "solto.txt").unwrap();
    assert_eq!(da_arvore.conteudo, b"segredo na arvore");
    assert_eq!(da_arvore.commit, "refs/tags/t");
    let do_blob = blobs.iter().find(|b| b.caminho == "refs/tags/b").unwrap();
    assert_eq!(do_blob.conteudo, b"segredo no blob");
    assert!(h.tags_anotadas().unwrap().iter().any(|t| t.nome == "t"));
    assert_eq!(h.commits().unwrap().len(), 1);
}

#[test]
fn ref_quebrada_fica_fora_e_varredura_continua() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    let id = r.commit("base");
    r.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/nao-existe",
    ]);
    let e = sem_ignorados(r.caminho());
    assert!(
        e.fora
            .iter()
            .any(|f| f.o_que == Texto::literal("refs/remotes/origin/HEAD")
                && f.motivo.chave() == "history.broken_ref"),
        "{:?}",
        e.fora
    );
    let h = historico(&e);
    let commits = h.commits().unwrap();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].id, id);
    assert!(h.tags_anotadas().unwrap().is_empty());
    assert!(h.caminhos_historicos().unwrap().contains("a.txt"));
}

#[test]
fn repo_sem_commits_nao_tem_ref_quebrada() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    let e = sem_ignorados(r.caminho());
    assert!(e.fora.is_empty(), "{:?}", e.fora);
}

fn link_no_indice(r: &RepoTeste, nome: &str, alvo: &str) {
    let hash = r.git_entrada(&["hash-object", "-w", "--stdin"], alvo.as_bytes());
    r.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("120000,{hash},{nome}"),
    ]);
    r.git(&["commit", "-q", "-m", "link"]);
}

/// As chaves dos motivos de `nome` em `cobertura.fora`.
fn motivos_de(e: &Escopo, nome: &str) -> Vec<&'static str> {
    e.fora
        .iter()
        .filter(|f| f.o_que == Texto::literal(nome))
        .map(|f| f.motivo.chave())
        .collect()
}

#[test]
fn link_do_indice_e_registrado_na_cobertura() {
    let r = RepoTeste::novo();
    r.git(&["config", "core.symlinks", "false"]);
    r.escrever("sub/a.txt", "x\n");
    r.commit("base");
    link_no_indice(&r, "dentro", "sub/a.txt");
    link_no_indice(&r, "sub/sai", "../../fora.txt");
    link_no_indice(&r, "abs", "/etc/passwd");
    link_no_indice(&r, "unidade", "C:/x");
    let e = sem_ignorados(r.caminho());
    assert_eq!(motivos_de(&e, "dentro"), ["coverage.symlink_not_followed"]);
    let fora = "coverage.symlink_outside";
    assert_eq!(motivos_de(&e, "sub/sai"), [fora]);
    assert_eq!(motivos_de(&e, "abs"), [fora]);
    assert_eq!(motivos_de(&e, "unidade"), [fora]);
    assert!(e.ler("dentro").is_none());
}

#[test]
fn link_no_indice_e_no_disco_sem_duplicar() {
    let base = tempfile::tempdir().unwrap();
    let r = RepoTeste::novo();
    r.escrever("README.md", "x\n");
    r.commit("base");
    link_no_indice(&r, "atalho", "../fora/segredo.txt");
    let destino = base.path().join("alvo.txt");
    fs::write(&destino, "x").unwrap();
    let _ = fs::remove_file(r.caminho().join("atalho"));
    let caminho = r.caminho().join("atalho");
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_file(&destino, &caminho);
    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(&destino, &caminho);
    if let Err(err) = res {
        if cfg!(windows) && err.raw_os_error() == Some(1314) {
            eprintln!("teste ignorado: sem privilégio para link simbólico (os error 1314)");
            return;
        }
        panic!("falha ao criar link: {err}");
    }
    let e = sem_ignorados(r.caminho());
    assert_eq!(motivos_de(&e, "atalho"), ["coverage.symlink_outside"]);
}

#[test]
fn link_de_pasta_para_dentro_fica_fora_como_nao_seguido() {
    let r = RepoTeste::novo();
    r.escrever("sub/a.txt", "a");
    r.commit("um");
    if !comum::link_pasta(&r.caminho().join("sub"), &r.caminho().join("atalho")) {
        return;
    }
    let e = sem_ignorados(r.caminho());
    assert_eq!(
        motivos_de(&e, "atalho"),
        ["coverage.symlink_not_followed"],
        "{:?}",
        e.fora
    );
    assert!(e.ler("atalho/a.txt").is_none());
}

#[test]
fn pasta_pai_ligada_fica_fora_e_nao_e_medida() {
    let r = RepoTeste::novo();
    r.escrever("dir/grande.bin", "pequeno no commit");
    r.escrever("b.txt", "b");
    r.commit("um");
    fs::remove_dir_all(r.caminho().join("dir")).unwrap();
    let externo = tempfile::tempdir().unwrap();
    let grande = vec![b'x'; LIMITE_BLOB_BYTES as usize + 1];
    fs::write(externo.path().join("grande.bin"), &grande).unwrap();
    if !comum::link_pasta(externo.path(), &r.caminho().join("dir")) {
        return;
    }
    let e = sem_ignorados(r.caminho());
    assert_eq!(
        motivos_de(&e, "dir/grande.bin"),
        ["coverage.through_symlink"],
        "{:?}",
        e.fora
    );
    assert!(e.ler("dir/grande.bin").is_none());
    assert_eq!(
        e.metadados("dir/grande.bin")
            .err()
            .map(|m| m.motivo().chave()),
        Some("coverage.through_symlink")
    );
    assert!(e.metadados("b.txt").is_ok());
}

#[test]
fn rastreado_apagado_do_disco_fica_fora() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.escrever("b.txt", "b");
    r.commit("um");
    r.remover("a.txt");
    let e = sem_ignorados(r.caminho());
    assert_eq!(motivos_de(&e, "a.txt"), ["coverage.missing_from_worktree"]);
    assert!(motivos_de(&e, "b.txt").is_empty());
}

#[test]
fn repo_aninhado_ignorado_aparece_nos_ignorados() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("um");
    let aninhado = r.caminho().join("vendor").join("lib");
    fs::create_dir_all(&aninhado).unwrap();
    let iso = Isolamento::novo();
    git_em(&aninhado, &iso.hooks, &iso.global, &["init", "-q"]);
    fs::write(aninhado.join("x.txt"), "x").unwrap();
    let e = montar_escopo(r.caminho(), &["vendor/**".to_string()]).unwrap();
    assert!(
        !e.fora
            .iter()
            .any(|f| f.o_que == Texto::literal("vendor/lib")),
        "ignorado não fica em fora: {:?}",
        e.fora
    );
    assert_eq!(e.ignorados.len(), 1);
    assert!(
        e.ignorados[0].caminhos.iter().any(|c| c == "vendor/lib"),
        "{:?}",
        e.ignorados
    );
    assert!(
        e.fora
            .iter()
            .any(|f| f.o_que == Texto::literal("vendor/**")
                && f.motivo.chave() == "coverage.ignored")
    );
}

#[test]
fn entrada_esparsa_do_indice_fica_fora() {
    let r = RepoTeste::novo();
    r.escrever("a/x.txt", "x");
    r.escrever("b/y.txt", "y");
    r.commit("um");
    r.git(&["sparse-checkout", "init", "--cone", "--sparse-index"]);
    r.git(&["sparse-checkout", "set", "a"]);
    let e = sem_ignorados(r.caminho());
    let esparsas: Vec<_> = e
        .fora
        .iter()
        .filter(|f| f.motivo.chave() == "coverage.sparse_entry")
        .collect();
    if esparsas.is_empty() && e.rastreados.iter().any(|c| c == "b/y.txt") {
        eprintln!("teste ignorado: o git não gravou índice esparso");
        return;
    }
    assert!(
        esparsas
            .iter()
            .any(|f| f.o_que.em(Idioma::En).trim_end_matches('/') == "b"),
        "{:?}",
        e.fora
    );
}

#[cfg(unix)]
#[test]
fn arquivo_especial_fica_fora() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("um");
    let ok = std::process::Command::new("mkfifo")
        .arg(r.caminho().join("fila"))
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("teste ignorado: mkfifo indisponível");
        return;
    }
    let e = sem_ignorados(r.caminho());
    assert_eq!(
        motivos_de(&e, "fila"),
        ["coverage.special_file"],
        "{:?}",
        e.fora
    );

    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("a.txt"), "a").unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(d.path().join("fila"))
            .status()
            .unwrap()
            .success()
    );
    let e = sem_ignorados(d.path());
    assert_eq!(
        motivos_de(&e, "fila"),
        ["coverage.special_file"],
        "{:?}",
        e.fora
    );
}

#[cfg(windows)]
#[test]
fn caminho_invalido_no_windows_fica_fora() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("um");
    let hash = r.git_entrada(&["hash-object", "-w", "--stdin"], b"x");
    let iso = Isolamento::novo();
    let saida = std::process::Command::new("git")
        .current_dir(r.caminho())
        .args([
            "-c",
            "core.protectNTFS=false",
            "update-index",
            "--add",
            "--cacheinfo",
        ])
        .arg(format!("100644,{hash},dois:pontos.txt"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", &iso.global)
        .output()
        .unwrap();
    if !saida.status.success() {
        eprintln!("teste ignorado: o git recusou o caminho");
        return;
    }
    let e = sem_ignorados(r.caminho());
    assert_eq!(
        motivos_de(&e, "dois:pontos.txt"),
        ["coverage.invalid_path"],
        "{:?}",
        e.fora
    );
}

#[test]
fn para_teste_monta_escopo_sem_git_e_le_arquivos() {
    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join("a.txt"), "oi").unwrap();
    let e = Escopo::para_teste(
        t.path().to_path_buf(),
        vec!["a.txt".into()],
        vec!["b.txt".into()],
    );
    assert!(matches!(e.historico, EstadoHistorico::SemGit));
    assert_eq!(e.pedido, e.raiz);
    assert_eq!(e.ler("a.txt").as_deref(), Some(&b"oi"[..]));
    assert_eq!(e.ler("b.txt"), None);
    assert!(e.fora.is_empty() && e.ignorados.is_empty());
}

#[test]
fn ler_sem_seguir_trata_ausente_limite_e_caminho_invalido() {
    use repoguard::escopo::{ErroLeitura, ler_sem_seguir};
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("d")).unwrap();
    fs::write(t.path().join("d/a.txt"), "12345").unwrap();
    let raiz = t.path();
    assert_eq!(
        ler_sem_seguir(raiz, "d/a.txt", 5).unwrap().as_deref(),
        Some(&b"12345"[..])
    );
    assert!(matches!(
        ler_sem_seguir(raiz, "d/a.txt", 4),
        Err(ErroLeitura::AcimaDoLimite)
    ));
    assert!(ler_sem_seguir(raiz, "d/nao.txt", 5).unwrap().is_none());
    assert!(ler_sem_seguir(raiz, "d/a.txt/x", 5).unwrap().is_none());
    assert!(matches!(
        ler_sem_seguir(raiz, "../a.txt", 5),
        Err(ErroLeitura::CaminhoInvalido)
    ));
    assert!(matches!(
        ler_sem_seguir(raiz, "d", 5),
        Err(ErroLeitura::Link)
    ));
}

// ---- conteúdo preparado no índice ----

/// Os blobs que vieram do índice, como `(caminho, conteúdo)`.
fn do_indice(e: &Escopo) -> Vec<(String, String)> {
    todos_blobs(historico(e))
        .0
        .into_iter()
        .filter(|b| b.commit == "index")
        .map(|b| {
            (
                b.caminho,
                String::from_utf8_lossy(&b.conteudo).into_owned(),
            )
        })
        .collect()
}

#[test]
fn conteudo_preparado_e_entregue_mesmo_limpo_no_disco() {
    let r = RepoTeste::novo();
    r.escrever("secret.txt", "SEGREDO preparado");
    r.git(&["add", "secret.txt"]);
    r.escrever("secret.txt", "limpo");
    let e = sem_ignorados(r.caminho());
    assert_eq!(
        do_indice(&e),
        vec![("secret.txt".to_string(), "SEGREDO preparado".to_string())]
    );
}

#[test]
fn conteudo_preparado_de_arquivo_apagado_e_entregue() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("base");
    r.escrever("novo.txt", "SEGREDO novo");
    r.git(&["add", "novo.txt"]);
    r.remover("novo.txt");
    let e = sem_ignorados(r.caminho());
    assert_eq!(
        do_indice(&e),
        vec![("novo.txt".to_string(), "SEGREDO novo".to_string())]
    );
}

#[test]
fn estagios_de_conflito_sao_entregues() {
    let r = RepoTeste::novo();
    r.escrever("c.txt", "resolvido no disco");
    let um = r.git_entrada(&["hash-object", "-w", "--stdin"], b"lado um");
    let dois = r.git_entrada(&["hash-object", "-w", "--stdin"], b"lado dois");
    let info = format!("100644 {um} 2\tc.txt\n100644 {dois} 3\tc.txt\n");
    r.git_entrada(&["update-index", "--index-info"], info.as_bytes());
    let e = sem_ignorados(r.caminho());
    let mut lados: Vec<String> = do_indice(&e).into_iter().map(|(_, c)| c).collect();
    lados.sort();
    assert_eq!(lados, vec!["lado dois", "lado um"]);
}

#[test]
fn repo_limpo_ou_ja_no_historico_nao_entrega_nada_do_indice() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "um\ndois\n");
    r.escrever("b.txt", "b");
    r.commit("base");
    assert!(do_indice(&sem_ignorados(r.caminho())).is_empty());
    // Como um checkout com CRLF: o disco difere, mas o blob já veio do commit.
    r.escrever("a.txt", "um\r\ndois\r\n");
    assert!(do_indice(&sem_ignorados(r.caminho())).is_empty());
}

#[test]
fn indice_respeita_ignorados_e_limite() {
    let r = RepoTeste::novo();
    r.escrever("fora/x.txt", "preparado");
    r.escrever("grande.bin", vec![b'a'; 6 * 1024 * 1024]);
    r.git(&["add", "-A"]);
    r.escrever("fora/x.txt", "limpo");
    r.escrever("grande.bin", "pequeno");
    let e = montar_escopo(r.caminho(), &["fora/**".to_string()]).unwrap();
    let (blobs, fora) = todos_blobs(historico(&e));
    assert!(blobs.is_empty(), "{:?}", blobs.iter().map(|b| &b.caminho).collect::<Vec<_>>());
    assert!(
        fora.iter()
            .any(|f| f.o_que == Texto::Literal("grande.bin".to_string()))
    );
}

#[test]
fn blob_do_indice_ausente_vai_para_fora() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("base");
    let falso = "0123456789012345678901234567890123456789";
    r.git(&["update-index", "--add", "--cacheinfo", &format!("100644,{falso},sumiu.txt")]);
    r.escrever("intencao.txt", "x");
    r.git(&["add", "-N", "intencao.txt"]);
    let e = sem_ignorados(r.caminho());
    let (_, fora) = todos_blobs(historico(&e));
    for nome in ["sumiu.txt", "intencao.txt"] {
        assert!(
            fora.iter()
                .any(|f| f.o_que == Texto::Literal(nome.to_string())),
            "{nome}: {fora:?}"
        );
    }
}

#[test]
fn clone_raso_lista_o_preparado_que_nao_foi_avaliado() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "1");
    r.commit("um");
    r.escrever("a.txt", "2");
    r.commit("dois");
    let raso = r.clonar_raso();
    raso.escrever("a.txt", "preparado");
    raso.git(&["add", "a.txt"]);
    raso.escrever("a.txt", "limpo");
    let e = sem_ignorados(raso.caminho());
    assert!(
        e.fora
            .iter()
            .any(|f| f.o_que == Texto::Literal("a.txt".to_string())),
        "{:?}",
        e.fora
    );
}

// ---- bomba de árvores ----

/// Cria `refs/heads/bomba`: `niveis` árvores, cada uma com 10 entradas iguais apontando para a anterior.
fn bomba(r: &RepoTeste, niveis: usize) -> String {
    let mut id = r.git_entrada(&["hash-object", "-w", "--stdin"], b"folha");
    let mut tipo = ("100644", "blob");
    for _ in 0..niveis {
        let linhas: String = (0..10)
            .map(|i| format!("{} {} {id}\te{i}\n", tipo.0, tipo.1))
            .collect();
        id = r.git_entrada(&["mktree"], linhas.as_bytes());
        tipo = ("040000", "tree");
    }
    id
}

fn limite_de_teste() -> LimiteArvores {
    LimiteArvores {
        entradas: 1_000,
        bytes: 1 << 30,
        profundidade: 64,
    }
}

#[test]
fn bomba_de_arvores_vira_historico_nao_verificado() {
    let r = RepoTeste::novo();
    let arvore = bomba(&r, 4);
    let commit = r.git(&["commit-tree", &arvore, "-m", "bomba"]);
    r.git(&["update-ref", "refs/heads/bomba", &commit]);
    let e = montar_escopo_com_limite(r.caminho(), &[], limite_de_teste()).unwrap();
    let h = historico(&e);
    let erro = h.caminhos_historicos().unwrap_err();
    assert_eq!(erro, msg::history_tree_limit());
    assert_eq!(
        h.blobs_introduzidos(&mut |_| ControlFlow::Continue(()))
            .unwrap_err(),
        msg::history_tree_limit()
    );
    assert!(e.fora.iter().any(|f| f.motivo == msg::history_tree_limit()));
}

#[test]
fn bomba_de_arvores_com_ignorados_nao_derruba_a_varredura() {
    let r = RepoTeste::novo();
    let arvore = bomba(&r, 4);
    let commit = r.git(&["commit-tree", &arvore, "-m", "bomba"]);
    r.git(&["update-ref", "refs/heads/bomba", &commit]);
    let globs = ["x/**".to_string()];
    let e = montar_escopo_com_limite(r.caminho(), &globs, limite_de_teste()).unwrap();
    assert!(e.fora.iter().any(|f| f.motivo == msg::history_tree_limit()));
}

#[test]
fn limites_de_bytes_e_profundidade_das_arvores() {
    let r = RepoTeste::novo();
    r.escrever("um/dois/tres/quatro.txt", "x");
    r.commit("base");
    for limite in [
        LimiteArvores {
            entradas: 1_000,
            bytes: 100,
            profundidade: 64,
        },
        LimiteArvores {
            entradas: 1_000,
            bytes: 1 << 30,
            profundidade: 2,
        },
    ] {
        let e = montar_escopo_com_limite(r.caminho(), &[], limite).unwrap();
        assert!(historico(&e).caminhos_historicos().is_err(), "{limite:?}");
    }
    let e = sem_ignorados(r.caminho());
    assert!(historico(&e).caminhos_historicos().is_ok());
}

#[test]
fn bomba_de_arvores_nas_notas_vira_nao_verificado() {
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("base");
    let arvore = bomba(&r, 4);
    let commit = r.git(&["commit-tree", &arvore, "-m", "notas"]);
    r.git(&["update-ref", "refs/notes/commits", &commit]);
    let e = montar_escopo_com_limite(r.caminho(), &[], limite_de_teste()).unwrap();
    assert_eq!(historico(&e).notas().unwrap_err(), msg::history_tree_limit());
    assert!(e.fora.iter().any(|f| f.motivo == msg::history_tree_limit()));
}

// ---- configuração do repositório avaliado ----

#[test]
fn core_worktree_para_outra_pasta_e_erro() {
    let outra = tempfile::tempdir().unwrap();
    fs::write(outra.path().join("limpo.txt"), "x").unwrap();
    let r = RepoTeste::novo();
    r.escrever("a.txt", "a");
    r.commit("base");
    let destino = outra.path().to_string_lossy().replace('\\', "/");
    r.git(&["config", "core.worktree", &destino]);
    assert!(montar_escopo(r.caminho(), &[]).is_err());
    assert!(descobrir_raiz(r.caminho()).is_err());
}

#[test]
fn core_worktree_para_pasta_acima_e_erro() {
    // O repositório fica dentro de uma pasta de quem roda, para a pasta de cima também ser dele.
    let r = RepoTeste::novo();
    r.git(&["init", "-q", "interno"]);
    r.git(&["-C", "interno", "config", "core.worktree", "../.."]);
    let interno = r.caminho().join("interno");
    assert!(montar_escopo(&interno, &[]).is_err());
    assert!(descobrir_raiz(&interno).is_err());
}

#[test]
fn worktree_ligada_e_submodulo_continuam_valendo() {
    let r = RepoTeste::novo();
    r.escrever("sub/a.txt", "a");
    r.commit("base");
    let t = tempfile::tempdir().unwrap();
    let ligada = t.path().join("ligada");
    r.git(&["worktree", "add", "-q", &ligada.to_string_lossy()]);
    let e = sem_ignorados(&ligada.join("sub"));
    assert_eq!(canon(&e.raiz), canon(&ligada));

    let lib = RepoTeste::novo();
    lib.escrever("x.txt", "x");
    lib.commit("lib");
    r.git(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        &lib.caminho().to_string_lossy(),
        "mod",
    ]);
    let e = sem_ignorados(&r.caminho().join("mod"));
    assert_eq!(canon(&e.raiz), canon(&r.caminho().join("mod")));
}
