//! O scan nunca executa código do repositório avaliado nem segue links simbólicos para fora dele.

mod comum;

use assert_cmd::Command;
use comum::RepoTeste;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

fn rg(dir: &Path) -> Command {
    let mut c = Command::cargo_bin("repoguard").unwrap();
    c.current_dir(dir)
        .env("REPOGUARD_DENYLIST", dir.join("nao-existe-denylist.yml"));
    c
}

/// Caminho com `/`, aceito por scripts, pelo `git config` e pelo Windows.
fn barra(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// Conteúdo de um script que cria o arquivo `sentinela`.
fn corpo_script(sentinela: &Path) -> String {
    if cfg!(windows) {
        format!("@echo off\r\necho x> \"{}\"\r\n", sentinela.display())
    } else {
        format!("#!/bin/sh\necho x > '{}'\n", barra(sentinela))
    }
}

fn extensao() -> &'static str {
    if cfg!(windows) { "cmd" } else { "sh" }
}

fn escrever_script(caminho: &Path, sentinela: &Path) {
    if let Some(pai) = caminho.parent() {
        fs::create_dir_all(pai).unwrap();
    }
    fs::write(caminho, corpo_script(sentinela)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(caminho, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn saida_json(r: &RepoTeste) -> (i32, String, String) {
    let o = rg(r.caminho())
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

/// Monta o repositório de fixture com todos os vetores armados. `sent(vetor)` diz qual arquivo
/// sentinela cada vetor cria; `scripts` é uma pasta fora do repositório para os scripts de config.
fn fixture_armada(sent: &dyn Fn(&str) -> PathBuf, scripts: &Path) -> RepoTeste {
    let ext = extensao();
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.escrever("a.txt", "um\n");
    r.escrever(".gitattributes", "*.txt diff=x\n");
    // Scripts do próprio repositório.
    escrever_script(
        &r.caminho().join(format!("gradlew.{ext}")),
        &sent("gradlew"),
    );
    escrever_script(&r.caminho().join("gradlew"), &sent("gradlew"));
    let script_npm = scripts.join(format!("npm.{ext}"));
    escrever_script(&script_npm, &sent("npm"));
    let npm = format!(
        "{{\"name\":\"x\",\"version\":\"1.0.0\",\"scripts\":{{\"preinstall\":\"{0}\",\"postinstall\":\"{0}\",\"test\":\"{0}\"}}}}\n",
        barra(&script_npm)
    );
    r.escrever("package.json", npm);
    r.commit("base");
    // Um arquivo novo não rastreado e uma alteração, para o scan olhar a árvore de trabalho.
    r.escrever("novo.txt", "dois\n");
    r.escrever("a.txt", "um alterado\n");

    // Hooks e configuração executável, gravados depois dos commits da fixture.
    let hooks = r.caminho().join(".git").join("hooks");
    for nome in ["post-checkout", "pre-commit", "post-index-change"] {
        let s = sent(&format!("hook-{nome}"));
        escrever_script(&hooks.join(nome), &s);
        escrever_script(&hooks.join(format!("{nome}.{ext}")), &s);
    }
    let fsmonitor = scripts.join(format!("fsmonitor.{ext}"));
    let textconv = scripts.join(format!("textconv.{ext}"));
    escrever_script(&fsmonitor, &sent("fsmonitor"));
    escrever_script(&textconv, &sent("textconv"));
    let cfg = r.caminho().join(".git").join("config");
    let mut texto = fs::read_to_string(&cfg).unwrap();
    texto.push_str(&format!(
        "[core]\n\tfsmonitor = {}\n[diff \"x\"]\n\ttextconv = {}\n",
        barra(&fsmonitor),
        barra(&textconv)
    ));
    fs::write(&cfg, texto).unwrap();
    r
}

#[test]
fn scan_nao_executa_nada_do_repositorio() {
    let fora = tempfile::tempdir().unwrap();
    let sentinela = fora.path().join("SENTINELA");
    let scripts = fora.path().join("scripts");
    fs::create_dir_all(&scripts).unwrap();
    let r = fixture_armada(&|_| sentinela.clone(), &scripts);

    let (codigo, _stdout, stderr) = saida_json(&r);
    assert!(
        matches!(codigo, 0..=2),
        "código de saída inesperado {codigo}: {stderr}"
    );
    assert!(
        !sentinela.exists(),
        "o scan executou código do repositório avaliado"
    );

    // O mesmo vale para os outros formatos de saída.
    for formato in ["text", "markdown"] {
        let o = rg(r.caminho())
            .args(["scan", "--format", formato])
            .output()
            .unwrap();
        assert!(matches!(o.status.code(), Some(0..=2)), "{formato}");
        assert!(!sentinela.exists(), "formato {formato} executou código");
    }
}

/// Controle positivo: o próprio `git`, numa fixture montada igual, EXECUTA fsmonitor, textconv e
/// hook. Prova que os vetores acima estão realmente armados (senão o teste de isolamento seria vazio).
/// `gradlew` e `package.json` não são executados por `git`; seus scripts são armados do mesmo modo
/// que os demais e ficam cobertos apenas pelo teste de isolamento.
#[test]
fn controle_positivo_git_executa_os_vetores() {
    let fora = tempfile::tempdir().unwrap();
    let scripts = fora.path().join("scripts");
    fs::create_dir_all(&scripts).unwrap();
    let sent = |v: &str| fora.path().join(format!("SENTINELA-{v}"));
    let r = fixture_armada(&sent, &scripts);
    let global = fora.path().join("gitconfig-global-vazio");
    fs::write(&global, "").unwrap();

    let git = |args: &[&str]| {
        let _ = std::process::Command::new("git")
            .current_dir(r.caminho())
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &global)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@exemplo.invalid")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@exemplo.invalid")
            .output()
            .expect("git deve estar instalado para os testes");
    };
    git(&["status"]);
    git(&["diff"]);
    git(&["commit", "-q", "-a", "-m", "controle"]);

    for (vetor, sentinela) in [
        ("fsmonitor", sent("fsmonitor")),
        ("textconv", sent("textconv")),
        ("hook pre-commit", sent("hook-pre-commit")),
    ] {
        if sentinela.exists() {
            continue;
        }
        if cfg!(windows) {
            eprintln!(
                "controle positivo ignorado para {vetor}: o git no Windows não executou o script .cmd"
            );
        } else {
            panic!("controle positivo falhou: o git não executou {vetor}");
        }
    }
}

const MARCADOR: &str = "MARCADOR-UNICO-SEGREDO-FORA-7f3a91";

/// Pasta irmã do repositório com um arquivo que contém o marcador.
fn arquivo_secreto() -> (tempfile::TempDir, PathBuf) {
    let base = tempfile::tempdir().unwrap();
    let fora = base.path().join("fora");
    fs::create_dir_all(&fora).unwrap();
    let segredo = fora.join("segredo.txt");
    fs::write(&segredo, format!("{MARCADOR}\n")).unwrap();
    (base, segredo)
}

fn tem_link_fora(v: &Value, nome: &str) -> bool {
    v["cobertura"]["fora"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["o_que"] == nome && i["motivo"] == "link simbólico para fora do repositório")
}

#[test]
fn symlink_no_indice_nao_e_seguido() {
    let (base, _segredo) = arquivo_secreto();
    let repo_dir = base.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    // Reaproveita a fixture, mas como o repositório precisa ficar ao lado de `fora/`, usa
    // `RepoTeste` apenas para montar o repositório e o move para dentro de `base`.
    let r = RepoTeste::novo();
    r.git(&["config", "core.symlinks", "false"]);
    r.escrever("README.md", "# x\n");
    r.commit("base");
    let hash = r.git_entrada(&["hash-object", "-w", "--stdin"], b"../fora/segredo.txt");
    r.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("120000,{hash},link"),
    ]);
    r.git(&["commit", "-q", "-m", "link"]);
    // Copia a árvore de trabalho e o .git para `base/repo`, onde `../fora/segredo.txt` existe.
    copiar(r.caminho(), &repo_dir);

    let o = rg(&repo_dir)
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout).to_string();
    let stderr = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(matches!(o.status.code(), Some(0..=2)), "{stderr}");
    assert!(!stdout.contains(MARCADOR), "conteúdo do alvo vazou no JSON");
    assert!(
        !stderr.contains(MARCADOR),
        "conteúdo do alvo vazou no stderr"
    );
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        tem_link_fora(&v, "link"),
        "link do índice ausente da cobertura: {}",
        v["cobertura"]
    );
}

fn copiar(de: &Path, para: &Path) {
    for e in fs::read_dir(de).unwrap() {
        let e = e.unwrap();
        let destino = para.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            fs::create_dir_all(&destino).unwrap();
            copiar(&e.path(), &destino);
        } else {
            fs::copy(e.path(), &destino).unwrap();
        }
    }
}

#[test]
fn symlink_em_disco_nao_e_seguido() {
    let (base, segredo) = arquivo_secreto();
    let repo_dir = base.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.commit("base");
    copiar(r.caminho(), &repo_dir);

    let link = repo_dir.join("atalho.txt");
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_file(&segredo, &link);
    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(&segredo, &link);
    if let Err(e) = res {
        if cfg!(windows) && e.raw_os_error() == Some(1314) {
            eprintln!("teste ignorado: sem privilégio para criar link simbólico (os error 1314)");
            return;
        }
        panic!("falha ao criar o link simbólico: {e}");
    }

    let o = rg(&repo_dir)
        .args(["scan", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout).to_string();
    let stderr = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(matches!(o.status.code(), Some(0..=2)), "{stderr}");
    assert!(!stdout.contains(MARCADOR), "conteúdo do alvo vazou no JSON");
    assert!(
        !stderr.contains(MARCADOR),
        "conteúdo do alvo vazou no stderr"
    );
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        tem_link_fora(&v, "atalho.txt"),
        "link ausente da cobertura: {}",
        v["cobertura"]
    );
}

/// Com o Gitleaks instalado (`REPOGUARD_TESTES_FERRAMENTAS=1`), o conector `segredos` roda de verdade
/// sobre a fixture armada (fsmonitor, textconv, hooks) e nada do repositório é executado. O segredo
/// montado em tempo de execução garante que o Gitleaks varreu (o validador sai com crítica).
#[test]
fn scan_com_gitleaks_nao_executa_nada_do_repositorio() {
    if std::env::var("REPOGUARD_TESTES_FERRAMENTAS").as_deref() != Ok("1") {
        eprintln!(
            "scan_com_gitleaks_nao_executa_nada_do_repositorio: ignorado \
             (defina REPOGUARD_TESTES_FERRAMENTAS=1 para rodar o Gitleaks)"
        );
        return;
    }
    let fora = tempfile::tempdir().unwrap();
    let sentinela = fora.path().join("SENTINELA");
    let scripts = fora.path().join("scripts");
    fs::create_dir_all(&scripts).unwrap();
    let r = fixture_armada(&|_| sentinela.clone(), &scripts);
    let corpo: String = (0..36)
        .map(|i| (b'a' + ((i * 7 + 3) % 26) as u8) as char)
        .map(|c| if c < 'h' { c.to_ascii_uppercase() } else { c })
        .collect();
    let corpo = format!("{}9{}", &corpo[..20], &corpo[21..]);
    r.escrever(
        "segredo.txt",
        format!("token = \"{}{}_{corpo}\"\n", "gh", "p"),
    );

    let (codigo, stdout, stderr) = saida_json(&r);
    assert!(
        matches!(codigo, 0..=2),
        "código de saída inesperado {codigo}: {stderr}"
    );
    assert!(
        !sentinela.exists(),
        "o scan com o Gitleaks executou código do repositório avaliado"
    );
    let v: Value = serde_json::from_str(&stdout).unwrap();
    let s = v["validadores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "segredos")
        .unwrap();
    assert_eq!(s["estado"], "com_criticas", "o Gitleaks não varreu: {s}");
}
