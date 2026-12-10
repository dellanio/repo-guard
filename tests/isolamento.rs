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

#[test]
fn scan_nao_executa_nada_do_repositorio() {
    let fora = tempfile::tempdir().unwrap();
    let sentinela = fora.path().join("SENTINELA");
    let scripts = fora.path().join("scripts");
    fs::create_dir_all(&scripts).unwrap();
    let ext = extensao();

    let r = RepoTeste::novo();
    r.escrever("README.md", "# x\n");
    r.escrever("a.txt", "um\n");
    r.escrever(".gitattributes", "*.txt diff=x\n");
    // Scripts do próprio repositório.
    escrever_script(&r.caminho().join(format!("gradlew.{ext}")), &sentinela);
    escrever_script(&r.caminho().join("gradlew"), &sentinela);
    let npm = format!(
        "{{\"name\":\"x\",\"version\":\"1.0.0\",\"scripts\":{{\"preinstall\":\"{0}\",\"postinstall\":\"{0}\",\"test\":\"{0}\"}}}}\n",
        barra(&sentinela)
    );
    r.escrever("package.json", npm);
    r.commit("base");
    // Um arquivo novo não rastreado e uma alteração, para o scan olhar a árvore de trabalho.
    r.escrever("novo.txt", "dois\n");
    r.escrever("a.txt", "um alterado\n");

    // Hooks e configuração executável, gravados depois dos commits da fixture.
    let hooks = r.caminho().join(".git").join("hooks");
    for nome in ["post-checkout", "pre-commit", "post-index-change"] {
        escrever_script(&hooks.join(nome), &sentinela);
        escrever_script(&hooks.join(format!("{nome}.{ext}")), &sentinela);
    }
    let fsmonitor = scripts.join(format!("fsmonitor.{ext}"));
    let textconv = scripts.join(format!("textconv.{ext}"));
    escrever_script(&fsmonitor, &sentinela);
    escrever_script(&textconv, &sentinela);
    let cfg = r.caminho().join(".git").join("config");
    let mut texto = fs::read_to_string(&cfg).unwrap();
    texto.push_str(&format!(
        "[core]\n\tfsmonitor = {}\n[diff \"x\"]\n\ttextconv = {}\n",
        barra(&fsmonitor),
        barra(&textconv)
    ));
    fs::write(&cfg, texto).unwrap();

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
