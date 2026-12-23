//! Fixtures de repositório Git para os testes. O binário `git` só aparece aqui, nunca no produto.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

/// O binário do `repoguard` pronto para rodar, sem `REPOGUARD_LANG` herdada do ambiente de quem roda os
/// testes: o idioma só muda quando o próprio teste o define.
pub fn repoguard() -> assert_cmd::Command {
    let mut c = assert_cmd::Command::cargo_bin("repoguard").expect("o binário repoguard existe");
    c.env_remove("REPOGUARD_LANG");
    c
}

/// Cria um link simbólico de arquivo. Devolve `false` (e avisa) quando o Windows não dá o privilégio
/// (os error 1314): o teste que depende dele se pula.
pub fn link_arquivo(alvo: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_file(alvo, link);
    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(alvo, link);
    match res {
        Ok(()) => true,
        Err(e) if cfg!(windows) && e.raw_os_error() == Some(1314) => {
            eprintln!("teste ignorado: sem privilégio para criar link simbólico (os error 1314)");
            false
        }
        Err(e) => panic!("falha ao criar o link simbólico: {e}"),
    }
}

/// Cria um link de pasta: link simbólico ou, no Windows sem privilégio, uma junção (que o Rust e o
/// produto tratam como link). Devolve `false` se nenhum dos dois foi possível.
pub fn link_pasta(alvo: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(alvo, link).expect("falha ao criar o link simbólico");
        true
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(alvo, link).is_ok() {
            return true;
        }
        let ok = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(alvo)
            .output()
            .map(|s| s.status.success())
            .unwrap_or(false);
        if !ok {
            eprintln!("teste ignorado: não foi possível criar link nem junção de pasta");
        }
        ok
    }
}

const NOME: &str = "Teste";
const EMAIL: &str = "teste@exemplo.invalid";

/// Roda `git` em `dir` isolado de hooks, da configuração do sistema e da global, e sem assinatura.
pub fn git_em(dir: &Path, hooks: &Path, global: &Path, args: &[&str]) -> Output {
    git_com_entrada(dir, hooks, global, args, None, EMAIL)
}

fn git_com_entrada(
    dir: &Path,
    hooks: &Path,
    global: &Path,
    args: &[&str],
    entrada: Option<&[u8]>,
    email: &str,
) -> Output {
    let hooks_cfg = format!("core.hooksPath={}", hooks.display());
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .args([
            "-c",
            &hooks_cfg,
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
        ])
        .args(["-c", "core.autocrlf=false", "-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", global)
        .env("GIT_AUTHOR_NAME", NOME)
        .env("GIT_AUTHOR_EMAIL", email)
        .env("GIT_COMMITTER_NAME", NOME)
        .env("GIT_COMMITTER_EMAIL", email)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let saida = if let Some(bytes) = entrada {
        use std::io::Write;
        cmd.stdin(Stdio::piped());
        let mut filho = cmd
            .spawn()
            .expect("git deve estar instalado para os testes");
        filho.stdin.take().unwrap().write_all(bytes).unwrap();
        filho.wait_with_output().unwrap()
    } else {
        cmd.output()
            .expect("git deve estar instalado para os testes")
    };
    assert!(
        saida.status.success(),
        "git {:?} falhou: {}",
        args,
        String::from_utf8_lossy(&saida.stderr)
    );
    saida
}

/// Pastas auxiliares (hooks vazios e config global vazia) compartilhadas pelos repositórios de teste.
pub struct Isolamento {
    _dir: TempDir,
    pub hooks: PathBuf,
    pub global: PathBuf,
}

impl Isolamento {
    pub fn novo() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let hooks = dir.path().join("hooks-vazio");
        fs::create_dir_all(&hooks).unwrap();
        let global = dir.path().join("gitconfig-global-vazio");
        // Sem manutenção automática: um `git gc --auto` ou `git maintenance run --auto` em segundo plano,
        // disparado por um commit, apaga arquivos do `.git` enquanto um teste o copia ou o lê.
        fs::write(&global, "[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n").unwrap();
        Self {
            _dir: dir,
            hooks,
            global,
        }
    }
}

pub struct RepoTeste {
    dir: TempDir,
    iso: Isolamento,
}

impl RepoTeste {
    pub fn novo() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let iso = Isolamento::novo();
        let r = Self { dir, iso };
        r.git(&["init", "-q", "-b", "main"]);
        r.git(&["config", "user.name", NOME]);
        r.git(&["config", "user.email", EMAIL]);
        r
    }

    pub fn caminho(&self) -> &Path {
        self.dir.path()
    }

    /// Roda `git` com os argumentos dados, dentro do repositório, e devolve a saída padrão.
    pub fn git(&self, args: &[&str]) -> String {
        let s = git_em(self.caminho(), &self.iso.hooks, &self.iso.global, args);
        String::from_utf8_lossy(&s.stdout).trim().to_string()
    }

    /// Roda `git` passando `entrada` na entrada padrão.
    pub fn git_entrada(&self, args: &[&str], entrada: &[u8]) -> String {
        let s = git_com_entrada(
            self.caminho(),
            &self.iso.hooks,
            &self.iso.global,
            args,
            Some(entrada),
            EMAIL,
        );
        String::from_utf8_lossy(&s.stdout).trim().to_string()
    }

    /// Roda `git` com autor, committer e tagger com o e-mail dado.
    pub fn git_como(&self, email: &str, args: &[&str]) -> String {
        let s = git_com_entrada(
            self.caminho(),
            &self.iso.hooks,
            &self.iso.global,
            args,
            None,
            email,
        );
        String::from_utf8_lossy(&s.stdout).trim().to_string()
    }

    /// `git add -A` e `git commit` com o e-mail dado; devolve o id do commit.
    pub fn commit_como(&self, email: &str, msg: &str) -> String {
        self.git(&["add", "-A"]);
        self.git_como(email, &["commit", "-q", "--allow-empty", "-m", msg]);
        self.git(&["rev-parse", "HEAD"])
    }

    pub fn escrever(&self, rel: &str, conteudo: impl AsRef<[u8]>) {
        let p = self.caminho().join(rel);
        if let Some(pai) = p.parent() {
            fs::create_dir_all(pai).unwrap();
        }
        fs::write(p, conteudo).unwrap();
    }

    /// `git add -A` e `git commit`; devolve o id do commit.
    pub fn commit(&self, msg: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", msg]);
        self.git(&["rev-parse", "HEAD"])
    }

    pub fn remover(&self, rel: &str) {
        fs::remove_file(self.caminho().join(rel)).unwrap();
    }

    pub fn nota(&self, texto: &str) {
        self.git(&["notes", "add", "-f", "-m", texto, "HEAD"]);
    }

    pub fn tag_anotada(&self, nome: &str, msg: &str) {
        self.git(&["tag", "-a", nome, "-m", msg]);
    }

    /// `git clone --depth 1 file://…` para uma pasta temporária nova (vazia, o que o `git` aceita).
    pub fn clonar_raso(&self) -> RepoTeste {
        let dir = tempfile::tempdir().unwrap();
        let iso = Isolamento::novo();
        let origem = self.caminho().to_string_lossy().replace('\\', "/");
        let url = if origem.starts_with('/') {
            format!("file://{origem}")
        } else {
            format!("file:///{origem}")
        };
        let destino = dir.path().to_string_lossy().to_string();
        git_em(
            &iso.hooks,
            &iso.hooks,
            &iso.global,
            &["clone", "-q", "--depth", "1", &url, &destino],
        );
        RepoTeste { dir, iso }
    }
}
pub mod android;
pub mod conteudo;
pub mod documentos;
pub mod midia;

/// Um começo de arquivo, sem NUL, por assinatura que o Gitleaks 8.30.1 toma por `application/*`.
pub fn assinaturas() -> Vec<(&'static str, Vec<u8>)> {
    let simples: [(&str, &[u8]); 30] = [
        ("pdf", b"%PDF"),
        ("ps", b"%!"),
        ("exe", b"MZ"),
        ("rtf", b"{\\rtf"),
        ("bz2", b"BZh"),
        ("sqlite", b"SQLi"),
        ("nes", b"NES\x1a"),
        ("crx", b"Cr24"),
        ("swf-c", b"CWS"),
        ("swf-f", b"FWS"),
        ("cab", b"MSCF"),
        ("cab-is", b"ISc("),
        ("ar", b"!<arch>"),
        ("lz", b"LZIP"),
        ("rar", b"Rar!\x1a\x07\x01"),
        ("gz", b"\x1f\x8b\x08"),
        ("z-a0", b"\x1f\xa0"),
        ("z-9d", b"\x1f\x9d"),
        ("7z", b"\x37\x7a\xbc\xaf\x27\x1c"),
        ("zst", b"\x28\xb5\x2f\xfd"),
        ("doc", b"\xd0\xcf\x11\xe0"),
        ("rpm", b"\xed\xab\xee\xdb"),
        ("elf", b"\x7fELF"),
        ("macho-1", b"\xfe\xed\xfa\xce"),
        ("macho-2", b"\xfe\xed\xfa\xcf"),
        ("macho-3", b"\xbe\xba\xfe\xca"),
        ("macho-4", b"\xce\xfa\xed\xfe"),
        ("macho-5", b"\xcf\xfa\xed\xfe"),
        ("macho-6", b"\xca\xfe\xba\xbe"),
        ("zip", b"PK\x03\x04"),
    ];
    // Assinaturas no meio do conteúdo: `(deslocamento, marca)` sobre um enchimento de `x`.
    let no_meio = |marcas: &[(usize, &[u8])], tamanho: usize| {
        let mut c = vec![b'x'; tamanho];
        for (posicao, marca) in marcas {
            c[*posicao..*posicao + marca.len()].copy_from_slice(marca);
        }
        c
    };
    let mut todas: Vec<(&str, Vec<u8>)> = simples
        .iter()
        .map(|(n, m)| {
            let mut c = m.to_vec();
            // Algumas assinaturas pedem um tamanho mínimo.
            c.resize(200, b' ');
            (*n, c)
        })
        .collect();
    todas.push(("dex", no_meio(&[(0, b"dex\n"), (36, b"p")], 200)));
    todas.push((
        "dey",
        no_meio(&[(0, b"dey\n"), (40, b"dex\n"), (76, b"p")], 200),
    ));
    todas.push(("dicm", no_meio(&[(128, b"DICM")], 200)));
    todas.push(("ustar", no_meio(&[(257, b"ustar")], 300)));
    todas.push(("cd001", no_meio(&[(32_769, b"CD001")], 33_000)));
    todas
}
