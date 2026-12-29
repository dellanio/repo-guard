//! Fixtures dos testes de cobertura: repositório com lockfile, base OSV sintética e o binário com as
//! pastas de ferramentas e da base apontadas para pastas temporárias.
#![allow(dead_code)]

use crate::comum::RepoTeste;
use assert_cmd::Command;
use repoguard::ferramentas::{self, base_osv};
use serde_json::Value;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub const LOCK: &str = "version = 3\n\n[[package]]\nname = \"exemplo\"\nversion = \"0.1.0\"\n";

/// Repositório Rust com `Cargo.lock`.
pub fn repo_com_lock() -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", "# P\n");
    r.escrever(
        "Cargo.toml",
        "[package]\nname = \"exemplo\"\nversion = \"0.1.0\"\n",
    );
    r.escrever("Cargo.lock", LOCK);
    r.commit("base");
    r
}

pub struct Ambiente {
    pasta: TempDir,
}

impl Ambiente {
    pub fn novo() -> Self {
        let pasta = TempDir::new().unwrap();
        std::fs::create_dir_all(pasta.path().join("tools")).unwrap();
        Self { pasta }
    }

    pub fn ferramentas(&self) -> PathBuf {
        self.pasta.path().join("tools")
    }

    pub fn base(&self) -> PathBuf {
        self.pasta.path().join("osv-db")
    }

    pub fn rg(&self, dir: &Path) -> Command {
        let mut c = crate::comum::repoguard();
        c.current_dir(dir)
            .env("REPOGUARD_TOOLS_DIR", self.ferramentas())
            .env("REPOGUARD_OSV_DB_DIR", self.base())
            .env(
                "REPOGUARD_DENYLIST",
                self.pasta.path().join("denylist-inexistente.yml"),
            );
        c
    }

    /// Roda o comando e devolve o código, o stdout e o stderr.
    pub fn rodar(&self, dir: &Path, args: &[&str]) -> (i32, String, String) {
        let s = self.rg(dir).args(args).output().unwrap();
        (
            s.status.code().unwrap(),
            String::from_utf8_lossy(&s.stdout).into_owned(),
            String::from_utf8_lossy(&s.stderr).into_owned(),
        )
    }

    pub fn json(&self, dir: &Path, args: &[&str]) -> (i32, Value) {
        let (codigo, out, err) = self.rodar(dir, args);
        let v = serde_json::from_str(&out)
            .unwrap_or_else(|e| panic!("json inválido ({e}): {out}\n{err}"));
        (codigo, v)
    }

    /// Instala na base um zip sintético de cada ecossistema, baixado em `quando`.
    pub fn com_base(&self, ecos: &[&str], quando: chrono::DateTime<chrono::Utc>) {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        z.start_file("a.json", zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"{}").unwrap();
        let bytes = z.finish().unwrap().into_inner();
        let baixar = move |_: &str, destino: &Path, _: u64| {
            std::fs::write(destino, &bytes).map_err(|e| e.to_string())?;
            Ok(bytes.len() as u64)
        };
        for (eco, r) in base_osv::atualizar(&self.base(), ecos, &baixar, quando) {
            r.unwrap_or_else(|e| panic!("{eco}: {e}"));
        }
    }

    /// Instala a ferramenta `nome` como um arquivo com `conteudo` (executável no Unix).
    pub fn ferramenta_falsa(&self, nome: &str, conteudo: &str) -> PathBuf {
        let p = ferramentas::plataforma_atual().expect("plataforma suportada");
        let f = ferramentas::buscar(nome).unwrap();
        let bin = ferramentas::caminho_instalado(f, p, &self.ferramentas()).unwrap();
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, conteudo).unwrap();
        for c in f.pacote(p).unwrap().companheiros {
            std::fs::write(bin.parent().unwrap().join(c), b"x").unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        bin
    }

    pub fn todas_as_ferramentas_falsas(&self) {
        for f in ferramentas::FERRAMENTAS {
            if f.pacote(ferramentas::plataforma_atual().unwrap()).is_some() {
                self.ferramenta_falsa(f.nome, "nao e um executavel");
            }
        }
    }
}

pub fn agora() -> chrono::DateTime<chrono::Utc> {
    base_osv::agora_utc()
}

/// Um waiver válido de validador, no escopo do repositório.
pub fn waivers(ids: &[&str]) -> String {
    let expira = repoguard::scan::hoje_utc()
        .checked_add_days(chrono::Days::new(30))
        .unwrap();
    let mut s = "waivers:\n".to_string();
    for id in ids {
        s.push_str(&format!(
            "  - id: {id}\n    scope: repository\n    reason: teste\n    author: teste\n    expires_on: {expira}\n"
        ));
    }
    s
}

pub fn lacunas_obrigatorias(v: &Value) -> Vec<String> {
    let mut ids: Vec<String> = v["coverage_gaps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["required"] == true && g["accepted"] == false)
        .map(|g| g["validator"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}
