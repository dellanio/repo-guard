//! Base offline do OSV (Tarefa 2 do Plano 2b-2): layout, registro, validação do zip e `doctor`.
//!
//! Nenhum teste usa rede: `atualizar` recebe um `baixar` falso que grava zips montados aqui, e os testes de
//! linha de comando apontam `REPOGUARD_OSV_DB_DIR` para uma pasta temporária já preenchida.

mod comum;

use chrono::{DateTime, TimeDelta, Utc};
use repoguard::ferramentas::base_osv::{
    ECOSSISTEMAS_OSV, ErroBase, LIMITE_ZIP_BYTES, atualizar, caminho_zip, ler_registro,
    zip_disponivel,
};
use repoguard::ferramentas::instalar::{baixar_https_para_arquivo, copiar_com_limite};
use repoguard::i18n::Idioma;
use std::io::{Cursor, Write};
use std::path::Path;
use tempfile::TempDir;

fn zip_com(entradas: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opcoes =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (nome, dados) in entradas {
        z.start_file(*nome, opcoes).unwrap();
        z.write_all(dados).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn zip_bom() -> Vec<u8> {
    zip_com(&[
        (
            "GHSA-aaaa-bbbb-cccc.json",
            br#"{"id":"GHSA-aaaa-bbbb-cccc"}"#,
        ),
        (
            "GHSA-dddd-eeee-ffff.json",
            br#"{"id":"GHSA-dddd-eeee-ffff"}"#,
        ),
    ])
}

/// Um zip cujo conteúdo foi alterado depois do CRC32 gravado.
fn zip_com_crc_errado() -> Vec<u8> {
    let marca = b"conteudo-que-sera-corrompido";
    let mut bytes = zip_com(&[("a.json", marca)]);
    let pos = bytes
        .windows(marca.len())
        .position(|w| w == marca)
        .expect("conteúdo guardado sem compressão");
    bytes[pos] ^= 0xFF;
    bytes
}

fn agora() -> DateTime<Utc> {
    "2026-12-12T10:00:00Z".parse().unwrap()
}

/// Um `baixar` falso que grava sempre os mesmos bytes e devolve o tamanho.
fn baixa(bytes: Vec<u8>) -> impl Fn(&str, &Path, u64) -> Result<u64, String> {
    move |_url, destino, _limite| {
        std::fs::write(destino, &bytes).map_err(|e| e.to_string())?;
        Ok(bytes.len() as u64)
    }
}

fn sobras(pasta: &Path) -> Vec<String> {
    let mut v = Vec::new();
    for e in walk(pasta) {
        if e.contains(".part") {
            v.push(e);
        }
    }
    v
}

fn walk(p: &Path) -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let c = e.path();
            if c.is_dir() {
                v.extend(walk(&c));
            } else {
                v.push(c.display().to_string());
            }
        }
    }
    v
}

#[test]
fn lista_os_oito_ecossistemas_com_a_grafia_do_osv() {
    assert_eq!(
        ECOSSISTEMAS_OSV,
        [
            "npm",
            "PyPI",
            "Go",
            "Packagist",
            "Maven",
            "RubyGems",
            "crates.io",
            "NuGet"
        ]
    );
}

#[test]
fn atualiza_e_registra() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("osv-db");
    let zip = zip_bom();
    let urls = std::cell::RefCell::new(Vec::new());
    let baixar = |url: &str, destino: &Path, limite: u64| {
        urls.borrow_mut().push(url.to_string());
        assert_eq!(limite, LIMITE_ZIP_BYTES);
        std::fs::write(destino, &zip).map_err(|e| e.to_string())?;
        Ok(zip.len() as u64)
    };
    let r = atualizar(&pasta, &["npm", "crates.io"], &baixar, agora());
    assert_eq!(r.len(), 2);
    for (eco, res) in &r {
        let e = res.as_ref().unwrap_or_else(|e| panic!("{eco}: {e}"));
        assert_eq!(e.bytes, zip.len() as u64);
        assert_eq!(e.entradas, 2);
        assert_eq!(e.baixado_em, agora());
    }
    assert_eq!(
        *urls.borrow(),
        [
            "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
            "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip"
        ]
    );
    // Layout: <pasta>/osv-scalibr/<Eco>/all.zip, com o nome do ecossistema como o do OSV.
    assert_eq!(
        std::fs::read(pasta.join("osv-scalibr").join("npm").join("all.zip")).unwrap(),
        zip
    );
    assert_eq!(caminho_zip(&pasta, "crates.io"), {
        pasta.join("osv-scalibr").join("crates.io").join("all.zip")
    });
    assert!(caminho_zip(&pasta, "crates.io").is_file());
    // Sem sobra de temporário.
    assert!(sobras(&pasta).is_empty(), "{:?}", sobras(&pasta));

    // O registro em disco tem o formato combinado.
    let json: serde_json::Value = serde_json::from_slice(
        &std::fs::read(pasta.join("repoguard-osv-db.json")).expect("registro gravado"),
    )
    .unwrap();
    assert_eq!(json["schema"], 1);
    assert_eq!(
        json["ecosystems"]["npm"]["downloaded_at"],
        "2026-12-12T10:00:00Z"
    );
    assert_eq!(json["ecosystems"]["npm"]["bytes"], zip.len() as u64);
    assert_eq!(json["ecosystems"]["npm"]["entries"], 2);

    let reg = ler_registro(&pasta);
    assert_eq!(
        reg.ecossistemas.keys().cloned().collect::<Vec<_>>(),
        ["crates.io", "npm"]
    );
    assert!(zip_disponivel(&pasta, &reg, "npm"));
    assert!(zip_disponivel(&pasta, &reg, "crates.io"));
    assert!(!zip_disponivel(&pasta, &reg, "PyPI"));

    // Atualizar outro ecossistema depois preserva as linhas que já havia.
    let depois = agora() + TimeDelta::days(2);
    let r = atualizar(&pasta, &["PyPI"], &baixa(zip.clone()), depois);
    assert!(r[0].1.is_ok());
    let reg = ler_registro(&pasta);
    assert_eq!(reg.ecossistemas.len(), 3);
    assert_eq!(reg.ecossistemas["npm"].baixado_em, agora());
    assert_eq!(reg.ecossistemas["PyPI"].baixado_em, depois);
}

#[test]
fn zip_corrompido_mantem_o_antigo() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("osv-db");
    let bom = zip_bom();
    assert!(
        atualizar(&pasta, &["npm"], &baixa(bom.clone()), agora())[0]
            .1
            .is_ok()
    );

    let depois = agora() + TimeDelta::days(1);
    let ruins: Vec<(&str, Vec<u8>)> = vec![
        ("crc errado", zip_com_crc_errado()),
        ("não é zip", b"isto nao e um zip".to_vec()),
        ("zip truncado", bom[..bom.len() / 2].to_vec()),
    ];
    for (nome, ruim) in ruins {
        let r = atualizar(&pasta, &["npm"], &baixa(ruim), depois);
        match &r[0].1 {
            Err(ErroBase::ZipInvalido(_)) => {}
            outro => panic!("{nome}: esperava ZipInvalido, veio {outro:?}"),
        }
        assert_eq!(
            std::fs::read(caminho_zip(&pasta, "npm")).unwrap(),
            bom,
            "{nome}: o zip antigo tem de ficar"
        );
        let reg = ler_registro(&pasta);
        assert_eq!(reg.ecossistemas["npm"].baixado_em, agora(), "{nome}");
        assert!(sobras(&pasta).is_empty(), "{nome}: {:?}", sobras(&pasta));
    }
}

#[test]
fn zip_sem_entradas_recusado() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("osv-db");
    let vazio = zip_com(&[]);
    let r = atualizar(&pasta, &["Go"], &baixa(vazio), agora());
    assert!(matches!(r[0].1, Err(ErroBase::SemEntradas)), "{:?}", r[0].1);
    assert!(!caminho_zip(&pasta, "Go").exists());
    assert!(ler_registro(&pasta).ecossistemas.is_empty());
    // A mensagem existe nos cinco idiomas, sem cair na chave crua.
    for i in Idioma::TODOS {
        let texto = r[0].1.as_ref().unwrap_err().texto(i);
        assert!(!texto.contains("osv_db."), "{texto}");
    }
}

#[test]
fn limite_de_tamanho() {
    // O download em streaming para no limite e apaga o que gravou.
    let tmp = TempDir::new().unwrap();
    let dest = tmp.path().join("grande.part");
    let dados = vec![7u8; 1000];
    let e = copiar_com_limite(Cursor::new(&dados), &dest, 999).unwrap_err();
    assert!(e.contains("limit"), "{e}");
    assert!(!dest.exists(), "o arquivo parcial tem de sumir");
    // Exatamente no limite ainda passa.
    assert_eq!(
        copiar_com_limite(Cursor::new(&dados), &dest, 1000),
        Ok(1000)
    );
    assert_eq!(std::fs::read(&dest).unwrap(), dados);

    // E o `atualizar` recusa um download que diz ter passado de 1 GiB, mantendo o antigo.
    let pasta = tmp.path().join("osv-db");
    let bom = zip_bom();
    assert!(
        atualizar(&pasta, &["npm"], &baixa(bom.clone()), agora())[0]
            .1
            .is_ok()
    );
    let guloso = |_: &str, destino: &Path, _: u64| {
        std::fs::write(destino, zip_bom()).map_err(|e| e.to_string())?;
        Ok(LIMITE_ZIP_BYTES + 1)
    };
    let r = atualizar(&pasta, &["npm"], &guloso, agora() + TimeDelta::days(1));
    assert!(
        matches!(r[0].1, Err(ErroBase::AcimaDoLimite { .. })),
        "{:?}",
        r[0].1
    );
    assert_eq!(std::fs::read(caminho_zip(&pasta, "npm")).unwrap(), bom);
    assert!(sobras(&pasta).is_empty());
}

#[test]
fn falha_de_download_vira_erro_e_mantem_o_antigo() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("osv-db");
    let bom = zip_bom();
    assert!(
        atualizar(&pasta, &["npm"], &baixa(bom.clone()), agora())[0]
            .1
            .is_ok()
    );
    let cai = |_: &str, destino: &Path, _: u64| {
        std::fs::write(destino, b"pela metade").unwrap();
        Err("sem rede".to_string())
    };
    let r = atualizar(&pasta, &["npm", "Go"], &cai, agora());
    assert!(
        matches!(&r[0].1, Err(ErroBase::Download(m)) if m == "sem rede"),
        "{:?}",
        r[0].1
    );
    assert!(
        r[1].1.is_err(),
        "um ecossistema que falha não impede o seguinte"
    );
    assert_eq!(std::fs::read(caminho_zip(&pasta, "npm")).unwrap(), bom);
    assert!(sobras(&pasta).is_empty());
}

#[test]
fn zip_sem_registro_conta_ausente() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("osv-db");
    // Zip no lugar certo, sem linha no registro.
    let dir = pasta.join("osv-scalibr").join("npm");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("all.zip"), zip_bom()).unwrap();
    let reg = ler_registro(&pasta);
    assert!(reg.ecossistemas.is_empty(), "sem registro, registro vazio");
    assert!(!zip_disponivel(&pasta, &reg, "npm"));

    // Linha no registro sem o zip também conta ausente.
    assert!(
        atualizar(&pasta, &["Go"], &baixa(zip_bom()), agora())[0]
            .1
            .is_ok()
    );
    std::fs::remove_file(caminho_zip(&pasta, "Go")).unwrap();
    let reg = ler_registro(&pasta);
    assert!(reg.ecossistemas.contains_key("Go"));
    assert!(!zip_disponivel(&pasta, &reg, "Go"));
}

#[test]
fn registro_ilegivel_dado_registro_vazio() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().to_path_buf();
    assert!(ler_registro(&pasta).ecossistemas.is_empty());
    for lixo in [
        "isto nao e json",
        "{}",
        r#"{"schema": 2, "ecosystems": {}}"#,
        r#"{"schema": 1, "ecosystems": {"npm": {"downloaded_at": "ontem", "bytes": 1, "entries": 1}}}"#,
    ] {
        std::fs::write(pasta.join("repoguard-osv-db.json"), lixo).unwrap();
        assert!(ler_registro(&pasta).ecossistemas.is_empty(), "{lixo}");
    }
}

#[test]
fn download_so_aceita_https() {
    let tmp = TempDir::new().unwrap();
    let dest = tmp.path().join("x.part");
    let e = baixar_https_para_arquivo("http://exemplo.invalid/all.zip", &dest, 1024).unwrap_err();
    assert!(e.contains("https://"), "{e}");
    assert!(!dest.exists());
}

// ---------------------------------------------------------------------------------------------------
// Linha de comando
// ---------------------------------------------------------------------------------------------------

fn doctor(pasta_db: &str, cwd: &Path) -> assert_cmd::Command {
    let mut c = comum::repoguard();
    c.current_dir(cwd)
        .env("REPOGUARD_TOOLS_DIR", cwd.join("tools"))
        .env("REPOGUARD_OSV_DB_DIR", pasta_db)
        .env("REPOGUARD_DENYLIST", cwd.join("denylist-inexistente.yml"))
        .arg("doctor");
    c
}

#[test]
fn pasta_relativa_em_repoguard_osv_db_dir_e_erro() {
    let tmp = TempDir::new().unwrap();
    for args in [vec!["--update-db"], vec!["--install"]] {
        let o = doctor("osv-relativa", tmp.path())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(3));
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("REPOGUARD_OSV_DB_DIR") && err.contains("absolute path"),
            "{err}"
        );
        assert!(!tmp.path().join("osv-relativa").exists());
    }
    // O doctor simples só avisa, como faz com a pasta das ferramentas.
    let o = doctor("osv-relativa", tmp.path()).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{out}");
    assert!(out.contains("REPOGUARD_OSV_DB_DIR"), "{out}");
}

#[test]
fn doctor_lista_a_base_ausente_e_presente() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("osv-db");
    let dir = pasta.to_str().unwrap().to_string();

    let o = doctor(&dir, tmp.path()).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{out}");
    assert!(out.contains("OSV database:"), "{out}");
    assert!(out.contains("npm: missing"), "{out}");
    assert!(out.contains("repoguard doctor --update-db"), "{out}");

    assert!(
        atualizar(&pasta, &["npm"], &baixa(zip_bom()), agora())[0]
            .1
            .is_ok()
    );
    let o = doctor(&dir, tmp.path()).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("npm: downloaded 2026-12-12"), "{out}");
    assert!(out.contains("PyPI: missing"), "{out}");
}
