//! Ferramentas externas: manifesto, instalação verificada e execução isolada (Tarefa 7 do Plano 2a).
//!
//! Nenhum teste comum usa rede: `instalar_em` recebe um `baixar` falso que serve pacotes montados aqui.
//! O teste que baixa o Gitleaks de verdade é `#[ignore]`.
//!
//! O binário falso (lento, que imprime o ambiente, que fala muito) é este próprio executável de teste,
//! chamado de novo com o filtro de um teste auxiliar `#[ignore]` e a marca `MARCA`. Assim nenhum binário
//! extra entra no pacote do produto e o teste não depende de shell nem de script por plataforma.

mod comum;

use assert_cmd::Command as CmdTeste;
use repoguard::ferramentas::base_osv::{ECOSSISTEMAS_OSV, atualizar};
use repoguard::ferramentas::executar::{
    ErroProcesso, LIMITE_SAIDA_BYTES, VARIAVEIS_PERMITIDAS, pasta_pessoal_isolada, rodar,
    rodar_com_limite, rodar_em, rodar_em_com_memoria,
};
use repoguard::ferramentas::instalar::{
    ErroInstalacao, LIMITE_PACOTE_BYTES, baixar_https, instalar_em,
};
use repoguard::ferramentas::{
    self, EstadoFerramenta, FERRAMENTAS, Ferramenta, FormatoPacote, Pacote, Plataforma, estado_em,
    localizar_em, manifesto, plataforma_atual,
};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;

// ---------------------------------------------------------------------------------------------------
// Pacotes montados no teste
// ---------------------------------------------------------------------------------------------------

const BINARIO_FALSO: &[u8] = b"#binario-falso-do-teste\n";

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

enum Tipo {
    Arquivo(&'static [u8]),
    Link(&'static str),
}

/// `.tar.gz` com nomes gravados direto no cabeçalho, para poder montar `..` e caminho absoluto (o
/// `Header::set_path` do `tar` recusa os dois).
fn tar_gz(entradas: &[(&str, Tipo)]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (nome, tipo) in entradas {
        let mut h = tar::Header::new_old();
        let campo = &mut h.as_old_mut().name;
        campo[..nome.len()].copy_from_slice(nome.as_bytes());
        h.set_mode(0o755);
        match tipo {
            Tipo::Arquivo(dados) => {
                h.set_entry_type(tar::EntryType::Regular);
                h.set_size(dados.len() as u64);
                h.set_cksum();
                b.append(&h, *dados).unwrap();
            }
            Tipo::Link(alvo) => {
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_link_name(alvo).unwrap();
                h.set_size(0);
                h.set_cksum();
                b.append(&h, std::io::empty()).unwrap();
            }
        }
    }
    let tar = b.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar).unwrap();
    gz.finish().unwrap()
}

fn zip(entradas: &[(&str, Tipo)]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opcoes = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (nome, tipo) in entradas {
        match tipo {
            Tipo::Arquivo(dados) => {
                z.start_file(*nome, opcoes).unwrap();
                z.write_all(dados).unwrap();
            }
            Tipo::Link(alvo) => z.add_symlink(*nome, *alvo, opcoes).unwrap(),
        }
    }
    z.finish().unwrap().into_inner()
}

fn vaza(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// Ferramenta de teste com um único pacote para `p`, cujo SHA-256 é o de `sha_de`.
fn ferramenta(
    versao: &str,
    p: Plataforma,
    formato: FormatoPacote,
    membro: &str,
    sha_de: &[u8],
) -> &'static Ferramenta {
    ferramenta_com(versao, p, formato, membro, &[], sha_de)
}

/// Como `ferramenta`, com arquivos companheiros.
fn ferramenta_com(
    versao: &str,
    p: Plataforma,
    formato: FormatoPacote,
    membro: &str,
    companheiros: &[&str],
    sha_de: &[u8],
) -> &'static Ferramenta {
    let companheiros: &'static [&'static str] = Box::leak(
        companheiros
            .iter()
            .map(|c| vaza((*c).to_string()))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    let pacotes: &'static [Pacote] = Box::leak(Box::new([Pacote {
        plataforma: p,
        url: "https://exemplo.invalid/pacote",
        sha256: vaza(sha256_hex(sha_de)),
        formato,
        membro: vaza(membro.to_string()),
        companheiros,
    }]));
    Box::leak(Box::new(Ferramenta {
        nome: "falsa",
        versao: vaza(versao.to_string()),
        pacotes,
    }))
}

fn servir(bytes: Vec<u8>) -> impl Fn(&str) -> Result<Vec<u8>, String> {
    move |_url| Ok(bytes.clone())
}

fn nada_gravado(pasta: &Path) -> bool {
    !pasta.exists() || std::fs::read_dir(pasta).unwrap().next().is_none()
}

/// Pacote, formato e membro de cada formato suportado.
fn casos_validos() -> Vec<(Plataforma, FormatoPacote, &'static str, Vec<u8>)> {
    vec![
        (
            Plataforma::LinuxX64,
            FormatoPacote::TarGz,
            "falsa",
            tar_gz(&[
                ("LICENSE", Tipo::Arquivo(b"MIT")),
                ("falsa", Tipo::Arquivo(BINARIO_FALSO)),
            ]),
        ),
        (
            Plataforma::WindowsX64,
            FormatoPacote::Zip,
            "falsa.exe",
            zip(&[
                ("README.md", Tipo::Arquivo(b"leia")),
                ("falsa.exe", Tipo::Arquivo(BINARIO_FALSO)),
            ]),
        ),
    ]
}

// ---------------------------------------------------------------------------------------------------
// Instalação
// ---------------------------------------------------------------------------------------------------

#[test]
fn instala_e_localiza_com_hash_certo() {
    for (p, formato, membro, pacote) in casos_validos() {
        let tmp = TempDir::new().unwrap();
        let pasta = tmp.path().join("tools");
        let f = ferramenta("1.2.3", p, formato, membro, &pacote);
        let bin = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote)).unwrap();
        assert_eq!(bin, pasta.join("falsa").join("1.2.3").join(membro));
        assert_eq!(std::fs::read(&bin).unwrap(), BINARIO_FALSO);
        assert_eq!(localizar_em(f, p, &pasta), Some(bin.clone()));
        assert_eq!(
            estado_em(f, p, &pasta),
            EstadoFerramenta::Instalada(bin.clone())
        );
        // Só o binário fica na pasta da versão: nem o LICENSE nem arquivo temporário.
        let nomes: Vec<_> = std::fs::read_dir(bin.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(nomes, vec![OsString::from(membro)]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let modo = std::fs::metadata(&bin).unwrap().permissions().mode();
            assert_ne!(
                modo & 0o111,
                0,
                "binário instalado sem permissão de execução"
            );
        }
    }
}

#[test]
fn hash_errado_nao_grava_nada() {
    for (p, formato, membro, pacote) in casos_validos() {
        let tmp = TempDir::new().unwrap();
        let pasta = tmp.path().join("tools");
        let f = ferramenta("1.2.3", p, formato, membro, b"outro conteudo");
        let e = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote)).unwrap_err();
        assert!(matches!(e, ErroInstalacao::HashDivergente { .. }), "{e}");
        assert!(nada_gravado(&pasta));
        assert_eq!(localizar_em(f, p, &pasta), None);
    }
}

#[test]
fn hash_e_conferido_antes_de_abrir_o_pacote() {
    // Bytes que nem são pacote: com o hash errado, o erro tem de ser de hash, nunca de formato.
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let f = ferramenta(
        "1.0.0",
        Plataforma::LinuxX64,
        FormatoPacote::TarGz,
        "falsa",
        b"x",
    );
    let e = instalar_em(
        f,
        Plataforma::LinuxX64,
        &pasta,
        LIMITE_PACOTE_BYTES,
        &servir(b"isto nao e um tar.gz".to_vec()),
    )
    .unwrap_err();
    assert!(matches!(e, ErroInstalacao::HashDivergente { .. }), "{e}");
    assert!(nada_gravado(&pasta));
}

fn instalar_pacote_hostil(
    p: Plataforma,
    formato: FormatoPacote,
    membro: &str,
    pacote: Vec<u8>,
) -> (TempDir, Result<PathBuf, ErroInstalacao>) {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let f = ferramenta("1.0.0", p, formato, membro, &pacote);
    let r = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote));
    (tmp, r)
}

fn assert_rejeitado_sem_gravar(tmp: &TempDir, r: Result<PathBuf, ErroInstalacao>) {
    let e = r.unwrap_err();
    assert!(matches!(e, ErroInstalacao::PacoteInseguro(_)), "{e}");
    assert!(nada_gravado(&tmp.path().join("tools")));
    let soltos: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n != "tools")
        .collect();
    assert!(
        soltos.is_empty(),
        "arquivo gravado fora da pasta: {soltos:?}"
    );
}

#[test]
fn membro_com_ponto_ponto_e_rejeitado() {
    let (tmp, r) = instalar_pacote_hostil(
        Plataforma::LinuxX64,
        FormatoPacote::TarGz,
        "falsa",
        tar_gz(&[
            ("../falsa", Tipo::Arquivo(BINARIO_FALSO)),
            ("falsa", Tipo::Arquivo(BINARIO_FALSO)),
        ]),
    );
    assert_rejeitado_sem_gravar(&tmp, r);

    let (tmp, r) = instalar_pacote_hostil(
        Plataforma::WindowsX64,
        FormatoPacote::Zip,
        "falsa.exe",
        zip(&[
            ("../falsa.exe", Tipo::Arquivo(BINARIO_FALSO)),
            ("falsa.exe", Tipo::Arquivo(BINARIO_FALSO)),
        ]),
    );
    assert_rejeitado_sem_gravar(&tmp, r);
}

#[test]
fn membro_com_caminho_absoluto_e_rejeitado() {
    let (tmp, r) = instalar_pacote_hostil(
        Plataforma::LinuxX64,
        FormatoPacote::TarGz,
        "falsa",
        tar_gz(&[("/falsa", Tipo::Arquivo(BINARIO_FALSO))]),
    );
    assert_rejeitado_sem_gravar(&tmp, r);

    let (tmp, r) = instalar_pacote_hostil(
        Plataforma::WindowsX64,
        FormatoPacote::Zip,
        "falsa.exe",
        zip(&[("C:/falsa.exe", Tipo::Arquivo(BINARIO_FALSO))]),
    );
    assert_rejeitado_sem_gravar(&tmp, r);
}

#[test]
fn membro_que_e_link_e_rejeitado() {
    let (tmp, r) = instalar_pacote_hostil(
        Plataforma::LinuxX64,
        FormatoPacote::TarGz,
        "falsa",
        tar_gz(&[("falsa", Tipo::Link("/usr/bin/env"))]),
    );
    assert_rejeitado_sem_gravar(&tmp, r);

    let (tmp, r) = instalar_pacote_hostil(
        Plataforma::WindowsX64,
        FormatoPacote::Zip,
        "falsa.exe",
        zip(&[("falsa.exe", Tipo::Link("C:/Windows/System32/cmd.exe"))]),
    );
    assert_rejeitado_sem_gravar(&tmp, r);
}

#[test]
fn membro_duplicado_e_rejeitado() {
    let (tmp, r) = instalar_pacote_hostil(
        Plataforma::LinuxX64,
        FormatoPacote::TarGz,
        "falsa",
        tar_gz(&[
            ("falsa", Tipo::Arquivo(BINARIO_FALSO)),
            ("./falsa", Tipo::Arquivo(b"segunda copia")),
        ]),
    );
    assert_rejeitado_sem_gravar(&tmp, r);
}

#[test]
fn pacote_sem_o_membro_nao_grava_nada() {
    let pacote = tar_gz(&[("outro", Tipo::Arquivo(BINARIO_FALSO))]);
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let f = ferramenta(
        "1.0.0",
        Plataforma::LinuxX64,
        FormatoPacote::TarGz,
        "falsa",
        &pacote,
    );
    let e = instalar_em(
        f,
        Plataforma::LinuxX64,
        &pasta,
        LIMITE_PACOTE_BYTES,
        &servir(pacote),
    )
    .unwrap_err();
    assert!(matches!(e, ErroInstalacao::MembroAusente(_)), "{e}");
    assert!(nada_gravado(&pasta));
}

#[test]
fn pacote_acima_do_limite_e_rejeitado() {
    let limite = 4096;

    // O pacote baixado passa do limite.
    let grande: Vec<u8> = (0..limite as usize + 1).map(|i| (i % 251) as u8).collect();
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let f = ferramenta(
        "1.0.0",
        Plataforma::LinuxX64,
        FormatoPacote::TarGz,
        "falsa",
        &grande,
    );
    let e = instalar_em(f, Plataforma::LinuxX64, &pasta, limite, &servir(grande)).unwrap_err();
    assert!(matches!(e, ErroInstalacao::AcimaDoLimite { .. }), "{e}");
    assert!(nada_gravado(&pasta));

    // O pacote é pequeno, mas o membro descomprimido passa do limite (bomba de compressão).
    static ZEROS: [u8; 64 * 1024] = [0; 64 * 1024];
    for (p, formato, membro, pacote) in [
        (
            Plataforma::LinuxX64,
            FormatoPacote::TarGz,
            "falsa",
            tar_gz(&[("falsa", Tipo::Arquivo(&ZEROS))]),
        ),
        (
            Plataforma::WindowsX64,
            FormatoPacote::Zip,
            "falsa.exe",
            zip(&[("falsa.exe", Tipo::Arquivo(&ZEROS))]),
        ),
    ] {
        assert!(
            (pacote.len() as u64) < limite,
            "pacote de teste grande demais"
        );
        let tmp = TempDir::new().unwrap();
        let pasta = tmp.path().join("tools");
        let f = ferramenta("1.0.0", p, formato, membro, &pacote);
        let e = instalar_em(f, p, &pasta, limite, &servir(pacote)).unwrap_err();
        assert!(matches!(e, ErroInstalacao::AcimaDoLimite { .. }), "{e}");
        assert!(nada_gravado(&pasta));
    }
}

#[test]
fn download_que_falha_nao_grava_nada() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let f = ferramenta(
        "1.0.0",
        Plataforma::LinuxX64,
        FormatoPacote::TarGz,
        "falsa",
        b"x",
    );
    let falha = |_: &str| -> Result<Vec<u8>, String> { Err("sem rede".into()) };
    let e = instalar_em(f, Plataforma::LinuxX64, &pasta, LIMITE_PACOTE_BYTES, &falha).unwrap_err();
    assert!(matches!(e, ErroInstalacao::Download(_)), "{e}");
    assert!(nada_gravado(&pasta));
}

#[test]
fn reinstalar_substitui_o_binario() {
    let (p, formato, membro, pacote) = casos_validos().remove(0);
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let f = ferramenta("1.2.3", p, formato, membro, &pacote);
    let bin = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote.clone())).unwrap();
    std::fs::write(&bin, b"adulterado").unwrap();
    let bin2 = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote)).unwrap();
    assert_eq!(bin, bin2);
    assert_eq!(std::fs::read(&bin).unwrap(), BINARIO_FALSO);
}

#[test]
fn plataforma_sem_pacote_e_erro() {
    let (_, formato, membro, pacote) = casos_validos().remove(0);
    let tmp = TempDir::new().unwrap();
    let f = ferramenta("1.0.0", Plataforma::LinuxX64, formato, membro, &pacote);
    let e = instalar_em(
        f,
        Plataforma::LinuxArm64,
        tmp.path(),
        LIMITE_PACOTE_BYTES,
        &servir(pacote),
    )
    .unwrap_err();
    assert!(matches!(e, ErroInstalacao::SemPacote { .. }), "{e}");
}

#[test]
fn pasta_relativa_nao_instala_nem_localiza() {
    // Uma pasta relativa resolveria contra a pasta atual, que pode ser o repositório avaliado: um alvo
    // poderia trazer `tools/falsa/1.0.0/falsa` e o repo-guard executaria o binário dele.
    let (p, formato, membro, pacote) = casos_validos().remove(0);
    let f = ferramenta("1.0.0", p, formato, membro, &pacote);
    let rel = Path::new("pasta-relativa-que-nao-deve-ser-usada");
    let chamado = std::cell::Cell::new(false);
    let baixar = |_: &str| -> Result<Vec<u8>, String> {
        chamado.set(true);
        Ok(Vec::new())
    };
    let e = instalar_em(f, p, rel, LIMITE_PACOTE_BYTES, &baixar).unwrap_err();
    assert!(matches!(e, ErroInstalacao::PastaInvalida(_)), "{e}");
    assert!(!chamado.get(), "baixou antes de recusar a pasta");
    assert!(!rel.exists());
    assert_eq!(localizar_em(f, p, rel), None);
}

#[test]
fn baixar_https_recusa_http() {
    // Sem rede: a recusa acontece antes de qualquer conexão.
    let e = baixar_https("http://exemplo.invalid/pacote.tar.gz").unwrap_err();
    assert!(e.contains("https"), "{e}");
}

// ---------------------------------------------------------------------------------------------------
// Localização e versão
// ---------------------------------------------------------------------------------------------------

#[test]
fn outra_versao_instalada_conta_como_ausente() {
    let (p, formato, membro, pacote) = casos_validos().remove(0);
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let antiga = ferramenta("1.0.0", p, formato, membro, &pacote);
    instalar_em(
        antiga,
        p,
        &pasta,
        LIMITE_PACOTE_BYTES,
        &servir(pacote.clone()),
    )
    .unwrap();

    let atual = ferramenta("1.1.0", p, formato, membro, &pacote);
    assert_eq!(localizar_em(atual, p, &pasta), None);
    assert_eq!(
        estado_em(atual, p, &pasta),
        EstadoFerramenta::OutraVersao(vec!["1.0.0".to_string()])
    );
}

#[test]
fn ausente_quando_a_pasta_nao_existe() {
    let (p, formato, membro, pacote) = casos_validos().remove(0);
    let tmp = TempDir::new().unwrap();
    let f = ferramenta("1.0.0", p, formato, membro, &pacote);
    let pasta = tmp.path().join("nao-existe");
    assert_eq!(localizar_em(f, p, &pasta), None);
    assert_eq!(estado_em(f, p, &pasta), EstadoFerramenta::Ausente);
}

#[test]
fn link_no_lugar_do_binario_nao_conta() {
    let (p, formato, membro, pacote) = casos_validos().remove(0);
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let f = ferramenta("1.0.0", p, formato, membro, &pacote);
    let alvo = tmp.path().join("copia-no-path");
    std::fs::write(&alvo, BINARIO_FALSO).unwrap();
    let dir = pasta.join("falsa").join("1.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    let criado = std::os::unix::fs::symlink(&alvo, dir.join(membro)).is_ok();
    #[cfg(windows)]
    let criado = std::os::windows::fs::symlink_file(&alvo, dir.join(membro)).is_ok();
    if !criado {
        eprintln!("teste ignorado: sem privilégio para criar link simbólico");
        return;
    }
    assert_eq!(localizar_em(f, p, &pasta), None);
}

// ---------------------------------------------------------------------------------------------------
// Manifesto
// ---------------------------------------------------------------------------------------------------

#[test]
fn manifesto_embutido_traz_o_gitleaks_da_tarefa_0() {
    let g = ferramentas::buscar("gitleaks").expect("gitleaks no manifesto");
    assert_eq!(g.versao, "8.30.1");
    let esperado = [
        (
            Plataforma::WindowsX64,
            "gitleaks_8.30.1_windows_x64.zip",
            "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
            FormatoPacote::Zip,
            "gitleaks.exe",
        ),
        (
            Plataforma::LinuxX64,
            "gitleaks_8.30.1_linux_x64.tar.gz",
            "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
            FormatoPacote::TarGz,
            "gitleaks",
        ),
        (
            Plataforma::LinuxArm64,
            "gitleaks_8.30.1_linux_arm64.tar.gz",
            "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
            FormatoPacote::TarGz,
            "gitleaks",
        ),
    ];
    assert_eq!(g.pacotes.len(), esperado.len());
    for (p, asset, sha, formato, membro) in esperado {
        let pac = g.pacote(p).expect("pacote da plataforma");
        assert_eq!(
            pac.url,
            format!("https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/{asset}")
        );
        assert_eq!(pac.sha256, sha);
        assert_eq!(pac.formato, formato);
        assert_eq!(pac.membro, membro);
    }
}

#[test]
fn manifesto_tem_as_seis_ferramentas() {
    let esperado = [
        ("gitleaks", "8.30.1"),
        ("opengrep", "2.1.0"),
        ("safe-anything", "1.2.1"),
        ("zizmor", "1.33.1"),
        ("actionlint", "1.7.12"),
        ("osv-scanner", "2.7.1"),
    ];
    assert_eq!(FERRAMENTAS.len(), esperado.len());
    for (nome, versao) in esperado {
        let f = ferramentas::buscar(nome).unwrap_or_else(|| panic!("{nome} fora do manifesto"));
        assert_eq!(f.versao, versao, "{nome}");
        for p in [
            Plataforma::WindowsX64,
            Plataforma::LinuxX64,
            Plataforma::LinuxArm64,
        ] {
            assert!(f.pacote(p).is_some(), "{nome} sem pacote para {p}");
        }
    }
    // Detalhes que o instalador usa: formato, membro e companheiros de cada plataforma.
    let og = ferramentas::buscar("opengrep").unwrap();
    let win = og.pacote(Plataforma::WindowsX64).unwrap();
    assert_eq!(win.formato, FormatoPacote::Zip);
    assert_eq!(win.membro, "opengrep.exe");
    assert_eq!(win.companheiros.len(), 6);
    assert!(win.companheiros.contains(&"libzstd-1.dll"));
    for p in [Plataforma::LinuxX64, Plataforma::LinuxArm64] {
        let l = og.pacote(p).unwrap();
        assert_eq!(l.formato, FormatoPacote::Binario);
        assert_eq!(l.membro, "opengrep");
        assert!(l.companheiros.is_empty());
    }
    let sa = ferramentas::buscar("safe-anything").unwrap();
    let w = sa.pacote(Plataforma::WindowsX64).unwrap();
    assert_eq!(
        w.membro,
        "safe-anything-v1.2.1-x86_64-pc-windows-msvc/safe-anything.exe"
    );
    assert_eq!(w.nome_instalado(), "safe-anything.exe");
}

#[test]
fn manifesto_tem_osv_scanner() {
    let f = ferramentas::buscar("osv-scanner").expect("osv-scanner fora do manifesto");
    assert_eq!(f.versao, "2.7.1");
    let esperado = [
        (
            Plataforma::WindowsX64,
            "osv-scanner_windows_amd64.exe",
            "osv-scanner.exe",
            "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800",
        ),
        (
            Plataforma::LinuxX64,
            "osv-scanner_linux_amd64",
            "osv-scanner",
            "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
        ),
        (
            Plataforma::LinuxArm64,
            "osv-scanner_linux_arm64",
            "osv-scanner",
            "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
        ),
    ];
    for (plataforma, asset, membro, sha) in esperado {
        let p = f
            .pacote(plataforma)
            .unwrap_or_else(|| panic!("sem pacote para {plataforma}"));
        assert_eq!(
            p.url,
            format!("https://github.com/google/osv-scanner/releases/download/v2.7.1/{asset}")
        );
        assert_eq!(p.sha256, sha, "{plataforma}");
        assert_eq!(p.formato, FormatoPacote::Binario, "{plataforma}");
        assert_eq!(p.membro, membro, "{plataforma}");
        assert!(p.companheiros.is_empty(), "{plataforma}");
    }
}

// ---------------------------------------------------------------------------------------------------
// Binário solto, membro em pasta e companheiros
// ---------------------------------------------------------------------------------------------------

#[test]
fn binario_solto_instala_pelo_nome_do_membro() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let p = Plataforma::LinuxX64;
    let f = ferramenta("2.0.0", p, FormatoPacote::Binario, "falsa", BINARIO_FALSO);
    let bin = instalar_em(
        f,
        p,
        &pasta,
        LIMITE_PACOTE_BYTES,
        &servir(BINARIO_FALSO.to_vec()),
    )
    .unwrap();
    assert_eq!(bin, pasta.join("falsa").join("2.0.0").join("falsa"));
    assert_eq!(std::fs::read(&bin).unwrap(), BINARIO_FALSO);
    assert_eq!(localizar_em(f, p, &pasta), Some(bin.clone()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let modo = std::fs::metadata(&bin).unwrap().permissions().mode();
        assert_ne!(modo & 0o111, 0, "binário sem permissão de execução");
    }
}

#[test]
fn membro_em_pasta_instala_pelo_nome_base() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let p = Plataforma::LinuxX64;
    let pacote = tar_gz(&[
        ("topo/ferramenta", Tipo::Arquivo(BINARIO_FALSO)),
        ("topo/README.md", Tipo::Arquivo(b"leia")),
    ]);
    let f = ferramenta("1.0.0", p, FormatoPacote::TarGz, "topo/ferramenta", &pacote);
    let bin = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote)).unwrap();
    assert_eq!(bin, pasta.join("falsa").join("1.0.0").join("ferramenta"));
    assert_eq!(std::fs::read(&bin).unwrap(), BINARIO_FALSO);
    let nomes: Vec<_> = std::fs::read_dir(bin.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(nomes, vec![OsString::from("ferramenta")]);
}

fn pacote_com_companheiros() -> Vec<u8> {
    zip(&[
        ("f.exe", Tipo::Arquivo(BINARIO_FALSO)),
        ("a.dll", Tipo::Arquivo(b"dll-a")),
        ("b.dll", Tipo::Arquivo(b"dll-b")),
        ("extra.txt", Tipo::Arquivo(b"nao instalar")),
    ])
}

#[test]
fn companheiros_sao_extraidos_juntos() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let p = Plataforma::WindowsX64;
    let pacote = pacote_com_companheiros();
    let f = ferramenta_com(
        "1.0.0",
        p,
        FormatoPacote::Zip,
        "f.exe",
        &["a.dll", "b.dll"],
        &pacote,
    );
    let bin = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote)).unwrap();
    let dir = bin.parent().unwrap();
    assert_eq!(std::fs::read(dir.join("a.dll")).unwrap(), b"dll-a");
    assert_eq!(std::fs::read(dir.join("b.dll")).unwrap(), b"dll-b");
    let mut nomes: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    nomes.sort();
    assert_eq!(nomes, ["a.dll", "b.dll", "f.exe"], "extra.txt não entra");
    assert_eq!(localizar_em(f, p, &pasta), Some(bin));
}

#[test]
fn companheiro_ausente_no_pacote_e_erro() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let p = Plataforma::WindowsX64;
    let pacote = zip(&[
        ("f.exe", Tipo::Arquivo(BINARIO_FALSO)),
        ("a.dll", Tipo::Arquivo(b"dll-a")),
    ]);
    let f = ferramenta_com(
        "1.0.0",
        p,
        FormatoPacote::Zip,
        "f.exe",
        &["a.dll", "b.dll"],
        &pacote,
    );
    let e = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote)).unwrap_err();
    assert!(
        matches!(&e, ErroInstalacao::CompanheiroAusente(c) if c == "b.dll"),
        "{e}"
    );
    assert!(nada_gravado(&pasta));
}

#[test]
fn entrada_insegura_vale_tambem_para_companheiros() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let p = Plataforma::LinuxX64;
    let pacote = tar_gz(&[
        ("f", Tipo::Arquivo(BINARIO_FALSO)),
        ("a.so", Tipo::Link("/etc/passwd")),
    ]);
    let f = ferramenta_com("1.0.0", p, FormatoPacote::TarGz, "f", &["a.so"], &pacote);
    let e = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote)).unwrap_err();
    assert!(matches!(e, ErroInstalacao::PacoteInseguro(_)), "{e}");
    assert!(nada_gravado(&pasta));
}

#[test]
fn localizar_exige_companheiros() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let p = Plataforma::WindowsX64;
    let pacote = pacote_com_companheiros();
    let f = ferramenta_com(
        "1.0.0",
        p,
        FormatoPacote::Zip,
        "f.exe",
        &["a.dll", "b.dll"],
        &pacote,
    );
    let bin = instalar_em(f, p, &pasta, LIMITE_PACOTE_BYTES, &servir(pacote)).unwrap();
    assert!(localizar_em(f, p, &pasta).is_some());
    std::fs::remove_file(bin.parent().unwrap().join("a.dll")).unwrap();
    assert_eq!(localizar_em(f, p, &pasta), None);
    assert_eq!(estado_em(f, p, &pasta), EstadoFerramenta::Ausente);
}

#[test]
fn conectores_so_citam_ferramentas_do_manifesto() {
    for e in repoguard::validador::VALIDADORES_ESPERADOS {
        for nome in e.ferramentas {
            assert!(
                ferramentas::buscar(nome).is_some(),
                "{} cita {nome}, fora do manifesto",
                e.id
            );
        }
    }
}

const MANIFESTO_OK: &str = "\
tools:
  - name: exemplo
    version: 1.0.0
    packages:
      - platform: linux-x64
        url: https://exemplo.invalid/exemplo_1.0.0_linux_x64.tar.gz
        sha256: 0000000000000000000000000000000000000000000000000000000000000000
        format: tar.gz
        member: exemplo
      - platform: windows-x64
        url: https://exemplo.invalid/exemplo_1.0.0_windows_x64.zip
        sha256: 1111111111111111111111111111111111111111111111111111111111111111
        format: zip
        member: exemplo.exe
";

#[test]
fn manifesto_valido_e_aceito() {
    let m = manifesto::ler("manifesto.yml", MANIFESTO_OK).unwrap();
    assert_eq!(m.ferramentas.len(), 1);
}

#[test]
fn manifesto_recusa_valores_perigosos() {
    let casos = [
        (
            "https://exemplo.invalid/exemplo_1.0.0_linux_x64.tar.gz",
            "http://exemplo.invalid/exemplo_1.0.0_linux_x64.tar.gz",
            "url",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "00",
            "sha256",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ABCDEF0000000000000000000000000000000000000000000000000000000000",
            "sha256",
        ),
        ("member: exemplo\n", "member: ../exemplo\n", "member"),
        ("member: exemplo\n", "member: a/b/exemplo\n", "member"),
        ("member: exemplo.exe\n", "member: exemplo.bat\n", "member"),
        ("version: 1.0.0", "version: ../1.0.0", "version"),
        ("name: exemplo", "name: ../exemplo", "name"),
        ("platform: linux-x64", "platform: macos-x64", "platform"),
        ("format: tar.gz", "format: rar", "format"),
        ("format: tar.gz", "format: zip", "format"),
        ("platform: windows-x64", "platform: linux-x64", "platform"),
    ];
    for (de, para, campo) in casos {
        let texto = MANIFESTO_OK.replacen(de, para, 1);
        assert_ne!(texto, MANIFESTO_OK, "caso não alterou o texto: {para}");
        let e = manifesto::ler("manifesto.yml", &texto).unwrap_err();
        assert!(e.contains(campo), "`{para}` deveria citar `{campo}`: {e}");
    }
}

#[test]
fn manifesto_recusa_campo_desconhecido() {
    let texto = MANIFESTO_OK.replacen(
        "    version: 1.0.0\n",
        "    version: 1.0.0\n    extra: 1\n",
        1,
    );
    assert!(manifesto::ler("manifesto.yml", &texto).is_err());
}

#[test]
fn manifesto_com_chave_antiga_e_recusado() {
    let antigo = MANIFESTO_OK.replacen("tools:", "ferramentas:", 1);
    assert_ne!(antigo, MANIFESTO_OK);
    assert!(manifesto::ler("manifesto.yml", &antigo).is_err());
    let antigo = MANIFESTO_OK.replacen("name:", "nome:", 1);
    assert!(manifesto::ler("manifesto.yml", &antigo).is_err());
}

#[test]
fn manifesto_recusa_nome_repetido() {
    let segunda = MANIFESTO_OK.trim_start_matches("tools:\n");
    let texto = format!("{MANIFESTO_OK}{segunda}");
    let e = manifesto::ler("manifesto.yml", &texto).unwrap_err();
    assert!(e.contains("name"), "{e}");
}

// ---------------------------------------------------------------------------------------------------
// Execução isolada: o binário falso é este executável de teste
// ---------------------------------------------------------------------------------------------------

const MARCA: &str = "repoguard-auxiliar-de-teste";
const INICIO_AMBIENTE: &str = "AMBIENTE-DO-FILHO-INICIO";
const AUXILIAR_OK: &str = "AUXILIAR-CONFERIU-O-AMBIENTE";
const SINAL_ACORDOU: &str = "acordou.txt";
const SINAL_NETO_CRIADO: &str = "neto-criado.txt";
const INICIO_PASTAS: &str = "PASTAS-DO-FILHO-INICIO";

/// Caminho deste executável e os argumentos que fazem o harness rodar só o teste auxiliar `nome`.
fn auxiliar(nome: &str) -> (PathBuf, Vec<OsString>) {
    let exe = std::env::current_exe().unwrap();
    let args = [
        nome,
        "--exact",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
        MARCA,
    ]
    .iter()
    .map(OsString::from)
    .collect();
    (exe, args)
}

fn chamado_como_auxiliar() -> bool {
    std::env::args().any(|a| a == MARCA)
}

#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
fn auxiliar_dorme() {
    if chamado_como_auxiliar() {
        // Se o processo não for morto, deixa um sinal na pasta de trabalho depois de 3 s.
        std::thread::sleep(Duration::from_secs(3));
        std::fs::write(SINAL_ACORDOU, b"o processo lento sobreviveu ao timeout").unwrap();
        std::thread::sleep(Duration::from_secs(90));
    }
}

#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
fn auxiliar_imprime_ambiente() {
    if chamado_como_auxiliar() {
        println!("{INICIO_AMBIENTE}");
        for (k, _) in std::env::vars_os() {
            println!("CHAVE={}", k.to_string_lossy());
        }
    }
}

#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
fn auxiliar_fala_muito() {
    if chamado_como_auxiliar() {
        let bloco = vec![b'a'; 64 * 1024];
        let mut out = std::io::stdout().lock();
        let mut err = std::io::stderr().lock();
        // 2 MiB em cada fluxo, alternando: sem leitura concorrente, o pipe enche e trava.
        for _ in 0..32 {
            out.write_all(&bloco).unwrap();
            err.write_all(&bloco).unwrap();
        }
    }
}

/// Cria um neto (`auxiliar_dorme`, que deixa `SINAL_ACORDOU` na pasta de trabalho depois de 3 s) e marca
/// que o criou. O neto fica solto de propósito: o teste confere que a árvore inteira morre.
#[allow(
    clippy::zombie_processes,
    reason = "o neto precisa sobreviver ao filho; quem o encerra é a execução sob teste"
)]
fn criar_neto() {
    let (exe, args) = auxiliar("auxiliar_dorme");
    Command::new(exe)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::fs::write(SINAL_NETO_CRIADO, b"o neto foi criado").unwrap();
}

#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
fn auxiliar_cria_neto_e_dorme() {
    if chamado_como_auxiliar() {
        criar_neto();
        std::thread::sleep(Duration::from_secs(90));
    }
}

#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
fn auxiliar_cria_neto_e_sai() {
    if chamado_como_auxiliar() {
        // Sai na hora; o neto continua dormindo, a menos que a árvore seja encerrada.
        criar_neto();
    }
}

#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
fn auxiliar_imprime_pastas() {
    if chamado_como_auxiliar() {
        println!("{INICIO_PASTAS}");
        for chave in [
            "HOME",
            "USERPROFILE",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "APPDATA",
            "LOCALAPPDATA",
        ] {
            if let Some(v) = std::env::var_os(chave) {
                println!("{chave}={}", v.to_string_lossy());
            }
        }
    }
}

/// Roda com `GITLEAKS_CONFIG` herdado do teste pai e chama `rodar` sobre `auxiliar_imprime_ambiente`.
#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
fn auxiliar_roda_impressora() {
    if !chamado_como_auxiliar() {
        return;
    }
    assert!(
        std::env::var_os("GITLEAKS_CONFIG").is_some(),
        "o teste pai não passou a variável"
    );
    let tmp = TempDir::new().unwrap();
    let (exe, args) = auxiliar("auxiliar_imprime_ambiente");
    let s = rodar(&exe, &args, tmp.path(), Duration::from_secs(60)).unwrap();
    let out = String::from_utf8_lossy(&s.stdout);
    assert!(out.contains(INICIO_AMBIENTE), "{out}");
    assert!(!out.contains("GITLEAKS_CONFIG"), "variável herdada: {out}");
    assert!(!out.contains("REPOGUARD_ESPIA"), "variável herdada: {out}");
    for linha in out.lines() {
        if let Some(chave) = linha.strip_prefix("CHAVE=") {
            assert!(
                VARIAVEIS_PERMITIDAS
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(chave)),
                "variável fora da lista permitida: {chave}"
            );
        }
    }
    println!("{AUXILIAR_OK}");
}

#[test]
fn rodar_nao_herda_variavel_do_ambiente() {
    let (exe, args) = auxiliar("auxiliar_roda_impressora");
    let o = Command::new(exe)
        .args(args)
        .env("GITLEAKS_CONFIG", "/alvo/.gitleaks.toml")
        .env("REPOGUARD_ESPIA", "1")
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && out.contains(AUXILIAR_OK),
        "stdout: {out}\nstderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn rodar_mata_processo_lento() {
    let tmp = TempDir::new().unwrap();
    let (exe, args) = auxiliar("auxiliar_dorme");
    let inicio = Instant::now();
    let e = rodar(&exe, &args, tmp.path(), Duration::from_secs(2)).unwrap_err();
    let gasto = inicio.elapsed();
    assert!(matches!(e, ErroProcesso::TempoEsgotado), "{e}");
    assert!(
        gasto < Duration::from_secs(30),
        "rodar esperou o processo dormir: {gasto:?}"
    );
    // O processo foi morto mesmo: passado o momento em que ele deixaria o sinal, o sinal não existe.
    std::thread::sleep(Duration::from_secs(5));
    assert!(
        !tmp.path().join(SINAL_ACORDOU).exists(),
        "o processo continuou rodando depois do timeout"
    );
}

#[test]
fn timeout_mata_os_netos() {
    let tmp = TempDir::new().unwrap();
    let (exe, args) = auxiliar("auxiliar_cria_neto_e_dorme");
    let inicio = Instant::now();
    let e = rodar(&exe, &args, tmp.path(), Duration::from_secs(1)).unwrap_err();
    let gasto = inicio.elapsed();
    assert!(matches!(e, ErroProcesso::TempoEsgotado), "{e}");
    assert!(
        gasto < Duration::from_secs(30),
        "rodar esperou o processo: {gasto:?}"
    );
    // O neto acordaria 3 s depois de nascer; 5 s depois do timeout, o sinal dele não pode existir.
    std::thread::sleep(Duration::from_secs(5));
    assert!(
        !tmp.path().join(SINAL_ACORDOU).exists(),
        "o neto sobreviveu ao timeout"
    );
    assert!(
        tmp.path().join(SINAL_NETO_CRIADO).exists(),
        "o filho morreu antes de criar o neto: o teste não conferiu nada"
    );
}

#[test]
fn saida_normal_nao_deixa_netos() {
    let tmp = TempDir::new().unwrap();
    let (exe, args) = auxiliar("auxiliar_cria_neto_e_sai");
    let s = rodar(&exe, &args, tmp.path(), Duration::from_secs(60)).unwrap();
    assert_eq!(s.codigo, Some(0));
    assert!(
        tmp.path().join(SINAL_NETO_CRIADO).exists(),
        "o filho saiu sem criar o neto: o teste não conferiu nada"
    );
    std::thread::sleep(Duration::from_secs(4));
    assert!(
        !tmp.path().join(SINAL_ACORDOU).exists(),
        "o neto sobreviveu à saída do filho"
    );
}

#[test]
fn ambiente_isolado_sobrepoe_a_lista() {
    let tmp = TempDir::new().unwrap();
    let aux = tmp.path().join("aux");
    std::fs::create_dir(&aux).unwrap();
    let ambiente = pasta_pessoal_isolada(&aux).unwrap();
    let home = aux.join("home");
    assert!(home.is_dir(), "a pasta pessoal não foi criada");
    assert_eq!(
        std::fs::read_dir(&home).unwrap().count(),
        0,
        "a pasta pessoal não está vazia"
    );
    let mut chaves: Vec<&str> = ambiente.iter().map(|(k, _)| *k).collect();
    chaves.sort_unstable();
    assert_eq!(
        chaves,
        [
            "APPDATA",
            "HOME",
            "LOCALAPPDATA",
            "USERPROFILE",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME"
        ]
    );

    let (exe, args) = auxiliar("auxiliar_imprime_pastas");
    let s = rodar_em(&exe, &args, tmp.path(), Duration::from_secs(60), &ambiente).unwrap();
    let out = String::from_utf8_lossy(&s.stdout);
    assert!(out.contains(INICIO_PASTAS), "{out}");
    let esperado = home.to_string_lossy();
    for chave in [
        "HOME",
        "USERPROFILE",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        let linha = format!("{chave}={esperado}");
        assert!(
            out.lines().any(|l| l == linha),
            "{chave} não aponta para a pasta isolada: {out}"
        );
    }
}

#[test]
fn rodar_le_stdout_e_stderr_sem_travar() {
    let tmp = TempDir::new().unwrap();
    let (exe, args) = auxiliar("auxiliar_fala_muito");
    let s = rodar(&exe, &args, tmp.path(), Duration::from_secs(60)).unwrap();
    assert_eq!(s.codigo, Some(0));
    assert!(s.stdout.len() >= 2 << 20, "stdout: {}", s.stdout.len());
    assert!(s.stderr.len() >= 2 << 20, "stderr: {}", s.stderr.len());
}

#[test]
fn rodar_limita_a_saida() {
    assert_eq!(LIMITE_SAIDA_BYTES, 64 << 20);
    let tmp = TempDir::new().unwrap();
    let (exe, args) = auxiliar("auxiliar_fala_muito");
    let e =
        rodar_com_limite(&exe, &args, tmp.path(), Duration::from_secs(60), 1 << 20).unwrap_err();
    assert!(matches!(e, ErroProcesso::SaidaAcimaDoLimite { .. }), "{e}");
}

#[test]
fn rodar_devolve_o_codigo_de_saida() {
    let tmp = TempDir::new().unwrap();
    // Filtro que não casa com teste nenhum: o harness sai com 0 e não roda nada.
    let exe = std::env::current_exe().unwrap();
    let args: Vec<OsString> = vec!["nenhum-teste-tem-este-nome".into(), "--exact".into()];
    let s = rodar(&exe, &args, tmp.path(), Duration::from_secs(60)).unwrap();
    assert_eq!(s.codigo, Some(0));
    // Argumento desconhecido: o harness sai com erro.
    let args: Vec<OsString> = vec!["--opcao-que-nao-existe".into()];
    let s = rodar(&exe, &args, tmp.path(), Duration::from_secs(60)).unwrap();
    assert_ne!(s.codigo, Some(0));
    assert!(!s.stderr.is_empty());
}

#[test]
fn rodar_recusa_caminho_relativo() {
    let tmp = TempDir::new().unwrap();
    let e = rodar(
        Path::new("gitleaks"),
        &[],
        tmp.path(),
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert!(matches!(e, ErroProcesso::CaminhoNaoAbsoluto), "{e}");
}

#[cfg(windows)]
#[test]
fn rodar_recusa_script_que_passaria_pelo_cmd() {
    let tmp = TempDir::new().unwrap();
    for nome in ["ferramenta.bat", "ferramenta.CMD"] {
        let script = tmp.path().join(nome);
        std::fs::write(&script, "@echo off\r\necho executou\r\n").unwrap();
        let e = rodar(&script, &[], tmp.path(), Duration::from_secs(5)).unwrap_err();
        assert!(matches!(e, ErroProcesso::Interpretador), "{e}");
    }
}

#[test]
fn timeout_da_ferramenta_e_100_s() {
    assert_eq!(
        repoguard::ferramentas::executar::TIMEOUT_FERRAMENTA,
        Duration::from_secs(100)
    );
}

// ---------------------------------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------------------------------

fn doctor(pasta_ferramentas: &Path, cwd: &Path) -> CmdTeste {
    let mut c = comum::repoguard();
    c.current_dir(cwd)
        .env("REPOGUARD_TOOLS_DIR", pasta_ferramentas)
        .env("REPOGUARD_DENYLIST", cwd.join("denylist-inexistente.yml"))
        .arg("doctor");
    c
}

fn nome_binario_gitleaks() -> &'static str {
    let p = plataforma_atual().expect("plataforma suportada");
    ferramentas::buscar("gitleaks")
        .unwrap()
        .pacote(p)
        .unwrap()
        .membro
}

#[test]
fn doctor_lista_ausente() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools-vazia");
    std::fs::create_dir(&pasta).unwrap();
    // Uma cópia "no PATH" não conta: só a pasta do repo-guard vale.
    let no_path = tmp.path().join("bin-no-path");
    std::fs::create_dir(&no_path).unwrap();
    std::fs::write(no_path.join(nome_binario_gitleaks()), BINARIO_FALSO).unwrap();
    let path = std::env::join_paths(
        std::iter::once(no_path.clone()).chain(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        )),
    )
    .unwrap();
    let o = doctor(&pasta, tmp.path())
        .env("PATH", path)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{out}");
    assert!(out.contains("gitleaks: missing"), "{out}");
    assert!(out.contains("repoguard doctor --install"), "{out}");
    assert!(
        out.contains("Denylist:"),
        "a parte da denylist sumiu: {out}"
    );
}

#[test]
fn doctor_lista_instalada_e_outra_versao() {
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let dir = pasta.join("gitleaks").join("8.30.1");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(nome_binario_gitleaks()), BINARIO_FALSO).unwrap();
    let o = doctor(&pasta, tmp.path()).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("gitleaks: installed (8.30.1)"), "{out}");

    let pasta = tmp.path().join("tools-antiga");
    let dir = pasta.join("gitleaks").join("8.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(nome_binario_gitleaks()), BINARIO_FALSO).unwrap();
    let o = doctor(&pasta, tmp.path()).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("gitleaks: another version installed, use --install"),
        "{out}"
    );
}

#[test]
fn doctor_install_com_pasta_relativa_sai_3_sem_baixar() {
    let tmp = TempDir::new().unwrap();
    let o = doctor(Path::new("tools-relativa"), tmp.path())
        .arg("--install")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(!tmp.path().join("tools-relativa").exists());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("absolute path"), "{err}");
}

#[test]
fn doctor_install_nao_baixa_o_que_ja_esta_instalado() {
    // Sem rede: com tudo instalado na versão do manifesto, o --install não chama o download.
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    // Toda ferramenta do manifesto instalada (falsa): nenhuma deve ser baixada.
    let p = plataforma_atual().expect("plataforma suportada");
    for f in FERRAMENTAS {
        let d = pasta.join(f.nome).join(f.versao);
        std::fs::create_dir_all(&d).unwrap();
        let pacote = f.pacote(p).unwrap();
        std::fs::write(d.join(pacote.nome_instalado()), BINARIO_FALSO).unwrap();
        // Os companheiros (DLLs do Opengrep no Windows) também contam para "instalada".
        for c in pacote.companheiros {
            std::fs::write(d.join(c), BINARIO_FALSO).unwrap();
        }
    }
    // A base do OSV também fica sem rede: os 8 zips já estão na pasta, montados aqui.
    let base = tmp.path().join("osv-db");
    let zip = {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        z.start_file(
            "GHSA-aaaa-bbbb-cccc.json",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        z.write_all(b"{}").unwrap();
        z.finish().unwrap().into_inner()
    };
    let baixar_falso = |_: &str, destino: &Path, _: u64| {
        std::fs::write(destino, &zip).map_err(|e| e.to_string())?;
        Ok(zip.len() as u64)
    };
    let agora = "2026-12-12T10:00:00Z".parse().unwrap();
    for (eco, r) in atualizar(&base, &ECOSSISTEMAS_OSV, &baixar_falso, agora) {
        r.unwrap_or_else(|e| panic!("{eco}: {e}"));
    }
    let dir = pasta.join("gitleaks").join("8.30.1");
    let o = doctor(&pasta, tmp.path())
        .env("REPOGUARD_OSV_DB_DIR", &base)
        .arg("--install")
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{out}");
    assert!(
        !out.contains("downloading"),
        "nada devia ser baixado: {out}"
    );
    assert!(out.contains("gitleaks: installed (8.30.1)"), "{out}");
    assert_eq!(
        std::fs::read(dir.join(nome_binario_gitleaks())).unwrap(),
        BINARIO_FALSO
    );
}

// ---------------------------------------------------------------------------------------------------
// Rede (ignorado)
// ---------------------------------------------------------------------------------------------------

#[test]
#[ignore = "baixa o Gitleaks da release oficial (rede)"]
fn instala_gitleaks_real() {
    let p = plataforma_atual().expect("plataforma suportada");
    let g = ferramentas::buscar("gitleaks").unwrap();
    let tmp = TempDir::new().unwrap();
    let pasta = tmp.path().join("tools");
    let bin = instalar_em(g, p, &pasta, LIMITE_PACOTE_BYTES, &baixar_https).unwrap();
    assert_eq!(localizar_em(g, p, &pasta), Some(bin.clone()));
    let s = rodar(
        &bin,
        &[OsString::from("version")],
        tmp.path(),
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(s.codigo, Some(0));
    let out = String::from_utf8_lossy(&s.stdout);
    assert!(out.contains("8.30.1"), "{out}");
}

// ---------------------------------------------------------------------------------------------------
// Validação do manifesto: binário solto, membro em pasta e companheiros
// ---------------------------------------------------------------------------------------------------

fn pacote_yaml(formato: &str, url: &str, membro: &str, extra: &str) -> String {
    format!(
        "tools:
  - name: exemplo
    version: 1.0.0
    packages:
      - platform: linux-x64
        url: {url}
        sha256: 0000000000000000000000000000000000000000000000000000000000000000
        format: {formato}
        member: {membro}
{extra}"
    )
}

#[test]
fn manifesto_binary_aceita_url_sem_sufixo() {
    let t = pacote_yaml(
        "binary",
        "https://exemplo.invalid/exemplo_linux",
        "exemplo",
        "",
    );
    manifesto::ler("m.yml", &t).unwrap();
}

#[test]
fn manifesto_binary_recusa_membro_com_barra_e_companheiros() {
    let t = pacote_yaml("binary", "https://exemplo.invalid/x", "pasta/exemplo", "");
    assert!(manifesto::ler("m.yml", &t).unwrap_err().contains("member"));
    let t = pacote_yaml(
        "binary",
        "https://exemplo.invalid/x",
        "exemplo",
        "        companions: [a.so]\n",
    );
    assert!(
        manifesto::ler("m.yml", &t)
            .unwrap_err()
            .contains("companions")
    );
}

#[test]
fn manifesto_companheiros_e_membro_em_pasta() {
    let url = "https://exemplo.invalid/x.tar.gz";
    // Uma pasta, ok; duas pastas, erro.
    manifesto::ler("m.yml", &pacote_yaml("tar.gz", url, "topo/exemplo", "")).unwrap();
    let e = manifesto::ler("m.yml", &pacote_yaml("tar.gz", url, "a/b/exemplo", "")).unwrap_err();
    assert!(e.contains("member"), "{e}");
    for ruim in ["../a.so", "pasta/a.so", "..", "a\\b.so"] {
        let extra = format!("        companions: [\"{}\"]\n", ruim.replace('\\', "\\\\"));
        let e =
            manifesto::ler("m.yml", &pacote_yaml("tar.gz", url, "exemplo", &extra)).unwrap_err();
        assert!(e.contains("companions"), "{ruim}: {e}");
    }
    let ok = manifesto::ler(
        "m.yml",
        &pacote_yaml(
            "tar.gz",
            url,
            "topo/exemplo",
            "        companions: [a.so, b.so]\n",
        ),
    )
    .unwrap();
    assert_eq!(
        ok.ferramentas[0].pacotes[0].companheiros.as_deref(),
        Some(&["a.so".to_string(), "b.so".to_string()][..])
    );
}

// ---- O limite de memória da execução (Linux, por `/proc`; Windows, pelo Job Object) ----

const SINAL_NETO_COM_MEMORIA: &str = "neto-com-memoria.txt";

/// Pede 400 MiB e usa cada página. Sem eles (o limite do Job no Windows recusa o pedido), sai com 2, como
/// um programa Go sem memória.
fn gastar_memoria() -> Vec<u8> {
    let tamanho = 400 << 20;
    let mut v: Vec<u8> = Vec::new();
    if v.try_reserve_exact(tamanho).is_err() {
        std::process::exit(2);
    }
    v.resize(tamanho, 1);
    std::hint::black_box(v)
}

#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
fn auxiliar_gasta_memoria() {
    if chamado_como_auxiliar() {
        let v = gastar_memoria();
        std::thread::sleep(Duration::from_secs(3));
        std::fs::write(SINAL_NETO_COM_MEMORIA, [v[0]]).unwrap();
        std::thread::sleep(Duration::from_secs(90));
    }
}

#[test]
#[ignore = "auxiliar: só faz algo quando um teste o chama com a marca"]
#[allow(
    clippy::zombie_processes,
    reason = "o neto precisa sobreviver ao filho; quem o encerra é a execução sob teste"
)]
fn auxiliar_cria_neto_que_gasta_memoria() {
    if chamado_como_auxiliar() {
        let (exe, args) = auxiliar("auxiliar_gasta_memoria");
        Command::new(exe)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_secs(90));
    }
}

/// Acima do limite, a árvore morre e o erro é o da memória, seja o filho ou um neto quem a usa.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn memoria_acima_do_limite_mata_a_arvore() {
    for nome in [
        "auxiliar_gasta_memoria",
        "auxiliar_cria_neto_que_gasta_memoria",
    ] {
        let tmp = TempDir::new().unwrap();
        let (exe, args) = auxiliar(nome);
        let inicio = Instant::now();
        let e = rodar_em_com_memoria(
            &exe,
            &args,
            tmp.path(),
            Duration::from_secs(30),
            &[],
            150 << 20,
        );
        // No Windows o neto que não consegue a memória sai, e o filho segue até o prazo: o erro é o mesmo.
        match e {
            Err(ErroProcesso::MemoriaAcimaDoLimite { limite }) => assert_eq!(limite, 150 << 20),
            e => panic!("{nome}: {e:?}"),
        }
        assert!(inicio.elapsed() < Duration::from_secs(25), "{nome}");
        std::thread::sleep(Duration::from_secs(5));
        assert!(!tmp.path().join(SINAL_NETO_COM_MEMORIA).exists(), "{nome}");
    }
}

/// Abaixo do limite, nada muda: o código de saída e a saída são os do filho.
#[test]
fn memoria_abaixo_do_limite_nao_muda_nada() {
    let tmp = TempDir::new().unwrap();
    let (exe, args) = auxiliar("auxiliar_fala_muito");
    let s = rodar_em_com_memoria(
        &exe,
        &args,
        tmp.path(),
        Duration::from_secs(60),
        &[],
        1 << 30,
    )
    .unwrap();
    assert_eq!(s.codigo, Some(0));
    assert!(s.stdout.len() >= 2 << 20);
}
