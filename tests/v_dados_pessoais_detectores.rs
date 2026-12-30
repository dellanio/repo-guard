//! Detectores puros de dados pessoais. Valores sensíveis são montados em tempo de execução para a
//! auto-varredura não acusar estes testes; literais completos só aparecem onde o detector deve ignorar.

use repoguard::conectores::dados_pessoais::detectores::*;
use repoguard::config::Denylist;
use repoguard::denylist::compilar;

fn regras(linha: &str) -> Vec<&'static str> {
    detectar_linha(linha.as_bytes(), None)
        .iter()
        .map(|a| a.regra)
        .collect()
}

fn acusa(linha: &str, regra: &str) {
    let r = regras(linha);
    assert!(
        r.contains(&regra),
        "esperava {regra} em {linha:?}, veio {r:?}"
    );
}

fn ignora(linha: &str) {
    let r = regras(linha);
    assert!(r.is_empty(), "nao esperava achado em {linha:?}, veio {r:?}");
}

const TAX: &str = "personal-data.tax-id";
const EMAIL: &str = "personal-data.email";
const PHONE: &str = "personal-data.phone";
const IP: &str = "personal-data.private-ip";
const UP: &str = "personal-data.user-path";
const PIX: &str = "personal-data.pix-key";

fn cpf() -> String {
    ["529", ".982", ".247-25"].concat()
}
fn cnpj() -> String {
    ["11", ".222", ".333/0001-81"].concat()
}

#[test]
fn tax_id_acusa() {
    acusa(&format!("doc {}", cpf()), TAX);
    acusa(&format!("doc {}", cnpj()), TAX);
    acusa(&["cpf: 5299", "8224725"].concat(), TAX);
    acusa(&["DOCUMENTO=5299", "8224725"].concat(), TAX);
    acusa(&["Cnpj 1122233", "3000181"].concat(), TAX);
}

#[test]
fn tax_id_nao_acusa() {
    ignora(&["529", ".982", ".247-26"].concat());
    ignora(&["111", ".111", ".111-11"].concat());
    ignora(&["id 5299", "8224725"].concat());
    ignora(&["cpf: 5299", "82247250"].concat());
    ignora(&["9", &cpf()].concat());
}

#[test]
fn cpf_e_cnpj_validos() {
    assert!(cpf_valido(&[5, 2, 9, 9, 8, 2, 2, 4, 7, 2, 5]));
    assert!(!cpf_valido(&[5, 2, 9, 9, 8, 2, 2, 4, 7, 2, 6]));
    assert!(!cpf_valido(&[1; 11]));
    assert!(cnpj_valido(&[1, 1, 2, 2, 2, 3, 3, 3, 0, 0, 0, 1, 8, 1]));
    assert!(!cnpj_valido(&[1, 1, 2, 2, 2, 3, 3, 3, 0, 0, 0, 1, 8, 2]));
    assert!(!cnpj_valido(&[0; 14]));
}

#[test]
fn pix_key() {
    let uuid = ["123e4567", "e89b", "42d3", "a456", "426614174000"].join("-");
    assert_eq!(regras(&format!("chave pix: {uuid}")), vec![PIX]);
    ignora(&format!("id {uuid}"));
    ignora("pix 123e4567-e89b-12d3-a456-426614174000");
    let email = ["fulano", "@empresa.com.br"].concat();
    assert_eq!(regras(&format!("PIX {email}")), vec![PIX]);
    assert_eq!(regras(&format!("pix {}", cpf())), vec![PIX]);
    let tel = ["(11) 98765", "-4321"].concat();
    assert_eq!(regras(&format!("pix {tel}")), vec![PIX]);
}

#[test]
fn email() {
    acusa(&["fulano", "@empresa.com.br"].concat(), EMAIL);
    for v in [
        "a@example.com",
        "a@EXAMPLE.org",
        "a@example.net",
        "a@foo.example",
        "a@foo.test",
        "a@foo.invalid",
        "a@localhost",
        "noreply@empresa.com",
        "No-Reply@empresa.com",
        "donotreply@empresa.com",
        "git@github.com",
        "icon@2x.png",
        "a@b.webp",
        "${A}@empresa.com",
        "a@${D}.com",
        "{{u}}@empresa.com",
    ] {
        ignora(v);
    }
}

#[test]
fn email_exige_fim_de_tld() {
    for v in ["user@host.com1", "a@b.com_x", "user@host.comX9"] {
        let linha = ["fulano", &v[v.find('@').unwrap()..]].concat();
        ignora(&linha);
    }
    for sufixo in [".", ",", ")", ">", "\"", " ", ""] {
        let linha = ["fulano", "@empresa.com.br", sufixo].concat();
        acusa(&linha, EMAIL);
    }
}

#[test]
fn email_permitido_pela_denylist() {
    let d = compilar(&Denylist {
        allowed_git_emails: vec![
            "*@users.noreply.github.com".into(),
            ["ok", "@empresa.com"].concat(),
        ],
        ..Default::default()
    })
    .unwrap();
    let a = ["Fulano", "@Users.Noreply", ".GitHub.com"].concat();
    assert!(detectar_linha(a.as_bytes(), Some(&d)).is_empty());
    assert!(detectar_linha(["ok", "@empresa.com"].concat().as_bytes(), Some(&d)).is_empty());
    assert_eq!(
        detectar_linha(["outro", "@empresa.com"].concat().as_bytes(), Some(&d)).len(),
        1
    );
}

#[test]
fn phone() {
    for v in [
        ["(11) 98765", "-4321"].concat(),
        ["+55 11 98765", "-4321"].concat(),
        ["+55 (21) 3456", "-7890"].concat(),
        ["+5511", "987654321"].concat(),
    ] {
        acusa(&format!("tel {v} fim"), PHONE);
    }
    for v in ["1234-5678", "98765-4321", "2024-12-12", "(11) 99999-9999"] {
        ignora(v);
    }
}

#[test]
fn private_ip() {
    for v in [
        ["10.0", ".0.5"].concat(),
        ["192.168", ".1.20"].concat(),
        ["172.20", ".0.3"].concat(),
        ["100.101", ".102.103"].concat(),
    ] {
        acusa(&format!("host {v}"), IP);
        acusa(&format!("host={v}:8080"), IP);
    }
    for v in [
        "127.0.0.1",
        "8.8.8.8",
        "172.32.0.1",
        "100.128.0.1",
        "192.168.1.256",
        "1.10.0.0.5",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "192.0.2.10",
        "198.51.100.7",
        "203.0.113.9",
    ] {
        ignora(v);
    }
}

#[test]
fn user_path() {
    for v in [
        ["C:\\Users", "\\fulano\\x"].concat(),
        ["c:/Users", "/fulano"].concat(),
        ["/home", "/fulano/x"].concat(),
        ["/Users", "/fulano/x"].concat(),
        ["D:\\Ambi", "ente\\x"].concat(),
    ] {
        acusa(&v, UP);
        acusa(&format!("path=\"{v}\""), UP);
    }
    for n in [
        "runner",
        "user",
        "USERNAME",
        "<user>",
        "<name>",
        "%USERNAME%",
        "$USER",
        "${USER}",
        "you",
        "Example",
        "name",
        "Public",
        "Default",
        "*",
        "...",
        "…",
    ] {
        ignora(&format!("/home/{n}/x"));
        ignora(&format!("C:\\Users\\{n}\\x"));
    }
    ignora("https://example.com/home/x");
    ignora("https://api.github.com/users/x");
    ignora("see https://x.org/Users/fulano");
    ignora("/users/fulano");
}

#[test]
fn private_term_e_intervalo_vazio() {
    let d = compilar(&Denylist {
        literais: vec!["Segredo".into()],
        ..Default::default()
    })
    .unwrap();
    let a = detectar_linha(b"um segredo aqui", Some(&d));
    assert_eq!(
        (a[0].regra, a[0].inicio, a[0].fim),
        ("personal-data.private-term", 3, 10)
    );
    let d = compilar(&Denylist {
        regex: vec!["x*".into()],
        ..Default::default()
    })
    .unwrap();
    assert!(detectar_linha(b"abc", Some(&d)).is_empty());
}

#[test]
fn eh_fixture_casos() {
    for c in [
        "tests/a.rs",
        "src/x/Fixtures/a.json",
        "src/foo.test.ts",
        "a/b.spec.js",
        "x/a_test.go",
        "src/__tests__/a.js",
        "testdata\\a",
    ] {
        assert!(eh_fixture(c), "{c}");
    }
    for c in ["src/contest/a.rs", "latest.txt", "src/a.rs", "test"] {
        assert!(!eh_fixture(c), "{c}");
    }
}

#[test]
fn binario_so_user_path() {
    let mut b = b"\0\0abc ".to_vec();
    b.extend(cpf().bytes());
    b.push(0);
    b.extend(["C:\\Users", "\\fulano"].concat().bytes());
    assert!(eh_binario(&b));
    assert!(!eh_binario(b"texto"));
    let a = detectar_binario(&b);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].regra, UP);
}

#[test]
fn achado_tem_intervalo_do_valor() {
    let linha = ["x ", "fulano", "@empresa.com.br", " y"].concat();
    let a = detectar_linha(linha.as_bytes(), None);
    assert_eq!((a[0].inicio, a[0].fim), (2, 23));
}

#[test]
fn tipos() {
    assert_eq!(tipo_da_regra("personal-data.private-term"), "denylist");
    assert_eq!(tipo_da_regra("personal-data.pix-key"), "pix-key");
    assert_eq!(tipo_da_regra("personal-data.user-path"), "user-path");
}

#[test]
fn caminho_com_ancora_a_esquerda() {
    ignora("PATH=$PATH:/usr/local/bin");
    ignora("volumes: - ./data:/var/lib/x");
    assert!(detectar_binario(b"PATH=$PATH:/usr/local/bin ./data:/var/lib/x").is_empty());
}

#[test]
fn caminho_windows_com_barra_dobrada() {
    let v = ["\"C:\\\\Users", "\\\\fulano\""].concat();
    acusa(&v, UP);
    acusa(&["d:\\\\Ambi", "ente\\\\x"].concat(), UP);
}

#[test]
fn versoes_de_pacote_nao_sao_email() {
    for v in [
        "core@7.22.5",
        "lodash@4.17.21",
        "module@v1.2.3",
        "/pkg@1.0.0:",
        "a@1.2",
    ] {
        ignora(v);
    }
    acusa(&["fulano", "@v1.empresa.com"].concat(), EMAIL);
}

#[test]
fn dominios_publicos_e_de_exemplo_sao_ignorados_sem_denylist() {
    for v in [
        "eu@users.noreply.github.com",
        "Eu@Users.Noreply.GitHub.com",
        "a@exemplo.com",
        "a@exemplo.org",
        "a@exemplo.net",
        "a@ejemplo.com",
        "a@qualquer.exemplo",
    ] {
        assert!(detectar_linha(v.as_bytes(), None).is_empty(), "{v}");
    }
    // Só o domínio exato é público: um subdomínio de terceiros continua acusado.
    let alheio = ["a", "@users.noreply.github.com.evil", ".org"].concat();
    assert_eq!(detectar_linha(alheio.as_bytes(), None).len(), 1);
}

#[test]
fn placeholders_em_portugues_nao_acusam_caminho_de_usuario() {
    for nome in ["nome", "Nome", "usuario", "USUARIO"] {
        let win = [r"C:\Us", r"ers\", nome, r"\proj"].concat();
        let unix = ["/ho", "me/", nome, "/proj"].concat();
        assert!(detectar_linha(win.as_bytes(), None).is_empty(), "{nome}");
        assert!(detectar_linha(unix.as_bytes(), None).is_empty(), "{nome}");
    }
}

#[test]
fn pix_so_como_palavra() {
    let uuid = "123e4567-e89b-42d3-a456-426614174000";
    ignora(&format!("PixelEngine {uuid}"));
    ignora(&format!("const pixelRatio = 2; const id = \"{uuid}\";"));
    acusa(&format!("chave pix: {uuid}"), PIX);
    acusa(&format!("CHAVE PIX={uuid}"), PIX);
    acusa(&format!("pix_key {uuid}"), PIX);
    ignora(&format!("pixels {uuid}"));
    acusa(&format!("pixKey: {uuid}"), PIX);
    acusa(&format!("chavePix = {uuid}"), PIX);
    acusa(&format!("PIX: {uuid}"), PIX);
    acusa(&format!("chave pix: {uuid}"), PIX);
    for palavra in ["PIXEL", "PIXELS", "Pixel", "pIxEl"] {
        ignora(&format!("{palavra} {uuid}"));
    }
}

#[test]
fn lockfiles_pulam_so_o_email() {
    for nome in [
        "Cargo.lock",
        "sub/package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "composer.lock",
        "Gemfile.lock",
        "poetry.lock",
        "go.sum",
        "sub\\Cargo.LOCK",
    ] {
        assert!(eh_lockfile(nome), "{nome}");
    }
    for nome in [
        "Cargo.toml",
        "package.json",
        "AUTHORS",
        ".mailmap",
        "lock.txt",
    ] {
        assert!(!eh_lockfile(nome), "{nome}");
    }
    let linha = format!("autor {}", ["jane", "@empresa", ".com"].concat());
    assert!(!detectar_linha_em(linha.as_bytes(), None, true).is_empty());
    assert!(detectar_linha_em(linha.as_bytes(), None, false).is_empty());
    let cpf_linha = format!("doc {}", cpf());
    assert!(!detectar_linha_em(cpf_linha.as_bytes(), None, false).is_empty());
}

#[test]
fn caminhos_de_servico_e_pastas_de_ci_nao_acusam() {
    for nome in [
        "node",
        "root",
        "vscode",
        "linuxbrew",
        "ubuntu",
        "codespace",
        "gitpod",
        "circleci",
        "jenkins",
        "app",
        "Node",
        "VSCODE",
    ] {
        ignora(&format!("WORKDIR /home/{nome}/app"));
    }
    for pasta in [
        "hostedtoolcache",
        "vcpkg",
        "actions-runner",
        "tools",
        "VcPkg",
    ] {
        ignora(&["C:", "\\", pasta, "\\windows\\x"].concat());
    }
    // Rota de SPA continua acusada (nível baixo).
    acusa(&["{ path: \"/ho", "me/settings\" }"].concat(), UP);
}

#[test]
fn ip_terminado_em_zero_nao_acusa() {
    ignora("Version=10.0.0.0");
    ignora("oldVersion=\"0.0.0.0-10.0.0.0\"");
    acusa(&["host 10.0", ".0.5"].concat(), IP);
}

#[test]
fn dominio_test_com_e_ignorado() {
    ignora("contato test@test.com");
    assert!(dominio_ignorado("test.com"));
    assert!(dominio_ignorado("a.invalid"));
    assert!(dominio_ignorado("example.com"));
    assert!(!dominio_ignorado("empresa.com"));
}

#[test]
fn enderecos_de_servico_do_github_nao_acusam() {
    let suporte = format!("{}@{}", "support", "github.com");
    let acao = format!("{}@{}", "action", "github.com");
    let pessoa = format!("{}@{}", "someone", "github.com");
    ignora(&format!("Signed-off-by: dependabot[bot] <{suporte}>"));
    ignora(&format!("Co-authored-by: github-actions <{acao}>"));
    assert!(email_de_servico(&suporte));
    assert!(email_de_servico(&acao));
    acusa(&format!("contato {pessoa}"), EMAIL);
    assert!(!email_de_servico(&pessoa));
}

#[test]
fn atalhos_do_emulador_android_nao_acusam() {
    ignora("http://10.0.2.2:8080");
    ignora("http://10.0.3.2:8080");
    for v in [["10.0", ".2.3"].concat(), ["10.0", ".4.2"].concat()] {
        acusa(&format!("host {v}"), IP);
    }
}

#[test]
fn conta_de_servico_do_firebase_nao_acusa() {
    let exato = ["securetoken", "@system.gserviceaccount", ".com"].concat();
    ignora(&format!("iss: {exato}"));
    ignora(&exato.to_uppercase());
    ignora(&format!("https://x.test/x509/{exato}"));
    for outro in [
        ["outro", "@system.gserviceaccount", ".com"].concat(),
        ["minha-conta", "@meu-projeto.iam.gserviceaccount", ".com"].concat(),
        format!("x{exato}"),
        format!("joao.{exato}"),
        format!("{exato}.br"),
        format!("{exato}x"),
        ["securetoken", "@sub.system.gserviceaccount", ".com"].concat(),
    ] {
        acusa(&format!("conta {outro}"), EMAIL);
    }
}
