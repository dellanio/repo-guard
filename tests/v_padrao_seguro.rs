//! Validador `secure-defaults` (Tarefa 10): leitores de nginx, Apache, HAProxy, Caddy, Traefik,
//! `go.mod`/`go.work`/`//go:debug` e `Cargo.toml`. Parte de código (Tarefa 6 do Plano 2b-1): regras
//! próprias do Opengrep em `src/conectores/secure-defaults/rules/`. Os testes com o Opengrep real exigem
//! `REPOGUARD_TEST_TOOLS=1` (e a ferramenta na pasta de `REPOGUARD_TOOLS_DIR`); sem isso, retornam cedo.
//!
//! As fixtures de código ficam em `src/conectores/secure-defaults/fixtures/codigo/*.fixture`, para a
//! auto-varredura não as achar, e o teste as copia com a extensão real para uma pasta temporária.

mod comum;

use comum::RepoTeste;
use repoguard::conectores::declarativo::regras_embutidas;
use repoguard::conectores::{PadraoSeguro, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::Texto;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::validador::{self, Contexto, SaidaValidador, Validador};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const TLS_OFF: &str = "secure-defaults.tls-verification-disabled";
const ANTIGO: &str = "secure-defaults.legacy-tls-protocol";
const GRUPOS: &str = "secure-defaults.fixed-key-exchange-groups";
const GODEBUG: &str = "secure-defaults.weakening-godebug";
const RUSTLS: &str = "secure-defaults.rustls-without-post-quantum";

fn contexto(dir: &TempDir, arquivos: &[(&str, &[u8])]) -> Contexto {
    let mut rastreados = Vec::new();
    for (rel, conteudo) in arquivos {
        let p = dir.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, conteudo).unwrap();
        rastreados.push((*rel).to_string());
    }
    Contexto {
        escopo: Escopo::para_teste(dir.path().to_path_buf(), rastreados, vec![]),
        stacks: vec![],
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

fn rodar(arquivos: &[(&str, &str)]) -> SaidaValidador {
    let brutos: Vec<(&str, &[u8])> = arquivos.iter().map(|(a, b)| (*a, b.as_bytes())).collect();
    rodar_bytes(&brutos)
}

/// Só os leitores de configuração, sem o Opengrep, mesmo que ele esteja instalado: o resultado não depende
/// da máquina, e só os testes com `REPOGUARD_TEST_TOOLS=1` rodam a ferramenta de verdade.
fn rodar_bytes(arquivos: &[(&str, &[u8])]) -> SaidaValidador {
    let dir = TempDir::new().unwrap();
    let ctx = contexto(&dir, arquivos);
    PadraoSeguro.executar_com(&ctx, None).unwrap()
}

fn de<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a repoguard::modelo::Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

fn sem_criticas(s: &SaidaValidador) {
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

// ---- nginx ---------------------------------------------------------------------------------------

#[test]
fn nginx_sem_diretiva_nao_critica() {
    let s = rodar(&[(
        "nginx.conf",
        "events {}\nhttp { server { listen 443 ssl; } }\n",
    )]);
    sem_criticas(&s);
    assert!(s.conferir_a_mao.is_empty());
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn nginx_lista_com_hibrido_nao_critica() {
    let s = rodar(&[(
        "nginx.conf",
        "http { ssl_ecdh_curve X25519MLKEM768:X25519; }\n",
    )]);
    sem_criticas(&s);
    // sem diferenciar maiúsculas
    let s = rodar(&[("nginx.conf", "ssl_ecdh_curve x25519mlkem768:x25519;\n")]);
    sem_criticas(&s);
}

#[test]
fn nginx_lista_sem_hibrido_e_medio() {
    let s = rodar(&[(
        "nginx.conf",
        "http {\n  ssl_ecdh_curve X25519:prime256v1;\n}\n",
    )]);
    let c = de(&s, GRUPOS);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("nginx.conf"));
    assert_eq!(c[0].local.linha, Some(2));
    assert_eq!(
        c[0].evidencia.em(Idioma::En),
        "ssl_ecdh_curve X25519:prime256v1"
    );
}

#[test]
fn nginx_conf_command_groups_sem_hibrido_e_medio() {
    let s = rodar(&[(
        "nginx.conf",
        "ssl_conf_command Groups X25519:P-256;\nssl_conf_command Options PrioritizeChaCha;\n",
    )]);
    assert_eq!(de(&s, GRUPOS).len(), 1, "{:?}", s.criticas);
    let ok = rodar(&[(
        "nginx.conf",
        "ssl_conf_command Curves X25519MLKEM768:X25519;\n",
    )]);
    sem_criticas(&ok);
}

#[test]
fn nginx_ssl_protocols_tlsv1_e_medio() {
    let s = rodar(&[("nginx.conf", "ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\n")]);
    let c = de(&s, ANTIGO);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].evidencia.em(Idioma::En), "ssl_protocols TLSv1");
    // upstream também
    let s = rodar(&[("nginx.conf", "proxy_ssl_protocols SSLv3 TLSv1.3;\n")]);
    assert_eq!(de(&s, ANTIGO).len(), 1);
}

#[test]
fn nginx_lista_que_exclui_tls13_e_medio() {
    let s = rodar(&[("nginx.conf", "ssl_protocols TLSv1.2;\n")]);
    assert_eq!(de(&s, ANTIGO).len(), 1, "{:?}", s.criticas);
    sem_criticas(&rodar(&[(
        "nginx.conf",
        "ssl_protocols TLSv1.2 TLSv1.3;\n",
    )]));
}

#[test]
fn nginx_proxy_ssl_verify_off_e_alto_e_on_nao() {
    let s = rodar(&[("nginx.conf", "location / { proxy_ssl_verify off; }\n")]);
    assert_eq!(de(&s, TLS_OFF).len(), 1, "{:?}", s.criticas);
    sem_criticas(&rodar(&[("nginx.conf", "proxy_ssl_verify on;\n")]));
    // ausência da diretiva com proxy_pass https não é critica (só o `off` explícito)
    sem_criticas(&rodar(&[(
        "nginx.conf",
        "location / { proxy_pass https://x; }\n",
    )]));
}

#[test]
fn nginx_diretiva_comentada_nao_critica() {
    let s = rodar(&[(
        "nginx.conf",
        "# ssl_protocols TLSv1;\nhttp {\n    #proxy_ssl_verify off;\n    ssl_session_cache shared:SSL:1m; # ssl_ecdh_curve X25519;\n}\n",
    )]);
    sem_criticas(&s);
}

#[test]
fn nginx_crlf_funciona() {
    let s = rodar(&[(
        "nginx.conf",
        "http {\r\n  ssl_protocols TLSv1.1 TLSv1.3;\r\n  proxy_ssl_verify off;\r\n}\r\n",
    )]);
    assert_eq!(de(&s, ANTIGO).len(), 1, "{:?}", s.criticas);
    assert_eq!(de(&s, TLS_OFF).len(), 1);
    assert_eq!(de(&s, TLS_OFF)[0].local.linha, Some(3));
}

#[test]
fn nginx_multilinha_e_varias_por_linha() {
    let s = rodar(&[(
        "nginx.conf",
        "ssl_protocols\n   TLSv1\n   TLSv1.3;\nproxy_ssl_verify on; ssl_ecdh_curve \"X25519\";\n",
    )]);
    let a = de(&s, ANTIGO);
    assert_eq!(a.len(), 1, "{:?}", s.criticas);
    assert_eq!(a[0].local.linha, Some(1));
    let g = de(&s, GRUPOS);
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].local.linha, Some(4));
}

#[test]
fn nginx_valor_externo_vai_para_conferir() {
    let s = rodar(&[("nginx.conf", "ssl_ecdh_curve $CURVES;\n")]);
    sem_criticas(&s);
    assert_eq!(s.conferir_a_mao.len(), 1, "{:?}", s.conferir_a_mao);
    assert_eq!(s.conferir_a_mao[0].arquivo.as_deref(), Some("nginx.conf"));
    assert_eq!(s.conferir_a_mao[0].linha, Some(1));
    assert!(
        s.conferir_a_mao[0]
            .o_que
            .em(Idioma::En)
            .contains("ssl_ecdh_curve")
    );
}

#[test]
fn nginx_externo_misturado_na_lista_de_protocolos() {
    let s = rodar(&[("nginx.conf", "ssl_protocols TLSv1 $EXTRA;\n")]);
    // o literal antigo continua criticado e o externo vira conferir
    assert_eq!(de(&s, ANTIGO).len(), 1, "{:?}", s.criticas);
    assert_eq!(s.conferir_a_mao.len(), 1);
    // sem literal antigo: só conferir
    let s = rodar(&[("nginx.conf", "ssl_protocols TLSv1.2 $EXTRA;\n")]);
    sem_criticas(&s);
    assert_eq!(s.conferir_a_mao.len(), 1);
    // externo no proxy_ssl_verify
    let s = rodar(&[("nginx.conf", "proxy_ssl_verify ${VERIFY};\n")]);
    sem_criticas(&s);
    assert_eq!(s.conferir_a_mao.len(), 1);
}

/// `(o_que, chave do motivo)` dos itens de `cobertura.fora`; um `o_que` que é mensagem sai como chave.
fn fora(s: &SaidaValidador) -> Vec<(&str, &'static str)> {
    s.cobertura
        .fora
        .iter()
        .map(|f| {
            let o_que = match &f.o_que {
                Texto::Literal(t) => t.as_str(),
                Texto::Msg(m) => m.chave(),
            };
            (o_que, f.motivo.chave())
        })
        .collect()
}

const INCLUDE_FORA: &str = "secure-defaults.include_outside";

#[test]
fn include_fora_do_repositorio_vai_para_cobertura_fora() {
    let s = rodar(&[(
        "nginx.conf",
        "include /etc/nginx/conf.d/*.conf;\ninclude conf.d/local.conf;\ninclude ../fora.conf;\ninclude \"/etc/nginx/conf.d/*.conf\";\n",
    )]);
    sem_criticas(&s);
    assert!(s.conferir_a_mao.is_empty(), "{:?}", s.conferir_a_mao);
    // O alvo como escrito (sem aspas), uma vez só.
    assert_eq!(
        fora(&s),
        vec![
            ("/etc/nginx/conf.d/*.conf", INCLUDE_FORA),
            ("../fora.conf", INCLUDE_FORA),
        ]
    );
    // Apache e Caddy
    let a = rodar(&[(
        "httpd.conf",
        "Include /etc/httpd/extra/ssl.conf\nIncludeOptional conf/x.conf\n",
    )]);
    assert!(a.conferir_a_mao.is_empty(), "{:?}", a.conferir_a_mao);
    assert_eq!(fora(&a), vec![("/etc/httpd/extra/ssl.conf", INCLUDE_FORA)]);
    let c = rodar(&[(
        "Caddyfile",
        "import /etc/caddy/snippets/*\nimport snippet_nome\n",
    )]);
    assert!(c.conferir_a_mao.is_empty(), "{:?}", c.conferir_a_mao);
    assert_eq!(fora(&c), vec![("/etc/caddy/snippets/*", INCLUDE_FORA)]);
}

#[test]
fn include_fora_leva_o_alvo_sem_caractere_de_controle() {
    let s = rodar(&[("nginx.conf", "include \"/etc/\u{1b}[31mx.conf\";\n")]);
    assert_eq!(fora(&s), vec![("/etc/[31mx.conf", INCLUDE_FORA)]);
}

#[test]
fn nginx_tipico_com_include_de_mime_types_fica_elegivel_a_seguro() {
    let s = rodar(&[(
        "deploy/nginx.conf",
        "user nginx;\nevents {}\nhttp {\n    include /etc/nginx/mime.types;\n    default_type application/octet-stream;\n    server {\n        listen 443 ssl;\n        ssl_protocols TLSv1.2 TLSv1.3;\n        ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n        location /api {\n            proxy_pass https://upstream;\n            proxy_ssl_verify on;\n        }\n    }\n}\n",
    )]);
    sem_criticas(&s);
    // Nenhum `conferir_a_mao` do secure-defaults: nada limita o veredito a `com_ressalvas`.
    assert!(s.conferir_a_mao.is_empty(), "{:?}", s.conferir_a_mao);
    assert_eq!(fora(&s), vec![("/etc/nginx/mime.types", INCLUDE_FORA)]);
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn valor_externo_em_diretiva_de_seguranca_continua_em_conferir() {
    let s = rodar(&[(
        "nginx.conf",
        "include /etc/nginx/mime.types;\nssl_protocols $PROTOCOLOS;\n",
    )]);
    assert_eq!(s.conferir_a_mao.len(), 1, "{:?}", s.conferir_a_mao);
    assert!(
        s.conferir_a_mao[0]
            .o_que
            .em(Idioma::En)
            .contains("ssl_protocols")
    );
    assert_eq!(fora(&s), vec![("/etc/nginx/mime.types", INCLUDE_FORA)]);
}

#[test]
fn include_dentro_da_raiz_nao_vai_para_conferir() {
    let dir = TempDir::new().unwrap();
    let raiz = dir.path().to_string_lossy().replace('\\', "/");
    let conf = format!("include {raiz}/conf.d/a.conf;\n");
    let ctx = contexto(&dir, &[("nginx.conf", conf.as_bytes())]);
    let s = PadraoSeguro.executar_com(&ctx, None).unwrap();
    assert!(s.conferir_a_mao.is_empty(), "{:?}", s.conferir_a_mao);
    assert!(s.cobertura.fora.is_empty(), "{:?}", s.cobertura.fora);
}

#[test]
fn nginx_fixture_tem_tres_criticas() {
    let s = rodar(&[(
        "deploy/nginx/nginx.conf",
        include_str!("../src/conectores/secure-defaults/fixtures/nginx.conf.fixture"),
    )]);
    assert_eq!(de(&s, ANTIGO).len(), 1, "{:?}", s.criticas);
    assert_eq!(de(&s, GRUPOS).len(), 1);
    assert_eq!(de(&s, TLS_OFF).len(), 1);
    assert_eq!(s.criticas.len(), 3);
}

#[test]
fn bytes_invalidos_e_nulos_nao_quebram() {
    let mut lixo: Vec<u8> = b"ssl_protocols TLSv1 ".to_vec();
    lixo.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80]);
    lixo.extend_from_slice(b";\n");
    let s = rodar_bytes(&[("nginx.conf", &lixo)]);
    assert_eq!(de(&s, ANTIGO).len(), 1, "{:?}", s.criticas);
    for rel in [
        "Caddyfile",
        "haproxy.cfg",
        "httpd.conf",
        "traefik.yml",
        "go.mod",
        "Cargo.toml",
    ] {
        rodar_bytes(&[(rel, &[0xff, 0xfe, 0x00, b'{', b'"', b'\\'])]);
    }
}

#[test]
fn evidencia_nao_leva_caractere_de_controle() {
    let s = rodar(&[(
        "nginx.conf",
        "ssl_ecdh_curve \"X25519\u{1b}[31m:prime256v1\";\n",
    )]);
    let c = de(&s, GRUPOS);
    assert_eq!(c.len(), 1);
    assert!(!c[0].evidencia.em(Idioma::En).chars().any(char::is_control));
}

// ---- Apache --------------------------------------------------------------------------------------

#[test]
fn apache_sslopensslconfcmd_groups_sem_hibrido_e_medio() {
    let s = rodar(&[(
        "httpd.conf",
        "<VirtualHost *:443>\n  SSLOpenSSLConfCmd Groups X25519:secp256r1\n</VirtualHost>\n",
    )]);
    let c = de(&s, GRUPOS);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, Some(2));
    sem_criticas(&rodar(&[(
        "httpd.conf",
        "SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519\n",
    )]));
}

#[test]
fn apache_sslprotocol_regras() {
    // `all` não é acusado (decisão do registro)
    sem_criticas(&rodar(&[("httpd.conf", "SSLProtocol all\n")]));
    sem_criticas(&rodar(&[(
        "httpd.conf",
        "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n",
    )]));
    sem_criticas(&rodar(&[(
        "httpd.conf",
        "SSLProtocol -all +TLSv1.2 +TLSv1.3\n",
    )]));
    for linha in [
        "SSLProtocol +TLSv1\n",
        "SSLProtocol all +TLSv1.1\n",
        "SSLProtocol TLSv1 TLSv1.2 TLSv1.3\n",
        "SSLProtocol +SSLv3\n",
        "SSLProxyProtocol +TLSv1.1\n",
        "SSLProtocol -all +TLSv1.2\n",
        "SSLProtocol TLSv1.2\n",
        "sslprotocol all -TLSv1.3\n",
    ] {
        let s = rodar(&[("httpd.conf", linha)]);
        assert_eq!(de(&s, ANTIGO).len(), 1, "{linha}: {:?}", s.criticas);
    }
    // o antigo é desligado depois
    sem_criticas(&rodar(&[("httpd.conf", "SSLProtocol +TLSv1 -TLSv1\n")]));
}

#[test]
fn apache_proxy_verify_e_continuacao() {
    let s = rodar(&[(
        "apache2.conf",
        "SSLProxyVerify none\nSSLProxyCheckPeerName off\nSSLProxyVerify require\nSSLProxyCheckPeerExpire on\n",
    )]);
    assert_eq!(de(&s, TLS_OFF).len(), 2, "{:?}", s.criticas);
    let s = rodar(&[("apache2.conf", "SSLProtocol all \\\n   +TLSv1\n")]);
    let c = de(&s, ANTIGO);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].local.linha, Some(1));
    // externo
    let s = rodar(&[("apache2.conf", "SSLProxyVerify ${PV}\n")]);
    sem_criticas(&s);
    assert_eq!(s.conferir_a_mao.len(), 1);
}

// ---- HAProxy -------------------------------------------------------------------------------------

#[test]
fn haproxy_server_verify_none_e_alto() {
    let servidor = format!(
        "backend app\n    server a {}:443 ssl verify none check\n",
        ["10.0", ".0.1"].concat()
    );
    let s = rodar(&[("haproxy.cfg", servidor.as_str())]);
    let c = de(&s, TLS_OFF);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, Some(2));
    let g = rodar(&[("haproxy.cfg", "global\n  ssl-server-verify none\n")]);
    assert_eq!(de(&g, TLS_OFF).len(), 1);
    let d = rodar(&[(
        "haproxy.cfg",
        "defaults\n  default-server ssl verify none\n",
    )]);
    assert_eq!(de(&d, TLS_OFF).len(), 1);
}

#[test]
fn haproxy_bind_verify_none_nao_critica() {
    let s = rodar(&[(
        "haproxy.cfg",
        "frontend f\n    bind :443 ssl crt /etc/ssl/x.pem verify none\n    server a 1.1.1.1:443 ssl verify required ca-file /etc/ca.pem\n",
    )]);
    sem_criticas(&s);
}

#[test]
fn haproxy_curvas_e_versoes() {
    let s = rodar(&[(
        "haproxy.cfg",
        "global\n  ssl-default-bind-curves X25519:P-256\n  ssl-default-server-options ssl-min-ver TLSv1.0\nfrontend f\n  bind :443 ssl crt x curves X25519MLKEM768:X25519 force-tlsv11\n",
    )]);
    assert_eq!(de(&s, GRUPOS).len(), 1, "{:?}", s.criticas);
    assert_eq!(de(&s, ANTIGO).len(), 2);
    sem_criticas(&rodar(&[(
        "haproxy.cfg",
        "global\n  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv10\n",
    )]));
    // comentário e CRLF
    let s = rodar(&[(
        "haproxy.cfg",
        "backend b\r\n  # server a 1:1 ssl verify none\r\n  server a 1:1 ssl verify required # verify none\r\n",
    )]);
    sem_criticas(&s);
}

// ---- Caddy ---------------------------------------------------------------------------------------

#[test]
fn caddy_insecure_skip_verify_e_alto() {
    let s = rodar(&[(
        "Caddyfile",
        "example.com {\n  reverse_proxy https://app {\n    transport http {\n      tls_insecure_skip_verify\n    }\n  }\n}\n",
    )]);
    let c = de(&s, TLS_OFF);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, Some(4));
}

#[test]
fn caddy_curves_e_protocols() {
    let s = rodar(&[(
        "Caddyfile",
        "example.com {\n  tls {\n    curves x25519 secp256r1\n    protocols tls1.1 tls1.3\n  }\n}\n",
    )]);
    assert_eq!(de(&s, GRUPOS).len(), 1, "{:?}", s.criticas);
    assert_eq!(de(&s, ANTIGO).len(), 1);
    sem_criticas(&rodar(&[(
        "Caddyfile",
        "example.com {\n  tls {\n    curves x25519mlkem768 x25519\n    protocols tls1.2 tls1.3\n  }\n}\n",
    )]));
    // `protocols` fora de `tls` não conta
    sem_criticas(&rodar(&[(
        "Caddyfile",
        "{\n  servers {\n    protocols h1 h2\n  }\n}\n",
    )]));
    // transport http { tls_curves }
    let s = rodar(&[(
        "Caddyfile",
        ":80 {\n reverse_proxy x {\n  transport http {\n   tls_curves x25519\n  }\n }\n}\n",
    )]);
    assert_eq!(de(&s, GRUPOS).len(), 1);
}

#[test]
fn caddy_curves_env_vai_para_conferir() {
    let s = rodar(&[(
        "Caddyfile",
        "example.com {\n  tls {\n    curves {env.CURVES}\n  }\n}\n",
    )]);
    sem_criticas(&s);
    assert_eq!(s.conferir_a_mao.len(), 1, "{:?}", s.conferir_a_mao);
    assert_eq!(s.conferir_a_mao[0].linha, Some(3));
}

// ---- Traefik -------------------------------------------------------------------------------------

#[test]
fn traefik_insecure_skip_verify_e_alto() {
    let s = rodar(&[(
        "traefik.yml",
        "serversTransport:\n  insecureSkipVerify: true # só em dev\n",
    )]);
    let c = de(&s, TLS_OFF);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, Some(2));
    sem_criticas(&rodar(&[(
        "traefik.yml",
        "serversTransport:\n  insecureSkipVerify: false\n",
    )]));
    sem_criticas(&rodar(&[("traefik.yml", "# insecureSkipVerify: true\n")]));
    // TOML
    let t = rodar(&[(
        "traefik.toml",
        "[serversTransport]\n  insecureSkipVerify = true\n",
    )]);
    assert_eq!(de(&t, TLS_OFF).len(), 1);
}

#[test]
fn traefik_curve_preferences_sem_hibrido_e_medio() {
    let s = rodar(&[(
        "traefik/dynamic/tls.yml",
        "tls:\n  options:\n    o:\n      curvePreferences:\n        - CurveP256\n        - CurveP384\n      minVersion: VersionTLS11\n",
    )]);
    let g = de(&s, GRUPOS);
    assert_eq!(g.len(), 1, "{:?}", s.criticas);
    assert_eq!(g[0].local.linha, Some(4));
    assert_eq!(de(&s, ANTIGO).len(), 1);
    // em fluxo e com híbrido
    sem_criticas(&rodar(&[(
        "traefik.yml",
        "tls:\n  options:\n    o:\n      curvePreferences: [X25519MLKEM768, CurveP256]\n      minVersion: VersionTLS12\n",
    )]));
    let f = rodar(&[("traefik.yml", "curvePreferences: [CurveP256, CurveP384]\n")]);
    assert_eq!(de(&f, GRUPOS).len(), 1);
    // TOML multilinha
    let t = rodar(&[(
        "traefik.toml",
        "[tls.options.o]\n  curvePreferences = [\n    \"CurveP256\",\n    \"CurveP384\",\n  ]\n",
    )]);
    assert_eq!(de(&t, GRUPOS).len(), 1, "{:?}", t.criticas);
}

#[test]
fn traefik_modelo_externo_vai_para_conferir() {
    let s = rodar(&[("traefik.yml", "insecureSkipVerify: {{ env \"SKIP\" }}\n")]);
    sem_criticas(&s);
    assert_eq!(s.conferir_a_mao.len(), 1, "{:?}", s.conferir_a_mao);
}

// ---- Go ------------------------------------------------------------------------------------------

#[test]
fn gomod_godebug_tlsmlkem_0_e_medio() {
    let s = rodar(&[(
        "go.mod",
        include_str!("../src/conectores/secure-defaults/fixtures/go.mod.fixture"),
    )]);
    let c = de(&s, GODEBUG);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, Some(7));
    assert_eq!(c[0].evidencia.em(Idioma::En), "godebug tlsmlkem=0");
    let l = rodar(&[("go.mod", "module m\ngodebug tlssecpmlkem=0\n")]);
    assert_eq!(de(&l, GODEBUG).len(), 1);
}

#[test]
fn gomod_godebug_chaves_removidas_e_demais() {
    let s = rodar(&[(
        "go.mod",
        "module m\ngodebug (\n  tlsrsakex=1\n  x509sha1=1\n  tlssha1=1\n  x509negativeserial=1\n  x509sha256skid=0\n  tlsmaxrsasize=16384\n  tlsmaxrsasize=8192\n  tlsmlkem=1\n  tlsdemote256ecc=0\n)\nrequire (\n  godebug=1\n)\n",
    )]);
    assert_eq!(de(&s, GODEBUG).len(), 6, "{:?}", s.criticas);
    let removida = de(&s, GODEBUG)
        .into_iter()
        .filter(|c| {
            c.evidencia
                .em(Idioma::En)
                .contains("removed key; delete the line")
        })
        .count();
    assert_eq!(removida, 2);
}

#[test]
fn go_debug_diretiva_e_medio() {
    let s = rodar(&[(
        "cmd/app/main.go",
        "//go:debug tlsmlkem=0\n//go:debug panicnil=1\npackage main\n\nfunc main() {}\n",
    )]);
    let c = de(&s, GODEBUG);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, Some(1));
    assert_eq!(c[0].evidencia.em(Idioma::En), "//go:debug tlsmlkem=0");
    // fora de main é ignorada; depois do package também
    sem_criticas(&rodar(&[(
        "lib/x.go",
        "//go:debug tlsmlkem=0\npackage lib\n",
    )]));
    sem_criticas(&rodar(&[(
        "main.go",
        "package main\n//go:debug tlsmlkem=0\n",
    )]));
    // comentário de bloco antes do package não impede
    let b = rodar(&[(
        "main.go",
        "/* licença\n   texto */\n//go:debug tls3des=1\npackage main\n",
    )]);
    assert_eq!(de(&b, GODEBUG).len(), 1, "{:?}", b.criticas);
    // `vendor/` não conta. O `go.mod` está aí para haver configuração: um `.go` de `vendor/` sozinho é só
    // código, e sem o Opengrep (que estes testes não usam) o validador inteiro fica `not_verified`.
    sem_criticas(&rodar(&[
        ("go.mod", "module m\n"),
        ("vendor/x/main.go", "//go:debug tlsmlkem=0\npackage main\n"),
    ]));
}

#[test]
fn gomod_sem_godebug_nao_critica() {
    let s = rodar(&[("go.mod", "module m\n\ngo 1.24\n\nrequire x/y v1.0.0\n")]);
    sem_criticas(&s);
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn go_work_manda_no_godebug_do_gomod() {
    let weak = "godebug tlsmlkem=0\n";
    // com go.work na raiz: só as linhas do go.work são criticadas
    let s = rodar(&[
        ("go.work", "go 1.24\nuse ./svc\ngodebug tlssha1=1\n"),
        ("svc/go.mod", &format!("module svc\n{weak}")),
    ]);
    let c = de(&s, GODEBUG);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("go.work"));
    assert_eq!(c[0].evidencia.em(Idioma::En), "godebug tlssha1=1");
    assert_eq!(s.cobertura.itens_varridos, 2);
    // go.work em diretório irmão não vale: o go.mod continua criticado
    let s = rodar(&[
        ("outro/go.work", "go 1.24\n"),
        ("svc/go.mod", &format!("module svc\n{weak}")),
    ]);
    let c = de(&s, GODEBUG);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("svc/go.mod"));
    // go.work em diretório acima de um go.mod aninhado
    let s = rodar(&[
        ("mono/go.work", "go 1.24\n"),
        ("mono/a/b/go.mod", &format!("module b\n{weak}")),
    ]);
    sem_criticas(&s);
    // //go:debug no código continua valendo com go.work
    let s = rodar(&[
        ("go.work", "go 1.24\n"),
        ("main.go", "//go:debug tlsmlkem=0\npackage main\n"),
    ]);
    assert_eq!(de(&s, GODEBUG).len(), 1);
}

// ---- Cargo ---------------------------------------------------------------------------------------

#[test]
fn cargo_rustls_padrao_nao_critica() {
    sem_criticas(&rodar(&[(
        "Cargo.toml",
        "[package]\nname = \"a\"\n\n[dependencies]\nrustls = \"0.23\"\nserde = \"1\"\n",
    )]));
    sem_criticas(&rodar(&[(
        "Cargo.toml",
        "[dependencies]\nrustls = { version = \"0.23\", default-features = false, features = [\"ring\", \"aws-lc-rs\"] }\n",
    )]));
    sem_criticas(&rodar(&[(
        "Cargo.toml",
        "[dependencies]\nrustls = { version = \"0.23\", features = [\"ring\"] }\n",
    )]));
    // biblioteca neutra: sem provider declarado
    sem_criticas(&rodar(&[(
        "Cargo.toml",
        "[dependencies]\nrustls = { version = \"0.23\", default-features = false, features = [\"std\"] }\n",
    )]));
    sem_criticas(&rodar(&[(
        "Cargo.toml",
        "[dependencies]\nrustls = { version = \"0.23\", default-features = false, features = [\"ring\", \"fips\"] }\n",
    )]));
}

#[test]
fn cargo_rustls_so_ring_e_baixo() {
    let s = rodar(&[(
        "Cargo.toml",
        "[package]\nname = \"a\"\n\n[dependencies]\nserde = \"1\"\nrustls = { version = \"0.23\", default-features = false, features = [\"ring\", \"std\"] }\n",
    )]);
    let c = de(&s, RUSTLS);
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.linha, Some(6));
    // tabela própria, workspace e target
    for toml in [
        "[dependencies.rustls]\nversion = \"0.23\"\ndefault-features = false\nfeatures = [\"ring\"]\n",
        "[workspace.dependencies]\nrustls = { version = \"0.23\", default-features = false, features = [\"ring\"] }\n",
        "[target.'cfg(unix)'.dependencies]\nrustls = { version = \"0.23\", default-features = false, features = [\"ring\"] }\n",
        "[dependencies]\ntls = { package = \"rustls\", version = \"0.23\", default-features = false, features = [\"ring\"] }\n",
    ] {
        let s = rodar(&[("Cargo.toml", toml)]);
        assert_eq!(de(&s, RUSTLS).len(), 1, "{toml}: {:?}", s.criticas);
    }
    // herdada do workspace: julgada lá
    sem_criticas(&rodar(&[(
        "crates/a/Cargo.toml",
        "[dependencies]\nrustls = { workspace = true, features = [\"ring\"] }\n",
    )]));
}

#[test]
fn cargo_toml_invalido_vai_para_fora() {
    let s = rodar(&[("Cargo.toml", "[dependencies\nrustls = ")]);
    sem_criticas(&s);
    assert_eq!(s.cobertura.itens_varridos, 1);
    assert_eq!(s.cobertura.fora.len(), 1);
}

// ---- Aplicabilidade e cobertura --------------------------------------------------------------------

#[test]
fn sem_candidatos_e_pulado() {
    let dir = TempDir::new().unwrap();
    let ctx = contexto(&dir, &[("README.md", b"x"), ("src/lib.rs", b"fn f() {}")]);
    assert!(!PadraoSeguro.aplica(&ctx));
    let com = TempDir::new().unwrap();
    let ctx = contexto(&com, &[("Cargo.toml", b"[package]\n")]);
    assert!(PadraoSeguro.aplica(&ctx));
    // um go.mod em subpasta e um .go de teste de dados não contam sozinhos?
    let dir = TempDir::new().unwrap();
    let ctx = contexto(&dir, &[("vendor/x/y.rs", b"fn f() {}")]);
    assert!(!PadraoSeguro.aplica(&ctx));
    // Um `.go` em `vendor/` não conta para o `//go:debug`, mas é código: a parte de código o confere.
    let dir = TempDir::new().unwrap();
    let ctx = contexto(&dir, &[("vendor/x/y.go", b"package y")]);
    assert!(PadraoSeguro.aplica(&ctx));
}

#[test]
fn candidato_ilegivel_vira_item_fora() {
    let dir = TempDir::new().unwrap();
    let mut ctx = contexto(&dir, &[("go.mod", b"module m\n")]);
    // listado, mas ausente do disco
    ctx.escopo.rastreados.push("nginx.conf".to_string());
    let s = PadraoSeguro.executar_com(&ctx, None).unwrap();
    assert_eq!(s.cobertura.itens_varridos, 1);
    assert_eq!(s.cobertura.fora.len(), 1);
    assert_eq!(s.cobertura.fora[0].o_que.em(Idioma::En), "nginx.conf");
}

#[test]
fn arquivo_grande_demais_e_ilegivel() {
    let dir = TempDir::new().unwrap();
    let grande = vec![b'#'; 5 * 1024 * 1024 + 1];
    let ctx = contexto(&dir, &[("nginx.conf", &grande)]);
    let s = PadraoSeguro.executar_com(&ctx, None).unwrap();
    assert_eq!(s.cobertura.itens_varridos, 0);
    assert_eq!(s.cobertura.fora.len(), 1);
}

#[test]
fn caminhos_candidatos() {
    // nenhum desses é candidato sozinho? todos são.
    for rel in [
        "nginx.conf",
        "deploy/nginx/sites/app.conf",
        "etc/conf.d/app.conf",
        "etc/nginx/sites-enabled/app",
        "etc/sites-available/app",
        "httpd.conf",
        "apache2.conf",
        "docker/apache/extra/ssl.conf",
        "cfg/haproxy.cfg",
        "Caddyfile",
        "traefik.yml",
        "traefik.yaml",
        "traefik.toml",
        "infra/traefik/dynamic/x.yml",
        "go.mod",
        "go.work",
        "cmd/x/main.go",
        "Cargo.toml",
        "crates/a/Cargo.toml",
    ] {
        let dir = TempDir::new().unwrap();
        let ctx = contexto(&dir, &[(rel, b"")]);
        assert!(PadraoSeguro.aplica(&ctx), "{rel}");
    }
}

#[test]
fn registrado_em_todos() {
    assert!(todos().iter().any(|v| v.id() == "secure-defaults"));
}

#[test]
fn conferir_a_mao_nao_depende_do_validador_e_sai_uma_vez() {
    let s = rodar(&[("nginx.conf", "ssl_ecdh_curve $A:$B;\n")]);
    assert_eq!(s.conferir_a_mao.len(), 1);
    assert_eq!(s.conferir_a_mao[0].validador, "secure-defaults");
}

#[test]
fn sem_candidatos_o_executor_mostra_pulado_com_o_motivo() {
    use repoguard::validador::{EstadoValidador, executar_todos};
    use std::sync::Arc;
    use std::time::Duration;
    let dir = TempDir::new().unwrap();
    let ctx = contexto(&dir, &[("README.md", b"x")]);
    let r = executar_todos(
        vec![Box::new(PadraoSeguro)],
        Arc::new(ctx),
        Duration::from_secs(10),
    );
    let me = r.iter().find(|r| r.id == "secure-defaults").unwrap();
    assert_eq!(
        me.estado,
        EstadoValidador::Pulado(repoguard::i18n::msg::secure_defaults_not_applicable())
    );
}

#[test]
fn nginx_ssl_ecdh_curve_auto_e_o_padrao_e_nao_critica() {
    sem_criticas(&rodar(&[("nginx.conf", "ssl_ecdh_curve auto;\n")]));
    sem_criticas(&rodar(&[("nginx.conf", "ssl_ecdh_curve AUTO;\n")]));
    // lista clássica fixa continua criticada
    let s = rodar(&[("nginx.conf", "ssl_ecdh_curve X25519:prime256v1;\n")]);
    assert_eq!(de(&s, GRUPOS).len(), 1, "{:?}", s.criticas);
}

#[test]
fn tuplas_e_prefixos_do_openssl_35_sao_entendidos() {
    // Sem crítica: o híbrido está presente numa tupla (`/`), com ou sem espaços e prefixos `?`/`*`.
    for lista in [
        "X25519MLKEM768/X25519:prime256v1",
        "\"?*X25519MLKEM768 / X25519:P-256\"",
        "\"?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1\"",
        "DEFAULT",
    ] {
        sem_criticas(&rodar(&[(
            "nginx.conf",
            &format!("ssl_ecdh_curve {lista};\n"),
        )]));
        sem_criticas(&rodar(&[(
            "nginx.conf",
            &format!("ssl_conf_command Groups {lista};\n"),
        )]));
        sem_criticas(&rodar(&[(
            "httpd.conf",
            &format!("SSLOpenSSLConfCmd Groups {lista}\n"),
        )]));
        sem_criticas(&rodar(&[(
            "haproxy.cfg",
            &format!("global\n  ssl-default-bind-curves {lista}\n"),
        )]));
    }
    // Com crítica: `-` remove o híbrido; lista sem híbrido continua crítica.
    for lista in [
        "-X25519MLKEM768:X25519",
        "X25519:prime256v1",
        "DEFAULT:-X25519MLKEM768",
        "\"?*X25519 / prime256v1\"",
    ] {
        let s = rodar(&[("nginx.conf", &format!("ssl_ecdh_curve {lista};\n"))]);
        assert_eq!(de(&s, GRUPOS).len(), 1, "{lista}: {:?}", s.criticas);
        let s = rodar(&[("httpd.conf", &format!("SSLOpenSSLConfCmd Groups {lista}\n"))]);
        assert_eq!(de(&s, GRUPOS).len(), 1, "{lista}: {:?}", s.criticas);
        let s = rodar(&[(
            "haproxy.cfg",
            &format!("global\n  ssl-default-bind-curves {lista}\n"),
        )]);
        assert_eq!(de(&s, GRUPOS).len(), 1, "{lista}: {:?}", s.criticas);
    }
}

// ---- Parte de código (Opengrep) ------------------------------------------------------------------

fn com_ferramentas(teste: &str) -> bool {
    let sim = std::env::var("REPOGUARD_TEST_TOOLS").as_deref() == Ok("1");
    if !sim {
        eprintln!("{teste}: ignorado (defina REPOGUARD_TEST_TOOLS=1 para rodar o Opengrep)");
    }
    sim
}

fn pasta_fixtures_de_codigo() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/conectores/secure-defaults/fixtures/codigo")
}

/// Copia cada `<nome>.fixture` de `fixtures/codigo/` para `<dir>/<nome>` e devolve os nomes, em ordem.
fn copiar_fixtures_de_codigo(dir: &Path) -> Vec<String> {
    let mut nomes = Vec::new();
    for e in fs::read_dir(pasta_fixtures_de_codigo()).unwrap() {
        let e = e.unwrap();
        let nome = e.file_name().to_string_lossy().into_owned();
        let real = nome
            .strip_suffix(".fixture")
            .unwrap_or_else(|| panic!("fixture sem o sufixo .fixture: {nome}"));
        fs::copy(e.path(), dir.join(real)).unwrap();
        nomes.push(real.to_string());
    }
    nomes.sort();
    nomes
}

/// `arquivo` → conjunto de `(regra, linha)`.
fn por_arquivo(s: &SaidaValidador) -> BTreeMap<String, BTreeSet<(String, u32)>> {
    let mut m: BTreeMap<String, BTreeSet<(String, u32)>> = BTreeMap::new();
    for c in &s.criticas {
        m.entry(c.local.arquivo.clone().unwrap_or_default())
            .or_default()
            .insert((c.regra.clone(), c.local.linha.unwrap_or(0)));
    }
    m
}

fn conjunto(itens: &[(&str, u32)]) -> BTreeSet<(String, u32)> {
    itens.iter().map(|(r, l)| (r.to_string(), *l)).collect()
}

/// Contexto com os arquivos já gravados em `dir`.
fn contexto_de(dir: &TempDir, rastreados: Vec<String>) -> Contexto {
    Contexto {
        escopo: Escopo::para_teste(dir.path().to_path_buf(), rastreados, vec![]),
        stacks: vec![],
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

const NGINX: &str = include_str!("../src/conectores/secure-defaults/fixtures/nginx.conf.fixture");
const PY_TLS_OFF: &str = "import requests\n\nr = requests.get(u, verify=False)\n";

#[test]
fn regras_embutidas_do_secure_defaults_sao_do_catalogo() {
    let regras = regras_embutidas("secure-defaults");
    assert_eq!(
        regras.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        vec!["tls-code.yml"]
    );
    let do_conector: BTreeSet<&str> = [TLS_OFF, ANTIGO, GRUPOS, GODEBUG, RUSTLS].into();
    let mut ids: Vec<String> = Vec::new();
    for (nome, texto) in regras {
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(texto).unwrap();
        for r in v["rules"]
            .as_sequence()
            .unwrap_or_else(|| panic!("{nome}: sem rules"))
        {
            let id = r["id"].as_str().unwrap().to_string();
            assert!(
                do_conector.contains(id.as_str()),
                "{nome}: {id} não é regra do conector"
            );
            let c = repoguard::catalogo::buscar(&id).unwrap();
            assert_eq!(c.dono, "secure-defaults", "{id}");
            ids.push(id);
        }
    }
    // Uma regra do Opengrep por id (o Opengrep descarta a segunda com o mesmo id).
    ids.sort();
    assert_eq!(ids, vec![GRUPOS, ANTIGO, TLS_OFF]);
}

#[test]
fn ferramenta_e_versao_da_parte_de_codigo() {
    assert_eq!(PadraoSeguro.ferramenta(), "repo-guard, opengrep");
    assert_eq!(PadraoSeguro.versao().as_deref(), Some("2.1.0"));
    let e = validador::esperado("secure-defaults").unwrap();
    assert_eq!(e.ferramentas, &["opengrep"]);
}

#[test]
fn so_codigo_tambem_aplica() {
    let dir = TempDir::new().unwrap();
    for rel in [
        "src/app.py",
        "web/app.js",
        "web/app.ts",
        "src/App.java",
        "src/App.kt",
        "src/App.cs",
        "cmd/x/y.go",
    ] {
        let ctx = contexto(&dir, &[(rel, b"")]);
        assert!(PadraoSeguro.aplica(&ctx), "{rel}");
    }
}

/// Sem o Opengrep (pasta de ferramentas vazia), pela CLI: a configuração nginx continua dando as três
/// críticas de hoje, e a parte de código vira um `not_verified` parcial com o código próprio.
#[test]
fn codigo_sem_opengrep_e_parcial() {
    let r = RepoTeste::novo();
    r.escrever("deploy/nginx/nginx.conf", NGINX);
    r.escrever("src/app.py", PY_TLS_OFF);
    r.commit("base");
    let ferramentas_vazia = TempDir::new().unwrap();
    let saida = comum::repoguard()
        .current_dir(r.caminho())
        .env("REPOGUARD_TOOLS_DIR", ferramentas_vazia.path())
        .env(
            "REPOGUARD_DENYLIST",
            r.caminho().join("nao-existe-denylist.yml"),
        )
        .args(["scan", "--format", "json", "--fail-on", "never"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap_or_else(|e| {
        panic!(
            "json inválido ({e}): {}",
            String::from_utf8_lossy(&saida.stdout)
        )
    });
    let regras: BTreeSet<(String, i64)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["rule"].as_str().unwrap().starts_with("secure-defaults."))
        .map(|c| {
            assert_eq!(c["file"], "deploy/nginx/nginx.conf", "{c}");
            assert_eq!(c["tool"], "repo-guard", "{c}");
            (
                c["rule"].as_str().unwrap().to_string(),
                c["line"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        regras,
        BTreeSet::from([
            (ANTIGO.to_string(), 6),
            (GRUPOS.to_string(), 7),
            (TLS_OFF.to_string(), 10),
        ])
    );
    let nv: Vec<&Value> = v["not_verified"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["validator"] == "secure-defaults")
        .collect();
    assert_eq!(nv.len(), 1, "{}", v["not_verified"]);
    assert_eq!(nv[0]["code"], "secure-defaults.code_needs_opengrep");
    assert!(
        nv[0]["reason"]
            .as_str()
            .unwrap()
            .contains("repoguard doctor --install"),
        "{}",
        nv[0]
    );
    let s = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "secure-defaults")
        .unwrap();
    assert_eq!(s["status"], "has_findings", "{s}");
    assert_eq!(s["tool"], "repo-guard, opengrep", "{s}");
    assert_eq!(s["version"], "2.1.0", "{s}");
    assert_eq!(s["items_scanned"], 1, "{s}");
}

/// Só código e nenhum Opengrep: nada foi conferido, e o validador inteiro fica `not_verified` com o
/// mesmo código.
#[test]
fn so_codigo_sem_opengrep_e_nao_verificado() {
    let dir = TempDir::new().unwrap();
    let ctx = contexto(&dir, &[("src/app.py", PY_TLS_OFF.as_bytes())]);
    let e = PadraoSeguro.executar_com(&ctx, None).unwrap_err();
    assert_eq!(e.chave(), "secure-defaults.code_needs_opengrep");
}

/// Sem código, o Opengrep não faz falta: nenhum `not_verified`.
#[test]
fn sem_codigo_nao_precisa_do_opengrep() {
    let dir = TempDir::new().unwrap();
    let ctx = contexto(&dir, &[("nginx.conf", NGINX.as_bytes())]);
    let s = PadraoSeguro.executar_com(&ctx, None).unwrap();
    assert_eq!(s.criticas.len(), 3, "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

/// O Opengrep presente que falha (aqui, um arquivo que não é executável) deixa a parte de código
/// `not_verified`, e as críticas da configuração continuam saindo. Nunca `ok`.
#[test]
fn opengrep_que_falha_e_parcial() {
    let dir = TempDir::new().unwrap();
    let ctx = contexto(
        &dir,
        &[
            ("nginx.conf", NGINX.as_bytes()),
            ("src/app.py", PY_TLS_OFF.as_bytes()),
        ],
    );
    let falso = TempDir::new().unwrap();
    let bin = falso.path().join(if cfg!(windows) {
        "opengrep.exe"
    } else {
        "opengrep"
    });
    fs::write(&bin, "isto não é um executável\n").unwrap();
    let s = PadraoSeguro.executar_com(&ctx, Some(&bin)).unwrap();
    assert_eq!(s.criticas.len(), 3, "{:?}", s.criticas);
    assert!(s.criticas.iter().all(|c| c.ferramenta == "repo-guard"));
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    let nv = &s.nao_verificados[0];
    assert_eq!(nv.validador, "secure-defaults");
    assert_eq!(nv.motivo.chave(), "engine.run_failed");
    assert_eq!(
        nv.o_que,
        Texto::Msg(repoguard::i18n::msg::secure_defaults_code_part())
    );
    assert_eq!(s.cobertura.itens_varridos, 1);
}

/// Com o Opengrep real: o conjunto exato `(regra, linha)` por fixture, e nada nas limpas.
#[test]
fn achados_de_codigo() {
    if !com_ferramentas("achados_de_codigo") {
        return;
    }
    let esperado: BTreeMap<&str, BTreeSet<(String, u32)>> = BTreeMap::from([
        // InsecureSkipVerify: true (não a linha 5, que é comentário), MinVersion TLS10, duas listas
        // sem híbrido (a segunda em várias linhas, na linha em que começa) e `*cfg = tls.Config{...}`, cuja
        // linha começa com `*` sem ser comentário
        (
            "tls.go",
            conjunto(&[
                (TLS_OFF, 8),
                (ANTIGO, 9),
                (GRUPOS, 10),
                (GRUPOS, 11),
                (TLS_OFF, 18),
            ]),
        ),
        // verify=False, _create_unverified_context(), verify_mode = CERT_NONE, PROTOCOL_TLSv1_1,
        // cert_reqs=CERT_NONE
        (
            "tls.py",
            conjunto(&[
                (TLS_OFF, 7),
                (TLS_OFF, 10),
                (TLS_OFF, 12),
                (ANTIGO, 13),
                (TLS_OFF, 14),
            ]),
        ),
        // rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED = '0', minVersion 'TLSv1', ecdhCurve
        (
            "tls.js",
            conjunto(&[(TLS_OFF, 4), (TLS_OFF, 5), (ANTIGO, 6), (GRUPOS, 7)]),
        ),
        // rejectUnauthorized: false e minVersion 'TLSv1.1' na mesma linha
        ("tls.ts", conjunto(&[(TLS_OFF, 3), (ANTIGO, 3)])),
        // checkServerTrusted vazio, HostnameVerifier que devolve true, "TLSv1", setNamedGroups e um
        // checkServerTrusted cujo corpo é só um comentário `//`
        (
            "Tls.java",
            conjunto(&[
                (TLS_OFF, 11),
                (TLS_OFF, 16),
                (ANTIGO, 20),
                (GRUPOS, 21),
                (TLS_OFF, 26),
            ]),
        ),
        // checkServerTrusted vazio, HostnameVerifier { _, _ -> true }, "TLSv1.1", setNamedGroups(arrayOf)
        // e um checkServerTrusted cujo corpo é só um comentário `/* */`
        (
            "Tls.kt",
            conjunto(&[
                (TLS_OFF, 8),
                (TLS_OFF, 12),
                (ANTIGO, 13),
                (GRUPOS, 16),
                (TLS_OFF, 21),
            ]),
        ),
        // ServerCertificateCustomValidationCallback = (...) => true
        ("Tls.cs", conjunto(&[(TLS_OFF, 8)])),
    ]);
    let dir = TempDir::new().unwrap();
    let nomes = copiar_fixtures_de_codigo(dir.path());
    for n in &nomes {
        assert!(
            esperado.contains_key(n.as_str()) || n.to_lowercase().starts_with("clean."),
            "fixture fora da tabela: {n}"
        );
    }
    assert_eq!(nomes.len(), 2 * esperado.len(), "{nomes:?}");
    let s = PadraoSeguro
        .executar(&contexto_de(&dir, nomes.clone()))
        .unwrap();
    let achado = por_arquivo(&s);
    for (arquivo, regras) in &esperado {
        assert_eq!(
            achado.get(*arquivo),
            Some(regras),
            "{arquivo}: {:?}",
            achado.get(*arquivo)
        );
    }
    for (arquivo, regras) in &achado {
        assert!(
            esperado.contains_key(arquivo.as_str()),
            "achado em fixture limpa {arquivo}: {regras:?}"
        );
    }
    // O total por arquivo também, para que um `(regra, linha)` repetido falhe.
    for (arquivo, regras) in &esperado {
        let total = s
            .criticas
            .iter()
            .filter(|c| c.local.arquivo.as_deref() == Some(*arquivo))
            .count();
        assert_eq!(total, regras.len(), "{arquivo}: críticas repetidas");
    }
    assert_eq!(
        s.criticas.len(),
        esperado.values().map(BTreeSet::len).sum::<usize>()
    );
    for c in &s.criticas {
        assert_eq!(c.ferramenta, "opengrep", "{c:?}");
        assert_eq!(c.nivel_origem, None, "o nível vem do catálogo");
        assert!(!c.evidencia.em(Idioma::En).is_empty(), "{c:?}");
    }
    // Cada fixture conta uma vez, mesmo os `.go`, que os leitores de `//go:debug` também leem.
    assert_eq!(s.cobertura.itens_varridos, nomes.len() as u64);
    assert!(s.cobertura.fora.is_empty(), "{:?}", s.cobertura.fora);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

/// Com o Opengrep real, pela CLI: as críticas da configuração e as do código saem juntas, cada uma com
/// a sua ferramenta, e o validador não tem `not_verified`.
#[test]
fn configuracao_e_codigo_juntos() {
    if !com_ferramentas("configuracao_e_codigo_juntos") {
        return;
    }
    let r = RepoTeste::novo();
    r.escrever("deploy/nginx/nginx.conf", NGINX);
    r.escrever("src/app.py", PY_TLS_OFF);
    r.commit("base");
    let saida = comum::repoguard()
        .current_dir(r.caminho())
        .env(
            "REPOGUARD_DENYLIST",
            r.caminho().join("nao-existe-denylist.yml"),
        )
        .args(["scan", "--format", "json", "--fail-on", "never"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&saida.stdout).unwrap();
    let achados: BTreeSet<(String, String, i64, String)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["rule"].as_str().unwrap().starts_with("secure-defaults."))
        .map(|c| {
            (
                c["rule"].as_str().unwrap().to_string(),
                c["file"].as_str().unwrap().to_string(),
                c["line"].as_i64().unwrap(),
                c["tool"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let nginx = "deploy/nginx/nginx.conf".to_string();
    let rg = "repo-guard".to_string();
    assert_eq!(
        achados,
        BTreeSet::from([
            (ANTIGO.to_string(), nginx.clone(), 6, rg.clone()),
            (GRUPOS.to_string(), nginx.clone(), 7, rg.clone()),
            (TLS_OFF.to_string(), nginx, 10, rg),
            (
                TLS_OFF.to_string(),
                "src/app.py".to_string(),
                3,
                "opengrep".to_string()
            ),
        ])
    );
    let alto = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["file"] == "src/app.py")
        .unwrap();
    assert_eq!(alto["level"], "high");
    assert!(
        v["not_verified"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["validator"] != "secure-defaults"),
        "{}",
        v["not_verified"]
    );
    let s = v["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "secure-defaults")
        .unwrap();
    assert_eq!(s["status"], "has_findings", "{s}");
    assert_eq!(s["items_scanned"], 2, "{s}");
}
