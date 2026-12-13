mod comum;

use comum::RepoTeste;
use repoguard::conectores::{ArquivosProibidos, todos};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::i18n::Idioma;
use repoguard::modelo::{Critica, Grupo, Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};

fn ctx(r: &RepoTeste) -> Contexto {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    let stacks = stack::detectar(&escopo);
    Contexto {
        escopo,
        stacks,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

fn rodar(r: &RepoTeste) -> SaidaValidador {
    ArquivosProibidos.executar(&ctx(r)).unwrap()
}

fn da_regra<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

fn base() -> RepoTeste {
    let r = RepoTeste::novo();
    r.escrever("README.md", "oi");
    r.commit("base");
    r
}

#[test]
fn registrado_em_todos() {
    let v = todos();
    assert!(v.iter().any(|x| x.id() == "forbidden-files"));
}

#[test]
fn keystore_no_historico_e_critica_de_historico() {
    let r = base();
    r.escrever("app/release.jks", "x");
    r.commit("chave");
    r.remover("app/release.jks");
    r.commit("remove");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.signing-key");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.grupo, Grupo::Historico);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("app/release.jks"));
    assert_eq!(c[0].evidencia.em(Idioma::En), "*.jks");
    assert!(s.nao_verificados.is_empty());
}

#[test]
fn keystore_rastreado_e_critica_rastreada_sem_duplicar() {
    let r = base();
    r.escrever("app/release.jks", "x");
    r.commit("chave");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.signing-key");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].local.grupo, Grupo::Rastreado);
}

#[test]
fn env_solto_nao_ignorado_e_critica() {
    let r = base();
    r.escrever(".env", "A=1");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.committed-env");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.grupo, Grupo::NaoRastreado);
    assert_eq!(c[0].local.arquivo.as_deref(), Some(".env"));
}

#[test]
fn env_ignorado_nao_gera_nada() {
    let r = base();
    r.escrever(".gitignore", ".env\n");
    r.commit("ignora");
    r.escrever(".env", "A=1");
    let s = rodar(&r);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn env_example_nao_e_critica() {
    let r = base();
    r.escrever(".env.example", "A=");
    r.escrever("app/.env.sample", "A=");
    r.commit("exemplos");
    r.escrever(".env.local", "A=1");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.committed-env");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some(".env.local"));
}

#[test]
fn local_properties_rastreado() {
    let r = base();
    r.escrever("local.properties", "sdk.dir=/x");
    r.commit("lp");
    let s = rodar(&r);
    assert_eq!(da_regra(&s, "forbidden-files.local-properties").len(), 1);
}

#[test]
fn claude_rastreado_e_rastro_de_agente() {
    let r = base();
    r.escrever(".claude/settings.json", "{}");
    r.commit("claude");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.agent-trace");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.grupo, Grupo::Rastreado);
    assert_eq!(c[0].local.arquivo.as_deref(), Some(".claude/"));
    assert_eq!(c[0].evidencia.em(Idioma::En), "1 file");
}

#[test]
fn pasta_com_muitos_arquivos_vira_uma_critica() {
    let r = base();
    for i in 0..30 {
        r.escrever(&format!(".claude/s/{i}.json"), "{}");
    }
    r.commit("claude");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.agent-trace");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].local.arquivo.as_deref(), Some(".claude/"));
    assert_eq!(c[0].evidencia.em(Idioma::En), "30 files");
}

#[test]
fn arquivo_de_agente_usa_o_padrao_como_evidencia() {
    let r = base();
    r.escrever("sub/AGENTS.md", "x");
    r.commit("agents");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.agent-trace");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("sub/AGENTS.md"));
    assert_eq!(c[0].evidencia.em(Idioma::En), "AGENTS.md");
}

#[test]
fn claude_no_historico_e_critica_de_historico() {
    let r = base();
    r.escrever(".claude/a.json", "{}");
    r.commit("claude");
    r.remover(".claude/a.json");
    r.commit("remove");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.agent-trace");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.grupo, Grupo::Historico);
    assert_eq!(c[0].local.commit, None);
}

#[test]
fn claude_local_ignorado_nao_gera_nada() {
    let r = base();
    r.escrever(".gitignore", ".claude/\n");
    r.commit("ignora");
    r.escrever(".claude/settings.local.json", "{}");
    let s = rodar(&r);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn claude_local_nao_ignorado_nao_e_desta_regra() {
    let r = base();
    r.escrever(".claude/settings.local.json", "{}");
    let s = rodar(&r);
    assert!(
        da_regra(&s, "forbidden-files.agent-trace").is_empty(),
        "{:?}",
        s.criticas
    );
}

#[test]
fn brain_so_na_raiz() {
    let r = base();
    r.escrever("src/brain/ia.rs", "fn x() {}");
    r.commit("ia");
    assert!(rodar(&r).criticas.is_empty());
    r.escrever("brain/x.md", "x");
    r.commit("brain");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.agent-trace");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("brain/"));
}

#[test]
fn docs_superpowers_commitado_e_critica() {
    let r = base();
    r.escrever("docs/superpowers/plano.md", "x");
    r.commit("plano");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.agent-trace");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("docs/superpowers/"));
}

#[test]
fn pasta_superpowers_commitada_e_critica() {
    let r = base();
    r.escrever(".superpowers/sdd/x.json", "{}");
    r.commit("sdd");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.agent-trace");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some(".superpowers/"));
}

#[test]
fn caminho_com_acento_e_espaco() {
    let r = base();
    r.escrever("docs/conversa ação.md", "x");
    r.escrever("docs/diário/AGENTS.md", "x");
    r.commit("acentos");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.agent-trace");
    let mut arquivos: Vec<_> = c.iter().map(|c| c.local.arquivo.clone().unwrap()).collect();
    arquivos.sort();
    assert_eq!(
        arquivos,
        vec!["docs/conversa ação.md", "docs/diário/AGENTS.md"]
    );
}

#[test]
fn historico_raso_gera_nao_verificado_parcial() {
    let r = base();
    r.escrever("a.txt", "a");
    r.commit("dois");
    let raso = r.clonar_raso();
    let s = rodar(&raso);
    assert_eq!(s.nao_verificados.len(), 1);
    let nv = &s.nao_verificados[0];
    assert_eq!(nv.validador, "forbidden-files");
    assert_eq!(nv.o_que.codigo(), Some("scope.history"));
    assert_eq!(nv.motivo.chave(), "history.shallow");
    assert_eq!(nv.como_resolver.chave(), "history.fix_shallow");
    assert!(s.cobertura.itens_varridos > 0);
}

#[test]
fn pasta_sem_git_gera_nao_verificado_parcial() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join(".env"), "A=1").unwrap();
    let escopo = montar_escopo(d.path(), &[]).unwrap();
    let c = Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Publica,
        config: ConfigProjeto::default(),
        denylist: None,
    };
    let s = ArquivosProibidos.executar(&c).unwrap();
    assert_eq!(s.nao_verificados.len(), 1);
    assert_eq!(s.nao_verificados[0].motivo.chave(), "history.no_git");
    assert_eq!(da_regra(&s, "forbidden-files.committed-env").len(), 1);
}

#[test]
fn historico_vazio_nao_e_nao_verificado() {
    let r = RepoTeste::novo();
    r.escrever(".env", "A=1");
    let s = rodar(&r);
    assert!(s.nao_verificados.is_empty());
    assert_eq!(da_regra(&s, "forbidden-files.committed-env").len(), 1);
}

#[test]
fn google_services_sem_example_e_config_cliente_cloud() {
    let r = base();
    r.escrever("app/google-services.json", r#"{"project_info":{}}"#);
    r.commit("gs");
    let s = rodar(&r);
    assert_eq!(da_regra(&s, "forbidden-files.cloud-client-config").len(), 1);
    assert!(da_regra(&s, "forbidden-files.google-services-server-key").is_empty());
}

#[test]
fn google_services_com_example_nao_e_config_cliente_cloud() {
    let r = base();
    r.escrever("app/google-services.json", r#"{"project_info":{}}"#);
    r.escrever("app/google-services.json.example", "{}");
    r.commit("gs");
    let s = rodar(&r);
    assert!(da_regra(&s, "forbidden-files.cloud-client-config").is_empty());
}

#[test]
fn google_services_com_client_type_3_e_chave_de_servidor() {
    let r = base();
    r.escrever(
        "app/google-services.json",
        "{\"oauth_client\":[{\"client_type\" :   3}]}",
    );
    r.commit("gs");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.google-services-server-key");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(
        c[0].local.arquivo.as_deref(),
        Some("app/google-services.json")
    );
}

#[test]
fn google_services_client_type_30_nao_conta() {
    let r = base();
    r.escrever("google-services.json", "{\"client_type\": 30}");
    r.commit("gs");
    let s = rodar(&r);
    assert!(da_regra(&s, "forbidden-files.google-services-server-key").is_empty());
}

#[test]
fn google_services_com_private_key_e_chave_de_servidor() {
    let r = base();
    r.escrever("google-services.json", "{\"private_key\": \"x\"}");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.google-services-server-key");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].local.grupo, Grupo::NaoRastreado);
}

#[test]
fn heuristicas_de_config_cliente_em_texto() {
    let r = base();
    r.escrever(
        "web/firebase.js",
        format!(
            "const firebaseConfig = {{\n  apiKey: \"{}\",\n}};",
            chave_firebase_ficticia()
        ),
    );
    r.escrever(".env.example", "SUPABASE_ANON_KEY=\n");
    r.escrever(
        "cfg.ts",
        format!("const supabaseAnonKey = '{}';", jwt_ficticio()),
    );
    r.escrever("sentry.txt", format!("dsn: {}", dsn_ficticio()));
    r.escrever(
        "limpo.js",
        "const firebaseConfig = {\n  apiKey: \"YOUR_API_KEY\",\n};",
    );
    r.commit("cfg");
    let s = rodar(&r);
    let mut arq: Vec<_> = da_regra(&s, "forbidden-files.cloud-client-config")
        .iter()
        .map(|c| c.local.arquivo.clone().unwrap())
        .collect();
    arq.sort();
    assert_eq!(arq, vec!["cfg.ts", "sentry.txt", "web/firebase.js"]);
}

#[test]
fn artefato_de_build_fora_do_wrapper() {
    let r = base();
    r.escrever("app/build/app.apk", "x");
    r.escrever("gradle/wrapper/gradle-wrapper.jar", "x");
    r.commit("bin");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.build-artifact");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("app/build/app.apk"));
}

#[test]
fn binario_grande_rastreado() {
    let r = base();
    r.escrever("dados/grande.bin", vec![1u8; 5 * 1024 * 1024 + 1]);
    r.escrever("dados/ok.bin", vec![1u8; 1024]);
    r.commit("grande");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.large-binary");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("dados/grande.bin"));
}

#[test]
fn denylist_versionada_e_owner_denylist() {
    let r = base();
    r.escrever("owner-denylist.yml", "literais: []");
    r.commit("denylist");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.owner-denylist");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].evidencia.em(Idioma::En), "[REDACTED:denylist]");
    assert_eq!(c[0].local.grupo, Grupo::Rastreado);
    assert!(da_regra(&s, "personal-data.private-term").is_empty());
}

#[test]
fn denylist_nao_rastreada_e_owner_denylist() {
    let r = base();
    r.escrever("owner-denylist.yml", "literais: []");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.owner-denylist");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.grupo, Grupo::NaoRastreado);
}

#[test]
fn cobertura_conta_rastreados_historico_e_nao_rastreados() {
    let r = base();
    r.escrever("x.txt", "x");
    r.commit("x");
    r.remover("x.txt");
    r.commit("rm");
    r.escrever("solto.txt", "s");
    let c = ctx(&r);
    let mut uniao: std::collections::BTreeSet<String> = c
        .escopo
        .rastreados
        .iter()
        .chain(c.escopo.nao_rastreados.iter())
        .cloned()
        .collect();
    if let repoguard::escopo::EstadoHistorico::Completo(h) = &c.escopo.historico {
        uniao.extend(h.caminhos_historicos().unwrap());
    }
    let esperado = uniao.len() as u64;
    let s = ArquivosProibidos.executar(&c).unwrap();
    assert_eq!(s.cobertura.itens_varridos, esperado);
}

#[test]
fn supabase_chave_vazia_seguida_de_outra_variavel_nao_e_critica() {
    let r = base();
    r.escrever(
        ".env.example",
        "SUPABASE_ANON_KEY=
NEXT_PUBLIC_URL=https://abc.supabase.co/rest/v1/xxxxxxxx
",
    );
    r.escrever(
        "outro.env.txt",
        // Montado em tempo de execução: o fonte não contém um valor detectável como segredo.
        [
            "SUPABASE_ANON",
            "_KEY:\n  \nOUTRA=valorlongo",
            "qualquer12345678\n",
        ]
        .concat(),
    );
    r.commit("env");
    let s = rodar(&r);
    assert!(
        da_regra(&s, "forbidden-files.cloud-client-config").is_empty(),
        "{:?}",
        s.criticas
    );
}

#[test]
fn irmao_example_isenta_heuristica_de_texto() {
    let r = base();
    let fb = format!(
        "const firebaseConfig = {{
  apiKey: \"{}\",
}};",
        chave_firebase_ficticia()
    );
    r.escrever("web/firebase.js", fb);
    r.escrever("web/firebase.js.example", "const firebaseConfig = {};");
    r.escrever(
        ".env.production",
        format!(
            "SUPABASE_ANON_KEY={}
",
            jwt_ficticio()
        ),
    );
    r.escrever(
        ".env.production.example",
        "SUPABASE_ANON_KEY=
",
    );
    r.commit("cfg");
    let s = rodar(&r);
    assert!(
        da_regra(&s, "forbidden-files.cloud-client-config").is_empty(),
        "{:?}",
        s.criticas
    );
}

#[test]
fn arquivo_de_agente_dentro_de_pasta_de_agente_entra_no_agregado() {
    let r = base();
    r.escrever("docs/origem/AGENTS.md", "x");
    r.escrever("docs/origem/b.md", "x");
    r.escrever(".superpowers/AGENTS.md", "x");
    r.commit("a");
    let s = rodar(&r);
    let mut c: Vec<_> = da_regra(&s, "forbidden-files.agent-trace")
        .iter()
        .map(|c| {
            (
                c.local.arquivo.clone().unwrap(),
                c.evidencia.em(Idioma::En).to_string(),
            )
        })
        .collect();
    c.sort();
    assert_eq!(
        c,
        vec![
            (".superpowers/".to_string(), "1 file".to_string()),
            ("docs/origem/".to_string(), "2 files".to_string())
        ]
    );
}

/// Valor com cara de chave anônima, montado em tempo de execução para que o código-fonte deste teste
/// não contenha um literal que o próprio repo-guard acusaria.
fn jwt_ficticio() -> String {
    ["eyJhbGciOiJ", "IUzI1NiIsInR5cCI6IkpXVCJ9", "abc"].concat()
}

/// Chave de API de cliente Firebase fictícia, montada em tempo de execução.
fn chave_firebase_ficticia() -> String {
    ["AIza", "SyA1234567890abcdef"].concat()
}

/// DSN do Sentry fictício, montado em tempo de execução.
fn dsn_ficticio() -> String {
    [
        "https://0123456789abcdef0123456789abcdef",
        "@o123.ingest.",
        "sentry.io/456",
    ]
    .concat()
}

#[test]
fn config_cliente_cloud_so_no_historico_e_critica_de_historico() {
    let r = base();
    r.escrever("app/google-services.json", "{\"client_type\": 3}");
    r.escrever("ios/GoogleService-Info.plist", "<plist/>");
    r.commit("cloud");
    r.remover("app/google-services.json");
    r.remover("ios/GoogleService-Info.plist");
    r.commit("remove");
    let s = rodar(&r);
    let c = da_regra(&s, "forbidden-files.cloud-client-config");
    let mut nomes: Vec<_> = c
        .iter()
        .map(|c| {
            assert_eq!(c.local.grupo, Grupo::Historico);
            c.local.arquivo.clone().unwrap()
        })
        .collect();
    nomes.sort();
    assert_eq!(
        nomes,
        vec!["app/google-services.json", "ios/GoogleService-Info.plist"],
        "{:?}",
        s.criticas
    );
    // A chave de servidor não é avaliada no histórico: fica como não verificado parcial, sem silêncio.
    assert!(da_regra(&s, "forbidden-files.google-services-server-key").is_empty());
    let nv: Vec<_> = s
        .nao_verificados
        .iter()
        .filter(|n| n.motivo.chave() == "forbidden-files.history_only_content")
        .collect();
    assert_eq!(nv.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(nv[0].validador, "forbidden-files");
    assert!(
        nv[0]
            .o_que
            .em(Idioma::En)
            .contains("app/google-services.json"),
        "{:?}",
        nv[0]
    );
}

#[test]
fn pasta_pai_ligada_nao_gera_binario_grande() {
    let r = base();
    r.escrever("dir/grande.bin", "pequeno no commit");
    r.commit("dir");
    std::fs::remove_dir_all(r.caminho().join("dir")).unwrap();
    let externo = tempfile::tempdir().unwrap();
    std::fs::write(
        externo.path().join("grande.bin"),
        vec![b'x'; 5 * 1024 * 1024 + 1],
    )
    .unwrap();
    if !comum::link_pasta(externo.path(), &r.caminho().join("dir")) {
        return;
    }
    let s = rodar(&r);
    assert!(
        da_regra(&s, "forbidden-files.large-binary").is_empty(),
        "{:?}",
        s.criticas
    );
}

#[test]
fn padroes_de_seguranca_nao_diferenciam_maiusculas() {
    let r = base();
    r.escrever(".ENV", "A=1");
    r.escrever("app/release.JKS", "x");
    r.escrever("app/.Env.Example", "A=");
    r.escrever(".Claude/settings.json", "{}");
    r.commit("maiusculas");
    let s = rodar(&r);
    let env = da_regra(&s, "forbidden-files.committed-env");
    assert_eq!(env.len(), 1, "{:?}", s.criticas);
    assert_eq!(env[0].local.arquivo.as_deref(), Some(".ENV"));
    let jks = da_regra(&s, "forbidden-files.signing-key");
    assert_eq!(jks.len(), 1, "{:?}", s.criticas);
    assert_eq!(jks[0].local.arquivo.as_deref(), Some("app/release.JKS"));
    let agente = da_regra(&s, "forbidden-files.agent-trace");
    assert!(
        agente
            .iter()
            .any(|c| c.local.arquivo.as_deref() == Some(".Claude/")),
        "{:?}",
        s.criticas
    );
    assert!(repoguard::padroes_proibidos::nunca_ignoravel("X/.ENV"));
}
