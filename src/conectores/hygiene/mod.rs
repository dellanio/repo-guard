//! Validador `higiene` (§4.4): README, SECURITY.md, `.gitignore`, Dependabot, CI em PR, pastas de agente
//! fora do `.gitignore` e documentos de governança que só importam em repositório público.
//!
//! Todas as regras são emitidas independente da visibilidade; a política descarta as `so_publico` em
//! repositório privado. Críticas de ausência de arquivo usam `Local { Rastreado, arquivo: None }`.
//!
//! Heurísticas:
//! - O `.gitignore` é o da raiz; compara linhas aparadas, sem comentários e sem negações, aceitando
//!   variantes com ou sem `/` inicial, `/` final e `**/` inicial.
//! - O bloco "build" depende das stacks detectadas; sem marcador de stack, vale qualquer pasta de build comum.
//! - `env-example-incoerente` varre arquivos-fonte rastreados atrás de leituras de variável de ambiente
//!   (ignorando variáveis de plataforma como `PATH`, `HOME`, `NODE_ENV`) e só lista **nomes**.

use crate::escopo::ErroMetadados;
use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto};
use crate::padroes_proibidos::{Agente, classificar_agente};
use crate::stack::Stack;
use crate::validador::{Contexto, SaidaValidador, Validador};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};

const ID: &str = "hygiene";

pub struct Higiene;

fn critica(
    regra: &str,
    grupo: Grupo,
    arquivo: Option<&str>,
    linha: Option<u32>,
    ev: Evidencia,
) -> Critica {
    Critica {
        regra: format!("hygiene.{regra}"),
        nivel_origem: None,
        local: Local {
            grupo,
            arquivo: arquivo.map(str::to_string),
            linha,
            commit: None,
        },
        evidencia: ev,
        ferramenta: "repo-guard".to_string(),
        ajuste: Default::default(),
    }
}

fn ausencia(regra: &str, motivo: Msg) -> Critica {
    critica(regra, Grupo::Rastreado, None, None, Evidencia::msg(motivo))
}

/// Ordem de preferência do README da raiz: `README.md`, `README`, depois `README.*` de texto.
/// Variantes que não são texto (`README.pdf`, `README.png`) são ignoradas.
fn prioridade_readme(caminho: &str) -> Option<u8> {
    if caminho.contains('/') {
        return None;
    }
    let l = caminho.to_ascii_lowercase();
    match l.as_str() {
        "readme.md" => Some(0),
        "readme" => Some(1),
        _ => {
            let ext = l.strip_prefix("readme.")?;
            matches!(ext, "txt" | "rst" | "adoc" | "markdown").then_some(2)
        }
    }
}

/// Por que um arquivo existente não foi lido.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NaoLido {
    Binario,
    Link,
    Grande,
    Ilegivel,
    Metadados(ErroMetadados),
}

impl NaoLido {
    /// Motivo do item de `cobertura.fora`.
    fn fora(self) -> Msg {
        match self {
            NaoLido::Binario => msg::hygiene_not_read_binary(),
            NaoLido::Link => msg::hygiene_not_read_symlink(),
            NaoLido::Grande => msg::hygiene_not_read_too_large(),
            NaoLido::Ilegivel => msg::hygiene_not_read_unreadable(),
            NaoLido::Metadados(e) => match e {
                ErroMetadados::CaminhoInvalido => msg::hygiene_not_read_invalid_path(),
                ErroMetadados::Ilegiveis => msg::hygiene_not_read_unreadable_metadata(),
                ErroMetadados::PaiLink => msg::hygiene_not_read_through_symlink(),
                ErroMetadados::Ausente => msg::hygiene_not_read_missing(),
            },
        }
    }

    /// Motivo do item de `nao_verificado`.
    fn nao_verificado(self) -> Msg {
        match self {
            NaoLido::Binario => msg::hygiene_file_not_read_binary(),
            NaoLido::Link => msg::hygiene_file_not_read_symlink(),
            NaoLido::Grande => msg::hygiene_file_not_read_too_large(),
            NaoLido::Ilegivel => msg::hygiene_file_not_read_unreadable(),
            NaoLido::Metadados(e) => match e {
                ErroMetadados::CaminhoInvalido => msg::hygiene_file_not_read_invalid_path(),
                ErroMetadados::Ilegiveis => msg::hygiene_file_not_read_unreadable_metadata(),
                ErroMetadados::PaiLink => msg::hygiene_file_not_read_through_symlink(),
                ErroMetadados::Ausente => msg::hygiene_file_not_read_missing(),
            },
        }
    }
}

fn motivo_nao_lido(escopo: &crate::escopo::Escopo, rel: &str) -> NaoLido {
    match escopo.metadados(rel) {
        Ok(m) if m.file_type().is_symlink() => NaoLido::Link,
        Ok(m) if m.len() > crate::escopo::LIMITE_BLOB_BYTES => NaoLido::Grande,
        Ok(_) => NaoLido::Ilegivel,
        Err(e) => NaoLido::Metadados(e),
    }
}

fn binario(b: &[u8]) -> bool {
    b.iter().take(8 * 1024).any(|&x| x == 0)
}

// ---- .gitignore --------------------------------------------------------------------------------

fn normalizar_linha(l: &str) -> Option<String> {
    let l = l.trim();
    if l.is_empty() || l.starts_with('#') || l.starts_with('!') {
        return None;
    }
    let mut s = l;
    while let Some(r) = s.strip_prefix("**/").or_else(|| s.strip_prefix('/')) {
        s = r;
    }
    let s = s.trim_end_matches('/');
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn cobre(linhas: &HashSet<String>, candidatos: &[&str]) -> bool {
    candidatos.iter().any(|c| linhas.contains(*c))
}

fn bloco_build(stacks: &[Stack]) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    for s in stacks {
        match s {
            Stack::Rust => v.push("target"),
            Stack::Node | Stack::TypeScript | Stack::WebFrontend => {
                v.extend(["node_modules", "dist"])
            }
            Stack::Jvm | Stack::Kotlin | Stack::Android => v.extend(["build", ".gradle"]),
            Stack::Python => v.extend(["__pycache__", ".venv", "venv"]),
            Stack::Go => v.push("bin"),
            _ => {}
        }
    }
    if v.is_empty() {
        v.extend(["out", "dist", "bin", "obj", "build", "target"]);
    }
    v
}

const BLOCO_BUILD: &str = "build";
const BLOCO_DADOS_LOCAIS: &str = "local data";
const BLOCO_IDE_SO: &str = "IDE/OS";
const BLOCO_CAPTURAS: &str = "screenshots/drafts";

/// Devolve `(sem_segredos, blocos_faltando)` para um `.gitignore` (ou `None` se não existe).
fn avaliar_gitignore(texto: Option<&str>, stacks: &[Stack]) -> (bool, Vec<&'static str>) {
    let Some(texto) = texto else {
        return (
            true,
            vec![
                BLOCO_BUILD,
                BLOCO_DADOS_LOCAIS,
                BLOCO_IDE_SO,
                BLOCO_CAPTURAS,
            ],
        );
    };
    let linhas: HashSet<String> = texto.lines().filter_map(normalizar_linha).collect();
    let sem_segredos = !cobre(&linhas, &[".env", ".env.*", ".env*", "*.env"]);
    let mut faltando = Vec::new();
    if !cobre(&linhas, &bloco_build(stacks)) {
        faltando.push(BLOCO_BUILD);
    }
    if !cobre(
        &linhas,
        &[
            "*.log", "logs", "*.jsonl", "*.sqlite", "*.db", "*.dump", ".cache",
        ],
    ) {
        faltando.push(BLOCO_DADOS_LOCAIS);
    }
    if !cobre(
        &linhas,
        &[
            ".idea",
            ".vscode",
            ".vs",
            ".DS_Store",
            "Thumbs.db",
            "Desktop.ini",
        ],
    ) {
        faltando.push(BLOCO_IDE_SO);
    }
    let rascunho = linhas.iter().any(|l| l.starts_with("rascunho"));
    if !rascunho
        && !cobre(
            &linhas,
            &[
                "scratch",
                "tmp",
                "temp",
                "capturas",
                "screenshots",
                "*.png",
                "*.jpg",
            ],
        )
    {
        faltando.push(BLOCO_CAPTURAS);
    }
    (sem_segredos, faltando)
}

// ---- Workflows ---------------------------------------------------------------------------------

fn e_workflow(caminho: &str) -> bool {
    let Some(resto) = caminho.strip_prefix(".github/workflows/") else {
        return false;
    };
    !resto.contains('/') && (resto.ends_with(".yml") || resto.ends_with(".yaml"))
}

fn on_tem_pull_request(v: &serde_yaml_ng::Value) -> bool {
    use serde_yaml_ng::Value;
    let Value::Mapping(m) = v else { return false };
    let on = m
        .get(Value::String("on".into()))
        .or_else(|| m.get(Value::Bool(true)));
    match on {
        Some(Value::String(s)) => s == "pull_request",
        Some(Value::Sequence(seq)) => seq.iter().any(|x| x.as_str() == Some("pull_request")),
        Some(Value::Mapping(mm)) => mm.contains_key(Value::String("pull_request".into())),
        _ => false,
    }
}

fn dependabot_tem_actions(texto: &str) -> bool {
    texto.lines().any(|l| {
        let l = l.replace(['"', '\''], "");
        let l = l.trim().trim_start_matches('-').trim();
        let Some(resto) = l.strip_prefix("package-ecosystem:") else {
            return false;
        };
        resto.split('#').next().unwrap_or("").trim() == "github-actions"
    })
}

// ---- README, SECURITY ---------------------------------------------------------------------------

fn secoes_faltando(readme: &str) -> Vec<&'static str> {
    let titulos: Vec<String> = readme
        .lines()
        .filter(|l| l.trim_start().starts_with('#'))
        .map(|l| l.to_lowercase())
        .collect();
    let tem = |ks: &[&str]| titulos.iter().any(|t| ks.iter().any(|k| t.contains(k)));
    let mut f = Vec::new();
    if !tem(&["install", "instala"]) {
        f.push("installation");
    }
    if !tem(&["build", "compil"]) {
        f.push("build");
    }
    if !tem(&["test", "teste"]) {
        f.push("tests");
    }
    if !tem(&["limita"]) {
        f.push("limitations");
    }
    f
}

fn tem_email(texto: &str) -> bool {
    let b = texto.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c != b'@' || i == 0 {
            continue;
        }
        let antes = b[i - 1].is_ascii_alphanumeric();
        let resto = &texto[i + 1..];
        let dominio: String = resto
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .collect();
        if antes && dominio.contains('.') && !dominio.starts_with('.') && !dominio.ends_with('.') {
            return true;
        }
    }
    false
}

// ---- Variáveis de ambiente ----------------------------------------------------------------------

const EXT_FONTE: &[&str] = &[
    "rs", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "kt", "kts", "java",
];
const VARS_DE_PLATAFORMA: &[&str] = &[
    "NODE_ENV",
    "PATH",
    "HOME",
    "USER",
    "CI",
    "PWD",
    "TMPDIR",
    "TEMP",
    "TMP",
    "RUST_LOG",
    "RUST_BACKTRACE",
];

fn nome_valido(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Arquivo de teste ou de fixture: as leituras de variável de ambiente dele não são do produto.
fn e_arquivo_de_teste(caminho: &str) -> bool {
    let minusculo = caminho.to_lowercase();
    let segmentos: Vec<&str> = minusculo.split(['/', '\\']).collect();
    let (arquivo, pastas) = segmentos.split_last().unwrap_or((&"", &[]));
    pastas.iter().any(|s| {
        matches!(
            *s,
            "tests" | "test" | "__tests__" | "spec" | "testdata" | "fixtures"
        )
    }) || arquivo.contains("_test.")
        || arquivo.contains(".test.")
        || arquivo.contains(".spec.")
        || (arquivo.starts_with("test_") && arquivo.ends_with(".py"))
}

fn variaveis_lidas(texto: &str, acc: &mut BTreeSet<String>) {
    const COM_ASPAS: &[&str] = &[
        "env::var(",
        "os.environ[",
        "os.environ.get(",
        "os.getenv(",
        "process.env[",
        "System.getenv(",
    ];
    for p in COM_ASPAS {
        for (i, _) in texto.match_indices(p) {
            let resto = texto[i + p.len()..].trim_start();
            let mut cs = resto.chars();
            let Some(q) = cs.next().filter(|q| *q == '"' || *q == '\'') else {
                continue;
            };
            let nome: String = cs.take_while(|c| *c != q).collect();
            if nome_valido(&nome) {
                acc.insert(nome);
            }
        }
    }
    for (i, _) in texto.match_indices("process.env.") {
        let nome: String = texto[i + "process.env.".len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if nome_valido(&nome) {
            acc.insert(nome);
        }
    }
}

fn chaves_do_env_example(texto: &str) -> BTreeSet<String> {
    texto
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('#') {
                return None;
            }
            let l = l.strip_prefix("export ").unwrap_or(l);
            let (k, _) = l.split_once('=')?;
            Some(k.trim().to_string())
        })
        .collect()
}

// ---- Caminho fixo no build -----------------------------------------------------------------------

fn e_arquivo_de_build(caminho: &str) -> bool {
    let nome = caminho.rsplit('/').next().unwrap_or(caminho);
    matches!(nome, "build.gradle" | "build.gradle.kts" | "Makefile")
        || caminho == ".cargo/config.toml"
        || caminho.ends_with("/.cargo/config.toml")
        || nome.ends_with(".ps1")
        || nome.ends_with(".sh")
}

fn tem_caminho_fixo(linha: &str) -> bool {
    // `build.gradle` escapa a barra invertida (barra dupla no caminho do Windows): normaliza para uma só.
    let l = linha.replace("\\\\", "\\");
    let b = l.as_bytes();
    for (i, w) in b.windows(3).enumerate() {
        if w[0] == b':' && i > 0 && b[i - 1].is_ascii_alphabetic() {
            let resto = l[i..].to_ascii_lowercase();
            if resto.starts_with(":\\users\\") || resto.starts_with(":/users/") {
                return true;
            }
        }
    }
    for prefixo in ["/home/", "/Users/"] {
        for (i, _) in l.match_indices(prefixo) {
            if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'.' || b[i - 1] == b'$') {
                continue;
            }
            let resto = &l[i + prefixo.len()..];
            let Some((nome, _)) = resto.split_once('/') else {
                continue;
            };
            if nome_de_usuario(nome) && nome != "runner" {
                return true;
            }
        }
    }
    false
}

fn nome_de_usuario(n: &str) -> bool {
    !n.is_empty()
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn tem_normalizacao(texto: &str) -> bool {
    texto.lines().any(|l| {
        let l = l.trim();
        !l.starts_with('#')
            && l.split_whitespace()
                .skip(1)
                .any(|t| t == "text" || t.starts_with("text=") || t.starts_with("eol="))
    })
}

impl Validador for Higiene {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let escopo = &ctx.escopo;
        let mut saida = SaidaValidador::default();
        let mut crit: Vec<Critica> = Vec::new();
        let varridos: RefCell<BTreeSet<String>> = RefCell::new(BTreeSet::new());
        let falhas: RefCell<BTreeMap<String, NaoLido>> = RefCell::new(BTreeMap::new());

        let todos: Vec<&str> = escopo
            .rastreados
            .iter()
            .chain(escopo.nao_rastreados.iter())
            .map(String::as_str)
            .collect();
        let existe = |rel: &str| todos.contains(&rel);
        let existe_ci = |rel: &str| todos.iter().any(|c| c.eq_ignore_ascii_case(rel));
        // Lê um arquivo de texto. Se existe mas não pode ser lido, registra a falha (vira item `fora` e
        // `nao_verificado`) e devolve `None`: quem chama não decide nada sobre aquele arquivo.
        let ler_texto = |rel: &str| -> Option<String> {
            let motivo = match escopo.ler(rel) {
                Some(b) if binario(&b) => NaoLido::Binario,
                Some(b) => {
                    varridos.borrow_mut().insert(rel.to_string());
                    return Some(String::from_utf8_lossy(&b).into_owned());
                }
                None => motivo_nao_lido(escopo, rel),
            };
            falhas.borrow_mut().insert(rel.to_string(), motivo);
            None
        };

        // README
        let readme = todos
            .iter()
            .copied()
            .filter_map(|c| prioridade_readme(c).map(|p| (p, c)))
            .min();
        let readme = readme.map(|(_, c)| c);
        match readme {
            None => crit.push(ausencia("missing-readme", msg::hygiene_no_readme())),
            Some(r) => {
                if let Some(t) = ler_texto(r) {
                    let f = secoes_faltando(&t);
                    if !f.is_empty() {
                        crit.push(critica(
                            "incomplete-readme",
                            Grupo::Rastreado,
                            Some(r),
                            None,
                            Evidencia::msg(msg::hygiene_missing_sections(f.join(", "))),
                        ));
                    }
                }
            }
        }

        // SECURITY.md
        let security = todos.iter().copied().find(|c| {
            c.eq_ignore_ascii_case("SECURITY.md") || c.eq_ignore_ascii_case(".github/SECURITY.md")
        });
        match security {
            None => crit.push(ausencia(
                "missing-security-md",
                msg::hygiene_no_security_md(),
            )),
            Some(s) => {
                if let Some(t) = ler_texto(s) {
                    if tem_email(&t) {
                        crit.push(critica(
                            "security-md-without-pvr",
                            Grupo::Rastreado,
                            Some(s),
                            None,
                            Evidencia::mascarada("email"),
                        ));
                    } else if !t.contains("security/advisories/new") {
                        crit.push(critica(
                            "security-md-without-pvr",
                            Grupo::Rastreado,
                            Some(s),
                            None,
                            Evidencia::msg(msg::hygiene_no_pvr_link()),
                        ));
                    }
                }
            }
        }

        // .gitignore
        let gi_existe = existe(".gitignore");
        let gi = if gi_existe {
            ler_texto(".gitignore")
        } else {
            None
        };
        // `.gitignore` presente mas ilegível: não se conclui nada (nem "sem .gitignore").
        let (sem_segredos, faltando) = if gi_existe && gi.is_none() {
            (false, Vec::new())
        } else {
            avaliar_gitignore(gi.as_deref(), &ctx.stacks)
        };
        if sem_segredos {
            let motivo = if gi.is_some() {
                msg::hygiene_gitignore_without_env()
            } else {
                msg::hygiene_no_gitignore()
            };
            crit.push(ausencia("gitignore-without-secrets", motivo));
        }
        if !faltando.is_empty() {
            crit.push(ausencia(
                "incomplete-gitignore",
                msg::hygiene_missing_gitignore_blocks(faltando.join(", ")),
            ));
        }

        // Pastas de agente não ignoradas
        let mut pastas: BTreeMap<String, u64> = BTreeMap::new();
        for c in &escopo.nao_rastreados {
            match classificar_agente(c) {
                Some(Agente::Arquivo(p)) => crit.push(critica(
                    "agent-folder-not-ignored",
                    Grupo::NaoRastreado,
                    Some(c),
                    None,
                    Evidencia::texto(p),
                )),
                Some(Agente::Pasta(raiz)) => *pastas.entry(raiz).or_default() += 1,
                None => {}
            }
        }
        for (raiz, n) in pastas {
            crit.push(critica(
                "agent-folder-not-ignored",
                Grupo::NaoRastreado,
                Some(&raiz),
                None,
                Evidencia::msg(msg::hygiene_agent_folder_files(n)),
            ));
        }

        // Workflows e CI em PR
        let workflows: Vec<&str> = todos.iter().copied().filter(|c| e_workflow(c)).collect();
        let mut algum_pr = false;
        let mut invalido = false;
        for w in &workflows {
            let texto = ler_texto(w);
            let valor = texto
                .as_deref()
                .and_then(|t| crate::yaml::ler::<serde_yaml_ng::Value>(t).ok());
            match valor {
                Some(v) => algum_pr |= on_tem_pull_request(&v),
                None => {
                    invalido = true;
                    // Ilegível já foi registrado por `ler_texto`; aqui só o YAML inválido.
                    if texto.is_some() {
                        saida.nao_verificados.push(NaoVerificado {
                            validador: ID.to_string(),
                            o_que: Texto::literal(*w),
                            motivo: msg::hygiene_invalid_workflow_yaml(),
                            como_resolver: msg::hygiene_fix_workflow_yaml(),
                        });
                    }
                }
            }
        }
        if !algum_pr && !invalido {
            let motivo = if workflows.is_empty() {
                msg::hygiene_no_workflow()
            } else {
                msg::hygiene_no_pr_workflow()
            };
            crit.push(ausencia("missing-pr-ci", motivo));
        }

        // Dependabot / Renovate
        let dependabot = [".github/dependabot.yml", ".github/dependabot.yaml"]
            .into_iter()
            .find(|p| existe(p));
        let renovate =
            existe("renovate.json") || existe(".github/renovate.json") || existe("renovate.json5");
        match dependabot {
            None if !renovate => {
                crit.push(ausencia("missing-dependabot", msg::hygiene_no_dependabot()))
            }
            Some(d) if !renovate && !workflows.is_empty() => {
                if let Some(t) = ler_texto(d)
                    && !dependabot_tem_actions(&t)
                {
                    crit.push(ausencia(
                        "missing-dependabot",
                        msg::hygiene_dependabot_without_actions(),
                    ));
                }
            }
            _ => {}
        }

        // CONTRIBUTING, .gitattributes
        if !existe_ci("CONTRIBUTING.md") && !existe_ci(".github/CONTRIBUTING.md") {
            crit.push(ausencia(
                "missing-contributing",
                msg::hygiene_no_contributing(),
            ));
        }
        if !existe(".gitattributes") {
            crit.push(ausencia(
                "missing-gitattributes",
                msg::hygiene_no_gitattributes(),
            ));
        } else if ler_texto(".gitattributes").is_some_and(|t| !tem_normalizacao(&t)) {
            crit.push(critica(
                "missing-gitattributes",
                Grupo::Rastreado,
                Some(".gitattributes"),
                None,
                Evidencia::msg(msg::hygiene_no_line_ending_normalization()),
            ));
        }

        // Caminho fixo no build e variáveis de ambiente (só rastreados)
        let mut vars: BTreeSet<String> = BTreeSet::new();
        for c in &escopo.rastreados {
            let ext = c.rsplit('.').next().unwrap_or("");
            let fonte = c.contains('.') && EXT_FONTE.contains(&ext);
            let build = e_arquivo_de_build(c);
            if !fonte && !build {
                continue;
            }
            let Some(t) = ler_texto(c) else { continue };
            if build {
                for (n, l) in t.lines().enumerate() {
                    if tem_caminho_fixo(l) {
                        crit.push(critica(
                            "hardcoded-path-in-build",
                            Grupo::Rastreado,
                            Some(c),
                            Some(n as u32 + 1),
                            Evidencia::mascarada("path"),
                        ));
                    }
                }
            }
            if fonte && !e_arquivo_de_teste(c) {
                variaveis_lidas(&t, &mut vars);
            }
        }
        vars.retain(|v| !VARS_DE_PLATAFORMA.contains(&v.as_str()));
        if !vars.is_empty() {
            let exemplo = [".env.example", ".env.sample"]
                .into_iter()
                .find(|p| existe(p));
            let lido = exemplo.map(ler_texto);
            // Exemplo existe mas não foi lido: nada a concluir (a falha já foi registrada).
            let ilegivel = matches!(lido, Some(None));
            let chaves = lido.flatten().map(|t| chaves_do_env_example(&t));
            let faltam: Vec<&String> = match &chaves {
                _ if ilegivel => Vec::new(),
                Some(k) => vars.iter().filter(|v| !k.contains(*v)).collect(),
                None => vars.iter().collect(),
            };
            if !faltam.is_empty() {
                let mut nomes: Vec<&str> = faltam.iter().take(20).map(|s| s.as_str()).collect();
                if faltam.len() > 20 {
                    nomes.push("…");
                }
                let nomes = nomes.join(", ");
                let ev = if chaves.is_some() {
                    msg::hygiene_env_example_missing_vars(nomes)
                } else {
                    msg::hygiene_no_env_example(nomes)
                };
                crit.push(critica(
                    "env-example-mismatch",
                    Grupo::Rastreado,
                    exemplo,
                    None,
                    Evidencia::msg(ev),
                ));
            }
        }

        saida.cobertura = Cobertura {
            itens_varridos: varridos.borrow().len() as u64,
            fora: falhas
                .borrow()
                .iter()
                .map(|(c, m)| ItemFora {
                    o_que: Texto::literal(c),
                    motivo: m.fora(),
                })
                .collect(),
        };
        for (c, m) in falhas.borrow().iter() {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::literal(c),
                motivo: m.nao_verificado(),
                como_resolver: msg::hygiene_make_file_readable(),
            });
        }
        saida.criticas = crit;
        Ok(saida)
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn caminho_fixo_variantes() {
        assert!(tem_caminho_fixo(
            &["sdk.dir=C:\\\\Us", "ers\\\\x\\\\Android"].concat()
        ));
        assert!(tem_caminho_fixo(&["A=c:/us", "ers/x"].concat()));
        assert!(tem_caminho_fixo(&["A=/ho", "me/ana/bin"].concat()));
        assert!(!tem_caminho_fixo("A=$HOME/bin"));
        assert!(!tem_caminho_fixo("A=/home/runner/work"));
        assert!(!tem_caminho_fixo("A=./home/x/y"));
    }

    #[test]
    fn email_basico() {
        assert!(tem_email(&["fale com a", "@b.co"].concat()));
        assert!(!tem_email("@mention e x@y"));
    }
}
