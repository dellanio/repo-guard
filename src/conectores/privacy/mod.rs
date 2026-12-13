//! Validador `privacy` (§4.4, `privacidade`): política de privacidade ausente.
//!
//! - Em qualquer visibilidade: app Android com permissão sensível (SMS, notificações, localização) ou
//!   projeto com Firebase, sem `PRIVACY.md` e sem link ou seção de privacidade no README da raiz.
//! - Só em público: qualquer projeto sem `PRIVACY.md` nem seção ou link de privacidade.
//!
//! A seção é reconhecida pela palavra no título (`#`), nos 5 idiomas do README, com algum texto abaixo.

use crate::escopo::Escopo;
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto, Visibilidade,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use regex::Regex;
use std::sync::LazyLock;

const ID: &str = "privacy";
const REGRA: &str = "privacy.missing-policy";

pub struct Privacidade;

/// Permissões sensíveis: SMS, notificações e localização.
const PERMISSOES_SENSIVEIS: &[&str] = &[
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_SMS",
    "RECEIVE_MMS",
    "RECEIVE_WAP_PUSH",
    "POST_NOTIFICATIONS",
    "BIND_NOTIFICATION_LISTENER_SERVICE",
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION",
];

/// Palavras de privacidade num título, em minúsculas.
const PALAVRAS_TITULO: &[&str] = &[
    "privacy",
    "privacidade",
    "privacidad",
    "confidentialité",
    "vie privée",
    "données personnelles",
    "隐私",
];

/// Palavras de privacidade no texto ou no destino de um link, em minúsculas.
const PALAVRAS_LINK: &[&str] = &[
    "privacy",
    "privacidade",
    "privacidad",
    "confidentialit",
    "vie-privee",
    "vie privée",
    "隐私",
];

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("regex fixa do validador privacy")
}

static PERMISSAO: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r#"<uses-permission(?:-sdk-23)?\b[^>]*?android:name\s*=\s*["']android\.permission\.([A-Z_]+)["']"#,
    )
});
static GRADLE_FIREBASE: LazyLock<Regex> =
    LazyLock::new(|| rx(r"com\.google\.firebase|com\.google\.gms[.:]google-services"));
static NPM_FIREBASE: LazyLock<Regex> = LazyLock::new(|| rx(r#""(?:firebase|firebase-admin)"\s*:"#));
static LINK_MD: LazyLock<Regex> = LazyLock::new(|| rx(r"\[([^\]]*)\]\(\s*<?([^)\s>]*)"));
static LINK_HTML: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"(?is)<a\b[^>]*?\bhref\s*=\s*["']([^"']*)["'][^>]*>(.*?)</a>"#));

fn nome(caminho: &str) -> &str {
    caminho.rsplit('/').next().unwrap_or(caminho)
}

fn eh_readme_da_raiz(caminho: &str) -> bool {
    if caminho.contains('/') {
        return false;
    }
    let l = caminho.to_ascii_lowercase();
    l == "readme"
        || l.strip_prefix("readme").is_some_and(|r| {
            r.starts_with('.')
                && [".md", ".markdown", ".txt", ".rst"]
                    .iter()
                    .any(|e| r.ends_with(e))
        })
}

/// `PRIVACY.md` (ou `privacy-policy.md`, `PRIVACY`, `.txt`, `.html`) na raiz, em `docs/` ou em `.github/`.
fn eh_arquivo_de_politica(caminho: &str) -> bool {
    let l = caminho.to_ascii_lowercase();
    let (pasta, arquivo) = l.rsplit_once('/').unwrap_or(("", &l));
    if !matches!(pasta, "" | "docs" | ".github") {
        return false;
    }
    let base = arquivo
        .rsplit_once('.')
        .filter(|(_, e)| matches!(*e, "md" | "markdown" | "txt" | "html"))
        .map_or(arquivo, |(b, _)| b);
    matches!(
        base,
        "privacy" | "privacy-policy" | "privacy_policy" | "politica-de-privacidade"
    )
}

/// Título com palavra de privacidade e algum texto antes do próximo título.
fn tem_secao(texto: &str) -> bool {
    let linhas: Vec<&str> = texto.lines().collect();
    for (i, l) in linhas.iter().enumerate() {
        let t = l.trim_start();
        if !t.starts_with('#') {
            continue;
        }
        let titulo = t.to_lowercase();
        if !PALAVRAS_TITULO.iter().any(|p| titulo.contains(p)) {
            continue;
        }
        let corpo = linhas[i + 1..]
            .iter()
            .map(|l| l.trim())
            .take_while(|l| !l.starts_with('#'))
            .any(|l| !l.is_empty());
        if corpo {
            return true;
        }
    }
    false
}

fn tem_link(texto: &str) -> bool {
    let tem = |s: &str| {
        let s = s.to_lowercase();
        PALAVRAS_LINK.iter().any(|p| s.contains(p))
    };
    LINK_MD
        .captures_iter(texto)
        .chain(LINK_HTML.captures_iter(texto))
        .any(|c| c.iter().skip(1).flatten().any(|g| tem(g.as_str())))
}

struct Leitor<'a> {
    escopo: &'a Escopo,
    fora: Vec<ItemFora>,
}

impl Leitor<'_> {
    fn ler(&mut self, caminho: &str) -> Option<String> {
        match self.escopo.ler(caminho) {
            Some(b) => Some(String::from_utf8_lossy(&b).into_owned()),
            None => {
                self.fora.push(ItemFora {
                    o_que: Texto::literal(caminho),
                    motivo: msg::coverage_unreadable(),
                });
                None
            }
        }
    }
}

fn tem_politica(caminhos: &[&String], leitor: &mut Leitor) -> bool {
    if caminhos.iter().any(|c| eh_arquivo_de_politica(c)) {
        return true;
    }
    caminhos
        .iter()
        .filter(|c| eh_readme_da_raiz(c))
        .filter_map(|c| leitor.ler(c))
        .any(|t| tem_secao(&t) || tem_link(&t))
}

/// O primeiro gatilho sensível: (arquivo, evidência).
fn gatilho(caminhos: &[&String], leitor: &mut Leitor) -> Option<(String, Msg)> {
    for c in caminhos.iter().filter(|c| nome(c) == "AndroidManifest.xml") {
        let Some(t) = leitor.ler(c) else { continue };
        let sensivel = PERMISSAO
            .captures_iter(&t)
            .filter_map(|m| m.get(1))
            .map(|g| g.as_str())
            .find(|p| PERMISSOES_SENSIVEIS.contains(p));
        if let Some(p) = sensivel {
            return Some(((*c).clone(), msg::privacy_sensitive_permission(p)));
        }
    }
    for c in caminhos {
        let firebase = match nome(c) {
            "firebase.json"
            | "firestore.rules"
            | "google-services.json"
            | "GoogleService-Info.plist" => true,
            "build.gradle" | "build.gradle.kts" => {
                leitor.ler(c).is_some_and(|t| GRADLE_FIREBASE.is_match(&t))
            }
            "package.json" if !c.split('/').any(|p| p == "node_modules") => {
                leitor.ler(c).is_some_and(|t| NPM_FIREBASE.is_match(&t))
            }
            _ => false,
        };
        if firebase {
            return Some(((*c).clone(), msg::privacy_firebase()));
        }
    }
    None
}

fn critica(arquivo: Option<String>, evidencia: Msg) -> Critica {
    Critica {
        regra: REGRA.to_string(),
        nivel_origem: None,
        local: Local {
            grupo: Grupo::Rastreado,
            arquivo,
            linha: None,
            commit: None,
        },
        evidencia: Evidencia::msg(evidencia),
        ferramenta: "repo-guard".to_string(),
    }
}

impl Validador for Privacidade {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let escopo = &ctx.escopo;
        let caminhos: Vec<&String> = escopo
            .rastreados
            .iter()
            .chain(&escopo.nao_rastreados)
            .collect();
        let mut leitor = Leitor {
            escopo,
            fora: Vec::new(),
        };
        let mut saida = SaidaValidador::default();

        if !tem_politica(&caminhos, &mut leitor) {
            if let Some((arquivo, evidencia)) = gatilho(&caminhos, &mut leitor) {
                saida.criticas.push(critica(Some(arquivo), evidencia));
            } else if ctx.visibilidade == Visibilidade::Publica {
                saida
                    .criticas
                    .push(critica(None, msg::privacy_public_project()));
            }
            // Sem política, um arquivo não lido pode esconder um gatilho ou a própria política.
            if !leitor.fora.is_empty() {
                saida.nao_verificados.push(NaoVerificado {
                    validador: ID.to_string(),
                    o_que: Texto::Msg(msg::privacy_unread_files(leitor.fora.len() as u64)),
                    motivo: msg::coverage_unreadable(),
                    como_resolver: msg::privacy_fix_unread_files(),
                });
            }
        } else {
            leitor.fora.clear();
        }

        saida.cobertura = Cobertura {
            itens_varridos: caminhos.len() as u64,
            fora: leitor.fora,
        };
        Ok(saida)
    }
}
