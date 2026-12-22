//! Análise de código, chaves de deploy, webhooks, fixação de actions por SHA, colaboradores externos e o
//! item de e-mail. Valor de tipo inesperado, campo ausente ou texto desconhecido vira `not_verified`,
//! nunca `ok` nem achado. URL de webhook, título de chave e login nunca saem daqui.

use super::api::{self, Lido, Lista};
use super::{
    ADMIN, ID, Leitura, METADATA, Repositorio, Verificacao, codificar, detalhe, motivo_da_falha,
    nv, pede_sso, texto,
};
use crate::i18n::{Msg, msg};
use crate::modelo::{ConferirAMao, Evidencia, Texto};
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::Value;

const ALERTAS: &str = "Code scanning alerts: read";
const WEBHOOKS: &str = "Webhooks: read";
const COLABORADORES: &str = "Metadata: read (write access)";

/// Idade máxima, em dias, da última análise de código sem erro.
const DIAS_DE_ANALISE: i64 = 90;

/// Linguagens, com o nome de `GET /languages`, que o CodeQL analisa.
const LINGUAGENS_DO_CODEQL: &[&str] = &[
    "C",
    "C++",
    "C#",
    "Go",
    "Java",
    "Kotlin",
    "JavaScript",
    "TypeScript",
    "Python",
    "Ruby",
    "Rust",
    "Swift",
];

pub(super) fn verificar_protecoes(v: &mut Verificacao, hoje: NaiveDate) {
    if v.publico {
        analise_de_codigo(v, hoje);
    }
    chaves_de_deploy(v);
    webhooks(v);
    fixacao_por_sha(v);
    colaboradores_externos(v);
    if v.publico {
        v.saida.conferir_a_mao.push(ConferirAMao {
            validador: ID.to_string(),
            o_que: Texto::Msg(msg::github_area_commit_email()),
            motivo: msg::github_commit_email_public(),
            arquivo: None,
            linha: None,
        });
    }
}

fn ilegivel(v: &mut Verificacao, o_que: &Msg, campo: &str) {
    v.nao_verificado(nv(
        o_que.clone(),
        (
            msg::github_field_unreadable(campo),
            msg::github_fix_review(),
        ),
    ));
}

// -- Análise de código --

/// O que impede uma prova: um `not_verified` pronto, ou a recusa de um endpoint.
enum Lacuna {
    Nv(Box<crate::modelo::NaoVerificado>),
    Recusa(Msg, Box<Lido>, &'static str),
}

/// O que as análises da branch padrão provam.
enum Analises {
    Recente,
    /// Nenhuma sem erro nos últimos 90 dias; a data da última sem erro que se viu.
    SemRecente(Option<NaiveDate>),
}

/// Só é achado com as três provas: `default-setup` não configurado, nenhuma análise sem erro (de qualquer
/// ferramenta) em 90 dias na branch padrão e uma linguagem que o CodeQL analisa. Cada endpoint só é pedido
/// se a resposta ainda depender dele.
fn analise_de_codigo(v: &mut Verificacao, hoje: NaiveDate) {
    let o_que = msg::github_area_code_scanning();
    let mut lacunas = Vec::new();

    let mut sem_default_setup = false;
    match v.ler("/code-scanning/default-setup", &o_que, ADMIN, true) {
        Leitura::Lido(l) if l.sucesso() => match l.json["state"].as_str() {
            Some("configured") => return,
            Some("not-configured") => sem_default_setup = true,
            _ => lacunas.push(Lacuna::Nv(Box::new(nv(
                o_que.clone(),
                (
                    msg::github_field_unreadable("state"),
                    msg::github_fix_review(),
                ),
            )))),
        },
        Leitura::Lido(l) => lacunas.push(Lacuna::Recusa(o_que.clone(), Box::new(l), ADMIN)),
        Leitura::Nv(n) => lacunas.push(Lacuna::Nv(Box::new(n))),
    }

    let branch = v.repo.branch_padrao.clone();
    let o_analises = msg::github_area_code_scanning_analyses(&branch);
    let resto = format!(
        "/code-scanning/analyses?ref=refs%2Fheads%2F{}&per_page=30",
        codificar(&branch)
    );
    let mut ultima = None;
    let mut sem_analise = false;
    match v.ler(&resto, &o_analises, ALERTAS, true) {
        Leitura::Lido(l) if l.sucesso() => match analises(&l, hoje) {
            Ok(Analises::Recente) => return,
            Ok(Analises::SemRecente(data)) => {
                ultima = data;
                sem_analise = true;
            }
            Err(motivo) => lacunas.push(Lacuna::Nv(Box::new(nv(
                o_analises,
                (motivo, msg::github_fix_review()),
            )))),
        },
        Leitura::Lido(l)
            if l.status == 404 && l.mensagem.to_lowercase().contains("no analysis found") =>
        {
            v.saida.cobertura.itens_varridos += 1;
            sem_analise = true;
        }
        Leitura::Lido(l) => lacunas.push(Lacuna::Recusa(o_analises, Box::new(l), ALERTAS)),
        Leitura::Nv(n) => lacunas.push(Lacuna::Nv(Box::new(n))),
    }

    // Sem linguagem do CodeQL a regra não se aplica, e o que faltou ler não importa.
    let o_linguagens = msg::github_area_languages();
    match v.ler("/languages", &o_linguagens, METADATA, false) {
        Leitura::Lido(l) if l.sucesso() => match l.json.as_object() {
            Some(o) => {
                if !o.keys().any(|k| LINGUAGENS_DO_CODEQL.contains(&k.as_str())) {
                    return;
                }
            }
            None => return ilegivel(v, &o_linguagens, "languages"),
        },
        Leitura::Lido(l) => return v.recusar(&o_linguagens, &l, METADATA),
        Leitura::Nv(n) => return v.nao_verificado(n),
    }

    if sem_default_setup && sem_analise {
        // Sem Code Security não há como ligar o code scanning num privado: é limite, não achado.
        if v.admin_de_privado() && !tem_code_security(v.repo) {
            v.limite(&o_que, msg::github_limit_code_security());
            return;
        }
        let evidencia = match ultima {
            Some(data) => msg::github_ev_code_scanning_old(&branch, data),
            None => msg::github_ev_code_scanning_none(&branch, DIAS_DE_ANALISE),
        };
        v.critica(
            "github.code-scanning-disabled",
            "settings/code-scanning",
            Evidencia::msg(evidencia),
        );
        return;
    }
    for lacuna in lacunas {
        match lacuna {
            Lacuna::Nv(n) => v.nao_verificado(*n),
            // Como no PVR: privado com admin, o que a API recusa é a visibilidade.
            Lacuna::Recusa(o, l, _)
                if v.admin_de_privado() && matches!(l.status, 403 | 404) && !pede_sso(&l) =>
            {
                v.limite(&o, msg::github_limit_public_only(detalhe(&l)));
            }
            Lacuna::Recusa(o, l, permissao) => v.recusar(&o, &l, permissao),
        }
    }
}

fn tem_code_security(repo: &Repositorio) -> bool {
    repo.security_and_analysis.as_ref().is_some_and(|sa| {
        ["code_security", "advanced_security"]
            .iter()
            .any(|campo| sa[campo]["status"] == "enabled")
    })
}

/// A lista vem da mais nova para a mais antiga. `Err` é o motivo de não haver prova.
fn analises(l: &Lido, hoje: NaiveDate) -> Result<Analises, Msg> {
    let Some(lista) = l.json.as_array() else {
        return Err(msg::github_field_unreadable("analyses"));
    };
    let mut ultima: Option<NaiveDate> = None;
    let mut mais_antiga: Option<i64> = None;
    let mut ilegivel = None;
    for a in lista {
        let data = a["created_at"]
            .as_str()
            .and_then(|d| DateTime::parse_from_rfc3339(d).ok())
            .map(|d| d.with_timezone(&Utc).date_naive());
        mais_antiga = mais_antiga.max(data.map(|d| (hoje - d).num_days()));
        match (a["error"].as_str(), data) {
            (Some(""), Some(d)) => ultima = ultima.max(Some(d)),
            (Some(""), None) => ilegivel = Some("created_at"),
            (Some(_), _) => {}
            (None, _) => ilegivel = Some("error"),
        }
    }
    match ultima.map(|d| (hoje - d).num_days()) {
        // Mais de um dia no futuro não é data em que se possa confiar.
        Some(i) if i < -1 => Err(msg::github_field_unreadable("created_at")),
        Some(i) if i <= DIAS_DE_ANALISE => Ok(Analises::Recente),
        _ => {
            if let Some(campo) = ilegivel {
                return Err(msg::github_field_unreadable(campo));
            }
            // Há outra página e esta não chegou a 90 dias atrás: uma análise boa pode estar nela.
            let ha_mais = l
                .link
                .as_deref()
                .is_some_and(|x| x.contains("rel=\"next\""));
            if ha_mais && mais_antiga.is_none_or(|i| i <= DIAS_DE_ANALISE) {
                return Err(msg::github_analyses_truncated());
            }
            Ok(Analises::SemRecente(ultima))
        }
    }
}

// -- Listas de chaves, webhooks e colaboradores --

/// A lista paginada, ou o `not_verified` já anotado. O texto do GitHub numa recusa não é repetido: o que
/// estes endpoints guardam (URL, título, login) não pode chegar ao relatório nem por uma mensagem de erro.
fn listar(
    v: &mut Verificacao,
    resto: &str,
    o_que: &Msg,
    permissao: &str,
) -> Option<(Vec<Value>, bool)> {
    if !v.api.tem_token() {
        v.nao_verificado(nv(
            o_que.clone(),
            (msg::github_needs_token(permissao), msg::github_fix_token()),
        ));
        return None;
    }
    match v.api.paginar(&v.caminho(resto), None) {
        Ok(Lista::Itens { itens, truncada }) => {
            v.saida.cobertura.itens_varridos += 1;
            Some((itens, truncada))
        }
        Ok(Lista::Recusada(mut l)) => {
            // O pedido de SSO é reconhecido pelo texto, que `motivo_da_recusa` troca pela frase fixa.
            if !pede_sso(&l) {
                l.detalhe = String::new();
                if permissao == COLABORADORES && matches!(l.status, 403 | 404) {
                    let mut n = v.recusa(o_que, &l, permissao);
                    n.como_resolver = msg::github_fix_collaborators();
                    v.nao_verificado(n);
                    return None;
                }
            }
            v.recusar(o_que, &l, permissao);
            None
        }
        Err(f) => {
            v.nao_verificado(nv(o_que.clone(), motivo_da_falha(&f)));
            None
        }
    }
}

fn cortada(v: &mut Verificacao, o_que: &Msg) {
    v.nao_verificado(nv(
        o_que.clone(),
        (
            msg::github_list_truncated(api::MAX_PAGINAS),
            msg::github_fix_review(),
        ),
    ));
}

fn chaves_de_deploy(v: &mut Verificacao) {
    let o_que = msg::github_area_deploy_keys();
    let Some((chaves, truncada)) = listar(v, "/keys?per_page=100", &o_que, ADMIN) else {
        return;
    };
    for chave in &chaves {
        let id = chave["id"].as_u64();
        let item = id.map_or_else(|| o_que.clone(), msg::github_area_deploy_key);
        match chave.get("enabled").map(Value::as_bool) {
            Some(Some(false)) => continue,
            Some(None) => {
                ilegivel(v, &item, "enabled");
                continue;
            }
            _ => {}
        }
        match (chave["read_only"].as_bool(), id) {
            (Some(true), _) => {}
            (Some(false), Some(id)) => v.critica(
                "github.deploy-key-write",
                "settings/keys",
                Evidencia::msg(msg::github_ev_deploy_key(id)),
            ),
            (Some(false), None) => ilegivel(v, &item, "id"),
            (None, _) => ilegivel(v, &item, "read_only"),
        }
    }
    if truncada {
        cortada(v, &o_que);
    }
}

fn webhooks(v: &mut Verificacao) {
    let o_que = msg::github_area_webhooks();
    let Some((ganchos, truncada)) = listar(v, "/hooks?per_page=100", &o_que, WEBHOOKS) else {
        return;
    };
    for gancho in &ganchos {
        let id = gancho["id"].as_u64();
        let item = id.map_or_else(|| o_que.clone(), msg::github_area_webhook);
        match gancho.get("active").map(Value::as_bool) {
            Some(Some(false)) => continue,
            Some(None) => {
                ilegivel(v, &item, "active");
                continue;
            }
            _ => {}
        }
        let Some(id) = id else {
            ilegivel(v, &item, "id");
            continue;
        };
        let config = &gancho["config"];
        let Some(url) = config["url"].as_str() else {
            ilegivel(v, &item, "config.url");
            continue;
        };
        // Motivos fixos, com os nomes dos campos da API: nada do que veio no webhook entra.
        let mut motivos: Vec<&str> = Vec::new();
        match url.split_once("://") {
            Some((esquema, _)) if esquema.eq_ignore_ascii_case("https") => {}
            Some((esquema, _)) if esquema.eq_ignore_ascii_case("http") => {
                motivos.push("url: http");
            }
            _ => ilegivel(v, &item, "config.url"),
        }
        let ssl = &config["insecure_ssl"];
        match (ssl.as_str(), ssl.as_u64()) {
            (Some("0"), _) | (_, Some(0)) => {}
            (Some("1"), _) | (_, Some(1)) => motivos.push("insecure_ssl: 1"),
            _ => ilegivel(v, &item, "config.insecure_ssl"),
        }
        // A API mascara o segredo que existe; ausente, nulo ou vazio é não ter.
        match &config["secret"] {
            Value::Null => motivos.push("secret: none"),
            Value::String(s) if s.is_empty() => motivos.push("secret: none"),
            Value::String(_) => {}
            _ => ilegivel(v, &item, "config.secret"),
        }
        if !motivos.is_empty() {
            v.critica(
                "github.insecure-webhook",
                "settings/hooks",
                Evidencia::msg(msg::github_ev_webhook(id, motivos.join("; "))),
            );
        }
    }
    if truncada {
        cortada(v, &o_que);
    }
}

fn colaboradores_externos(v: &mut Verificacao) {
    let o_que = msg::github_area_collaborators();
    // Numa conta pessoal não há "externo": é todo mundo menos o dono.
    let (afiliacao, organizacao) = match v.repo.tipo_dono.as_str() {
        "Organization" => ("outside", true),
        "User" => ("all", false),
        _ => return ilegivel(v, &o_que, "owner.type"),
    };
    let resto = format!("/collaborators?affiliation={afiliacao}&per_page=100");
    let Some((lista, truncada)) = listar(v, &resto, &o_que, COLABORADORES) else {
        return;
    };
    let dono = v.repo.alvo.dono().to_string();
    let mut escrevem = 0u64;
    let mut incompleta = truncada;
    for c in &lista {
        if !organizacao {
            match texto(&c["login"]) {
                Some(login) if login.eq_ignore_ascii_case(&dono) => continue,
                Some(_) => {}
                None => {
                    ilegivel(v, &o_que, "login");
                    incompleta = true;
                    continue;
                }
            }
        }
        match c["permissions"]["push"].as_bool() {
            Some(true) => escrevem += 1,
            Some(false) => {}
            None => {
                ilegivel(v, &o_que, "permissions");
                incompleta = true;
            }
        }
    }
    if escrevem > 0 {
        let evidencia = if incompleta {
            msg::github_ev_collaborators_min(escrevem)
        } else {
            msg::github_ev_collaborators(escrevem)
        };
        v.critica(
            "github.outside-collaborators",
            "settings/access",
            Evidencia::msg(evidencia),
        );
    }
    if truncada {
        cortada(v, &o_que);
    }
}

// -- Actions fixadas por SHA --

fn fixacao_por_sha(v: &mut Verificacao) {
    let o_que = msg::github_area_actions_permissions();
    let l = match v.ler("/actions/permissions", &o_que, ADMIN, true) {
        Leitura::Lido(l) if l.sucesso() => l,
        Leitura::Lido(l) => return v.recusar(&o_que, &l, ADMIN),
        Leitura::Nv(n) => return v.nao_verificado(n),
    };
    let ligadas = l.json["enabled"].as_bool();
    let permitidas = l.json["allowed_actions"].as_str();
    // Actions desligadas, ou só as do próprio repositório ou dono: não há o que exigir.
    if ligadas == Some(false) || permitidas == Some("local_only") {
        return;
    }
    match l.json["sha_pinning_required"].as_bool() {
        Some(true) => {}
        None => ilegivel(v, &o_que, "sha_pinning_required"),
        Some(false) if ligadas.is_none() => ilegivel(v, &o_que, "enabled"),
        Some(false) if !matches!(permitidas, Some("all" | "selected")) => {
            ilegivel(v, &o_que, "allowed_actions");
        }
        Some(false) => v.critica(
            "github.sha-pinning-not-required",
            "settings/actions",
            Evidencia::msg(msg::github_ev_sha_pinning()),
        ),
    }
}
