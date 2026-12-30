//! Conector `github` (§4.5 do desenho): lê as configurações do repositório na API do GitHub. Roda só com
//! alvo explícito (`repoguard github check` ou `scan --github`); o `scan` comum continua offline.
//!
//! É dono de núcleo (`kind: core`), fora de `todos()`: quem tem o alvo chama [`preparar`] (a consulta
//! inicial, que dá a visibilidade e decide a nota) e põe o [`Github`] resultante na lista de validadores.
//! Nada lido aqui vira `ok` sem prova: 403/404 sem significado próprio, limite de taxa, rede e token
//! ausente viram `not_verified` parcial com a permissão que falta.

pub mod alvo;
pub mod api;
pub mod http;
mod protecoes;

use crate::i18n::{Msg, msg};
use crate::modelo::{
    ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto, Visibilidade,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use alvo::Alvo;
use api::{Api, Contagem, Falha, Lido, Lista};
use chrono::NaiveDate;
use http::{ClienteHttp, ErroHttp, Token, VERSAO_API};
use protecoes::verificar_protecoes;
use serde_json::Value;
use std::sync::Arc;

pub const ID: &str = "github";

/// Permissões nomeadas nas mensagens (token fine-grained; o clássico precisa do escopo `repo`).
const ADMIN: &str = "Administration: read";
pub(crate) const METADATA: &str = "Metadata: read";
pub(crate) const ISSUES: &str = "Issues: read";
pub(crate) const PULLS: &str = "Pull requests: read";
pub(crate) const ACTIONS: &str = "Actions: read";
pub(crate) const CONTENTS: &str = "Contents: read";

/// Teto de rulesets de tag lidos em detalhe.
const MAX_RULESETS: usize = 20;

/// O que a consulta inicial leu de `GET /repos/{o}/{r}`.
#[derive(Clone, Debug)]
pub struct Repositorio {
    pub alvo: Alvo,
    /// `public`, `private` ou `internal`.
    pub visibilidade: String,
    pub branch_padrao: String,
    /// `User` ou `Organization`.
    pub tipo_dono: String,
    /// `permissions.admin` para o token: só com ela um 404 "desligado" é prova.
    pub admin: bool,
    pub security_and_analysis: Option<Value>,
    pub tem_wiki: bool,
    pub tem_pages: bool,
    pub issues_abertas: u64,
    /// `plan.name` da conta, quando o token o enxerga.
    pub plano: Option<String>,
}

impl Repositorio {
    pub fn publico(&self) -> bool {
        self.visibilidade == "public"
    }

    fn de_json(alvo: &Alvo, j: &Value) -> Option<Repositorio> {
        let visibilidade = j
            .get("visibility")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                j.get("private")
                    .and_then(Value::as_bool)
                    .map(|p| if p { "private" } else { "public" }.to_string())
            })?;
        Some(Repositorio {
            alvo: alvo.clone(),
            visibilidade,
            branch_padrao: j.get("default_branch")?.as_str()?.to_string(),
            tipo_dono: texto(&j["owner"]["type"]).unwrap_or_default(),
            admin: j["permissions"]["admin"].as_bool() == Some(true),
            security_and_analysis: j
                .get("security_and_analysis")
                .filter(|v| v.is_object())
                .cloned(),
            tem_wiki: j["has_wiki"].as_bool() == Some(true),
            tem_pages: j["has_pages"].as_bool() == Some(true),
            issues_abertas: j["open_issues_count"].as_u64().unwrap_or(0),
            plano: None,
        })
    }
}

fn texto(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

/// Resultado da consulta inicial.
pub struct Preparado {
    /// O validador a pôr na lista, ou `None` quando não há o que validar (404 com token).
    pub validador: Option<Github>,
    /// A nota da seção GitHub do relatório.
    pub nota: Msg,
    /// A visibilidade que a API mostrou (item 3 de §4.8), se leu.
    pub visibilidade: Option<Visibilidade>,
}

/// Cliente HTTP e token de uma execução. O `scan` e o `github check` pedem um só quando há alvo, para que
/// sem alvo nem o `gh` rode.
pub struct Acesso {
    pub cliente: Arc<dyn ClienteHttp>,
    pub token: Option<Token>,
}

impl Acesso {
    /// O acesso de verdade: `ureq` e o token do ambiente (variáveis ou `gh auth token`).
    pub fn real() -> Acesso {
        Acesso {
            cliente: Arc::new(http::ClienteUreq::default()),
            token: http::token_do_ambiente(),
        }
    }
}

/// A etapa GitHub de um relatório: sem alvo, só a nota; com alvo, confere `OWNER/REPO` (erro para a
/// pessoa se inválido) e faz a consulta inicial.
pub fn etapa(alvo: Option<&str>, acesso: &dyn Fn() -> Acesso) -> Result<Preparado, Msg> {
    let Some(s) = alvo else {
        return Ok(Preparado {
            validador: None,
            nota: nota_sem_alvo(),
            visibilidade: None,
        });
    };
    let alvo = Alvo::ler(s)?;
    let Acesso { cliente, token } = acesso();
    Ok(preparar(&alvo, cliente, token))
}

/// A nota quando não há alvo.
pub fn nota_sem_alvo() -> Msg {
    msg::report_github_not_validated()
}

/// Consulta `GET /repos/{o}/{r}` (e o plano) e monta o validador. Um 404 só é "não existe" (nota, sem
/// validador) quando há token e `GET /user` mostra que o login dele é o próprio dono: aí o token enxerga
/// todos os repositórios do dono. Nos outros casos (sem token, outro login, dono organização) o 404 pode
/// ser um repositório que o token não enxerga, e vira `not_verified` inteiro.
pub fn preparar(alvo: &Alvo, cliente: Arc<dyn ClienteHttp>, token: Option<Token>) -> Preparado {
    let api = Api::new(cliente.as_ref(), token.as_ref());
    let falhou = |motivo: Msg, como: Msg| Preparado {
        validador: Some(Github {
            cliente: Arc::clone(&cliente),
            token: token.clone(),
            estado: Estado::Falhou(motivo),
            como_resolver: como,
            hoje: crate::scan::hoje_utc(),
        }),
        nota: msg::github_not_validated_failed(alvo),
        visibilidade: None,
    };
    let lido = match api.get(&format!("/repos/{alvo}")) {
        Ok(l) => l,
        Err(f) => {
            let (motivo, como) = motivo_da_falha(&f);
            return falhou(motivo, como);
        }
    };
    if lido.status == 404 {
        if token_e_do_dono(&api, alvo) {
            return Preparado {
                validador: None,
                nota: msg::github_not_validated_missing(),
                visibilidade: None,
            };
        }
        let (motivo, como) = if api.tem_token() {
            (msg::github_not_found_or_hidden(), msg::github_fix_target())
        } else {
            (
                msg::github_not_found_without_token(),
                msg::github_fix_token(),
            )
        };
        let mut p = falhou(motivo, como);
        p.nota = msg::github_not_validated_missing_or_hidden();
        return p;
    }
    if !lido.sucesso() {
        let (motivo, como) = motivo_da_recusa(&lido, METADATA, api.tem_token());
        return falhou(motivo, como);
    }
    let Some(mut repo) = Repositorio::de_json(alvo, &lido.json) else {
        return falhou(msg::github_invalid_response(), msg::github_fix_retry());
    };
    repo.plano = ler_plano(&api, &repo);
    let visibilidade = Some(if repo.publico() {
        Visibilidade::Publica
    } else {
        Visibilidade::Privada
    });
    let nota = msg::github_validated(
        &repo.branch_padrao,
        repo.plano.clone().unwrap_or_else(|| "?".to_string()),
        alvo,
        &repo.visibilidade,
    );
    Preparado {
        validador: Some(Github {
            cliente,
            token,
            estado: Estado::Pronto(Box::new(repo)),
            como_resolver: msg::github_fix_retry(),
            hoje: crate::scan::hoje_utc(),
        }),
        nota,
        visibilidade,
    }
}

/// Há token, o login dele (`GET /user`) é o dono do alvo e o `X-OAuth-Scopes` traz `repo` (token
/// clássico que enxerga todos os privados do dono). Só então um 404 prova que o repositório não existe:
/// um fine-grained (sem o cabeçalho) pode estar restrito a outros repositórios, e `public_repo` não
/// enxerga privados.
fn token_e_do_dono(api: &Api, alvo: &Alvo) -> bool {
    api.tem_token()
        && api.get("/user").ok().is_some_and(|l| {
            l.sucesso()
                && l.json["type"].as_str() != Some("Organization")
                && l.json["login"]
                    .as_str()
                    .is_some_and(|login| login.eq_ignore_ascii_case(alvo.dono()))
                && l.escopos
                    .as_deref()
                    .is_some_and(|e| e.split(',').any(|x| x.trim() == "repo"))
        })
}

/// `plan.name` da conta dona: de `/orgs/{o}` (organização) ou de `/user` quando quem autentica é o dono.
/// Só informa e reforça a leitura do plano gratuito; falha vira `None`.
fn ler_plano(api: &Api, repo: &Repositorio) -> Option<String> {
    if !api.tem_token() {
        return None;
    }
    let dono = repo.alvo.dono();
    if repo.tipo_dono == "Organization" {
        let l = api.get(&format!("/orgs/{dono}")).ok()?;
        return texto(&l.json["plan"]["name"]);
    }
    let l = api.get("/user").ok()?;
    let login = l.json["login"].as_str()?;
    login
        .eq_ignore_ascii_case(dono)
        .then(|| texto(&l.json["plan"]["name"]))
        .flatten()
}

enum Estado {
    Pronto(Box<Repositorio>),
    Falhou(Msg),
}

/// O validador `github`, já com o alvo lido e o cliente HTTP.
pub struct Github {
    cliente: Arc<dyn ClienteHttp>,
    token: Option<Token>,
    estado: Estado,
    como_resolver: Msg,
    /// A data contra a qual se mede a idade do que foi lido.
    hoje: NaiveDate,
}

impl Github {
    /// A mesma data do relatório; sem isto vale o dia de hoje em UTC.
    pub fn na_data(mut self, hoje: NaiveDate) -> Github {
        self.hoje = hoje;
        self
    }

    /// Como resolver o `not_verified` inteiro (quando a consulta inicial falhou).
    pub fn como_resolver(&self) -> &Msg {
        &self.como_resolver
    }

    /// A consulta inicial falhou: `executar` devolve o `not_verified` inteiro, e quem monta o relatório
    /// troca o "como resolver" genérico por [`Github::como_resolver`].
    pub fn falhou(&self) -> bool {
        matches!(self.estado, Estado::Falhou(_))
    }

    /// O cliente e o token desta execução, para quem também lê o repositório (os Releases do
    /// `android-artifact`).
    pub fn acesso(&self) -> (Arc<dyn ClienteHttp>, Option<Token>) {
        (Arc::clone(&self.cliente), self.token.clone())
    }
}

impl Validador for Github {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        match &self.estado {
            Estado::Falhou(m) => Err(m.clone()),
            Estado::Pronto(repo) => {
                let api = Api::new(self.cliente.as_ref(), self.token.as_ref());
                Ok(verificar(
                    &api,
                    repo,
                    ctx.visibilidade == Visibilidade::Publica,
                    self.hoje,
                ))
            }
        }
    }
}

impl Github {
    /// O repositório lido na consulta inicial, ou o motivo de ela ter falhado.
    pub fn repositorio(&self) -> Result<&Repositorio, &Msg> {
        match &self.estado {
            Estado::Pronto(r) => Ok(r),
            Estado::Falhou(m) => Err(m),
        }
    }
}

/// O "como resolver" da consulta inicial que falhou (token, nome novo, …) no lugar do genérico que o
/// executor põe no `not_verified` inteiro. `como` vem de [`Github::como_resolver`] quando
/// [`Github::falhou`].
pub fn ajustar_como_resolver(
    resultados: &mut [crate::validador::ResultadoValidador],
    como: Option<Msg>,
) {
    ajustar_como_resolver_de(ID, resultados, como);
}

/// Como [`ajustar_como_resolver`], para o validador `id` que depende da mesma consulta inicial.
pub(crate) fn ajustar_como_resolver_de(
    id: &str,
    resultados: &mut [crate::validador::ResultadoValidador],
    como: Option<Msg>,
) {
    let Some(como) = como else { return };
    for r in resultados.iter_mut().filter(|r| r.id == id) {
        if let crate::validador::EstadoValidador::NaoVerificado(n) = &mut r.estado {
            n.como_resolver = como.clone();
        }
    }
}

// ---- Motivos de não verificado ----

pub(crate) fn motivo_da_falha(f: &Falha) -> (Msg, Msg) {
    match f {
        Falha::Rede(ErroHttp::TempoEsgotado) => (msg::github_timeout(), msg::github_fix_retry()),
        Falha::Rede(ErroHttp::Conexao) => (msg::github_network_failed(), msg::github_fix_retry()),
        Falha::TokenRecusado => (msg::github_token_rejected(), msg::github_fix_token()),
        Falha::Limite => (msg::github_rate_limited(), msg::github_fix_retry()),
        Falha::Movido(s) => (msg::github_moved(s), msg::github_fix_moved()),
        Falha::VersaoRecusada => (
            msg::github_api_version_rejected(VERSAO_API),
            msg::github_fix_retry(),
        ),
        Falha::Status(s) => (msg::github_unexpected_status(s), msg::github_fix_retry()),
        Falha::JsonInvalido => (msg::github_invalid_response(), msg::github_fix_retry()),
    }
}

/// O texto do GitHub para o motivo: o `detalhe` saneado, ou o nome do status quando o corpo não disse nada.
fn detalhe(l: &Lido) -> String {
    if !l.detalhe.is_empty() {
        return l.detalhe.clone();
    }
    match l.status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        422 => "Unprocessable Entity",
        _ => "-",
    }
    .to_string()
}

/// Uma resposta 4xx sem significado próprio: falta token, falta permissão (403/404) ou outra recusa, que
/// guarda o texto do GitHub e o endpoint. Nenhuma delas manda "tentar mais tarde".
pub(crate) fn motivo_da_recusa(l: &Lido, permissao: &str, tem_token: bool) -> (Msg, Msg) {
    if !tem_token {
        (msg::github_needs_token(permissao), msg::github_fix_token())
    } else if pede_sso(l) {
        (
            msg::github_sso_required(&l.caminho, l.status),
            msg::github_fix_sso(),
        )
    } else if matches!(l.status, 403 | 404) {
        (
            msg::github_no_permission(detalhe(l), &l.caminho, permissao, l.status),
            msg::github_fix_permission(permissao),
        )
    } else {
        (
            msg::github_rejected(detalhe(l), &l.caminho, l.status),
            msg::github_fix_review(),
        )
    }
}

/// A organização exige que o token seja autorizado no SSO dela.
fn pede_sso(l: &Lido) -> bool {
    l.detalhe
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|p| p.eq_ignore_ascii_case("saml") || p.eq_ignore_ascii_case("sso"))
}

/// Uma recusa que é limite do plano ou da visibilidade, não permissão: o texto do GitHub diz isso.
fn limite_no_texto(l: &Lido) -> Option<Msg> {
    let t = l.detalhe.to_lowercase();
    if t.contains("upgrade to github") || t.contains("make this repository public") {
        Some(msg::github_limit_plan(detalhe(l)))
    } else if t.contains("not allowed for private repositories") {
        Some(msg::github_limit_public_only(detalhe(l)))
    } else {
        None
    }
}

fn nv(o_que: Msg, (motivo, como_resolver): (Msg, Msg)) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::Msg(o_que),
        motivo,
        como_resolver,
    }
}

/// Um nome de branch dentro de um caminho da API: tudo que não é `[A-Za-z0-9._-]` vai em `%XX`.
fn codificar(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

// ---- As verificações ----

struct Verificacao<'a> {
    api: &'a Api<'a>,
    repo: &'a Repositorio,
    /// Relatório público: um limite que impede um critério público é `not_verified`.
    publico: bool,
    saida: SaidaValidador,
}

/// Lê tudo o que §4.5 pede. `publico` liga as leituras das regras `pub`, do inventário e da armadilha.
pub fn verificar(api: &Api, repo: &Repositorio, publico: bool, hoje: NaiveDate) -> SaidaValidador {
    let mut v = Verificacao {
        api,
        repo,
        publico,
        saida: SaidaValidador::default(),
    };
    // A consulta inicial do repositório conta como item lido.
    v.saida.cobertura.itens_varridos = 1;
    v.branch_padrao(publico);
    v.security_and_analysis(publico);
    v.dependabot();
    v.token_das_actions();
    if publico {
        v.pvr();
        v.aprovacao_de_fork();
        v.runners();
        v.tags_de_release();
        v.releases_imutaveis();
        v.inventario_e_armadilha(publico);
    }
    verificar_protecoes(&mut v, hoje);
    v.saida
}

/// Leitura de um endpoint, ou o `not_verified` já montado.
enum Leitura {
    Lido(Lido),
    Nv(NaoVerificado),
}

impl Verificacao<'_> {
    fn caminho(&self, resto: &str) -> String {
        format!("/repos/{}{resto}", self.repo.alvo)
    }

    fn area(&self, resto: &str) -> String {
        format!("{}/{resto}", self.repo.alvo)
    }

    fn critica(&mut self, regra: &str, area: &str, evidencia: Evidencia) {
        let arquivo = self.area(area);
        self.saida.criticas.push(Critica {
            regra: regra.to_string(),
            nivel_origem: None,
            local: Local {
                grupo: Grupo::Github,
                arquivo: Some(arquivo),
                linha: None,
                commit: None,
            },
            evidencia,
            ferramenta: "repo-guard".to_string(),
            ajuste: Default::default(),
        });
    }

    fn nao_verificado(&mut self, n: NaoVerificado) {
        if !self.saida.nao_verificados.contains(&n) {
            self.saida.nao_verificados.push(n);
        }
    }

    /// GET com o tratamento comum: sem token e `precisa_token`, nem chama; falha de transporte vira
    /// `not_verified`. Respostas 403/404 voltam para quem chama decidir.
    fn ler(&mut self, resto: &str, o_que: &Msg, permissao: &str, precisa_token: bool) -> Leitura {
        if precisa_token && !self.api.tem_token() {
            return Leitura::Nv(nv(
                o_que.clone(),
                (msg::github_needs_token(permissao), msg::github_fix_token()),
            ));
        }
        match self.api.get(&self.caminho(resto)) {
            Ok(l) => {
                if l.sucesso() {
                    self.saida.cobertura.itens_varridos += 1;
                }
                Leitura::Lido(l)
            }
            Err(f) => Leitura::Nv(nv(o_que.clone(), motivo_da_falha(&f))),
        }
    }

    /// Um recurso que o plano ou a visibilidade não oferecem, com o recurso e o limite, nunca "falta
    /// permissão". Em público é `not_verified` parcial (o critério público não foi conferido, e
    /// `pode_publicar` nunca sai `yes` sem ele); em privado, item de `conferir_a_mao`.
    fn limite(&mut self, o_que: &Msg, motivo: Msg) {
        if self.publico {
            self.nao_verificado(nv(o_que.clone(), (motivo, msg::github_fix_after_publish())));
            return;
        }
        self.saida.conferir_a_mao.push(ConferirAMao {
            validador: ID.to_string(),
            o_que: Texto::Msg(o_que.clone()),
            motivo,
            arquivo: None,
            linha: None,
        });
    }

    /// Uma recusa: limite de plano ou de visibilidade (pelo texto do GitHub) vai para `conferir_a_mao`; o
    /// resto é `not_verified` com a permissão ou com o texto do GitHub.
    fn recusar(&mut self, o_que: &Msg, l: &Lido, permissao: &str) {
        if let Some(m) = limite_no_texto(l) {
            self.limite(o_que, m);
        } else {
            let n = self.recusa(o_que, l, permissao);
            self.nao_verificado(n);
        }
    }

    /// Privado e o token é admin: o que a API esconde aqui não é permissão, é o plano ou a visibilidade.
    fn admin_de_privado(&self) -> bool {
        self.repo.admin && !self.repo.publico()
    }

    fn recusa(&self, o_que: &Msg, l: &Lido, permissao: &str) -> NaoVerificado {
        nv(
            o_que.clone(),
            motivo_da_recusa(l, permissao, self.api.tem_token()),
        )
    }

    // -- Branch padrão: proteção clássica + rulesets, e o plano --

    fn branch_padrao(&mut self, publico: bool) {
        let b = self.repo.branch_padrao.clone();
        let area = format!("branches/{b}");
        let o_classica = msg::github_area_branch_protection(&b);
        let o_rules = msg::github_area_branch_rules(&b);

        let mut ilegiveis: Vec<NaoVerificado> = Vec::new();
        let mut plano_bloqueia = false;
        let mut classica: Option<Value> = None;
        match self.ler(
            &format!("/branches/{}/protection", codificar(&b)),
            &o_classica,
            ADMIN,
            true,
        ) {
            Leitura::Lido(l) if l.sucesso() => classica = Some(l.json),
            Leitura::Lido(l) if l.status == 404 && l.mensagem.contains("not protected") => {}
            Leitura::Lido(l) if l.status == 403 && l.mensagem.contains("Upgrade to GitHub") => {
                plano_bloqueia = true;
            }
            Leitura::Lido(l) => ilegiveis.push(self.recusa(&o_classica, &l, ADMIN)),
            Leitura::Nv(n) => ilegiveis.push(n),
        }
        let mut regras: Vec<Value> = Vec::new();
        match self.api.paginar(
            &self.caminho(&format!("/rules/branches/{}?per_page=100", codificar(&b))),
            None,
        ) {
            Ok(Lista::Itens { itens, truncada }) => {
                self.saida.cobertura.itens_varridos += 1;
                if truncada {
                    self.saida.cobertura.fora.push(ItemFora {
                        o_que: Texto::Msg(o_rules.clone()),
                        motivo: msg::github_list_truncated(api::MAX_PAGINAS),
                    });
                }
                regras = itens;
            }
            Ok(Lista::Recusada(l))
                if l.status == 403 && l.mensagem.contains("Upgrade to GitHub") =>
            {
                plano_bloqueia = true;
            }
            Ok(Lista::Recusada(l)) => ilegiveis.push(self.recusa(&o_rules, &l, METADATA)),
            Err(f) => ilegiveis.push(nv(o_rules.clone(), motivo_da_falha(&f))),
        }

        let plano_gratuito = self.repo.plano.as_deref() == Some("free");
        if !self.repo.publico() && (plano_bloqueia || plano_gratuito) {
            // O nome do plano só quando a API o mostrou (o token do `gh` não tem o escopo `user`).
            let ev = match self.repo.plano.clone() {
                Some(plano) => msg::github_ev_plan(plano),
                None => msg::github_ev_plan_unknown(),
            };
            self.critica("github.plan-without-protection", &area, Evidencia::msg(ev));
            if publico {
                // Vai ser publicado: a proteção passa a valer, mas só se for criada depois.
                self.limite(&o_classica, msg::github_protection_after_publish(&b));
            }
            return;
        }

        let tem = |tipo: &str| regras.iter().any(|r| r["type"] == tipo);
        let c = classica.as_ref();
        let alguma = c.is_some() || !regras.is_empty();
        if !alguma {
            if ilegiveis.is_empty() {
                self.critica(
                    "github.unprotected-branch",
                    &area,
                    Evidencia::msg(msg::github_ev_no_protection(&b)),
                );
            } else {
                ilegiveis.into_iter().for_each(|n| self.nao_verificado(n));
            }
            return;
        }
        let pr = c.is_some_and(|c| c["required_pull_request_reviews"].is_object())
            || tem("pull_request");
        let aprovacoes = c
            .and_then(|c| {
                c["required_pull_request_reviews"]["required_approving_review_count"].as_u64()
            })
            .unwrap_or(0)
            .max(
                regras
                    .iter()
                    .filter(|r| r["type"] == "pull_request")
                    .filter_map(|r| r["parameters"]["required_approving_review_count"].as_u64())
                    .max()
                    .unwrap_or(0),
            );
        let force = c.is_some_and(|c| c["allow_force_pushes"]["enabled"] == false)
            || tem("non_fast_forward");
        let exclusao =
            c.is_some_and(|c| c["allow_deletions"]["enabled"] == false) || tem("deletion");
        let nao_vazio = |v: &Value| v.as_array().is_some_and(|a| !a.is_empty());
        let checks = c.is_some_and(|c| {
            nao_vazio(&c["required_status_checks"]["contexts"])
                || nao_vazio(&c["required_status_checks"]["checks"])
        }) || regras.iter().any(|r| {
            r["type"] == "required_status_checks"
                && nao_vazio(&r["parameters"]["required_status_checks"])
        });

        let faltas: Vec<(bool, &str, Msg)> = vec![
            (
                pr,
                "github.unprotected-branch",
                msg::github_ev_pr_not_required(&b),
            ),
            (
                force,
                "github.force-push-allowed",
                msg::github_ev_force_push(&b),
            ),
            (
                exclusao,
                "github.branch-deletion-allowed",
                msg::github_ev_deletion(&b),
            ),
            (
                checks,
                "github.missing-status-checks",
                msg::github_ev_no_status_checks(&b),
            ),
            (
                aprovacoes > 0,
                "github.human-review",
                msg::github_ev_no_approvals(&b),
            ),
        ];
        let mut incerto = false;
        for (cumpre, regra, ev) in faltas {
            if cumpre {
                continue;
            }
            // A parte ilegível poderia cumprir o critério: sem prova, não é crítica.
            if ilegiveis.is_empty() {
                self.critica(regra, &area, Evidencia::msg(ev));
            } else {
                incerto = true;
            }
        }
        if incerto {
            ilegiveis.into_iter().for_each(|n| self.nao_verificado(n));
        }
    }

    // -- security_and_analysis --

    fn security_and_analysis(&mut self, publico: bool) {
        let o_que = msg::github_area_security_analysis();
        let Some(sa) = self.repo.security_and_analysis.clone() else {
            if self.admin_de_privado() {
                // Admin e sem o campo: o plano não oferece secret scanning neste repositório privado.
                self.limite(
                    &o_que,
                    msg::github_limit_plan_field("security_and_analysis"),
                );
                return;
            }
            let motivo = if self.api.tem_token() {
                (
                    msg::github_field_missing("security_and_analysis"),
                    msg::github_fix_permission(ADMIN),
                )
            } else {
                (msg::github_needs_token(ADMIN), msg::github_fix_token())
            };
            self.nao_verificado(nv(o_que, motivo));
            return;
        };
        let area = "settings/security_and_analysis";
        let status = |campo: &str| texto(&sa[campo]["status"]);
        for (campo, regra) in [
            ("secret_scanning", "github.secret-scanning-disabled"),
            (
                "secret_scanning_push_protection",
                "github.push-protection-disabled",
            ),
        ] {
            match status(campo) {
                Some(s) if s == "enabled" => {}
                Some(s) => self.critica(
                    regra,
                    area,
                    Evidencia::msg(msg::github_ev_setting(campo, s)),
                ),
                None => self.nao_verificado(nv(
                    o_que.clone(),
                    (
                        msg::github_field_missing(campo),
                        msg::github_fix_permission(ADMIN),
                    ),
                )),
            }
        }
        if publico {
            let mut faltam = Vec::new();
            for campo in [
                "secret_scanning_non_provider_patterns",
                "secret_scanning_validity_checks",
            ] {
                match status(campo) {
                    Some(s) if s == "enabled" => {}
                    Some(s) => faltam.push(format!("{campo}: {s}")),
                    None => self.nao_verificado(nv(
                        msg::github_area_secret_scanning_extras(campo),
                        (
                            msg::github_field_missing(campo),
                            msg::github_fix_permission(ADMIN),
                        ),
                    )),
                }
            }
            if !faltam.is_empty() {
                self.critica(
                    "github.secret-scanning-without-extras",
                    area,
                    Evidencia::texto(faltam.join("; ")),
                );
            }
        }
    }

    // -- Dependabot --

    fn dependabot(&mut self) {
        let o_que = msg::github_area_vulnerability_alerts();
        let alertas = match self.ler("/vulnerability-alerts", &o_que, ADMIN, true) {
            Leitura::Lido(l) if l.sucesso() => Some(true),
            Leitura::Lido(l) if l.status == 404 && self.repo.admin => {
                // Admin enxerga o ajuste: 404 aqui é "desligado" (documentação da API).
                self.saida.cobertura.itens_varridos += 1;
                Some(false)
            }
            Leitura::Lido(l) => {
                self.recusar(&o_que, &l, ADMIN);
                None
            }
            Leitura::Nv(n) => {
                self.nao_verificado(n);
                None
            }
        };
        let atualizacoes = self
            .repo
            .security_and_analysis
            .as_ref()
            .and_then(|sa| texto(&sa["dependabot_security_updates"]["status"]));
        let area = "settings/dependabot";
        if alertas == Some(false) {
            self.critica(
                "github.dependabot-disabled",
                area,
                Evidencia::msg(msg::github_ev_alerts_off()),
            );
        } else if atualizacoes.as_deref() == Some("disabled") {
            self.critica(
                "github.dependabot-disabled",
                area,
                Evidencia::msg(msg::github_ev_updates_off()),
            );
        }
    }

    // -- Actions --

    fn token_das_actions(&mut self) {
        let o_que = msg::github_area_actions_token();
        match self.ler("/actions/permissions/workflow", &o_que, ADMIN, true) {
            Leitura::Lido(l) if l.sucesso() => {
                match l.json["default_workflow_permissions"].as_str() {
                    Some("write") => self.critica(
                        "github.actions-token-write",
                        "settings/actions",
                        Evidencia::msg(msg::github_ev_token_write()),
                    ),
                    Some(_) => {}
                    None => self.nao_verificado(nv(
                        o_que,
                        (
                            msg::github_field_missing("default_workflow_permissions"),
                            msg::github_fix_retry(),
                        ),
                    )),
                }
            }
            Leitura::Lido(l) => self.recusar(&o_que, &l, ADMIN),
            Leitura::Nv(n) => self.nao_verificado(n),
        }
    }

    fn aprovacao_de_fork(&mut self) {
        let o_que = msg::github_area_fork_pr_approval();
        match self.ler(
            "/actions/permissions/fork-pr-contributor-approval",
            &o_que,
            ADMIN,
            true,
        ) {
            Leitura::Lido(l) if l.sucesso() => match l.json["approval_policy"].as_str() {
                Some("all_external_contributors") => {}
                Some(p) => {
                    let p = p.to_string();
                    self.critica(
                        "github.fork-pr-without-approval",
                        "settings/actions",
                        Evidencia::msg(msg::github_ev_fork_policy(p)),
                    );
                }
                None => self.nao_verificado(nv(
                    o_que,
                    (
                        msg::github_field_missing("approval_policy"),
                        msg::github_fix_retry(),
                    ),
                )),
            },
            Leitura::Lido(l) => self.recusar(&o_que, &l, ADMIN),
            Leitura::Nv(n) => self.nao_verificado(n),
        }
    }

    fn runners(&mut self) {
        let o_que = msg::github_area_runners();
        if !self.api.tem_token() {
            self.nao_verificado(nv(
                o_que,
                (msg::github_needs_token(ADMIN), msg::github_fix_token()),
            ));
        } else {
            match self.api.paginar(
                &self.caminho("/actions/runners?per_page=100"),
                Some("runners"),
            ) {
                Ok(Lista::Itens { itens, .. }) => {
                    self.saida.cobertura.itens_varridos += 1;
                    if !itens.is_empty() {
                        self.critica(
                            "github.self-hosted-runner",
                            "settings/actions/runners",
                            Evidencia::msg(msg::github_ev_runners(itens.len() as u64)),
                        );
                    }
                }
                Ok(Lista::Recusada(l)) => self.recusar(&o_que, &l, ADMIN),
                Err(f) => self.nao_verificado(nv(o_que, motivo_da_falha(&f))),
            }
        }
        if self.repo.tipo_dono == "Organization" {
            self.saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::Msg(msg::github_area_org_runners(self.repo.alvo.dono())),
                motivo: msg::github_org_runners_unlisted(),
                arquivo: None,
                linha: None,
            });
        }
    }

    // -- PVR --

    fn pvr(&mut self) {
        let o_que = msg::github_area_pvr();
        match self.ler("/private-vulnerability-reporting", &o_que, ADMIN, false) {
            // O PVR só existe em repositório público: com admin, o 404 do privado é a visibilidade.
            Leitura::Lido(l) if l.status == 404 && self.admin_de_privado() => {
                self.limite(&o_que, msg::github_limit_public_only(detalhe(&l)));
            }
            Leitura::Lido(l) if l.sucesso() => match l.json["enabled"].as_bool() {
                Some(true) => {}
                Some(false) => self.critica(
                    "github.pvr-disabled",
                    "settings/security",
                    Evidencia::msg(msg::github_ev_pvr_off()),
                ),
                None => self.nao_verificado(nv(
                    o_que,
                    (
                        msg::github_field_missing("enabled"),
                        msg::github_fix_retry(),
                    ),
                )),
            },
            Leitura::Lido(l) => self.recusar(&o_que, &l, ADMIN),
            Leitura::Nv(n) => self.nao_verificado(n),
        }
    }

    // -- Tags `v*` --

    fn tags_de_release(&mut self) {
        let o_que = msg::github_area_tag_rulesets();
        let lista = match self.api.paginar(
            &self.caminho("/rulesets?targets=tag&includes_parents=true&per_page=100"),
            None,
        ) {
            Ok(Lista::Itens { itens, truncada }) => {
                self.saida.cobertura.itens_varridos += 1;
                (itens, truncada)
            }
            Ok(Lista::Recusada(l)) => {
                self.recusar(&o_que, &l, METADATA);
                return;
            }
            Err(f) => {
                self.nao_verificado(nv(o_que, motivo_da_falha(&f)));
                return;
            }
        };
        let (itens, mut incompleta) = lista;
        let ativos: Vec<u64> = itens
            .iter()
            .filter(|r| r["enforcement"] == "active" && r["target"] != "branch")
            .filter_map(|r| r["id"].as_u64())
            .collect();
        if ativos.len() > MAX_RULESETS {
            incompleta = true;
        }
        let mut falha: Option<NaoVerificado> = None;
        for id in ativos.into_iter().take(MAX_RULESETS) {
            match self.api.get(&self.caminho(&format!("/rulesets/{id}"))) {
                Ok(l) if l.sucesso() => {
                    if ruleset_protege_v(&l.json) {
                        return;
                    }
                }
                Ok(l) => falha = Some(self.recusa(&o_que, &l, METADATA)),
                Err(f) => falha = Some(nv(o_que.clone(), motivo_da_falha(&f))),
            }
        }
        if let Some(n) = falha {
            self.nao_verificado(n);
        } else if incompleta {
            self.nao_verificado(nv(
                o_que,
                (
                    msg::github_list_truncated(api::MAX_PAGINAS),
                    msg::github_fix_retry(),
                ),
            ));
        } else {
            self.critica(
                "github.unprotected-release-tags",
                "settings/rules/tags",
                Evidencia::msg(msg::github_ev_tags_unprotected()),
            );
        }
    }

    // -- Immutable Releases --

    fn releases_imutaveis(&mut self) {
        let o_que = msg::github_area_immutable_releases(&self.repo.alvo);
        let conferir = |v: &mut Self| {
            v.saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::Msg(o_que.clone()),
                motivo: msg::github_immutable_unknown(),
                arquivo: None,
                linha: None,
            });
        };
        let desligado = match self.ler("/immutable-releases", &o_que, ADMIN, true) {
            Leitura::Lido(l) if l.sucesso() => match l.json["enabled"].as_bool() {
                Some(e) => !e,
                None => return conferir(self),
            },
            Leitura::Lido(l) if l.status == 404 && self.repo.admin => {
                self.saida.cobertura.itens_varridos += 1;
                true
            }
            Leitura::Lido(_) => return conferir(self),
            Leitura::Nv(n) => {
                if self.api.tem_token() {
                    return conferir(self);
                }
                self.nao_verificado(n);
                return;
            }
        };
        if desligado {
            self.critica(
                "github.mutable-releases",
                "settings/releases",
                Evidencia::msg(msg::github_ev_releases_mutable()),
            );
        }
    }

    // -- Inventário e armadilha privado → público --

    fn contagem(
        &mut self,
        resto: &str,
        o_que: &Msg,
        permissao: &str,
    ) -> Result<Quantia, Box<NaoVerificado>> {
        match self.api.contar(&self.caminho(resto)) {
            Ok(Contagem::Total(n)) => {
                self.saida.cobertura.itens_varridos += 1;
                Ok(Quantia::exata(n))
            }
            Ok(Contagem::PeloMenos(n)) => {
                self.saida.cobertura.itens_varridos += 1;
                Ok(Quantia {
                    n,
                    pelo_menos: true,
                })
            }
            Ok(Contagem::Recusada(l)) => Err(Box::new(self.recusa(o_que, &l, permissao))),
            Err(f) => Err(Box::new(nv(o_que.clone(), motivo_da_falha(&f)))),
        }
    }

    fn inventario_e_armadilha(&mut self, publico: bool) {
        let o = |resto: &str| msg::github_area_count(format!("/repos/{}{resto}", self.repo.alvo));
        let mut falhas: Vec<NaoVerificado> = Vec::new();
        let mut anota = |r: Result<Quantia, Box<NaoVerificado>>| match r {
            Ok(n) => Some(n),
            Err(n) => {
                falhas.push(*n);
                None
            }
        };
        let execucoes = match self.api.get(&self.caminho("/actions/runs?per_page=1")) {
            Ok(l) if l.sucesso() => {
                self.saida.cobertura.itens_varridos += 1;
                l.json["total_count"].as_u64().map(Quantia::exata)
            }
            Ok(l) => anota(Err(Box::new(self.recusa(&o("/actions/runs"), &l, ACTIONS)))),
            Err(f) => anota(Err(Box::new(nv(o("/actions/runs"), motivo_da_falha(&f))))),
        };
        let issues = anota(self.contagem("/issues?state=all&per_page=1", &o("/issues"), ISSUES));
        let prs = anota(self.contagem("/pulls?state=all&per_page=1", &o("/pulls"), PULLS));
        let fechados = anota(self.contagem(
            "/pulls?state=closed&per_page=1",
            &o("/pulls?state=closed"),
            PULLS,
        ));
        // Comentários de issue e de PR, de revisão de PR e de commit: todos ficam públicos juntos.
        let c_issues = anota(self.contagem(
            "/issues/comments?per_page=1",
            &o("/issues/comments"),
            ISSUES,
        ));
        let c_revisoes =
            anota(self.contagem("/pulls/comments?per_page=1", &o("/pulls/comments"), PULLS));
        let c_commits = anota(self.contagem("/comments?per_page=1", &o("/comments"), METADATA));
        let comentarios = match (c_issues, c_revisoes, c_commits) {
            (Some(a), Some(b), Some(c)) => Some(a.somar(b).somar(c)),
            // Uma parte ilegível: o que se leu é um mínimo.
            (a, b, c) => [a, b, c]
                .into_iter()
                .flatten()
                .reduce(Quantia::somar)
                .filter(|q| q.n > 0)
                .map(|q| Quantia {
                    n: q.n,
                    pelo_menos: true,
                }),
        };

        // Inventário (info): só o que existe.
        let inv = |o: &str| format!("github.inventory.{o}");
        if let Some(n) = execucoes.filter(|n| n.n > 0) {
            let dias = if self.api.tem_token() {
                self.api
                    .get(&self.caminho("/actions/permissions/artifact-and-log-retention"))
                    .ok()
                    .filter(Lido::sucesso)
                    .and_then(|l| l.json["days"].as_u64())
                    .map(|d| d.to_string())
            } else {
                None
            };
            let dias = dias.unwrap_or_else(|| "?".to_string());
            self.critica(
                &inv("actions-runs"),
                "actions/runs",
                Evidencia::msg(msg::github_ev_inventory_runs(dias, n)),
            );
        }
        if let Some(n) = issues.filter(|n| n.n > 0) {
            self.critica(
                &inv("issues"),
                "issues",
                Evidencia::msg(msg::github_ev_inventory_issues(self.repo.issues_abertas, n)),
            );
        }
        if let Some(n) = prs.filter(|n| n.n > 0) {
            let fechados = fechados.map_or("?".to_string(), |f| f.to_string());
            self.critica(
                &inv("pull-requests"),
                "pulls",
                Evidencia::msg(msg::github_ev_inventory_pulls(fechados, n)),
            );
        }
        if let Some(n) = comentarios.filter(|n| n.n > 0) {
            self.critica(
                &inv("comments"),
                "issues/comments",
                Evidencia::msg(msg::github_ev_inventory_comments(n)),
            );
        }
        if self.repo.tem_wiki {
            self.critica(
                &inv("wiki"),
                "wiki",
                Evidencia::msg(msg::github_ev_inventory_wiki()),
            );
        }
        if self.repo.tem_pages {
            self.critica(
                &inv("pages"),
                "pages",
                Evidencia::msg(msg::github_ev_inventory_pages()),
            );
        }

        // O que o inventário conta, o `github content` varre.
        let a_varrer = [execucoes, issues, prs, comentarios]
            .iter()
            .any(|n| n.is_some_and(|n| n.n > 0));
        if publico && a_varrer {
            self.saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::Msg(msg::github_area_content()),
                motivo: msg::github_content_command(&self.repo.alvo),
                arquivo: None,
                linha: None,
            });
        }

        // Armadilha: a API ainda diz privado e o relatório é público.
        if self.repo.publico() {
            return;
        }
        let positivo = [issues, fechados, comentarios, execucoes]
            .iter()
            .any(|n| n.is_some_and(|n| n.n > 0));
        let s = |n: Option<Quantia>| n.map_or("?".to_string(), |n| n.to_string());
        if positivo {
            self.critica(
                "github.history-outside-git",
                "visibility",
                Evidencia::msg(msg::github_ev_history(
                    s(fechados),
                    s(comentarios),
                    s(issues),
                    s(execucoes),
                )),
            );
        } else {
            falhas.into_iter().for_each(|n| self.nao_verificado(n));
        }
    }
}

/// Uma contagem, exata ou mínima (a paginação por cursor chegou ao teto, ou uma parte não pôde ser
/// lida). A mínima sai como `≥N`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Quantia {
    n: u64,
    pelo_menos: bool,
}

impl Quantia {
    fn exata(n: u64) -> Quantia {
        Quantia {
            n,
            pelo_menos: false,
        }
    }

    fn somar(self, outra: Quantia) -> Quantia {
        Quantia {
            n: self.n + outra.n,
            pelo_menos: self.pelo_menos || outra.pelo_menos,
        }
    }
}

impl std::fmt::Display for Quantia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.pelo_menos {
            write!(f, "≥{}", self.n)
        } else {
            write!(f, "{}", self.n)
        }
    }
}

/// Um ruleset de tag (detalhe) protege `v*`: ativo, cobre `refs/tags/v1.0.0` sem exclusão que o tire, e
/// tem regra `creation` ou `update`.
pub fn ruleset_protege_v(r: &Value) -> bool {
    const AMOSTRA: &str = "refs/tags/v1.0.0";
    if r["enforcement"] != "active" || r["target"] != "tag" {
        return false;
    }
    let casa = |lista: &Value| {
        lista.as_array().is_some_and(|a| {
            a.iter().filter_map(Value::as_str).any(|p| {
                p == "~ALL" || {
                    let p = if p.starts_with("refs/") {
                        p.to_string()
                    } else {
                        format!("refs/tags/{p}")
                    };
                    glob_de_ref(&p, AMOSTRA)
                }
            })
        })
    };
    let nome = &r["conditions"]["ref_name"];
    let regras = r["rules"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    casa(&nome["include"])
        && !casa(&nome["exclude"])
        && regras
            .iter()
            .any(|x| x["type"] == "creation" || x["type"] == "update")
}

/// `fnmatch` dos rulesets: `*` não passa de `/`, `**` passa.
fn glob_de_ref(padrao: &str, nome: &str) -> bool {
    fn casa(p: &[u8], n: &[u8]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some(b'*') if p.get(1) == Some(&b'*') => (0..=n.len()).any(|i| casa(&p[2..], &n[i..])),
            Some(b'*') => (0..=n.len())
                .take_while(|&i| i == 0 || n[i - 1] != b'/')
                .any(|i| casa(&p[1..], &n[i..])),
            Some(c) => n.first() == Some(c) && casa(&p[1..], &n[1..]),
        }
    }
    casa(padrao.as_bytes(), nome.as_bytes())
}
