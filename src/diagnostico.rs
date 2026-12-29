//! `doctor --check`: o que um `scan` do mesmo repositório deixaria sem verificar, sem rodar conector
//! nem usar a rede. A aplicabilidade é a do executor e a obrigatoriedade a da política: cada conector
//! passa por `executar_todos`, trocando `executar` por `conferir_requisitos`.

use crate::conectores::{self, dependencies};
use crate::config::{carregar_config, carregar_denylist};
use crate::escopo::{descobrir_raiz, montar_escopo};
use crate::ferramentas::base_osv::{self, ler_registro, pasta_base_osv, zip_disponivel};
use crate::i18n::{Idioma, Msg, msg, t};
use crate::modelo::{Perfil, Visibilidade};
use crate::politica::{avaliar_com_ignorados, lacunas};
use crate::relatorio::{
    bases_que_faltam, json::lacunas_em_json, linha_cobertura, neutralizar_caminhos,
    status_da_cobertura, uma_linha,
};
use crate::scan::{ErroScan, OpcoesScan, nome_perfil, nome_visibilidade, visibilidade_efetiva};
use crate::stack;
use crate::validador::{
    Aplicabilidade, Contexto, EstadoValidador, SaidaValidador, Validador, aplicabilidade, esperado,
    executar_todos,
};
use chrono::NaiveDate;
use serde_json::{Value, json};
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;

/// Como o `scan`: o tempo de cada conector.
const TEMPO_LIMITE: Duration = Duration::from_secs(120);

/// Um conector visto pelo `doctor --check`: o executor o trata como no `scan`, mas em vez de rodar ele
/// só confere os requisitos.
struct Previsto {
    conector: Box<dyn Validador>,
    /// O erro de escrita na pasta temporária, que impede os conectores que usam ferramenta.
    sem_pasta_temporaria: Option<Msg>,
}

impl Validador for Previsto {
    fn id(&self) -> &'static str {
        self.conector.id()
    }
    fn ferramenta(&self) -> &'static str {
        self.conector.ferramenta()
    }
    fn versao(&self) -> Option<String> {
        self.conector.versao()
    }
    fn aplica(&self, ctx: &Contexto) -> bool {
        self.conector.aplica(ctx)
    }
    fn motivo_nao_aplica(&self) -> Msg {
        self.conector.motivo_nao_aplica()
    }
    fn como_resolver_falha(&self, motivo: &Msg) -> Msg {
        self.conector.como_resolver_falha(motivo)
    }
    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let saida = self.conector.conferir_requisitos(ctx)?;
        let usa_ferramenta = esperado(self.id()).is_some_and(|e| !e.ferramentas.is_empty());
        match &self.sem_pasta_temporaria {
            Some(m) if usa_ferramenta => Err(m.clone()),
            _ => Ok(saida),
        }
    }
}

enum Situacao {
    Roda,
    NaoRoda,
    NaoSeAplica,
}

struct Conector {
    id: String,
    situacao: Situacao,
    /// Por que não roda, não se aplica ou roda com lacuna.
    motivo: Option<Msg>,
    como_resolver: Option<Msg>,
    parcial: bool,
}

/// A base OSV de um ecossistema com lockfile no repositório.
struct Base {
    ecossistema: &'static str,
    /// Data do download e idade em dias; `None` se não foi baixada.
    baixada: Option<(Value, NaiveDate, u64)>,
}

pub struct Diagnostico {
    idioma: Idioma,
    perfil: Perfil,
    visibilidade: Visibilidade,
    visibilidade_informada: bool,
    denylist: bool,
    erro_na_pasta_temporaria: Option<String>,
    conectores: Vec<Conector>,
    bases: Vec<Base>,
    status: &'static str,
    lacunas: Vec<Value>,
    bases_ausentes: Vec<String>,
    linha: Option<String>,
}

/// Monta o diagnóstico do repositório de `o.caminho`, com o mesmo preparo do `scan` sem `--github`.
pub fn diagnosticar(o: &OpcoesScan, hoje: NaiveDate) -> Result<Diagnostico, ErroScan> {
    let raiz = descobrir_raiz(&o.caminho).map_err(ErroScan::Escopo)?;
    let cfg = carregar_config(&raiz)?;
    let denylist = carregar_denylist()?;
    let tem_denylist = denylist.is_some();
    let escopo = montar_escopo(&o.caminho, &cfg.ignorados).map_err(ErroScan::Escopo)?;
    let stacks = stack::detectar(&escopo);
    let (visibilidade, visibilidade_informada, _) =
        visibilidade_efetiva(o.visibilidade, cfg.visibilidade, None);
    let perfil = o.perfil.or(cfg.perfil).unwrap_or(Perfil::Padrao);

    let usa_base = esperado("dependencies").is_some_and(|e| {
        aplicabilidade(e, &stacks, visibilidade, &cfg, true) == Aplicabilidade::Roda
    });
    let (mut bases, mut antes) = (Vec::new(), Vec::new());
    if usa_base {
        antes = dependencies::bases_ausentes(&escopo)
            .iter()
            .map(|e| e.to_string())
            .collect();
        if let Ok(pasta) = pasta_base_osv() {
            let reg = ler_registro(&pasta);
            let agora = base_osv::agora_utc();
            for eco in dependencies::plano_do_escopo(&escopo).ecossistemas {
                let baixada = reg
                    .ecossistemas
                    .get(eco)
                    .filter(|_| zip_disponivel(&pasta, &reg, eco))
                    .map(|e| {
                        let dias = (agora - e.baixado_em).num_days().max(0) as u64;
                        (json!(e.baixado_em), e.baixado_em.date_naive(), dias)
                    });
                bases.push(Base {
                    ecossistema: eco,
                    baixada,
                });
            }
        }
    }

    let sem_pasta_temporaria = tempfile::Builder::new()
        .prefix(".repoguard-run-")
        .tempdir()
        .err()
        .map(|e| e.to_string());
    let validadores = conectores::todos()
        .into_iter()
        .map(|conector| {
            Box::new(Previsto {
                conector,
                sem_pasta_temporaria: sem_pasta_temporaria
                    .as_deref()
                    .map(msg::engine_temp_folder_failed),
            }) as Box<dyn Validador>
        })
        .collect();

    let ignorados = escopo.ignorados.clone();
    let raiz_absoluta = escopo.raiz.clone();
    let ctx = Arc::new(Contexto {
        escopo,
        stacks,
        perfil,
        visibilidade,
        config: cfg.clone(),
        denylist,
    });
    let resultados = executar_todos(validadores, ctx, TEMPO_LIMITE);
    let avaliacao = avaliar_com_ignorados(
        &resultados,
        perfil,
        visibilidade,
        &cfg,
        None,
        hoje,
        &ignorados,
    );
    let abertas = lacunas(&avaliacao, perfil, &resultados);

    // O relatório não leva o caminho local nem caractere de controle vindo do repositório.
    let home = std::env::home_dir();
    let limpar = |s: &str| uma_linha(&neutralizar_caminhos(s, &raiz_absoluta, home.as_deref()));
    let conectores = resultados
        .iter()
        .map(|r| {
            let (situacao, motivo, como_resolver, parcial) = match &r.estado {
                EstadoValidador::Ok | EstadoValidador::ComCriticas => {
                    let primeira = r.nao_verificados.first();
                    (
                        Situacao::Roda,
                        primeira.map(|n| &n.motivo),
                        primeira.map(|n| &n.como_resolver),
                        primeira.is_some(),
                    )
                }
                EstadoValidador::NaoVerificado(n) => (
                    Situacao::NaoRoda,
                    Some(&n.motivo),
                    Some(&n.como_resolver),
                    false,
                ),
                EstadoValidador::Pulado(m) => (Situacao::NaoSeAplica, Some(m), None, false),
            };
            Conector {
                id: r.id.clone(),
                situacao,
                motivo: motivo.map(|m| m.mapear_args(&limpar)),
                como_resolver: como_resolver.map(|m| m.mapear_args(&limpar)),
                parcial,
            }
        })
        .collect();

    Ok(Diagnostico {
        idioma: o.idioma,
        perfil,
        visibilidade,
        visibilidade_informada,
        denylist: tem_denylist,
        erro_na_pasta_temporaria: sem_pasta_temporaria.map(|e| limpar(&e)),
        conectores,
        bases,
        status: status_da_cobertura(&abertas),
        lacunas: lacunas_em_json(&abertas, o.idioma),
        bases_ausentes: bases_que_faltam(&antes, &abertas),
        linha: linha_cobertura(o.idioma, &abertas, &antes),
    })
}

impl Diagnostico {
    /// 0 se a cobertura seria completa, 2 se seria parcial.
    pub fn codigo_saida(&self) -> u8 {
        if self.status == "complete" { 0 } else { 2 }
    }

    pub fn json(&self) -> String {
        let tr = |m: &Msg| t(self.idioma, m);
        let conectores: Vec<Value> = self
            .conectores
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "status": match c.situacao {
                        Situacao::Roda => "runs",
                        Situacao::NaoRoda => "will_not_run",
                        Situacao::NaoSeAplica => "not_applicable",
                    },
                    "partial": c.parcial,
                    "reason": c.motivo.as_ref().map(tr),
                    "reason_code": c.motivo.as_ref().map(Msg::chave),
                    "how_to_resolve": c.como_resolver.as_ref().map(tr),
                })
            })
            .collect();
        let bases: Vec<Value> = self
            .bases
            .iter()
            .map(|b| {
                json!({
                    "ecosystem": b.ecossistema,
                    "downloaded_at": b.baixada.as_ref().map(|x| &x.0),
                    "age_days": b.baixada.as_ref().map(|x| x.2),
                })
            })
            .collect();
        let doc = json!({
            "schema_version": 1,
            "language": self.idioma.codigo(),
            "repoguard_version": env!("CARGO_PKG_VERSION"),
            "profile": nome_perfil(self.perfil),
            "visibility": nome_visibilidade(self.visibilidade),
            "coverage_status": self.status,
            "coverage_gaps": self.lacunas,
            "missing_databases": self.bases_ausentes,
            "connectors": conectores,
            "osv_database": bases,
            "denylist": if self.denylist { "present" } else { "missing" },
            "temp_writable": self.erro_na_pasta_temporaria.is_none(),
        });
        format!("{doc:#}\n")
    }

    pub fn texto(&self) -> String {
        let tr = |m: Msg| t(self.idioma, &m);
        let mut o = String::new();
        let cobertura = self
            .linha
            .clone()
            .unwrap_or_else(|| tr(msg::report_coverage_complete()));
        let _ = writeln!(o, "{} {cobertura}", tr(msg::report_label_coverage()));
        let _ = writeln!(
            o,
            "{}",
            tr(msg::doctor_effective_profile(nome_perfil(self.perfil)))
        );
        let visibilidade = nome_visibilidade(self.visibilidade);
        let _ = writeln!(
            o,
            "{}",
            tr(if self.visibilidade_informada {
                msg::doctor_effective_visibility(visibilidade)
            } else {
                msg::doctor_effective_visibility_assumed(visibilidade)
            })
        );
        let _ = writeln!(o, "{}", tr(msg::doctor_check_connectors()));
        for c in &self.conectores {
            let situacao = match c.situacao {
                Situacao::Roda if c.parcial => msg::doctor_check_runs_partial(),
                Situacao::Roda => msg::doctor_check_runs(),
                Situacao::NaoRoda => msg::doctor_check_will_not_run(),
                Situacao::NaoSeAplica => msg::doctor_check_not_applicable(),
            };
            let _ = write!(o, "  {}: {}", c.id, tr(situacao));
            if let Some(m) = &c.motivo {
                let _ = write!(o, " — {}", t(self.idioma, m));
            }
            if let Some(m) = &c.como_resolver {
                let _ = write!(o, " → {}", t(self.idioma, m));
            }
            o.push('\n');
        }
        if !self.bases.is_empty() {
            let _ = writeln!(o, "{}", tr(msg::doctor_check_databases()));
            for b in &self.bases {
                let linha = match &b.baixada {
                    Some((_, data, dias)) => msg::doctor_osv_db_present(*dias, data, b.ecossistema),
                    None => msg::doctor_osv_db_missing(b.ecossistema),
                };
                let _ = writeln!(o, "{}", tr(linha));
            }
        }
        if !self.denylist {
            let _ = writeln!(
                o,
                "{} {}",
                tr(msg::doctor_denylist("denylist.yml")),
                tr(msg::doctor_denylist_missing()).trim()
            );
        }
        let temporaria = match &self.erro_na_pasta_temporaria {
            Some(e) => msg::doctor_check_temp_not_writable(e),
            None => msg::doctor_check_temp_writable(),
        };
        let _ = writeln!(o, "{}", tr(temporaria));
        o
    }
}
