//! Conector `actions` (§4.4): GitHub Actions em três camadas.
//!
//! - **Regras próprias** (`workflow`): leem o YAML dos workflows (`.github/workflows/*.yml|yaml`) e das
//!   actions (`action.yml|yaml`) pelo `Escopo`, sem ferramenta. Sempre rodam.
//! - **zizmor** (`zizmor`) e **actionlint** (`actionlint`): rodam sobre a cópia materializada de
//!   `.github/**` e dos `action.yml|yaml` (`materializar_arvore`, sem os arquivos que configuram
//!   ferramentas), com ambiente limpo e pasta pessoal isolada, um depois do outro dentro do orçamento.
//!
//! Sem uma das ferramentas, ou com ela falhando (código inesperado, saída ilegível, tempo esgotado,
//! caminho fora da cópia), a parte dela vira um `not_verified` parcial (`actions.zizmor_missing`,
//! `actions.actionlint_missing` ou o motivo da falha) e os achados das regras próprias continuam saindo.
//! A parte que falhou não contribui com nenhum achado. Se o escopo tem workflows (ou actions) e nenhum
//! chegou à cópia de uma ferramenta, a parte dela também vira `not_verified` parcial
//! (`actions.no_file_reached_tool`), nunca `ok` calado. Um arquivo que não é YAML válido vira
//! `conferir_a_mao` e um `not_verified` parcial daquele arquivo.
//!
//! O mapeamento dos achados das ferramentas para `actions.*` está em `zizmor::mapear` e
//! `actionlint::mapear`. Achados iguais em regra, arquivo e linha viram um só no núcleo.

pub mod actionlint;
pub mod workflow;
pub mod zizmor;

use crate::conectores::declarativo::ORCAMENTO;
use crate::escopo::Escopo;
use crate::ferramentas::checagem::pronta;
use crate::ferramentas::executar::{TIMEOUT_FERRAMENTA, pasta_pessoal_isolada, rodar_em};
use crate::ferramentas::{self, Ferramenta};
use crate::i18n::{Msg, msg};
use crate::materializar::{
    LIMITE_MATERIALIZACAO_BYTES, Materializado, Origem, caminho_da_ferramenta, materializar_arvore,
};
use crate::modelo::{ConferirAMao, Critica, Evidencia, Grupo, ItemFora, NaoVerificado, Texto};
use crate::validador::requisitos_com;
use crate::validador::{Contexto, SaidaValidador, Validador};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, Instant};
use workflow::{Gatilhos, Tipo};

const ID: &str = "actions";
const ZIZMOR: &str = "zizmor";
const ACTIONLINT: &str = "actionlint";
/// Tempo mínimo que precisa sobrar para valer a pena iniciar uma ferramenta.
const MINIMO_FERRAMENTA: Duration = Duration::from_secs(1);

pub struct Actions;

fn zizmor() -> Option<&'static Ferramenta> {
    ferramentas::buscar(ZIZMOR)
}

fn actionlint() -> Option<&'static Ferramenta> {
    ferramentas::buscar(ACTIONLINT)
}

fn versao_de(f: Option<&'static Ferramenta>) -> &'static str {
    f.map_or("", |f| f.versao)
}

/// O que as ferramentas recebem: `.github/**` (workflows e o `dependabot.yml`, que o zizmor também
/// audita) e os `action.yml|yaml` de qualquer pasta.
pub fn entra_na_copia(rel: &str) -> bool {
    rel.starts_with(".github/") || workflow::tipo(rel) == Some(Tipo::Acao)
}

impl Validador for Actions {
    fn id(&self) -> &'static str {
        ID
    }

    /// As regras próprias não têm versão além da do repo-guard; as duas ferramentas, sim.
    fn ferramenta(&self) -> &'static str {
        "zizmor, actionlint"
    }

    fn versao(&self) -> Option<String> {
        Some(format!(
            "{}, {}",
            versao_de(zizmor()),
            versao_de(actionlint())
        ))
    }

    fn motivo_nao_aplica(&self) -> Msg {
        msg::actions_not_applicable()
    }

    fn aplica(&self, ctx: &Contexto) -> bool {
        ctx.escopo
            .rastreados
            .iter()
            .chain(ctx.escopo.nao_rastreados.iter())
            .any(|c| workflow::tipo(c).is_some())
    }

    fn conferir_requisitos(&self, _ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let mut lacunas = Vec::new();
        if let Err(m) = pronta(zizmor(), || {
            msg::actions_zizmor_missing(versao_de(zizmor()))
        }) {
            lacunas.push(parcial(Parte::Zizmor, m));
        }
        if let Err(m) = pronta(actionlint(), || {
            msg::actions_actionlint_missing(versao_de(actionlint()))
        }) {
            lacunas.push(parcial(Parte::Actionlint, m));
        }
        Ok(requisitos_com(lacunas))
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let z = zizmor().and_then(ferramentas::localizar);
        let a = actionlint().and_then(ferramentas::localizar);
        executar_ate(
            &ctx.escopo,
            z.as_deref(),
            a.as_deref(),
            Instant::now() + ORCAMENTO,
        )
    }
}

/// Roda as regras próprias e as ferramentas presentes (`None`: ausente) sobre o escopo, até `prazo`.
pub fn executar_ate(
    escopo: &Escopo,
    zizmor_bin: Option<&Path>,
    actionlint_bin: Option<&Path>,
    prazo: Instant,
) -> Result<SaidaValidador, Msg> {
    let (mut saida, gatilhos) = regras_proprias(escopo);
    if zizmor_bin.is_none() {
        saida.nao_verificados.push(parcial(
            Parte::Zizmor,
            msg::actions_zizmor_missing(versao_de(zizmor())),
        ));
    }
    if actionlint_bin.is_none() {
        saida.nao_verificados.push(parcial(
            Parte::Actionlint,
            msg::actions_actionlint_missing(versao_de(actionlint())),
        ));
    }
    if zizmor_bin.is_none() && actionlint_bin.is_none() {
        return Ok(saida);
    }
    let m = match materializar_arvore(
        escopo,
        &entra_na_copia,
        LIMITE_MATERIALIZACAO_BYTES,
        Some(prazo),
    ) {
        Ok(m) if m.esgotado => Err(msg::scan_materialization_timeout()),
        r => r,
    };
    let mut m = match m {
        Ok(m) => m,
        Err(motivo) => {
            falharam_as_presentes(&mut saida, zizmor_bin, actionlint_bin, motivo);
            return Ok(saida);
        }
    };
    juntar_cobertura(&mut saida, &mut m);
    let aux = match tempfile::Builder::new().prefix(".repoguard-run-").tempdir() {
        Ok(a) => a,
        Err(e) => {
            let motivo = msg::engine_temp_folder_failed(e);
            falharam_as_presentes(&mut saida, zizmor_bin, actionlint_bin, motivo);
            return Ok(saida);
        }
    };
    let copia = m.pasta.path();
    let tabela: HashMap<&str, &Origem> = m
        .origens
        .iter()
        .map(|o| (o.relativo_na_pasta.as_str(), o))
        .collect();

    // O escopo tem workflows ou actions, mas a cópia não tem nenhum (todos ficaram em `cobertura.fora`):
    // a ferramenta não auditou nada, e isso nunca é `ok` calado.
    let no_escopo = |quer: &dyn Fn(Option<Tipo>) -> bool| {
        escopo
            .rastreados
            .iter()
            .chain(escopo.nao_rastreados.iter())
            .any(|c| quer(workflow::tipo(c)))
    };

    // zizmor: workflows e actions da cópia.
    if let Some(bin) = zizmor_bin {
        if m.origens
            .iter()
            .any(|o| workflow::tipo(&o.relativo_na_pasta).is_some())
        {
            let r = tempo_restante(prazo).and_then(|t| {
                let achados = rodar_zizmor(bin, copia, &aux.path().join(ZIZMOR), t)?;
                criticas_do_zizmor(&achados, copia, &tabela, &gatilhos)
            });
            match r {
                Ok(c) => saida.criticas.extend(c),
                Err(motivo) => saida.nao_verificados.push(parcial(Parte::Zizmor, motivo)),
            }
        } else if no_escopo(&|t| t.is_some()) {
            saida
                .nao_verificados
                .push(parcial(Parte::Zizmor, msg::actions_no_file_reached_tool()));
        }
    }

    // actionlint: só os workflows.
    let workflows: Vec<&str> = m
        .origens
        .iter()
        .map(|o| o.relativo_na_pasta.as_str())
        .filter(|r| workflow::tipo(r) == Some(Tipo::Workflow))
        .collect();
    if let Some(bin) = actionlint_bin {
        if !workflows.is_empty() {
            let r = tempo_restante(prazo).and_then(|t| {
                let achados =
                    rodar_actionlint(bin, copia, &workflows, &aux.path().join(ACTIONLINT), t)?;
                resultado_do_actionlint(&achados, copia, &tabela)
            });
            match r {
                Ok((c, conferir)) => {
                    saida.criticas.extend(c);
                    saida.conferir_a_mao.extend(conferir);
                }
                Err(motivo) => saida
                    .nao_verificados
                    .push(parcial(Parte::Actionlint, motivo)),
            }
        } else if no_escopo(&|t| t == Some(Tipo::Workflow)) {
            saida.nao_verificados.push(parcial(
                Parte::Actionlint,
                msg::actions_no_file_reached_tool(),
            ));
        }
    }
    Ok(saida)
}

#[derive(Clone, Copy)]
enum Parte {
    Zizmor,
    Actionlint,
}

/// O `not_verified` parcial de uma das ferramentas.
fn parcial(parte: Parte, motivo: Msg) -> NaoVerificado {
    let o_que = match parte {
        Parte::Zizmor => msg::actions_zizmor_part(),
        Parte::Actionlint => msg::actions_actionlint_part(),
    };
    NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::Msg(o_que),
        motivo,
        como_resolver: msg::validator_fix_cause(),
    }
}

/// Um `not_verified` parcial, com o mesmo motivo, para cada ferramenta presente: a cópia que as duas
/// receberiam não ficou pronta.
fn falharam_as_presentes(
    saida: &mut SaidaValidador,
    zizmor_bin: Option<&Path>,
    actionlint_bin: Option<&Path>,
    motivo: Msg,
) {
    if zizmor_bin.is_some() {
        saida
            .nao_verificados
            .push(parcial(Parte::Zizmor, motivo.clone()));
    }
    if actionlint_bin.is_some() {
        saida
            .nao_verificados
            .push(parcial(Parte::Actionlint, motivo));
    }
}

fn tempo_restante(prazo: Instant) -> Result<Duration, Msg> {
    let resta = prazo.saturating_duration_since(Instant::now());
    if resta < MINIMO_FERRAMENTA {
        return Err(msg::validator_timeout());
    }
    Ok(resta.min(TIMEOUT_FERRAMENTA))
}

/// As regras próprias sobre cada workflow e action do escopo, e os gatilhos de cada workflow.
fn regras_proprias(escopo: &Escopo) -> (SaidaValidador, HashMap<String, Gatilhos>) {
    let mut saida = SaidaValidador::default();
    let mut gatilhos = HashMap::new();
    let candidatos = escopo
        .rastreados
        .iter()
        .map(|c| (Grupo::Rastreado, c))
        .chain(
            escopo
                .nao_rastreados
                .iter()
                .map(|c| (Grupo::NaoRastreado, c)),
        )
        .filter(|(_, c)| workflow::tipo(c).is_some());
    for (grupo, rel) in candidatos {
        let Some(bytes) = escopo.ler(rel) else {
            saida.cobertura.fora.push(ItemFora {
                o_que: Texto::literal(rel),
                motivo: msg::actions_unreadable(),
            });
            continue;
        };
        let texto = String::from_utf8_lossy(&bytes);
        let mut a = workflow::analisar(rel, &texto);
        for c in &mut a.criticas {
            c.local.grupo = grupo;
        }
        saida.criticas.extend(a.criticas);
        saida.conferir_a_mao.extend(a.conferir);
        if a.ilegivel {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::literal(rel),
                motivo: msg::actions_invalid_yaml(),
                como_resolver: msg::actions_invalid_yaml_fix(),
            });
        } else {
            saida.cobertura.itens_varridos += 1;
        }
        gatilhos.insert(rel.clone(), a.gatilhos);
    }
    (saida, gatilhos)
}

/// Leva à saída o que a materialização deixou de fora e os limites dela. Um arquivo que as regras
/// próprias já listaram (ilegível) não aparece duas vezes.
fn juntar_cobertura(saida: &mut SaidaValidador, m: &mut Materializado) {
    let ja: HashSet<String> = saida
        .cobertura
        .fora
        .iter()
        .filter_map(|i| match &i.o_que {
            Texto::Literal(s) => Some(s.clone()),
            Texto::Msg(_) => None,
        })
        .collect();
    for item in std::mem::take(&mut m.cobertura.fora) {
        let repetido = matches!(&item.o_que, Texto::Literal(s) if ja.contains(s));
        if !repetido {
            saida.cobertura.fora.push(item);
        }
    }
    for mut nv in std::mem::take(&mut m.nao_verificados) {
        nv.validador = ID.to_string();
        saida.nao_verificados.push(nv);
    }
}

/// Roda o zizmor `bin` sobre `copia`, com a pasta atual `aux/cwd` (vazia) e a pasta pessoal isolada em
/// `aux/home`.
pub fn rodar_zizmor(
    bin: &Path,
    copia: &Path,
    aux: &Path,
    timeout: Duration,
) -> Result<Vec<zizmor::AchadoZizmor>, Msg> {
    let cwd = aux.join("cwd");
    std::fs::create_dir_all(&cwd).map_err(msg::engine_temp_folder_failed)?;
    let ambiente = pasta_pessoal_isolada(aux).map_err(msg::engine_temp_folder_failed)?;
    let mut args: Vec<OsString> = zizmor::ARGS.iter().map(OsString::from).collect();
    args.push(
        std::path::absolute(copia)
            .map_err(msg::engine_temp_folder_failed)?
            .into_os_string(),
    );
    let s = rodar_em(bin, &args, &cwd, timeout, &ambiente).map_err(msg::engine_run_failed)?;
    zizmor::interpretar(s.codigo, &s.stdout)
}

/// Roda o actionlint `bin` sobre os `workflows` (relativos à `copia`, que é a pasta atual), com o arquivo
/// de configuração `aux/actionlint.yaml` (`{}`) e a pasta pessoal isolada em `aux/home`.
pub fn rodar_actionlint(
    bin: &Path,
    copia: &Path,
    workflows: &[&str],
    aux: &Path,
    timeout: Duration,
) -> Result<Vec<actionlint::AchadoActionlint>, Msg> {
    let ambiente = pasta_pessoal_isolada(aux).map_err(msg::engine_temp_folder_failed)?;
    let config =
        std::path::absolute(aux.join("actionlint.yaml")).map_err(msg::engine_temp_folder_failed)?;
    std::fs::write(&config, actionlint::CONFIG).map_err(msg::engine_temp_folder_failed)?;
    let mut args: Vec<OsString> = vec![actionlint::ARG_CONFIG.into(), config.into_os_string()];
    args.extend(actionlint::ARGS.iter().map(OsString::from));
    args.extend(workflows.iter().map(OsString::from));
    let s = rodar_em(bin, &args, copia, timeout, &ambiente).map_err(msg::engine_run_failed)?;
    actionlint::interpretar(s.codigo, &s.stdout)
}

/// A origem do caminho que a ferramenta imprimiu, ou `None` se ele não volta a um arquivo da cópia.
fn origem<'a>(
    copia: &Path,
    tabela: &HashMap<&str, &'a Origem>,
    informado: &str,
) -> Option<&'a Origem> {
    caminho_da_ferramenta(copia, informado).and_then(|c| tabela.get(c.as_str()).copied())
}

/// As críticas dos achados do zizmor, já mapeados (`zizmor::mapear`). Caminho que não volta a um arquivo
/// da cópia é `Err`: a saída cita arquivos que a ferramenta não recebeu.
pub fn criticas_do_zizmor(
    achados: &[zizmor::AchadoZizmor],
    copia: &Path,
    tabela: &HashMap<&str, &Origem>,
    gatilhos: &HashMap<String, Gatilhos>,
) -> Result<Vec<Critica>, Msg> {
    let vazio = Gatilhos::default();
    let mut sem_origem = 0u64;
    let mut criticas = Vec::new();
    for a in achados {
        let Some(o) = origem(copia, tabela, &a.caminho) else {
            sem_origem += 1;
            continue;
        };
        let g = gatilhos.get(&o.relativo_na_pasta).unwrap_or(&vazio);
        let Some(regra) = zizmor::mapear(a, g) else {
            continue;
        };
        let mut local = o.local.clone();
        local.linha = Some(a.linha);
        let evidencia = if a.descricao.is_empty() {
            a.ident.clone()
        } else {
            a.descricao.clone()
        };
        criticas.push(Critica {
            regra,
            nivel_origem: Some(a.nivel),
            local,
            evidencia: Evidencia::texto(evidencia),
            ferramenta: ZIZMOR.to_string(),
            ajuste: Default::default(),
        });
    }
    if sem_origem > 0 {
        return Err(msg::engine_path_outside_copy(sem_origem));
    }
    Ok(criticas)
}

/// A linha da expressão (`actionlint::linha_da_expressao`) no workflow materializado; sem conseguir ler
/// o arquivo, a linha que o actionlint apontou.
fn na_expressao(copia: &Path, rel: &str, linha: u32, a: &actionlint::AchadoActionlint) -> u32 {
    let caminho = rel.split('/').fold(copia.to_path_buf(), |p, c| p.join(c));
    match std::fs::read(&caminho) {
        Ok(b) => actionlint::linha_da_expressao(&String::from_utf8_lossy(&b), linha, &a.mensagem),
        Err(_) => linha,
    }
}

/// As críticas e os itens de `conferir_a_mao` dos problemas do actionlint (`actionlint::mapear`). A
/// injeção num bloco `run:` vai para a linha da expressão, a mesma que o zizmor aponta. Caminho que não
/// volta a um arquivo da cópia é `Err`.
pub fn resultado_do_actionlint(
    achados: &[actionlint::AchadoActionlint],
    copia: &Path,
    tabela: &HashMap<&str, &Origem>,
) -> Result<(Vec<Critica>, Vec<ConferirAMao>), Msg> {
    let mut sem_origem = 0u64;
    let mut criticas = Vec::new();
    let mut conferir = Vec::new();
    for a in achados {
        let Some(o) = origem(copia, tabela, &a.caminho) else {
            sem_origem += 1;
            continue;
        };
        match actionlint::mapear(a) {
            actionlint::Destino::Regra(regra) => {
                let mut local = o.local.clone();
                local.linha = a
                    .linha
                    .map(|l| na_expressao(copia, &o.relativo_na_pasta, l, a));
                criticas.push(Critica {
                    regra: regra.to_string(),
                    nivel_origem: None,
                    local,
                    evidencia: Evidencia::texto(a.mensagem.clone()),
                    ferramenta: ACTIONLINT.to_string(),
                    ajuste: Default::default(),
                });
            }
            actionlint::Destino::ConferirAMao => conferir.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::literal(o.relativo_na_pasta.clone()),
                motivo: msg::actions_syntax_check(a.mensagem.clone()),
                arquivo: o.local.arquivo.clone(),
                linha: a.linha,
            }),
            actionlint::Destino::Descartado => {}
        }
    }
    if sem_origem > 0 {
        return Err(msg::engine_path_outside_copy(sem_origem));
    }
    Ok((criticas, conferir))
}
