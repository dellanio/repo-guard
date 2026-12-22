//! O que o repositório publica fora do Git (issues, pull requests, comentários, revisões, Releases e seus
//! arquivos de texto, logs do Actions): a coleta numa pasta temporária, a busca de segredos e de termos
//! privados e os achados, sempre com o link e nunca com o valor.
//!
//! É dono de núcleo (`kind: core`), fora de `todos()`: só o comando `github content` o roda.

pub mod coleta;
mod partes;

use crate::area_temporaria::AreaDeDownload;
use crate::conectores::github::alvo::Alvo;
use crate::conectores::github::api::Api;
use crate::conectores::github::http::{ClienteHttp, Token};
use crate::conectores::segredos;
use crate::denylist::{DenylistCompilada, compilar};
use crate::ferramentas::executar::TIMEOUT_FERRAMENTA;
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, Local, NaoVerificado, Texto, Visibilidade,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use coleta::{Coleta, Compactado, Item, Limites, Nome, coletar};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const ID: &str = "github-content";

/// Maior arquivo (log ou arquivo de Release) baixado.
const POR_ARQUIVO: u64 = 100_000_000;
/// Teto de tudo o que é lido numa execução.
const TOTAL: u64 = 1 << 30;
/// Os downloads param aqui, contado do começo.
const PRAZO_DOWNLOADS: Duration = Duration::from_secs(480);
/// As buscas terminam antes do tempo-limite do validador, para a pasta ser apagada em ordem.
const PRAZO_BUSCAS: Duration = Duration::from_secs(570);
/// Quantos nomes de arquivo a linha de `conferir_a_mao` mostra.
const MAX_NOMES: usize = 20;
/// Maior nome de arquivo mostrado.
const MAX_NOME: usize = 80;
/// A regra de um achado de termo privado na chave de agrupamento (nenhum id do Gitleaks tem espaço).
const TERMO: &str = "private term";
const REGRA_SEGREDO: &str = "github-content.secret";
const REGRA_TERMO: &str = "github-content.private-term";
const ARQUIVO_DENYLIST: &str = "owner-denylist.yml";

/// O validador do comando `github content`.
pub struct Conteudo {
    pub cliente: Arc<dyn ClienteHttp>,
    pub token: Option<Token>,
    /// O alvo, ou o motivo de o repositório não ter sido lido na consulta inicial.
    pub alvo: Result<Alvo, Msg>,
    pub runs: u32,
    /// A pasta dos downloads, do orquestrador (fora da thread do validador).
    pub area: Result<AreaDeDownload, Msg>,
    pub gitleaks: Option<PathBuf>,
}

/// Um achado agrupado: o item e a regra (do Gitleaks, ou [`TERMO`]), com as linhas onde aparece.
type Achados = BTreeMap<(usize, String), BTreeSet<(Option<Nome>, u64)>>;

fn nv(o_que: Texto, motivo: Msg, como_resolver: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que,
        motivo,
        como_resolver,
    }
}

/// O texto de uma parte sem a primeira linha, a neutra.
fn sem_a_neutra(conteudo: &[u8]) -> &[u8] {
    conteudo
        .iter()
        .position(|&b| b == b'\n')
        .map_or(&[], |i| &conteudo[i + 1..])
}

/// Procura os termos privados em cada parte.
fn buscar_termos(c: &Coleta, denylist: &DenylistCompilada, achados: &mut Achados) -> bool {
    let mut leu_tudo = true;
    for (i, item) in c.itens.iter().enumerate() {
        for parte in &item.partes {
            let Ok(conteudo) = std::fs::read(&parte.arquivo) else {
                leu_tudo = false;
                continue;
            };
            let texto = sem_a_neutra(&conteudo);
            // Os intervalos vêm em ordem: as linhas são contadas uma vez só.
            let (mut ate, mut linha) = (0usize, parte.linha_base + 1);
            for r in denylist.termos(texto) {
                linha += texto[ate..r.start].iter().filter(|&&b| b == b'\n').count() as u64;
                ate = r.start;
                achados
                    .entry((i, TERMO.to_string()))
                    .or_default()
                    .insert((parte.nome, linha));
            }
        }
    }
    leu_tudo
}

/// Roda o Gitleaks sobre as partes e leva cada achado ao item. `false`: há achado sem item, e então
/// nenhum nome conta como conferido.
fn buscar_segredos(
    c: &Coleta,
    area: &AreaDeDownload,
    bin: &std::path::Path,
    prazo: Instant,
    achados: &mut Achados,
    nao_verificados: &mut Vec<NaoVerificado>,
) -> Result<bool, Msg> {
    let partes: HashMap<&OsStr, (usize, u64, Option<Nome>)> = c
        .itens
        .iter()
        .enumerate()
        .flat_map(|(i, item)| item.partes.iter().map(move |p| (i, p)))
        .filter_map(|(i, p)| Some((p.arquivo.file_name()?, (i, p.linha_base, p.nome))))
        .collect();
    if partes.is_empty() {
        return Ok(true);
    }
    if prazo.saturating_duration_since(Instant::now()) < Duration::from_secs(5) {
        return Err(msg::github_content_deadline());
    }
    let teto = TIMEOUT_FERRAMENTA.max(prazo.saturating_duration_since(Instant::now()));
    let lidos = segredos::rodar_gitleaks(bin, &area.pasta.join("txt"), prazo, teto)?;
    let mut sem_origem = 0u64;
    let mut regra_sem_origem = String::new();
    for a in &lidos {
        let regra = segredos::regra_segura(&a.rule_id);
        let origem = std::path::Path::new(&a.file)
            .file_name()
            .and_then(|n| partes.get(n));
        let Some(&(i, base, nome)) = origem else {
            sem_origem += 1;
            regra_sem_origem = regra;
            continue;
        };
        // A linha 1 do arquivo é a neutra: a linha do Gitleaks menos um é a do texto.
        let linha = base + u64::from(a.start_line.unwrap_or(2).saturating_sub(1));
        achados.entry((i, regra)).or_default().insert((nome, linha));
    }
    if sem_origem > 0 {
        nao_verificados.push(nv(
            Texto::Msg(msg::secrets_finding_without_origin()),
            msg::secrets_findings_outside_origin_table(sem_origem, regra_sem_origem),
            msg::secrets_report_and_run_by_hand(),
        ));
    }
    Ok(sem_origem == 0)
}

/// Um nome de arquivo que pode ir para o relatório: sem controle nem marcação.
fn nome_simples(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NOME
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b' '))
}

/// A linha de `conferir_a_mao` dos arquivos não lidos: um nome só aparece quando as duas buscas o leram
/// (ou não há termos) e nenhuma o pegou.
fn arquivos_nao_lidos(
    compactados: &[Compactado],
    conferidos: &HashSet<Nome>,
    achados_em_nomes: &HashSet<Nome>,
    denylist: Option<&DenylistCompilada>,
) -> Option<ConferirAMao> {
    if compactados.is_empty() {
        return None;
    }
    let mut nomes: Vec<String> = compactados
        .iter()
        .take(MAX_NOMES)
        .map(|c| {
            let chave = Nome::Arquivo(c.id);
            let limpo = nome_simples(&c.nome)
                && conferidos.contains(&chave)
                && !achados_em_nomes.contains(&chave)
                && denylist.is_none_or(|d| d.termos(c.nome.as_bytes()).is_empty());
            let nome = if limpo {
                c.nome.clone()
            } else {
                format!("releases/assets/{}", c.id)
            };
            format!("{nome} ({} B)", c.tamanho)
        })
        .collect();
    if compactados.len() > MAX_NOMES {
        nomes.push("…".to_string());
    }
    Some(ConferirAMao {
        validador: ID.to_string(),
        o_que: Texto::Msg(msg::github_content_files_not_read(compactados.len() as u64)),
        motivo: msg::github_content_open_files(nomes.join(", ")),
        arquivo: None,
        linha: None,
    })
}

/// O `local` e o link de um item: sem a tag quando ela não pôde ser conferida ou foi pega.
fn local_e_link<'a>(item: &'a Item, tag_limpa: &dyn Fn(u64) -> bool) -> (&'a str, &'a str) {
    match &item.sem_tag {
        Some((release, local, link)) if !tag_limpa(*release) => (local, link),
        _ => (&item.local, &item.link),
    }
}

impl Validador for Conteudo {
    fn id(&self) -> &'static str {
        ID
    }

    fn ferramenta(&self) -> &'static str {
        "gitleaks"
    }

    fn versao(&self) -> Option<String> {
        segredos::gitleaks().map(|g| g.versao.to_string())
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let alvo = self.alvo.as_ref().map_err(Clone::clone)?;
        let area = self.area.as_ref().map_err(Clone::clone)?;
        let denylist = match &ctx.denylist {
            Some(d) => Some(compilar(d).map_err(|e| e.mensagem())?),
            None => None,
        };
        let inicio = Instant::now();
        let api = Api::new(self.cliente.as_ref(), self.token.as_ref());
        let limites = Limites {
            prazo: inicio + PRAZO_DOWNLOADS,
            por_arquivo: POR_ARQUIVO,
            total: TOTAL,
            runs: self.runs,
            releases: ctx.config.releases_publicos,
        };
        let mut c = coletar(&api, alvo, area, &limites);
        let mut saida = SaidaValidador {
            nao_verificados: std::mem::take(&mut c.falhas),
            ..Default::default()
        };
        let mut achados = Achados::new();

        let busca = match &self.gitleaks {
            Some(bin) => buscar_segredos(
                &c,
                area,
                bin,
                inicio + PRAZO_BUSCAS,
                &mut achados,
                &mut saida.nao_verificados,
            ),
            None => Err(segredos::msg_ausente()),
        };
        let nomes_conferidos = matches!(busca, Ok(true));
        if let Err(motivo) = busca {
            saida.nao_verificados.push(nv(
                Texto::Msg(msg::github_content_secret_search()),
                motivo,
                msg::github_content_fix_gitleaks(),
            ));
        }

        let denylist = denylist.as_ref().filter(|d| d.tem_termos());
        if let Some(d) = denylist
            && !buscar_termos(&c, d, &mut achados)
        {
            saida.nao_verificados.push(nv(
                Texto::Msg(msg::github_content_text_search()),
                msg::github_content_unread_text(),
                msg::github_content_fix_retry(),
            ));
        }
        match ctx.visibilidade {
            Visibilidade::Publica if denylist.is_none() => saida.nao_verificados.push(nv(
                Texto::literal(ARQUIVO_DENYLIST),
                msg::personal_data_denylist_missing(),
                msg::personal_data_fix_denylist(),
            )),
            Visibilidade::Privada if ctx.denylist.is_none() => {
                saida.conferir_a_mao.push(ConferirAMao {
                    validador: ID.to_string(),
                    o_que: Texto::literal(ARQUIVO_DENYLIST),
                    motivo: msg::personal_data_denylist_missing(),
                    arquivo: None,
                    linha: None,
                })
            }
            _ => {}
        }

        // Os nomes que o Gitleaks leu, e os que alguma busca pegou.
        let conferidos: HashSet<Nome> = c
            .itens
            .iter()
            .flat_map(|i| i.partes.iter().filter_map(|p| p.nome))
            .filter(|_| nomes_conferidos)
            .collect();
        let pegos: HashSet<Nome> = achados
            .values()
            .flatten()
            .filter_map(|(nome, _)| *nome)
            .collect();
        let tag_limpa = |release: u64| {
            let tag = Nome::Tag(release);
            conferidos.contains(&tag) && !pegos.contains(&tag)
        };

        for ((i, regra), linhas) in &achados {
            let item = &c.itens[*i];
            let (local, link) = local_e_link(item, &tag_limpa);
            let n = linhas.len() as u64;
            let tipo = item.tipo.nome();
            let (regra_rg, evidencia, ferramenta) = if regra == TERMO {
                (
                    REGRA_TERMO,
                    msg::github_content_ev_term(n, tipo, link),
                    "repo-guard",
                )
            } else {
                (
                    REGRA_SEGREDO,
                    msg::github_content_ev_secret(n, tipo, link, regra),
                    "gitleaks",
                )
            };
            saida.criticas.push(Critica {
                regra: regra_rg.to_string(),
                nivel_origem: None,
                local: Local {
                    grupo: Grupo::Github,
                    arquivo: Some(local.to_string()),
                    linha: None,
                    commit: None,
                },
                evidencia: Evidencia::msg(evidencia),
                ferramenta: ferramenta.to_string(),
            });
        }

        saida.conferir_a_mao.extend(arquivos_nao_lidos(
            &c.compactados,
            &conferidos,
            &pegos,
            denylist,
        ));
        if !c.itens.is_empty() {
            saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::Msg(msg::github_content_edit_history_area()),
                motivo: msg::github_content_edit_history(),
                arquivo: None,
                linha: None,
            });
        }

        let fora: u64 = c.de_fora.values().sum();
        if fora > 0 {
            let tipos: Vec<String> = c
                .de_fora
                .iter()
                .map(|(t, n)| format!("{}={n}", t.nome()))
                .collect();
            saida.nao_verificados.push(nv(
                Texto::Msg(msg::github_content_left_out(fora)),
                msg::github_content_left_out_reason(tipos.join(", ")),
                msg::github_content_fix_left_out(),
            ));
        }
        // Uma lista lida e vazia também é cobertura: um repositório sem conteúdo sai `ok`.
        saida.cobertura = Cobertura {
            itens_varridos: u64::from(c.listas_lidas) + c.itens.len() as u64,
            fora: Vec::new(),
        };
        Ok(saida)
    }
}
