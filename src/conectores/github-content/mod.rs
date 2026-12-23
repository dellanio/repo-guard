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
use crate::denylist::{DenylistCompilada, compilar, sem_cr};
use crate::ferramentas::executar::TIMEOUT_FERRAMENTA;
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, Local, NaoVerificado, Texto, Visibilidade,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use coleta::{Coleta, Compactado, Item, Limites, Nome, Parte, TipoItem, coletar};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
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
/// Quanto a busca de termos pode durar: 1 GiB com 100 termos leva ~140 s. Ela vem antes do Gitleaks e fica
/// com no máximo metade do que resta até [`PRAZO_BUSCAS`].
pub const PRAZO_TERMOS: Duration = Duration::from_secs(180);
/// Quantos nomes de arquivo a linha de `conferir_a_mao` mostra.
const MAX_NOMES: usize = 20;
/// Maior nome de arquivo mostrado.
const MAX_NOME: usize = 80;
/// A regra de um achado de termo privado na chave de agrupamento (nenhum id do Gitleaks tem espaço).
const TERMO: &str = "private term";
const REGRA_SEGREDO: &str = "github-content.secret";
const REGRA_TERMO: &str = "github-content.private-term";
/// O texto inteiro de um texto cujas partes deram mais achados que isto não é procurado: o Gitleaks guarda a
/// linha de cada achado, e um só de 4,9 MB numa linha, com 98 mil tokens, levava 4,4 GB. Medido no 8.30.1
/// com esse arquivo: 20 mil achados, 0,9 GB; 40 mil, 1,8 GB. As partes contam os da sobreposição duas vezes,
/// então o texto tem no máximo estes.
const ACHADOS_DA_COPIA: u64 = 20_000;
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
    /// Quanto a busca de termos pode durar ([`PRAZO_TERMOS`]).
    pub prazo_termos: Duration,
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

/// Maior trecho de linha guardado para a busca de termos; acima disso a linha é buscada aos pedaços.
const MAXIMO_LINHA: usize = 5 << 20;
/// Quanto um pedaço de linha repete do anterior.
const REPETE_LINHA: usize = 16 << 10;

/// O resto da linha de um log depois da data que o Actions põe na frente.
fn sem_data(linha: &[u8]) -> Option<&[u8]> {
    let data = linha.get(..19)?;
    let forma = b"0000-00-00T00:00:00";
    let confere = data.iter().zip(forma).all(|(&b, &f)| {
        if f == b'0' {
            b.is_ascii_digit()
        } else {
            b == f
        }
    });
    let espaco = linha.iter().take(40).position(|&b| b == b' ')?;
    (confere && linha[espaco - 1] == b'Z').then(|| &linha[espaco + 1..])
}

/// Procura os termos numa linha, como o `personal-data`: sem o `\r`; num log, também sem a data.
fn termos_na_linha(linha: &[u8], log: bool, denylist: &DenylistCompilada) -> bool {
    let linha = sem_cr(linha.strip_suffix(b"\n").unwrap_or(linha));
    !denylist.termos(linha).is_empty()
        || (log && sem_data(linha).is_some_and(|l| !denylist.termos(l).is_empty()))
}

/// Procura os termos privados linha a linha, remontando o texto a partir das partes: uma linha cortada
/// entre duas é buscada inteira, uma vez. `Some`: o motivo de nem tudo ter sido buscado; depois de `prazo`
/// nenhuma parte é mais lida.
fn buscar_termos(
    c: &Coleta,
    denylist: &DenylistCompilada,
    prazo: Instant,
    achados: &mut Achados,
) -> Option<Msg> {
    let mut faltou = None;
    for (i, item) in c.itens.iter().enumerate() {
        let log = item.tipo == TipoItem::Log;
        let mut linha: Vec<u8> = Vec::new();
        let (mut numero, mut visto, mut nome) = (1u64, 0u64, None);
        let mut buscar = |linha: &[u8], numero: u64, nome: Option<Nome>| {
            if !linha.is_empty() && termos_na_linha(linha, log, denylist) {
                achados
                    .entry((i, TERMO.to_string()))
                    .or_default()
                    .insert((nome, numero));
            }
        };
        for parte in &item.partes {
            if Instant::now() >= prazo {
                faltou = Some(msg::github_content_search_deadline());
                break;
            }
            // A cópia inteira repete o que as partes já têm.
            if parte.inteiro {
                continue;
            }
            if parte.inicio == 0 {
                buscar(&linha, numero, nome);
                linha.clear();
                (numero, visto, nome) = (1, 0, parte.nome);
            }
            let Ok(conteudo) = std::fs::read(&parte.arquivo) else {
                faltou = Some(msg::github_content_unread_text());
                continue;
            };
            let texto = sem_a_neutra(&conteudo);
            let repetido =
                usize::try_from(visto.saturating_sub(parte.inicio)).unwrap_or(usize::MAX);
            visto = visto.max(parte.inicio + texto.len() as u64);
            for trecho in texto
                .get(repetido..)
                .unwrap_or_default()
                .split_inclusive(|&b| b == b'\n')
            {
                linha.extend_from_slice(trecho);
                if linha.ends_with(b"\n") {
                    buscar(&linha, numero, nome);
                    linha.clear();
                    numero += 1;
                } else if linha.len() > MAXIMO_LINHA {
                    buscar(&linha, numero, nome);
                    linha.drain(..linha.len() - REPETE_LINHA);
                }
            }
        }
        buscar(&linha, numero, nome);
    }
    faltou
}

/// As partes por lote (a subpasta) e pelo nome do arquivo: o item e a parte.
type Lotes<'a> = BTreeMap<&'a Path, HashMap<&'a OsStr, (usize, &'a Parte)>>;

/// O que a busca de segredos deixou.
#[derive(Default)]
struct Busca {
    /// Os nomes que o Gitleaks leu (nenhum, se houve achado sem item).
    nomes: HashSet<Nome>,
    /// Os itens com um texto que não foi procurado inteiro por ter achados demais nas partes.
    copias_fora: BTreeSet<usize>,
}

/// Roda o Gitleaks sobre cada lote de partes e leva cada achado ao item. Um lote que falha não esconde os
/// outros: o que ele tinha é dito como não buscado.
fn buscar_segredos(
    c: &Coleta,
    bin: &Path,
    prazo: Instant,
    achados: &mut Achados,
    nao_verificados: &mut Vec<NaoVerificado>,
) -> Busca {
    let mut lotes: Lotes = BTreeMap::new();
    for (i, item) in c.itens.iter().enumerate() {
        for p in &item.partes {
            if let (Some(lote), Some(arquivo)) = (p.arquivo.parent(), p.arquivo.file_name()) {
                lotes.entry(lote).or_default().insert(arquivo, (i, p));
            }
        }
    }
    let mut busca = Busca::default();
    let mut nao_buscados: BTreeSet<usize> = BTreeSet::new();
    let mut falha = None;
    let (mut sem_origem, mut regra_sem_origem) = (0u64, String::new());
    // Por texto, quantos achados as partes deram, e os textos com alguma parte não buscada. Os lotes das
    // cópias vêm depois de todos os das partes (`c…` depois dos dígitos).
    let mut das_partes: HashMap<u64, u64> = HashMap::new();
    let mut sem_contagem: HashSet<u64> = HashSet::new();
    for (lote, mut partes) in lotes {
        // Uma cópia que não vai ser procurada sai da pasta antes da chamada: o Gitleaks nem a lê.
        let mut preso = false;
        partes.retain(|arquivo, &mut (i, p)| {
            if !p.inteiro {
                return true;
            }
            let muitos = das_partes.get(&p.texto).copied().unwrap_or(0) > ACHADOS_DA_COPIA;
            // O aviso das partes não buscadas já cobre o texto delas.
            if !(muitos || sem_contagem.contains(&p.texto)) {
                return true;
            }
            if muitos {
                busca.copias_fora.insert(i);
            }
            preso |= std::fs::remove_file(lote.join(arquivo)).is_err();
            false
        });
        if partes.is_empty() && !preso {
            continue;
        }
        let resta = prazo.saturating_duration_since(Instant::now());
        let lidos = if preso {
            Err(msg::github_content_unread_text())
        } else if resta < Duration::from_secs(5) {
            Err(msg::github_content_search_deadline())
        } else {
            segredos::rodar_gitleaks(bin, lote, prazo, TIMEOUT_FERRAMENTA.max(resta))
        };
        let lidos = match lidos {
            Ok(l) => l,
            Err(motivo) => {
                nao_buscados.extend(partes.values().map(|p| p.0));
                sem_contagem.extend(partes.values().map(|p| p.1.texto));
                falha.get_or_insert(motivo);
                continue;
            }
        };
        busca.nomes.extend(partes.values().filter_map(|p| p.1.nome));
        for a in &lidos {
            let regra = segredos::regra_segura(&a.rule_id);
            let origem = Path::new(&a.file).file_name().and_then(|n| partes.get(n));
            let Some(&(i, parte)) = origem else {
                sem_origem += 1;
                regra_sem_origem = regra;
                continue;
            };
            if !parte.inteiro {
                *das_partes.entry(parte.texto).or_default() += 1;
            }
            // Numa parte, a linha 1 é a neutra: a linha do Gitleaks menos um é a do texto. Na cópia
            // inteira, é a própria.
            let neutra = u32::from(!parte.inteiro);
            let linha = parte.linha_base
                + u64::from(a.start_line.unwrap_or(1 + neutra).saturating_sub(neutra));
            achados
                .entry((i, regra))
                .or_default()
                .insert((parte.nome, linha));
        }
    }
    if let Some(motivo) = falha {
        nao_verificados.push(nv(
            Texto::Msg(msg::github_content_not_searched(nao_buscados.len() as u64)),
            motivo,
            msg::github_content_fix_retry(),
        ));
    }
    if sem_origem > 0 {
        busca.nomes.clear();
        nao_verificados.push(nv(
            Texto::Msg(msg::secrets_finding_without_origin()),
            msg::secrets_findings_outside_origin_table(sem_origem, regra_sem_origem),
            msg::secrets_report_and_run_by_hand(),
        ));
    }
    busca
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

        let denylist = denylist.as_ref().filter(|d| d.tem_termos());
        // Antes do Gitleaks e com prazo próprio: nenhuma das buscas faz a outra perder o que achou.
        let faltou = denylist.and_then(|d| {
            let agora = Instant::now();
            let metade = (inicio + PRAZO_BUSCAS).saturating_duration_since(agora) / 2;
            buscar_termos(&c, d, agora + self.prazo_termos.min(metade), &mut achados)
        });
        let termos_incompletos = faltou.is_some();
        if let Some(motivo) = faltou {
            saida.nao_verificados.push(nv(
                Texto::Msg(msg::github_content_text_search()),
                motivo,
                msg::github_content_fix_retry(),
            ));
        }

        let mut busca = match &self.gitleaks {
            Some(bin) => buscar_segredos(
                &c,
                bin,
                inicio + PRAZO_BUSCAS,
                &mut achados,
                &mut saida.nao_verificados,
            ),
            None => {
                saida.nao_verificados.push(nv(
                    Texto::Msg(msg::github_content_secret_search()),
                    segredos::msg_ausente(),
                    msg::github_content_fix_gitleaks(),
                ));
                Busca::default()
            }
        };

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

        // Os nomes que o Gitleaks leu, e os que alguma busca pegou. Com a busca de termos pela metade, nenhum
        // nome passa por conferido.
        let mut conferidos = std::mem::take(&mut busca.nomes);
        if termos_incompletos {
            conferidos.clear();
        }
        let pegos: HashSet<Nome> = achados
            .values()
            .flatten()
            .filter_map(|(nome, _)| *nome)
            .collect();
        let tag_limpa = |release: u64| {
            let tag = Nome::Tag(release);
            conferidos.contains(&tag) && !pegos.contains(&tag)
        };

        for &i in &busca.copias_fora {
            let item = &c.itens[i];
            let (_, link) = local_e_link(item, &tag_limpa);
            saida.nao_verificados.push(nv(
                Texto::Msg(msg::github_content_whole_text(item.tipo.nome(), link)),
                msg::github_content_too_many(ACHADOS_DA_COPIA),
                msg::github_content_fix_whole_text(),
            ));
        }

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

        // Dois itens, porque um waiver só aceita o que um limite deixou de fora.
        let por_erro: BTreeMap<TipoItem, u64> = c
            .de_fora
            .iter()
            .map(|(t, n)| (*t, n - c.por_limite.get(t).copied().unwrap_or(0)))
            .filter(|(_, n)| *n > 0)
            .collect();
        let item_fora = |quais: &BTreeMap<TipoItem, u64>, motivo: fn(String) -> Msg, como: Msg| {
            let total: u64 = quais.values().sum();
            let tipos: Vec<String> = quais
                .iter()
                .map(|(t, n)| format!("{}={n}", t.nome()))
                .collect();
            (total > 0).then(|| {
                nv(
                    Texto::Msg(msg::github_content_left_out(total)),
                    motivo(tipos.join(", ")),
                    como,
                )
            })
        };
        saida.nao_verificados.extend(item_fora(
            &c.por_limite,
            msg::github_content_left_out_reason,
            msg::github_content_fix_left_out(),
        ));
        saida.nao_verificados.extend(item_fora(
            &por_erro,
            msg::github_content_left_out_error,
            msg::github_content_fix_retry(),
        ));
        // Uma lista lida e vazia também é cobertura: um repositório sem conteúdo sai `ok`.
        saida.cobertura = Cobertura {
            itens_varridos: u64::from(c.listas_lidas) + c.itens.len() as u64,
            fora: Vec::new(),
        };
        Ok(saida)
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::config::Denylist;

    #[test]
    fn parte_ilegivel_nao_passa_por_lida() {
        let dir = tempfile::tempdir().unwrap();
        let c = Coleta {
            itens: vec![Item {
                tipo: TipoItem::Issue,
                local: "issues/1".to_string(),
                link: String::new(),
                partes: vec![Parte {
                    arquivo: dir.path().join("sumiu.txt"),
                    linha_base: 0,
                    inicio: 0,
                    inteiro: false,
                    texto: 1,
                    nome: None,
                }],
                sem_tag: None,
            }],
            ..Default::default()
        };
        let denylist = compilar(&Denylist {
            literais: vec!["x".to_string()],
            ..Default::default()
        })
        .unwrap();
        let prazo = Instant::now() + Duration::from_secs(60);
        let motivo = buscar_termos(&c, &denylist, prazo, &mut Achados::new());
        assert_eq!(
            motivo.map(|m| m.chave()),
            Some(msg::github_content_unread_text().chave())
        );
    }

    #[test]
    fn a_busca_de_termos_ignora_a_copia_inteira() {
        let dir = tempfile::tempdir().unwrap();
        let arquivo = dir.path().join("000001.txt");
        // A primeira linha de uma parte é a neutra: o termo fica na segunda.
        std::fs::write(&arquivo, "a\nx\n").unwrap();
        let c = Coleta {
            itens: vec![Item {
                tipo: TipoItem::Issue,
                local: "issues/1".to_string(),
                link: String::new(),
                partes: vec![Parte {
                    arquivo,
                    linha_base: 0,
                    inicio: 0,
                    inteiro: true,
                    texto: 1,
                    nome: None,
                }],
                sem_tag: None,
            }],
            ..Default::default()
        };
        let denylist = compilar(&Denylist {
            literais: vec!["x".to_string()],
            ..Default::default()
        })
        .unwrap();
        let prazo = Instant::now() + Duration::from_secs(60);
        let mut achados = Achados::new();
        assert!(buscar_termos(&c, &denylist, prazo, &mut achados).is_none());
        assert!(achados.is_empty());
    }
}
