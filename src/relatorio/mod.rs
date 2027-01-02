//! Relatório (§4.9 do desenho) em texto, JSON e Markdown.
//!
//! Regra de ouro: a evidência de uma crítica só sai por `Evidencia::em()`, que já vem mascarada quando
//! o valor é sensível. Nenhum renderizador tem outro caminho até o valor.
//!
//! Itens dinâmicos (não verificado, conferir à mão, fora da varredura, motivo de validador pulado,
//! observações, nota do GitHub e evidência descritiva) carregam chave e argumentos (`Msg`); o texto só
//! é montado aqui, no idioma do relatório (`t(r.idioma, ...)`), depois da neutralização dos
//! argumentos e literais. O texto do catálogo nunca passa pela neutralização.

pub(crate) mod json;
mod markdown;
mod texto;

use crate::catalogo;
use crate::conectores::android_artifact;
use crate::config::{AgentePermitido, AlcanceWaiver, ConfigProjeto, Waiver};
use crate::escopo::{Escopo, EstadoHistorico, Ignorado};
use crate::ferramentas::checagem::FerramentaAusente;
use crate::i18n::{Idioma, Msg, msg, t};
use crate::modelo::{
    Categoria, ConferirAMao, ItemFora, MotivoAjuste, NaoVerificado, Perfil, Texto, Visibilidade,
};
use crate::politica::{
    Avaliacao, CriticaAvaliada, EstadoCritica, Lacuna, Tipo, Veredito, achado_do_waiver,
    host_do_waiver, lacunas,
};
use crate::stack::Stack;
use crate::validador::{EstadoValidador, ResultadoValidador};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Formato {
    Texto,
    Json,
    Markdown,
}

/// O que a varredura cobriu.
#[derive(Clone, Debug)]
pub struct CoberturaEscopo {
    pub rastreados: u64,
    pub nao_rastreados: u64,
    pub commits: u64,
    pub refs: u64,
    pub notas: u64,
    /// `"complete"`, `"shallow"` ou `"no_git"`.
    pub historico: &'static str,
    /// Só o nome da pasta raiz, sem o caminho local: é o que sai no JSON e no Markdown.
    pub raiz: String,
    /// Pasta pedida, relativa à raiz, quando não é a própria raiz.
    pub pedido: Option<String>,
    /// Caminho da raiz com a pasta pessoal trocada por `~`. Só para o texto do terminal.
    pub raiz_local: String,
    /// Caminho absoluto da raiz. Nunca sai no relatório: serve só para tirar esse caminho dos textos
    /// livres (mensagens de erro do `gix`, de validadores e de ferramentas).
    pub raiz_absoluta: PathBuf,
    /// Pasta pessoal do usuário, trocada por `~` nos textos livres.
    pub home: Option<PathBuf>,
    pub fora: Vec<ItemFora>,
}

impl CoberturaEscopo {
    pub fn de(escopo: &Escopo) -> Self {
        let (historico, c) = match &escopo.historico {
            EstadoHistorico::SemGit => ("no_git", None),
            EstadoHistorico::Raso => ("shallow", None),
            EstadoHistorico::Completo(h) => ("complete", Some(h.contagem())),
        };
        let raiz = escopo
            .raiz
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".to_string());
        let home = dirs::home_dir();
        Self {
            rastreados: escopo.rastreados.len() as u64,
            nao_rastreados: escopo.nao_rastreados.len() as u64,
            commits: c.map_or(0, |c| c.commits),
            refs: c.map_or(0, |c| c.refs),
            notas: c.map_or(0, |c| c.notas),
            historico,
            raiz,
            pedido: pedido_relativo(&escopo.raiz, &escopo.pedido),
            raiz_local: caminho_com_til(&escopo.raiz, home.as_deref()),
            raiz_absoluta: escopo.raiz.clone(),
            home,
            fora: escopo.fora.clone(),
        }
    }
}

/// Caminho com `/`, sem o prefixo `//?/` do Windows.
fn caminho_normalizado(p: &Path) -> String {
    let s = p.display().to_string().replace('\\', "/");
    match s.strip_prefix("//?/") {
        Some(r) => r.to_string(),
        None => s,
    }
}

/// Caminho para o texto do terminal: com `/` e com a pasta pessoal (`home`) trocada por `~`.
pub fn caminho_com_til(p: &Path, home: Option<&Path>) -> String {
    let s = caminho_normalizado(p);
    let Some(home) = home else {
        return s;
    };
    let h = caminho_normalizado(home);
    let h = h.trim_end_matches('/');
    if h.is_empty() || s.len() < h.len() || !s.is_char_boundary(h.len()) {
        return s;
    }
    let (inicio, resto) = s.split_at(h.len());
    let igual = if cfg!(windows) {
        inicio.eq_ignore_ascii_case(h)
    } else {
        inicio == h
    };
    if igual && (resto.is_empty() || resto.starts_with('/')) {
        format!("~{resto}")
    } else {
        s
    }
}

/// Pasta pedida relativa à raiz (`None` se for a própria raiz). Nunca devolve caminho absoluto.
fn pedido_relativo(raiz: &Path, pedido: &Path) -> Option<String> {
    let relativo = |r: &Path, p: &Path| {
        p.strip_prefix(r)
            .ok()
            .map(|x| x.to_string_lossy().replace('\\', "/"))
    };
    let rel = relativo(raiz, pedido).or_else(|| {
        let (r, p) = (fs::canonicalize(raiz).ok()?, fs::canonicalize(pedido).ok()?);
        relativo(&r, &p)
    });
    match rel {
        Some(r) if r.is_empty() => None,
        Some(r) => Some(r),
        None => pedido.file_name().map(|n| n.to_string_lossy().into_owned()),
    }
}

#[derive(Clone)]
pub struct Relatorio {
    pub versao_repoguard: String,
    pub perfil: Perfil,
    pub visibilidade: Visibilidade,
    pub visibilidade_informada: bool,
    pub stacks: Vec<Stack>,
    pub avaliacao_parcial: Vec<Stack>,
    pub cobertura: CoberturaEscopo,
    pub ignorados: Vec<Ignorado>,
    pub resultados: Vec<ResultadoValidador>,
    pub avaliacao: Avaliacao,
    /// Nota da seção GitHub (resume outros campos: não ganha `code` no JSON).
    pub nota_github: Msg,
    pub conferir_a_mao: Vec<ConferirAMao>,
    /// Avisos de contexto, mostrados logo após o resumo (rebaixe de perfil, visibilidade assumida…).
    pub observacoes: Vec<Msg>,
    /// Ferramentas que conectores aplicáveis precisam e não estão instaladas.
    pub ferramentas_ausentes: Vec<FerramentaAusente>,
    /// Ecossistemas com lockfile no escopo e sem base OSV quando a varredura começou.
    pub bases_ausentes: Vec<String>,
    /// O que ficou sem verificar sem que um conector o dissesse: o comando que força o código 2 por fora
    /// (nada validado no GitHub, nenhum artefato avaliado). Só entra na cobertura.
    pub lacuna_do_comando: Option<NaoVerificado>,
    pub config: ConfigProjeto,
    /// Com `--policy`, os waivers do `.repoguard.yml` da árvore, sem efeito; sem ele, `None`.
    pub waivers_propostos: Option<Vec<Waiver>>,
    /// Idioma dos textos para pessoas; o JSON o declara em `language`.
    pub idioma: Idioma,
}

pub use json::renderizar_erro;

/// O código com que o processo sai depois de imprimir o relatório.
pub fn codigo_do_processo(a: &Avaliacao) -> u8 {
    a.codigo_saida.clamp(0, 255) as u8
}

pub fn renderizar(r: &Relatorio, f: Formato) -> String {
    match f {
        Formato::Texto => texto::renderizar(&neutralizado(r, false)),
        Formato::Json => json::renderizar(&mapear_textos(r, &|s| caminhos_do_relatorio(r, s))),
        Formato::Markdown => markdown::renderizar(&neutralizado(r, true)),
    }
}

/// Cópia do relatório com todo texto vindo do repositório avaliado em uma linha e sem caracteres de
/// controle (ESC, CR, LF…), para que nome de arquivo ou texto de validador não injete sequências de
/// terminal nem quebre o Markdown. Com `crase`, troca também a crase por apóstrofo, para que nada
/// feche um trecho de código. Tira também o caminho local dos textos livres. O JSON não passa pela
/// parte de controle (o serde já escapa tudo), mas passa pela troca de caminhos: ver `renderizar`.
fn neutralizado(r: &Relatorio, crase: bool) -> Relatorio {
    let ctrl = |s: &str| {
        let t = uma_linha(s);
        if crase { t.replace('`', "'") } else { t }
    };
    let mut n = mapear_textos(r, &|s| ctrl(&caminhos_do_relatorio(r, s)));
    // O texto do terminal mostra a raiz com `~`: aqui o caminho é de propósito.
    n.cobertura.raiz_local = ctrl(&r.cobertura.raiz_local);
    n
}

fn caminhos_do_relatorio(r: &Relatorio, s: &str) -> String {
    neutralizar_caminhos(s, &r.cobertura.raiz_absoluta, r.cobertura.home.as_deref())
}

/// Aplica `l` a todo texto do relatório que vem de fora (menos `raiz_local`, que o chamador trata): aos
/// campos de texto, aos literais e aos argumentos de cada mensagem. O texto do catálogo não passa por
/// `l`: é montado depois, no idioma do relatório.
fn mapear_textos(r: &Relatorio, l: &dyn Fn(&str) -> String) -> Relatorio {
    let mut n = r.clone();
    n.versao_repoguard = l(&r.versao_repoguard);
    n.nota_github = r.nota_github.mapear_args(l);
    n.observacoes = r.observacoes.iter().map(|m| m.mapear_args(l)).collect();
    n.ferramentas_ausentes = r
        .ferramentas_ausentes
        .iter()
        .map(|a| FerramentaAusente {
            ferramenta: l(&a.ferramenta),
            versao: l(&a.versao),
            conectores: a.conectores.iter().map(|c| l(c)).collect(),
        })
        .collect();
    n.conferir_a_mao = r.conferir_a_mao.iter().map(|c| conferir(c, &l)).collect();
    n.lacuna_do_comando = r.lacuna_do_comando.as_ref().map(|x| nao_verificado(x, &l));
    n.cobertura.raiz = l(&r.cobertura.raiz);
    n.cobertura.pedido = r.cobertura.pedido.as_deref().map(l);
    n.cobertura.fora = r.cobertura.fora.iter().map(|f| fora(f, l)).collect();
    for i in &mut n.ignorados {
        i.glob = l(&i.glob);
        i.caminhos = i.caminhos.iter().map(|s| l(s)).collect();
        i.nao_ignoraveis = i.nao_ignoraveis.iter().map(|s| l(s)).collect();
    }
    for v in &mut n.resultados {
        v.id = l(&v.id);
        v.ferramenta = l(&v.ferramenta);
        v.versao = v.versao.as_deref().map(l);
        v.estado = match &v.estado {
            EstadoValidador::NaoVerificado(nv) => {
                EstadoValidador::NaoVerificado(nao_verificado(nv, &l))
            }
            EstadoValidador::Pulado(m) => EstadoValidador::Pulado(m.mapear_args(l)),
            e => e.clone(),
        };
        v.cobertura.fora = v.cobertura.fora.iter().map(|f| fora(f, l)).collect();
        v.nao_verificados = v
            .nao_verificados
            .iter()
            .map(|x| nao_verificado(x, &l))
            .collect();
        v.conferir_a_mao = v.conferir_a_mao.iter().map(|c| conferir(c, &l)).collect();
    }
    for c in &mut n.avaliacao.criticas {
        c.critica.regra = l(&c.critica.regra);
        c.critica.ferramenta = l(&c.critica.ferramenta);
        c.critica.evidencia = c.critica.evidencia.mapear(l);
        c.critica.local.arquivo = c.critica.local.arquivo.as_deref().map(l);
        c.critica.local.commit = c.critica.local.commit.as_deref().map(l);
    }
    n.avaliacao.nao_verificados = r
        .avaliacao
        .nao_verificados
        .iter()
        .map(|x| nao_verificado(x, &l))
        .collect();
    n.avaliacao.nao_verificados_aceitos = r
        .avaliacao
        .nao_verificados_aceitos
        .iter()
        .map(|x| nao_verificado(x, &l))
        .collect();
    for w in n
        .config
        .waivers
        .iter_mut()
        .chain(n.waivers_propostos.iter_mut().flatten())
    {
        mapear_waiver(w, l);
    }
    n.config.desligados = r.config.desligados.iter().map(|d| l(d)).collect();
    for g in &mut n.config.agentes_permitidos {
        g.caminho = l(&g.caminho);
        g.motivo = l(&g.motivo);
    }
    n
}

fn mapear_waiver(w: &mut Waiver, l: &dyn Fn(&str) -> String) {
    w.id = l(&w.id);
    w.motivo = w.motivo.as_deref().map(l);
    w.autor = w.autor.as_deref().map(l);
    w.pacote = w.pacote.as_deref().map(l);
    w.vulnerabilidade = w.vulnerabilidade.as_deref().map(l);
    w.host = w.host.as_deref().map(l);
    w.alcance = match &w.alcance {
        AlcanceWaiver::Arquivo {
            arquivo,
            linha,
            hash_linha,
        } => AlcanceWaiver::Arquivo {
            arquivo: l(arquivo),
            linha: *linha,
            hash_linha: hash_linha.clone(),
        },
        AlcanceWaiver::Pasta(p) => AlcanceWaiver::Pasta(l(p)),
        outro => outro.clone(),
    };
}

/// Troca, em texto livre, a raiz absoluta pelo nome da pasta raiz e a pasta do usuário por `~`.
/// Cobre `\` e `/`, o prefixo `\\?\` do Windows e a raiz canonicalizada. Só troca quando o caminho
/// termina num limite de nome: a raiz `/a/repo` não mexe em `/a/repo-outro`.
pub fn neutralizar_caminhos(texto: &str, raiz: &Path, home: Option<&Path>) -> String {
    let nome_raiz = raiz
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_string());
    let mut saida = texto.to_string();
    for (caminho, troca) in [(Some(raiz), nome_raiz.as_str()), (home, "~")] {
        let Some(caminho) = caminho else { continue };
        for v in variantes(caminho) {
            saida = trocar_caminho(&saida, &v, troca);
        }
    }
    saida
}

/// Formas em que um caminho pode aparecer num texto, da mais longa para a mais curta.
fn variantes(p: &Path) -> Vec<String> {
    let mut bases = vec![p.to_path_buf()];
    if let Ok(c) = fs::canonicalize(p) {
        bases.push(c);
    }
    let mut v: Vec<String> = Vec::new();
    for b in bases {
        let barras = caminho_normalizado(&b);
        let barras = barras.trim_end_matches('/').to_string();
        if barras.is_empty() {
            continue;
        }
        let invertidas = barras.replace('/', "\\");
        v.push(format!("\\\\?\\{invertidas}"));
        v.push(format!("//?/{barras}"));
        v.push(invertidas);
        v.push(barras);
    }
    v.sort_by_key(|x| std::cmp::Reverse(x.len()));
    v.dedup();
    v
}

fn caractere_de_nome(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '-' | '_')
}

/// Troca cada ocorrência de `caminho` em `texto` por `troca`, se a ocorrência acaba num limite de nome.
fn trocar_caminho(texto: &str, caminho: &str, troca: &str) -> String {
    let n = caminho.len();
    let mut saida = String::with_capacity(texto.len());
    let mut i = 0;
    while i < texto.len() {
        if let Some(trecho) = texto.get(i..i + n)
            && igual_caminho(trecho, caminho)
            && limite_de_nome(&texto[i + n..])
        {
            saida.push_str(troca);
            i += n;
            continue;
        }
        let c = texto[i..]
            .chars()
            .next()
            .expect("i está num limite de char");
        saida.push(c);
        i += c.len_utf8();
    }
    saida
}

fn igual_caminho(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// O que vem depois do caminho não continua o nome da pasta (`-outro`, `_x`, `.d` seguidos de letra).
fn limite_de_nome(resto: &str) -> bool {
    let mut cs = resto.chars();
    match cs.next() {
        None => true,
        Some(c) if caractere_de_nome(c) => false,
        Some('.') => !cs.next().is_some_and(caractere_de_nome),
        Some(_) => true,
    }
}

/// Aplica `l` a todo texto de um item de `conferir_a_mao` (literais e argumentos).
fn conferir(c: &ConferirAMao, l: &dyn Fn(&str) -> String) -> ConferirAMao {
    ConferirAMao {
        validador: l(&c.validador),
        o_que: c.o_que.mapear(l),
        motivo: c.motivo.mapear_args(l),
        arquivo: c.arquivo.as_deref().map(l),
        linha: c.linha,
    }
}

/// `arquivo:linha — o_que (motivo)`; sem arquivo, `o_que (motivo)`, no idioma do relatório. `f`
/// escapa cada trecho.
fn linha_conferir(c: &ConferirAMao, idioma: Idioma, f: impl Fn(&str) -> String) -> String {
    let local = match (&c.arquivo, c.linha) {
        (Some(a), Some(n)) => format!("{}:{n} — ", f(a)),
        (Some(a), None) => format!("{} — ", f(a)),
        _ => String::new(),
    };
    format!(
        "{local}{} ({})",
        f(&c.o_que.em(idioma)),
        f(&t(idioma, &c.motivo))
    )
}

fn nao_verificado(n: &NaoVerificado, l: &dyn Fn(&str) -> String) -> NaoVerificado {
    NaoVerificado {
        validador: l(&n.validador),
        o_que: n.o_que.mapear(l),
        motivo: n.motivo.mapear_args(l),
        como_resolver: n.como_resolver.mapear_args(l),
    }
}

fn fora(f: &ItemFora, l: &dyn Fn(&str) -> String) -> ItemFora {
    ItemFora {
        o_que: f.o_que.mapear(l),
        motivo: f.motivo.mapear_args(l),
    }
}

// ---- Helpers compartilhados pelos três formatos ----

/// Nome serializado (snake_case ou minúsculo) de um valor com `Serialize`.
pub fn nome<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .expect("tipo do relatório é serializável")
        .as_str()
        .expect("tipo do relatório serializa como texto")
        .to_string()
}

/// Visibilidade para leitura humana, no idioma do relatório.
pub(crate) fn nome_visibilidade(v: Visibilidade) -> Msg {
    match v {
        Visibilidade::Publica => msg::report_visibility_public(),
        Visibilidade::Privada => msg::report_visibility_private(),
    }
}

/// A palavra do veredito para o texto e o Markdown (o JSON traz o valor de contrato).
pub(crate) fn nome_veredito(v: &Veredito) -> Msg {
    match v {
        Veredito::Seguro => msg::report_verdict_safe(),
        Veredito::ComRessalvas => msg::report_verdict_safe_with_remarks(),
        Veredito::NaoVerificado => msg::report_verdict_not_verified(),
        Veredito::Inseguro => msg::report_verdict_unsafe(),
    }
}

/// O nome de uma categoria no idioma do relatório. `explain` também o usa.
pub fn titulo_categoria(c: Categoria) -> Msg {
    match c {
        Categoria::Seguranca => msg::report_category_security(),
        Categoria::Publicacao => msg::report_category_publication(),
        Categoria::Administrativa => msg::report_category_administrative(),
    }
}

/// Primeira letra em maiúscula: o Markdown usa o mesmo rótulo do texto, que vem em minúscula.
pub(crate) fn maiuscula(s: &str) -> String {
    let mut cs = s.chars();
    match cs.next() {
        Some(c) => c.to_uppercase().chain(cs).collect(),
        None => String::new(),
    }
}

/// O rótulo sem os dois-pontos do fim (ASCII ou de largura total), para virar título em negrito.
pub(crate) fn sem_dois_pontos(s: &str) -> &str {
    s.trim_end_matches([':', '\u{FF1A}'])
}
/// Bloco de resumo do relatório em texto (3 linhas de resumo e as observações).
pub fn resumo(r: &Relatorio) -> String {
    let n = neutralizado(r, false);
    texto::resumo(&n)
}

/// As observações do relatório, com a de visibilidade assumida na frente quando a visibilidade não
/// foi informada (e ainda não está na lista: compara a chave).
pub(crate) fn observacoes(r: &Relatorio) -> Vec<Msg> {
    let mut v = r.observacoes.clone();
    let visibilidade = msg::report_visibility_assumed_private();
    if !r.visibilidade_informada && !v.iter().any(|o| o.chave() == visibilidade.chave()) {
        v.insert(0, visibilidade);
    }
    v
}

/// A linha de ferramentas ausentes para o texto e o Markdown, ou `None` se nada falta.
pub(crate) fn linha_ferramentas_ausentes(r: &Relatorio) -> Option<String> {
    if r.ferramentas_ausentes.is_empty() {
        return None;
    }
    Some(t(
        r.idioma,
        &msg::report_missing_tools_hint(crate::ferramentas::checagem::lista_curta(
            &r.ferramentas_ausentes,
        )),
    ))
}

/// As lacunas de cobertura de um relatório: os não verificados da avaliação e a do próprio comando.
pub(crate) fn lacunas_do_relatorio(r: &Relatorio) -> Vec<Lacuna<'_>> {
    let mut v = lacunas(&r.avaliacao, r.perfil, r.visibilidade, &r.resultados);
    // No `artifact check`, o artefato é o assunto do comando: o que ficou dele pesa em qualquer perfil.
    if r.cobertura.historico == "artifact_only" {
        for l in &mut v {
            l.obrigatoria |= l.item.validador == android_artifact::ID;
        }
    }
    v.extend(r.lacuna_do_comando.iter().map(|item| Lacuna {
        item,
        obrigatoria: true,
        aceita: false,
    }));
    v
}

/// `complete` ou `partial`: `partial` quando há lacuna obrigatória que nenhum waiver aceitou.
pub(crate) fn status_da_cobertura(lacunas: &[Lacuna]) -> &'static str {
    if lacunas.iter().any(|l| l.obrigatoria && !l.aceita) {
        "partial"
    } else {
        "complete"
    }
}

/// Os ecossistemas sem base OSV: os vistos antes de rodar e os que os não verificados citam (a base que
/// não carregou na hora).
pub(crate) fn bases_que_faltam(antes: &[String], lacunas: &[Lacuna]) -> Vec<String> {
    let mut v: BTreeSet<String> = antes.iter().cloned().collect();
    let por_ecossistema = msg::dependencies_database_missing().chave();
    let todas = msg::dependencies_database_missing_all("").chave();
    for l in lacunas {
        let n = l.item;
        if n.motivo.chave() == por_ecossistema {
            if let Texto::Msg(o_que) = &n.o_que {
                v.extend(o_que.args().iter().map(|(_, eco)| eco.clone()));
            }
        } else if n.motivo.chave() == todas {
            for (_, ecos) in n.motivo.args() {
                v.extend(ecos.split(", ").map(str::to_string));
            }
        }
    }
    v.into_iter().collect()
}

/// A linha de cobertura do resumo (sem o rótulo), ou `None` se não há lacuna obrigatória.
pub(crate) fn linha_cobertura(
    idioma: Idioma,
    lacunas: &[Lacuna],
    bases_antes: &[String],
) -> Option<String> {
    let abertas: Vec<&Lacuna> = lacunas
        .iter()
        .filter(|l| l.obrigatoria && !l.aceita)
        .collect();
    let mut conectores: Vec<&str> = Vec::new();
    for l in &abertas {
        if !conectores.contains(&l.item.validador.as_str()) {
            conectores.push(&l.item.validador);
        }
    }
    if conectores.is_empty() {
        return None;
    }
    let mut linha = t(
        idioma,
        &msg::report_coverage_gap(conectores.join(", "), conectores.len() as u64),
    );
    let velha = msg::dependencies_database_too_old(0, "").chave();
    let falta_base = conectores.contains(&"dependencies")
        && (!bases_que_faltam(bases_antes, lacunas).is_empty()
            || abertas.iter().any(|l| l.item.motivo.chave() == velha));
    if falta_base {
        linha.push_str("; ");
        linha.push_str(&t(idioma, &msg::report_coverage_update_db()));
    }
    Some(linha)
}

pub(crate) fn ressalva(r: &Relatorio) -> String {
    let mut partes = Vec::new();
    if r.avaliacao.veredito == Veredito::Seguro {
        partes.push(t(r.idioma, &msg::report_caveat_scale(nome(&r.perfil))));
    }
    if r.perfil == Perfil::Poc {
        partes.push(t(r.idioma, &msg::report_caveat_poc()));
    }
    partes.join("; ")
}

fn ordem_categoria(c: Categoria) -> u8 {
    match c {
        Categoria::Seguranca => 0,
        Categoria::Publicacao => 1,
        Categoria::Administrativa => 2,
    }
}

pub(crate) const CATEGORIAS: [Categoria; 3] = [
    Categoria::Seguranca,
    Categoria::Publicacao,
    Categoria::Administrativa,
];

/// Críticas ordenadas: categoria, nível (maior primeiro), regra, arquivo, linha.
pub(crate) fn criticas_ordenadas(r: &Relatorio) -> Vec<&CriticaAvaliada> {
    let mut v: Vec<&CriticaAvaliada> = r.avaliacao.criticas.iter().collect();
    v.sort_by(|a, b| {
        ordem_categoria(a.categoria)
            .cmp(&ordem_categoria(b.categoria))
            .then(b.nivel.cmp(&a.nivel))
            .then(a.critica.regra.cmp(&b.critica.regra))
            .then(a.critica.local.arquivo.cmp(&b.critica.local.arquivo))
            .then(a.critica.local.linha.cmp(&b.critica.local.linha))
    });
    v
}

/// A linha do resumo sobre os achados que o contexto liberou, ou `None` se não há nenhum.
pub(crate) fn linha_sem_bloqueio(r: &Relatorio) -> Option<String> {
    let n = r
        .avaliacao
        .criticas
        .iter()
        .filter(|c| c.liberada_pelo_contexto)
        .count() as u64;
    (n > 0).then(|| t(r.idioma, &msg::report_non_blocking_summary(n)))
}

/// A linha que explica o `reason_code` de um achado; o de teste tem a própria (`liberada_pelo_contexto`).
pub(crate) fn nota_do_motivo(r: &Relatorio, c: &CriticaAvaliada) -> Option<String> {
    let m = match c.motivo? {
        MotivoAjuste::ContextoDeTeste => return None,
        MotivoAjuste::RepositorioPrivado => msg::report_finding_private_agent(),
        MotivoAjuste::HistoricoArquivoPresente => msg::report_finding_history_file_in_tree(),
        MotivoAjuste::HistoricoArquivoRemovido => msg::report_finding_history_file_removed(),
        MotivoAjuste::ReferenciaDeAmbiente => msg::report_finding_env_reference(),
        MotivoAjuste::CaminhoSemUsuario => msg::report_finding_drive_path(),
        MotivoAjuste::EmailDescartavelEmTeste => msg::report_finding_disposable_email(),
        MotivoAjuste::InterpolacaoSqlConstante => msg::report_finding_sql_constant(),
        MotivoAjuste::HtmlConstante => msg::report_finding_html_constant(),
    };
    Some(t(r.idioma, &m))
}

/// `(tipo, tipo_que_teria)` de uma crítica.
pub(crate) fn tipo_de(e: &EstadoCritica) -> (&'static str, Option<&'static str>) {
    fn t(t: Tipo) -> &'static str {
        match t {
            Tipo::Erro => "error",
            Tipo::Aviso => "warning",
            Tipo::Info => "info",
        }
    }
    match e {
        EstadoCritica::Ativa(x) => (t(*x), None),
        EstadoCritica::Aceita { tipo_que_teria, .. } => ("accepted", Some(t(*tipo_que_teria))),
        EstadoCritica::Permitida { tipo_que_teria } => ("allowed", Some(t(*tipo_que_teria))),
    }
}

pub(crate) fn waiver_da<'a>(r: &'a Relatorio, c: &CriticaAvaliada) -> Option<&'a Waiver> {
    match c.estado {
        EstadoCritica::Aceita { waiver, .. } => r.config.waivers.get(waiver),
        _ => None,
    }
}

pub(crate) fn waivers_ativos(r: &Relatorio) -> Vec<&Waiver> {
    r.avaliacao
        .waivers_ativos
        .iter()
        .filter_map(|&i| r.config.waivers.get(i))
        .collect()
}

/// Os campos de um waiver no JSON. `host` e `finding` só saem bem formados.
pub(crate) fn waiver_em_json(w: &Waiver) -> serde_json::Value {
    serde_json::json!({
        "id": w.id,
        "reason": w.motivo,
        "author": w.autor,
        "expires_on": expira_str(w),
        "package": w.pacote,
        "vulnerability": w.vulnerabilidade,
        "host": w.host.as_deref().and_then(host_do_waiver),
        "finding": w.achado.as_deref().and_then(achado_do_waiver),
        "approved_on": w.aprovado_em.map(|d| d.to_string()),
    })
}

/// `finding` e `approved_on` de um waiver, para juntar à descrição dele; vazio sem os dois. `f` escapa
/// cada valor.
pub(crate) fn notas_de_aprovacao(idioma: Idioma, w: &Waiver, f: impl Fn(&str) -> String) -> String {
    let mut s = String::new();
    if let Some(a) = w.achado.as_deref().and_then(achado_do_waiver) {
        s.push_str(&format!(
            " ({})",
            t(idioma, &msg::report_waiver_finding(f(a)))
        ));
    }
    if let Some(d) = w.aprovado_em {
        let m = msg::report_waiver_approved_on(d.to_string());
        s.push_str(&format!(" ({})", t(idioma, &m)));
    }
    s
}

pub(crate) fn agentes_usados(r: &Relatorio) -> Vec<&AgentePermitido> {
    r.avaliacao
        .permitidos
        .iter()
        .filter_map(|&i| r.config.agentes_permitidos.get(i))
        .collect()
}

pub(crate) fn alcance_str(a: &AlcanceWaiver) -> String {
    match a {
        AlcanceWaiver::Arquivo { arquivo, linha, .. } => match linha {
            Some(l) => format!("file:{arquivo}:{l}"),
            None => format!("file:{arquivo}"),
        },
        AlcanceWaiver::Github => "github".to_string(),
        AlcanceWaiver::Pasta(p) => format!("folder:{p}"),
        AlcanceWaiver::Repositorio => "repository".to_string(),
    }
}

pub(crate) fn expira_str(w: &Waiver) -> Option<String> {
    w.expira_em.map(|d| d.to_string())
}

/// Onde está o achado, em uma linha.
pub(crate) fn local_str(c: &CriticaAvaliada) -> String {
    let l = &c.critica.local;
    let mut s = match (&l.arquivo, l.linha) {
        (Some(a), Some(n)) => format!("{a}:{n}"),
        (Some(a), None) => a.clone(),
        (None, _) => nome(&l.grupo),
    };
    if let Some(commit) = &l.commit {
        let curto: String = commit.chars().take(8).collect();
        s.push_str(&format!(" @{curto}"));
    }
    s
}

/// `(estado, motivo)` de um validador. O motivo só existe em `not_verified` e `skipped`.
pub(crate) fn estado_validador(e: &EstadoValidador) -> (&'static str, Option<&Msg>) {
    match e {
        EstadoValidador::Ok => ("ok", None),
        EstadoValidador::ComCriticas => ("has_findings", None),
        EstadoValidador::NaoVerificado(nv) => ("not_verified", Some(&nv.motivo)),
        EstadoValidador::Pulado(m) => ("skipped", Some(m)),
    }
}

/// A palavra do estado de um validador para o texto e o Markdown (o JSON traz `estado_validador`).
pub(crate) fn nome_estado_validador(e: &EstadoValidador) -> Msg {
    match e {
        EstadoValidador::Ok => msg::report_validator_status_ok(),
        EstadoValidador::ComCriticas => msg::report_validator_status_has_findings(),
        EstadoValidador::NaoVerificado(_) => msg::report_validator_status_not_verified(),
        EstadoValidador::Pulado(_) => msg::report_validator_status_skipped(),
    }
}

/// Texto em uma linha (evidência e afins), sem quebrar a saída.
///
/// Também neutraliza caracteres de controle (ESC, CR, LF…), para que nome de arquivo ou texto de
/// validador não injete sequências de terminal nem quebre o Markdown. É o único caminho do texto
/// vindo do repositório avaliado até as saídas de texto e Markdown.
pub fn uma_linha(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect()
}

/// `true` se algum validador deixou algo de fora da própria varredura.
pub(crate) fn algum_validador_com_fora(r: &Relatorio) -> bool {
    r.resultados.iter().any(|v| !v.cobertura.fora.is_empty())
}

const MAX_CAMINHOS_LISTADOS: usize = 20;

/// Primeiros caminhos de um ignorado e o resto como contagem.
pub(crate) fn caminhos_listados(i: &Ignorado) -> (&[String], usize) {
    let n = i.caminhos.len().min(MAX_CAMINHOS_LISTADOS);
    (&i.caminhos[..n], i.caminhos.len() - n)
}
