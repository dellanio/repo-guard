//! Conector `android-artifact` (§4.4 do desenho): lê o APK ou AAB publicado, em Rust e sem Java, e
//! aponta certificado de debug, `debuggable`, `allowBackup`, APK sem assinatura v2/v3, artefato
//! defasado e, em público, Releases antigos inseguros.
//!
//! Fontes: arquivos (`repoguard artifact check`), o último Release do GitHub (`scan --github` numa
//! stack Android e `artifact check --github`) ou nenhuma (o `scan` offline). A coleta (listar, baixar,
//! ler e verificar) acontece uma vez, no `aplica`, para que "nenhum artefato" possa sair como `pulado`
//! em `poc`/`standard` e como `not_verified` em `production`. Os downloads vão para a pasta temporária
//! do orquestrador ([`releases::DonoDaArea`]), que a apaga depois que o validador volta ou estoura o
//! tempo; cada arquivo também é apagado logo depois de lido.

pub mod apksigner;
pub mod artefato;
pub mod assinatura;
pub mod axml;
pub mod comando;
pub mod der;
pub mod manifesto;
pub mod proto;
pub mod releases;
pub mod versao;

use crate::validador::requisitos_com;
pub use apksigner::ResultadoApksigner;
use artefato::{Leitura, MAX_ARQUIVO, Parte, Tipo, ler_arquivo};
use manifesto::Campo;
use releases::{AreaDeDownload, FonteGithub, Release};
use versao::{Defasagem, VersaoCodigo, comparar, versao_do_codigo};

use crate::conectores::github::api::Api;
use crate::escopo::Escopo;
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Perfil, Texto, Visibilidade,
};
use crate::stack::Stack;
use crate::validador::{Contexto, SaidaValidador, Validador};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

pub const ID: &str = "android-artifact";

/// Teto de bytes baixados numa execução.
pub const MAX_DOWNLOAD_TOTAL: u64 = 1 << 30;

/// Por que uma leitura parou. O texto é um código técnico em inglês (`"der: length past end"`), que
/// entra como argumento da mensagem do relatório.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Falha {
    /// Os bytes não seguem o formato.
    Malformado(&'static str),
    /// Passou de um limite de tamanho, quantidade ou trabalho.
    Limite(&'static str),
    /// Forma válida que este leitor não trata (ZIP64, por exemplo).
    NaoSuportado(&'static str),
}

impl From<crate::zip_seguro::ErroZip> for Falha {
    fn from(e: crate::zip_seguro::ErroZip) -> Falha {
        use crate::zip_seguro::ErroZip;
        match e {
            ErroZip::Malformado(d) => Falha::Malformado(d),
            ErroZip::Limite(d) => Falha::Limite(d),
            ErroZip::NaoSuportado(d) => Falha::NaoSuportado(d),
        }
    }
}

impl Falha {
    fn detalhe(self) -> &'static str {
        match self {
            Falha::Malformado(d) | Falha::Limite(d) | Falha::NaoSuportado(d) => d,
        }
    }
}

/// Um artefato local pedido no `artifact check`.
#[derive(Clone, Debug)]
pub struct Entrada {
    /// Caminho absoluto.
    pub caminho: PathBuf,
    /// Como aparece no relatório: só o nome do arquivo (o caminho pode ter o nome da pessoa).
    pub nome: String,
    pub tipo: Tipo,
}

impl Entrada {
    /// Confere a extensão (`.apk` ou `.aab`) e que o arquivo existe.
    pub fn do_caminho(caminho: &Path) -> Result<Entrada, Msg> {
        let nome = caminho
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let tipo = Tipo::do_nome(&nome)
            .ok_or_else(|| msg::android_artifact_cli_bad_extension(caminho.display()))?;
        if !caminho.is_file() {
            return Err(msg::android_artifact_cli_missing_file(caminho.display()));
        }
        let caminho = std::path::absolute(caminho)
            .map_err(|_| msg::android_artifact_cli_missing_file(caminho.display()))?;
        Ok(Entrada {
            caminho,
            nome,
            tipo,
        })
    }
}

/// Quem verifica a assinatura de um `.apk` (o `apksigner`, ou um falso nos testes).
pub type Verificador = Arc<dyn Fn(&Path) -> ResultadoApksigner + Send + Sync>;

fn verificador_real() -> Verificador {
    Arc::new(|apk: &Path| match apksigner::localizar() {
        Some(c) => apksigner::verificar(&c, apk),
        None => ResultadoApksigner::Ausente,
    })
}

/// Um artefato lido, com a origem.
struct Avaliado {
    /// Nome no relatório: o arquivo, ou `<tag>/<asset>`.
    nome: String,
    leitura: Leitura,
    verificacao: ResultadoApksigner,
    release: Option<Release>,
}

/// O que a coleta juntou.
#[derive(Default)]
struct Coleta {
    /// `aplica` devolve `false` com este motivo.
    pulado: Option<Msg>,
    /// Falha que impede o validador inteiro.
    erro: Option<Msg>,
    /// Sem artefato para avaliar: o motivo (vira `not_verified` em `production`).
    sem_artefato: Option<Msg>,
    /// Artefatos que havia para avaliar (arquivos pedidos e assets do último Release), lidos ou não.
    tentados: usize,
    atuais: Vec<Avaliado>,
    /// Releases antigos (só em público), cada um com os artefatos lidos.
    antigos: Vec<(Release, Vec<Avaliado>)>,
    nao_verificados: Vec<NaoVerificado>,
}

/// O validador `android-artifact`.
pub struct AndroidArtifact {
    arquivos: Vec<Entrada>,
    github: Option<FonteGithub>,
    /// No `scan`, só roda com a stack Android; no `artifact check`, sempre.
    exige_stack: bool,
    verificador: Verificador,
    coleta: OnceLock<Coleta>,
}

impl AndroidArtifact {
    /// A instância do `scan` offline: sem fonte, só numa stack Android.
    pub fn padrao() -> Self {
        Self {
            arquivos: vec![],
            github: None,
            exige_stack: true,
            verificador: verificador_real(),
            coleta: OnceLock::new(),
        }
    }

    /// A instância do `artifact check`: estes arquivos, em qualquer pasta.
    pub fn de_arquivos(arquivos: Vec<Entrada>) -> Self {
        Self {
            arquivos,
            exige_stack: false,
            ..Self::padrao()
        }
    }

    /// Acrescenta o último Release (e, em público, os N mais recentes) do GitHub.
    pub fn com_github(mut self, fonte: FonteGithub) -> Self {
        self.github = Some(fonte);
        self
    }

    pub fn com_verificador(mut self, v: Verificador) -> Self {
        self.verificador = v;
        self
    }

    fn coletar(&self, ctx: &Contexto) -> &Coleta {
        self.coleta.get_or_init(|| {
            let mut c = Coleta::default();
            if self.exige_stack && !ctx.stacks.contains(&Stack::Android) {
                c.pulado = Some(msg::android_artifact_not_android());
                return c;
            }
            c.tentados = self.arquivos.len();
            for e in &self.arquivos {
                let leitura = ler_arquivo(&e.caminho, e.tipo);
                let verificacao = self.verificar(e.tipo, &e.caminho, &leitura);
                c.atuais.push(Avaliado {
                    nome: e.nome.clone(),
                    leitura,
                    verificacao,
                    release: None,
                });
            }
            if let Some(g) = &self.github {
                self.coletar_github(g, ctx, &mut c);
            }
            if c.erro.is_none() && c.tentados == 0 {
                let motivo = c
                    .sem_artefato
                    .clone()
                    .unwrap_or_else(msg::android_artifact_no_artifact);
                if ctx.perfil == Perfil::Producao {
                    c.sem_artefato = Some(motivo);
                } else {
                    c.pulado = Some(motivo);
                }
            } else {
                // Há artefato (de outra fonte, ou ilegível): o "nenhum artefato" não vale.
                c.sem_artefato = None;
            }
            c
        })
    }

    /// O `apksigner` em todo `.apk` com alguma assinatura (v1, v2 ou v3), mesmo quando nenhum certificado
    /// pôde ser extraído: é ele quem decide se uma assinatura que este leitor não entendeu vale.
    fn verificar(&self, tipo: Tipo, caminho: &Path, l: &Leitura) -> ResultadoApksigner {
        if tipo != Tipo::Apk || !(l.v1 || l.v2 || l.v3) {
            return ResultadoApksigner::Ausente;
        }
        (self.verificador)(caminho)
    }

    fn coletar_github(&self, g: &FonteGithub, ctx: &Contexto, c: &mut Coleta) {
        let api = Api::new(g.cliente.as_ref(), g.token.as_ref());
        if let Err(m) = releases::conferir_repositorio(&api, &g.alvo) {
            c.erro = Some(m);
            return;
        }
        let ultimo = match releases::ler_ultimo(&api, &g.alvo) {
            Ok(r) => r,
            Err(m) => {
                c.erro = Some(m);
                return;
            }
        };
        // Em público, os N mais recentes (pré-releases incluídos) são lidos sempre, tenha ou não o
        // último um artefato, e mesmo sem "latest" (repositório só com pré-releases).
        let mut antigos: Vec<Release> = Vec::new();
        let mut lista_lida = false;
        if ctx.visibilidade == Visibilidade::Publica {
            match releases::ler_recentes(&api, &g.alvo, ctx.config.releases_publicos) {
                Ok(lista) => {
                    lista_lida = true;
                    antigos = lista
                        .into_iter()
                        .filter(|r| ultimo.as_ref().is_none_or(|u| u.id != r.id))
                        .collect();
                }
                Err(m) => c.nao_verificados.push(nv(
                    Texto::Msg(msg::android_artifact_old_releases()),
                    m,
                    msg::android_artifact_fix_releases(),
                )),
            }
        }
        let n_ultimo = ultimo.as_ref().map_or(0, |u| u.assets.len());
        let n_antigos: usize = antigos.iter().map(|r| r.assets.len()).sum();
        c.tentados += n_ultimo + n_antigos;
        if n_ultimo + n_antigos == 0 {
            c.sem_artefato = Some(match &ultimo {
                Some(u) => msg::android_artifact_no_asset(&u.tag),
                None if lista_lida && !antigos.is_empty() => {
                    msg::android_artifact_no_asset(&antigos[0].tag)
                }
                None => msg::android_artifact_no_release(&g.alvo),
            });
            return;
        }
        let Some(area) = &g.area else {
            c.erro = Some(msg::android_artifact_download_failed(
                "cannot create a temporary folder",
            ));
            return;
        };
        let mut baixa = Baixa {
            fonte: g,
            area,
            n: 0,
            orcamento: MAX_DOWNLOAD_TOTAL,
        };
        if let Some(u) = &ultimo {
            let atuais = self.baixar_release(&mut baixa, u, c, true);
            c.atuais.extend(atuais);
        }
        for r in antigos {
            let lidos = self.baixar_release(&mut baixa, &r, c, false);
            c.antigos.push((r, lidos));
        }
    }

    /// Baixa e lê os assets de um Release. Só os do último passam pelo `apksigner`.
    fn baixar_release(
        &self,
        b: &mut Baixa<'_>,
        r: &Release,
        c: &mut Coleta,
        verificar: bool,
    ) -> Vec<Avaliado> {
        let mut lidos = Vec::new();
        for a in &r.assets {
            if b.area.cancelada() {
                break;
            }
            let nome = format!("{}/{}", r.tag, a.nome);
            let pular = |c: &mut Coleta, m: Msg| {
                c.nao_verificados.push(nv(
                    Texto::literal(&nome),
                    m,
                    msg::android_artifact_fix_download(),
                ))
            };
            if a.tamanho > MAX_ARQUIVO {
                pular(c, msg::android_artifact_too_large(MAX_ARQUIVO >> 20));
                continue;
            }
            if a.tamanho > b.orcamento {
                pular(
                    c,
                    msg::android_artifact_total_limit(MAX_DOWNLOAD_TOTAL >> 20),
                );
                continue;
            }
            b.n += 1;
            let ext = match a.tipo {
                Tipo::Apk => "apk",
                Tipo::Aab => "aab",
            };
            let destino = b.area.pasta.join(format!("{}.{ext}", b.n));
            let caminho = format!("/repos/{}/releases/assets/{}", b.fonte.alvo, a.id);
            let limite = MAX_ARQUIVO.min(b.orcamento);
            match b.fonte.cliente.baixar(
                &caminho,
                b.fonte.token.as_ref(),
                &destino,
                limite,
                &b.area.cancelar,
            ) {
                Ok(bytes) => {
                    b.orcamento = b.orcamento.saturating_sub(bytes);
                    let leitura = ler_arquivo(&destino, a.tipo);
                    let verificacao = if verificar && !b.area.cancelada() {
                        self.verificar(a.tipo, &destino, &leitura)
                    } else {
                        ResultadoApksigner::Ausente
                    };
                    // O `apksigner` acabou ou foi morto pelo tempo-limite; no Windows o arquivo pode
                    // ficar preso por um instante.
                    releases::apagar_com_tentativas(&destino, 40);
                    if b.area.cancelada() {
                        // O orquestrador já desistiu de esperar: a pasta sai daqui.
                        releases::apagar_com_tentativas(&b.area.pasta, 40);
                    }
                    lidos.push(Avaliado {
                        nome,
                        leitura,
                        verificacao,
                        release: Some(r.clone()),
                    });
                }
                Err(e) => {
                    releases::apagar_com_tentativas(&destino, 40);
                    pular(c, releases::motivo_do_download(e, limite >> 20));
                }
            }
        }
        lidos
    }
}

/// Estado dos downloads de uma coleta.
struct Baixa<'a> {
    fonte: &'a FonteGithub,
    area: &'a AreaDeDownload,
    /// Contador para o nome do arquivo temporário (nunca o nome do asset).
    n: usize,
    /// Bytes que ainda podem ser baixados.
    orcamento: u64,
}

fn nv(o_que: Texto, motivo: Msg, como_resolver: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que,
        motivo,
        como_resolver,
    }
}

fn nome_da_parte(p: Parte) -> &'static str {
    match p {
        Parte::Arquivo => "file",
        Parte::Manifesto => "manifest",
        Parte::Assinatura => "signing block",
        Parte::Certificado => "certificate",
    }
}

fn critica(regra: &str, arquivo: &str, evidencia: Msg) -> Critica {
    Critica {
        regra: regra.to_string(),
        nivel_origem: None,
        local: Local {
            grupo: Grupo::Artefato,
            arquivo: Some(arquivo.to_string()),
            linha: None,
            commit: None,
        },
        evidencia: Evidencia::msg(evidencia),
        ferramenta: "repo-guard".to_string(),
        ajuste: Default::default(),
    }
}

/// Data `AAAA-MM-DD` de um `published_at` RFC 3339.
fn data_do_release(r: &Release) -> Option<String> {
    let p = r.publicado_em.as_deref()?;
    chrono::DateTime::parse_from_rfc3339(p)
        .ok()
        .map(|d| d.naive_utc().date().to_string())
}

/// Problemas que tornam um Release antigo inseguro: `debuggable` e certificado de debug.
fn problemas_antigos(l: &Leitura) -> Vec<&'static str> {
    let mut v = Vec::new();
    if l.manifesto
        .as_ref()
        .is_some_and(|m| m.debuggable == Campo::Valor(true))
    {
        v.push("debuggable");
    }
    if l.certificados.iter().any(|c| c.e_debug()) {
        v.push("CN=Android Debug");
    }
    v
}

impl Validador for AndroidArtifact {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, ctx: &Contexto) -> bool {
        self.coletar(ctx).pulado.is_none()
    }

    fn motivo_nao_aplica(&self) -> Msg {
        self.coleta
            .get()
            .and_then(|c| c.pulado.clone())
            .unwrap_or_else(msg::validator_not_applicable)
    }

    fn conferir_requisitos(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let c = self.coletar(ctx);
        match c.erro.as_ref().or(c.sem_artefato.as_ref()) {
            Some(m) => Err(m.clone()),
            None => Ok(requisitos_com(c.nao_verificados.clone())),
        }
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let c = self.coletar(ctx);
        if let Some(e) = &c.erro {
            return Err(e.clone());
        }
        if let Some(m) = &c.sem_artefato {
            return Err(m.clone());
        }
        let mut s = SaidaValidador {
            nao_verificados: c.nao_verificados.clone(),
            ..Default::default()
        };
        let codigo = versao_do_codigo(&ctx.escopo);
        let head = crate::escopo::data_do_head(&ctx.escopo.raiz);
        for a in &c.atuais {
            avaliar(a, codigo.as_ref(), head.as_deref(), &mut s);
        }
        for (r, lidos) in &c.antigos {
            let mut problemas: Vec<&str> = Vec::new();
            let mut assets: Vec<&str> = Vec::new();
            for a in lidos {
                registrar_falhas(a, &mut s);
                if a.leitura.leu_algo() {
                    s.cobertura.itens_varridos += 1;
                }
                let p = problemas_antigos(&a.leitura);
                if !p.is_empty() {
                    assets.push(a.nome.rsplit('/').next().unwrap_or(&a.nome));
                    for x in p {
                        if !problemas.contains(&x) {
                            problemas.push(x);
                        }
                    }
                }
            }
            if !problemas.is_empty() {
                s.criticas.push(critica(
                    "android-artifact.insecure-old-release",
                    &r.tag,
                    // Argumentos em ordem alfabética do marcador: assets, problems, tag.
                    msg::android_artifact_evidence_old_release(
                        assets.join(", "),
                        problemas.join(", "),
                        &r.tag,
                    ),
                ));
            }
        }
        Ok(s)
    }
}

fn registrar_falhas(a: &Avaliado, s: &mut SaidaValidador) {
    for (parte, f) in &a.leitura.falhas {
        s.nao_verificados.push(nv(
            Texto::literal(&a.nome),
            // Ordem alfabética do marcador: detail, part.
            msg::android_artifact_unreadable(f.detalhe(), nome_da_parte(*parte)),
            msg::android_artifact_fix_unreadable(),
        ));
    }
}

/// As regras de um artefato atual (local ou do último Release).
fn avaliar(
    a: &Avaliado,
    codigo: Option<&VersaoCodigo>,
    head: Option<&str>,
    s: &mut SaidaValidador,
) {
    let l = &a.leitura;
    registrar_falhas(a, s);
    if !l.leu_algo() {
        return;
    }
    s.cobertura.itens_varridos += 1;
    let nome = a.nome.as_str();
    let falhou = |p: Parte| l.falhas.iter().any(|(x, _)| *x == p);

    // Um certificado de debug em qualquer signatário de qualquer esquema.
    let debug: Vec<_> = l.certificados.iter().filter(|c| c.e_debug()).collect();
    if let Some(c) = debug.first() {
        let mut esquemas: Vec<&str> = Vec::new();
        for e in debug.iter().flat_map(|d| d.esquemas.iter()) {
            if !esquemas.contains(e) {
                esquemas.push(e);
            }
        }
        s.criticas.push(critica(
            "android-artifact.debug-certificate",
            nome,
            // Ordem alfabética do marcador: schemes, subject.
            msg::android_artifact_evidence_debug_certificate(
                esquemas.join(", "),
                c.subject_texto(),
            ),
        ));
    }
    if let Some(m) = &l.manifesto {
        match m.debuggable {
            Campo::Valor(true) => s.criticas.push(critica(
                "android-artifact.debuggable",
                nome,
                msg::android_artifact_evidence_debuggable(),
            )),
            Campo::Referencia(r) => s.nao_verificados.push(nv(
                Texto::literal(nome),
                msg::android_artifact_unresolved("debuggable", format!("{r:#010x}")),
                msg::android_artifact_fix_unresolved(),
            )),
            _ => {}
        }
        match m.allow_backup {
            Campo::Valor(true) => s.criticas.push(critica(
                "android-artifact.allow-backup",
                nome,
                msg::android_artifact_evidence_allow_backup(),
            )),
            Campo::Ausente => s.criticas.push(critica(
                "android-artifact.allow-backup",
                nome,
                msg::android_artifact_evidence_allow_backup_default(),
            )),
            Campo::Referencia(r) => s.nao_verificados.push(nv(
                Texto::literal(nome),
                msg::android_artifact_unresolved("allowBackup", format!("{r:#010x}")),
                msg::android_artifact_fix_unresolved(),
            )),
            Campo::Valor(false) => {}
        }
    }
    if l.tipo == Tipo::Apk
        && !l.v2
        && !l.v3
        && !falhou(Parte::Assinatura)
        && !falhou(Parte::Arquivo)
    {
        let ev = if l.v1 {
            msg::android_artifact_evidence_v1_only()
        } else {
            msg::android_artifact_evidence_unsigned()
        };
        s.criticas.push(critica(
            "android-artifact.missing-v2-v3-signature",
            nome,
            ev,
        ));
    }
    verificacao_criptografica(a, s);
    defasagem(a, codigo, head, s);
}

/// Sem `apksigner` (e sempre no `.aab`), o certificado foi lido mas a assinatura não foi conferida. Um
/// `.apk` só fica sem `not_verified` com ao menos um certificado lido e o `apksigner` aprovando, ou com o
/// `apksigner` aprovando quando nenhum certificado pôde ser extraído.
fn verificacao_criptografica(a: &Avaliado, s: &mut SaidaValidador) {
    let l = &a.leitura;
    let nome = a.nome.as_str();
    let item = |motivo: Msg, como: Msg| nv(Texto::literal(nome), motivo, como);
    // Falha já registrada na assinatura ou num certificado: o `not_verified` dela basta.
    let falhou = l
        .falhas
        .iter()
        .any(|(p, _)| matches!(p, Parte::Assinatura | Parte::Certificado));
    if l.tipo == Tipo::Aab {
        if !l.certificados.is_empty() {
            s.nao_verificados.push(item(
                msg::android_artifact_signature_not_verified(),
                msg::android_artifact_fix_aab_signature(),
            ));
        } else if !falhou {
            s.nao_verificados.push(item(
                msg::android_artifact_no_certificate(),
                msg::android_artifact_fix_aab_signature(),
            ));
        }
        return;
    }
    match &a.verificacao {
        ResultadoApksigner::Verificado => {}
        ResultadoApksigner::Ausente if l.certificados.is_empty() => {
            if !falhou {
                s.nao_verificados.push(item(
                    msg::android_artifact_no_certificate(),
                    msg::android_artifact_fix_apksigner(),
                ));
            }
        }
        ResultadoApksigner::Ausente => s.nao_verificados.push(item(
            msg::android_artifact_signature_not_verified(),
            msg::android_artifact_fix_apksigner(),
        )),
        ResultadoApksigner::Recusado(codigo) => s.nao_verificados.push(item(
            msg::android_artifact_apksigner_rejected(
                codigo.map_or_else(|| "-".to_string(), |c| c.to_string()),
            ),
            msg::android_artifact_fix_apksigner_rejected(),
        )),
        ResultadoApksigner::Falhou(e) => s.nao_verificados.push(item(
            msg::android_artifact_apksigner_failed(e),
            msg::android_artifact_fix_apksigner(),
        )),
    }
}

/// `outdated` só quando os dois lados têm versão; senão, uma nota em "fora da varredura".
fn defasagem(
    a: &Avaliado,
    codigo: Option<&VersaoCodigo>,
    head: Option<&str>,
    s: &mut SaidaValidador,
) {
    let Some(m) = &a.leitura.manifesto else {
        return;
    };
    let fora = |motivo: Msg| ItemFora {
        o_que: Texto::Msg(msg::android_artifact_staleness(&a.nome)),
        motivo,
    };
    let Some(cod) = codigo else {
        s.cobertura
            .fora
            .push(fora(msg::android_artifact_code_version_unknown()));
        return;
    };
    let art_codigo = m.version_code.valor().copied();
    let art_nome = m.version_name.valor().map(String::as_str);
    match comparar(art_codigo, art_nome, cod) {
        Defasagem::EmDia => {}
        Defasagem::Desconhecida => s
            .cobertura
            .fora
            .push(fora(msg::android_artifact_artifact_version_unknown())),
        Defasagem::Defasado { artefato, codigo } => {
            let release = a.release.as_ref().and_then(data_do_release);
            let ev = match (release, head) {
                // Ordem alfabética do marcador: artifact, code, file, head, release.
                (Some(r), Some(h)) => msg::android_artifact_evidence_outdated_dates(
                    artefato,
                    codigo,
                    &cod.arquivo,
                    h,
                    r,
                ),
                _ => msg::android_artifact_evidence_outdated(artefato, codigo, &cod.arquivo),
            };
            s.criticas
                .push(critica("android-artifact.outdated", &a.nome, ev));
        }
    }
}

/// No `scan --github`: troca a instância offline do conector pela que lê os Releases de `fonte`.
pub fn usar_github(validadores: &mut [Box<dyn Validador>], fonte: FonteGithub) {
    for v in validadores.iter_mut().filter(|v| v.id() == ID) {
        *v = Box::new(AndroidArtifact::padrao().com_github(fonte.clone()));
    }
}

/// O escopo para a defasagem no `artifact check`: o da pasta pedida, só se ela estiver num repositório
/// Git (sem Git, varrer a pasta inteira poderia ser a pasta pessoal).
pub fn escopo_do_codigo(pasta: &Path) -> Escopo {
    match crate::escopo::descobrir_raiz(pasta) {
        Ok(raiz) if raiz.join(".git").exists() => {
            crate::escopo::montar_escopo(pasta, &[]).unwrap_or_else(|_| Escopo::vazio(raiz))
        }
        Ok(raiz) => Escopo::vazio(raiz),
        Err(_) => Escopo::vazio(pasta.to_path_buf()),
    }
}
