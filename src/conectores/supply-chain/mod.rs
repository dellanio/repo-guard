//! Conector `supply-chain`: de onde vêm as dependências e se o que chega é conferido. Lê, sem rede e sem
//! executar nada, os lockfiles, os repositórios do Gradle, o Gradle Wrapper e os `package.json` da árvore
//! de trabalho (o histórico não é lido).
//!
//! A evidência é o host, a contagem e nomes de pacotes: a URL nunca sai daqui.

pub mod gradle;
mod gradle_mascara;
pub mod npm;
pub mod outros;
pub mod pacote;
mod pip;
mod pnpm;
mod yaml_pnpm;

use crate::conectores::dependencies::ecossistemas::{
    e_requirements, resolver_inclusao, rotulo_de_lockfile,
};
use crate::escopo::{Escopo, LIMITE_BLOB_BYTES};
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use pacote::{Ecossistema, Lido, Pacote, Pares, Prazo, Via, casa_de_git, decodificar, oficial};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::time::{Duration, Instant};

const ID: &str = "supply-chain";
const INSEGURA: &str = "supply-chain.insecure-source";
const DESCONHECIDA: &str = "supply-chain.unknown-source";
const GIT_SOLTO: &str = "supply-chain.unpinned-git";
const SEM_HASH: &str = "supply-chain.missing-integrity";
const WRAPPER: &str = "supply-chain.wrapper-unverified";
const SCRIPT: &str = "supply-chain.install-script";

/// Achados de uma regra num host só (ou sem host).
const LIMITE_POR_REGRA: usize = 200;
/// Hosts diferentes com achado numa regra.
const LIMITE_DE_HOSTS: usize = 200;
/// Um lockfile real passa fácil do limite geral de leitura.
const LIMITE_LOCKFILE: u64 = 32 << 20;
/// Nomes listados na evidência de scripts de instalação.
const MAX_NOMES: usize = 20;
/// De onde o Gradle publica as distribuições.
const HOSTS_DO_WRAPPER: &[&str] = &["services.gradle.org", "downloads.gradle.org"];
/// Prazo do conector, abaixo dos 120 s do executor, que descarta tudo o que um conector achou quando ele
/// não termina.
const ORCAMENTO: Duration = Duration::from_secs(100);
const WRAPPER_PROPERTIES: &str = "gradle/wrapper/gradle-wrapper.properties";

pub struct CadeiaDeSuprimentos;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tipo {
    Npm,
    Pnpm,
    Cargo,
    Composer,
    Pip,
    Gradle,
    Wrapper,
    PackageJson,
    /// Lockfile que este conector não lê.
    SemLeitor,
}

fn tipo(caminho: &str) -> Option<Tipo> {
    let base = caminho.rsplit('/').next().unwrap_or(caminho);
    Some(match base {
        "package-lock.json" | "npm-shrinkwrap.json" => Tipo::Npm,
        "pnpm-lock.yaml" => Tipo::Pnpm,
        "Cargo.lock" => Tipo::Cargo,
        "composer.lock" => Tipo::Composer,
        // Também os de `build-logic` e os que outro inclui com `apply from`.
        _ if base.ends_with(".gradle") || base.ends_with(".gradle.kts") => Tipo::Gradle,
        "package.json" if !caminho.split('/').any(|p| p == "node_modules") => Tipo::PackageJson,
        _ if caminho == WRAPPER_PROPERTIES
            || caminho.ends_with(&format!("/{WRAPPER_PROPERTIES}")) =>
        {
            Tipo::Wrapper
        }
        _ if e_requirements(caminho) => Tipo::Pip,
        _ if rotulo_de_lockfile(caminho).is_some() => Tipo::SemLeitor,
        _ => return None,
    })
}

fn arquivos(escopo: &Escopo) -> impl Iterator<Item = (Grupo, &String)> {
    let rastreados = escopo.rastreados.iter().map(|c| (Grupo::Rastreado, c));
    let outros = escopo
        .nao_rastreados
        .iter()
        .map(|c| (Grupo::NaoRastreado, c));
    rastreados.chain(outros)
}

/// Por que um arquivo não foi lido.
enum NaoLido {
    Ilegivel,
    Grande,
}

fn ler(escopo: &Escopo, caminho: &str, limite: u64) -> Result<Vec<u8>, NaoLido> {
    let (arquivo, tamanho) = escopo.abrir(caminho).ok_or(NaoLido::Ilegivel)?;
    if tamanho > limite {
        return Err(NaoLido::Grande);
    }
    let mut bytes = Vec::new();
    arquivo
        .take(limite + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| NaoLido::Ilegivel)?;
    if bytes.len() as u64 > limite {
        return Err(NaoLido::Grande);
    }
    Ok(bytes)
}

/// O arquivo que está sendo julgado.
struct Onde<'a> {
    grupo: Grupo,
    caminho: &'a str,
}

#[derive(Default)]
struct Acumulador {
    saida: SaidaValidador,
    por_regra: HashMap<&'static str, HashMap<String, usize>>,
    excedente: u64,
    itens_varridos: u64,
    inclusoes_avisadas: HashSet<String>,
}

/// A evidência de um achado de um host; `?` é o host que não se conhece, sem waiver.
fn de_host(m: Msg, host: &str) -> Evidencia {
    if host == "?" {
        Evidencia::msg(m)
    } else {
        Evidencia::de_host(m, host)
    }
}

/// O que o leitor precisa saber além do próprio arquivo.
struct Projeto<'a> {
    escopo: &'a Escopo,
    existentes: HashSet<&'a str>,
}

impl Projeto<'_> {
    /// `true` se a pasta, relativa à do lockfile, tem um destes manifestos na árvore lida.
    fn tem_manifesto(&self, lockfile: &str, pasta: &str, nomes: &[&str]) -> bool {
        nomes.iter().any(|nome| {
            resolver_inclusao(lockfile, &format!("{pasta}/{nome}"))
                .is_some_and(|c| self.existentes.contains(c.as_str()))
        })
    }
}

impl Acumulador {
    /// Todo host guarda os seus primeiros achados: um waiver de um host não esconde o que veio depois em
    /// outro. O que passa dos tetos sai como não verificado.
    fn achado(
        &mut self,
        regra: &'static str,
        onde: &Onde,
        linha: Option<u32>,
        evidencia: Evidencia,
    ) {
        let hosts = self.por_regra.entry(regra).or_default();
        let host = evidencia.do_host().unwrap_or("");
        let com_folga = hosts.len() < LIMITE_DE_HOSTS;
        let cheio = match hosts.get_mut(host) {
            Some(n) if *n < LIMITE_POR_REGRA => {
                *n += 1;
                false
            }
            Some(_) => true,
            None if com_folga => {
                hosts.insert(host.to_string(), 1);
                false
            }
            None => true,
        };
        if cheio {
            self.excedente += 1;
            return;
        }
        self.saida.criticas.push(Critica {
            regra: regra.to_string(),
            nivel_origem: None,
            local: Local {
                grupo: onde.grupo,
                arquivo: Some(onde.caminho.to_string()),
                linha,
                commit: None,
            },
            evidencia,
            ferramenta: "repo-guard".to_string(),
            ajuste: Default::default(),
        });
    }

    fn nao_verificado(&mut self, o_que: impl Into<String>, motivo: Msg, como_resolver: Msg) {
        self.saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::literal(o_que),
            motivo,
            como_resolver,
        });
    }

    /// Um arquivo que não entrou na varredura.
    fn fora(&mut self, caminho: &str, motivo: Msg, como_resolver: Msg) {
        self.saida.cobertura.fora.push(ItemFora {
            o_que: Texto::literal(caminho),
            motivo: motivo.clone(),
        });
        self.nao_verificado(caminho, motivo, como_resolver);
    }

    /// Os pacotes de um lockfile: um achado por host nas origens, um por arquivo no resto.
    fn pacotes(&mut self, onde: &Onde, eco: Ecossistema, pacotes: &[Pacote]) {
        let mut inseguros: BTreeMap<&str, u64> = BTreeMap::new();
        let mut desconhecidos: BTreeMap<&str, u64> = BTreeMap::new();
        let mut soltos: BTreeMap<&str, u64> = BTreeMap::new();
        let mut alheios: BTreeMap<&str, u64> = BTreeMap::new();
        let mut scripts: BTreeSet<&str> = BTreeSet::new();
        let (mut sem_hash, mut sem_host) = (0u64, 0u64);
        for p in pacotes {
            if p.script == Some(true) {
                scripts.insert(&p.nome);
            }
            if p.via == Via::Local {
                continue;
            }
            let host = p.host.as_deref();
            // Sem `resolved` o npm não grava de onde veio; nas outras origens o host tem de existir.
            if host.is_none() && p.via != Via::Registro {
                sem_host += 1;
            }
            // Outro pacote no lugar deste não depende de onde veio: sai à parte, sem host para aceitar.
            if p.alheio {
                *alheios.entry(host.unwrap_or("?")).or_default() += 1;
            }
            if p.inseguro {
                *inseguros.entry(host.unwrap_or("?")).or_default() += 1;
            } else if let Some(h) = host {
                let desconhecido = match p.via {
                    Via::Registro | Via::Url => !oficial(eco, h),
                    // Um commit só identifica o código numa casa conhecida.
                    Via::Git { fixo } => fixo && !casa_de_git(h),
                    Via::Local => false,
                };
                if desconhecido {
                    *desconhecidos.entry(h).or_default() += 1;
                }
            }
            match p.via {
                Via::Git { fixo: false } => *soltos.entry(host.unwrap_or("?")).or_default() += 1,
                Via::Registro | Via::Url if !p.hash => sem_hash += 1,
                _ => {}
            }
        }
        for (host, n) in inseguros {
            self.achado(
                INSEGURA,
                onde,
                None,
                de_host(msg::supply_chain_evidence_insecure(n, host), host),
            );
        }
        for (host, n) in desconhecidos {
            self.achado(
                DESCONHECIDA,
                onde,
                None,
                de_host(msg::supply_chain_evidence_unknown(n, host), host),
            );
        }
        for (host, n) in alheios {
            // Sem `resolved` não há host a citar: só o nome diz que é outro pacote.
            let m = if host == "?" {
                msg::supply_chain_evidence_other_name(n)
            } else {
                msg::supply_chain_evidence_other_package(n, host)
            };
            self.achado(DESCONHECIDA, onde, None, Evidencia::msg(m));
        }
        for (host, n) in soltos {
            self.achado(
                GIT_SOLTO,
                onde,
                None,
                de_host(msg::supply_chain_evidence_unpinned(n, host), host),
            );
        }
        if sem_hash > 0 {
            self.achado(
                SEM_HASH,
                onde,
                None,
                Evidencia::msg(msg::supply_chain_evidence_missing(sem_hash)),
            );
        }
        if !scripts.is_empty() {
            let total = scripts.len() as u64;
            let nomes: Vec<&str> = scripts.into_iter().take(MAX_NOMES).collect();
            let resto = total - nomes.len() as u64;
            let nomes = nomes.join(", ");
            let evidencia = if resto == 0 {
                msg::supply_chain_evidence_scripts(total, nomes)
            } else {
                msg::supply_chain_evidence_scripts_more(total, nomes, resto)
            };
            self.achado(SCRIPT, onde, None, Evidencia::msg(evidencia));
        }
        if sem_host > 0 {
            self.nao_verificado(
                onde.caminho,
                msg::supply_chain_unknown_host(sem_host),
                msg::supply_chain_fix_read_by_hand(),
            );
        }
    }

    fn lockfile(&mut self, onde: &Onde, eco: Ecossistema, lido: Result<Lido, Msg>) {
        match lido {
            Ok(lido) => {
                // O que foi lido vale mesmo quando outra parte do arquivo não foi entendida.
                self.pacotes(onde, eco, &lido.pacotes);
                if !lido.apelidos.is_empty() {
                    let total = lido.apelidos.len() as u64;
                    let nomes: Vec<&str> = lido
                        .apelidos
                        .iter()
                        .take(MAX_NOMES)
                        .map(String::as_str)
                        .collect();
                    let resto = total - nomes.len() as u64;
                    let nomes = nomes.join(", ");
                    let motivo = if resto == 0 {
                        msg::supply_chain_aliases_to_check(total, nomes)
                    } else {
                        msg::supply_chain_aliases_to_check_more(total, nomes, resto)
                    };
                    self.saida.conferir_a_mao.push(ConferirAMao {
                        validador: ID.to_string(),
                        o_que: Texto::literal(onde.caminho),
                        motivo,
                        arquivo: Some(onde.caminho.to_string()),
                        linha: None,
                    });
                }
                if !lido.mudou_de_casa.is_empty() {
                    let total = lido.mudou_de_casa.len() as u64;
                    let mut nomes = lido.mudou_de_casa;
                    nomes.truncate(MAX_NOMES);
                    self.saida.conferir_a_mao.push(ConferirAMao {
                        validador: ID.to_string(),
                        o_que: Texto::literal(onde.caminho),
                        motivo: msg::supply_chain_dist_and_source_differ(total, nomes.join(", ")),
                        arquivo: Some(onde.caminho.to_string()),
                        linha: None,
                    });
                }
                if lido.sem_verificacao > 0 {
                    let m = msg::supply_chain_evidence_no_verification(lido.sem_verificacao);
                    self.achado(INSEGURA, onde, None, Evidencia::msg(m));
                }
                if lido.duvidas.is_empty() {
                    self.itens_varridos += 1;
                }
                for motivo in lido.duvidas {
                    self.fora(onde.caminho, motivo, msg::supply_chain_fix_lockfile());
                }
            }
            Err(motivo) => self.fora(onde.caminho, motivo, msg::supply_chain_fix_lockfile()),
        }
    }

    fn gradle(&mut self, onde: &Onde, texto: &str, prazo: Prazo) {
        let Some(lido) = gradle::analisar(texto, onde.caminho.ends_with(".kts"), prazo) else {
            self.fora(
                onde.caminho,
                msg::supply_chain_gradle_too_complex(),
                msg::supply_chain_fix_read_by_hand(),
            );
            return;
        };
        if lido.parou {
            self.fora(
                onde.caminho,
                msg::supply_chain_stopped_in_file(),
                msg::supply_chain_fix_time_up(),
            );
        } else {
            self.itens_varridos += 1;
        }
        for r in lido.repositorios {
            let linha = Some(r.linha);
            match &r.host {
                Some(h) if r.inseguro => {
                    let m = if r.script {
                        msg::supply_chain_evidence_script_insecure(h)
                    } else {
                        msg::supply_chain_evidence_repo_insecure(h)
                    };
                    self.achado(INSEGURA, onde, linha, de_host(m, h));
                }
                Some(h) if !oficial(Ecossistema::Maven, h) => {
                    let m = if r.script {
                        msg::supply_chain_evidence_script_unknown(h)
                    } else {
                        msg::supply_chain_evidence_repo_unknown(h)
                    };
                    self.achado(DESCONHECIDA, onde, linha, de_host(m, h));
                }
                Some(_) => {}
                None => {
                    if r.inseguro {
                        self.achado(
                            INSEGURA,
                            onde,
                            linha,
                            Evidencia::msg(msg::supply_chain_evidence_repo_insecure_unnamed()),
                        );
                    }
                    let motivo = if r.fora_de_alcance {
                        msg::supply_chain_gradle_address_not_read()
                    } else if r.script {
                        msg::supply_chain_gradle_script_unknown()
                    } else {
                        msg::supply_chain_gradle_url_unknown()
                    };
                    self.nao_verificado(
                        format!("{}:{}", onde.caminho, r.linha),
                        motivo,
                        msg::supply_chain_fix_gradle(),
                    );
                }
            }
        }
    }

    fn wrapper(&mut self, onde: &Onde, texto: &str) {
        let w = match gradle::ler_wrapper(texto) {
            Ok(w) => w,
            Err(motivo) => {
                self.fora(onde.caminho, motivo, msg::supply_chain_fix_read_by_hand());
                return;
            }
        };
        self.itens_varridos += 1;
        let host = w.host.as_deref();
        if w.inseguro {
            self.achado(
                INSEGURA,
                onde,
                None,
                de_host(
                    msg::supply_chain_evidence_wrapper_insecure(host.unwrap_or("?")),
                    host.unwrap_or("?"),
                ),
            );
        }
        if !w.tem_sha256 {
            let evidencia = host.map_or_else(
                || Evidencia::msg(msg::supply_chain_evidence_wrapper_no_sha_local()),
                |h| de_host(msg::supply_chain_evidence_wrapper_no_sha(h), h),
            );
            self.achado(WRAPPER, onde, None, evidencia);
        } else if let Some(h) = host
            && !w.inseguro
            && !HOSTS_DO_WRAPPER.contains(&h)
        {
            self.achado(
                WRAPPER,
                onde,
                None,
                de_host(msg::supply_chain_evidence_wrapper_host(h), h),
            );
        }
        if host.is_none() && !w.local {
            self.nao_verificado(
                onde.caminho,
                msg::supply_chain_wrapper_unknown_host(),
                msg::supply_chain_fix_read_by_hand(),
            );
        }
    }

    fn package_json(&mut self, onde: &Onde, bytes: &[u8]) {
        #[derive(serde::Deserialize)]
        struct PackageJson {
            #[serde(default)]
            scripts: Pares<serde_json::Value>,
        }
        let Ok(p) = serde_json::from_slice::<PackageJson>(&decodificar(bytes)) else {
            self.fora(
                onde.caminho,
                msg::supply_chain_invalid_package_json(),
                msg::supply_chain_fix_read_by_hand(),
            );
            return;
        };
        self.itens_varridos += 1;
        let nomes: Vec<&str> = ["preinstall", "install", "postinstall"]
            .into_iter()
            .filter(|gancho| {
                p.scripts
                    .0
                    .iter()
                    .any(|(n, v)| n == gancho && v.as_str().is_some_and(|c| !c.trim().is_empty()))
            })
            .collect();
        if !nomes.is_empty() {
            // São os três nomes fixos acima, nunca o comando.
            let evidencia = msg::supply_chain_evidence_own_scripts(nomes.join(", "));
            self.achado(SCRIPT, onde, None, Evidencia::msg(evidencia));
        }
    }

    /// Os `-r`/`-c` de um requirements: o alvo é lido como arquivo próprio só se tiver nome de
    /// requirements; o que não é sai como não verificado.
    fn inclusoes(&mut self, onde: &Onde, alvos: &[String], existentes: &HashSet<&str>) {
        let mut sem_alvo = false;
        for alvo in alvos {
            match resolver_inclusao(onde.caminho, alvo).filter(|c| existentes.contains(c.as_str()))
            {
                Some(c) if e_requirements(&c) => {}
                // Uma vez por alvo, por mais que seja incluído.
                Some(c) if !self.inclusoes_avisadas.insert(c.clone()) => {}
                Some(c) => self.nao_verificado(
                    c,
                    msg::supply_chain_include_not_read(),
                    msg::supply_chain_fix_include(),
                ),
                None => sem_alvo = true,
            }
        }
        if sem_alvo {
            self.nao_verificado(
                onde.caminho,
                msg::supply_chain_include_unresolved(),
                msg::supply_chain_fix_read_by_hand(),
            );
        }
    }

    fn arquivo(&mut self, projeto: &Projeto, onde: &Onde, t: Tipo, prazo: Prazo) {
        if t == Tipo::SemLeitor {
            self.fora(
                onde.caminho,
                msg::supply_chain_no_reader(),
                msg::supply_chain_fix_read_by_hand(),
            );
            return;
        }
        let limite = match t {
            Tipo::Npm | Tipo::Pnpm | Tipo::Composer => LIMITE_LOCKFILE,
            Tipo::Cargo => outros::LIMITE_CARGO,
            _ => LIMITE_BLOB_BYTES,
        };
        let bytes = match ler(projeto.escopo, onde.caminho, limite) {
            Ok(b) => b,
            Err(e) => {
                let motivo = match e {
                    NaoLido::Ilegivel => msg::supply_chain_unreadable(),
                    NaoLido::Grande => msg::supply_chain_too_large(),
                };
                self.fora(onde.caminho, motivo, msg::supply_chain_fix_read_by_hand());
                return;
            }
        };
        match t {
            Tipo::Npm => {
                // Os apelidos dos `overrides` só estão no `package.json` ao lado.
                let pasta = onde
                    .caminho
                    .rsplit_once('/')
                    .map_or(0, |(p, _)| p.len() + 1);
                let manifesto = format!("{}package.json", &onde.caminho[..pasta]);
                let apelidos = if projeto.existentes.contains(manifesto.as_str()) {
                    ler(projeto.escopo, &manifesto, LIMITE_BLOB_BYTES)
                        .map(|b| npm::apelidos_dos_overrides(&b))
                        .unwrap_or_default()
                } else {
                    HashSet::new()
                };
                let existe =
                    |pasta: &str| projeto.tem_manifesto(onde.caminho, pasta, &["package.json"]);
                let lido = npm::ler(&bytes, &apelidos, &existe, prazo);
                self.lockfile(onde, Ecossistema::Npm, lido);
            }
            Tipo::Pnpm => {
                let existe = |pasta: &str| {
                    let manifestos = ["package.json", "package.yaml", "package.json5"];
                    projeto.tem_manifesto(onde.caminho, pasta, &manifestos)
                };
                let lido = pnpm::ler(&bytes, &existe, prazo);
                if lido
                    .as_ref()
                    .is_ok_and(|l| l.pacotes.iter().any(|p| p.script.is_none()))
                {
                    self.saida.conferir_a_mao.push(ConferirAMao {
                        validador: ID.to_string(),
                        o_que: Texto::literal(onde.caminho),
                        motivo: msg::supply_chain_pnpm_scripts_unknown(),
                        arquivo: Some(onde.caminho.to_string()),
                        linha: None,
                    });
                }
                self.lockfile(onde, Ecossistema::Npm, lido);
            }
            Tipo::Cargo => self.lockfile(
                onde,
                Ecossistema::Cargo,
                outros::ler_cargo(&bytes).map(|pacotes| Lido {
                    pacotes,
                    ..Lido::default()
                }),
            ),
            Tipo::Composer => {
                // O Git de um pacote sem registro só vale se o `composer.json` ao lado o declara.
                let pasta = onde.caminho.strip_suffix("composer.lock").unwrap_or("");
                let manifesto = format!("{pasta}composer.json");
                let declarados = if projeto.existentes.contains(manifesto.as_str()) {
                    ler(projeto.escopo, &manifesto, LIMITE_BLOB_BYTES)
                        .map(|b| outros::repositorios_do_composer(&b))
                        .unwrap_or_default()
                } else {
                    HashSet::new()
                };
                let lido = outros::ler_composer_com(&bytes, Some(&declarados), prazo);
                self.lockfile(onde, Ecossistema::Composer, lido);
            }
            Tipo::Pip => match pip::ler(&bytes, prazo) {
                Ok((lido, alvos)) => {
                    self.lockfile(onde, Ecossistema::PyPi, Ok(lido));
                    self.inclusoes(onde, &alvos, &projeto.existentes);
                }
                Err(motivo) => {
                    self.fora(onde.caminho, motivo, msg::supply_chain_fix_read_by_hand())
                }
            },
            Tipo::Gradle => {
                let texto = String::from_utf8_lossy(&decodificar(&bytes)).into_owned();
                self.gradle(onde, &texto, prazo)
            }
            Tipo::Wrapper => self.wrapper(onde, &String::from_utf8_lossy(&decodificar(&bytes))),
            Tipo::PackageJson => self.package_json(onde, &bytes),
            Tipo::SemLeitor => {}
        }
    }
}

impl Validador for CadeiaDeSuprimentos {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, ctx: &Contexto) -> bool {
        arquivos(&ctx.escopo).any(|(_, c)| tipo(c).is_some())
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let prazo = Instant::now() + ORCAMENTO;
        Ok(varrer_com_prazo(ctx, &|| Instant::now() >= prazo))
    }
}

/// A varredura, que para quando `vencido` responde que o prazo acabou, conferido antes de cada arquivo e
/// dentro dos leitores:
/// o que foi achado fica, e o resto é declarado.
pub fn varrer_com_prazo(ctx: &Contexto, vencido: &dyn Fn() -> bool) -> SaidaValidador {
    let projeto = Projeto {
        escopo: &ctx.escopo,
        existentes: arquivos(&ctx.escopo).map(|(_, c)| c.as_str()).collect(),
    };
    let mut acc = Acumulador::default();
    let mut sem_ler = 0u64;
    for (grupo, caminho) in arquivos(&ctx.escopo) {
        let Some(t) = tipo(caminho) else {
            continue;
        };
        if sem_ler > 0 || vencido() {
            sem_ler += 1;
            continue;
        }
        let onde = Onde { grupo, caminho };
        acc.arquivo(&projeto, &onde, t, vencido);
    }
    if sem_ler > 0 {
        acc.saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::Msg(msg::supply_chain_remaining_files()),
            motivo: msg::supply_chain_time_up(sem_ler),
            como_resolver: msg::supply_chain_fix_time_up(),
        });
    }
    let Acumulador {
        mut saida,
        excedente,
        itens_varridos,
        ..
    } = acc;
    if excedente > 0 {
        saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::literal(ID),
            motivo: msg::supply_chain_too_many_findings(excedente),
            como_resolver: msg::supply_chain_fix_read_by_hand(),
        });
    }
    saida.cobertura = Cobertura {
        itens_varridos,
        fora: saida.cobertura.fora,
    };
    saida
}
