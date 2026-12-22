//! Conector `supply-chain`: de onde vêm as dependências e se o que chega é conferido. Lê, sem rede e sem
//! executar nada, os lockfiles, os repositórios do Gradle, o Gradle Wrapper e os `package.json` da árvore
//! de trabalho (o histórico não é lido).
//!
//! A evidência é o host, a contagem e nomes de pacotes: a URL nunca sai daqui.

pub mod gradle;
pub mod npm;
pub mod outros;
pub mod pacote;

use crate::conectores::dependencies::ecossistemas::{
    e_requirements, resolver_inclusao, rotulo_de_lockfile,
};
use crate::escopo::{Escopo, LIMITE_BLOB_BYTES};
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use pacote::{Ecossistema, Pacote, Pares, Via, decodificar, oficial};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read;

const ID: &str = "supply-chain";
const INSEGURA: &str = "supply-chain.insecure-source";
const DESCONHECIDA: &str = "supply-chain.unknown-source";
const GIT_SOLTO: &str = "supply-chain.unpinned-git";
const SEM_HASH: &str = "supply-chain.missing-integrity";
const WRAPPER: &str = "supply-chain.wrapper-unverified";
const SCRIPT: &str = "supply-chain.install-script";

const LIMITE_POR_REGRA: usize = 200;
/// Um lockfile real passa fácil do limite geral de leitura.
const LIMITE_LOCKFILE: u64 = 32 << 20;
/// Nomes listados na evidência de scripts de instalação.
const MAX_NOMES: usize = 20;
/// De onde o Gradle publica as distribuições.
const HOSTS_DO_WRAPPER: &[&str] = &["services.gradle.org", "downloads.gradle.org"];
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
        "build.gradle" | "build.gradle.kts" | "settings.gradle" | "settings.gradle.kts" => {
            Tipo::Gradle
        }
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
    por_regra: BTreeMap<&'static str, usize>,
    excedente: BTreeMap<&'static str, u64>,
    itens_varridos: u64,
    inclusoes_avisadas: HashSet<String>,
}

impl Acumulador {
    fn achado(&mut self, regra: &'static str, onde: &Onde, linha: Option<u32>, evidencia: Msg) {
        let n = self.por_regra.entry(regra).or_default();
        if *n >= LIMITE_POR_REGRA {
            *self.excedente.entry(regra).or_default() += 1;
            return;
        }
        *n += 1;
        self.saida.criticas.push(Critica {
            regra: regra.to_string(),
            nivel_origem: None,
            local: Local {
                grupo: onde.grupo,
                arquivo: Some(onde.caminho.to_string()),
                linha,
                commit: None,
            },
            evidencia: Evidencia::msg(evidencia),
            ferramenta: "repo-guard".to_string(),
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
            if p.inseguro {
                *inseguros.entry(host.unwrap_or("?")).or_default() += 1;
            } else if let Some(h) = host
                && matches!(p.via, Via::Registro | Via::Url)
                && !oficial(eco, h)
            {
                *desconhecidos.entry(h).or_default() += 1;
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
                msg::supply_chain_evidence_insecure(n, host),
            );
        }
        for (host, n) in desconhecidos {
            self.achado(
                DESCONHECIDA,
                onde,
                None,
                msg::supply_chain_evidence_unknown(n, host),
            );
        }
        for (host, n) in soltos {
            self.achado(
                GIT_SOLTO,
                onde,
                None,
                msg::supply_chain_evidence_unpinned(n, host),
            );
        }
        if sem_hash > 0 {
            self.achado(
                SEM_HASH,
                onde,
                None,
                msg::supply_chain_evidence_missing(sem_hash),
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
            self.achado(SCRIPT, onde, None, evidencia);
        }
        if sem_host > 0 {
            self.nao_verificado(
                onde.caminho,
                msg::supply_chain_unknown_host(sem_host),
                msg::supply_chain_fix_read_by_hand(),
            );
        }
    }

    fn lockfile(&mut self, onde: &Onde, eco: Ecossistema, lido: Result<Vec<Pacote>, Msg>) {
        match lido {
            Ok(pacotes) => {
                self.itens_varridos += 1;
                self.pacotes(onde, eco, &pacotes);
            }
            Err(motivo) => self.fora(onde.caminho, motivo, msg::supply_chain_fix_lockfile()),
        }
    }

    fn gradle(&mut self, onde: &Onde, texto: &str) {
        let Some(repositorios) = gradle::analisar(texto) else {
            self.fora(
                onde.caminho,
                msg::supply_chain_gradle_too_complex(),
                msg::supply_chain_fix_read_by_hand(),
            );
            return;
        };
        self.itens_varridos += 1;
        for r in repositorios {
            let linha = Some(r.linha);
            match &r.host {
                Some(h) if r.inseguro => self.achado(
                    INSEGURA,
                    onde,
                    linha,
                    msg::supply_chain_evidence_repo_insecure(h),
                ),
                Some(h) if !oficial(Ecossistema::Maven, h) => self.achado(
                    DESCONHECIDA,
                    onde,
                    linha,
                    msg::supply_chain_evidence_repo_unknown(h),
                ),
                Some(_) => {}
                None => {
                    if r.inseguro {
                        self.achado(
                            INSEGURA,
                            onde,
                            linha,
                            msg::supply_chain_evidence_repo_insecure_unnamed(),
                        );
                    }
                    self.nao_verificado(
                        format!("{}:{}", onde.caminho, r.linha),
                        msg::supply_chain_gradle_url_unknown(),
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
                msg::supply_chain_evidence_wrapper_insecure(host.unwrap_or("?")),
            );
        }
        if !w.tem_sha256 {
            let evidencia = host.map_or_else(
                msg::supply_chain_evidence_wrapper_no_sha_local,
                msg::supply_chain_evidence_wrapper_no_sha,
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
                msg::supply_chain_evidence_wrapper_host(h),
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
            self.achado(SCRIPT, onde, None, evidencia);
        }
    }

    /// Os `-r`/`-c` de um requirements: o alvo é lido como arquivo próprio só se tiver nome de
    /// requirements; o que não é sai como não verificado.
    fn inclusoes(&mut self, onde: &Onde, bytes: &[u8], existentes: &HashSet<&str>) {
        let mut sem_alvo = false;
        for alvo in outros::inclusoes(bytes) {
            match resolver_inclusao(onde.caminho, &alvo).filter(|c| existentes.contains(c.as_str()))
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

    fn arquivo(&mut self, escopo: &Escopo, onde: &Onde, t: Tipo, existentes: &HashSet<&str>) {
        if t == Tipo::SemLeitor {
            self.fora(
                onde.caminho,
                msg::supply_chain_no_reader(),
                msg::supply_chain_fix_read_by_hand(),
            );
            return;
        }
        let limite = match t {
            Tipo::Npm | Tipo::Pnpm | Tipo::Cargo | Tipo::Composer => LIMITE_LOCKFILE,
            _ => LIMITE_BLOB_BYTES,
        };
        let bytes = match ler(escopo, onde.caminho, limite) {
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
            Tipo::Npm => self.lockfile(onde, Ecossistema::Npm, npm::ler_npm(&bytes)),
            Tipo::Pnpm => {
                let lido = npm::ler_pnpm(&bytes);
                if lido
                    .as_ref()
                    .is_ok_and(|p| p.iter().any(|p| p.script.is_none()))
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
            Tipo::Cargo => self.lockfile(onde, Ecossistema::Cargo, outros::ler_cargo(&bytes)),
            Tipo::Composer => {
                self.lockfile(onde, Ecossistema::Composer, outros::ler_composer(&bytes));
            }
            Tipo::Pip => {
                self.lockfile(onde, Ecossistema::PyPi, outros::ler_requirements(&bytes));
                self.inclusoes(onde, &bytes, existentes);
            }
            Tipo::Gradle => self.gradle(onde, &String::from_utf8_lossy(&decodificar(&bytes))),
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
        let existentes: HashSet<&str> = arquivos(&ctx.escopo).map(|(_, c)| c.as_str()).collect();
        let mut acc = Acumulador::default();
        for (grupo, caminho) in arquivos(&ctx.escopo) {
            if let Some(t) = tipo(caminho) {
                let onde = Onde { grupo, caminho };
                acc.arquivo(&ctx.escopo, &onde, t, &existentes);
            }
        }
        let Acumulador {
            mut saida,
            excedente,
            itens_varridos,
            ..
        } = acc;
        for (regra, n) in excedente {
            saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::literal(regra),
                motivo: msg::supply_chain_too_many_findings(n),
                arquivo: None,
                linha: None,
            });
        }
        saida.cobertura = Cobertura {
            itens_varridos,
            fora: saida.cobertura.fora,
        };
        Ok(saida)
    }
}
