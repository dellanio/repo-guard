//! Conector `licenses` (§4.4 do desenho), sem ferramenta externa:
//! - a licença do projeto, reconhecida por comparação com os textos SPDX embutidos (`spdx`), com
//!   `licenses.missing-license` (nenhum arquivo de licença na raiz) e `licenses.non-spdx` (arquivo de
//!   licença que não é um texto SPDX);
//! - `licenses.incompatible-dependency`: licenças das dependências de produção lidas do
//!   `package-lock.json` (v2/v3) e do `composer.lock` (`dependencias`, `expressao`) e, pelos caches
//!   locais do gerenciador (`caches`, `java`, `cargo`), dos lockfiles do Gradle, do `pom.xml` e do
//!   `Cargo.lock`; só em modo público
//!   e só num projeto permissivo. O que não está no cache vira `not_verified`. Os lockfiles dos demais ecossistemas (e o `package-lock.json` v1), e os
//!   manifestos de dependência sem lockfile do gerenciador, deixam um `not_verified` parcial;
//! - `licenses.cc-by-sa-without-attribution` (`trechos`, só em modo público);
//! - `licenses.assets-without-notice` (só em modo público) e `licenses.asset-without-origin` (`assets`).
pub mod assets;
pub mod caches;
pub mod cargo;
pub mod dependencias;
pub mod expressao;
pub mod java;
pub mod spdx;
pub mod trechos;

pub use caches::{Caches, cargo_toml_no_cache, coordenada_java_valida, pom_no_cache};
pub use cargo::licencas_cargo;
pub use dependencias::{licencas_composer, licencas_npm};
pub use expressao::copyleft_forte;
pub use java::{
    LidasDoCache, licenca_do_pom, licencas_gradle_lockfile, licencas_pom_xml, spdx_de_licenca_maven,
};
pub use spdx::{
    LicencaProjeto, arquivos_de_licenca, licenca_do_projeto, pontuacoes, reconhecer,
    reconhecer_todos, textos_embutidos,
};

use crate::conectores::dependencies::ecossistemas::{
    manifestos_sem_lockfile, pasta_de_locks_gradle, rotulo_de_lockfile,
};
use crate::escopo::Escopo;
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto, Visibilidade,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use std::collections::BTreeSet;

const ID: &str = "licenses";

pub struct Licenses;

fn critica_em(
    regra: &str,
    grupo: Grupo,
    arquivo: Option<&str>,
    linha: Option<u32>,
    evidencia: Evidencia,
) -> Critica {
    Critica {
        regra: format!("licenses.{regra}"),
        nivel_origem: None,
        local: Local {
            grupo,
            arquivo: arquivo.map(str::to_string),
            linha,
            commit: None,
        },
        evidencia,
        ferramenta: "repo-guard".to_string(),
        ajuste: Default::default(),
    }
}

fn critica(regra: &str, grupo: Grupo, arquivo: Option<&str>, ev: Msg) -> Critica {
    critica_em(regra, grupo, arquivo, None, Evidencia::msg(ev))
}

fn grupo_de(escopo: &Escopo, arquivo: &str) -> Grupo {
    if escopo.rastreados.iter().any(|r| r == arquivo) {
        Grupo::Rastreado
    } else {
        Grupo::NaoRastreado
    }
}

fn nome_base(caminho: &str) -> &str {
    caminho.rsplit('/').next().unwrap_or(caminho)
}

/// Os ecossistemas dos lockfiles cujas licenças de dependência o repo-guard não lê, e o que ele leu e
/// achou de incompatível.
#[derive(Default)]
struct Dependencias {
    criticas: Vec<Critica>,
    /// Lockfile e quantas licenças de dependência nele não deu para checar.
    sem_leitura: Vec<(String, u64)>,
    /// Lockfile (ou `pom.xml`) e quantas dependências dele não estavam no cache local do gerenciador.
    fora_do_cache: Vec<(String, u64)>,
    /// `pom.xml` lidos: só as dependências diretas foram checadas.
    so_diretas: Vec<String>,
    indisponiveis: BTreeSet<String>,
    lidos: u64,
}

/// Lê as licenças dos `npm-shrinkwrap.json`/`package-lock.json` (v2/v3) e `composer.lock` e aponta as
/// dependências de produção em que toda alternativa tem copyleft forte. Os demais lockfiles (e os
/// ilegíveis) ficam como indisponíveis, e também o ecossistema de cada manifesto de dependência sem
/// lockfile do gerenciador na pasta dele ou acima (`package.json` sem lockfile, `Cargo.toml` sem
/// `Cargo.lock`): sem lockfile não há licença de dependência para ler. Na mesma pasta o npm dá precedência ao `npm-shrinkwrap.json`:
/// o `package-lock.json` ao lado dele não é lido.
fn dependencias(escopo: &Escopo, arquivos: &[String]) -> Dependencias {
    let mut d = Dependencias::default();
    let caches = Caches::do_ambiente();
    d.indisponiveis.extend(
        manifestos_sem_lockfile(arquivos, &|r| escopo.ler(r))
            .into_iter()
            .map(|(_, rotulo)| rotulo),
    );
    for arq in arquivos {
        let base = nome_base(arq);
        let Some(rotulo) = rotulo_de_lockfile(arq) else {
            continue;
        };
        let lidas: Option<Result<LidasDoCache, Msg>> = match base {
            "package-lock.json" | "npm-shrinkwrap.json" => {
                if base == "package-lock.json" {
                    let irmao = match arq.rsplit_once('/') {
                        Some((p, _)) => format!("{p}/npm-shrinkwrap.json"),
                        None => "npm-shrinkwrap.json".to_string(),
                    };
                    if arquivos.contains(&irmao) {
                        continue;
                    }
                }
                escopo.ler(arq).map(|b| licencas_npm(&b).map(de_pacotes))
            }
            "composer.lock" => escopo
                .ler(arq)
                .map(|b| licencas_composer(&b).map(de_pacotes)),
            "Cargo.lock" => escopo.ler(arq).map(|b| {
                // Um `Cargo.toml` que não se lê: sem manifestos, nenhuma aresta é filtrada.
                let manifestos: Vec<Vec<u8>> = arquivos
                    .iter()
                    .filter(|a| nome_base(a) == "Cargo.toml")
                    .map(|a| escopo.ler(a))
                    .collect::<Option<_>>()
                    .unwrap_or_default();
                licencas_cargo(&b, &manifestos, &caches)
            }),
            "gradle.lockfile" => escopo
                .ler(arq)
                .map(|b| Ok(licencas_gradle_lockfile(&b, None, &caches))),
            // Classpath do build (plugins): não vai no produto, como `devDependencies` no npm.
            "buildscript-gradle.lockfile" => escopo.ler(arq).map(|_| Ok(LidasDoCache::default())),
            "pom.xml" => escopo.ler(arq).map(|b| licencas_pom_xml(&b, &caches)),
            _ if pasta_de_locks_gradle(arq).is_some() => escopo.ler(arq).map(|b| {
                Ok(licencas_gradle_lockfile(
                    &b,
                    base.strip_suffix(".lockfile"),
                    &caches,
                ))
            }),
            _ => None,
        };
        let LidasDoCache {
            pacotes,
            fora_do_cache,
        } = match lidas {
            Some(Ok(l)) => l,
            _ => {
                d.indisponiveis.insert(rotulo);
                continue;
            }
        };
        d.lidos += 1;
        if fora_do_cache > 0 {
            d.fora_do_cache.push((arq.clone(), fora_do_cache));
        }
        if base == "pom.xml" {
            d.so_diretas.push(arq.clone());
        }
        let grupo = grupo_de(escopo, arq);
        let mut vistos = BTreeSet::new();
        let mut sem_leitura = 0u64;
        for (nome, versao, expressao) in pacotes {
            if !vistos.insert((nome.clone(), versao.clone(), expressao.clone())) {
                continue;
            }
            match copyleft_forte(&expressao) {
                Some(true) => d.criticas.push(critica_em(
                    "incompatible-dependency",
                    grupo,
                    Some(arq),
                    None,
                    Evidencia::texto(format!("{nome} {versao}: {expressao}")),
                )),
                Some(false) => {}
                None => sem_leitura += 1,
            }
        }
        if sem_leitura > 0 {
            d.sem_leitura.push((arq.clone(), sem_leitura));
        }
    }
    d
}

fn de_pacotes(pacotes: Vec<(String, String, String)>) -> LidasDoCache {
    LidasDoCache {
        pacotes,
        fora_do_cache: 0,
    }
}

fn pasta_para_mostrar(pasta: &str) -> &str {
    if pasta.is_empty() { "." } else { pasta }
}

impl Validador for Licenses {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let l = licenca_do_projeto(&ctx.escopo);
        let publica = ctx.visibilidade == Visibilidade::Publica;
        let mut arquivos: Vec<String> = ctx
            .escopo
            .rastreados
            .iter()
            .chain(&ctx.escopo.nao_rastreados)
            .cloned()
            .collect();
        arquivos.sort();
        arquivos.dedup();
        let mut saida = SaidaValidador::default();
        let mut varridos = l.lidos.len() as u64;
        if l.lidos.is_empty() && l.ilegiveis.is_empty() {
            saida.criticas.push(critica(
                "missing-license",
                Grupo::Rastreado,
                None,
                msg::licenses_no_license_file(),
            ));
        }
        for arq in &l.nao_reconhecidos {
            saida.criticas.push(critica(
                "non-spdx",
                grupo_de(&ctx.escopo, arq),
                Some(arq),
                msg::licenses_text_not_recognized(),
            ));
        }
        for arq in &l.ilegiveis {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::literal(arq),
                motivo: msg::licenses_license_file_unreadable(),
                como_resolver: msg::licenses_fix_license_file_unreadable(),
            });
        }

        if publica && l.permissiva() {
            let d = dependencias(&ctx.escopo, &arquivos);
            varridos += d.lidos;
            saida.criticas.extend(d.criticas);
            for (arq, n) in d.sem_leitura {
                saida.nao_verificados.push(NaoVerificado {
                    validador: ID.to_string(),
                    o_que: Texto::literal(arq),
                    motivo: msg::licenses_unparsed_dependency_license(n),
                    como_resolver: msg::licenses_fix_unparsed_dependency_license(),
                });
            }
            for (arq, n) in d.fora_do_cache {
                saida.nao_verificados.push(NaoVerificado {
                    validador: ID.to_string(),
                    motivo: msg::licenses_dependency_not_in_cache(n, &arq),
                    o_que: Texto::literal(arq),
                    como_resolver: msg::licenses_fix_dependency_not_in_cache(),
                });
            }
            for arq in d.so_diretas {
                saida.nao_verificados.push(NaoVerificado {
                    validador: ID.to_string(),
                    o_que: Texto::literal(arq),
                    motivo: msg::licenses_pom_direct_only(),
                    como_resolver: msg::licenses_fix_pom_direct_only(),
                });
            }
            if !d.indisponiveis.is_empty() {
                let lista: Vec<String> = d.indisponiveis.into_iter().collect();
                saida.nao_verificados.push(NaoVerificado {
                    validador: ID.to_string(),
                    o_que: Texto::Msg(msg::licenses_dependency_licenses_what(lista.join(", "))),
                    motivo: msg::licenses_dependency_licenses_unavailable(),
                    como_resolver: msg::licenses_fix_dependency_licenses_unavailable(),
                });
            }
        }

        if publica {
            let t = trechos::varrer(&ctx.escopo, &arquivos, &arquivos_de_licenca(&arquivos));
            varridos += t.lidos.len() as u64;
            for (arq, motivo) in t.fora {
                saida.cobertura.fora.push(ItemFora {
                    o_que: Texto::literal(arq),
                    motivo,
                });
            }
            for a in t.achados {
                saida.criticas.push(critica_em(
                    "cc-by-sa-without-attribution",
                    grupo_de(&ctx.escopo, &a.arquivo),
                    Some(&a.arquivo),
                    Some(a.linha),
                    Evidencia::texto(a.marcador),
                ));
            }
        }

        let a = assets::analisar(&ctx.escopo, &arquivos);
        varridos += a.avaliados;
        if publica && !a.tem_aviso {
            for (pasta, p) in &a.pastas {
                saida.criticas.push(critica_em(
                    "assets-without-notice",
                    grupo_de(&ctx.escopo, &p.primeiro),
                    Some(&p.primeiro),
                    None,
                    Evidencia::msg(msg::licenses_assets_without_notice_in(
                        p.total,
                        pasta_para_mostrar(pasta),
                    )),
                ));
            }
        }
        for pasta in &a.sem_origem {
            let p = &a.pastas[pasta];
            saida.criticas.push(critica_em(
                "asset-without-origin",
                grupo_de(&ctx.escopo, &p.primeiro_exige),
                Some(&p.primeiro_exige),
                None,
                Evidencia::msg(msg::licenses_assets_without_origin_in(
                    p.exigem_origem,
                    pasta_para_mostrar(pasta),
                )),
            ));
        }

        saida.cobertura.itens_varridos = varridos;
        Ok(saida)
    }
}
