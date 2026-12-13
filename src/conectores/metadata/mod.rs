//! Validador `metadata` (§4.4, `metadados`): GPS, autor, serial de aparelho e caminho local nos metadados
//! de `.png`, `.jpg`, `.jpeg`, `.webp` e `.pdf`, na árvore e nos blobs do histórico.
//!
//! Só os metadados são lidos (`formatos`); nenhum valor sai daqui: a evidência é mascarada pelo tipo e
//! o SHA-256 do valor serve só para deduplicar em memória. Em público, imagens em `docs/` ou ligadas
//! pelo README da raiz geram um lembrete em `conferir_a_mao` para olhar o que aparece na tela.

pub mod formatos;

use crate::escopo::{Escopo, EstadoHistorico};
use crate::i18n::{Msg, msg};
use crate::modelo::{
    Cobertura, ConferirAMao, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto,
    Visibilidade,
};
use crate::validador::{Contexto, SaidaValidador, Validador};
use formatos::{Falha, Tipo, formato, ler};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::ControlFlow;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;

const ID: &str = "metadata";
const REGRA_GPS: &str = "metadata.gps";
const REGRA_AUTOR: &str = "metadata.author-serial-or-path";
const LIMITE_POR_REGRA: usize = 200;
const LIMITE_LEMBRETES: usize = 50;

pub struct Metadados;

fn regra_e_tipo(t: Tipo) -> (&'static str, &'static str) {
    match t {
        Tipo::Gps => (REGRA_GPS, "gps"),
        Tipo::Autor => (REGRA_AUTOR, "author"),
        Tipo::Serial => (REGRA_AUTOR, "serial"),
        Tipo::Caminho => (REGRA_AUTOR, "user-path"),
    }
}

#[derive(Default)]
struct Acumulador {
    criticas: Vec<Critica>,
    por_regra: BTreeMap<&'static str, usize>,
    excedente: BTreeMap<&'static str, u64>,
    /// (regra, SHA-256 do valor) já vistos.
    vistos: HashSet<(&'static str, [u8; 32])>,
    /// (regra, arquivo) já vistos na árvore.
    da_arvore: HashSet<(&'static str, String)>,
    itens_varridos: u64,
    fora: Vec<ItemFora>,
}

impl Acumulador {
    /// Lê um arquivo ou blob, se a extensão for de um formato conhecido.
    fn arquivo(&mut self, caminho: &str, bytes: &[u8], local: Local, o_que: String) {
        self.itens_varridos += 1;
        let Some(f) = formato(caminho) else {
            return;
        };
        // Defesa extra: um pânico num leitor vira item não lido, não derruba o validador.
        let lido =
            catch_unwind(AssertUnwindSafe(|| ler(f, bytes))).unwrap_or(Err(Falha::Malformado));
        let achados = match lido {
            Ok(a) => a,
            Err(falha) => {
                self.fora.push(ItemFora {
                    o_que: Texto::literal(o_que),
                    motivo: match falha {
                        Falha::Malformado => msg::metadata_malformed(),
                        Falha::NaoSuportado => msg::metadata_unsupported(),
                    },
                });
                return;
            }
        };
        let na_arvore = local.commit.is_none();
        for a in achados {
            let (regra, tipo) = regra_e_tipo(a.tipo);
            let chave = (regra, Sha256::digest(&a.valor).into());
            if na_arvore {
                self.vistos.insert(chave);
                if !self.da_arvore.insert((regra, caminho.to_string())) {
                    continue;
                }
            } else if !self.vistos.insert(chave) {
                continue;
            }
            let n = self.por_regra.entry(regra).or_default();
            if *n >= LIMITE_POR_REGRA {
                *self.excedente.entry(regra).or_default() += 1;
                continue;
            }
            *n += 1;
            self.criticas.push(Critica {
                regra: regra.to_string(),
                nivel_origem: None,
                local: local.clone(),
                evidencia: Evidencia::mascarada(tipo),
                ferramenta: "repo-guard".to_string(),
            });
        }
    }
}

fn nv_historico(motivo: Msg, como_resolver: Msg) -> NaoVerificado {
    NaoVerificado {
        validador: ID.to_string(),
        o_que: Texto::Msg(msg::scope_history()),
        motivo,
        como_resolver,
    }
}

fn varrer_arvore(escopo: &Escopo, acc: &mut Acumulador) {
    let grupos = [
        (Grupo::Rastreado, &escopo.rastreados),
        (Grupo::NaoRastreado, &escopo.nao_rastreados),
    ];
    for (grupo, caminhos) in grupos {
        for caminho in caminhos {
            if formato(caminho).is_none() {
                acc.itens_varridos += 1;
                continue;
            }
            let Some(bytes) = escopo.ler(caminho) else {
                acc.fora.push(ItemFora {
                    o_que: Texto::literal(caminho.clone()),
                    motivo: msg::coverage_unreadable(),
                });
                continue;
            };
            let local = Local {
                grupo,
                arquivo: Some(caminho.clone()),
                linha: None,
                commit: None,
            };
            acc.arquivo(caminho, &bytes, local, caminho.clone());
        }
    }
}

fn varrer_historico(escopo: &Escopo, acc: &mut Acumulador, saida: &mut SaidaValidador) {
    let h = match &escopo.historico {
        EstadoHistorico::Raso => {
            saida.nao_verificados.push(nv_historico(
                msg::history_shallow(),
                msg::history_fix_shallow(),
            ));
            return;
        }
        EstadoHistorico::SemGit => {
            saida.nao_verificados.push(nv_historico(
                msg::history_no_git(),
                msg::history_fix_no_git(),
            ));
            return;
        }
        EstadoHistorico::Completo(h) => h,
    };
    acc.fora.extend(h.fora().iter().cloned());
    let blobs = h.blobs_introduzidos(&mut |b| {
        let o_que = format!("{}:{}", b.commit, b.caminho);
        let local = Local {
            grupo: Grupo::Historico,
            arquivo: Some(b.caminho.clone()),
            linha: None,
            commit: Some(b.commit),
        };
        acc.arquivo(&b.caminho, &b.conteudo, local, o_que);
        ControlFlow::Continue(())
    });
    match blobs {
        // Blobs grandes demais só importam se forem de um formato lido aqui.
        Ok(fora) => acc.fora.extend(fora.into_iter().filter(|f| match &f.o_que {
            Texto::Literal(c) => formato(c).is_some(),
            _ => true,
        })),
        Err(e) => saida
            .nao_verificados
            .push(nv_historico(e, msg::history_fix_cause())),
    }
}

// ---- lembrete de prints --------------------------------------------------------------------------

static LINK_MD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)").expect("regex fixa"));
static IMG_HTML: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<img\b[^>]*?\ssrc\s*=\s*["']([^"']+)["']"#).expect("regex fixa")
});

fn eh_imagem(caminho: &str) -> bool {
    let nome = caminho
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    nome.rsplit_once('.')
        .is_some_and(|(_, e)| matches!(e, "png" | "jpg" | "jpeg" | "webp" | "gif"))
}

fn eh_readme_da_raiz(caminho: &str) -> bool {
    if caminho.contains('/') {
        return false;
    }
    let l = caminho.to_ascii_lowercase();
    l == "readme"
        || l.strip_prefix("readme").is_some_and(|r| {
            r.starts_with('.')
                && [".md", ".markdown", ".txt", ".rst"]
                    .iter()
                    .any(|e| r.ends_with(e))
        })
}

/// Caminho relativo de um link de imagem, normalizado como no índice (`a/b.png`). Links externos,
/// `data:` e caminhos que saem da raiz voltam `None`.
fn normalizar_link(link: &str) -> Option<String> {
    let l = link.split(['#', '?']).next().unwrap_or("").trim();
    if l.is_empty() || l.contains("://") || l.starts_with("//") || l.starts_with("data:") {
        return None;
    }
    let l = l.replace("%20", " ").replace('\\', "/");
    let mut partes: Vec<&str> = Vec::new();
    for p in l.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                partes.pop()?;
            }
            _ => partes.push(p),
        }
    }
    (!partes.is_empty()).then(|| partes.join("/"))
}

fn lembretes(escopo: &Escopo, saida: &mut SaidaValidador) {
    let todos: BTreeSet<&String> = escopo
        .rastreados
        .iter()
        .chain(&escopo.nao_rastreados)
        .collect();
    let mut imagens: BTreeSet<String> = todos
        .iter()
        .filter(|c| {
            c.split('/')
                .next()
                .is_some_and(|p| p.eq_ignore_ascii_case("docs"))
                && c.contains('/')
                && eh_imagem(c)
        })
        .map(|c| (*c).clone())
        .collect();
    for readme in todos.iter().filter(|c| eh_readme_da_raiz(c)) {
        let Some(bytes) = escopo.ler(readme) else {
            continue;
        };
        let texto = String::from_utf8_lossy(&bytes);
        let links = LINK_MD
            .captures_iter(&texto)
            .chain(IMG_HTML.captures_iter(&texto))
            .filter_map(|c| c.get(1))
            .filter_map(|g| normalizar_link(g.as_str()));
        for l in links {
            if eh_imagem(&l) && todos.contains(&l) {
                imagens.insert(l);
            }
        }
    }
    let total = imagens.len();
    for img in imagens.into_iter().take(LIMITE_LEMBRETES) {
        saida.conferir_a_mao.push(ConferirAMao {
            validador: ID.to_string(),
            o_que: Texto::literal(img.clone()),
            motivo: msg::metadata_review_screenshot(),
            arquivo: Some(img),
            linha: None,
        });
    }
    if total > LIMITE_LEMBRETES {
        saida.conferir_a_mao.push(ConferirAMao {
            validador: ID.to_string(),
            o_que: Texto::literal("docs/, README"),
            motivo: msg::metadata_too_many_screenshots((total - LIMITE_LEMBRETES) as u64),
            arquivo: None,
            linha: None,
        });
    }
}

impl Validador for Metadados {
    fn id(&self) -> &'static str {
        ID
    }

    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let mut saida = SaidaValidador::default();
        let mut acc = Acumulador::default();

        varrer_arvore(&ctx.escopo, &mut acc);
        varrer_historico(&ctx.escopo, &mut acc, &mut saida);

        for (regra, n) in &acc.excedente {
            saida.conferir_a_mao.push(ConferirAMao {
                validador: ID.to_string(),
                o_que: Texto::literal(*regra),
                motivo: msg::metadata_too_many_findings(*n),
                arquivo: None,
                linha: None,
            });
        }
        if !acc.fora.is_empty() {
            saida.nao_verificados.push(NaoVerificado {
                validador: ID.to_string(),
                o_que: Texto::Msg(msg::metadata_unread_items(acc.fora.len() as u64)),
                motivo: msg::coverage_unreadable(),
                como_resolver: msg::metadata_fix_unread_items(),
            });
        }
        if ctx.visibilidade == Visibilidade::Publica {
            lembretes(&ctx.escopo, &mut saida);
        }

        saida.cobertura = Cobertura {
            itens_varridos: acc.itens_varridos,
            fora: acc.fora,
        };
        saida.criticas = acc.criticas;
        Ok(saida)
    }
}
