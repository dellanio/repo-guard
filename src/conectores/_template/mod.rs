//! Modelo de conector de sabor `rust` (§4.2). Copie a pasta para `src/conectores/<id>/`, troque
//! `example` pelo id do conector aqui e no `conector.yml` e acrescente uma linha em
//! `src/conectores/mod.rs` (`mod` e `todos()`).
//!
//! Este arquivo só é compilado nos testes da biblioteca, para não envelhecer sem aviso.
//!
//! Regras de um conector: leia só pelo `Escopo` (que nunca segue link simbólico e respeita o limite de
//! tamanho), nunca execute nada do repositório avaliado, não acesse a rede, emita só regras do próprio
//! conector e declare na cobertura o que varreu e o que ficou de fora, com o motivo.

use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, ItemFora, Local, Texto};
use crate::validador::{Contexto, SaidaValidador, Validador};

pub struct Exemplo;

/// Nome de arquivo que o exemplo critica.
const ALVO: &str = "segredo-exemplo.txt";

impl Validador for Exemplo {
    fn id(&self) -> &'static str {
        "example"
    }

    /// Aplicabilidade pelos marcadores de arquivo. A stack declarada no `conector.yml` já é conferida
    /// pelo núcleo; aqui entra só o que for mais fino que isso.
    fn aplica(&self, _ctx: &Contexto) -> bool {
        true
    }

    /// Frase para pessoas nunca vai pronta: o validador guarda uma mensagem (`Msg`, chave e argumentos)
    /// e o relatório monta o texto no idioma escolhido. `Err` com uma mensagem vira `nao_verificado`.
    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let escopo = &ctx.escopo;
        let mut saida = SaidaValidador::default();
        let mut varridos = 0u64;
        let mut fora = Vec::new();
        for caminho in &escopo.rastreados {
            // Leia o conteúdo só se precisar; `None` = acima do limite, link simbólico ou ilegível.
            let Some(_bytes) = escopo.ler(caminho) else {
                // Caminho é dado: `Texto::Literal`, nunca traduzido. O motivo é uma mensagem. Num
                // conector de verdade use as do seu `messages:` (`msg::example_file_too_large(...)`,
                // gerada do `conector.yml`); o modelo usa uma do núcleo porque `_template` fica fora
                // do build.
                fora.push(ItemFora {
                    o_que: Texto::literal(caminho),
                    motivo: msg::coverage_unreadable(),
                });
                continue;
            };
            varridos += 1;
            if caminho.rsplit('/').next() == Some(ALVO) {
                saida.criticas.push(Critica {
                    regra: "example.something-insecure".to_string(),
                    nivel_origem: None,
                    local: Local {
                        grupo: Grupo::Rastreado,
                        arquivo: Some(caminho.clone()),
                        linha: None,
                        commit: None,
                    },
                    // Nunca o valor encontrado: use `Evidencia::mascarada` para dado sensível,
                    // `Evidencia::texto` para dado (o nome que casou) e `Evidencia::msg` para frase.
                    evidencia: Evidencia::texto(ALVO),
                    ferramenta: "repo-guard".to_string(),
                    ajuste: Default::default(),
                });
            }
        }
        // Zero itens varridos vira `nao_verificado` no núcleo, nunca `ok`.
        saida.cobertura = Cobertura {
            itens_varridos: varridos,
            fora,
        };
        Ok(saida)
    }
}

/// Todo conector traz casos com falha e casos limpos. Arquivos de caso ficam em `fixtures/`.
#[cfg(test)]
mod testes {
    use super::*;
    use crate::config::ConfigProjeto;
    use crate::escopo::Escopo;
    use crate::modelo::{Perfil, Visibilidade};

    fn ctx(raiz: &std::path::Path, rastreados: &[&str]) -> Contexto {
        Contexto {
            escopo: Escopo::para_teste(
                raiz.to_path_buf(),
                rastreados.iter().map(|s| s.to_string()).collect(),
                vec![],
            ),
            stacks: vec![],
            perfil: Perfil::Padrao,
            visibilidade: Visibilidade::Privada,
            config: ConfigProjeto::default(),
            denylist: None,
        }
    }

    #[test]
    fn caso_com_falha_e_caso_limpo() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(ALVO), "x").unwrap();
        std::fs::write(d.path().join("README.md"), "x").unwrap();

        let falha = Exemplo
            .executar(&ctx(d.path(), &[ALVO, "README.md"]))
            .unwrap();
        assert_eq!(falha.criticas.len(), 1);
        assert_eq!(falha.criticas[0].regra, "example.something-insecure");
        assert_eq!(falha.cobertura.itens_varridos, 2);

        let limpo = Exemplo.executar(&ctx(d.path(), &["README.md"])).unwrap();
        assert!(limpo.criticas.is_empty());
        assert_eq!(limpo.cobertura.itens_varridos, 1);
    }
}
