//! Conector `android-build` (§4.4, "Android (stack)"): leitura heurística de `build.gradle` e
//! `build.gradle.kts` (`gradle`), sem executar o Gradle nem nada do repositório.
//!
//! - `signing-password-in-git`: `storePassword`/`keyPassword` escrito como cadeia literal (sem `$`), fora
//!   de bloco `debug`. A evidência é mascarada (`[REDACTED:storePassword]`); o valor nunca sai daqui.
//! - `no-minify`: no bloco `release` de `buildTypes` de um módulo de aplicativo, `isMinifyEnabled`/
//!   `minifyEnabled` falso ou ausente (o padrão do Android Gradle Plugin é desligado).
//! - `old-target-sdk`: `targetSdk`/`targetSdkVersion` literal abaixo de `PISO_TARGET_SDK_PLAY`, num módulo
//!   de aplicativo.
//! - `lint-abort-disabled`: `abortOnError` ou `checkReleaseBuilds` falso em `lint {}`/`lintOptions {}`.
//!
//! Valor que não é literal (variável, catálogo de versões, propriedade) e módulo de aplicativo sem a
//! declaração viram `not_verified` parcial com o motivo, nunca crítica adivinhada nem `ok` calado.

pub mod gradle;

use crate::conectores::android_manifest::em_pasta_gerada;
use crate::escopo::Escopo;
use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto};
use crate::stack::Stack;
use crate::validador::{Contexto, SaidaValidador, Validador};
use gradle::{Arquivo, Valor};

const ID: &str = "android-build";
const SENHA: &str = "android-build.signing-password-in-git";
const MINIFY: &str = "android-build.no-minify";
const TARGET: &str = "android-build.old-target-sdk";
const LINT: &str = "android-build.lint-abort-disabled";

/// O menor `targetSdk` que o Google Play aceita para apps novos e atualizações (desde agosto de 2025).
/// Muda todo ano; o teste `registrado_ativo_e_piso` fixa o valor para a troca ser consciente.
pub const PISO_TARGET_SDK_PLAY: u32 = 35;

const CHAVES_MINIFY: &[&str] = &["isMinifyEnabled", "minifyEnabled"];
const CHAVES_SENHA: &[&str] = &["storePassword", "keyPassword"];
const CHAVES_LINT: &[&str] = &[
    "abortOnError",
    "isAbortOnError",
    "checkReleaseBuilds",
    "isCheckReleaseBuilds",
];

pub struct AndroidBuild;

fn eh_gradle(caminho: &str) -> bool {
    let nome = caminho.rsplit('/').next().unwrap_or(caminho);
    (nome == "build.gradle" || nome == "build.gradle.kts") && !em_pasta_gerada(caminho)
}

struct Execucao<'a> {
    escopo: &'a Escopo,
    saida: SaidaValidador,
}

impl Execucao<'_> {
    fn critica(&mut self, regra: &str, arquivo: &str, linha: u32, evidencia: Evidencia) {
        let grupo = if self.escopo.rastreados.iter().any(|c| c == arquivo) {
            Grupo::Rastreado
        } else {
            Grupo::NaoRastreado
        };
        self.saida.criticas.push(Critica {
            regra: regra.to_string(),
            nivel_origem: None,
            local: Local {
                grupo,
                arquivo: Some(arquivo.to_string()),
                linha: Some(linha),
                commit: None,
            },
            evidencia,
            ferramenta: "repo-guard".to_string(),
        });
    }

    fn nao_verificado(&mut self, arquivo: &str, item: &str, motivo: Msg) {
        self.saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::Msg(msg::android_build_setting_in_file(arquivo, item)),
            motivo,
            como_resolver: msg::android_build_fix_check_value(),
        });
    }

    fn arquivo(&mut self, caminho: &str, texto: &str) {
        let a = Arquivo::novo(texto);
        self.senhas(caminho, &a);
        self.lint(caminho, &a);
        if a.eh_app() {
            self.minify(caminho, &a);
            self.target(caminho, &a);
        }
    }

    fn senhas(&mut self, caminho: &str, a: &Arquivo) {
        for at in a.atribuicoes(CHAVES_SENHA) {
            if a.ancestrais(at.pos).contains(&"debug") {
                continue;
            }
            if let Valor::Texto(t) = &at.valor
                && !t.is_empty()
            {
                self.critica(
                    SENHA,
                    caminho,
                    a.linha(at.pos),
                    Evidencia::mascarada(&at.chave),
                );
            }
        }
    }

    fn lint(&mut self, caminho: &str, a: &Arquivo) {
        let mut nao_literal = false;
        for at in a.atribuicoes(CHAVES_LINT) {
            let anc = a.ancestrais(at.pos);
            if !anc.iter().any(|n| *n == "lint" || *n == "lintOptions") {
                continue;
            }
            match at.valor {
                Valor::Booleano(false) => self.critica(
                    LINT,
                    caminho,
                    a.linha(at.pos),
                    Evidencia::texto(format!("{} = false", at.chave)),
                ),
                Valor::Booleano(true) => {}
                _ => nao_literal = true,
            }
        }
        if nao_literal {
            self.nao_verificado(caminho, "lint", msg::android_build_not_literal());
        }
    }

    fn minify(&mut self, caminho: &str, a: &Arquivo) {
        let blocos = a.blocos("release", Some("buildTypes"));
        if blocos.is_empty() {
            self.nao_verificado(
                caminho,
                "buildTypes.release",
                msg::android_build_not_declared(),
            );
            return;
        }
        let atrib = a.atribuicoes(CHAVES_MINIFY);
        for (abre, fecha) in blocos {
            let dentro: Vec<_> = atrib
                .iter()
                .filter(|at| at.pos > abre && at.pos < fecha)
                .filter(|at| a.ancestrais(at.pos).last() == Some(&"release"))
                .collect();
            if dentro.is_empty() {
                self.critica(
                    MINIFY,
                    caminho,
                    a.linha(abre),
                    Evidencia::msg(msg::android_build_minify_not_set()),
                );
            }
            for at in dentro {
                match at.valor {
                    Valor::Booleano(false) => self.critica(
                        MINIFY,
                        caminho,
                        a.linha(at.pos),
                        Evidencia::texto(format!("{} = false", at.chave)),
                    ),
                    Valor::Booleano(true) => {}
                    _ => self.nao_verificado(caminho, &at.chave, msg::android_build_not_literal()),
                }
            }
        }
    }

    fn target(&mut self, caminho: &str, a: &Arquivo) {
        let atrib = a.atribuicoes(gradle::CHAVES_TARGET);
        if atrib.is_empty() {
            self.nao_verificado(caminho, "targetSdk", msg::android_build_not_declared());
            return;
        }
        let mut nao_literal = false;
        for at in atrib {
            let n = match &at.valor {
                Valor::Inteiro(n) => Some(*n),
                Valor::Texto(t) => t.trim().parse::<u32>().ok(),
                _ => None,
            };
            match n {
                Some(n) if n < PISO_TARGET_SDK_PLAY => self.critica(
                    TARGET,
                    caminho,
                    a.linha(at.pos),
                    Evidencia::msg(msg::android_build_target_sdk_below_floor(
                        PISO_TARGET_SDK_PLAY,
                        n,
                    )),
                ),
                Some(_) => {}
                None => nao_literal = true,
            }
        }
        if nao_literal {
            self.nao_verificado(caminho, "targetSdk", msg::android_build_not_literal());
        }
    }
}

impl Validador for AndroidBuild {
    fn id(&self) -> &'static str {
        ID
    }

    /// O núcleo deixa a stack a cargo do `aplica` de um conector implementado.
    fn aplica(&self, ctx: &Contexto) -> bool {
        ctx.stacks.contains(&Stack::Android)
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let escopo = &ctx.escopo;
        let arquivos: Vec<&String> = escopo
            .rastreados
            .iter()
            .chain(&escopo.nao_rastreados)
            .filter(|c| eh_gradle(c))
            .collect();
        let mut e = Execucao {
            escopo,
            saida: SaidaValidador::default(),
        };
        let mut varridos = 0u64;
        let mut fora = Vec::new();
        for c in arquivos {
            let Some(b) = escopo.ler(c) else {
                fora.push(ItemFora {
                    o_que: Texto::literal(c.as_str()),
                    motivo: msg::coverage_unreadable(),
                });
                continue;
            };
            varridos += 1;
            e.arquivo(c, &String::from_utf8_lossy(&b));
        }
        let mut saida = e.saida;
        saida.cobertura = Cobertura {
            itens_varridos: varridos,
            fora,
        };
        Ok(saida)
    }
}
