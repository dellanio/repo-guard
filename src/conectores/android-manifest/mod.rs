//! Conector `android-manifest` (§4.4, "Android (stack)"): lê cada `AndroidManifest.xml` do escopo (todos os
//! conjuntos de fontes) com um leitor XML próprio (`xml`), sem executar nada.
//!
//! - `debuggable`: `android:debuggable="true"` fora de conjunto de debug.
//! - `allow-backup`: `android:allowBackup="true"`, ou ausente no manifesto `main` de um módulo de app com
//!   `targetSdk < 31` (a partir do Android 12 o `adb backup` não copia mais os dados do app; ver o README).
//! - `cleartext`: `android:usesCleartextTraffic="true"`, ou `cleartextTrafficPermitted="true"` no
//!   `<base-config>` do `network_security_config` referenciado (`<domain-config>` é exceção legítima).
//! - `missing-network-security-config`: `main` de um módulo de app sem `android:networkSecurityConfig`.
//! - `exported-without-permission`: componente exportado (explícito; implícito por `<intent-filter>` com
//!   `targetSdk < 31`; `<provider>` sem `exported` com `targetSdk < 17`) sem `android:permission`, fora os
//!   que precisam ser exportados: a atividade cujos filtros são todos de entrada (`MAIN` + `LAUNCHER`) ou de
//!   deep link (`VIEW` + `BROWSABLE` + `<data android:scheme>`), e o receptor cujos filtros só têm broadcasts
//!   protegidos do sistema (`BOOT_COMPLETED`...).
//!
//! Módulo de app: o Gradle do módulo aplica o plugin de app (ver `gradle::Arquivo::tipo`); sem Gradle, ou
//! com tipo indefinido, o manifesto que tem a atividade de entrada. Os testes de ausência e o
//! `not_verified` por `targetSdk` não resolvido valem só nele: numa biblioteca, o que conta é o app que a
//! mescla. O `targetSdk` vem do Gradle do módulo e, se ele não declara, do `<uses-sdk>` do manifesto.
//! - `dangerous-permission`: permissões perigosas (SMS, localização, contatos, câmera, microfone, registro de
//!   chamadas, armazenamento, notificações...), nível `info`.
//!
//! Conjuntos de debug e de teste são lidos e contados, mas não geram crítica: não vão para o release. Valor
//! que só se resolve no build (placeholder `${x}`, recurso `@bool/x`, `targetSdk` em variável) vira
//! `not_verified` parcial, nunca `ok` calado. A evidência é o atributo ou o nome do componente, nunca
//! trecho do arquivo.

pub mod xml;

use crate::conectores::android_build::gradle::{self, Sdk, TipoModulo};
use crate::escopo::Escopo;
use crate::i18n::{Msg, msg};
use crate::modelo::{Cobertura, Critica, Evidencia, Grupo, ItemFora, Local, NaoVerificado, Texto};
use crate::stack::Stack;
use crate::validador::{Contexto, SaidaValidador, Validador};
use xml::Elemento;

const ID: &str = "android-manifest";
const DEBUGGABLE: &str = "android-manifest.debuggable";
const CLEARTEXT: &str = "android-manifest.cleartext";
const EXPORTADO: &str = "android-manifest.exported-without-permission";
const BACKUP: &str = "android-manifest.allow-backup";
const SEM_NSC: &str = "android-manifest.missing-network-security-config";
const PERIGOSA: &str = "android-manifest.dangerous-permission";

/// `targetSdk` a partir do qual `allowBackup` ausente deixa de valer como ligado e um `<intent-filter>`
/// deixa de exportar o componente sozinho (Android 12).
const TARGET_ANDROID_12: u32 = 31;
/// Até aqui (exclusive) um `<provider>` sem `android:exported` é exportado (Android 4.2).
const TARGET_PROVIDER_FECHADO: u32 = 17;

/// Pastas de saída gerada, iguais às que a detecção de stack ignora.
const PASTAS_GERADAS: &[&str] = &["build", ".gradle", "node_modules", "target", ".git"];

/// Broadcasts que só o sistema envia. O receptor que só escuta estes precisa ser exportado, e a isenção é
/// uma decisão de ruído, não uma garantia: outro app ainda pode mandar uma `Intent` explícita (sem ação ou
/// com outra) a um receptor exportado, então o `onReceive` precisa conferir a ação.
const BROADCASTS_PROTEGIDOS: &[&str] = &[
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.LOCKED_BOOT_COMPLETED",
    "android.intent.action.MY_PACKAGE_REPLACED",
    "android.intent.action.PACKAGE_REPLACED",
    "android.intent.action.TIMEZONE_CHANGED",
    "android.intent.action.TIME_SET",
    "android.intent.action.LOCALE_CHANGED",
    "android.intent.action.USER_PRESENT",
];

const COMPONENTES: &[&str] = &[
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
];

/// Permissões perigosas (nível de proteção `dangerous` e as especiais de armazenamento).
const PERMISSOES_PERIGOSAS: &[&str] = &[
    // SMS
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_SMS",
    "RECEIVE_MMS",
    "RECEIVE_WAP_PUSH",
    // Localização
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION",
    // Contatos e contas
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "GET_ACCOUNTS",
    // Câmera e microfone
    "CAMERA",
    "RECORD_AUDIO",
    // Registro de chamadas e telefone
    "READ_CALL_LOG",
    "WRITE_CALL_LOG",
    "PROCESS_OUTGOING_CALLS",
    "CALL_PHONE",
    "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS",
    // Armazenamento
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "MANAGE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES",
    "READ_MEDIA_VIDEO",
    "READ_MEDIA_AUDIO",
    // Sensores corporais e notificações
    "BODY_SENSORS",
    "BODY_SENSORS_BACKGROUND",
    "POST_NOTIFICATIONS",
];

pub struct AndroidManifesto;

/// `true` se algum segmento de pasta de `caminho` é de saída gerada.
pub fn em_pasta_gerada(caminho: &str) -> bool {
    let mut seg: Vec<&str> = caminho.split('/').collect();
    seg.pop();
    seg.iter().any(|s| PASTAS_GERADAS.contains(s))
}

/// O conjunto de fontes de `caminho` (`app/src/<conjunto>/…`), se houver.
pub fn conjunto(caminho: &str) -> Option<&str> {
    let seg: Vec<&str> = caminho.split('/').collect();
    seg.windows(3).find(|w| w[0] == "src").map(|w| w[1])
}

/// `true` para conjunto de debug (`debug`, `<sabor>Debug`) ou de teste (`test`, `androidTest`, `testFixtures` e as
/// variantes `test<Nome>`); um sabor que só começa com "test" (`testnet`) é entregue.
pub fn conjunto_nao_entregue(nome: &str) -> bool {
    nome == "debug"
        || nome.ends_with("Debug")
        // `testFixtures` e `testFixtures<Nome>` caem no `test<Nome>`.
        || ["test", "androidTest"].iter().any(|p| {
            nome.strip_prefix(p)
                .is_some_and(|r| r.is_empty() || r.starts_with(|c: char| c.is_ascii_uppercase()))
        })
}

/// `true` se `caminho` está num conjunto de debug ou de teste.
pub fn em_conjunto_nao_entregue(caminho: &str) -> bool {
    conjunto(caminho).is_some_and(conjunto_nao_entregue)
}

fn nome_do_arquivo(caminho: &str) -> &str {
    caminho.rsplit('/').next().unwrap_or(caminho)
}

/// Os arquivos que este conector lê ou pode ler: `AndroidManifest.xml` e `res/xml/*.xml`, fora das pastas
/// geradas. É o que o `patterns` consulta para descartar os achados `mobile.android-*` (dono único).
pub fn arquivo_lido(caminho: &str) -> bool {
    if em_pasta_gerada(caminho) {
        return false;
    }
    nome_do_arquivo(caminho) == "AndroidManifest.xml"
        || (caminho.ends_with(".xml")
            && caminho
                .rsplit_once('/')
                .is_some_and(|(pasta, _)| pasta == "res/xml" || pasta.ends_with("/res/xml")))
}

/// A pasta do módulo de um manifesto: o que vem antes de `src/<conjunto>/`, ou a pasta do próprio arquivo.
fn modulo(caminho: &str) -> String {
    let seg: Vec<&str> = caminho.split('/').collect();
    if let Some(i) = seg.windows(3).position(|w| w[0] == "src") {
        return seg[..i].join("/");
    }
    seg[..seg.len() - 1].join("/")
}

fn juntar(pasta: &str, nome: &str) -> String {
    if pasta.is_empty() {
        nome.to_string()
    } else {
        format!("{pasta}/{nome}")
    }
}

struct Execucao<'a> {
    escopo: &'a Escopo,
    caminhos: Vec<&'a String>,
    saida: SaidaValidador,
    varridos: u64,
    fora: Vec<ItemFora>,
}

impl Execucao<'_> {
    fn grupo(&self, caminho: &str) -> Grupo {
        if self.escopo.rastreados.iter().any(|c| c == caminho) {
            Grupo::Rastreado
        } else {
            Grupo::NaoRastreado
        }
    }

    fn existe(&self, caminho: &str) -> bool {
        self.caminhos.iter().any(|c| *c == caminho)
    }

    fn ler(&mut self, caminho: &str) -> Option<String> {
        match self.escopo.ler(caminho) {
            Some(b) => Some(String::from_utf8_lossy(&b).into_owned()),
            None => {
                self.fora.push(ItemFora {
                    o_que: Texto::literal(caminho),
                    motivo: msg::coverage_unreadable(),
                });
                None
            }
        }
    }

    fn critica(&mut self, regra: &str, arquivo: &str, linha: u32, evidencia: Evidencia) {
        self.saida.criticas.push(Critica {
            regra: regra.to_string(),
            nivel_origem: None,
            local: Local {
                grupo: self.grupo(arquivo),
                arquivo: Some(arquivo.to_string()),
                linha: Some(linha),
                commit: None,
            },
            evidencia,
            ferramenta: "repo-guard".to_string(),
            ajuste: Default::default(),
        });
    }

    fn nao_verificado(&mut self, arquivo: &str, item: &str, motivo: Msg, como: Msg) {
        self.saida.nao_verificados.push(NaoVerificado {
            validador: ID.to_string(),
            o_que: Texto::Msg(msg::android_manifest_item_in_file(arquivo, item)),
            motivo,
            como_resolver: como,
        });
    }

    /// O tipo do módulo (`None` sem Gradle legível) e o `targetSdk`: o literal do Gradle; sem declaração no
    /// Gradle, o `<uses-sdk>` do manifesto.
    fn modulo_info(&mut self, manifesto: &str, raiz: &Elemento) -> (Option<TipoModulo>, Alvo) {
        let m = modulo(manifesto);
        let mut tipo = None;
        let mut alvo = Alvo::Ausente;
        for nome in ["build.gradle.kts", "build.gradle"] {
            let g = juntar(&m, nome);
            if !self.existe(&g) {
                continue;
            }
            let Some(texto) = self.escopo.ler(&g) else {
                continue;
            };
            let a = gradle::Arquivo::novo(&String::from_utf8_lossy(&texto));
            tipo = Some(a.tipo());
            alvo = match gradle::target_sdk(&a) {
                Sdk::Literal(n, _) => Alvo::Literal(n),
                Sdk::NaoResolvido(_) => Alvo::NaoLiteral,
                Sdk::Ausente => Alvo::Ausente,
            };
            break;
        }
        if alvo == Alvo::Ausente
            && let Some(v) = raiz
                .filhos_de("uses-sdk")
                .find_map(|u| u.atributo("android:targetSdkVersion"))
        {
            alvo = v.trim().parse().map_or(Alvo::NaoLiteral, Alvo::Literal);
        }
        (tipo, alvo)
    }

    fn manifesto(&mut self, caminho: &str) {
        let Some(texto) = self.ler(caminho) else {
            return;
        };
        self.varridos += 1;
        let raiz = match xml::ler(&texto) {
            Ok(r) if r.nome == "manifest" => r,
            _ => {
                self.nao_verificado(
                    caminho,
                    "AndroidManifest.xml",
                    msg::android_manifest_invalid_xml(),
                    msg::android_manifest_fix_invalid_xml(),
                );
                return;
            }
        };
        if em_conjunto_nao_entregue(caminho) {
            return;
        }
        let (tipo, alvo) = self.modulo_info(caminho, &raiz);
        let app = match tipo {
            Some(TipoModulo::App) => true,
            Some(TipoModulo::NaoApp) => false,
            // Sem Gradle, ou tipo indefinido (o `android-build` já marca o módulo): é app se tem a entrada.
            Some(TipoModulo::Indefinido) | None => raiz
                .filhos_de("application")
                .any(|a| a.filhos.iter().any(entrada)),
        };
        // Testes de ausência só no `main` (ou fora do layout de conjuntos) de um app: os outros manifestos são
        // sobreposições, e o de uma biblioteca é mesclado no do app.
        let principal = app && conjunto(caminho).is_none_or(|c| c == "main");
        let contexto = Modulo {
            principal,
            app,
            alvo,
        };

        for p in raiz
            .filhos
            .iter()
            .filter(|e| e.nome == "uses-permission" || e.nome == "uses-permission-sdk-23")
        {
            if removido(p) {
                continue;
            }
            let Some(nome) = p.atributo("android:name") else {
                continue;
            };
            let curto = nome.strip_prefix("android.permission.").unwrap_or("");
            if PERMISSOES_PERIGOSAS.contains(&curto) {
                self.critica(PERIGOSA, caminho, p.linha, Evidencia::texto(nome));
            }
        }

        for app in raiz.filhos_de("application") {
            self.aplicacao(caminho, app, &contexto);
        }
    }

    /// O `not_verified` de um `targetSdk` que não se resolve, com o motivo do que falta.
    fn alvo_nao_resolvido(&mut self, caminho: &str, item: &str, alvo: Alvo) {
        let motivo = if alvo == Alvo::NaoLiteral {
            msg::android_manifest_target_sdk_unresolved()
        } else {
            msg::android_manifest_target_sdk_missing()
        };
        self.nao_verificado(
            caminho,
            item,
            motivo,
            msg::android_manifest_fix_check_merged(),
        );
    }

    fn aplicacao(&mut self, caminho: &str, app: &Elemento, m: &Modulo) {
        let fix = msg::android_manifest_fix_check_merged;
        let principal = m.principal;
        // debuggable
        match booleano(app.atributo("android:debuggable")) {
            Bool::Sim => self.critica(
                DEBUGGABLE,
                caminho,
                app.linha_de("android:debuggable"),
                Evidencia::texto("android:debuggable=\"true\""),
            ),
            Bool::Outro => self.nao_verificado(
                caminho,
                "android:debuggable",
                msg::android_manifest_value_not_literal(),
                fix(),
            ),
            Bool::Nao | Bool::Ausente => {}
        }
        // allowBackup
        match booleano(app.atributo("android:allowBackup")) {
            Bool::Sim => self.critica(
                BACKUP,
                caminho,
                app.linha_de("android:allowBackup"),
                Evidencia::texto("android:allowBackup=\"true\""),
            ),
            Bool::Outro => self.nao_verificado(
                caminho,
                "android:allowBackup",
                msg::android_manifest_value_not_literal(),
                fix(),
            ),
            Bool::Ausente if principal => match m.alvo {
                Alvo::Literal(t) if t < TARGET_ANDROID_12 => self.critica(
                    BACKUP,
                    caminho,
                    app.linha,
                    Evidencia::msg(msg::android_manifest_allow_backup_default(t)),
                ),
                Alvo::Literal(_) => {}
                a => self.alvo_nao_resolvido(caminho, "android:allowBackup", a),
            },
            Bool::Nao | Bool::Ausente => {}
        }
        // usesCleartextTraffic
        match booleano(app.atributo("android:usesCleartextTraffic")) {
            Bool::Sim => self.critica(
                CLEARTEXT,
                caminho,
                app.linha_de("android:usesCleartextTraffic"),
                Evidencia::texto("android:usesCleartextTraffic=\"true\""),
            ),
            Bool::Outro => self.nao_verificado(
                caminho,
                "android:usesCleartextTraffic",
                msg::android_manifest_value_not_literal(),
                fix(),
            ),
            Bool::Nao | Bool::Ausente => {}
        }
        // networkSecurityConfig
        match app.atributo("android:networkSecurityConfig") {
            None if principal => self.critica(
                SEM_NSC,
                caminho,
                app.linha,
                Evidencia::msg(msg::android_manifest_missing_network_config()),
            ),
            None => {}
            Some(r) => self.config_de_rede(caminho, r),
        }
        // componentes
        for c in app
            .filhos
            .iter()
            .filter(|c| COMPONENTES.contains(&c.nome.as_str()))
        {
            self.componente(caminho, c, m);
        }
    }

    fn componente(&mut self, caminho: &str, c: &Elemento, m: &Modulo) {
        if removido(c)
            || so_entrada_e_deep_link(c)
            || so_broadcasts_protegidos(c)
            || tem_permissao(c)
        {
            return;
        }
        let nome = c.atributo("android:name").unwrap_or("?").to_string();
        let tipo = c.nome.clone();
        let item = format!("android:exported ({nome})");
        let fix = msg::android_manifest_fix_check_merged;
        match booleano(c.atributo("android:exported")) {
            Bool::Sim => self.critica(
                EXPORTADO,
                caminho,
                c.linha,
                Evidencia::msg(msg::android_manifest_exported_explicit(&tipo, &nome)),
            ),
            Bool::Nao => {}
            Bool::Outro => self.nao_verificado(
                caminho,
                &item,
                msg::android_manifest_value_not_literal(),
                fix(),
            ),
            Bool::Ausente => {
                let limite = if c.filhos_de("intent-filter").next().is_some() {
                    TARGET_ANDROID_12
                } else if c.nome == "provider" {
                    TARGET_PROVIDER_FECHADO
                } else {
                    return;
                };
                match m.alvo {
                    Alvo::Literal(t) if t < limite => self.critica(
                        EXPORTADO,
                        caminho,
                        c.linha,
                        Evidencia::msg(msg::android_manifest_exported_implicit(&tipo, &nome, t)),
                    ),
                    Alvo::Literal(_) => {}
                    // Numa biblioteca, vale o `targetSdk` do app que a mescla.
                    a if m.app => self.alvo_nao_resolvido(caminho, &item, a),
                    _ => {}
                }
            }
        }
    }

    /// Resolve `@xml/<nome>` nos `res/xml/` do módulo (todos os conjuntos entregues) e confere o
    /// `<base-config>`.
    fn config_de_rede(&mut self, manifesto: &str, referencia: &str) {
        let fix = msg::android_manifest_fix_check_merged;
        let Some(nome) = referencia.strip_prefix("@xml/").filter(|n| {
            !n.is_empty()
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        }) else {
            self.nao_verificado(
                manifesto,
                "android:networkSecurityConfig",
                msg::android_manifest_value_not_literal(),
                fix(),
            );
            return;
        };
        let m = modulo(manifesto);
        let arquivo = format!("res/xml/{nome}.xml");
        let prefixo = juntar(&m, "src/");
        let candidatos: Vec<String> = self
            .caminhos
            .iter()
            .filter(|c| {
                (c.starts_with(&prefixo) && c.ends_with(&format!("/{arquivo}")))
                    || **c == &juntar(&m, &arquivo)
            })
            .filter(|c| !em_conjunto_nao_entregue(c) && !em_pasta_gerada(c))
            .map(|c| (*c).clone())
            .collect();
        if candidatos.is_empty() {
            self.nao_verificado(
                manifesto,
                "android:networkSecurityConfig",
                msg::android_manifest_network_config_not_found(referencia),
                fix(),
            );
            return;
        }
        for c in candidatos {
            let Some(texto) = self.ler(&c) else { continue };
            self.varridos += 1;
            let Ok(raiz) = xml::ler(&texto) else {
                self.nao_verificado(
                    &c,
                    "network-security-config",
                    msg::android_manifest_invalid_xml(),
                    msg::android_manifest_fix_invalid_xml(),
                );
                continue;
            };
            for b in raiz.filhos_de("base-config") {
                match booleano(b.atributo("cleartextTrafficPermitted")) {
                    Bool::Sim => self.critica(
                        CLEARTEXT,
                        &c,
                        b.linha,
                        Evidencia::texto("<base-config cleartextTrafficPermitted=\"true\">"),
                    ),
                    Bool::Outro => self.nao_verificado(
                        &c,
                        "cleartextTrafficPermitted",
                        msg::android_manifest_value_not_literal(),
                        fix(),
                    ),
                    Bool::Nao | Bool::Ausente => {}
                }
            }
        }
    }
}

/// O `targetSdk` do módulo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alvo {
    Literal(u32),
    /// Declarado, mas não é número literal (variável, catálogo de versões).
    NaoLiteral,
    /// Nem o Gradle do módulo nem o manifesto declaram.
    Ausente,
}

/// O que vale para os testes de um manifesto.
struct Modulo {
    /// `main` de um módulo de app: os testes de ausência valem.
    principal: bool,
    app: bool,
    alvo: Alvo,
}

enum Bool {
    Sim,
    Nao,
    Ausente,
    /// Placeholder (`${x}`), recurso (`@bool/x`) ou texto que não é booleano.
    Outro,
}

fn booleano(v: Option<&str>) -> Bool {
    match v.map(str::trim) {
        None => Bool::Ausente,
        Some("true") => Bool::Sim,
        Some("false") => Bool::Nao,
        Some(_) => Bool::Outro,
    }
}

fn removido(e: &Elemento) -> bool {
    e.atributo("tools:node") == Some("remove")
}

/// Atividade (ou alias) com `MAIN` + `LAUNCHER` (ou `LEANBACK_LAUNCHER`).
fn entrada(c: &Elemento) -> bool {
    if c.nome != "activity" && c.nome != "activity-alias" {
        return false;
    }
    c.filhos_de("intent-filter").any(filtro_de_entrada)
}

/// Filtro de entrada: `MAIN` + `LAUNCHER` (ou `LEANBACK_LAUNCHER`).
fn filtro_de_entrada(f: &Elemento) -> bool {
    let acao = f
        .filhos_de("action")
        .any(|a| a.atributo("android:name") == Some("android.intent.action.MAIN"));
    let categoria = f.filhos_de("category").any(|a| {
        matches!(
            a.atributo("android:name"),
            Some("android.intent.category.LAUNCHER" | "android.intent.category.LEANBACK_LAUNCHER")
        )
    });
    acao && categoria
}

/// Filtro de deep link real: ação `VIEW`, categoria `BROWSABLE` e um `<data>` com `android:scheme`.
fn filtro_de_deep_link(f: &Elemento) -> bool {
    f.filhos_de("action")
        .any(|a| a.atributo("android:name") == Some("android.intent.action.VIEW"))
        && f.filhos_de("category")
            .any(|a| a.atributo("android:name") == Some("android.intent.category.BROWSABLE"))
        && f.filhos_de("data").any(|d| {
            d.atributo("android:scheme")
                .is_some_and(|v| !v.trim().is_empty())
        })
}

/// Atividade (ou alias) exportada por necessidade: tem filtro, e **todo** `<intent-filter>` é de entrada
/// ou de deep link real. Um filtro a mais (ação própria, `BROWSABLE` sem `VIEW` ou sem esquema) mantém a
/// crítica.
fn so_entrada_e_deep_link(c: &Elemento) -> bool {
    if c.nome != "activity" && c.nome != "activity-alias" {
        return false;
    }
    let mut filtros = c.filhos_de("intent-filter").peekable();
    filtros.peek().is_some() && filtros.all(|f| filtro_de_entrada(f) || filtro_de_deep_link(f))
}

/// Receptor cujos filtros só têm ações protegidas do sistema (e pelo menos uma).
fn so_broadcasts_protegidos(c: &Elemento) -> bool {
    if c.nome != "receiver" {
        return false;
    }
    let acoes: Vec<Option<&str>> = c
        .filhos_de("intent-filter")
        .flat_map(|f| f.filhos_de("action").map(|a| a.atributo("android:name")))
        .collect();
    !acoes.is_empty()
        && acoes
            .iter()
            .all(|a| a.is_some_and(|n| BROADCASTS_PROTEGIDOS.contains(&n)))
}

fn tem_permissao(c: &Elemento) -> bool {
    let tem = |n: &str| c.atributo(n).is_some_and(|v| !v.trim().is_empty());
    tem("android:permission") || (tem("android:readPermission") && tem("android:writePermission"))
}

impl Validador for AndroidManifesto {
    fn id(&self) -> &'static str {
        ID
    }

    /// O núcleo deixa a stack a cargo do `aplica` de um conector implementado.
    fn aplica(&self, ctx: &Contexto) -> bool {
        ctx.stacks.contains(&Stack::Android)
    }

    fn executar(&self, ctx: &Contexto) -> Result<SaidaValidador, Msg> {
        let escopo = &ctx.escopo;
        let caminhos: Vec<&String> = escopo
            .rastreados
            .iter()
            .chain(&escopo.nao_rastreados)
            .collect();
        let manifestos: Vec<String> = caminhos
            .iter()
            .filter(|c| nome_do_arquivo(c) == "AndroidManifest.xml" && !em_pasta_gerada(c))
            .map(|c| (*c).clone())
            .collect();
        let mut e = Execucao {
            escopo,
            caminhos,
            saida: SaidaValidador::default(),
            varridos: 0,
            fora: Vec::new(),
        };
        for m in &manifestos {
            e.manifesto(m);
        }
        let mut saida = e.saida;
        saida.cobertura = Cobertura {
            itens_varridos: e.varridos,
            fora: e.fora,
        };
        Ok(saida)
    }
}
