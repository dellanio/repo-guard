//! Tipos centrais do relatório: níveis, categorias, locais, evidências e críticas.

use crate::i18n::{Idioma, Msg, t};
use serde::{Deserialize, Serialize};

/// Intensidade de uma crítica. A ordem importa: `Info < Baixo < Medio < Alto < Critico`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Nivel {
    Info,
    #[serde(rename = "low")]
    Baixo,
    #[serde(rename = "medium")]
    Medio,
    #[serde(rename = "high")]
    Alto,
    #[serde(rename = "critical")]
    Critico,
}

/// Sobre o que a regra fala.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Categoria {
    #[serde(rename = "security")]
    Seguranca,
    #[serde(rename = "publication")]
    Publicacao,
    #[serde(rename = "administrative")]
    Administrativa,
}

/// Régua aplicada ao repositório.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Perfil {
    Poc,
    #[serde(rename = "standard")]
    Padrao,
    #[serde(rename = "production")]
    Producao,
}

/// Visibilidade do repositório avaliado.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibilidade {
    #[serde(rename = "public")]
    Publica,
    #[serde(rename = "private")]
    Privada,
}

/// De onde vem o achado.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Grupo {
    #[serde(rename = "tracked")]
    Rastreado,
    #[serde(rename = "untracked")]
    NaoRastreado,
    #[serde(rename = "history")]
    Historico,
    Notes,
    Github,
    #[serde(rename = "artifact")]
    Artefato,
}

/// Onde o achado está.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Local {
    pub grupo: Grupo,
    pub arquivo: Option<String>,
    pub linha: Option<u32>,
    pub commit: Option<String>,
}

/// Texto para pessoas que às vezes é dado do repositório (um caminho, o nome de uma ref) e às vezes
/// uma frase do catálogo. O literal nunca é traduzido; a mensagem só vira texto no idioma do relatório.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Texto {
    Literal(String),
    Msg(Msg),
}

impl Texto {
    pub fn literal(s: impl Into<String>) -> Self {
        Texto::Literal(s.into())
    }

    /// O texto no idioma: o literal como está, a mensagem montada pelo catálogo.
    pub fn em(&self, idioma: Idioma) -> String {
        match self {
            Texto::Literal(s) => s.clone(),
            Texto::Msg(m) => t(idioma, m),
        }
    }

    /// A chave da mensagem, ou `None` para um literal.
    pub fn codigo(&self) -> Option<&'static str> {
        match self {
            Texto::Literal(_) => None,
            Texto::Msg(m) => Some(m.chave()),
        }
    }

    /// O mesmo texto com `f` aplicada ao literal ou aos argumentos da mensagem (nunca ao catálogo).
    pub fn mapear(&self, f: &dyn Fn(&str) -> String) -> Texto {
        match self {
            Texto::Literal(s) => Texto::Literal(f(s)),
            Texto::Msg(m) => Texto::Msg(m.mapear_args(f)),
        }
    }
}

impl From<Msg> for Texto {
    fn from(m: Msg) -> Self {
        Texto::Msg(m)
    }
}

/// Evidência de uma crítica. O conteúdo é privado para que valor sensível só entre mascarado: a única
/// forma de obter a variante mascarada é `mascarada(tipo)`, que nunca recebe o valor encontrado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidencia(TipoEvidencia);

#[derive(Clone, Debug, PartialEq, Eq)]
enum TipoEvidencia {
    /// Dado que NÃO é sensível (o padrão que casou, o nome de uma diretiva), mostrado como está.
    Texto(String),
    /// `[REDACTED:<tipo>]`.
    Mascarada(String),
    /// Frase descritiva do catálogo, montada no idioma do relatório.
    Msg(Msg),
    /// Frase do catálogo sobre um host, que vai também como dado para o waiver.
    DeHost { msg: Msg, host: String },
    /// Dependência vulnerável: o texto mostrado, o nome do pacote e TODOS os ids e aliases do grupo
    /// (o texto corta a lista; o waiver e a deduplicação olham a lista inteira).
    Dependencia {
        texto: String,
        pacote: String,
        ids: Vec<String>,
    },
}

impl Evidencia {
    /// Para evidência que NÃO é sensível e é dado (não frase): nunca traduzida.
    pub fn texto(s: impl Into<String>) -> Self {
        Self(TipoEvidencia::Texto(s.into()))
    }

    /// Gera `[REDACTED:<tipo>]`, sem nunca carregar o valor encontrado.
    pub fn mascarada(tipo: &str) -> Self {
        Self(TipoEvidencia::Mascarada(format!("[REDACTED:{tipo}]")))
    }

    /// Frase descritiva (`"no README at the root"`), com chave e argumentos. Os argumentos nunca
    /// trazem valor sensível.
    pub fn msg(m: Msg) -> Self {
        Self(TipoEvidencia::Msg(m))
    }

    /// Como [`Evidencia::msg`], para um achado de um host só: o texto e o `id` são os mesmos, e o waiver
    /// confere o `host`.
    pub fn de_host(m: Msg, host: impl Into<String>) -> Self {
        Self(TipoEvidencia::DeHost {
            msg: m,
            host: host.into(),
        })
    }

    /// O host do achado; `None` se ele não é de um host.
    pub(crate) fn do_host(&self) -> Option<&str> {
        match &self.0 {
            TipoEvidencia::DeHost { host, .. } => Some(host),
            _ => None,
        }
    }

    /// Evidência de uma dependência vulnerável: `texto` é o que se mostra; `pacote` e `ids` (ids e aliases
    /// do grupo, sem corte) servem ao waiver de dependência e à deduplicação. Não carrega valor sensível.
    pub fn dependencia(
        texto: impl Into<String>,
        pacote: impl Into<String>,
        ids: Vec<String>,
    ) -> Self {
        Self(TipoEvidencia::Dependencia {
            texto: texto.into(),
            pacote: pacote.into(),
            ids,
        })
    }

    /// O pacote e os ids da evidência de dependência; `None` nas demais.
    pub(crate) fn da_dependencia(&self) -> Option<(&str, &[String])> {
        match &self.0 {
            TipoEvidencia::Dependencia { pacote, ids, .. } => {
                Some((pacote.as_str(), ids.as_slice()))
            }
            _ => None,
        }
    }

    /// O texto da evidência no idioma. É o único caminho dos renderizadores até ela.
    pub fn em(&self, idioma: Idioma) -> String {
        match &self.0 {
            TipoEvidencia::Texto(s) | TipoEvidencia::Mascarada(s) => s.clone(),
            TipoEvidencia::Dependencia { texto, .. } => texto.clone(),
            TipoEvidencia::Msg(m) | TipoEvidencia::DeHost { msg: m, .. } => t(idioma, m),
        }
    }

    /// A chave da mensagem quando a evidência é descritiva; `None` para dado literal ou mascarado.
    pub fn codigo(&self) -> Option<&'static str> {
        match &self.0 {
            TipoEvidencia::Msg(m) | TipoEvidencia::DeHost { msg: m, .. } => Some(m.chave()),
            _ => None,
        }
    }

    /// O que entra no `id` público da crítica: o texto do literal ou da máscara, ou, para a frase do
    /// catálogo, `chave(arg=valor,...)` com os argumentos na ordem guardada. Não depende do idioma.
    pub(crate) fn para_id(&self) -> String {
        match &self.0 {
            TipoEvidencia::Texto(s) | TipoEvidencia::Mascarada(s) => s.clone(),
            TipoEvidencia::Dependencia { texto, .. } => texto.clone(),
            TipoEvidencia::Msg(m) | TipoEvidencia::DeHost { msg: m, .. } => {
                let args: Vec<String> = m.args().iter().map(|(n, v)| format!("{n}={v}")).collect();
                format!("{}({})", m.chave(), args.join(","))
            }
        }
    }

    /// A mesma evidência, da mesma variante, com `f` aplicada ao texto do literal ou da máscara, ou
    /// aos argumentos da frase (nunca ao catálogo). Só a neutralização do relatório usa.
    pub(crate) fn mapear(&self, f: &dyn Fn(&str) -> String) -> Self {
        Self(match &self.0 {
            TipoEvidencia::Texto(s) => TipoEvidencia::Texto(f(s)),
            TipoEvidencia::Mascarada(s) => TipoEvidencia::Mascarada(f(s)),
            TipoEvidencia::Msg(m) => TipoEvidencia::Msg(m.mapear_args(f)),
            TipoEvidencia::DeHost { msg, host } => TipoEvidencia::DeHost {
                msg: msg.mapear_args(f),
                host: f(host),
            },
            TipoEvidencia::Dependencia { texto, pacote, ids } => TipoEvidencia::Dependencia {
                texto: f(texto),
                pacote: f(pacote),
                ids: ids.iter().map(|i| f(i)).collect(),
            },
        })
    }
}

/// Quanta certeza há de que o achado é o que a regra diz. A regra declara (`confidence` no
/// `conector.yml`; sem ele, `medium`) e o validador pode ajustar no achado.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confianca {
    #[serde(rename = "high")]
    Alta,
    #[serde(rename = "medium")]
    Media,
    #[serde(rename = "low")]
    Baixa,
}

/// Por que o tratamento de um achado mudou; sai como `reason_code`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoAjuste {
    /// Regra da lista fechada em teste ou fixture: não bloqueia.
    #[serde(rename = "test_context")]
    ContextoDeTeste,
    /// Rastro de agente num repositório informado como privado: aviso, sem mudar o código de saída.
    #[serde(rename = "private_repository")]
    RepositorioPrivado,
    /// Segredo só no histórico, num caminho que ainda existe na árvore: nada muda no tratamento.
    #[serde(rename = "history_file_in_tree")]
    HistoricoArquivoPresente,
    /// Segredo só no histórico, num caminho que não existe mais: nada muda no tratamento.
    #[serde(rename = "history_file_removed")]
    HistoricoArquivoRemovido,
    /// O valor acusado é só o nome de uma variável de ambiente: vira `info`.
    #[serde(rename = "env_reference")]
    ReferenciaDeAmbiente,
    /// Toda interpolação do SQL é literal ou ternário entre literais, escritos ali.
    #[serde(rename = "sql_constant_interpolation")]
    InterpolacaoSqlConstante,
    /// `innerHTML` recebe um literal fixo.
    #[serde(rename = "html_constant_literal")]
    HtmlConstante,
    /// Caminho de unidade sem pasta de usuário: `info`.
    #[serde(rename = "drive_path_without_user")]
    CaminhoSemUsuario,
    /// E-mail de serviço descartável em teste ou fixture: `info`.
    #[serde(rename = "disposable_email_in_test")]
    EmailDescartavelEmTeste,
}

/// O que o validador sabe a mais sobre um achado. O padrão não ajusta nada.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ajuste {
    /// Substitui o nível da regra.
    pub nivel: Option<Nivel>,
    /// Substitui a confiança da regra.
    pub confianca: Option<Confianca>,
    pub motivo: Option<MotivoAjuste>,
    /// Quantas ocorrências o achado agrupa.
    pub ocorrencias: u32,
}

impl Default for Ajuste {
    fn default() -> Self {
        Self {
            nivel: None,
            confianca: None,
            motivo: None,
            ocorrencias: 1,
        }
    }
}

/// Uma crítica emitida por um validador.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Critica {
    pub regra: String,
    pub nivel_origem: Option<Nivel>,
    pub local: Local,
    pub evidencia: Evidencia,
    pub ferramenta: String,
    pub ajuste: Ajuste,
}

/// Algo que um validador não conseguiu verificar. `motivo` dá o `code` do item no JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NaoVerificado {
    pub validador: String,
    pub o_que: Texto,
    pub motivo: Msg,
    pub como_resolver: Msg,
}

/// Id do "validador" que o núcleo usa para itens de `conferir_a_mao` que não vêm de um conector.
pub const VALIDADOR_ESCOPO: &str = "scope";

/// Algo que o repo-guard não enxerga e precisa de olho humano (`conferir_a_mao[]`, §4.9). `motivo` dá
/// o `code` do item no JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConferirAMao {
    pub validador: String,
    pub o_que: Texto,
    pub motivo: Msg,
    pub arquivo: Option<String>,
    pub linha: Option<u32>,
}

/// Item deixado fora da varredura, com o motivo (que dá o `code` do item no JSON).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemFora {
    pub o_que: Texto,
    pub motivo: Msg,
}

/// O que a varredura cobriu e o que ficou de fora.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cobertura {
    pub itens_varridos: u64,
    pub fora: Vec<ItemFora>,
}
