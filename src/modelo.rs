//! Tipos centrais do relatório: níveis, categorias, locais, evidências e críticas.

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

/// Evidência de uma crítica. O campo é privado para que valor sensível só entre mascarado.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Evidencia(String);

impl Evidencia {
    /// Para evidência que NÃO é sensível.
    pub fn texto(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// Gera `[REDACTED:<tipo>]`, sem nunca carregar o valor encontrado.
    pub fn mascarada(tipo: &str) -> Self {
        Self(format!("[REDACTED:{tipo}]"))
    }

    pub fn como_str(&self) -> &str {
        &self.0
    }
}

/// Uma crítica emitida por um validador.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Critica {
    pub regra: String,
    pub nivel_origem: Option<Nivel>,
    pub local: Local,
    pub evidencia: Evidencia,
    pub ferramenta: String,
}

/// Algo que um validador não conseguiu verificar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NaoVerificado {
    #[serde(rename = "validator")]
    pub validador: String,
    #[serde(rename = "what")]
    pub o_que: String,
    #[serde(rename = "reason")]
    pub motivo: String,
    #[serde(rename = "how_to_resolve")]
    pub como_resolver: String,
}

/// Id do "validador" que o núcleo usa para itens de `conferir_a_mao` que não vêm de um conector.
pub const VALIDADOR_ESCOPO: &str = "escopo";

/// Algo que o repo-guard não enxerga e precisa de olho humano (`conferir_a_mao[]`, §4.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConferirAMao {
    #[serde(rename = "validator")]
    pub validador: String,
    #[serde(rename = "what")]
    pub o_que: String,
    #[serde(rename = "reason")]
    pub motivo: String,
    #[serde(rename = "file")]
    pub arquivo: Option<String>,
    #[serde(rename = "line")]
    pub linha: Option<u32>,
}

/// Item deixado fora da varredura, com o motivo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ItemFora {
    #[serde(rename = "what")]
    pub o_que: String,
    #[serde(rename = "reason")]
    pub motivo: String,
}

/// O que a varredura cobriu e o que ficou de fora.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Cobertura {
    pub itens_varridos: u64,
    pub fora: Vec<ItemFora>,
}
