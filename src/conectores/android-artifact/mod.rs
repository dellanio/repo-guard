//! Conector `android-artifact` (§4.4 do desenho): lê o APK ou AAB publicado, em Rust e sem Java, e
//! aponta certificado de debug, `debuggable`, `allowBackup`, APK sem assinatura v2/v3, artefato
//! defasado e, em público, Releases antigos inseguros.

pub mod artefato;
pub mod assinatura;
pub mod axml;
pub mod der;
pub mod manifesto;
pub mod proto;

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
