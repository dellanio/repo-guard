//! Leitor de notebooks do Jupyter (nbformat 4 ou mais novo): as imagens e os PDFs em Base64 das saídas e
//! dos anexos das células, os autores declarados em `metadata.authors` e o nome que o Colab grava em cada
//! célula que alguém rodou. O texto das células e das saídas não é lido aqui (é o `personal-data` que o
//! lê).
//!
//! O JSON veio de fora e é percorrido em fluxo, sem montar a árvore: só a imagem da vez fica na memória.
//! Toda ocorrência de uma chave repetida é lida, para uma não esconder a outra. O que não tem a forma do
//! nbformat deixa o arquivo como não lido, e a leitura do resto continua.

use super::documentos::{LIMITE_BUSCA, LIMITE_TRABALHO_EMBUTIDO};
use super::formatos::{Coletor, Falha, Formato, embutido};
use base64::alphabet;
use base64::engine::{DecodePaddingMode, Engine, GeneralPurpose, GeneralPurposeConfig};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;

/// Base64 padrão, com ou sem o preenchimento do fim.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

struct Estado<'a> {
    c: &'a mut Coletor,
    versao: Option<u64>,
    tem_celulas: bool,
    /// Base64 da imagem da vez, sem os espaços.
    imagem: Vec<u8>,
    falha: Option<Falha>,
}

impl Estado<'_> {
    /// Guarda a primeira falha; a leitura do resto continua.
    fn anotar(&mut self, f: Falha) {
        self.falha.get_or_insert(f);
    }

    fn trecho(&mut self, v: &str) {
        self.imagem
            .extend(v.bytes().filter(|b| !b.is_ascii_whitespace()));
    }

    /// Decodifica a imagem da vez e a passa ao leitor do formato.
    fn abrir_imagem(&mut self, f: Formato) {
        let Ok(bytes) = BASE64.decode(&self.imagem) else {
            return self.anotar(Falha::Malformado);
        };
        if bytes.len() as u64 > f.limite() {
            return self.anotar(Falha::NaoSuportado);
        }
        if let Err(falha) = embutido(self.c, f, &bytes) {
            self.anotar(falha);
        }
    }
}

/// O formato de um tipo MIME que é aberto, sem diferenciar maiúsculas e sem os parâmetros.
fn formato_do_mime(mime: &str) -> Option<Formato> {
    let base = mime.split(';').next().unwrap_or_default().trim();
    match base.to_ascii_lowercase().as_str() {
        "image/png" | "image/x-png" => Some(Formato::Png),
        "image/jpeg" | "image/jpg" | "image/pjpeg" => Some(Formato::Jpeg),
        "image/webp" => Some(Formato::Webp),
        "image/heic" | "image/heif" | "image/avif" => Some(Formato::Heif),
        "application/pdf" => Some(Formato::Pdf),
        _ => None,
    }
}

/// Onde a leitura está no JSON.
#[derive(Clone, Copy)]
enum No {
    Raiz,
    Versao,
    Metadados,
    Autores,
    Autor,
    Nome,
    Celulas,
    Celula,
    /// `metadata` de uma célula, onde o Colab grava `executionInfo.user.displayName`.
    MetaCelula,
    Execucao,
    Usuario,
    Saidas,
    Saida,
    Anexos,
    /// Os dados de uma saída ou de um anexo, por tipo MIME.
    Pacote,
    /// O Base64 de uma imagem: uma string ou uma lista delas.
    Imagem,
    Trecho,
}

struct Ver<'e, 'a>(No, &'e mut Estado<'a>);

impl Ver<'_, '_> {
    /// Um valor que não tem a forma esperada ali.
    fn inesperado<E>(self) -> Result<(), E> {
        self.1.anotar(Falha::Malformado);
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Ver<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Ver<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        self.inesperado()
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        self.inesperado()
    }

    fn visit_u64<E>(self, v: u64) -> Result<(), E> {
        match self.0 {
            No::Versao if self.1.versao.is_none() => {
                self.1.versao = Some(v);
                Ok(())
            }
            _ => self.inesperado(),
        }
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        self.inesperado()
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        match self.0 {
            // `null` num objeto ou nome de quem rodou: não há o que ler.
            No::MetaCelula | No::Execucao | No::Usuario | No::Nome => Ok(()),
            _ => self.inesperado(),
        }
    }

    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        match self.0 {
            // O nbformat pede objetos em `authors`; um nome solto também é um nome.
            No::Autor | No::Nome => self.1.c.autor(v),
            No::Imagem | No::Trecho => self.1.trecho(v),
            _ => return self.inesperado(),
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let item = match self.0 {
            No::Celulas => {
                self.1.tem_celulas = true;
                No::Celula
            }
            No::Saidas => No::Saida,
            No::Autores => No::Autor,
            No::Imagem => No::Trecho,
            _ => {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                return self.inesperado();
            }
        };
        while seq.next_element_seed(Ver(item, &mut *self.1))?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Ver(no, e) = self;
        if !matches!(
            no,
            No::Raiz
                | No::Metadados
                | No::Autor
                | No::Celula
                | No::MetaCelula
                | No::Execucao
                | No::Usuario
                | No::Saida
                | No::Anexos
                | No::Pacote
        ) {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            e.anotar(Falha::Malformado);
            return Ok(());
        }
        while let Some(chave) = map.next_key::<String>()? {
            let filho = match (no, chave.as_str()) {
                (No::Raiz, "nbformat") => Some(No::Versao),
                (No::Raiz, "metadata") => Some(No::Metadados),
                (No::Raiz, "cells") => Some(No::Celulas),
                (No::Metadados, "authors") => Some(No::Autores),
                (No::Autor, "name") => Some(No::Nome),
                (No::Celula, "metadata") => Some(No::MetaCelula),
                (No::MetaCelula, "executionInfo") => Some(No::Execucao),
                (No::Execucao, "user") => Some(No::Usuario),
                (No::Usuario, "displayName") => Some(No::Nome),
                (No::Celula, "outputs") => Some(No::Saidas),
                (No::Celula, "attachments") => Some(No::Anexos),
                (No::Saida, "data") => Some(No::Pacote),
                (No::Anexos, _) => Some(No::Pacote),
                (No::Pacote, mime) => match formato_do_mime(mime) {
                    Some(f) => {
                        e.imagem.clear();
                        map.next_value_seed(Ver(No::Imagem, &mut *e))?;
                        e.abrir_imagem(f);
                        continue;
                    }
                    None => None,
                },
                _ => None,
            };
            match filho {
                Some(filho) => map.next_value_seed(Ver(filho, &mut *e))?,
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

pub(super) fn ler_notebook(c: &mut Coletor, b: &[u8]) -> Result<(), Falha> {
    c.limitar_documento(LIMITE_BUSCA, LIMITE_TRABALHO_EMBUTIDO);
    let mut e = Estado {
        c,
        versao: None,
        tem_celulas: false,
        imagem: Vec::new(),
        falha: None,
    };
    let mut json = serde_json::Deserializer::from_slice(b);
    Ver(No::Raiz, &mut e)
        .deserialize(&mut json)
        .and_then(|()| json.end())
        .map_err(|_| Falha::Malformado)?;
    // Antes do 4, as células ficam em `worksheets`, que não é aberto.
    if e.versao.is_some_and(|v| v < 4) {
        return Err(Falha::NaoSuportado);
    }
    if e.versao.is_none() || !e.tem_celulas {
        return Err(Falha::Malformado);
    }
    if e.c.busca_cortada() {
        e.anotar(Falha::NaoSuportado);
    }
    e.falha.map_or(Ok(()), Err)
}
