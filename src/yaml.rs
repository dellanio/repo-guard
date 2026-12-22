//! Leitura de YAML que vem do repositório avaliado.
//!
//! O `serde_yaml_ng` limita a quantidade de saltos de alias, não o tamanho expandido: poucos KB de
//! `&a` e `*a` viram bilhões de nós e o processo morre sem memória, sem relatório. Antes de montar
//! qualquer valor, uma primeira passada conta o que a expansão produziria, descartando tudo.

use serde::de::{
    DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, Error, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use std::fmt;

/// Nós (valores, chaves e coleções) depois de expandir os aliases.
const MAX_NOS: u64 = 1_000_000;
/// Bytes de texto depois de expandir os aliases.
const MAX_BYTES: u64 = 32 << 20;
/// Aberturas `[` e `{` no texto inteiro. O leitor confere todos os níveis abertos a cada token, então 64 KB
/// de `{` seguidos levavam minutos. Conta também as que estão em texto e comentário e não desconta as
/// fechadas: descontar deixaria um `}` num comentário esconder a profundidade.
const MAX_ABERTURAS: usize = 10_000;

/// Por que o YAML não foi lido.
#[derive(Debug)]
pub enum ErroYaml {
    /// Os aliases expandiriam além do orçamento, ou há aberturas demais.
    Grande,
    Yaml(serde_yaml_ng::Error),
}

/// Como `serde_yaml_ng::from_str`, recusando antes o documento que expandiria demais.
pub fn ler<T: DeserializeOwned>(texto: &str) -> Result<T, ErroYaml> {
    let aberturas = texto.bytes().filter(|b| matches!(b, b'[' | b'{'));
    if aberturas.count() > MAX_ABERTURAS {
        return Err(ErroYaml::Grande);
    }
    let mut conta = Conta::default();
    // Erro que não é do orçamento fica para a leitura de verdade, que dá a mensagem com linha e coluna;
    // ela para no mesmo ponto, até onde o orçamento já foi conferido.
    let contagem = Contador(&mut conta).deserialize(serde_yaml_ng::Deserializer::from_str(texto));
    if contagem.is_err() && conta.estourou {
        return Err(ErroYaml::Grande);
    }
    serde_yaml_ng::from_str(texto).map_err(ErroYaml::Yaml)
}

#[derive(Default)]
struct Conta {
    nos: u64,
    bytes: u64,
    estourou: bool,
}

impl Conta {
    fn somar<E: Error>(&mut self, bytes: usize) -> Result<(), E> {
        self.nos += 1;
        self.bytes = self.bytes.saturating_add(bytes as u64);
        if self.nos > MAX_NOS || self.bytes > MAX_BYTES {
            self.estourou = true;
            return Err(E::custom("alias budget"));
        }
        Ok(())
    }
}

/// Percorre um valor somando nós e bytes, sem guardar nada. Precisa tratar **todos** os tipos que o
/// `serde_yaml_ng` entrega: um que faltasse abortaria a contagem antes da bomba.
struct Contador<'a>(&'a mut Conta);

impl<'de> DeserializeSeed<'de> for Contador<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Contador<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any YAML value")
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        self.0.somar(0)
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        self.0.somar(0)
    }

    fn visit_i128<E: Error>(self, _: i128) -> Result<(), E> {
        self.0.somar(0)
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        self.0.somar(0)
    }

    fn visit_u128<E: Error>(self, _: u128) -> Result<(), E> {
        self.0.somar(0)
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        self.0.somar(0)
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<(), E> {
        self.0.somar(v.len())
    }

    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<(), E> {
        self.0.somar(v.len())
    }

    fn visit_none<E: Error>(self) -> Result<(), E> {
        self.0.somar(0)
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        self.0.somar(0)
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        self.0.somar(0)?;
        while a.next_element_seed(Contador(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        self.0.somar(0)?;
        while a.next_key_seed(Contador(self.0))?.is_some() {
            a.next_value_seed(Contador(self.0))?;
        }
        Ok(())
    }

    /// Valor com tag (`!x …`).
    fn visit_enum<A: EnumAccess<'de>>(self, a: A) -> Result<(), A::Error> {
        self.0.somar(0)?;
        let ((), variante) = a.variant_seed(Contador(self.0))?;
        variante.newtype_variant_seed(Contador(self.0))
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    /// Muitas aberturas são recusadas sem chamar o leitor, mesmo com fechamentos em comentários.
    #[test]
    fn aberturas_demais_sao_recusadas_na_hora() {
        for texto in [
            format!("a: {}", "{".repeat(200_000)),
            format!("a: {}", "[ # ]\n".repeat(200_000)),
        ] {
            let ini = std::time::Instant::now();
            let r = ler::<serde_yaml_ng::Value>(&texto);
            assert!(matches!(r, Err(ErroYaml::Grande)));
            assert!(ini.elapsed().as_secs() < 3, "{:?}", ini.elapsed());
        }
    }

    #[test]
    fn documento_grande_e_raso_e_lido() {
        let texto = "- {a: [1, 2]}\n".repeat(4_000);
        assert!(ler::<serde_yaml_ng::Value>(&texto).is_ok());
    }
}
