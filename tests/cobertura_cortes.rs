//! O corte de 200 achados por regra aparece no JSON e no texto, com o total real.

mod comum;
#[path = "comum/cobertura.rs"]
mod fixtures;

use comum::RepoTeste;
use fixtures::*;

#[test]
fn corte_de_200_informa_quantos_ficaram_de_fora_e_o_total() {
    let r = RepoTeste::novo();
    // Montado em partes: o e-mail sintético não fica inteiro no código-fonte.
    let texto: String = (0..250)
        .map(|i| [&format!("u{i}"), "@empresa", ".com\n"].concat())
        .collect();
    r.escrever("lista.txt", texto);
    r.commit("muitos");
    let a = Ambiente::novo();
    let (_, v) = a.json(r.caminho(), &["scan", "--format", "json"]);
    let omitidos = |id: &str| {
        v["validators"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == id)
            .unwrap()["findings_omitted"]
            .clone()
    };
    assert_eq!(omitidos("personal-data"), 50, "{v}");
    assert_eq!(omitidos("hygiene"), 0);
    let (_, out, _) = a.rodar(r.caminho(), &["scan"]);
    assert!(
        out.contains("50 more findings of this rule were not listed (250 in total)"),
        "{out}"
    );
}
