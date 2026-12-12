//! Conector `licenses` (Tarefa 5 do Plano 2b-2): textos SPDX embutidos, licença do projeto,
//! `licenses.missing-license` e `licenses.non-spdx`.
//!
//! As variações de texto ficam em `tests/dados/licencas/*.fixture` (para a auto-varredura não as achar
//! como licença do repositório) e o teste as copia para uma pasta temporária com o nome real.

use chrono::NaiveDate;
use repoguard::conectores::Licenses;
use repoguard::conectores::licenses::{
    LicencaProjeto, arquivos_de_licenca, licenca_do_projeto, pontuacoes, reconhecer,
    textos_embutidos,
};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::modelo::{Critica, Perfil, Visibilidade};
use repoguard::politica::{EstadoCritica, Tipo, avaliar};
use repoguard::validador::{Contexto, EstadoValidador, SaidaValidador, Validador, executar_todos};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn fixture(nome: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/dados/licencas")
        .join(format!("{nome}.fixture"));
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn embutido(id: &str) -> &'static str {
    textos_embutidos()
        .iter()
        .find(|(i, _)| *i == id)
        .unwrap_or_else(|| panic!("{id} não embutido"))
        .1
}

/// Reescreve o texto com outra largura de linha (parágrafos separados por linha em branco), como um
/// `LICENSE` copiado de outra fonte.
fn requebrar(texto: &str, largura: usize) -> String {
    let mut saida = String::new();
    for par in texto.split("\n\n") {
        let mut linha = String::new();
        for p in par.split_whitespace() {
            if !linha.is_empty() && linha.len() + 1 + p.len() > largura {
                saida.push_str(&linha);
                saida.push('\n');
                linha.clear();
            }
            if !linha.is_empty() {
                linha.push(' ');
            }
            linha.push_str(p);
        }
        saida.push_str(&linha);
        saida.push_str("\n\n");
    }
    saida
}

// ---- reconhecer ------------------------------------------------------------------------------

/// Imprime o melhor e o segundo melhor coeficiente de cada variação (`--nocapture`), para o relatório.
fn mostrar(rotulo: &str, texto: &str) {
    let p = pontuacoes(texto);
    eprintln!(
        "DICE {rotulo}: 1o {} {:.4}; 2o {} {:.4}",
        p[0].0, p[0].1, p[1].0, p[1].1
    );
}

#[test]
fn apache_com_apendice_e_reconhecida() {
    let t = fixture("apache-com-apendice");
    mostrar("apache-com-apendice", &t);
    assert_eq!(reconhecer(&t), Some("Apache-2.0"));
}

#[test]
fn apache_sem_apendice_e_reconhecida() {
    let t = fixture("apache-sem-apendice");
    mostrar("apache-sem-apendice", &t);
    assert!(!t.contains("APPENDIX"));
    assert_eq!(reconhecer(&t), Some("Apache-2.0"));
}

#[test]
fn mit_com_nome_do_titular_e_reconhecida() {
    let t = fixture("mit-titular");
    mostrar("mit-titular", &t);
    assert_eq!(reconhecer(&t), Some("MIT"));
}

#[test]
fn bsd3_com_nome_da_organizacao_e_reconhecida() {
    let t = fixture("bsd3-organizacao");
    mostrar("bsd3-organizacao", &t);
    assert_eq!(reconhecer(&t), Some("BSD-3-Clause"));
}

#[test]
fn so_spdx_license_identifier_e_reconhecido() {
    assert_eq!(reconhecer(&fixture("spdx-id")), Some("MIT"));
    // Duas linhas, com expressão: o primeiro id reconhecido.
    assert_eq!(reconhecer(&fixture("spdx-ids")), Some("MIT"));
}

#[test]
fn spdx_license_identifier_junto_de_outro_texto_nao_vale() {
    assert_eq!(
        reconhecer("SPDX-License-Identifier: MIT\nTodos os direitos reservados.\n"),
        None
    );
    assert_eq!(reconhecer("SPDX-License-Identifier: MIT AND\n"), None);
    assert_eq!(reconhecer("SPDX-License-Identifier: (MIT\n"), None);
}

#[test]
fn texto_proprio_nao_reconhecido() {
    let t = fixture("texto-proprio");
    mostrar("texto-proprio", &t);
    assert_eq!(reconhecer(&t), None);
    assert_eq!(reconhecer(""), None);
}

#[test]
fn gpl3_reconhecida_e_nao_permissiva() {
    let t = requebrar(embutido("GPL-3.0-only"), 72);
    mostrar("gpl3-requebrada", &t);
    assert_eq!(reconhecer(&t), Some("GPL-3.0-only"));
    let escopo_dir = TempDir::new().unwrap();
    fs::write(escopo_dir.path().join("COPYING"), &t).unwrap();
    let escopo = Escopo::para_teste(
        escopo_dir.path().to_path_buf(),
        vec!["COPYING".into()],
        vec![],
    );
    let l = licenca_do_projeto(&escopo);
    assert!(l.ids.contains("GPL-3.0-only"));
    assert!(!l.permissiva());
}

#[test]
fn cada_texto_embutido_se_reconhece() {
    assert_eq!(textos_embutidos().len(), 21);
    for (id, texto) in textos_embutidos() {
        assert_eq!(reconhecer(texto), Some(*id), "{id}");
        assert!(pontuacoes(texto)[0].1 > 0.999, "{id}");
    }
}

#[test]
fn mit_e_mit0_nao_se_confundem() {
    let mit = embutido("MIT").replace("<year> <copyright holders>", "2026 Maria");
    let mit0 = embutido("MIT-0").replace("<YEAR> <COPYRIGHT HOLDER>", "2026 Maria");
    assert_eq!(reconhecer(&mit), Some("MIT"));
    assert_eq!(reconhecer(&mit0), Some("MIT-0"));
    mostrar("mit-vs-mit0 (MIT)", &mit);
    mostrar("mit-vs-mit0 (MIT-0)", &mit0);
}

#[test]
fn bsd2_e_bsd3_nao_se_confundem() {
    let b2 = embutido("BSD-2-Clause").replace("<year> <owner>", "2026 Acme");
    let b3 = embutido("BSD-3-Clause").replace("<year> <owner>", "2026 Acme");
    assert_eq!(reconhecer(&b2), Some("BSD-2-Clause"));
    assert_eq!(reconhecer(&b3), Some("BSD-3-Clause"));
    mostrar("bsd2-vs-bsd3 (BSD-2)", &b2);
    mostrar("bsd2-vs-bsd3 (BSD-3)", &b3);
}

// ---- arquivos de licença -----------------------------------------------------------------------

fn v(nomes: &[&str]) -> Vec<String> {
    nomes.iter().map(|s| s.to_string()).collect()
}

#[test]
fn arquivos_de_licenca_so_na_raiz_e_pelo_nome() {
    let a = v(&[
        "LICENSE",
        "license.md",
        "Licence",
        "COPYING",
        "UNLICENSE",
        "LICENSE-MIT",
        "LICENSE-APACHE",
        "LICENCE.txt",
        "COPYING.LESSER",
        "sub/LICENSE",
        "LICENSES/MIT.txt",
        "licensed.txt",
        "COPYING_NOTES",
        "README.md",
        "src/conectores/licenses/spdx/MIT.texto",
    ]);
    let r = arquivos_de_licenca(&a);
    assert_eq!(
        r,
        v(&[
            "COPYING",
            "COPYING.LESSER",
            "LICENCE.txt",
            "LICENSE",
            "LICENSE-APACHE",
            "LICENSE-MIT",
            "Licence",
            "UNLICENSE",
            "license.md",
        ])
    );
}

// ---- licença do projeto ------------------------------------------------------------------------

fn escopo_com(arquivos: &[(&str, &str)]) -> (TempDir, Escopo) {
    let d = TempDir::new().unwrap();
    let mut r = Vec::new();
    for (rel, c) in arquivos {
        let p = d.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, c).unwrap();
        r.push((*rel).to_string());
    }
    let e = Escopo::para_teste(d.path().to_path_buf(), r, vec![]);
    (d, e)
}

fn contexto(escopo: Escopo, vis: Visibilidade) -> Contexto {
    Contexto {
        escopo,
        stacks: vec![],
        perfil: Perfil::Padrao,
        visibilidade: vis,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

fn rodar(arquivos: &[(&str, &str)]) -> SaidaValidador {
    let (_d, e) = escopo_com(arquivos);
    Licenses
        .executar(&contexto(e, Visibilidade::Publica))
        .unwrap()
}

fn de<'a>(s: &'a SaidaValidador, regra: &str) -> Vec<&'a Critica> {
    s.criticas.iter().filter(|c| c.regra == regra).collect()
}

#[test]
fn sem_licenca_missing_license() {
    let s = rodar(&[("README.md", "oi\n"), ("src/LICENSE", "x")]);
    let c = de(&s, "licenses.missing-license");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo, None);
    assert_eq!(s.criticas.len(), 1);
}

#[test]
fn licenca_propria_non_spdx() {
    let proprio = fixture("texto-proprio");
    let s = rodar(&[("LICENSE", &proprio)]);
    let c = de(&s, "licenses.non-spdx");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("LICENSE"));
    assert!(de(&s, "licenses.missing-license").is_empty());
    assert_eq!(s.cobertura.itens_varridos, 1);
}

#[test]
fn dual_license_mit_apache() {
    let mit = fixture("mit-titular");
    let apache = fixture("apache-com-apendice");
    let (_d, e) = escopo_com(&[("LICENSE-MIT", &mit), ("LICENSE-APACHE", &apache)]);
    let l: LicencaProjeto = licenca_do_projeto(&e);
    assert_eq!(
        l.ids.iter().copied().collect::<Vec<_>>(),
        vec!["Apache-2.0", "MIT"]
    );
    assert!(l.nao_reconhecidos.is_empty());
    assert!(l.permissiva());
    let s = Licenses
        .executar(&contexto(e, Visibilidade::Publica))
        .unwrap();
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.cobertura.itens_varridos, 2);
}

#[test]
fn licenca_com_um_arquivo_reconhecido_e_outro_nao() {
    let mit = fixture("mit-titular");
    let proprio = fixture("texto-proprio");
    let (_d, e) = escopo_com(&[("LICENSE", &mit), ("LICENSE-EXTRA", &proprio)]);
    let l = licenca_do_projeto(&e);
    assert_eq!(l.ids.iter().copied().collect::<Vec<_>>(), vec!["MIT"]);
    assert_eq!(l.nao_reconhecidos, v(&["LICENSE-EXTRA"]));
}

#[test]
fn arquivo_so_com_spdx_id_vale_como_licenca() {
    let s = rodar(&[("LICENSE", "SPDX-License-Identifier: MIT\n")]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn licenca_fora_da_lista_embutida_e_reconhecida_mas_nao_permissiva() {
    let (_d, e) = escopo_com(&[("LICENSE", "SPDX-License-Identifier: BSD-4-Clause\n")]);
    let l = licenca_do_projeto(&e);
    assert_eq!(l.ids.len(), 1);
    assert!(l.nao_reconhecidos.is_empty());
    assert!(!l.permissiva());
}

#[test]
fn permissiva_exige_algum_id_e_so_permissivos() {
    let (_d, e) = escopo_com(&[("README.md", "x")]);
    assert!(!licenca_do_projeto(&e).permissiva());
    let mit = fixture("mit-titular");
    let gpl = requebrar(embutido("GPL-3.0-only"), 80);
    let (_d, e) = escopo_com(&[("LICENSE-MIT", &mit), ("COPYING", &gpl)]);
    assert!(!licenca_do_projeto(&e).permissiva());
}

#[test]
fn licenca_ilegivel_e_nao_verificada_nunca_non_spdx() {
    let d = TempDir::new().unwrap();
    let e = Escopo::para_teste(d.path().to_path_buf(), v(&["LICENSE"]), vec![]);
    let s = Licenses
        .executar(&contexto(e, Visibilidade::Publica))
        .unwrap();
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.nao_verificados.len(), 1);
    assert_eq!(s.nao_verificados[0].validador, "licenses");
}

#[test]
fn privado_vira_aviso() {
    let (_d, e) = escopo_com(&[("README.md", "oi\n")]);
    let ctx = Arc::new(contexto(e, Visibilidade::Privada));
    let r = executar_todos(vec![Box::new(Licenses)], ctx, Duration::from_secs(30));
    let lic = r.iter().find(|x| x.id == "licenses").unwrap();
    assert_eq!(lic.estado, EstadoValidador::ComCriticas);
    let hoje = NaiveDate::from_ymd_opt(2026, 12, 12).unwrap();
    let a = avaliar(
        &r,
        Perfil::Padrao,
        Visibilidade::Privada,
        &ConfigProjeto::default(),
        None,
        hoje,
    );
    let c = a
        .criticas
        .iter()
        .find(|c| c.critica.regra == "licenses.missing-license")
        .expect("missing-license");
    assert_eq!(c.estado, EstadoCritica::Ativa(Tipo::Aviso));
    // Em repositório público a mesma crítica é erro (nível alto).
    let a = avaliar(
        &r,
        Perfil::Padrao,
        Visibilidade::Publica,
        &ConfigProjeto::default(),
        None,
        hoje,
    );
    let c = a
        .criticas
        .iter()
        .find(|c| c.critica.regra == "licenses.missing-license")
        .unwrap();
    assert_eq!(c.estado, EstadoCritica::Ativa(Tipo::Erro));
}
