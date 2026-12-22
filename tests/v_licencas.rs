//! Conector `licenses` (Tarefas 5 e 6 do Plano 2b-2): textos SPDX embutidos, licença do projeto,
//! `licenses.missing-license` e `licenses.non-spdx`; licenças das dependências npm/Composer,
//! CC-BY-SA e assets.
//!
//! As variações de texto ficam em `tests/dados/licencas/*.fixture` (para a auto-varredura não as achar
//! como licença do repositório) e o teste as copia para uma pasta temporária com o nome real.

use chrono::NaiveDate;
use repoguard::conectores::Licenses;
use repoguard::conectores::licenses::{
    LicencaProjeto, arquivos_de_licenca, copyleft_forte, licenca_do_projeto, licencas_composer,
    licencas_npm, pontuacoes, reconhecer, textos_embutidos,
};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::i18n::{Idioma, t};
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

// ---- expressões de licença ---------------------------------------------------------------------

#[test]
fn copyleft_forte_pelas_expressoes() {
    let casos: &[(&str, Option<bool>)] = &[
        ("MIT", Some(false)),
        ("(MIT OR GPL-3.0-only)", Some(false)),
        ("GPL-3.0-or-later", Some(true)),
        ("AGPL-3.0", Some(true)),
        ("LGPL-2.1", Some(false)),
        ("LGPL-3.0-or-later", Some(false)),
        ("GPL-2.0+", Some(true)),
        ("GPL-2.0-only", Some(true)),
        ("AGPL-1.0-only", Some(true)),
        ("GPL", Some(true)),
        ("agpl", Some(true)),
        ("AGPL-3.0-only WITH x", Some(true)),
        ("GPL-2.0-only WITH Classpath-exception-2.0", Some(false)),
        ("GPL-2.0-only WITH classpath-exception-2.0", Some(false)),
        ("GPL-2.0-only WITH CLASSPATH-EXCEPTION-2.0", Some(false)),
        (
            "(MIT AND GPL-2.0-only WITH Classpath-exception-2.0)",
            Some(false),
        ),
        (
            "GPL-2.0-only WITH Classpath-exception-2.0 AND GPL-3.0-only",
            Some(true),
        ),
        ("GPL-3.0-only WITH GCC-exception-3.1", Some(true)),
        ("GPL-2.0-only WITH Classpath-exception-2.0x", Some(true)),
        ("(MIT AND GPL-3.0-only)", Some(true)),
        ("GPL-3.0-only OR AGPL-3.0-only", Some(true)),
        ("(GPL-3.0-only OR MIT) AND Apache-2.0", Some(false)),
        ("(GPL-3.0-only OR MIT) AND GPL-2.0", Some(true)),
        ("LGPL-3.0-only OR GPL-2.0-only", Some(false)),
        ("Apache-2.0", Some(false)),
        ("see LICENSE", None),
        ("", None),
        ("(MIT OR", None),
        ("MIT OR", None),
        ("MIT GPL-3.0-only", None),
    ];
    for (expr, esperado) in casos {
        assert_eq!(copyleft_forte(expr), *esperado, "{expr:?}");
    }
}

fn tuplas(v: &[(String, String, String)]) -> Vec<(&str, &str, &str)> {
    v.iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect()
}

#[test]
fn licencas_npm_v3_sem_dev_sem_raiz_sem_link() {
    let v = licencas_npm(fixture("npm-v3").as_bytes()).unwrap();
    let t = tuplas(&v);
    assert!(
        t.contains(&("gpl-lib", "2.1.0", "GPL-3.0-or-later")),
        "{t:?}"
    );
    assert!(
        t.contains(&("@scope/nested-gpl", "0.1.0", "GPL-2.0")),
        "{t:?}"
    );
    assert!(t.contains(&("dual-lib", "4.0.0", "(MIT OR GPL-3.0-only)")));
    assert!(t.contains(&("nolicense-lib", "1.0.0", "")));
    assert!(!t.iter().any(|(n, _, _)| *n == "gpl-dev-lib"), "{t:?}");
    assert!(!t.iter().any(|(n, _, _)| *n == "linked-lib"), "{t:?}");
    assert!(
        !t.iter().any(|(n, _, _)| n.is_empty() || *n == "app"),
        "{t:?}"
    );
    assert_eq!(t.len(), 8, "{t:?}");
}

#[test]
fn licencas_npm_v1_e_json_invalido_sao_erro() {
    assert!(licencas_npm(fixture("npm-v1").as_bytes()).is_err());
    assert!(licencas_npm(b"{ nao e json").is_err());
    assert!(licencas_npm(b"{\"packages\": {}}").is_err());
}

#[test]
fn licencas_npm_aceita_objeto_e_lista_de_licencas() {
    let j = r#"{"lockfileVersion": 2, "packages": {
        "node_modules/a": {"version": "1.0.0", "license": {"type": "MIT", "url": "x"}},
        "node_modules/b": {"version": "1.0.0", "licenses": [{"type": "MIT"}, {"type": "GPL-3.0-only"}]}
    }}"#;
    let v = licencas_npm(j.as_bytes()).unwrap();
    let t = tuplas(&v);
    assert!(t.contains(&("a", "1.0.0", "MIT")), "{t:?}");
    assert!(t.contains(&("b", "1.0.0", "MIT OR GPL-3.0-only")), "{t:?}");
}

#[test]
fn licencas_composer_so_packages() {
    let v = licencas_composer(fixture("composer-lock").as_bytes()).unwrap();
    let t = tuplas(&v);
    assert!(
        t.contains(&("vendor/gpl-pkg", "v1.0.0", "GPL-3.0-or-later")),
        "{t:?}"
    );
    assert!(
        t.contains(&("vendor/dual-pkg", "2.0.0", "MIT OR GPL-3.0-only")),
        "{t:?}"
    );
    assert!(t.contains(&("vendor/unknown-pkg", "5.0.0", "")), "{t:?}");
    assert!(!t.iter().any(|(n, _, _)| n.contains("dev")), "{t:?}");
    assert_eq!(t.len(), 5, "{t:?}");
    assert!(licencas_composer(b"nao e json").is_err());
    assert!(licencas_composer(b"{}").is_err());
}

// ---- validador: dependências -------------------------------------------------------------------

const MIT: &str = "SPDX-License-Identifier: MIT\n";

fn rodar_em(arquivos: &[(&str, &str)], vis: Visibilidade) -> SaidaValidador {
    let (_d, e) = escopo_com(arquivos);
    Licenses.executar(&contexto(e, vis)).unwrap()
}

/// Os não verificados que não são licença de dependência sem leitura (`unparsed_dependency_license`).
fn sem_ser_licenca_sem_leitura(s: &SaidaValidador) -> Vec<&repoguard::modelo::NaoVerificado> {
    s.nao_verificados
        .iter()
        .filter(|n| n.motivo.chave() != "licenses.unparsed_dependency_license")
        .collect()
}

fn evid(c: &Critica) -> String {
    c.evidencia.em(Idioma::En)
}

#[test]
fn npm_v3_gpl_em_projeto_mit() {
    let lock = fixture("npm-v3");
    let s = rodar(&[("LICENSE", MIT), ("package-lock.json", &lock)]);
    let c = de(&s, "licenses.incompatible-dependency");
    let evs: Vec<String> = c.iter().map(|c| evid(c)).collect();
    assert_eq!(
        evs,
        vec![
            "gpl-lib 2.1.0: GPL-3.0-or-later",
            "agpl-lib 1.0.0: AGPL-3.0",
            "@scope/nested-gpl 0.1.0: GPL-2.0",
        ],
        "{:?}",
        s.criticas
    );
    for x in &c {
        assert_eq!(x.local.arquivo.as_deref(), Some("package-lock.json"));
        assert_eq!(x.local.linha, None);
    }
    // weird-lib ("see LICENSE") e nolicense-lib: não checadas, então o validador não fica `ok`.
    assert!(s.cobertura.fora.is_empty(), "{:?}", s.cobertura.fora);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(
        s.nao_verificados[0].motivo.chave(),
        "licenses.unparsed_dependency_license"
    );
    assert_eq!(s.nao_verificados[0].motivo.contagem(), Some(2));
    // LICENSE + package-lock.json.
    assert_eq!(s.cobertura.itens_varridos, 2);
}

#[test]
fn npm_dev_fica_fora() {
    let lock = r#"{"lockfileVersion": 3, "packages": {
        "": {"name": "app"},
        "node_modules/gpl-dev": {"version": "1.0.0", "license": "GPL-3.0-only", "dev": true}
    }}"#;
    let s = rodar(&[("LICENSE", MIT), ("package-lock.json", lock)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty());
}

#[test]
fn composer_packages_dev_fora() {
    let lock = fixture("composer-lock");
    let s = rodar(&[("LICENSE", MIT), ("composer.lock", &lock)]);
    let evs: Vec<String> = de(&s, "licenses.incompatible-dependency")
        .iter()
        .map(|c| evid(c))
        .collect();
    assert_eq!(
        evs,
        vec![
            "vendor/gpl-pkg v1.0.0: GPL-3.0-or-later",
            "vendor/both-gpl 4.0.0: GPL-2.0-only OR AGPL-3.0-only",
        ],
        "{:?}",
        s.criticas
    );
    // `vendor/unknown-pkg`, sem licença: não checada, então não verificado.
    assert!(s.cobertura.fora.is_empty(), "{:?}", s.cobertura.fora);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(s.nao_verificados[0].motivo.contagem(), Some(1));
}

#[test]
fn npm_v1_nao_verificado() {
    let s = rodar(&[("LICENSE", MIT), ("package-lock.json", &fixture("npm-v1"))]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    let n = &s.nao_verificados[0];
    assert_eq!(n.validador, "licenses");
    assert_eq!(n.motivo.chave(), "licenses.dependency_licenses_unavailable");
    assert!(n.o_que.em(Idioma::En).contains("npm"), "{:?}", n.o_que);
}

#[test]
fn cargo_lock_ilegivel_nao_verificado_so_em_publico() {
    let arquivos = [("LICENSE", MIT), ("Cargo.lock", "x")];
    let s = rodar_em(&arquivos, Visibilidade::Publica);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(
        s.nao_verificados[0].motivo.chave(),
        "licenses.dependency_licenses_unavailable"
    );
    assert!(
        s.nao_verificados[0]
            .o_que
            .em(Idioma::En)
            .contains("crates.io"),
        "{:?}",
        s.nao_verificados[0].o_que
    );
    let p = rodar_em(&arquivos, Visibilidade::Privada);
    assert!(p.nao_verificados.is_empty(), "{:?}", p.nao_verificados);
    assert!(p.criticas.is_empty());
}

#[test]
fn cargo_lock_valido_com_crate_fora_do_cache_vira_dependency_not_in_cache() {
    // Crate inventado: não está em nenhum cache real da máquina.
    let lock = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
        dependencies = [\"zz-inventado-nada\"]\n\n[[package]]\nname = \"zz-inventado-nada\"\n\
        version = \"9.9.9\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    let s = rodar(&[("LICENSE", MIT), ("Cargo.lock", lock)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    let n = &s.nao_verificados[0];
    assert_eq!(n.motivo.chave(), "licenses.dependency_not_in_cache");
    assert_eq!(n.motivo.contagem(), Some(1));
    assert_eq!(n.o_que.em(Idioma::En), "Cargo.lock");
}

#[test]
fn varios_ecossistemas_viram_um_so_nao_verificado() {
    let s = rodar(&[
        ("LICENSE", MIT),
        ("Cargo.lock", "x"),
        ("sub/yarn.lock", "x"),
        ("go.mod", "module x\n"),
        ("package-lock.json", &fixture("npm-v1")),
    ]);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    let o = s.nao_verificados[0].o_que.em(Idioma::En);
    for eco in ["crates.io", "npm", "Go"] {
        assert!(o.contains(eco), "{o}");
    }
}

#[test]
fn lockfile_npm_ilegivel_nao_verificado() {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("LICENSE"), MIT).unwrap();
    // `package-lock.json` listado mas ausente no disco.
    let e = Escopo::para_teste(
        d.path().to_path_buf(),
        v(&["LICENSE", "package-lock.json"]),
        vec![],
    );
    let s = Licenses
        .executar(&contexto(e, Visibilidade::Publica))
        .unwrap();
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
}

#[test]
fn projeto_gpl_nao_critica() {
    let gpl = requebrar(embutido("GPL-3.0-only"), 80);
    let s = rodar(&[
        ("COPYING", &gpl),
        ("package-lock.json", &fixture("npm-v3")),
        ("Cargo.lock", "x"),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

#[test]
fn dependencia_incompativel_so_em_publico() {
    let lock = fixture("npm-v3");
    let p = rodar_em(
        &[("LICENSE", MIT), ("package-lock.json", &lock)],
        Visibilidade::Privada,
    );
    assert!(
        de(&p, "licenses.incompatible-dependency").is_empty(),
        "{:?}",
        p.criticas
    );
}

// ---- validador: CC-BY-SA -----------------------------------------------------------------------

#[test]
fn cc_by_sa_sem_atribuicao() {
    let t = fixture("cc-by-sa-sem-atribuicao");
    let s = rodar(&[("LICENSE", MIT), ("docs/notas.md", &t)]);
    let c = de(&s, "licenses.cc-by-sa-without-attribution");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("docs/notas.md"));
    assert_eq!(c[0].local.linha, Some(3));
}

#[test]
fn cc_by_sa_com_url_de_origem() {
    let t = fixture("cc-by-sa-com-url");
    let s = rodar(&[("LICENSE", MIT), ("docs/notas.md", &t)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn cc_by_sa_so_com_url_da_propria_licenca_nao_basta() {
    let t = "Texto.\nLicença: https://creativecommons.org/licenses/by-sa/4.0/\n";
    let s = rodar(&[("LICENSE", MIT), ("a.md", t)]);
    assert_eq!(
        de(&s, "licenses.cc-by-sa-without-attribution").len(),
        1,
        "{:?}",
        s.criticas
    );
    assert_eq!(s.criticas[0].local.linha, Some(2));
}

#[test]
fn cc_by_sa_atribuicao_por_palavra_ate_tres_linhas() {
    let perto = "Fonte: livro X\n\n\nTrecho em CC BY SA.\n";
    let longe = "Fonte: livro X\n\n\n\nTrecho em CC BY SA.\n";
    assert!(
        rodar(&[("LICENSE", MIT), ("a.txt", perto)])
            .criticas
            .is_empty()
    );
    let s = rodar(&[("LICENSE", MIT), ("a.txt", longe)]);
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    assert_eq!(s.criticas[0].local.linha, Some(5));
}

#[test]
fn cc_by_sa_em_codigo_e_nao_em_outros_arquivos() {
    let go = "package x\n// Trecho CC-BY-SA copiado\n";
    let s = rodar(&[
        ("LICENSE", MIT),
        ("x.go", go),
        ("x.rs", go),
        ("MIT.texto", go),
        ("LICENSE.txt", go),
        ("x.go.fixture", go),
    ]);
    let c = de(&s, "licenses.cc-by-sa-without-attribution");
    assert_eq!(c.len(), 1, "{:?}", s.criticas);
    assert_eq!(c[0].local.arquivo.as_deref(), Some("x.go"));
}

#[test]
fn cc_by_sa_ignora_binario() {
    let mut b = b"CC-BY-SA".to_vec();
    b.push(0);
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("LICENSE"), MIT).unwrap();
    fs::write(d.path().join("a.md"), &b).unwrap();
    let e = Escopo::para_teste(d.path().to_path_buf(), v(&["LICENSE", "a.md"]), vec![]);
    let s = Licenses
        .executar(&contexto(e, Visibilidade::Publica))
        .unwrap();
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
}

#[test]
fn cc_by_sa_so_em_publico() {
    let t = fixture("cc-by-sa-sem-atribuicao");
    let p = rodar_em(&[("LICENSE", MIT), ("a.md", &t)], Visibilidade::Privada);
    assert!(p.criticas.is_empty(), "{:?}", p.criticas);
}

// ---- validador: assets -------------------------------------------------------------------------

#[test]
fn fontes_sem_notice() {
    let s = rodar(&[
        ("LICENSE", MIT),
        ("assets/fonts/Inter.ttf", "x"),
        ("assets/fonts/Mono.woff2", "x"),
    ]);
    let n = de(&s, "licenses.assets-without-notice");
    assert_eq!(n.len(), 1, "{:?}", s.criticas);
    assert_eq!(
        n[0].local.arquivo.as_deref(),
        Some("assets/fonts/Inter.ttf")
    );
    assert!(evid(n[0]).contains('2'), "{}", evid(n[0]));
    assert!(evid(n[0]).contains("assets/fonts"), "{}", evid(n[0]));
    let o = de(&s, "licenses.asset-without-origin");
    assert_eq!(o.len(), 1, "{:?}", s.criticas);
    assert!(evid(o[0]).contains('2'), "{}", evid(o[0]));
}

#[test]
fn fontes_com_ofl_na_pasta() {
    let s = rodar(&[
        ("LICENSE", MIT),
        ("NOTICE", "Fonts: see assets/fonts\n"),
        ("assets/fonts/Inter.ttf", "x"),
        ("assets/fonts/OFL.txt", "x"),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    // Sem o NOTICE, só o aviso de notice (a origem está na pasta).
    let s = rodar(&[
        ("LICENSE", MIT),
        ("assets/fonts/Inter.ttf", "x"),
        ("assets/fonts/ofl.txt", "x"),
    ]);
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    assert_eq!(s.criticas[0].regra, "licenses.assets-without-notice");
}

#[test]
fn icones_citados_no_notice_tem_origem() {
    let s = rodar(&[
        ("LICENSE", MIT),
        ("THIRD_PARTY_NOTICES.md", "assets/icons: Lucide (ISC)\n"),
        ("assets/icons/a.svg", "x"),
        ("assets/icons/b.svg", "x"),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    // Sem citar a pasta, vira asset sem origem.
    let s = rodar(&[
        ("LICENSE", MIT),
        ("NOTICE", "Nada sobre icones.\n"),
        ("assets/icons/a.svg", "x"),
    ]);
    assert_eq!(s.criticas.len(), 1, "{:?}", s.criticas);
    assert_eq!(s.criticas[0].regra, "licenses.asset-without-origin");
}

#[test]
fn icones_por_extensao_e_audio_nao_exige_origem() {
    let s = rodar(&[
        ("LICENSE", MIT),
        ("NOTICE", "icones em ui/\n"),
        ("sons/a.mp3", "x"),
        ("modelos/m.glb", "x"),
        ("ui/app.ico", "x"),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    // Sem NOTICE: o aviso de notice, uma por pasta (sons, modelos e ui), e a origem do ícone.
    let s = rodar(&[
        ("LICENSE", MIT),
        ("sons/a.mp3", "x"),
        ("modelos/m.glb", "x"),
        ("ui/app.ico", "x"),
    ]);
    let n = de(&s, "licenses.assets-without-notice");
    assert_eq!(n.len(), 3, "{:?}", s.criticas);
    let o = de(&s, "licenses.asset-without-origin");
    assert_eq!(o.len(), 1, "{:?}", s.criticas);
    assert_eq!(o[0].local.arquivo.as_deref(), Some("ui/app.ico"));
}

#[test]
fn asset_sem_origem_vale_em_privado_e_notice_so_em_publico() {
    let p = rodar_em(
        &[("LICENSE", MIT), ("fonts/Inter.ttf", "x")],
        Visibilidade::Privada,
    );
    assert_eq!(p.criticas.len(), 1, "{:?}", p.criticas);
    assert_eq!(p.criticas[0].regra, "licenses.asset-without-origin");
}

#[test]
fn asset_aceita_arquivo_de_origem_por_prefixo_do_nome() {
    for origem in [
        "LICENSE.txt",
        "README.md",
        "CREDITS",
        "ATTRIBUTION.md",
        "copying",
        "NOTICE.txt",
    ] {
        let nome = format!("fonts/{origem}");
        let s = rodar(&[
            ("LICENSE", MIT),
            ("NOTICE", "x\n"),
            ("fonts/Inter.otf", "x"),
            (&nome, "x"),
        ]);
        assert!(s.criticas.is_empty(), "{origem}: {:?}", s.criticas);
    }
}

#[test]
fn assets_contam_na_cobertura() {
    let s = rodar(&[
        ("LICENSE", MIT),
        ("NOTICE", "x\n"),
        ("fonts/Inter.otf", "x"),
        ("fonts/README.md", "x"),
    ]);
    // LICENSE + fonts/README.md (texto varrido atrás de CC-BY-SA) + o asset.
    assert_eq!(s.cobertura.itens_varridos, 3, "{:?}", s.cobertura);
}

// ---- rodada de correção 1 ----------------------------------------------------------------------

#[test]
fn cc_by_sa_arquivo_grande_ou_ilegivel_vai_para_a_cobertura() {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("LICENSE"), MIT).unwrap();
    fs::write(d.path().join("grande.md"), vec![b'a'; 1024 * 1024 + 1]).unwrap();
    let mut bin = b"CC-BY-SA".to_vec();
    bin.push(0);
    fs::write(d.path().join("binario.md"), &bin).unwrap();
    // `sumiu.md` está na lista, mas não no disco.
    let e = Escopo::para_teste(
        d.path().to_path_buf(),
        v(&["LICENSE", "grande.md", "binario.md", "sumiu.md"]),
        vec![],
    );
    let s = Licenses
        .executar(&contexto(e, Visibilidade::Publica))
        .unwrap();
    let fora: Vec<(String, &str)> = s
        .cobertura
        .fora
        .iter()
        .map(|f| (f.o_que.em(Idioma::En), f.motivo.chave()))
        .collect();
    assert_eq!(
        fora,
        vec![
            ("grande.md".to_string(), "coverage.too_large"),
            ("sumiu.md".to_string(), "coverage.unreadable"),
        ]
    );
}

#[test]
fn requirements_e_locks_do_gradle_contam_como_ecossistema_sem_licenca() {
    let s = rodar(&[("LICENSE", MIT), ("requirements.txt", "requests==2.0\n")]);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert!(s.nao_verificados[0].o_que.em(Idioma::En).contains("PyPI"));
    let s = rodar(&[
        ("LICENSE", MIT),
        ("gradle/libs.versions.toml", "[versions]\n"),
        ("Gemfile.lock", "x\n"),
        ("uv.lock", "x\n"),
    ]);
    let o = s.nao_verificados[0].o_que.em(Idioma::En);
    for eco in ["Maven", "RubyGems", "PyPI"] {
        assert!(o.contains(eco), "{o}");
    }
}

#[test]
fn shrinkwrap_e_lido_como_package_lock() {
    let gpl = fixture("npm-v3");
    let s = rodar(&[("LICENSE", MIT), ("npm-shrinkwrap.json", &gpl)]);
    assert_eq!(de(&s, "licenses.incompatible-dependency").len(), 3);
    // Só as licenças ausentes ou fora do SPDX da fixture ficam sem verificar; o shrinkwrap foi lido.
    assert!(
        sem_ser_licenca_sem_leitura(&s).is_empty(),
        "{:?}",
        s.nao_verificados
    );
}

#[test]
fn shrinkwrap_tem_precedencia_sobre_package_lock_na_mesma_pasta() {
    let gpl = fixture("npm-v3");
    let limpo = r#"{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "license": "MIT"}}}"#;
    // O package-lock.json com GPL é ignorado pelo npm: só o shrinkwrap vale.
    let s = rodar(&[
        ("LICENSE", MIT),
        ("npm-shrinkwrap.json", limpo),
        ("package-lock.json", &gpl),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty());
    // Numa pasta sem shrinkwrap, o package-lock.json vale.
    let s = rodar(&[
        ("LICENSE", MIT),
        ("a/npm-shrinkwrap.json", limpo),
        ("b/package-lock.json", &gpl),
    ]);
    assert_eq!(s.criticas.len(), 3, "{:?}", s.criticas);
}

// ---- aninhamento das expressões (revisão final, Crítico 1) --------------------------------------

/// `n` parênteses abertos, `MIT` e `n` fechados.
fn aninhada(n: usize) -> String {
    format!("{}MIT{}", "(".repeat(n), ")".repeat(n))
}

#[test]
fn expressao_aninhada_ate_64_niveis_vale_e_acima_nao_faz_parse() {
    use repoguard::conectores::licenses::spdx::ids_da_expressao;
    assert_eq!(
        ids_da_expressao(&aninhada(64)),
        Some(vec!["MIT".to_string()])
    );
    assert_eq!(copyleft_forte(&aninhada(64)), Some(false));
    assert_eq!(ids_da_expressao(&aninhada(65)), None);
    assert_eq!(copyleft_forte(&aninhada(65)), None);
}

#[test]
fn vinte_mil_parenteses_nao_estouram_a_pilha() {
    use repoguard::conectores::licenses::spdx::ids_da_expressao;
    let e = aninhada(20_000);
    assert_eq!(ids_da_expressao(&e), None);
    assert_eq!(copyleft_forte(&e), None);
    assert_eq!(reconhecer(&format!("SPDX-License-Identifier: {e}\n")), None);
}

#[test]
fn licenca_e_dependencia_aninhadas_demais_no_validador() {
    let e = aninhada(20_000);
    let licenca = format!("SPDX-License-Identifier: {e}\n");
    let s = rodar(&[("LICENSE", &licenca)]);
    assert_eq!(de(&s, "licenses.non-spdx").len(), 1, "{:?}", s.criticas);
    let lock = format!(
        r#"{{"lockfileVersion": 3, "packages": {{"": {{"name": "app"}},
        "node_modules/fundo": {{"version": "1.0.0", "license": "{e}"}}}}}}"#
    );
    let s = rodar(&[("LICENSE", MIT), ("package-lock.json", &lock)]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(
        s.nao_verificados[0].motivo.chave(),
        "licenses.unparsed_dependency_license"
    );
}

/// Revisão final, Crítico 2 (lado do `licenses`): `package-lock.json` e `composer.lock` grandes demais
/// para ler, ou ilegíveis, deixam as licenças das dependências indisponíveis, nunca `ok`.
#[test]
fn lockfile_grande_demais_ou_ilegivel_deixa_licencas_indisponiveis() {
    let grande = format!(
        "{{\"lockfileVersion\": 3, \"packages\": {{}}, \"x\": \"{}\"}}",
        "a".repeat(6_000_000)
    );
    for nome in ["package-lock.json", "composer.lock"] {
        let s = rodar(&[("LICENSE", MIT), (nome, &grande)]);
        assert_eq!(
            s.nao_verificados.len(),
            1,
            "{nome}: {:?}",
            s.nao_verificados
        );
        assert_eq!(
            s.nao_verificados[0].motivo.chave(),
            "licenses.dependency_licenses_unavailable"
        );
    }
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("LICENSE"), MIT).unwrap();
    let e = Escopo::para_teste(
        d.path().to_path_buf(),
        v(&["LICENSE", "composer.lock"]),
        vec![],
    );
    let s = Licenses
        .executar(&contexto(e, Visibilidade::Publica))
        .unwrap();
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert!(
        s.nao_verificados[0]
            .o_que
            .em(Idioma::En)
            .contains("Packagist"),
        "{:?}",
        s.nao_verificados[0].o_que
    );
}

/// Revisão final, Importante 2 (Ruling L): em público, num projeto permissivo, manifesto de dependência
/// sem lockfile que o `licenses` leia deixa as licenças daquele ecossistema indisponíveis.
#[test]
fn manifesto_sem_lockfile_deixa_licencas_indisponiveis() {
    let pacote = r#"{"name": "app", "dependencies": {"left-pad": "^1.3.0"}}"#;
    let cargo = "[package]\nname = \"x\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n";
    let arquivos = [
        ("LICENSE", MIT),
        ("package.json", pacote),
        ("Cargo.toml", cargo),
    ];
    let s = rodar_em(&arquivos, Visibilidade::Publica);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    let n = &s.nao_verificados[0];
    assert_eq!(n.motivo.chave(), "licenses.dependency_licenses_unavailable");
    let o = n.o_que.em(Idioma::En);
    for eco in ["npm", "crates.io"] {
        assert!(o.contains(eco), "{o}");
    }
    // Em privado o licenses não olha dependências.
    let p = rodar_em(&arquivos, Visibilidade::Privada);
    assert!(p.nao_verificados.is_empty(), "{:?}", p.nao_verificados);
    // Catálogo de versões do Gradle sozinho: Maven.
    let s = rodar(&[
        ("LICENSE", MIT),
        ("gradle/libs.versions.toml", "[versions]\n"),
    ]);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert!(s.nao_verificados[0].o_que.em(Idioma::En).contains("Maven"));
}

#[test]
fn manifesto_com_lockfile_legivel_na_pasta_ou_acima_nao_e_indisponivel() {
    let pacote = r#"{"name": "app", "dependencies": {"left-pad": "^1.3.0"}}"#;
    let lock = fixture("composer-lock");
    let s = rodar(&[
        ("LICENSE", MIT),
        ("package.json", pacote),
        ("packages/web/package.json", pacote),
        (
            "package-lock.json",
            "{\"lockfileVersion\": 3, \"packages\": {}}",
        ),
        ("php/composer.json", "{}"),
        ("php/composer.lock", &lock),
    ]);
    assert!(
        sem_ser_licenca_sem_leitura(&s).is_empty(),
        "{:?}",
        s.nao_verificados
    );
    // Lockfile só numa subpasta não cobre o manifesto de cima.
    let s = rodar(&[
        ("LICENSE", MIT),
        ("package.json", pacote),
        (
            "web/package-lock.json",
            "{\"lockfileVersion\": 3, \"packages\": {}}",
        ),
    ]);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert!(s.nao_verificados[0].o_que.em(Idioma::En).contains("npm"));
}

// ---- ids SPDX de verdade e grafias de GPL (revisão final, Importante 3) -------------------------

#[test]
fn spdx_license_identifier_so_vale_com_id_da_lista_spdx() {
    assert_eq!(reconhecer("SPDX-License-Identifier: MyOwnLicense\n"), None);
    assert_eq!(
        reconhecer("SPDX-License-Identifier: MIT OR MyOwnLicense\n"),
        None
    );
    assert_eq!(reconhecer("SPDX-License-Identifier: GPLv3\n"), None);
    // Sem diferenciar maiúsculas, com `+` e ids fora dos 21 embutidos (inclusive os obsoletos).
    assert_eq!(reconhecer("SPDX-License-Identifier: mit\n"), Some("MIT"));
    assert_eq!(
        reconhecer("SPDX-License-Identifier: GPL-2.0+\n"),
        Some("other")
    );
    assert_eq!(
        reconhecer("SPDX-License-Identifier: BSD-4-Clause\n"),
        Some("other")
    );
    let s = rodar(&[("LICENSE", "SPDX-License-Identifier: MyOwnLicense\n")]);
    assert_eq!(de(&s, "licenses.non-spdx").len(), 1, "{:?}", s.criticas);
}

#[test]
fn license_ref_e_reconhecida_mas_nao_permissiva() {
    for texto in [
        "SPDX-License-Identifier: LicenseRef-Proprietaria\n",
        "SPDX-License-Identifier: DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2\n",
        "SPDX-License-Identifier: MIT AND LicenseRef-Extra\n",
    ] {
        let (_d, e) = escopo_com(&[("LICENSE", texto)]);
        let l = licenca_do_projeto(&e);
        assert!(l.nao_reconhecidos.is_empty(), "{texto}");
        assert!(l.ids.contains("other"), "{texto}: {:?}", l.ids);
        assert!(!l.permissiva(), "{texto}");
        let s = rodar(&[("LICENSE", texto)]);
        assert!(de(&s, "licenses.non-spdx").is_empty(), "{texto}");
    }
    // `LicenseRef-` sem nome não é id.
    assert_eq!(reconhecer("SPDX-License-Identifier: LicenseRef-\n"), None);
}

#[test]
fn grafias_comuns_de_gpl_sao_copyleft_forte_e_lgpl_nao() {
    for expr in [
        "GPLv2",
        "GPLv3",
        "GPL-2",
        "GPL-3",
        "GPL2",
        "GPL3",
        "AGPLv3",
        "gplv3",
        "agplv3",
        "GPLv2+",
        "GPL-3+",
        "GPL3+",
        "AGPLv3+",
        "GPLv2-or-later",
        "GPL-3-or-later",
        "gpl2-OR-LATER",
        "AGPLv3-or-later",
        "GPL2.0",
        "GPLv3.0",
        "(MIT AND GPLv3)",
    ] {
        assert_eq!(copyleft_forte(expr), Some(true), "{expr}");
    }
    for expr in [
        "LGPLv3",
        "LGPL-2",
        "LGPLv2.1",
        "LGPLv3+",
        "lgpl3-or-later",
        "(MIT OR GPLv3)",
    ] {
        assert_eq!(copyleft_forte(expr), Some(false), "{expr}");
    }
}

/// "or later" escrito por extenso vale como `+`; qualquer outra palavra que não é id SPDX (nem
/// `LicenseRef-*`, nem grafia conhecida de GPL/LGPL) deixa a expressão sem leitura, em vez de virar
/// uma alternativa permissiva de `OR` que esconde o copyleft.
#[test]
fn or_later_por_extenso_e_copyleft_e_palavra_desconhecida_fica_sem_leitura() {
    for expr in [
        "GPLv3 or later",
        "GPL-3.0 OR later",
        "(GPLv2 or later)",
        "AGPL-3.0 or LATER",
        "MIT AND (GPL-2.0 or later)",
    ] {
        assert_eq!(copyleft_forte(expr), Some(true), "{expr}");
    }
    for expr in [
        "GPLv3 or any later version",
        "Foo",
        "GPLv1",
        "GPL-3.0 OR Proprietary",
        "later",
    ] {
        assert_eq!(copyleft_forte(expr), None, "{expr}");
    }
    // Uma alternativa conhecida e sem copyleft forte basta para o `OR` não obrigar a dependência.
    for expr in [
        "MIT",
        "MIT OR LicenseRef-x",
        "LGPLv2.1 OR MIT",
        "Apache-2.0 WITH LLVM-exception",
        "MIT OR Foo",
    ] {
        assert_eq!(copyleft_forte(expr), Some(false), "{expr}");
    }
}

#[test]
fn dependencia_gpl_or_later_por_extenso_nao_sai_ok() {
    let lock = r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"},
        "node_modules/a": {"version": "1.0.0", "license": "GPLv3 or later"},
        "node_modules/b": {"version": "2.0.0", "license": "GPLv3 or any later version"}}}"#;
    let s = rodar(&[("LICENSE", MIT), ("package-lock.json", lock)]);
    let evs: Vec<String> = s.criticas.iter().map(evid).collect();
    assert_eq!(evs, vec!["a 1.0.0: GPLv3 or later"], "{:?}", s.criticas);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(
        s.nao_verificados[0].motivo.chave(),
        "licenses.unparsed_dependency_license"
    );
}

#[test]
fn dependencia_gplv3_em_projeto_mit_e_incompativel() {
    let lock = r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"},
        "node_modules/velha": {"version": "0.1.0", "license": "GPLv3"},
        "node_modules/menor": {"version": "0.2.0", "license": "LGPLv3"}}}"#;
    let s = rodar(&[("LICENSE", MIT), ("package-lock.json", lock)]);
    let evs: Vec<String> = de(&s, "licenses.incompatible-dependency")
        .iter()
        .map(|c| evid(c))
        .collect();
    assert_eq!(evs, vec!["velha 0.1.0: GPLv3"], "{:?}", s.criticas);
}

// ---- Gradle e Maven pelos caches locais (nada aqui depende do cache real da máquina) -----------------

#[test]
fn gradle_e_maven_lidos_nao_deixam_maven_indisponivel() {
    let s = rodar(&[
        ("LICENSE", MIT),
        ("build.gradle.kts", "plugins { id(\"x\") }\n"),
        ("gradle.lockfile", "empty=annotationProcessor\n"),
        (
            "gradle/dependency-locks/runtimeClasspath.lockfile",
            "# vazio\n",
        ),
        (
            "buildscript-gradle.lockfile",
            "org.jetbrains:plug:1=classpath\n",
        ),
        ("pom.xml", "<project></project>"),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    // Só o aviso de que o pom.xml tem as diretas checadas.
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(
        s.nao_verificados[0].motivo.chave(),
        "licenses.pom_direct_only"
    );
    assert_eq!(s.nao_verificados[0].o_que.em(Idioma::En), "pom.xml");
}

#[test]
fn buildscript_lockfile_conta_como_lido_sem_dependencias() {
    let s = rodar(&[
        ("LICENSE", MIT),
        (
            "buildscript-gradle.lockfile",
            "zz.inventado:plugin:1=classpath\n",
        ),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

#[test]
fn gradle_lockfile_ilegivel_ou_manifesto_sem_lockfile_continua_indisponivel() {
    // `gradle.lockfile` listado mas ausente no disco.
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("LICENSE"), MIT).unwrap();
    let e = Escopo::para_teste(
        d.path().to_path_buf(),
        v(&["LICENSE", "gradle.lockfile"]),
        vec![],
    );
    let s = Licenses
        .executar(&contexto(e, Visibilidade::Publica))
        .unwrap();
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(
        s.nao_verificados[0].motivo.chave(),
        "licenses.dependency_licenses_unavailable"
    );
    assert!(s.nao_verificados[0].o_que.em(Idioma::En).contains("Maven"));
    // pom.xml que não é XML.
    let s = rodar(&[("LICENSE", MIT), ("pom.xml", "isto não é xml")]);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert_eq!(
        s.nao_verificados[0].motivo.chave(),
        "licenses.dependency_licenses_unavailable"
    );
    // Manifesto do Gradle sem lockfile.
    let s = rodar(&[
        ("LICENSE", MIT),
        ("build.gradle", "dependencies { implementation 'a:b:1' }\n"),
    ]);
    assert_eq!(s.nao_verificados.len(), 1, "{:?}", s.nao_verificados);
    assert!(s.nao_verificados[0].o_que.em(Idioma::En).contains("Maven"));
}

#[test]
fn gradle_lockfile_fora_do_cache_vira_nao_verificado_por_arquivo() {
    let s = rodar(&[
        ("LICENSE", MIT),
        (
            "app/gradle.lockfile",
            "zz.inventado:nada:9.9.9=compileClasspath\nzz.inventado:outra:1=releaseRuntimeClasspath\n",
        ),
        (
            "gradle/dependency-locks/runtimeClasspath.lockfile",
            "zz.inventado:terceira:1\n",
        ),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert_eq!(s.nao_verificados.len(), 2, "{:?}", s.nao_verificados);
    let mut v: Vec<(String, String)> = s
        .nao_verificados
        .iter()
        .map(|n| {
            assert_eq!(n.motivo.chave(), "licenses.dependency_not_in_cache");
            (n.o_que.em(Idioma::En), t(Idioma::En, &n.motivo))
        })
        .collect();
    v.sort();
    assert_eq!(v[0].0, "app/gradle.lockfile");
    assert!(
        v[0].1
            .starts_with("2 dependencies in `app/gradle.lockfile`"),
        "{}",
        v[0].1
    );
    assert!(v[1].1.starts_with("1 dependency in "), "{}", v[1].1);
}

#[test]
fn gradle_so_em_configuracao_de_teste_nao_pede_cache() {
    let s = rodar(&[
        ("LICENSE", MIT),
        (
            "gradle.lockfile",
            "zz.inventado:nada:9.9.9=testRuntimeClasspath,debugUnitTestRuntimeClasspath\n\
             zz.inventado:proc:1=annotationProcessor,kapt\n",
        ),
    ]);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    assert!(s.nao_verificados.is_empty(), "{:?}", s.nao_verificados);
}

#[test]
fn pom_xml_fora_do_cache_traz_os_dois_avisos_e_so_em_publico() {
    let pom = "<project><dependencies><dependency><groupId>zz.inventado</groupId>\
        <artifactId>nada</artifactId><version>9.9.9</version></dependency></dependencies></project>";
    let arquivos = [("LICENSE", MIT), ("pom.xml", pom)];
    let s = rodar_em(&arquivos, Visibilidade::Publica);
    assert!(s.criticas.is_empty(), "{:?}", s.criticas);
    let mut chaves: Vec<&str> = s.nao_verificados.iter().map(|n| n.motivo.chave()).collect();
    chaves.sort();
    assert_eq!(
        chaves,
        vec![
            "licenses.dependency_not_in_cache",
            "licenses.pom_direct_only"
        ]
    );
    let p = rodar_em(&arquivos, Visibilidade::Privada);
    assert!(p.nao_verificados.is_empty(), "{:?}", p.nao_verificados);
}

#[test]
fn saida_das_dependencias_java_e_deterministica() {
    let arquivos = [
        ("LICENSE", MIT),
        ("b/gradle.lockfile", "zz.inventado:b:1=compileClasspath\n"),
        ("a/gradle.lockfile", "zz.inventado:a:1=compileClasspath\n"),
        ("c/pom.xml", "<project></project>"),
    ];
    let texto = |s: &SaidaValidador| -> Vec<String> {
        s.nao_verificados
            .iter()
            .map(|n| format!("{} {}", n.o_que.em(Idioma::En), n.motivo.chave()))
            .collect()
    };
    let primeira = texto(&rodar(&arquivos));
    for _ in 0..3 {
        assert_eq!(texto(&rodar(&arquivos)), primeira);
    }
}

/// `Cargo.toml` grande demais para ler: nenhuma aresta do lock é filtrada (a dependência de
/// desenvolvimento é procurada no cache como as outras).
#[test]
fn cargo_toml_ilegivel_nao_deixa_filtrar_as_dependencias() {
    let grande = format!("# {}\n", "a".repeat(6_000_000));
    let lock = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"zz-inexistente-rg\"]\n\n[[package]]\nname = \"zz-inexistente-rg\"\nversion = \"9.9.9\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    let manifesto = "[package]\nname = \"app\"\n\n[dev-dependencies]\nzz-inexistente-rg = \"9\"\n";
    let s = rodar(&[
        ("LICENSE", MIT),
        ("Cargo.lock", lock),
        ("Cargo.toml", manifesto),
        ("sub/Cargo.toml", &grande),
    ]);
    assert!(
        s.nao_verificados
            .iter()
            .any(|n| n.motivo.chave() == "licenses.dependency_not_in_cache"),
        "{:?}",
        s.nao_verificados
    );
}

/// Dependência de workspace não içada (`packages/web/node_modules/...`) também é de produção.
#[test]
fn licencas_npm_le_node_modules_de_workspace() {
    let lock = r#"{"lockfileVersion": 3, "packages": {
        "": {"name": "app"},
        "packages/web": {"name": "web", "version": "1.0.0", "license": "MIT"},
        "packages/web/node_modules/gpl-lib": {"version": "1.0.0", "license": "GPL-3.0"},
        "packages/web/node_modules/a/node_modules/@s/b": {"version": "2.0.0", "license": "MIT"},
        "packages/web/node_modules/dev-lib": {"version": "1.0.0", "license": "GPL-3.0", "dev": true},
        "packages/web/node_modules/web": {"resolved": "packages/web", "link": true},
        "packages/nao_node_modules/x": {"version": "1.0.0", "license": "GPL-3.0"}
    }}"#;
    let v = licencas_npm(lock.as_bytes()).unwrap();
    let mut t = tuplas(&v);
    t.sort();
    assert_eq!(
        t,
        vec![("@s/b", "2.0.0", "MIT"), ("gpl-lib", "1.0.0", "GPL-3.0")]
    );
}
