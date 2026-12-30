//! Núcleo de i18n: idiomas, plural, montagem das mensagens e validação dos catálogos.

use repoguard::i18n::esquema::{
    Catalogo, MensagensDoConector, conferir_chaves, ler_catalogo, ler_catalogo_de_valor,
    ler_textos_do_conector, ler_traducao, validar_traducao,
};
use repoguard::i18n::{Forma, Idioma, Modelo, faltantes, forma_plural, formatar, msg, t, t_em};

#[test]
fn idioma_aceita_variacoes() {
    assert_eq!(Idioma::de_codigo("pt-BR"), Some(Idioma::PtBr));
    assert_eq!(Idioma::de_codigo("pt_br"), Some(Idioma::PtBr));
    assert_eq!(Idioma::de_codigo("PT-br"), Some(Idioma::PtBr));
    assert_eq!(Idioma::de_codigo("zh_CN"), Some(Idioma::ZhCn));
    assert_eq!(Idioma::de_codigo("ZH_cn"), Some(Idioma::ZhCn));
    assert_eq!(Idioma::de_codigo("EN"), Some(Idioma::En));
    assert_eq!(Idioma::de_codigo("es"), Some(Idioma::Es));
    assert_eq!(Idioma::de_codigo("fr"), Some(Idioma::Fr));
    for desconhecido in ["pt", "zh", "de", "", "en-US", " en"] {
        assert_eq!(Idioma::de_codigo(desconhecido), None, "{desconhecido:?}");
    }
}

#[test]
fn codigos_e_lista_de_aceitos() {
    let codigos: Vec<&str> = Idioma::TODOS.iter().map(|i| i.codigo()).collect();
    assert_eq!(codigos, ["en", "pt-BR", "es", "fr", "zh-CN"]);
    assert_eq!(Idioma::aceitos(), "en, pt-BR, es, fr, zh-CN");
    assert_eq!(Idioma::default(), Idioma::En);
    for i in Idioma::TODOS {
        assert_eq!(Idioma::de_codigo(i.codigo()), Some(i));
    }
}

#[test]
fn plural_por_idioma() {
    assert_eq!(forma_plural(Idioma::En, 0), Forma::Other);
    assert_eq!(forma_plural(Idioma::En, 1), Forma::One);
    assert_eq!(forma_plural(Idioma::En, 2), Forma::Other);
    assert_eq!(forma_plural(Idioma::Fr, 0), Forma::One);
    assert_eq!(forma_plural(Idioma::Fr, 1), Forma::One);
    assert_eq!(forma_plural(Idioma::Fr, 2), Forma::Other);
    assert_eq!(forma_plural(Idioma::ZhCn, 1), Forma::Other);
    assert_eq!(forma_plural(Idioma::Es, 1), Forma::One);
    assert_eq!(forma_plural(Idioma::Es, 0), Forma::Other);
    assert_eq!(forma_plural(Idioma::PtBr, 2), Forma::Other);
    assert_eq!(forma_plural(Idioma::PtBr, 1), Forma::One);
}

#[test]
fn mensagem_simples_e_plural_por_idioma() {
    let m = msg::cli_unknown_language("en, pt-BR", "de");
    assert_eq!(m.chave(), "cli.unknown_language");
    assert_eq!(
        m.args(),
        [
            ("accepted", "en, pt-BR".to_string()),
            ("value", "de".to_string())
        ]
    );
    assert_eq!(
        t(Idioma::En, &m),
        "unknown language: de (accepted: en, pt-BR)"
    );
    assert_eq!(
        t(Idioma::PtBr, &m),
        "idioma desconhecido: de (aceitos: en, pt-BR)"
    );

    assert_eq!(
        t(Idioma::En, &msg::scan_missing_tools(1, "gitleaks")),
        "Missing 1 tool: gitleaks"
    );
    assert_eq!(
        t(Idioma::En, &msg::scan_missing_tools(0, "")),
        "Missing 0 tools: "
    );
    assert_eq!(
        t(Idioma::PtBr, &msg::scan_missing_tools(1, "gitleaks")),
        "Falta 1 ferramenta: gitleaks"
    );
    assert_eq!(
        t(
            Idioma::PtBr,
            &msg::scan_missing_tools(2, "gitleaks, semgrep")
        ),
        "Faltam 2 ferramentas: gitleaks, semgrep"
    );
}

#[test]
fn marcador_em_argumento_nao_e_expandido() {
    let m = msg::cli_unknown_language("{value}", "{count}.txt");
    assert_eq!(
        t(Idioma::En, &m),
        "unknown language: {count}.txt (accepted: {value})"
    );
    let m = msg::scan_missing_tools(2, "{count}.txt, {tools}.yml");
    assert_eq!(
        t(Idioma::En, &m),
        "Missing 2 tools: {count}.txt, {tools}.yml"
    );
    assert_eq!(
        t(Idioma::PtBr, &m),
        "Faltam 2 ferramentas: {count}.txt, {tools}.yml"
    );
}

#[test]
fn chaves_soltas_sao_literais() {
    let args = [("x", "X".to_string()), ("nao", "N".to_string())];
    let modelo = "run: ${{ x }} {Nao} { x } {x-y} {} {{x}} {x";
    assert_eq!(
        formatar(modelo, &args),
        "run: ${{ x }} {Nao} { x } {x-y} {} {X} {x"
    );
    // Marcador sem argumento fica como está.
    assert_eq!(formatar("a {sem_valor} b", &args), "a {sem_valor} b");
    assert_eq!(formatar("{x}{nao}", &args), "XN");
}

#[test]
fn traducao_faltante_cai_no_ingles() {
    // Tabelas sintéticas, uma por idioma na ordem de `Idioma`: o teste não depende de nenhum idioma
    // real estar incompleto.
    type Tabela = &'static [(&'static str, Modelo)];
    const EN: Tabela = &[
        (
            "cli.unknown_language",
            Modelo::Simples("unknown language: {value} (accepted: {accepted})"),
        ),
        (
            "scan.missing_tools",
            Modelo::Plural {
                one: Some("Missing {count} tool: {tools}"),
                other: "Missing {count} tools: {tools}",
            },
        ),
    ];
    // Traduz só o plural `other` de `scan.missing_tools`; a chave simples falta.
    const SO_OTHER: Tabela = &[(
        "scan.missing_tools",
        Modelo::Plural {
            one: None,
            other: "Faltam {count} ferramentas: {tools}",
        },
    )];
    // Traduz tudo.
    const COMPLETA: Tabela = &[
        (
            "cli.unknown_language",
            Modelo::Simples("idioma desconhecido: {value} (aceitos: {accepted})"),
        ),
        (
            "scan.missing_tools",
            Modelo::Plural {
                one: Some("Falta {count} ferramenta: {tools}"),
                other: "Faltam {count} ferramentas: {tools}",
            },
        ),
    ];
    let vazia: Tabela = &[];
    // Ordem de `Idioma`: En, PtBr, Es, Fr, ZhCn.
    let tabelas: [Tabela; 5] = [EN, COMPLETA, SO_OTHER, vazia, vazia];

    // Chave que falta no idioma: inglês.
    let m = msg::cli_unknown_language("en", "xx");
    assert_eq!(
        t_em(&tabelas, Idioma::Es, &m),
        "unknown language: xx (accepted: en)"
    );
    // Idioma sem tabela nenhuma: inglês.
    let m = msg::scan_missing_tools(1, "gitleaks");
    assert_eq!(t_em(&tabelas, Idioma::ZhCn, &m), "Missing 1 tool: gitleaks");
    // Forma de plural que falta (`one`) cai no inglês; a que existe (`other`) fica traduzida.
    assert_eq!(t_em(&tabelas, Idioma::Es, &m), "Missing 1 tool: gitleaks");
    let m2 = msg::scan_missing_tools(2, "a, b");
    assert_eq!(
        t_em(&tabelas, Idioma::Es, &m2),
        "Faltam 2 ferramentas: a, b"
    );
    // Idioma completo: nada cai no inglês.
    assert_eq!(
        t_em(&tabelas, Idioma::PtBr, &m),
        "Falta 1 ferramenta: gitleaks"
    );
    // Tabelas a menos que idiomas: o idioma sem tabela cai no inglês em vez de falhar.
    assert_eq!(
        t_em(&tabelas[..2], Idioma::ZhCn, &m),
        "Missing 1 tool: gitleaks"
    );
}

#[test]
fn faltantes_por_idioma() {
    assert!(faltantes(Idioma::En).is_empty());
    // Sem depender de qual idioma está incompleto no momento: a lista de cada um não repete chave.
    for idioma in Idioma::TODOS {
        let mut f = faltantes(idioma);
        let total = f.len();
        f.sort_unstable();
        f.dedup();
        assert_eq!(f.len(), total, "{idioma:?}: chaves repetidas");
        assert!(f.iter().all(|k| !k.is_empty()), "{idioma:?}: {f:?}");
    }
    // As mensagens do núcleo em pt-BR estão completas.
    let pt = faltantes(Idioma::PtBr);
    assert!(!pt.contains(&"scan.missing_tools"), "{pt:?}");
}

#[test]
fn faltantes_inclui_textos_de_regra_sem_traducao() {
    // `how_to_verify` não se traduz, então nunca falta, em idioma nenhum.
    for idioma in Idioma::TODOS {
        assert!(
            faltantes(idioma)
                .iter()
                .all(|k| !k.ends_with(".how_to_verify")),
            "{idioma:?}"
        );
    }
    assert!(faltantes(Idioma::En).is_empty());
}

fn conector<'a>(id: &'a str, c: &'a Catalogo) -> MensagensDoConector<'a> {
    MensagensDoConector {
        id,
        arquivo: "src/conectores/alpha/conector.yml",
        catalogo: c,
    }
}

#[test]
fn chave_do_nucleo_com_id_de_conector_e_erro() {
    let nucleo = ler_catalogo("src/i18n/en.yml", "alpha.skipped: \"x\"\nscan.ok: \"y\"\n").unwrap();
    let vazio = Catalogo::default();
    let erros = conferir_chaves("src/i18n/en.yml", &nucleo, &[conector("alpha", &vazio)]);
    assert_eq!(erros.len(), 1, "{erros:?}");
    assert!(erros[0].contains("src/i18n/en.yml"), "{erros:?}");
    assert!(erros[0].contains("alpha.skipped"), "{erros:?}");
    // Sem conector com esse id, a mesma chave é uma área do núcleo e vale.
    assert!(conferir_chaves("src/i18n/en.yml", &nucleo, &[]).is_empty());
}

#[test]
fn colisao_de_nome_de_funcao_e_erro() {
    // `a-b` e `a_b` viram a mesma função `msg::cli_a_b`.
    let nucleo = ler_catalogo("src/i18n/en.yml", "cli.a-b: \"x\"\ncli.a_b: \"y\"\n").unwrap();
    let erros = conferir_chaves("src/i18n/en.yml", &nucleo, &[]);
    assert_eq!(erros.len(), 1, "{erros:?}");
    assert!(
        erros[0].contains("cli.a-b") && erros[0].contains("cli.a_b"),
        "{erros:?}"
    );
    assert!(erros[0].contains("msg::cli_a_b"), "{erros:?}");

    // Dentro de um conector, e entre núcleo e conector.
    let c = ler_catalogo("c.yml", "alpha.x-y: \"x\"\nalpha.x_y: \"y\"\n").unwrap();
    let erros = conferir_chaves(
        "src/i18n/en.yml",
        &Catalogo::default(),
        &[conector("alpha", &c)],
    );
    assert_eq!(erros.len(), 1, "{erros:?}");
    assert!(
        erros[0].contains("alpha.x-y") && erros[0].contains("alpha.x_y"),
        "{erros:?}"
    );
}

/// Copia o `_template` para um diretório temporário (ele não entra no build) e confere os arquivos
/// copiados com as mesmas funções do esquema que o `build.rs` usa.
#[test]
fn textos_caem_no_ingles_campo_a_campo() {
    use repoguard::catalogo::{self, NivelRegra, RegraInfo, TextoRegra};
    use repoguard::conectores::esquema;
    use repoguard::modelo::{Categoria, Nivel};

    fn vazar(s: &str) -> &'static str {
        Box::leak(s.to_string().into_boxed_str())
    }

    let origem = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/conectores/_template");
    let tmp = tempfile::tempdir().unwrap();
    for nome in ["conector.yml", "texts.pt-BR.yml"] {
        std::fs::copy(origem.join(nome), tmp.path().join(nome)).unwrap();
    }
    let ler = |nome: &str| std::fs::read_to_string(tmp.path().join(nome)).unwrap();

    let d = esquema::ler("_template/conector.yml", "example", &ler("conector.yml")).unwrap();
    let nulo = serde_yaml_ng::Value::Null;
    let ingles = ler_catalogo_de_valor(
        "_template/conector.yml",
        d.mensagens.as_ref().unwrap_or(&nulo),
    )
    .unwrap();
    assert!(ingles.mensagens.contains_key("example.file_too_large"));
    assert!(ingles.mensagens.contains_key("example.items_found"));
    assert!(
        conferir_chaves(
            "src/i18n/en.yml",
            &Catalogo::default(),
            &[conector("example", &ingles)]
        )
        .is_empty()
    );

    let regras: Vec<&str> = d.regras.iter().map(|r| r.id.as_str()).collect();
    let tr = ler_textos_do_conector(
        "_template/texts.pt-BR.yml",
        "pt-BR",
        &ler("texts.pt-BR.yml"),
        &regras,
        &ingles,
    )
    .unwrap();
    assert!(!tr.mensagens.mensagens.is_empty());
    let r = &d.regras[0];
    let t = &tr.regras[&r.id];
    assert!(t.titulo.is_some() && t.por_que.is_some());
    assert!(
        t.como_corrigir.is_none(),
        "o modelo deixa `how_to_fix` de fora de propósito"
    );

    let info = RegraInfo {
        id: vazar(&r.id),
        dono: "example",
        categoria: Categoria::Seguranca,
        nivel: NivelRegra::Fixo(Nivel::Alto),
        confianca: repoguard::modelo::Confianca::Media,
        so_publico: false,
        titulo: vazar(&r.titulo),
        por_que: vazar(&r.por_que),
        como_corrigir: vazar(&r.como_corrigir),
        como_verificar: vazar(&r.como_verificar),
        fontes: &[],
    };
    let traducao = TextoRegra {
        titulo: t.titulo.as_deref().map(vazar),
        por_que: t.por_que.as_deref().map(vazar),
        como_corrigir: t.como_corrigir.as_deref().map(vazar),
    };
    let textos = catalogo::aplicar_traducao(&info, Some(&traducao));
    assert_eq!(textos.titulo, t.titulo.clone().unwrap());
    assert_eq!(textos.por_que, t.por_que.clone().unwrap());
    // Campo sem tradução: o inglês; o comando de verificação nunca é traduzido.
    assert_eq!(textos.como_corrigir, r.como_corrigir);
    assert_eq!(textos.como_verificar, r.como_verificar);
    assert_ne!(textos.titulo, r.titulo);
}

#[test]
fn mapear_args_aplica_a_funcao_a_cada_argumento() {
    let m = msg::scan_missing_tools(2, "a`b");
    let n = m.mapear_args(&|s| s.replace('`', "'"));
    assert_eq!(n.chave(), "scan.missing_tools");
    assert_eq!(t(Idioma::En, &n), "Missing 2 tools: a'b");
    assert_eq!(t(Idioma::En, &m), "Missing 2 tools: a`b");
}

const INGLES: &str = r#"
cli.greeting: "Hello {name}"
scan.files:
  one: "{count} file in {path}"
  other: "{count} files in {path}"
"#;

fn ingles() -> repoguard::i18n::esquema::Catalogo {
    ler_catalogo("en.yml", INGLES).expect("catálogo inglês válido")
}

#[test]
fn traducao_valida_nao_tem_erro() {
    let tr = ler_traducao(
        "src/i18n/pt-BR.yml",
        "cli.greeting: \"Olá {name}\"\nscan.files:\n  one: \"um arquivo em {path}\"\n  other: \"{count} arquivos em {path}\"\n",
    )
    .unwrap();
    assert_eq!(
        validar_traducao("src/i18n/pt-BR.yml", &ingles(), &tr, "pt-BR"),
        Vec::<String>::new()
    );
}

#[test]
fn chave_sobrando_e_erro_com_arquivo_e_chave() {
    let tr = ler_traducao("src/i18n/pt-BR.yml", "cli.old_greeting: \"Olá {name}\"\n").unwrap();
    let erros = validar_traducao("src/i18n/pt-BR.yml", &ingles(), &tr, "pt-BR");
    assert_eq!(erros.len(), 1, "{erros:?}");
    assert!(erros[0].contains("src/i18n/pt-BR.yml"), "{erros:?}");
    assert!(erros[0].contains("cli.old_greeting"), "{erros:?}");
}

#[test]
fn marcador_diferente_do_ingles_e_erro() {
    for texto in [
        "cli.greeting: \"Olá {nome}\"\n",
        "cli.greeting: \"Olá\"\n",
        "cli.greeting: \"Olá {name} {extra}\"\n",
        "scan.files:\n  one: \"um arquivo\"\n  other: \"{count} arquivos em {path}\"\n",
        "scan.files:\n  one: \"um arquivo em {path}\"\n  other: \"arquivos em {path}\"\n",
    ] {
        let tr = ler_traducao("es.yml", texto).unwrap();
        let erros = validar_traducao("es.yml", &ingles(), &tr, "es");
        assert_eq!(erros.len(), 1, "{texto}: {erros:?}");
        assert!(erros[0].contains("es.yml"), "{erros:?}");
    }
}

#[test]
fn forma_do_texto_diferente_do_ingles_e_erro() {
    let tr = ler_traducao(
        "fr.yml",
        "cli.greeting:\n  one: \"x {name}\"\n  other: \"y {name}\"\n",
    )
    .unwrap();
    assert_eq!(validar_traducao("fr.yml", &ingles(), &tr, "fr").len(), 1);
    let tr = ler_traducao("fr.yml", "scan.files: \"{count} fichiers dans {path}\"\n").unwrap();
    assert_eq!(validar_traducao("fr.yml", &ingles(), &tr, "fr").len(), 1);
}

#[test]
fn plural_traduzido_sem_one_em_fr_e_erro() {
    let tr = ler_traducao(
        "fr.yml",
        "scan.files:\n  other: \"{count} fichiers dans {path}\"\n",
    )
    .unwrap();
    let erros = validar_traducao("fr.yml", &ingles(), &tr, "fr");
    assert_eq!(erros.len(), 1, "{erros:?}");
    assert!(erros[0].contains("scan.files"), "{erros:?}");
    assert!(erros[0].contains("one"), "{erros:?}");
}

#[test]
fn plural_em_zh_cn_so_com_other_e_valido() {
    let tr = ler_traducao(
        "zh-CN.yml",
        "scan.files:\n  other: \"{path} 中有 {count} 个文件\"\n",
    )
    .unwrap();
    assert_eq!(
        validar_traducao("zh-CN.yml", &ingles(), &tr, "zh-CN"),
        Vec::<String>::new()
    );
}

#[test]
fn plural_ingles_sem_one_e_erro_de_leitura() {
    let e = ler_catalogo("en.yml", "scan.files:\n  other: \"{count} files\"\n").unwrap_err();
    assert!(e.contains("en.yml"), "{e}");
    assert!(e.contains("scan.files"), "{e}");
    assert!(e.contains("one"), "{e}");
}

#[test]
fn catalogo_ingles_invalido_e_erro_de_leitura() {
    for texto in [
        // Chave fora do formato.
        "Scan.Files: \"x\"\n",
        "scan: \"x\"\n",
        "scan..files: \"x\"\n",
        // Texto vazio.
        "scan.files: \"  \"\n",
        // Campo desconhecido no plural.
        "scan.files:\n  one: \"a\"\n  other: \"b\"\n  few: \"c\"\n",
        // Valor que não é texto nem plural.
        "scan.files: 3\n",
        // Marcador que não serve de nome de parâmetro.
        "scan.files: \"{type}\"\n",
        // `one` com marcador que `other` não tem.
        "scan.files:\n  one: \"{count} file {path}\"\n  other: \"{count} files\"\n",
        // Não é um mapa.
        "- a\n- b\n",
    ] {
        assert!(ler_catalogo("en.yml", texto).is_err(), "{texto}");
    }
    // `one` pode omitir `{count}`.
    assert!(
        ler_catalogo(
            "en.yml",
            "scan.files:\n  one: \"one file\"\n  other: \"{count} files\"\n"
        )
        .is_ok()
    );
    assert!(ler_catalogo("en.yml", "").unwrap().mensagens.is_empty());
}

#[test]
fn arquivo_de_idioma_desconhecido_e_erro() {
    let tr = ler_traducao("src/i18n/de.yml", "cli.greeting: \"Hallo {name}\"\n").unwrap();
    let erros = validar_traducao("src/i18n/de.yml", &ingles(), &tr, "de");
    assert_eq!(erros.len(), 1, "{erros:?}");
    assert!(erros[0].contains("src/i18n/de.yml"), "{erros:?}");
    assert!(erros[0].contains("`de`"), "{erros:?}");
    // O inglês é a referência, nunca uma tradução.
    let erros = validar_traducao("texts.en.yml", &ingles(), &tr, "en");
    assert_eq!(erros.len(), 1, "{erros:?}");
}

/// Antes de uma release: `cargo test --locked -- --ignored translations_complete`.
#[test]
#[ignore = "release check: lists missing translations per language"]
fn translations_complete() {
    let mut faltando = Vec::new();
    for idioma in Idioma::TODOS {
        if idioma == Idioma::En {
            continue;
        }
        let chaves = faltantes(idioma);
        if !chaves.is_empty() {
            faltando.push(format!(
                "{} ({}): {}",
                idioma.codigo(),
                chaves.len(),
                chaves.join(", ")
            ));
        }
    }
    assert!(
        faltando.is_empty(),
        "missing translations:\n{}",
        faltando.join("\n")
    );
}

#[test]
fn pt_br_completo_no_nucleo() {
    // Todo texto português que a CLI já tinha foi para os catálogos: nada falta em pt-BR.
    let pt = faltantes(Idioma::PtBr);
    assert!(pt.is_empty(), "faltam em pt-BR: {pt:?}");
}

#[test]
fn es_completo() {
    // Espanhol traduzido por inteiro: nenhuma chave do inglês falta.
    let es = faltantes(Idioma::Es);
    assert!(es.is_empty(), "faltam em es: {es:?}");
}

#[test]
fn fr_completo() {
    // Francês traduzido por inteiro: nenhuma chave do inglês falta.
    let fr = faltantes(Idioma::Fr);
    assert!(fr.is_empty(), "faltam em fr: {fr:?}");
}

#[test]
fn zh_cn_completo() {
    // Chinês simplificado traduzido por inteiro: nenhuma chave do inglês falta.
    let zh = faltantes(Idioma::ZhCn);
    assert!(zh.is_empty(), "faltam em zh-CN: {zh:?}");
}

#[test]
fn pt_br_singular_sem_marca_de_plural() {
    // Singular de verdade nas mensagens que antes traziam "(s)" ou repetiam o plural.
    let um = |m| t(Idioma::PtBr, &m);
    assert_eq!(
        um(msg::coverage_unreadable_folders(1)),
        "1 pasta não pôde ser lida"
    );
    assert_eq!(
        um(msg::coverage_unreadable_folders(2)),
        "2 pastas não puderam ser lidas"
    );
    assert_eq!(
        um(msg::coverage_unreadable_entries(1)),
        "1 entrada não pôde ser lida"
    );
    assert_eq!(
        um(msg::coverage_unreadable_entries(3)),
        "3 entradas não puderam ser lidas"
    );
    assert_eq!(um(msg::doctor_denylist_exists(1)), "  existe, 1 entrada");
    assert_eq!(um(msg::doctor_denylist_exists(3)), "  existe, 3 entradas");
    // E o inglês no singular lê bem.
    let en = |m| t(Idioma::En, &m);
    assert_eq!(
        en(msg::coverage_unreadable_folders(1)),
        "1 folder could not be read"
    );
    assert_eq!(
        en(msg::coverage_unreadable_entries(1)),
        "1 entry could not be read"
    );
    assert_eq!(en(msg::doctor_denylist_exists(1)), "  exists, 1 entry");
}

#[test]
fn contexto_de_erro_do_historico_sai_no_idioma_com_o_texto_do_gix() {
    // Nossa frase vem do catálogo; só o texto do gix (`{error}`) fica como veio.
    let m = msg::history_err_read_refs("gix: boom");
    assert_eq!(m.chave(), "history.err_read_refs");
    assert_eq!(t(Idioma::En, &m), "could not read the refs: gix: boom");
    assert_eq!(
        t(Idioma::PtBr, &m),
        "não foi possível ler as refs: gix: boom"
    );
    assert!(!faltantes(Idioma::PtBr).contains(&"history.err_read_refs"));
}
