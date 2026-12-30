//! Lê `src/conectores/*/conector.yml` (pula pastas que começam com `_`), valida com o mesmo esquema da
//! biblioteca e gera `$OUT_DIR/catalogo_gerado.rs` com o catálogo de regras e os validadores esperados.
//! Lê também `src/ferramentas/manifesto.yml` e gera `$OUT_DIR/ferramentas_gerado.rs` (`FERRAMENTAS`).
//! Lê os catálogos de mensagens `src/i18n/<idioma>.yml` e, em cada pasta de conector, a seção `messages:`
//! do `conector.yml` e os `texts.<idioma>.yml`; valida contra o inglês e gera `$OUT_DIR/mensagens_gerado.rs`
//! (uma função por mensagem e as tabelas por idioma) e, em `catalogo_gerado.rs`, as traduções das regras.
//! Embute as regras de `src/conectores/<id>/rules/*.yml` (de qualquer sabor), conferindo que cada id é
//! regra do catálogo do mesmo conector, e gera em `catalogo_gerado.rs` as tabelas `REGRAS_EMBUTIDAS` e
//! `DECLARATIVOS` (um por conector `declarative` ativo).
//! Embute os textos SPDX de `src/conectores/licenses/spdx/*.texto` (e confere a lista de ids) e a lista de
//! ids de licença do SPDX (`ids-licencas.lista`), e gera `$OUT_DIR/spdx_gerado.rs`.
//! Uma declaração inválida, ou um conector que cita ferramenta fora do manifesto, quebra o build, nunca
//! o scan. O mesmo vale para um catálogo de mensagens inválido.

#[allow(dead_code)]
#[path = "src/conectores/esquema.rs"]
mod esquema;

#[allow(dead_code)]
#[path = "src/ferramentas/manifesto.rs"]
mod manifesto;

#[allow(dead_code)]
#[path = "src/i18n/esquema.rs"]
mod esquema_i18n;

use esquema::{Categoria, Confianca, Declaracao, Estado, Nivel};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn main() {
    let dir_pacote =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let raiz = dir_pacote.join("src/conectores");
    println!("cargo:rerun-if-changed=src/conectores");
    println!("cargo:rerun-if-changed=src/conectores/esquema.rs");
    println!("cargo:rerun-if-changed=src/ferramentas/manifesto.yml");
    println!("cargo:rerun-if-changed=src/ferramentas/manifesto.rs");
    println!("cargo:rerun-if-changed=src/i18n");
    println!("cargo:rerun-if-changed=src/conectores/licenses/spdx");

    let arquivo_manifesto = "src/ferramentas/manifesto.yml";
    let texto_manifesto = std::fs::read_to_string(dir_pacote.join(arquivo_manifesto))
        .unwrap_or_else(|e| panic!("{arquivo_manifesto}: could not read ({e})"));
    let ferramentas = match manifesto::ler(arquivo_manifesto, &texto_manifesto) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("\ninvalid tools manifest:\n{e}\n");
            std::process::exit(1);
        }
    };

    let (decls, mut erros) = ler_todas(&raiz);
    if let Err(e) = esquema::validar_conjunto(&decls) {
        erros.push(e);
    }
    erros.extend(ferramentas_fora_do_manifesto(&decls, &ferramentas));
    let embutidas = ler_regras_embutidas(&raiz, &decls, &mut erros);
    if !erros.is_empty() {
        eprintln!("\ninvalid conector.yml:\n{}\n", erros.join("\n"));
        std::process::exit(1);
    }

    let (mensagens, textos_de_regra) = match ler_mensagens(&dir_pacote, &decls) {
        Ok(m) => m,
        Err(erros) => {
            eprintln!(
                "\ninvalid message catalogs or translations:\n{}\n",
                erros.join("\n")
            );
            std::process::exit(1);
        }
    };

    let saida = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(
        saida.join("mensagens_gerado.rs"),
        gerar_mensagens(&mensagens),
    )
    .expect("failed to write mensagens_gerado.rs");
    std::fs::write(
        saida.join("catalogo_gerado.rs"),
        gerar(&decls, &textos_de_regra, &embutidas),
    )
    .expect("failed to write catalogo_gerado.rs");
    std::fs::write(
        saida.join("ferramentas_gerado.rs"),
        gerar_ferramentas(&ferramentas),
    )
    .expect("failed to write ferramentas_gerado.rs");
    match gerar_spdx(&dir_pacote) {
        Ok(codigo) => std::fs::write(saida.join("spdx_gerado.rs"), codigo)
            .expect("failed to write spdx_gerado.rs"),
        Err(e) => {
            eprintln!("\ninvalid SPDX texts:\n{e}\n");
            std::process::exit(1);
        }
    }
}

/// Os ids SPDX cujo texto oficial é embutido (a lista do desenho). Um arquivo a mais ou a menos em
/// `src/conectores/licenses/spdx/` quebra o build.
const IDS_SPDX: &[&str] = &[
    "0BSD",
    "AGPL-3.0-only",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC-BY-4.0",
    "CC-BY-SA-4.0",
    "CC0-1.0",
    "EPL-2.0",
    "GPL-2.0-only",
    "GPL-3.0-only",
    "ISC",
    "LGPL-2.1-only",
    "LGPL-3.0-only",
    "MIT",
    "MIT-0",
    "MPL-2.0",
    "OFL-1.1",
    "Unlicense",
    "Zlib",
];

/// A lista de ids de licença do SPDX (um por linha), gerada de `json/licenses.json` (ver `ORIGEM.md`).
const LISTA_IDS: &str = "ids-licencas.lista";

/// Cada linha da lista é um id (letras, dígitos, `.`, `-` e `+`), sem repetição, e os 21 ids embutidos
/// estão nela.
fn conferir_lista_de_ids(texto: &str) -> Vec<String> {
    let mut erros = Vec::new();
    let mut vistos = std::collections::BTreeSet::new();
    for (n, linha) in texto.lines().enumerate() {
        let ok = !linha.is_empty()
            && linha
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
        if !ok || !vistos.insert(linha.to_ascii_lowercase()) {
            erros.push(format!(
                "src/conectores/licenses/spdx/{LISTA_IDS}:{}: invalid or repeated id `{linha}`",
                n + 1
            ));
        }
    }
    for id in IDS_SPDX {
        if !vistos.contains(&id.to_ascii_lowercase()) {
            erros.push(format!(
                "src/conectores/licenses/spdx/{LISTA_IDS}: embedded id {id} missing from the list"
            ));
        }
    }
    erros
}

/// Gera `TEXTOS_SPDX: &[(&str, &str)]` (id, texto) com `include_str!` de cada `<id>.texto`, e
/// `IDS_LICENCAS_SPDX` com o texto da lista de ids.
fn gerar_spdx(dir_pacote: &Path) -> Result<String, String> {
    let pasta = dir_pacote.join("src/conectores/licenses/spdx");
    let mut erros = Vec::new();
    let mut achados: Vec<String> = Vec::new();
    match std::fs::read_dir(&pasta) {
        Ok(entradas) => {
            for e in entradas.flatten() {
                let nome = e.file_name().to_string_lossy().into_owned();
                if let Some(id) = nome.strip_suffix(".texto") {
                    achados.push(id.to_string());
                } else if nome != "ORIGEM.md" && nome != LISTA_IDS {
                    erros.push(format!(
                        "src/conectores/licenses/spdx/{nome}: only `.texto` files, {LISTA_IDS} and ORIGEM.md are accepted"
                    ));
                }
            }
        }
        Err(e) => erros.push(format!(
            "src/conectores/licenses/spdx: could not read ({e})"
        )),
    }
    achados.sort();
    for id in IDS_SPDX {
        if !achados.iter().any(|a| a == id) {
            erros.push(format!(
                "src/conectores/licenses/spdx/{id}.texto: missing embedded SPDX text"
            ));
        }
    }
    for a in &achados {
        if !IDS_SPDX.contains(&a.as_str()) {
            erros.push(format!(
                "src/conectores/licenses/spdx/{a}.texto: id not in IDS_SPDX (build.rs)"
            ));
        }
    }
    let lista = pasta.join(LISTA_IDS);
    match std::fs::read_to_string(&lista) {
        Ok(t) => erros.extend(conferir_lista_de_ids(&t)),
        Err(e) => erros.push(format!(
            "src/conectores/licenses/spdx/{LISTA_IDS}: could not read ({e})"
        )),
    }
    if !erros.is_empty() {
        return Err(erros.join("\n"));
    }
    let mut s = String::new();
    s.push_str("// Gerado pelo build.rs a partir de src/conectores/licenses/spdx. Não edite.\n\n");
    let _ = writeln!(
        s,
        "pub static IDS_LICENCAS_SPDX: &str = include_str!({});\n",
        lit(&lista.to_string_lossy())
    );
    s.push_str("pub static TEXTOS_SPDX: &[(&str, &str)] = &[\n");
    for id in IDS_SPDX {
        let caminho = pasta.join(format!("{id}.texto"));
        let _ = writeln!(
            s,
            "    ({}, include_str!({})),",
            lit(id),
            lit(&caminho.to_string_lossy())
        );
    }
    s.push_str("];\n");
    Ok(s)
}

/// Toda ferramenta citada num `conector.yml` precisa estar no manifesto (nome exato).
fn ferramentas_fora_do_manifesto(
    decls: &[(String, Declaracao)],
    m: &manifesto::Manifesto,
) -> Vec<String> {
    let mut erros = Vec::new();
    for (arquivo, d) in decls {
        for (i, f) in d.ferramentas.iter().flatten().enumerate() {
            if !m.ferramentas.iter().any(|x| x.nome == *f) {
                erros.push(format!(
                    "{arquivo}: field `tools[{i}]`: `{f}` is not in src/ferramentas/manifesto.yml"
                ));
            }
        }
    }
    erros
}

fn gerar_ferramentas(m: &manifesto::Manifesto) -> String {
    let mut s = String::new();
    s.push_str("// Gerado pelo build.rs a partir de src/ferramentas/manifesto.yml. Não edite.\n\n");
    s.push_str("pub static FERRAMENTAS: &[Ferramenta] = &[\n");
    for f in &m.ferramentas {
        let _ = writeln!(
            s,
            "    Ferramenta {{ nome: {}, versao: {}, pacotes: &[",
            lit(&f.nome),
            lit(&f.versao)
        );
        for p in &f.pacotes {
            // O manifesto já foi validado: plataforma e formato estão nas listas.
            let plataforma = manifesto::PLATAFORMAS
                .iter()
                .find(|(n, _)| *n == p.plataforma)
                .map(|(_, v)| *v)
                .expect("plataforma validada");
            let formato = manifesto::FORMATOS
                .iter()
                .find(|(n, _, _)| *n == p.formato)
                .map(|(_, v, _)| *v)
                .expect("formato validado");
            let _ = writeln!(
                s,
                "        Pacote {{ plataforma: Plataforma::{plataforma}, url: {}, sha256: {}, \
                 formato: FormatoPacote::{formato}, membro: {}, companheiros: &[{}] }},",
                lit(&p.url),
                lit(&p.sha256),
                lit(&p.membro),
                p.companheiros
                    .iter()
                    .flatten()
                    .map(|c| lit(c))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
        s.push_str("    ] },\n");
    }
    s.push_str("];\n");
    s
}

/// Regras embutidas de um conector: `(arquivo, conteúdo)`, ordenadas pelo nome do arquivo.
type Embutidas = Vec<(String, String)>;

/// Lê `src/conectores/<id>/rules/` de cada conector, de qualquer sabor. Só arquivos `.yml` são aceitos
/// (outro nome ou uma subpasta quebra o build, para nada ficar de fora calado). Confere os ids com
/// `esquema::conferir_regras_embutidas`, que também recusa `{config}` sem regras num declarativo.
fn ler_regras_embutidas(
    raiz: &Path,
    decls: &[(String, Declaracao)],
    erros: &mut Vec<String>,
) -> BTreeMap<String, Embutidas> {
    let mut todas = BTreeMap::new();
    for (arquivo, d) in decls {
        let pasta = raiz.join(&d.id).join("rules");
        let mut regras: Embutidas = Vec::new();
        if pasta.is_dir() {
            let rotulo = format!("src/conectores/{}/rules", d.id);
            let entradas = match std::fs::read_dir(&pasta) {
                Ok(e) => e,
                Err(e) => {
                    erros.push(format!("{rotulo}: could not read ({e})"));
                    continue;
                }
            };
            for entrada in entradas {
                let entrada = entrada.expect("rules: unreadable entry");
                let caminho = entrada.path();
                let nome = entrada.file_name().to_string_lossy().into_owned();
                if !caminho.is_file() || !nome.ends_with(".yml") {
                    erros.push(format!(
                        "{rotulo}/{nome}: only `.yml` rule files are accepted in `rules/`"
                    ));
                    continue;
                }
                println!("cargo:rerun-if-changed={rotulo}/{nome}");
                if let Some(t) = ler_arquivo(&caminho, &format!("{rotulo}/{nome}"), erros) {
                    regras.push((nome, t));
                }
            }
            regras.sort();
        }
        if regras.is_empty() && d.execucao.is_none() {
            continue;
        }
        let pares: Vec<(&str, &str)> = regras
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .collect();
        if let Err(e) = esquema::conferir_regras_embutidas(d, &pares) {
            erros.push(format!("{arquivo}: {e}"));
        }
        if !regras.is_empty() {
            todas.insert(d.id.clone(), regras);
        }
    }
    todas
}

/// Lê e valida cada declaração; devolve as válidas e as mensagens de erro (arquivo e campo).
fn ler_todas(raiz: &Path) -> (Vec<(String, Declaracao)>, Vec<String>) {
    let mut pastas: Vec<(String, PathBuf)> = Vec::new();
    let mut erros = Vec::new();
    let entradas = std::fs::read_dir(raiz).unwrap_or_else(|e| panic!("src/conectores: {e}"));
    for entrada in entradas {
        let entrada = entrada.expect("src/conectores: unreadable entry");
        let caminho = entrada.path();
        if !caminho.is_dir() {
            continue;
        }
        let Some(pasta) = entrada.file_name().to_str().map(str::to_string) else {
            erros.push(format!(
                "src/conectores/{:?}: folder name is not UTF-8",
                entrada.file_name()
            ));
            continue;
        };
        if pasta.starts_with('_') {
            continue;
        }
        pastas.push((pasta, caminho));
    }
    pastas.sort();

    let mut decls = Vec::new();
    for (pasta, caminho) in pastas {
        let arquivo = format!("src/conectores/{pasta}/conector.yml");
        println!("cargo:rerun-if-changed={arquivo}");
        let texto = match std::fs::read_to_string(caminho.join("conector.yml")) {
            Ok(t) => t,
            Err(e) => {
                erros.push(format!("{arquivo}: could not read ({e})"));
                continue;
            }
        };
        match esquema::ler(&arquivo, &pasta, &texto) {
            Ok(d) => {
                if d.rust_ativo() && !caminho.join("mod.rs").is_file() {
                    erros.push(format!(
                        "{arquivo}: field `status`: active `rust` connector without `src/conectores/{pasta}/mod.rs`"
                    ));
                }
                decls.push((arquivo, d));
            }
            Err(e) => erros.push(e),
        }
    }
    (decls, erros)
}

fn categoria(c: Categoria) -> &'static str {
    match c {
        Categoria::Seguranca => "crate::modelo::Categoria::Seguranca",
        Categoria::Publicacao => "crate::modelo::Categoria::Publicacao",
        Categoria::Administrativa => "crate::modelo::Categoria::Administrativa",
    }
}

fn nivel(n: Nivel) -> &'static str {
    match n {
        Nivel::Critico => "crate::catalogo::NivelRegra::Fixo(crate::modelo::Nivel::Critico)",
        Nivel::Alto => "crate::catalogo::NivelRegra::Fixo(crate::modelo::Nivel::Alto)",
        Nivel::Medio => "crate::catalogo::NivelRegra::Fixo(crate::modelo::Nivel::Medio)",
        Nivel::Baixo => "crate::catalogo::NivelRegra::Fixo(crate::modelo::Nivel::Baixo)",
        Nivel::Info => "crate::catalogo::NivelRegra::Fixo(crate::modelo::Nivel::Info)",
        Nivel::DaOrigem => "crate::catalogo::NivelRegra::DaOrigem",
    }
}

fn confianca(c: Confianca) -> &'static str {
    match c {
        Confianca::High => "crate::modelo::Confianca::Alta",
        Confianca::Medium => "crate::modelo::Confianca::Media",
        Confianca::Low => "crate::modelo::Confianca::Baixa",
    }
}

/// Literal de string Rust: `{:?}` de `str` escapa aspas, barras e controles em sintaxe válida.
fn lit(s: &str) -> String {
    format!("{s:?}")
}

fn lista(itens: &[String]) -> String {
    let partes: Vec<String> = itens.iter().map(|s| lit(s)).collect();
    format!("&[{}]", partes.join(", "))
}

/// `textos_de_regra`: um mapa (id da regra → tradução) por idioma, na ordem de `IDIOMAS`.
fn gerar(
    decls: &[(String, Declaracao)],
    textos_de_regra: &[BTreeMap<String, esquema_i18n::TextoDeRegra>],
    embutidas: &BTreeMap<String, Embutidas>,
) -> String {
    let mut s = String::new();
    s.push_str("// Gerado pelo build.rs a partir de src/conectores/*/conector.yml. Não edite.\n\n");

    s.push_str("pub static REGRAS: &[crate::catalogo::RegraInfo] = &[\n");
    for (_, d) in decls {
        for r in &d.regras {
            let _ = writeln!(
                s,
                "    crate::catalogo::RegraInfo {{ id: {}, dono: {}, categoria: {}, nivel: {}, \
                 confianca: {}, so_publico: {}, titulo: {}, por_que: {}, como_corrigir: {}, como_verificar: {}, \
                 fontes: {} }},",
                lit(&r.id),
                lit(&d.id),
                categoria(r.categoria_em(d)),
                nivel(r.nivel),
                confianca(r.confianca),
                r.so_publico,
                lit(&r.titulo),
                lit(&r.por_que),
                lit(&r.como_corrigir),
                lit(&r.como_verificar),
                lista(&r.fontes),
            );
        }
    }
    s.push_str("];\n\n");

    s.push_str(
        "/// Chave de texto de regra, id da regra e campo, para `faltantes`.\n\
         pub static CHAVES_DE_TEXTO: &[(&str, &str, crate::catalogo::CampoTexto)] = &[\n",
    );
    for (_, d) in decls {
        for r in &d.regras {
            for (sufixo, campo) in [
                ("title", "Titulo"),
                ("why", "PorQue"),
                ("how_to_fix", "ComoCorrigir"),
            ] {
                let _ = writeln!(
                    s,
                    "    ({}, {}, crate::catalogo::CampoTexto::{campo}),",
                    lit(&format!("{}.{sufixo}", r.id)),
                    lit(&r.id),
                );
            }
        }
    }
    s.push_str("];\n\n");

    let _ = writeln!(
        s,
        "/// Traduções dos textos das regras por idioma, na ordem de `Idioma::TODOS`, ordenadas por id.\n\
         pub static TEXTOS_TRADUZIDOS: [&[(&str, crate::catalogo::TextoRegra)]; {}] = [",
        textos_de_regra.len()
    );
    for tabela in textos_de_regra {
        s.push_str("    &[\n");
        for (id, t) in tabela {
            let campo = |o: &Option<String>| match o {
                Some(v) => format!("Some({})", lit(v)),
                None => "None".to_string(),
            };
            let _ = writeln!(
                s,
                "        ({}, crate::catalogo::TextoRegra {{ titulo: {}, por_que: {}, como_corrigir: {} }}),",
                lit(id),
                campo(&t.titulo),
                campo(&t.por_que),
                campo(&t.como_corrigir),
            );
        }
        s.push_str("    ],\n");
    }
    s.push_str("];\n\n");

    let mut validadores: Vec<&Declaracao> = decls
        .iter()
        .map(|(_, d)| d)
        .filter(|d| d.e_validador())
        .collect();
    validadores.sort_by(|a, b| {
        (a.ordem.unwrap_or(u32::MAX), &a.id).cmp(&(b.ordem.unwrap_or(u32::MAX), &b.id))
    });
    s.push_str(
        "/// Regras embutidas por conector: `(id do conector, [(arquivo, conteúdo)])`, por id.\n\
         pub static REGRAS_EMBUTIDAS: &[(&str, &[(&str, &str)])] = &[\n",
    );
    for (id, regras) in embutidas {
        let pares: Vec<String> = regras
            .iter()
            .map(|(n, t)| format!("({}, {})", lit(n), lit(t)))
            .collect();
        let _ = writeln!(s, "    ({}, &[{}]),", lit(id), pares.join(", "));
    }
    s.push_str("];\n\n");

    s.push_str(
        "/// Conectores `declarative` ativos, por id.\n\
         pub static DECLARATIVOS: &[crate::conectores::declarativo::Declarativo] = &[\n",
    );
    for (_, d) in decls {
        let (Some(e), Some(Estado::Ativo), true) = (&d.execucao, d.estado, d.e_validador()) else {
            continue;
        };
        let ferramenta = d
            .ferramentas
            .as_ref()
            .and_then(|f| f.first())
            .expect("declarativo validado: uma ferramenta");
        let codigos: Vec<String> = e.exit_codes.iter().map(i32::to_string).collect();
        let _ = writeln!(
            s,
            "    crate::conectores::declarativo::Declarativo {{ id: {}, ferramenta: {}, args: {}, \
             codigos: &[{}], arquivos: {} }},",
            lit(&d.id),
            lit(ferramenta),
            lista(&e.args),
            codigos.join(", "),
            lista(&e.files),
        );
    }
    s.push_str("];\n\n");

    s.push_str("pub static ESPERADOS: &[crate::validador::Esperado] = &[\n");
    for d in validadores {
        let stack = match d.stack() {
            None => "None".to_string(),
            Some(v) => format!("Some(crate::stack::Stack::{v})"),
        };
        let estado = match d.estado {
            Some(Estado::Ativo) => "crate::validador::Estado::Ativo",
            _ => "crate::validador::Estado::Planejado",
        };
        let ferramentas = d.ferramentas.clone().unwrap_or_default();
        let _ = writeln!(
            s,
            "    crate::validador::Esperado {{ id: {}, stack: {stack}, so_publico: {}, categoria: {}, \
             estado: {estado}, ferramentas: {} }},",
            lit(&d.id),
            d.so_publico.unwrap_or(false),
            categoria(d.categoria),
            lista(&ferramentas),
        );
    }
    s.push_str("];\n");
    s
}

/// Catálogos de mensagens lidos e validados, um por idioma, na ordem de `esquema_i18n::IDIOMAS`
/// (vazio quando o idioma não tem arquivo). O primeiro é o inglês. Núcleo e conectores juntos.
struct Mensagens {
    catalogos: Vec<esquema_i18n::Catalogo>,
    /// Nome da função gerada → chave.
    funcoes: BTreeMap<String, String>,
}

/// Lê um arquivo de texto ou registra o erro.
fn ler_arquivo(caminho: &Path, arquivo: &str, erros: &mut Vec<String>) -> Option<String> {
    match std::fs::read_to_string(caminho) {
        Ok(t) => Some(t),
        Err(e) => {
            erros.push(format!("{arquivo}: could not read ({e})"));
            None
        }
    }
}

/// Lê `src/i18n/*.yml` (núcleo) e, em cada pasta de conector, `messages:` e `texts.*.yml`. Recusa
/// arquivo de idioma desconhecido, lê o inglês como referência, valida as traduções contra ele e
/// confere as chaves (prefixo de conector, colisão de nome de função). Devolve também as traduções dos
/// textos das regras, um mapa por idioma.
#[allow(clippy::type_complexity)]
fn ler_mensagens(
    dir_pacote: &Path,
    decls: &[(String, Declaracao)],
) -> Result<(Mensagens, Vec<BTreeMap<String, esquema_i18n::TextoDeRegra>>), Vec<String>> {
    let pasta = dir_pacote.join("src/i18n");
    let n = esquema_i18n::IDIOMAS.len();
    let mut erros = Vec::new();
    let mut arquivos: Vec<(String, PathBuf)> = Vec::new();
    for entrada in std::fs::read_dir(&pasta).unwrap_or_else(|e| panic!("src/i18n: {e}")) {
        let caminho = entrada.expect("src/i18n: unreadable entry").path();
        if caminho.extension().and_then(|e| e.to_str()) != Some("yml") {
            continue;
        }
        let nome = caminho
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string);
        match nome {
            Some(n) => arquivos.push((n, caminho)),
            None => erros.push(format!("src/i18n/{:?}: file name is not UTF-8", caminho)),
        }
    }
    arquivos.sort();

    let mut textos: Vec<Option<(String, String)>> = vec![None; n];
    for (nome, caminho) in arquivos {
        let arquivo = format!("src/i18n/{nome}");
        println!("cargo:rerun-if-changed={arquivo}");
        let codigo = nome.strip_suffix(".yml").unwrap_or(&nome);
        let Some(i) = esquema_i18n::IDIOMAS.iter().position(|(c, _)| *c == codigo) else {
            let aceitos: Vec<&str> = esquema_i18n::IDIOMAS.iter().map(|(c, _)| *c).collect();
            erros.push(format!(
                "{arquivo}: unknown language `{codigo}`; accepted: {}",
                aceitos.join(", ")
            ));
            continue;
        };
        if let Some(t) = ler_arquivo(&caminho, &arquivo, &mut erros) {
            textos[i] = Some((arquivo, t));
        }
    }

    let Some((arquivo_en, texto_en)) = textos[0].take() else {
        erros.push("src/i18n/en.yml: missing (English is the reference catalog)".to_string());
        return Err(erros);
    };
    let ingles_nucleo = match esquema_i18n::ler_catalogo(&arquivo_en, &texto_en) {
        Ok(c) => c,
        Err(e) => {
            erros.push(e);
            return Err(erros);
        }
    };

    // Catálogos por idioma só do núcleo; o inglês fica no índice 0.
    let mut catalogos = vec![ingles_nucleo.clone()];
    for ((codigo, _), texto) in esquema_i18n::IDIOMAS.iter().zip(textos).skip(1) {
        let Some((arquivo, texto)) = texto else {
            catalogos.push(esquema_i18n::Catalogo::default());
            continue;
        };
        match esquema_i18n::ler_traducao(&arquivo, &texto) {
            Ok(c) => {
                erros.extend(esquema_i18n::validar_traducao(
                    &arquivo,
                    &ingles_nucleo,
                    &c,
                    codigo,
                ));
                catalogos.push(c);
            }
            Err(e) => {
                erros.push(e);
                catalogos.push(esquema_i18n::Catalogo::default());
            }
        }
    }

    // Conectores: `messages:` em inglês e os `texts.<idioma>.yml` de cada pasta.
    let vazio = serde_yaml_ng::Value::Null;
    let mut ingles_dos_conectores: Vec<(&str, &str, esquema_i18n::Catalogo)> = Vec::new();
    let mut textos_de_regra: Vec<BTreeMap<String, esquema_i18n::TextoDeRegra>> =
        vec![BTreeMap::new(); n];
    for (arquivo, d) in decls {
        let ingles = match esquema_i18n::ler_catalogo_de_valor(
            &format!("{arquivo}: `messages`"),
            d.mensagens.as_ref().unwrap_or(&vazio),
        ) {
            Ok(c) => c,
            Err(e) => {
                erros.push(e);
                esquema_i18n::Catalogo::default()
            }
        };
        let pasta_conector = dir_pacote.join("src/conectores").join(&d.id);
        println!("cargo:rerun-if-changed=src/conectores/{}", d.id);
        let mut nomes: Vec<String> = std::fs::read_dir(&pasta_conector)
            .unwrap_or_else(|e| panic!("src/conectores/{}: {e}", d.id))
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|nome| nome.starts_with("texts.") && nome.ends_with(".yml"))
            .collect();
        nomes.sort();
        let regras: Vec<&str> = d.regras.iter().map(|r| r.id.as_str()).collect();
        for nome in nomes {
            let arquivo_t = format!("src/conectores/{}/{nome}", d.id);
            println!("cargo:rerun-if-changed={arquivo_t}");
            let Some(codigo) = esquema_i18n::codigo_do_arquivo_de_textos(&nome) else {
                erros.push(format!(
                    "{arquivo_t}: translation files are named `texts.<language>.yml`"
                ));
                continue;
            };
            let Some(texto) = ler_arquivo(&pasta_conector.join(&nome), &arquivo_t, &mut erros)
            else {
                continue;
            };
            match esquema_i18n::ler_textos_do_conector(&arquivo_t, codigo, &texto, &regras, &ingles)
            {
                Ok(t) => {
                    // Idioma já conferido (conhecido e diferente do inglês).
                    let i = esquema_i18n::IDIOMAS
                        .iter()
                        .position(|(c, _)| *c == codigo)
                        .expect("language checked");
                    textos_de_regra[i].extend(t.regras);
                    catalogos[i].mensagens.extend(t.mensagens.mensagens);
                }
                Err(e) => erros.extend(e),
            }
        }
        ingles_dos_conectores.push((arquivo.as_str(), d.id.as_str(), ingles));
    }

    let conectores: Vec<esquema_i18n::MensagensDoConector> = ingles_dos_conectores
        .iter()
        .map(
            |(arquivo, id, catalogo)| esquema_i18n::MensagensDoConector {
                id,
                arquivo,
                catalogo,
            },
        )
        .collect();
    erros.extend(esquema_i18n::conferir_chaves(
        &arquivo_en,
        &ingles_nucleo,
        &conectores,
    ));
    for (_, _, c) in &ingles_dos_conectores {
        catalogos[0].mensagens.extend(c.mensagens.clone());
    }
    let funcoes: BTreeMap<String, String> = catalogos[0]
        .mensagens
        .keys()
        .map(|k| (esquema_i18n::nome_de_funcao(k), k.clone()))
        .collect();

    if erros.is_empty() {
        Ok((Mensagens { catalogos, funcoes }, textos_de_regra))
    } else {
        Err(erros)
    }
}

fn modelo_gerado(t: &esquema_i18n::Texto) -> String {
    match t {
        esquema_i18n::Texto::Simples(s) => format!("Modelo::Simples({})", lit(s)),
        esquema_i18n::Texto::Plural { one, other } => format!(
            "Modelo::Plural {{ one: {}, other: {} }}",
            match one {
                Some(o) => format!("Some({})", lit(o)),
                None => "None".to_string(),
            },
            lit(other)
        ),
    }
}

/// O texto inglês como documentação da função gerada (num bloco `text`, para o rustdoc não
/// interpretar marcadores nem crases).
fn doc_gerada(t: &esquema_i18n::Texto) -> String {
    let corpo = match t {
        esquema_i18n::Texto::Simples(s) => s.clone(),
        esquema_i18n::Texto::Plural { one, other } => format!(
            "one: {}\nother: {other}",
            one.as_deref().unwrap_or_default()
        ),
    };
    let mut s = String::new();
    for linha in format!("```text\n{corpo}\n```").lines() {
        let _ = writeln!(s, "    #[doc = {}]", lit(&format!(" {linha}")));
    }
    s
}

fn gerar_mensagens(m: &Mensagens) -> String {
    let ingles = &m.catalogos[0];
    let mut s = String::new();
    s.push_str("// Gerado pelo build.rs a partir de src/i18n/*.yml. Não edite.\n\n");
    s.push_str(
        "/// Uma função por mensagem do catálogo inglês: chave inexistente ou argumento faltando é erro\n\
         /// de compilação. Parâmetros em ordem alfabética do marcador; `count` é o número do plural.\n\
         #[allow(clippy::too_many_arguments)]\n\
         pub mod msg {\n    use super::Msg;\n\n",
    );
    for (nome, chave) in &m.funcoes {
        let texto = &ingles.mensagens[chave];
        let params = texto.parametros();
        let assinatura: Vec<String> = params
            .iter()
            .map(|p| {
                if p == "count" {
                    "count: u64".to_string()
                } else {
                    format!("{p}: impl ::std::fmt::Display")
                }
            })
            .collect();
        let args: Vec<String> = params
            .iter()
            .map(|p| format!("({}, {p}.to_string())", lit(p)))
            .collect();
        let contagem = match texto {
            esquema_i18n::Texto::Plural { .. } => "Some(count)",
            esquema_i18n::Texto::Simples(_) => "None",
        };
        s.push_str(&doc_gerada(texto));
        let _ = writeln!(
            s,
            "    pub fn {nome}({}) -> Msg {{\n        Msg {{ chave: {}, args: vec![{}], contagem: {contagem} }}\n    }}\n",
            assinatura.join(", "),
            lit(chave),
            args.join(", "),
        );
    }
    s.push_str("}\n\n");

    let _ = writeln!(
        s,
        "/// Modelos por idioma, na ordem de `Idioma::TODOS`, cada tabela ordenada por chave.\n\
         static TABELAS: [&[(&str, Modelo)]; {}] = [",
        m.catalogos.len()
    );
    for c in &m.catalogos {
        s.push_str("    &[\n");
        for (chave, texto) in &c.mensagens {
            let _ = writeln!(s, "        ({}, {}),", lit(chave), modelo_gerado(texto));
        }
        s.push_str("    ],\n");
    }
    s.push_str("];\n");
    s
}
