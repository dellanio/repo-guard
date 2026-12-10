//! Lê `src/conectores/*/conector.yml` (pula pastas que começam com `_`), valida com o mesmo esquema da
//! biblioteca e gera `$OUT_DIR/catalogo_gerado.rs` com o catálogo de regras e os validadores esperados.
//! Lê também `src/ferramentas/manifesto.yml` e gera `$OUT_DIR/ferramentas_gerado.rs` (`FERRAMENTAS`).
//! Uma declaração inválida, ou um conector que cita ferramenta fora do manifesto, quebra o build, nunca
//! o scan.

#[allow(dead_code)]
#[path = "src/conectores/esquema.rs"]
mod esquema;

#[allow(dead_code)]
#[path = "src/ferramentas/manifesto.rs"]
mod manifesto;

use esquema::{Categoria, Declaracao, Estado, Nivel};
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

    let arquivo_manifesto = "src/ferramentas/manifesto.yml";
    let texto_manifesto = std::fs::read_to_string(dir_pacote.join(arquivo_manifesto))
        .unwrap_or_else(|e| panic!("{arquivo_manifesto}: não foi possível ler ({e})"));
    let ferramentas = match manifesto::ler(arquivo_manifesto, &texto_manifesto) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("\nmanifesto de ferramentas inválido:\n{e}\n");
            std::process::exit(1);
        }
    };

    let (decls, mut erros) = ler_todas(&raiz);
    if let Err(e) = esquema::validar_conjunto(&decls) {
        erros.push(e);
    }
    erros.extend(ferramentas_fora_do_manifesto(&decls, &ferramentas));
    if !erros.is_empty() {
        eprintln!("\nconector.yml inválido:\n{}\n", erros.join("\n"));
        std::process::exit(1);
    }

    let saida = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(saida.join("catalogo_gerado.rs"), gerar(&decls))
        .expect("falha ao gravar catalogo_gerado.rs");
    std::fs::write(
        saida.join("ferramentas_gerado.rs"),
        gerar_ferramentas(&ferramentas),
    )
    .expect("falha ao gravar ferramentas_gerado.rs");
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
                    "{arquivo}: campo `ferramentas[{i}]`: `{f}` não está em src/ferramentas/manifesto.yml"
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
                 formato: FormatoPacote::{formato}, membro: {} }},",
                lit(&p.url),
                lit(&p.sha256),
                lit(&p.membro),
            );
        }
        s.push_str("    ] },\n");
    }
    s.push_str("];\n");
    s
}

/// Lê e valida cada declaração; devolve as válidas e as mensagens de erro (arquivo e campo).
fn ler_todas(raiz: &Path) -> (Vec<(String, Declaracao)>, Vec<String>) {
    let mut pastas: Vec<(String, PathBuf)> = Vec::new();
    let mut erros = Vec::new();
    let entradas = std::fs::read_dir(raiz).unwrap_or_else(|e| panic!("src/conectores: {e}"));
    for entrada in entradas {
        let entrada = entrada.expect("src/conectores: entrada ilegível");
        let caminho = entrada.path();
        if !caminho.is_dir() {
            continue;
        }
        let Some(pasta) = entrada.file_name().to_str().map(str::to_string) else {
            erros.push(format!(
                "src/conectores/{:?}: nome de pasta não é UTF-8",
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
                erros.push(format!("{arquivo}: não foi possível ler ({e})"));
                continue;
            }
        };
        match esquema::ler(&arquivo, &pasta, &texto) {
            Ok(d) => {
                if d.rust_ativo() && !caminho.join("mod.rs").is_file() {
                    erros.push(format!(
                        "{arquivo}: campo `estado`: conector `rust` ativo sem `src/conectores/{pasta}/mod.rs`"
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

/// Literal de string Rust: `{:?}` de `str` escapa aspas, barras e controles em sintaxe válida.
fn lit(s: &str) -> String {
    format!("{s:?}")
}

fn lista(itens: &[String]) -> String {
    let partes: Vec<String> = itens.iter().map(|s| lit(s)).collect();
    format!("&[{}]", partes.join(", "))
}

fn gerar(decls: &[(String, Declaracao)]) -> String {
    let mut s = String::new();
    s.push_str("// Gerado pelo build.rs a partir de src/conectores/*/conector.yml. Não edite.\n\n");

    s.push_str("pub static REGRAS: &[crate::catalogo::RegraInfo] = &[\n");
    for (_, d) in decls {
        for r in &d.regras {
            let _ = writeln!(
                s,
                "    crate::catalogo::RegraInfo {{ id: {}, dono: {}, categoria: {}, nivel: {}, \
                 so_publico: {}, titulo: {}, por_que: {}, como_corrigir: {}, como_verificar: {}, \
                 fontes: {} }},",
                lit(&r.id),
                lit(&d.id),
                categoria(r.categoria_em(d)),
                nivel(r.nivel),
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

    let mut validadores: Vec<&Declaracao> = decls
        .iter()
        .map(|(_, d)| d)
        .filter(|d| d.e_validador())
        .collect();
    validadores.sort_by(|a, b| {
        (a.ordem.unwrap_or(u32::MAX), &a.id).cmp(&(b.ordem.unwrap_or(u32::MAX), &b.id))
    });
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
