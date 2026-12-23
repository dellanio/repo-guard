//! O que o Gitleaks **8.30.1** pula calado, mesmo sendo texto: arquivos pelo nome e pelos primeiros
//! bytes. O repo-guard entrega o texto com um nome neutro ou depois de uma primeira linha neutra.
//!
//! Ao subir a versão do Gitleaks no manifesto, refazer as três listas:
//! - `CAMINHOS_IGNORADOS`: `[allowlist] paths` de `config/gitleaks.toml`, copiado inteiro;
//! - `compactado_pelo_nome`: o `Match` de cada formato da `github.com/mholt/archives` do `go.mod`
//!   (`archives.Identify` pelo nome-base, em `sources/file.go`);
//! - `parece_aplicacao`: os `matchers/*.go` de tipo `application/*` da `github.com/h2non/filetype` do
//!   `go.mod`, os que um texto sem NUL pode casar.
//!
//! E a lista de nomes do teste `texto_com_nome_que_o_gitleaks_ignora_e_varrido`.

use regex::RegexSet;
use std::sync::LazyLock;

const CAMINHOS_IGNORADOS: &[&str] = &[
    r"gitleaks\.toml",
    r"(?i)\.(?:bmp|gif|jpe?g|png|svg|tiff?)$",
    r"(?i)\.(?:eot|[ot]tf|woff2?)$",
    r"(?i)\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$",
    r"go\.(?:mod|sum|work(?:\.sum)?)$",
    r"(?:^|/)vendor/modules\.txt$",
    r"(?:^|/)vendor/(?:github\.com|golang\.org/x|google\.golang\.org|gopkg\.in|istio\.io|k8s\.io|sigs\.k8s\.io)(?:/.*)?$",
    r"(?:^|/)gradlew(?:\.bat)?$",
    r"(?:^|/)gradle\.lockfile$",
    r"(?:^|/)mvnw(?:\.cmd)?$",
    r"(?:^|/)\.mvn/wrapper/MavenWrapperDownloader\.java$",
    r"(?:^|/)node_modules(?:/.*)?$",
    r"(?:^|/)(?:deno\.lock|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$",
    r"(?:^|/)bower_components(?:/.*)?$",
    r"(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\.min)?\.js(?:\.map)?$",
    r"(?:^|/)javascript\.json$",
    r"(?:^|/)(?:Pipfile|poetry)\.lock$",
    r"(?i)(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$",
    r"(?i)(?:^|/)(?:lib(?:64)?/python[23](?:\.\d{1,2})+|python/[23](?:\.\d{1,2})+/lib(?:64)?)(?:/.*)?$",
    r"(?i)(?:^|/)[a-z0-9_.]+-[0-9.]+\.dist-info(?:/.+)?$",
    r"(?:^|/)vendor/(?:bundle|ruby)(?:/.*?)?$",
    r"\.gem$",
    r"verification-metadata\.xml",
    r"Database.refactorlog",
    r"(?:^|/)\.git$",
];

/// Extensões que as regras que olham o caminho (ou só o caminho) pedem: o nome neutro as mantém.
const EXTENSOES_DE_REGRA: &[&str] = &[".php", ".tf", ".hcl", ".yml", ".yaml", ".p12", ".pfx"];

fn caminho_ignorado(nome: &str) -> bool {
    static CAMINHOS: LazyLock<RegexSet> = LazyLock::new(|| {
        RegexSet::new(CAMINHOS_IGNORADOS).expect("os padrões do Gitleaks compilam")
    });
    CAMINHOS.is_match(nome)
}

/// O Gitleaks toma o arquivo por compactado só pelo nome, e sem `--max-archive-depth` o pula.
fn compactado_pelo_nome(nome: &str) -> bool {
    // O `strings.ToLower` do Go leva `İ` a `i`; o do Rust, a `i` mais um ponto combinante. É a única
    // diferença que toca nas letras destas extensões (o sinal Kelvin vira `k` nos dois).
    let n = nome.replace('\u{130}', "i").to_lowercase();
    [
        ".br", ".bz2", ".gz", ".lz4", ".sz", ".s2", ".xz", ".zz", ".zst", ".rar", ".7z", ".tar",
        ".zip",
    ]
    .iter()
    .any(|e| n.contains(e))
        || n.ends_with(".lz")
        || n.ends_with(".mz")
}

/// O nome com que o texto de um arquivo chamado `nome` (nome-base) deve ser gravado para o Gitleaks o
/// ler: `None` se o próprio nome serve.
pub fn nome_neutro(nome: &str) -> Option<String> {
    if !caminho_ignorado(nome) && !compactado_pelo_nome(nome) {
        return None;
    }
    let n = nome.to_lowercase();
    if n.ends_with("nuget.config") {
        return Some("nuget.config".to_string());
    }
    let extensao = EXTENSOES_DE_REGRA
        .iter()
        .find(|e| n.ends_with(*e))
        .unwrap_or(&".txt");
    Some(format!("arquivo{extensao}"))
}

/// Tipos cujos achados são falsos (medido em arquivos públicos): somas em base64 ou em hexadecimal
/// junto de nomes de pacote com `key`, `auth` ou `token`. Continuam sem ser varridos, e a cobertura
/// diz.
pub fn so_da_achado_falso(nome: &str) -> bool {
    matches!(nome, "go.sum" | "go.work.sum" | "verification-metadata.xml")
}

/// `true` se o Gitleaks tomaria o conteúdo por `application/*` pelos primeiros bytes e o pularia.
pub fn parece_aplicacao(c: &[u8]) -> bool {
    const INICIOS: &[&[u8]] = &[
        b"%PDF",
        b"%!",
        b"MZ",
        b"{\\rtf",
        b"BZh",
        b"SQLi",
        b"NES\x1a",
        b"Cr24",
        b"CWS",
        b"FWS",
        b"MSCF",
        b"ISc(",
        b"!<arch>",
        b"LZIP",
        b"Rar!\x1a\x07",
        b"\x1f\x8b\x08",
        b"\x1f\xa0",
        b"\x1f\x9d",
        b"\x37\x7a\xbc\xaf\x27\x1c",
        b"\x28\xb5\x2f\xfd",
        b"\xd0\xcf\x11\xe0",
        b"\xed\xab\xee\xdb",
        b"\x7fELF",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xbe\xba\xfe\xca",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ];
    let em = |posicao: usize, marca: &[u8]| {
        c.get(posicao..)
            .is_some_and(|resto| resto.starts_with(marca))
    };
    INICIOS.iter().any(|i| c.starts_with(i))
        // ZIP e os formatos sobre ele (docx, xlsx, epub...).
        || matches!(c, [b'P', b'K', 3 | 5 | 7, 4 | 6 | 8, ..])
        || (em(0, b"dex\n") && em(36, b"p"))
        || (em(0, b"dey\n") && em(40, b"dex\n") && em(76, b"p"))
        || em(128, b"DICM")
        || em(257, b"ustar")
        || em(32_769, b"CD001")
}
