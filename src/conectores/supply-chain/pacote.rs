//! O que os leitores de lockfile devolvem, e o que todos usam: o host de uma URL, os hosts oficiais, a
//! decodificação do arquivo e o nome do pacote que pode ir ao relatório.
//!
//! Nada daqui devolve a URL: só o host, que nunca traz usuário, senha, porta nem caminho.

use crate::i18n::{Msg, msg};
use crate::texto_utf16::para_utf8;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ecossistema {
    Npm,
    Cargo,
    Composer,
    PyPi,
    Maven,
}

/// De onde o pacote vem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Registro,
    /// `fixo`: aponta para um commit, não para um ramo ou uma tag.
    Git {
        fixo: bool,
    },
    /// URL solta (e toda origem que não deu para ler, com `host` vazio).
    Url,
    Local,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pacote {
    pub nome: String,
    pub via: Via,
    pub host: Option<String>,
    pub inseguro: bool,
    pub hash: bool,
    /// Roda script na instalação; `None`: o lockfile não informa.
    pub script: Option<bool>,
    /// O endereço é o de outro pacote.
    pub alheio: bool,
}

/// O que um leitor tirou do arquivo. `duvidas`: o que ele não entendeu; o arquivo sai como não
/// verificado por isso, e o que foi lido continua valendo.
#[derive(Default)]
pub struct Lido {
    pub pacotes: Vec<Pacote>,
    pub duvidas: Vec<Msg>,
    /// `dependência -> pacote`: apelidos que só o próprio lockfile declara.
    pub apelidos: std::collections::BTreeSet<String>,
    /// Pacotes cujo `dist` e `source` estão em casas de Git diferentes.
    pub mudou_de_casa: Vec<String>,
    /// Entradas que desligam a verificação da conexão.
    pub sem_verificacao: u64,
}

impl Lido {
    /// Um apelido para conferir à mão.
    pub(super) fn apelido(&mut self, dependencia: &str, pacote: &str) {
        // Os três do `@isaacs/cliui`, que aparecem em quase toda árvore do npm.
        const DE_LARGURA: [(&str, &str); 3] = [
            ("string-width-cjs", "string-width"),
            ("strip-ansi-cjs", "strip-ansi"),
            ("wrap-ansi-cjs", "wrap-ansi"),
        ];
        if DE_LARGURA.contains(&(dependencia, pacote)) {
            return;
        }
        let (d, p) = (nome_seguro(dependencia), nome_seguro(pacote));
        self.apelidos.insert(format!("{d} -> {p}"));
    }

    /// Guarda o motivo uma vez.
    pub(super) fn duvida(&mut self, motivo: Msg) {
        if !self.duvidas.iter().any(|d| d.chave() == motivo.chave()) {
            self.duvidas.push(motivo);
        }
    }

    /// `true`, com o motivo guardado, se o prazo acabou antes da entrada `i`.
    pub(super) fn vencido(&mut self, i: usize, prazo: Prazo) -> bool {
        let acabou = i % PASSO_DO_PRAZO == PASSO_DO_PRAZO - 1 && prazo();
        if acabou {
            self.duvida(msg::supply_chain_stopped_in_file());
        }
        acabou
    }

    /// Os pacotes, só se o arquivo foi entendido inteiro.
    pub fn inteiro(mut self) -> Result<Vec<Pacote>, Msg> {
        match self.duvidas.pop() {
            Some(motivo) => Err(motivo),
            None => Ok(self.pacotes),
        }
    }
}

/// Valores e coleções num lockfile JSON, no máximo (um real grande tem centenas de milhares).
const MAX_VALORES_JSON: usize = 1_500_000;

/// Tamanho máximo do nome de um pacote no npm; os outros ecossistemas ficam bem abaixo.
const MAX_NOME: usize = 214;

/// O nome como vai ao relatório: o que não tem cara de nome de pacote vira `?`, para que o lockfile não
/// escreva o que quiser na evidência.
pub fn nome_seguro(nome: &str) -> String {
    let ok = !nome.is_empty()
        && nome.len() <= MAX_NOME
        && nome
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-@/".contains(&c));
    if ok {
        nome.to_string()
    } else {
        "?".to_string()
    }
}

/// O esquema da URL, em minúsculas.
pub fn esquema(url: &str) -> Option<String> {
    let (e, _) = url.split_once("://")?;
    let ok = !e.is_empty()
        && e.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+.-".contains(&c));
    ok.then(|| e.to_ascii_lowercase())
}

/// `true` se a URL baixa sem criptografia: `http`, `ftp`, `git` ou `svn`, sozinhos ou como transporte
/// (`git+http`, `registry+http`).
pub fn inseguro(url: &str) -> bool {
    esquema(url).is_some_and(|e| {
        matches!(e.as_str(), "git" | "git+git" | "svn" | "svn+svn")
            || e.ends_with("http")
            || e.ends_with("ftp")
    })
}

/// Só ASCII visível e sem `\`: o resto cada leitor de URL divide de um jeito.
fn sem_ambiguidade(url: &str) -> bool {
    url.bytes().all(|c| c.is_ascii_graphic() && c != b'\\')
}

/// A autoridade tem no máximo um `@` e nenhum `%`; devolve o que vem depois do `@`.
fn sem_usuario(autoridade: &str) -> Option<&str> {
    if autoridade.contains('%') || autoridade.matches('@').count() > 1 {
        return None;
    }
    Some(autoridade.rsplit('@').next().unwrap_or(autoridade))
}

/// O host da URL, em minúsculas, sem usuário, senha, porta, ponto final nem caminho. A forma aceita é
/// `esquema://[usuario@]host[:porta]caminho`, além da `usuario@host:caminho` do Git. `None` para tudo o que
/// outro leitor poderia dividir de outro jeito.
pub fn host_de(url: &str) -> Option<String> {
    if !sem_ambiguidade(url) {
        return None;
    }
    let (h, com_porta) = match url.split_once("://") {
        Some((_, resto)) => {
            esquema(url)?;
            let fim = resto.find(['/', '?', '#']).unwrap_or(resto.len());
            (sem_usuario(&resto[..fim])?, true)
        }
        None => {
            let (antes, _) = url.split_once(':')?;
            if !antes.contains('@') || antes.contains('/') {
                return None;
            }
            (sem_usuario(antes)?, false)
        }
    };
    let h = if h.starts_with('[') {
        let fim = h.find(']')?;
        let porta = &h[fim + 1..];
        let ipv6 = &h[1..fim];
        if !porta_valida(porta)
            || ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
        {
            return None;
        }
        return Some(h[..=fim].to_ascii_lowercase());
    } else if com_porta {
        let i = h.find(':').unwrap_or(h.len());
        if !porta_valida(&h[i..]) {
            return None;
        }
        &h[..i]
    } else {
        h
    };
    let h = h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-');
    ok.then_some(h)
}

/// `true` se o caminho quer dizer uma coisa só: sem segmento vazio, `.` ou `..`, nem ponto, barra ou barra
/// invertida codificados. Uma barra no começo e uma no fim valem.
fn caminho_exato(caminho: &str) -> bool {
    let c = caminho.strip_prefix('/').unwrap_or(caminho);
    let c = c.strip_suffix('/').unwrap_or(c);
    if c.contains('\\') {
        return false;
    }
    if c.contains('%') {
        let m = c.to_ascii_lowercase();
        if ["%2e", "%2f", "%5c"].iter().any(|x| m.contains(x)) {
            return false;
        }
    }
    c.split('/').all(|s| !matches!(s, "" | "." | ".."))
}

/// `true` para um caminho que sai da máquina: `//host/…`, `\\host\…` e `file://host/…`.
pub(super) fn arquivo_de_rede(u: &str) -> bool {
    let u = u.strip_prefix("git+").unwrap_or(u);
    let r = match u.get(..5) {
        Some(p) if p.eq_ignore_ascii_case("file:") => &u[5..],
        _ => u,
    };
    let duas = |s: &str| {
        let b = s.as_bytes();
        b.len() >= 2 && matches!(b[0], b'/' | b'\\') && matches!(b[1], b'/' | b'\\')
    };
    if !duas(r) {
        return false;
    }
    if r.len() == u.len() {
        return true;
    }
    let depois = &r[2..];
    let fim = depois.find(['/', '\\']).unwrap_or(depois.len());
    let host = &depois[..fim];
    !(host.is_empty() || host.eq_ignore_ascii_case("localhost")) || duas(&depois[fim..])
}

/// `1.2.3`, com ou sem pré-lançamento e metadados.
pub(super) fn versao_simples(v: &str) -> bool {
    let fim = v.find(['-', '+']).unwrap_or(v.len());
    let (nucleo, resto) = v.split_at(fim);
    let numero = |n: &str| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit());
    nucleo.split('.').count() == 3
        && nucleo.split('.').all(numero)
        && resto
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".+-".contains(&c))
}

/// `nome` ou `@escopo/nome`, sem nada que mude o caminho de um endereço.
pub(super) fn nome_de_pacote(n: &str) -> bool {
    let parte = |p: &str| {
        !p.is_empty()
            && !p.starts_with('.')
            && p.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-~!*'()".contains(&c))
    };
    n.len() <= MAX_NOME
        && match n.strip_prefix('@') {
            Some(r) => r.split_once('/').is_some_and(|(e, p)| parte(e) && parte(p)),
            None => parte(n),
        }
}

/// `true` se a pasta, relativa à do lockfile, tem um `package.json`.
pub type Pastas<'a> = &'a dyn Fn(&str) -> bool;

/// O prazo do conector, perguntado dentro dos leitores.
pub type Prazo<'a> = &'a dyn Fn() -> bool;

/// Entradas lidas entre uma pergunta e outra pelo prazo.
pub(super) const PASSO_DO_PRAZO: usize = 1024;

/// Vazio ou `:` seguido só de dígitos.
fn porta_valida(p: &str) -> bool {
    p.is_empty()
        || p.strip_prefix(':')
            .is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))
}

/// `true` se o host é um dos oficiais do ecossistema. Comparação por igualdade, nunca por sufixo.
pub fn oficial(e: Ecossistema, host: &str) -> bool {
    let oficiais: &[&str] = match e {
        Ecossistema::Npm => &["registry.npmjs.org", "registry.yarnpkg.com"],
        // O índice no GitHub depende do caminho: o `ler_cargo` o troca por este host.
        Ecossistema::Cargo => &["index.crates.io"],
        Ecossistema::Composer => &["packagist.org"],
        Ecossistema::PyPi => &["pypi.org", "files.pythonhosted.org"],
        Ecossistema::Maven => &[
            "repo.maven.apache.org",
            "repo1.maven.org",
            "maven.google.com",
            "dl.google.com",
            "plugins.gradle.org",
        ],
    };
    oficiais.contains(&host)
}

/// As casas de Git em que um commit identifica o código de um repositório.
const CASAS_GIT: &[&str] = &[
    "github.com",
    "www.github.com",
    "codeload.github.com",
    "api.github.com",
    "ssh.github.com",
    "gitlab.com",
    "altssh.gitlab.com",
    "bitbucket.org",
    "codeberg.org",
];

pub fn casa_de_git(host: &str) -> bool {
    CASAS_GIT.contains(&host)
}

/// `true` para `n` dígitos hexadecimais.
pub fn hexadecimal(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Tamanho do digesto em hexadecimal, pelo nome do algoritmo.
pub(super) fn digesto_hex(algoritmo: &str, valor: &str) -> bool {
    match algoritmo {
        "sha256" => hexadecimal(valor, 64),
        "sha384" => hexadecimal(valor, 96),
        "sha512" => hexadecimal(valor, 128),
        _ => false,
    }
}

/// `true` para um `integrity` do npm e do pnpm: itens `algoritmo-base64` separados por espaço, cada um
/// com o tamanho exato do digesto.
pub fn integridade_sri(s: &str) -> bool {
    let item = |i: &str| {
        let Some((algoritmo, valor)) = i.split_once('-') else {
            return false;
        };
        let (tamanho, enchimento) = match algoritmo {
            "sha1" => (28, 1),
            "sha256" => (44, 1),
            "sha384" => (64, 0),
            "sha512" => (88, 2),
            _ => return false,
        };
        let digitos = valor.trim_end_matches('=');
        valor.len() == tamanho
            && valor.len() - digitos.len() == enchimento
            && digitos
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    };
    s.split_ascii_whitespace().next().is_some() && s.split_ascii_whitespace().all(item)
}

/// Um repositório Git: host e caminho, comparáveis entre as formas de escrever o mesmo endereço.
pub type Repositorio = (String, String);

fn repositorio_em(host: &str, caminho: &str) -> Option<Repositorio> {
    let caminho = caminho.trim_matches('/');
    let caminho = caminho.strip_suffix(".git").unwrap_or(caminho);
    let host = host.strip_prefix("www.").unwrap_or(host);
    let inteiro = caminho.replace("%2F", "/").replace("%2f", "/");
    (!caminho.is_empty() && caminho_exato(&inteiro))
        .then(|| (host.to_string(), caminho.to_ascii_lowercase()))
}

/// O repositório de um endereço: URL, `usuario@host:caminho` ou o pacote compactado que uma casa de Git
/// gera de um commit.
pub fn repositorio_da_url(url: &str) -> Option<Repositorio> {
    let host = host_de(url)?;
    let resto = match url.split_once("://") {
        Some((_, r)) => {
            let i = r.find(['/', ':']).unwrap_or(r.len());
            let (autoridade, mut caminho) = r.split_at(i);
            // `ssh://git@host:usuario/repo`, como o npm grava, ou uma porta.
            if let Some(depois) = caminho.strip_prefix(':') {
                let fim = depois.find('/').unwrap_or(depois.len());
                if depois[..fim].bytes().all(|c| c.is_ascii_digit()) {
                    caminho = &depois[fim..];
                } else {
                    caminho = depois;
                }
            }
            // O usuário pode trazer `:` antes do `@`.
            match caminho.split_once('@') {
                Some((_, depois)) if !autoridade.contains('@') && !caminho.starts_with('/') => {
                    let j = depois.find(['/', ':']).unwrap_or(depois.len());
                    depois.get(j + 1..).unwrap_or("")
                }
                _ => caminho,
            }
        }
        None => url.split_once(':')?.1,
    };
    let resto = resto.split(['#', '?']).next().unwrap_or(resto);
    // Na API do GitLab o projeto vai como `grupo%2Fprojeto`, e só ali a barra codificada vale.
    let api = resto
        .strip_prefix("/api/v4/projects/")
        .filter(|_| host == "gitlab.com");
    let normal = match api {
        Some(c) => {
            let (projeto, depois) = c.split_at(c.find('/').unwrap_or(c.len()));
            let projeto = projeto.replace("%2F", "/").replace("%2f", "/");
            format!("/api/v4/projects/{projeto}{depois}")
        }
        None => resto.to_string(),
    };
    if !caminho_exato(&normal) {
        return None;
    }
    let caminho = resto.trim_start_matches('/');
    let dois = |c: &str| c.match_indices('/').nth(1).map_or(c.len(), |(i, _)| i);
    match host.as_str() {
        "codeload.github.com" => repositorio_em("github.com", &caminho[..dois(caminho)]),
        "api.github.com" => {
            let c = caminho.strip_prefix("repos/")?;
            repositorio_em("github.com", &c[..dois(c)])
        }
        "gitlab.com" => {
            if let Some(c) = caminho.strip_prefix("api/v4/projects/") {
                let projeto = c.split('/').next().unwrap_or(c);
                return repositorio_em(&host, &projeto.replace("%2F", "/").replace("%2f", "/"));
            }
            let c = ["/-/archive/", "/repository/archive"]
                .iter()
                .find_map(|m| caminho.split_once(m))
                .map_or(caminho, |(p, _)| p);
            repositorio_em(&host, c)
        }
        "bitbucket.org" => {
            let c = caminho.split_once("/get/").map_or(caminho, |(p, _)| p);
            repositorio_em(&host, c)
        }
        _ => repositorio_em(&host, caminho),
    }
}

/// O repositório que uma especificação de dependência, como escrita no manifesto, pede: `git+…`, `git://`,
/// `ssh://`, `git@host:…`, `github:` e afins, a página de um repositório ou o atalho `usuario/repo`.
/// `None` se não é uma dependência Git.
pub fn repositorio_da_spec(spec: &str) -> Option<Repositorio> {
    let sem_ref = spec.split('#').next().unwrap_or(spec);
    for (prefixo, host) in [
        ("github:", "github.com"),
        ("gitlab:", "gitlab.com"),
        ("bitbucket:", "bitbucket.org"),
        ("gist:", "gist.github.com"),
    ] {
        if let Some(c) = sem_ref.strip_prefix(prefixo) {
            return repositorio_em(host, c);
        }
    }
    if ["git+", "git://", "ssh://", "git@"]
        .iter()
        .any(|p| sem_ref.starts_with(p))
    {
        return repositorio_da_url(sem_ref);
    }
    if let Some(c) = sem_ref.strip_prefix("https://") {
        let (host, caminho) = c.split_once('/')?;
        let pagina = matches!(host, "github.com" | "gitlab.com" | "bitbucket.org")
            && caminho.trim_end_matches('/').split('/').count() == 2;
        return pagina.then(|| repositorio_em(host, caminho)).flatten();
    }
    let atalho = !sem_ref.contains([':', ' '])
        && !sem_ref.starts_with(['.', '/', '~', '@'])
        && sem_ref.matches('/').count() == 1;
    atalho
        .then(|| repositorio_em("github.com", sem_ref))
        .flatten()
}

/// `true` se a URL é a do arquivo deste pacote num registro npm: `/<nome>/-/<arquivo>`, ou o escopo na
/// forma `@escopo%2fnome`. Com `oficial`, nada vem antes do nome; num espelho pode vir o caminho dele.
pub(super) fn caminho_do_pacote(url: &str, nome: &str, oficial: bool) -> bool {
    if !sem_ambiguidade(url) {
        return false;
    }
    let url = url.split(['?', '#']).next().unwrap_or(url);
    let Some((_, resto)) = url.split_once("://") else {
        return false;
    };
    let Some((_, caminho)) = resto.split_once('/') else {
        return false;
    };
    let Some((antes, arquivo)) = caminho.rsplit_once("/-/") else {
        return false;
    };
    if arquivo.is_empty() || arquivo.contains(['/', '%']) || arquivo == ".." {
        return false;
    }
    let mut antes = antes.to_string();
    if let Some((escopo, simples)) = nome.split_once('/') {
        for barra in ["%2f", "%2F"] {
            let codificado = format!("{escopo}{barra}{simples}");
            if antes.ends_with(&codificado) {
                antes.truncate(antes.len() - codificado.len());
                antes.push_str(nome);
            }
        }
    }
    let Some(prefixo) = antes.strip_suffix(nome) else {
        return false;
    };
    if prefixo.is_empty() {
        return true;
    }
    // `/@outro/x` não é o `x` sem escopo.
    let ultimo = prefixo.trim_end_matches('/').rsplit('/').next();
    !oficial
        && prefixo.ends_with('/')
        && caminho_exato(prefixo)
        && (nome.starts_with('@') || !ultimo.is_some_and(|s| s.starts_with('@')))
}

/// `true` para um id de commit inteiro (SHA-1 ou SHA-256).
pub fn e_commit(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Os bytes como texto UTF-8: tira o BOM e converte UTF-16 com BOM (o `pip freeze >` do PowerShell).
pub fn decodificar(b: &[u8]) -> Cow<'_, [u8]> {
    match para_utf8(b) {
        Some(t) => Cow::Owned(t),
        None => Cow::Borrowed(b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b)),
    }
}

/// Lê um lockfile JSON decodificado. Um campo conhecido repetido é erro, não é o último que vence.
pub(super) fn json<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, Msg> {
    let b = decodificar(b);
    // Contagem barata antes de montar qualquer coisa: milhões de entradas vazias custariam gigabytes.
    if b.iter().filter(|c| matches!(c, b',' | b'{' | b'[')).count() > MAX_VALORES_JSON {
        return Err(msg::supply_chain_too_complex());
    }
    serde_json::from_slice(&b).map_err(|_| msg::supply_chain_invalid_lockfile())
}

/// Um mapa lido como lista de pares: todas as ocorrências de uma chave repetida são lidas, para que a
/// segunda não esconda a primeira.
pub(super) struct Pares<T>(pub Vec<(String, T)>);

impl<T> Default for Pares<T> {
    fn default() -> Self {
        Pares(Vec::new())
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Pares<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Pares<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
                let mut v = Vec::new();
                while let Some(par) = m.next_entry()? {
                    v.push(par);
                }
                Ok(Pares(v))
            }
        }
        d.deserialize_map(V(PhantomData))
    }
}
