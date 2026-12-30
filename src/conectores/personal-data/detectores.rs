//! Detectores puros de dados pessoais e pegada de infraestrutura sobre uma linha de bytes.
//! Nenhum valor encontrado sai daqui: só intervalos.

use crate::contexto::contexto_do_caminho;
use crate::denylist::DenylistCompilada;
use regex::bytes::Regex;
use std::sync::LazyLock;

/// Um valor encontrado: `regra` é o id completo; `inicio..fim` é o valor dentro da linha (ou do buffer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Achado {
    pub regra: &'static str,
    pub inicio: usize,
    pub fim: usize,
    /// `user-path` de unidade (`D:\...`) sem pasta de usuário no caminho.
    pub sem_usuario: bool,
}

const TAX_ID: &str = "personal-data.tax-id";
const PIX: &str = "personal-data.pix-key";
const EMAIL: &str = "personal-data.email";
const PHONE: &str = "personal-data.phone";
const IP: &str = "personal-data.private-ip";
const USER_PATH: &str = "personal-data.user-path";
const TERMO: &str = "personal-data.private-term";

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("regex fixa dos detectores")
}

static CPF_FMT: LazyLock<Regex> = LazyLock::new(|| rx(r"(?-u)\d{3}\.\d{3}\.\d{3}-\d{2}"));
static CNPJ_FMT: LazyLock<Regex> = LazyLock::new(|| rx(r"(?-u)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}"));
static DIGITOS: LazyLock<Regex> = LazyLock::new(|| rx(r"(?-u)\d+"));
static PALAVRA_DOC: LazyLock<Regex> = LazyLock::new(|| rx(r"(?-u)(?i)cpf|cnpj|documento"));
static PALAVRA_PIX: LazyLock<Regex> = LazyLock::new(|| rx(r"(?-u)(?i:pix)"));
static UUID_V4: LazyLock<Regex> = LazyLock::new(|| {
    rx(r"(?-u)(?i)[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
});
static EMAIL_RX: LazyLock<Regex> =
    LazyLock::new(|| rx(r"(?-u)[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}"));
static PHONE_RX: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"(?-u)\+55[ .\-]?(?:\(\d{2}\)|\d{2})[ .\-]?9?\d{4}[ .\-]?\d{4}|\(\d{2}\)[ ]?9?\d{4}[ .\-]?\d{4}",
    )
});
static IP_RX: LazyLock<Regex> = LazyLock::new(|| rx(r"(?-u)\d{1,3}(?:\.\d{1,3}){3}"));
static WIN_PATH: LazyLock<Regex> = LazyLock::new(|| {
    rx(r#"(?-u)[A-Za-z]:[\\/]+[^\\/\s"'`<>|*?:,;()\[\]]+(?:[\\/]+[^\\/\s"'`<>|*?:,;()\[\]]+)?"#)
});
static UNIX_PATH: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"(?-u)/(?:home|Users)/[^/\\\s"'`:,;()\[\]]+"#));

fn eh_digito(b: u8) -> bool {
    b.is_ascii_digit()
}

fn colado_a_digito(l: &[u8], ini: usize, fim: usize) -> bool {
    (ini > 0 && eh_digito(l[ini - 1])) || (fim < l.len() && eh_digito(l[fim]))
}

fn digitos<const N: usize>(texto: &[u8]) -> Option<[u8; N]> {
    let v: Vec<u8> = texto
        .iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    v.try_into().ok()
}

fn digito_verificador(base: &[u8], pesos: &[u32]) -> u8 {
    let soma: u32 = base.iter().zip(pesos).map(|(d, p)| u32::from(*d) * p).sum();
    let r = soma % 11;
    if r < 2 { 0 } else { (11 - r) as u8 }
}

pub fn cpf_valido(d: &[u8; 11]) -> bool {
    if d.iter().all(|x| *x == d[0]) {
        return false;
    }
    let p1: Vec<u32> = (2..=10).rev().collect();
    let p2: Vec<u32> = (2..=11).rev().collect();
    digito_verificador(&d[..9], &p1) == d[9] && digito_verificador(&d[..10], &p2) == d[10]
}

pub fn cnpj_valido(d: &[u8; 14]) -> bool {
    if d.iter().all(|x| *x == d[0]) {
        return false;
    }
    let p1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    let p2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    digito_verificador(&d[..12], &p1) == d[12] && digito_verificador(&d[..13], &p2) == d[13]
}

fn achado(regra: &'static str, inicio: usize, fim: usize) -> Achado {
    Achado {
        regra,
        inicio,
        fim,
        sem_usuario: false,
    }
}

fn tax_ids(l: &[u8], saida: &mut Vec<Achado>) {
    for m in CPF_FMT.find_iter(l) {
        if !colado_a_digito(l, m.start(), m.end())
            && digitos::<11>(m.as_bytes()).is_some_and(|d| cpf_valido(&d))
        {
            saida.push(achado(TAX_ID, m.start(), m.end()));
        }
    }
    for m in CNPJ_FMT.find_iter(l) {
        if !colado_a_digito(l, m.start(), m.end())
            && digitos::<14>(m.as_bytes()).is_some_and(|d| cnpj_valido(&d))
        {
            saida.push(achado(TAX_ID, m.start(), m.end()));
        }
    }
    if PALAVRA_DOC.is_match(l) {
        for m in DIGITOS.find_iter(l) {
            let ok = match m.len() {
                11 => digitos::<11>(m.as_bytes()).is_some_and(|d| cpf_valido(&d)),
                14 => digitos::<14>(m.as_bytes()).is_some_and(|d| cnpj_valido(&d)),
                _ => false,
            };
            if ok {
                saida.push(achado(TAX_ID, m.start(), m.end()));
            }
        }
    }
}

/// Rótulo que parece versão (`4`, `v1`): `lodash@4.17.21` não é e-mail.
fn token_de_versao(r: &str) -> bool {
    let n = r.strip_prefix('v').unwrap_or(r);
    !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
}

/// Domínios e TLDs de exemplo, teste ou reservados: nunca identificam uma pessoa. Também vale para
/// o validador `authors`. `dominio` já vem em minúsculas.
pub fn dominio_ignorado(dominio: &str) -> bool {
    let tld = dominio.rsplit('.').next().unwrap_or("");
    matches!(
        dominio,
        "example.com"
            | "example.org"
            | "example.net"
            | "exemplo.com"
            | "exemplo.org"
            | "exemplo.net"
            | "ejemplo.com"
            | "test.com"
            | "users.noreply.github.com"
            | "localhost"
    ) || matches!(
        tld,
        "example" | "exemplo" | "test" | "invalid" | "localhost"
    )
}

/// Serviços de e-mail descartável: em teste, um endereço deles é dado de bloqueio, não de uma pessoa.
/// Lista curta, comparada com o domínio inteiro (subdomínio e domínio parecido não entram).
const DOMINIOS_DESCARTAVEIS: &[&str] = &[
    "10minutemail.com",
    "dispostable.com",
    "getnada.com",
    "guerrillamail.com",
    "maildrop.cc",
    "mailinator.com",
    "sharklasers.com",
    "temp-mail.org",
    "trashmail.com",
    "yopmail.com",
];

/// Se o e-mail é de um serviço descartável conhecido.
pub fn email_descartavel(email: &[u8]) -> bool {
    email.rsplit(|b| *b == b'@').next().is_some_and(|dominio| {
        DOMINIOS_DESCARTAVEIS
            .iter()
            .any(|d| dominio.eq_ignore_ascii_case(d.as_bytes()))
    })
}

/// Endereços de serviço de plataformas, nunca de uma pessoa: `support@github.com` assina todo commit
/// do Dependabot (`Signed-off-by: dependabot[bot] <...>`, que chega à main por squash merge) e
/// `action@github.com` é o committer legado do github-actions; `securetoken@system.gserviceaccount.com`
/// é a conta pública que assina os tokens do Firebase. Lista exata, sem liberar o domínio inteiro:
/// outros endereços dos mesmos domínios continuam valendo. Também vale para o validador `authors`.
/// `email_minusculo` já vem em minúsculas.
pub fn email_de_servico(email_minusculo: &str) -> bool {
    matches!(
        email_minusculo,
        "support@github.com" | "action@github.com" | "securetoken@system.gserviceaccount.com"
    )
}

/// "pix" como palavra: não seguida de letra minúscula (`pixKey` vale, `pixels` não) nem de "el" em
/// qualquer caixa (`PIXEL`).
fn tem_palavra_pix(l: &[u8]) -> bool {
    PALAVRA_PIX.find_iter(l).any(|m| {
        let resto = &l[m.end()..];
        let pixel = resto.len() >= 2 && resto[..2].eq_ignore_ascii_case(b"el");
        !pixel && resto.first().is_none_or(|b| !b.is_ascii_lowercase())
    })
}

fn emails(l: &[u8], denylist: Option<&DenylistCompilada>, saida: &mut Vec<Achado>) {
    for m in EMAIL_RX.find_iter(l) {
        // O TLD não pode continuar em letra, dígito ou `_` (`user@host.com1`, `a@b.com_x`).
        if l.get(m.end())
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            continue;
        }
        let v = m.as_bytes();
        let Ok(texto) = std::str::from_utf8(v) else {
            continue;
        };
        let minusculo = texto.to_ascii_lowercase();
        let (local, dominio) = minusculo.split_once('@').unwrap_or(("", ""));
        let tld = dominio.rsplit('.').next().unwrap_or("");
        let so_versao = dominio
            .rsplit_once('.')
            .is_some_and(|(rotulos, _)| rotulos.split('.').all(token_de_versao));
        let antes = &l[m.start().saturating_sub(2)..m.start()];
        let ignorar = so_versao
            || matches!(local, "noreply" | "no-reply" | "donotreply" | "git")
            || dominio_ignorado(dominio)
            || email_de_servico(&minusculo)
            || matches!(tld, "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp")
            || texto.contains("${")
            || texto.contains("{{")
            || antes == b"${"
            || antes == b"{{"
            || denylist.is_some_and(|d| d.email_permitido(texto));
        if !ignorar {
            saida.push(achado(EMAIL, m.start(), m.end()));
        }
    }
}

fn telefones(l: &[u8], saida: &mut Vec<Achado>) {
    for m in PHONE_RX.find_iter(l) {
        if colado_a_digito(l, m.start(), m.end()) {
            continue;
        }
        let mut d: Vec<u8> = m
            .as_bytes()
            .iter()
            .filter(|b| b.is_ascii_digit())
            .copied()
            .collect();
        if m.as_bytes()[0] == b'+' {
            d.drain(..2);
        }
        let local = &d[2..];
        if local.iter().all(|x| *x == local[0]) {
            continue;
        }
        saida.push(achado(PHONE, m.start(), m.end()));
    }
}

fn ip_privado(o: [u32; 4]) -> bool {
    match o {
        [10, ..] | [192, 168, ..] => true,
        [172, b, ..] => (16..=31).contains(&b),
        [100, b, ..] => (64..=127).contains(&b),
        _ => false,
    }
}

fn ips(l: &[u8], saida: &mut Vec<Achado>) {
    for m in IP_RX.find_iter(l) {
        let (i, f) = (m.start(), m.end());
        let antes_num =
            i > 0 && (eh_digito(l[i - 1]) || (l[i - 1] == b'.' && i > 1 && eh_digito(l[i - 2])));
        let depois_num = f < l.len()
            && (eh_digito(l[f]) || (l[f] == b'.' && f + 1 < l.len() && eh_digito(l[f + 1])));
        let cidr = f + 1 < l.len() && l[f] == b'/' && eh_digito(l[f + 1]);
        if antes_num || depois_num || cidr {
            continue;
        }
        let partes: Vec<u32> = m
            .as_bytes()
            .split(|b| *b == b'.')
            .filter_map(|p| std::str::from_utf8(p).ok()?.parse().ok())
            .collect();
        if let Ok(o) = <[u32; 4]>::try_from(partes)
            && o.iter().all(|x| *x <= 255)
            && o[3] != 0
            && ip_privado(o)
            // Atalhos do emulador Android para o computador hospedeiro: iguais em toda máquina.
            && !matches!(o, [10, 0, 2 | 3, 2])
        {
            saida.push(achado(IP, i, f));
        }
    }
}

const NOMES_GENERICOS: &[&[u8]] = &[
    b"runner",
    b"user",
    b"username",
    b"you",
    b"example",
    b"name",
    b"nome",
    b"usuario",
    b"public",
    b"default",
    b"node",
    b"root",
    b"vscode",
    b"linuxbrew",
    b"ubuntu",
    b"codespace",
    b"gitpod",
    b"circleci",
    b"jenkins",
    b"app",
];
const PASTAS_DE_SISTEMA: &[&[u8]] = &[
    b"windows",
    b"program",
    b"programdata",
    b"temp",
    b"tmp",
    b"a",
    b"path",
    b"to",
    b"foo",
    b"bar",
    b"msys64",
    b"dir",
    b"folder",
    b"hostedtoolcache",
    b"vcpkg",
    b"actions-runner",
    b"tools",
];

fn nome_generico(nome: &[u8]) -> bool {
    let n = nome.to_ascii_lowercase();
    nome.is_empty()
        || NOMES_GENERICOS.contains(&n.as_slice())
        || matches!(nome[0], b'<' | b'$' | b'%' | b'{' | b'*')
        || nome.iter().all(|b| *b == b'.')
        || nome == "…".as_bytes()
        || nome == "...".as_bytes()
}

fn separador(b: u8) -> bool {
    b == b'\\' || b == b'/'
}

/// Pastas cujo filho é o nome de um usuário (`docume~1` é o nome curto de `Documents and Settings`).
const PASTAS_DE_USUARIO: &[&str] = &["users", "home", "usuarios", "usuários", "docume~1"];

/// Onde termina, na linha, o nome de usuário do caminho que começa em `inicio` (logo depois de `X:`),
/// se ele passa por uma pasta de usuário em qualquer profundidade. Vai além dos dois segmentos da regex
/// e atravessa espaços, até um caractere que nenhum caminho tem; o `:` do próximo caminho encerra, e
/// por isso a varredura de uma linha continua linear.
fn fim_do_usuario(l: &[u8], inicio: usize) -> Option<usize> {
    let resto = &l[inicio..];
    let fim = resto
        .iter()
        .position(|b| br#""'`<>|*?:"#.contains(b))
        .unwrap_or(resto.len());
    let mut pos = inicio;
    let mut depois_de_usuarios = false;
    for seg in resto[..fim].split(|b| separador(*b)) {
        let comeco = pos;
        pos += seg.len() + 1;
        if seg.is_empty() {
            continue;
        }
        if depois_de_usuarios {
            let nome = seg
                .split(|b| b.is_ascii_whitespace() || b",;()[]".contains(b))
                .next()
                .unwrap_or_default();
            if !nome_generico(nome) {
                return Some(comeco + nome.len());
            }
        }
        depois_de_usuarios = std::str::from_utf8(seg)
            .is_ok_and(|s| PASTAS_DE_USUARIO.contains(&s.to_lowercase().as_str()));
    }
    None
}

fn caminhos_de_usuario(l: &[u8], base: usize, saida: &mut Vec<Achado>) {
    let mut cobertos: Vec<(usize, usize)> = Vec::new();
    for m in WIN_PATH.find_iter(l) {
        let v = m.as_bytes();
        let unidade_ok = m.start() == 0 || {
            let a = l[m.start() - 1];
            !(a.is_ascii_alphanumeric() || matches!(a, b'.' | b'_' | b'-' | b'/' | b'\\' | b'$'))
        };
        if !unidade_ok {
            continue;
        }
        let segs: Vec<&[u8]> = v[2..]
            .split(|b| separador(*b))
            .filter(|x| !x.is_empty())
            .collect();
        let usuarios = segs[0].eq_ignore_ascii_case(b"users");
        let acusa = if usuarios {
            segs.get(1).is_some_and(|n| !nome_generico(n))
        } else {
            let primeiro = segs[0].to_ascii_lowercase();
            segs.len() >= 2
                && !nome_generico(segs[0])
                && !nome_generico(segs[1])
                && !PASTAS_DE_SISTEMA.contains(&primeiro.as_slice())
        };
        if acusa {
            cobertos.push((m.start(), m.end()));
            let usuario = fim_do_usuario(l, m.start() + 2);
            // O valor vai até o nome: dois usuários no fundo do mesmo caminho são valores diferentes.
            let fim = usuario.map_or(m.end(), |f| f.max(m.end()));
            saida.push(Achado {
                sem_usuario: !usuarios && usuario.is_none(),
                ..achado(USER_PATH, base + m.start(), base + fim)
            });
        }
    }
    for m in UNIX_PATH.find_iter(l) {
        let i = m.start();
        let inicio_ok = i == 0
            || matches!(
                l[i - 1],
                b' ' | b'\t' | b'"' | b'\'' | b'`' | b'=' | b'(' | b':' | b',' | b'['
            );
        let nome = &m.as_bytes()[m
            .as_bytes()
            .iter()
            .skip(1)
            .position(|b| *b == b'/')
            .map_or(0, |p| p + 2)..];
        // `cobertos` está em ordem e sem sobreposição: só o último que começa até aqui pode conter.
        // Percorrer todos custaria o quadrado numa linha cheia de caminhos.
        let antes = cobertos.partition_point(|(a, _)| *a <= i);
        let dentro = antes > 0 && m.end() <= cobertos[antes - 1].1;
        if inicio_ok && !dentro && !nome_generico(nome) {
            saida.push(achado(USER_PATH, base + i, base + m.end()));
        }
    }
}

/// Todos os achados de uma linha. Um achado de `pix-key` substitui, no mesmo intervalo, o de
/// `email`, `phone` ou `tax-id` quando a linha menciona Pix.
pub fn detectar_linha(linha: &[u8], denylist: Option<&DenylistCompilada>) -> Vec<Achado> {
    detectar_linha_em(linha, denylist, true)
}

/// Como `detectar_linha`; com `com_emails` falso, a detecção de e-mail é pulada (lockfiles).
pub fn detectar_linha_em(
    linha: &[u8],
    denylist: Option<&DenylistCompilada>,
    com_emails: bool,
) -> Vec<Achado> {
    let mut v = Vec::new();
    tax_ids(linha, &mut v);
    if com_emails {
        emails(linha, denylist, &mut v);
    }
    telefones(linha, &mut v);
    if tem_palavra_pix(linha) {
        for a in &mut v {
            a.regra = PIX;
        }
        for m in UUID_V4.find_iter(linha) {
            v.push(achado(PIX, m.start(), m.end()));
        }
    }
    ips(linha, &mut v);
    caminhos_de_usuario(linha, 0, &mut v);
    if let Some(d) = denylist {
        for r in d.termos(linha) {
            if r.start != r.end {
                v.push(achado(TERMO, r.start, r.end));
            }
        }
    }
    v
}

/// Só `user-path`, sobre sequências de 4+ bytes ASCII imprimíveis.
pub fn detectar_binario(bytes: &[u8]) -> Vec<Achado> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !(0x20..=0x7e).contains(&bytes[i]) {
            i += 1;
            continue;
        }
        let ini = i;
        while i < bytes.len() && (0x20..=0x7e).contains(&bytes[i]) {
            i += 1;
        }
        if i - ini >= 4 {
            caminhos_de_usuario(&bytes[ini..i], ini, &mut v);
        }
    }
    v
}

/// Lockfiles de gerenciadores de pacote: os e-mails ali são de terceiros, não do dono.
pub fn eh_lockfile(caminho: &str) -> bool {
    let nome = caminho
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        nome.as_str(),
        "cargo.lock"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "composer.lock"
            | "gemfile.lock"
            | "poetry.lock"
            | "go.sum"
    )
}

pub fn eh_binario(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8192)].contains(&0)
}

pub fn eh_fixture(caminho: &str) -> bool {
    contexto_do_caminho(caminho).eh_teste_ou_fixture()
}

/// Tipo da evidência mascarada de uma regra.
pub fn tipo_da_regra(regra: &str) -> &'static str {
    match regra.strip_prefix("personal-data.").unwrap_or(regra) {
        "private-term" => "denylist",
        "tax-id" => "tax-id",
        "pix-key" => "pix-key",
        "email" => "email",
        "phone" => "phone",
        "private-ip" => "private-ip",
        _ => "user-path",
    }
}
