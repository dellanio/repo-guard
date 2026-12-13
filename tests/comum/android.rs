//! Construtores de artefatos Android sintéticos para os testes do `android-artifact`: DER (X.509 e
//! PKCS#7), AXML binário, protobuf do aapt2, ZIP e APK Signing Block. Tudo montado aqui, byte a byte;
//! nenhum binário baixado.

use std::io::{Cursor, Write};

// ---- DER ----

/// Um TLV DER com comprimento curto ou longo.
pub fn der(tag: u8, conteudo: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = conteudo.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        v.push(0x80 | bytes.len() as u8);
        v.extend(bytes);
    }
    v.extend_from_slice(conteudo);
    v
}

fn seq(partes: &[Vec<u8>]) -> Vec<u8> {
    der(0x30, &partes.concat())
}

fn atributo(oid_final: u8, valor: &str) -> Vec<u8> {
    // SET { SEQUENCE { OID 2.5.4.x, UTF8String } }
    der(
        0x31,
        &seq(&[
            der(0x06, &[0x55, 0x04, oid_final]),
            der(0x0c, valor.as_bytes()),
        ]),
    )
}

/// Name `C=US, O=Android, CN=<cn>`.
pub fn nome(cn: &str) -> Vec<u8> {
    let c = der(
        0x31,
        &seq(&[der(0x06, &[0x55, 0x04, 0x06]), der(0x13, b"US")]),
    );
    seq(&[c, atributo(0x0a, "Android"), atributo(0x03, cn)])
}

/// Certificado X.509 mínimo (só o que o leitor percorre tem forma real).
pub fn certificado(subject_cn: &str, issuer_cn: &str) -> Vec<u8> {
    let alg = seq(&[der(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
    )]);
    let validade = seq(&[der(0x17, b"200101000000Z"), der(0x17, b"500101000000Z")]);
    let tbs = seq(&[
        der(0xa0, &der(0x02, &[2])),
        der(0x02, &[1]),
        alg.clone(),
        nome(issuer_cn),
        validade,
        nome(subject_cn),
        seq(&[alg.clone(), der(0x03, &[0, 1, 2, 3])]),
    ]);
    seq(&[tbs, alg, der(0x03, &[0, 9, 9, 9])])
}

/// `ContentInfo` PKCS#7 `SignedData` com os certificados em `[0]`.
pub fn pkcs7(certs: &[Vec<u8>]) -> Vec<u8> {
    let oid_signed = der(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
    );
    let oid_data = der(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
    );
    let signed = seq(&[
        der(0x02, &[1]),
        der(0x31, &[]),
        seq(&[oid_data]),
        der(0xa0, &certs.concat()),
        der(0x31, &[]),
    ]);
    seq(&[oid_signed, der(0xa0, &signed)])
}

// ---- AXML ----

#[derive(Clone, Debug)]
pub enum V {
    B(bool),
    I(u32),
    S(&'static str),
    /// Referência a recurso (`@bool/x`).
    Ref(u32),
}

#[derive(Clone, Debug)]
pub struct El {
    pub nome: &'static str,
    pub attrs: Vec<(&'static str, V)>,
    pub filhos: Vec<El>,
}

pub fn el(nome: &'static str, attrs: Vec<(&'static str, V)>, filhos: Vec<El>) -> El {
    El {
        nome,
        attrs,
        filhos,
    }
}

/// Id de recurso dos atributos `android:` usados nos testes.
pub fn id_recurso(nome: &str) -> u32 {
    match nome {
        "name" => 0x0101_0003,
        "permission" => 0x0101_0006,
        "debuggable" => 0x0101_000f,
        "exported" => 0x0101_0010,
        "minSdkVersion" => 0x0101_020c,
        "versionCode" => 0x0101_021b,
        "versionName" => 0x0101_021c,
        "targetSdkVersion" => 0x0101_0270,
        "allowBackup" => 0x0101_0280,
        _ => 0,
    }
}

/// Manifesto típico: `debuggable` e `allowBackup` como pedidos, `uses-sdk` 21/34, versão 7 / "1.0.7",
/// uma activity exportada sem permissão e um service não exportado.
pub fn manifesto(debuggable: Option<bool>, allow_backup: Option<bool>) -> El {
    let mut app = vec![];
    if let Some(d) = debuggable {
        app.push(("debuggable", V::B(d)));
    }
    if let Some(a) = allow_backup {
        app.push(("allowBackup", V::B(a)));
    }
    el(
        "manifest",
        vec![
            ("versionCode", V::I(7)),
            ("versionName", V::S("1.0.7")),
            ("package", V::S("com.exemplo.app")),
        ],
        vec![
            el(
                "uses-sdk",
                vec![("minSdkVersion", V::I(21)), ("targetSdkVersion", V::I(34))],
                vec![],
            ),
            el(
                "application",
                app,
                vec![
                    el(
                        "activity",
                        vec![("name", V::S(".Principal")), ("exported", V::B(true))],
                        vec![],
                    ),
                    el(
                        "service",
                        vec![("name", V::S(".Fundo")), ("exported", V::B(false))],
                        vec![],
                    ),
                ],
            ),
        ],
    )
}

fn u16le(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn u32le(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

/// AXML binário com string pool UTF-16. Com `nomes_vazios`, os nomes dos atributos `android:` ficam
/// vazios no pool (como num APK encolhido) e só o resource map os identifica. Um atributo com nome
/// começando por `~` (`~debuggable`) é uma isca: o mesmo nome visível, sem namespace e sem id de recurso.
pub fn axml(raiz: &El, nomes_vazios: bool) -> Vec<u8> {
    // Nomes de atributo android primeiro (índices alinhados ao resource map), depois o resto.
    let mut attrs_android: Vec<&str> = vec![];
    let mut outras: Vec<&str> = vec![];
    fn coletar<'a>(e: &'a El, a: &mut Vec<&'a str>, o: &mut Vec<&'a str>) {
        if !o.contains(&e.nome) {
            o.push(e.nome);
        }
        for (n, v) in &e.attrs {
            if id_recurso(n) != 0 {
                if !a.contains(n) {
                    a.push(n);
                }
            } else if !o.contains(n) {
                o.push(n);
            }
            if let V::S(s) = v
                && !o.contains(s)
            {
                o.push(s);
            }
        }
        for f in &e.filhos {
            coletar(f, a, o);
        }
    }
    coletar(raiz, &mut attrs_android, &mut outras);
    let mut pool: Vec<String> = attrs_android
        .iter()
        .map(|s| {
            if nomes_vazios {
                String::new()
            } else {
                s.to_string()
            }
        })
        .collect();
    pool.extend(outras.iter().map(|s| s.trim_start_matches('~').to_string()));
    pool.push("android".to_string());
    pool.push(ANDROID_NS.to_string());
    let indice = |s: &str| -> u32 {
        if let Some(i) = attrs_android.iter().position(|x| *x == s) {
            return i as u32;
        }
        let base = attrs_android.len();
        base as u32 + outras.iter().position(|x| *x == s).unwrap() as u32
    };
    let idx_prefixo = pool.len() as u32 - 2;
    let idx_uri = pool.len() as u32 - 1;

    // String pool.
    let mut dados = vec![];
    let mut offsets = vec![];
    for s in &pool {
        offsets.push(dados.len() as u32);
        let unidades: Vec<u16> = s.encode_utf16().collect();
        u16le(&mut dados, unidades.len() as u16);
        for u in unidades {
            u16le(&mut dados, u);
        }
        u16le(&mut dados, 0);
    }
    while dados.len() % 4 != 0 {
        dados.push(0);
    }
    let inicio_strings = 28 + 4 * pool.len() as u32;
    let mut sp = vec![];
    u16le(&mut sp, 0x0001);
    u16le(&mut sp, 28);
    u32le(&mut sp, inicio_strings + dados.len() as u32);
    u32le(&mut sp, pool.len() as u32);
    u32le(&mut sp, 0);
    u32le(&mut sp, 0);
    u32le(&mut sp, inicio_strings);
    u32le(&mut sp, 0);
    for o in offsets {
        u32le(&mut sp, o);
    }
    sp.extend(dados);

    // Resource map.
    let mut rm = vec![];
    u16le(&mut rm, 0x0180);
    u16le(&mut rm, 8);
    u32le(&mut rm, 8 + 4 * attrs_android.len() as u32);
    for a in &attrs_android {
        u32le(&mut rm, id_recurso(a));
    }

    let mut corpo = vec![];
    // Namespace.
    u16le(&mut corpo, 0x0100);
    u16le(&mut corpo, 16);
    u32le(&mut corpo, 24);
    u32le(&mut corpo, 1);
    u32le(&mut corpo, 0xffff_ffff);
    u32le(&mut corpo, idx_prefixo);
    u32le(&mut corpo, idx_uri);

    fn escrever(e: &El, corpo: &mut Vec<u8>, indice: &dyn Fn(&str) -> u32, idx_uri: u32) {
        u16le(corpo, 0x0102);
        u16le(corpo, 16);
        u32le(corpo, 16 + 20 + 20 * e.attrs.len() as u32);
        u32le(corpo, 1);
        u32le(corpo, 0xffff_ffff);
        u32le(corpo, 0xffff_ffff);
        u32le(corpo, indice(e.nome));
        u16le(corpo, 20);
        u16le(corpo, 20);
        u16le(corpo, e.attrs.len() as u16);
        u16le(corpo, 0);
        u16le(corpo, 0);
        u16le(corpo, 0);
        for (n, v) in &e.attrs {
            let ns = if id_recurso(n) != 0 {
                idx_uri
            } else {
                0xffff_ffff
            };
            u32le(corpo, ns);
            u32le(corpo, indice(n));
            let (raw, tipo, dado) = match v {
                V::B(b) => (0xffff_ffff, 0x12u8, if *b { 0xffff_ffff } else { 0 }),
                V::I(i) => (0xffff_ffff, 0x10, *i),
                V::S(s) => (indice(s), 0x03, indice(s)),
                V::Ref(r) => (0xffff_ffff, 0x01, *r),
            };
            u32le(corpo, raw);
            u16le(corpo, 8);
            corpo.push(0);
            corpo.push(tipo);
            u32le(corpo, dado);
        }
        for f in &e.filhos {
            escrever(f, corpo, indice, idx_uri);
        }
        u16le(corpo, 0x0103);
        u16le(corpo, 16);
        u32le(corpo, 24);
        u32le(corpo, 1);
        u32le(corpo, 0xffff_ffff);
        u32le(corpo, 0xffff_ffff);
        u32le(corpo, indice(e.nome));
    }
    escrever(raiz, &mut corpo, &indice, idx_uri);

    let mut arquivo = vec![];
    u16le(&mut arquivo, 0x0003);
    u16le(&mut arquivo, 8);
    u32le(&mut arquivo, (8 + sp.len() + rm.len() + corpo.len()) as u32);
    arquivo.extend(sp);
    arquivo.extend(rm);
    arquivo.extend(corpo);
    arquivo
}

// ---- Protobuf (aapt2 Resources.proto) ----

fn varint(v: &mut Vec<u8>, mut x: u64) {
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            v.push(b);
            return;
        }
        v.push(b | 0x80);
    }
}

fn campo_len(v: &mut Vec<u8>, n: u32, dados: &[u8]) {
    varint(v, ((n as u64) << 3) | 2);
    varint(v, dados.len() as u64);
    v.extend_from_slice(dados);
}

fn campo_varint(v: &mut Vec<u8>, n: u32, x: u64) {
    varint(v, (n as u64) << 3);
    varint(v, x);
}

fn proto_no(e: &El) -> Vec<u8> {
    let mut elemento = vec![];
    campo_len(&mut elemento, 3, e.nome.as_bytes());
    for (n, val) in &e.attrs {
        let mut a = vec![];
        let rid = id_recurso(n);
        if rid != 0 {
            campo_len(&mut a, 1, ANDROID_NS.as_bytes());
        }
        campo_len(&mut a, 2, n.trim_start_matches('~').as_bytes());
        let mut item = vec![];
        match val {
            V::B(b) => {
                campo_len(&mut a, 3, if *b { b"true" } else { b"false" });
                let mut prim = vec![];
                campo_varint(&mut prim, 8, *b as u64);
                campo_len(&mut item, 7, &prim);
            }
            V::I(i) => {
                campo_len(&mut a, 3, i.to_string().as_bytes());
                let mut prim = vec![];
                campo_varint(&mut prim, 6, *i as u64);
                campo_len(&mut item, 7, &prim);
            }
            V::S(s) => {
                campo_len(&mut a, 3, s.as_bytes());
            }
            V::Ref(r) => {
                campo_len(&mut a, 3, b"@bool/x");
                let mut referencia = vec![];
                campo_varint(&mut referencia, 1, *r as u64);
                campo_len(&mut item, 1, &referencia);
            }
        }
        if rid != 0 {
            campo_varint(&mut a, 5, rid as u64);
        }
        if !item.is_empty() {
            campo_len(&mut a, 6, &item);
        }
        campo_len(&mut elemento, 4, &a);
    }
    for f in &e.filhos {
        campo_len(&mut elemento, 5, &proto_no(f));
    }
    let mut no = vec![];
    campo_len(&mut no, 1, &elemento);
    no
}

/// `XmlNode` do aapt2 (como em `base/manifest/AndroidManifest.xml` de um AAB).
pub fn proto_manifesto(raiz: &El) -> Vec<u8> {
    proto_no(raiz)
}

// ---- ZIP, APK e AAB ----

/// ZIP com entradas gravadas sem compressão.
pub fn zip(entradas: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opcoes =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (nome, dados) in entradas {
        w.start_file(*nome, opcoes).unwrap();
        w.write_all(dados).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// ZIP com entradas comprimidas com deflate (para zip bomb).
pub fn zip_deflate(entradas: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opcoes = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (nome, dados) in entradas {
        w.start_file(*nome, opcoes).unwrap();
        w.write_all(dados).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn lp(dados: &[u8]) -> Vec<u8> {
    let mut v = (dados.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(dados);
    v
}

pub const ID_V2: u32 = 0x7109_871a;
pub const ID_V3: u32 = 0xf053_68c0;
pub const ID_V31: u32 = 0x1b93_ad61;

/// Valor de um bloco v2 com vários signatários, cada um com os seus certificados.
pub fn valor_v2_assinantes(assinantes: &[&[Vec<u8>]]) -> Vec<u8> {
    let mut signers = vec![];
    for certs in assinantes {
        let certs_seq: Vec<u8> = certs.iter().flat_map(|c| lp(c)).collect();
        let signed = [lp(&[]), lp(&certs_seq), lp(&[])].concat();
        let signer = [lp(&signed), lp(&[]), lp(&[])].concat();
        signers.extend(lp(&signer));
    }
    lp(&signers)
}

/// APK com o manifesto, sem v1, e com este bloco de assinatura.
pub fn apk_com_bloco(manifesto: &El, pares: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let axml = axml(manifesto, false);
    let z = zip(&[
        ("AndroidManifest.xml", &axml),
        ("classes.dex", b"dex\n035\0"),
    ]);
    com_bloco(z, &bloco(pares))
}

/// AXML cujo pool tem `n` offsets (índices 1..n) apontando todos para a mesma string UTF-16 de `l`
/// unidades, e `referencias` atributos (em elementos-filho de até 1000 atributos) que usam esses
/// índices, cada um em ordem, como nome e como valor. Com `referencias = 0`, é o APK da revisão: só um
/// `<manifest>`.
pub fn axml_pool_repetido(n: u32, l: u32, referencias: u32) -> Vec<u8> {
    let mut dados = vec![];
    // Índice 0: "manifest"; índice n+1: "x" (nome dos filhos).
    let mut offsets = vec![0u32];
    for u in "manifest".encode_utf16() {
        if dados.is_empty() {
            u16le(&mut dados, 8);
        }
        u16le(&mut dados, u);
    }
    u16le(&mut dados, 0);
    let longa = dados.len() as u32;
    u16le(&mut dados, 0x8000 | (l >> 16) as u16);
    u16le(&mut dados, (l & 0xffff) as u16);
    for _ in 0..l {
        u16le(&mut dados, b'a' as u16);
    }
    u16le(&mut dados, 0);
    let x = dados.len() as u32;
    u16le(&mut dados, 1);
    u16le(&mut dados, b'x' as u16);
    u16le(&mut dados, 0);
    for _ in 0..n {
        offsets.push(longa);
    }
    offsets.push(x);
    while dados.len() % 4 != 0 {
        dados.push(0);
    }
    let total = offsets.len() as u32;
    let inicio = 28 + 4 * total;
    let mut sp = vec![];
    u16le(&mut sp, 0x0001);
    u16le(&mut sp, 28);
    u32le(&mut sp, inicio + dados.len() as u32);
    u32le(&mut sp, total);
    u32le(&mut sp, 0);
    u32le(&mut sp, 0);
    u32le(&mut sp, inicio);
    u32le(&mut sp, 0);
    for o in offsets {
        u32le(&mut sp, o);
    }
    sp.extend(dados);

    let inicio_el = |corpo: &mut Vec<u8>, nome: u32, attrs: &[(u32, u32)]| {
        u16le(corpo, 0x0102);
        u16le(corpo, 16);
        u32le(corpo, 16 + 20 + 20 * attrs.len() as u32);
        u32le(corpo, 1);
        u32le(corpo, 0xffff_ffff);
        u32le(corpo, 0xffff_ffff);
        u32le(corpo, nome);
        u16le(corpo, 20);
        u16le(corpo, 20);
        u16le(corpo, attrs.len() as u16);
        u16le(corpo, 0);
        u16le(corpo, 0);
        u16le(corpo, 0);
        for (nome_a, valor) in attrs {
            u32le(corpo, 0xffff_ffff);
            u32le(corpo, *nome_a);
            u32le(corpo, *valor);
            u16le(corpo, 8);
            corpo.push(0);
            corpo.push(0x03);
            u32le(corpo, *valor);
        }
    };
    let fim_el = |corpo: &mut Vec<u8>, nome: u32| {
        u16le(corpo, 0x0103);
        u16le(corpo, 16);
        u32le(corpo, 24);
        u32le(corpo, 1);
        u32le(corpo, 0xffff_ffff);
        u32le(corpo, 0xffff_ffff);
        u32le(corpo, nome);
    };
    let mut corpo = vec![];
    inicio_el(&mut corpo, 0, &[]);
    let refs: Vec<(u32, u32)> = (0..referencias)
        .map(|k| (1 + (2 * k) % n, 1 + (2 * k + 1) % n))
        .collect();
    for grupo in refs.chunks(1000) {
        inicio_el(&mut corpo, n + 1, grupo);
        fim_el(&mut corpo, n + 1);
    }
    fim_el(&mut corpo, 0);

    let mut arquivo = vec![];
    u16le(&mut arquivo, 0x0003);
    u16le(&mut arquivo, 8);
    u32le(&mut arquivo, (8 + sp.len() + corpo.len()) as u32);
    arquivo.extend(sp);
    arquivo.extend(corpo);
    arquivo
}

/// Valor de um bloco v2 com um signatário e estes certificados.
pub fn valor_v2(certs: &[Vec<u8>]) -> Vec<u8> {
    let certs_seq: Vec<u8> = certs.iter().flat_map(|c| lp(c)).collect();
    let signed = [lp(&[]), lp(&certs_seq), lp(&[])].concat();
    let signer = [lp(&signed), lp(&[]), lp(&[])].concat();
    lp(&lp(&signer))
}

/// Valor de um bloco v3 com um signatário e estes certificados.
pub fn valor_v3(certs: &[Vec<u8>]) -> Vec<u8> {
    let certs_seq: Vec<u8> = certs.iter().flat_map(|c| lp(c)).collect();
    let mut signed = [lp(&[]), lp(&certs_seq)].concat();
    signed.extend(24u32.to_le_bytes());
    signed.extend(0x7fff_ffffu32.to_le_bytes());
    signed.extend(lp(&[]));
    let mut signer = lp(&signed);
    signer.extend(24u32.to_le_bytes());
    signer.extend(0x7fff_ffffu32.to_le_bytes());
    signer.extend(lp(&[]));
    signer.extend(lp(&[]));
    lp(&lp(&signer))
}

/// O bloco de assinatura com estes pares (id, valor).
pub fn bloco(pares: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut corpo = vec![];
    for (id, valor) in pares {
        corpo.extend(((valor.len() + 4) as u64).to_le_bytes());
        corpo.extend(id.to_le_bytes());
        corpo.extend(valor);
    }
    let tamanho = (corpo.len() + 8 + 16) as u64;
    let mut b = tamanho.to_le_bytes().to_vec();
    b.extend(corpo);
    b.extend(tamanho.to_le_bytes());
    b.extend(b"APK Sig Block 42");
    b
}

/// Posição do EOCD.
pub fn eocd(z: &[u8]) -> usize {
    (0..=z.len() - 22)
        .rev()
        .find(|&i| z[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
        .unwrap()
}

/// Insere `bloco` antes do diretório central e corrige o offset no EOCD.
pub fn com_bloco(mut z: Vec<u8>, bloco: &[u8]) -> Vec<u8> {
    let e = eocd(&z);
    let cd = u32::from_le_bytes(z[e + 16..e + 20].try_into().unwrap()) as usize;
    let novo = (cd + bloco.len()) as u32;
    z[e + 16..e + 20].copy_from_slice(&novo.to_le_bytes());
    z.splice(cd..cd, bloco.iter().copied());
    z
}

/// APK sintético: manifesto AXML, um `classes.dex`, v1 opcional (`META-INF/CERT.RSA`) e bloco v2
/// opcional, ambos com um certificado de `cn`.
pub fn apk(manifesto: &El, cn: &str, v1: bool, v2: bool) -> Vec<u8> {
    let cert = certificado(cn, cn);
    let axml = axml(manifesto, false);
    let p7 = pkcs7(std::slice::from_ref(&cert));
    let mut entradas: Vec<(&str, &[u8])> = vec![
        ("AndroidManifest.xml", &axml),
        ("classes.dex", b"dex\n035\0"),
    ];
    if v1 {
        entradas.push(("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n"));
        entradas.push(("META-INF/CERT.RSA", &p7));
    }
    let z = zip(&entradas);
    if v2 {
        com_bloco(z, &bloco(&[(ID_V2, valor_v2(&[cert]))]))
    } else {
        z
    }
}

/// AAB sintético: manifesto protobuf e `META-INF/KEY.RSA` com um certificado de `cn`.
pub fn aab(manifesto: &El, cn: &str) -> Vec<u8> {
    let p7 = pkcs7(&[certificado(cn, cn)]);
    let proto = proto_manifesto(manifesto);
    zip(&[
        ("base/manifest/AndroidManifest.xml", &proto),
        ("base/dex/classes.dex", b"dex\n035\0"),
        ("META-INF/KEY.RSA", &p7),
    ])
}

/// AXML com `k` blocos, cada um `STRING_POOL` (com `m` índices apontando para uma string UTF-16 de `l`
/// unidades) + `START_ELEMENT` (com `m` atributos cujos nomes são os índices 1..m) + `END_ELEMENT`. É o
/// manifesto da segunda revisão: cada pool novo zerava o orçamento de decodificação.
pub fn axml_varios_pools(k: u32, m: u32, l: u32) -> Vec<u8> {
    let mut pool_bloco = vec![];
    {
        let mut dados = vec![];
        // Índice 0: "x".
        u16le(&mut dados, 1);
        u16le(&mut dados, b'x' as u16);
        u16le(&mut dados, 0);
        let longa = dados.len() as u32;
        u16le(&mut dados, 0x8000 | (l >> 16) as u16);
        u16le(&mut dados, (l & 0xffff) as u16);
        for _ in 0..l {
            u16le(&mut dados, b'b' as u16);
        }
        u16le(&mut dados, 0);
        while dados.len() % 4 != 0 {
            dados.push(0);
        }
        let total = m + 1;
        let inicio = 28 + 4 * total;
        u16le(&mut pool_bloco, 0x0001);
        u16le(&mut pool_bloco, 28);
        u32le(&mut pool_bloco, inicio + dados.len() as u32);
        u32le(&mut pool_bloco, total);
        u32le(&mut pool_bloco, 0);
        u32le(&mut pool_bloco, 0);
        u32le(&mut pool_bloco, inicio);
        u32le(&mut pool_bloco, 0);
        u32le(&mut pool_bloco, 0);
        for _ in 0..m {
            u32le(&mut pool_bloco, longa);
        }
        pool_bloco.extend(dados);
    }
    let mut corpo = vec![];
    for _ in 0..k {
        corpo.extend(&pool_bloco);
        u16le(&mut corpo, 0x0102);
        u16le(&mut corpo, 16);
        u32le(&mut corpo, 16 + 20 + 20 * m);
        u32le(&mut corpo, 1);
        u32le(&mut corpo, 0xffff_ffff);
        u32le(&mut corpo, 0xffff_ffff);
        u32le(&mut corpo, 0);
        u16le(&mut corpo, 20);
        u16le(&mut corpo, 20);
        u16le(&mut corpo, m as u16);
        u16le(&mut corpo, 0);
        u16le(&mut corpo, 0);
        u16le(&mut corpo, 0);
        for i in 1..=m {
            u32le(&mut corpo, 0xffff_ffff);
            u32le(&mut corpo, i);
            u32le(&mut corpo, 0xffff_ffff);
            u16le(&mut corpo, 8);
            corpo.push(0);
            corpo.push(0x10);
            u32le(&mut corpo, 1);
        }
        u16le(&mut corpo, 0x0103);
        u16le(&mut corpo, 16);
        u32le(&mut corpo, 24);
        u32le(&mut corpo, 1);
        u32le(&mut corpo, 0xffff_ffff);
        u32le(&mut corpo, 0xffff_ffff);
        u32le(&mut corpo, 0);
    }
    let mut arquivo = vec![];
    u16le(&mut arquivo, 0x0003);
    u16le(&mut arquivo, 8);
    u32le(&mut arquivo, (8 + corpo.len()) as u32);
    arquivo.extend(corpo);
    arquivo
}
