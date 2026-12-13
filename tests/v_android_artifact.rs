//! Conector `android-artifact` (§4.4): leitores de DER, PKCS#7, APK Signing Block, AXML e protobuf,
//! sempre sobre bytes montados nos testes (`comum::android`). Nenhum teste toca a rede.

mod comum;

use comum::android::*;
use repoguard::conectores::android_artifact::der::{certificados_pkcs7, ler_certificado};

// ---- DER e X.509 ----

#[test]
fn certificado_de_debug_e_reconhecido_pelo_subject() {
    let c = ler_certificado(&certificado("Android Debug", "Android Debug")).unwrap();
    assert!(c.e_debug());
    assert_eq!(c.subject_texto(), "C=US, O=Android, CN=Android Debug");
    assert_eq!(c.issuer_texto(), "C=US, O=Android, CN=Android Debug");
    let p = ler_certificado(&certificado("Loja Exemplo", "Loja Exemplo")).unwrap();
    assert!(!p.e_debug());
}

#[test]
fn der_malformado_vira_erro_sem_panico() {
    let bom = certificado("Android Debug", "Android Debug");
    // Cada corte do certificado é recusado, nunca pânico.
    for n in 0..bom.len() {
        assert!(ler_certificado(&bom[..n]).is_err(), "corte {n}");
    }
    // Comprimento indefinido, tag longa e comprimento enorme.
    assert!(ler_certificado(&[0x30, 0x80, 0, 0]).is_err());
    assert!(ler_certificado(&[0x1f, 0x01, 0x00]).is_err());
    assert!(ler_certificado(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_err());
    assert!(ler_certificado(&[0x30, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9]).is_err());
    // Lixo aleatório determinístico.
    let mut x: u32 = 7;
    for _ in 0..2000 {
        let lixo: Vec<u8> = (0..64)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (x >> 16) as u8
            })
            .collect();
        let _ = ler_certificado(&lixo);
        let _ = certificados_pkcs7(&lixo);
    }
}

#[test]
fn pkcs7_entrega_os_certificados() {
    let a = certificado("Android Debug", "Android Debug");
    let b = certificado("Outro", "Outro");
    let certs = certificados_pkcs7(&pkcs7(&[a.clone(), b.clone()])).unwrap();
    assert_eq!(certs, vec![a, b]);
    assert!(certificados_pkcs7(&pkcs7(&[])).unwrap().is_empty());
    assert!(certificados_pkcs7(&der(0x30, &der(0x06, &[1, 2, 3]))).is_err());
}

// ---- APK Signing Block ----

use repoguard::conectores::android_artifact::Falha;
use repoguard::conectores::android_artifact::assinatura::ler_bloco;
use std::io::Cursor;

fn bloco_de(
    bytes: &[u8],
) -> Result<Option<repoguard::conectores::android_artifact::assinatura::BlocoAssinatura>, Falha> {
    ler_bloco(&mut Cursor::new(bytes), bytes.len() as u64)
}

#[test]
fn bloco_v2_entrega_o_certificado() {
    let b = bloco_de(&apk(
        &manifesto(None, Some(false)),
        "Android Debug",
        false,
        true,
    ))
    .unwrap()
    .unwrap();
    assert!(b.v2 && !b.v3);
    assert_eq!(
        b.certificados,
        vec![certificado("Android Debug", "Android Debug")]
    );
}

#[test]
fn bloco_v3_entrega_o_certificado() {
    let cert = certificado("Loja", "Loja");
    let z = com_bloco(
        zip(&[("AndroidManifest.xml", b"x")]),
        &bloco(&[
            (ID_V3, valor_v3(std::slice::from_ref(&cert))),
            (0x4272_6577, vec![0; 12]),
        ]),
    );
    let b = bloco_de(&z).unwrap().unwrap();
    assert!(b.v3 && !b.v2);
    assert_eq!(b.certificados, vec![cert]);
}

#[test]
fn sem_bloco_devolve_none_e_zip_sem_eocd_e_erro() {
    let z = apk(&manifesto(None, None), "X", true, false);
    assert!(bloco_de(&z).unwrap().is_none());
    assert!(bloco_de(b"nao e zip").is_err());
    assert!(bloco_de(&[]).is_err());
}

#[test]
fn bloco_com_tamanho_mentiroso_ou_cortado_nao_entra_em_panico() {
    let z = apk(&manifesto(None, None), "Android Debug", false, true);
    let e = eocd(&z);
    let cd = u32::from_le_bytes(z[e + 16..e + 20].try_into().unwrap()) as usize;
    // Tamanho do rodapé apontando para antes do início do arquivo.
    let mut ruim = z.clone();
    ruim[cd - 24..cd - 16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(bloco_de(&ruim).is_err());
    // Tamanhos de cabeçalho e rodapé diferentes.
    let mut ruim = z.clone();
    let tam = u64::from_le_bytes(z[cd - 24..cd - 16].try_into().unwrap());
    let ini = cd - tam as usize - 8;
    ruim[ini..ini + 8].copy_from_slice(&(tam + 1).to_le_bytes());
    assert!(bloco_de(&ruim).is_err());
    // Cada byte do bloco trocado: erro ou leitura, nunca pânico.
    for i in ini..cd {
        let mut m = z.clone();
        m[i] ^= 0xff;
        let _ = bloco_de(&m);
    }
    // Offset do diretório central além do arquivo.
    let mut ruim = z.clone();
    ruim[e + 16..e + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(bloco_de(&ruim).is_err());
}

// ---- AXML ----

use repoguard::conectores::android_artifact::manifesto::{Campo, manifesto_de};
use repoguard::conectores::android_artifact::{axml::ler_axml, proto::ler_xml_proto};

#[test]
fn axml_le_o_manifesto() {
    let m = manifesto_de(&ler_axml(&axml(&manifesto(Some(true), Some(false)), false)).unwrap());
    assert_eq!(m.debuggable, Campo::Valor(true));
    assert_eq!(m.allow_backup, Campo::Valor(false));
    assert_eq!(m.min_sdk, Campo::Valor(21));
    assert_eq!(m.target_sdk, Campo::Valor(34));
    assert_eq!(m.version_code, Campo::Valor(7));
    assert_eq!(m.version_name, Campo::Valor("1.0.7".to_string()));
    assert_eq!(m.pacote.as_deref(), Some("com.exemplo.app"));
    assert_eq!(m.exportados.len(), 1);
    assert_eq!(m.exportados[0].tipo, "activity");
    assert_eq!(m.exportados[0].nome.as_deref(), Some(".Principal"));
    assert!(m.exportados[0].permissao.is_none());
}

#[test]
fn axml_sem_nome_de_atributo_usa_o_id_de_recurso() {
    let m = manifesto_de(&ler_axml(&axml(&manifesto(Some(true), None), true)).unwrap());
    assert_eq!(m.debuggable, Campo::Valor(true));
    assert_eq!(m.allow_backup, Campo::Ausente);
    assert_eq!(m.target_sdk, Campo::Valor(34));
}

#[test]
fn axml_com_referencia_fica_como_referencia() {
    let raiz = el(
        "manifest",
        vec![],
        vec![el(
            "application",
            vec![("debuggable", V::Ref(0x7f05_0001))],
            vec![],
        )],
    );
    let m = manifesto_de(&ler_axml(&axml(&raiz, false)).unwrap());
    assert_eq!(m.debuggable, Campo::Referencia(0x7f05_0001));
}

#[test]
fn axml_malformado_vira_erro_sem_panico() {
    let bom = axml(&manifesto(Some(true), Some(true)), false);
    for n in 0..bom.len() {
        let _ = ler_axml(&bom[..n]);
    }
    for i in 0..bom.len() {
        let mut m = bom.clone();
        m[i] ^= 0xa5;
        let _ = ler_axml(&m);
    }
    assert!(ler_axml(b"").is_err());
    assert!(ler_axml(&[3, 0, 8, 0, 0xff, 0xff, 0xff, 0x7f]).is_err());
    // XML de texto não é AXML.
    assert!(ler_axml(b"<manifest/>").is_err());
}

// ---- Protobuf (AAB) ----

#[test]
fn proto_le_o_manifesto_do_aab() {
    let m =
        manifesto_de(&ler_xml_proto(&proto_manifesto(&manifesto(Some(true), Some(true)))).unwrap());
    assert_eq!(m.debuggable, Campo::Valor(true));
    assert_eq!(m.allow_backup, Campo::Valor(true));
    assert_eq!(m.min_sdk, Campo::Valor(21));
    assert_eq!(m.version_code, Campo::Valor(7));
    assert_eq!(m.version_name, Campo::Valor("1.0.7".to_string()));
    assert_eq!(m.exportados.len(), 1);
    let r = el(
        "manifest",
        vec![],
        vec![el(
            "application",
            vec![("debuggable", V::Ref(0x7f05_0002))],
            vec![],
        )],
    );
    let m = manifesto_de(&ler_xml_proto(&proto_manifesto(&r)).unwrap());
    assert_eq!(m.debuggable, Campo::Referencia(0x7f05_0002));
}

#[test]
fn proto_malformado_ou_profundo_vira_erro_sem_panico() {
    let bom = proto_manifesto(&manifesto(Some(false), Some(false)));
    for n in 0..bom.len() {
        let _ = ler_xml_proto(&bom[..n]);
    }
    for i in 0..bom.len() {
        let mut m = bom.clone();
        m[i] ^= 0x5a;
        let _ = ler_xml_proto(&m);
    }
    // Varint de 11 bytes, grupo (tipo 3) e comprimento além do fim.
    assert!(
        ler_xml_proto(&[
            0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01
        ])
        .is_err()
    );
    assert!(ler_xml_proto(&[0x0b]).is_err());
    assert!(ler_xml_proto(&[0x0a, 0x7f, 0x00]).is_err());
    // Elementos aninhados além do limite de profundidade.
    let mut e = el("folha", vec![], vec![]);
    for _ in 0..200 {
        e = el("x", vec![], vec![e]);
    }
    assert_eq!(
        ler_xml_proto(&proto_manifesto(&e)).unwrap_err(),
        Falha::Limite("xml: too deep")
    );
}

// ---- Artefato inteiro (ZIP com limites) ----

use repoguard::conectores::android_artifact::artefato::{Parte, Tipo, ler};

fn ler_bytes(b: &[u8], tipo: Tipo) -> repoguard::conectores::android_artifact::artefato::Leitura {
    ler(Cursor::new(b.to_vec()), b.len() as u64, tipo)
}

#[test]
fn apk_de_debug_completo() {
    let l = ler_bytes(
        &apk(&manifesto(Some(true), None), "Android Debug", true, true),
        Tipo::Apk,
    );
    assert!(l.falhas.is_empty(), "{:?}", l.falhas);
    assert!(l.v1 && l.v2 && !l.v3);
    let m = l.manifesto.unwrap();
    assert_eq!(m.debuggable, Campo::Valor(true));
    assert_eq!(l.certificados.len(), 1);
    assert!(l.certificados[0].e_debug());
}

#[test]
fn apk_so_com_v1_e_apk_sem_assinatura() {
    let l = ler_bytes(&apk(&manifesto(None, None), "Loja", true, false), Tipo::Apk);
    assert!(l.v1 && !l.v2 && !l.v3);
    assert_eq!(l.certificados.len(), 1);
    let l = ler_bytes(
        &apk(&manifesto(None, None), "Loja", false, false),
        Tipo::Apk,
    );
    assert!(!l.v1 && !l.v2 && !l.v3);
    assert!(l.certificados.is_empty());
    assert!(l.manifesto.is_some());
}

#[test]
fn aab_com_certificado_de_debug() {
    let l = ler_bytes(
        &aab(&manifesto(Some(false), Some(true)), "Android Debug"),
        Tipo::Aab,
    );
    assert!(l.falhas.is_empty(), "{:?}", l.falhas);
    let m = l.manifesto.unwrap();
    assert_eq!(m.allow_backup, Campo::Valor(true));
    assert_eq!(m.debuggable, Campo::Valor(false));
    assert!(l.certificados[0].e_debug());
}

#[test]
fn tipo_trocado_ou_sem_manifesto_vira_falha() {
    let l = ler_bytes(&aab(&manifesto(None, None), "X"), Tipo::Apk);
    assert!(l.manifesto.is_none());
    assert!(
        l.falhas.iter().any(|(p, _)| *p == Parte::Manifesto),
        "{:?}",
        l.falhas
    );
    let l = ler_bytes(&apk(&manifesto(None, None), "X", true, true), Tipo::Aab);
    assert!(l.manifesto.is_none());
    let l = ler_bytes(b"isto nao e zip", Tipo::Apk);
    assert!(
        l.falhas.iter().any(|(p, _)| *p == Parte::Arquivo),
        "{:?}",
        l.falhas
    );
    assert!(l.manifesto.is_none() && l.certificados.is_empty());
}

#[test]
fn manifesto_duplicado_e_recusado() {
    let m = axml(&manifesto(Some(false), Some(false)), false);
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let o =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    use std::io::Write;
    w.start_file("AndroidManifest.xml", o).unwrap();
    w.write_all(&m).unwrap();
    // O zip crate recusa nome repetido; a segunda cópia entra com outro nome e é renomeada no CD.
    w.start_file("AndroidManifest.xmm", o).unwrap();
    w.write_all(&m).unwrap();
    let mut z = w.finish().unwrap().into_inner();
    let alvo = b"AndroidManifest.xmm";
    let pos: Vec<usize> = (0..z.len() - alvo.len())
        .filter(|&i| &z[i..i + alvo.len()] == alvo)
        .collect();
    for p in pos {
        z[p + alvo.len() - 1] = b'l';
    }
    let l = ler_bytes(&z, Tipo::Apk);
    assert!(l.manifesto.is_none());
    assert!(
        l.falhas
            .iter()
            .any(|(_, f)| *f == Falha::Malformado("zip: duplicate entry")),
        "{:?}",
        l.falhas
    );
}

#[test]
fn zip_bomb_no_manifesto_e_recusada() {
    let grande = vec![0u8; 9 << 20];
    let z = zip_deflate(&[("AndroidManifest.xml", &grande)]);
    let l = ler_bytes(&z, Tipo::Apk);
    assert!(l.manifesto.is_none());
    assert!(
        l.falhas.iter().any(|(_, f)| matches!(f, Falha::Limite(_))),
        "{:?}",
        l.falhas
    );
}

#[test]
fn artefato_cortado_ou_alterado_nao_entra_em_panico() {
    let bom = apk(
        &manifesto(Some(true), Some(true)),
        "Android Debug",
        true,
        true,
    );
    for n in (0..bom.len()).step_by(7) {
        let _ = ler_bytes(&bom[..n], Tipo::Apk);
    }
    for i in (0..bom.len()).step_by(3) {
        let mut m = bom.clone();
        m[i] ^= 0xff;
        let _ = ler_bytes(&m, Tipo::Apk);
    }
}
