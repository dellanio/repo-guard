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
        vec![("v2", certificado("Android Debug", "Android Debug"))]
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
    assert_eq!(b.certificados, vec![("v3", cert)]);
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
    assert_eq!(&*m.exportados[0].tipo, "activity");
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

// ---- O validador ----

use repoguard::conectores::android_artifact::{
    AndroidArtifact, Entrada, ID, ResultadoApksigner, Verificador,
};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::Escopo;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack::Stack;
use repoguard::validador::{
    Contexto, EstadoValidador, ResultadoValidador, Validador, executar_todos,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn ctx_em(
    raiz: &Path,
    arquivos: Vec<String>,
    perfil: Perfil,
    vis: Visibilidade,
    stacks: Vec<Stack>,
) -> Arc<Contexto> {
    Arc::new(Contexto {
        escopo: Escopo::para_teste(raiz.to_path_buf(), arquivos, vec![]),
        stacks,
        perfil,
        visibilidade: vis,
        config: ConfigProjeto::default(),
        denylist: None,
    })
}

fn ctx(perfil: Perfil) -> (tempfile::TempDir, Arc<Contexto>) {
    let d = tempfile::tempdir().unwrap();
    let c = ctx_em(
        d.path(),
        vec![],
        perfil,
        Visibilidade::Privada,
        vec![Stack::Android],
    );
    (d, c)
}

fn rodar(v: AndroidArtifact, ctx: Arc<Contexto>) -> ResultadoValidador {
    executar_todos(
        vec![Box::new(v) as Box<dyn Validador>],
        ctx,
        Duration::from_secs(60),
    )
    .into_iter()
    .find(|r| r.id == ID)
    .unwrap()
}

fn gravar(dir: &Path, nome: &str, bytes: &[u8]) -> Entrada {
    let p = dir.join(nome);
    std::fs::write(&p, bytes).unwrap();
    Entrada::do_caminho(&p).unwrap()
}

fn verificador(r: ResultadoApksigner) -> (Verificador, Arc<AtomicUsize>) {
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = Arc::clone(&n);
    let v: Verificador = Arc::new(move |_: &Path| {
        n2.fetch_add(1, Ordering::SeqCst);
        r.clone()
    });
    (v, n)
}

fn regras(r: &ResultadoValidador) -> Vec<String> {
    let mut v: Vec<String> = r.criticas.iter().map(|c| c.regra.clone()).collect();
    v.sort();
    v
}

fn codigos_nv(r: &ResultadoValidador) -> Vec<&'static str> {
    r.nao_verificados.iter().map(|n| n.motivo.chave()).collect()
}

#[test]
fn apk_de_debug_gera_as_quatro_criticas_e_o_nao_verificado_da_assinatura() {
    let (d, c) = ctx(Perfil::Padrao);
    let e = gravar(
        d.path(),
        "app.apk",
        &apk(&manifesto(Some(true), None), "Android Debug", true, false),
    );
    let (v, n) = verificador(ResultadoApksigner::Ausente);
    let r = rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c);
    assert_eq!(
        regras(&r),
        [
            "android-artifact.allow-backup",
            "android-artifact.debug-certificate",
            "android-artifact.debuggable",
            "android-artifact.missing-v2-v3-signature",
        ]
    );
    assert_eq!(r.estado, EstadoValidador::ComCriticas);
    assert!(
        r.criticas
            .iter()
            .all(|c| c.local.arquivo.as_deref() == Some("app.apk"))
    );
    assert_eq!(codigos_nv(&r), ["android-artifact.signature_not_verified"]);
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(r.cobertura.itens_varridos, 1);
}

#[test]
fn apk_limpo_e_verificado_fica_ok() {
    let (d, c) = ctx(Perfil::Producao);
    let e = gravar(
        d.path(),
        "app.apk",
        &apk(&manifesto(None, Some(false)), "Loja", true, true),
    );
    let (v, _) = verificador(ResultadoApksigner::Verificado);
    let r = rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c);
    assert_eq!(r.estado, EstadoValidador::Ok, "{:?}", r);
    assert!(r.nao_verificados.is_empty(), "{:?}", r.nao_verificados);
}

#[test]
fn apksigner_que_recusa_vira_nao_verificado_parcial() {
    let (d, c) = ctx(Perfil::Padrao);
    let e = gravar(
        d.path(),
        "app.apk",
        &apk(&manifesto(None, Some(false)), "Loja", false, true),
    );
    let (v, _) = verificador(ResultadoApksigner::Recusado(Some(1)));
    let r = rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c);
    assert_eq!(codigos_nv(&r), ["android-artifact.apksigner_rejected"]);
}

#[test]
fn aab_de_debug_nunca_chama_o_apksigner() {
    let (d, c) = ctx(Perfil::Padrao);
    let e = gravar(
        d.path(),
        "app.aab",
        &aab(&manifesto(Some(false), Some(false)), "Android Debug"),
    );
    let (v, n) = verificador(ResultadoApksigner::Verificado);
    let r = rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c);
    assert_eq!(regras(&r), ["android-artifact.debug-certificate"]);
    assert_eq!(codigos_nv(&r), ["android-artifact.signature_not_verified"]);
    assert_eq!(
        r.nao_verificados[0].como_resolver.chave(),
        "android-artifact.fix_aab_signature"
    );
    assert_eq!(n.load(Ordering::SeqCst), 0);
}

#[test]
fn artefato_ilegivel_nunca_fica_ok() {
    let (d, c) = ctx(Perfil::Padrao);
    let e = gravar(d.path(), "ruim.apk", b"nao e zip");
    let (v, _) = verificador(ResultadoApksigner::Verificado);
    let r = rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c);
    assert!(
        matches!(r.estado, EstadoValidador::NaoVerificado(_)),
        "{:?}",
        r.estado
    );
    assert_eq!(codigos_nv(&r), ["android-artifact.unreadable"]);
}

#[test]
fn debuggable_por_referencia_fica_nao_verificado() {
    let (d, c) = ctx(Perfil::Padrao);
    let raiz = el(
        "manifest",
        vec![],
        vec![el(
            "application",
            vec![
                ("debuggable", V::Ref(0x7f05_0001)),
                ("allowBackup", V::B(false)),
            ],
            vec![],
        )],
    );
    let e = gravar(d.path(), "app.apk", &apk(&raiz, "Loja", false, true));
    let (v, _) = verificador(ResultadoApksigner::Verificado);
    let r = rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c);
    assert!(r.criticas.is_empty(), "{:?}", r.criticas);
    assert_eq!(codigos_nv(&r), ["android-artifact.unresolved"]);
}

#[test]
fn sem_artefato_pula_em_standard_e_poc_e_nao_verifica_em_production() {
    for (perfil, pula) in [
        (Perfil::Poc, true),
        (Perfil::Padrao, true),
        (Perfil::Producao, false),
    ] {
        let (_d, c) = ctx(perfil);
        let r = rodar(AndroidArtifact::padrao(), c);
        match (&r.estado, pula) {
            (EstadoValidador::Pulado(m), true) => {
                assert_eq!(m.chave(), "android-artifact.no_artifact")
            }
            (EstadoValidador::NaoVerificado(nv), false) => {
                assert_eq!(nv.motivo.chave(), "android-artifact.no_artifact")
            }
            outro => panic!("{perfil:?}: {outro:?}"),
        }
    }
}

#[test]
fn fora_de_android_o_scan_pula() {
    let d = tempfile::tempdir().unwrap();
    let c = ctx_em(
        d.path(),
        vec![],
        Perfil::Producao,
        Visibilidade::Privada,
        vec![],
    );
    match rodar(AndroidArtifact::padrao(), c).estado {
        EstadoValidador::Pulado(m) => assert_eq!(m.chave(), "android-artifact.not_android"),
        outro => panic!("{outro:?}"),
    }
}

#[test]
fn registrado_em_todos_e_ativo() {
    use repoguard::validador::{Estado, esperado};
    assert_eq!(esperado(ID).unwrap().estado, Estado::Ativo);
    assert!(repoguard::conectores::todos().iter().any(|v| v.id() == ID));
}

// ---- Defasagem ----

use repoguard::conectores::android_artifact::versao::ler_default_config;

#[test]
fn default_config_le_literais_e_recusa_variavel() {
    let groovy = "android {\n  defaultConfig {\n    applicationId \"x\"\n    versionCode 8\n    versionName \"1.0.8\"\n  }\n  buildTypes { release { versionNameSuffix \"-r\" } }\n}\n";
    assert_eq!(
        ler_default_config(groovy),
        (Some(8), Some("1.0.8".to_string()))
    );
    let kts = "android {\n    defaultConfig {\n        versionCode = 12\n        versionName = \"2.1\"\n    }\n}\n";
    assert_eq!(ler_default_config(kts), (Some(12), Some("2.1".to_string())));
    let var = "android { defaultConfig { versionCode = libs.versions.code.get().toInt()\n versionName = \"$nome\" } }";
    assert_eq!(ler_default_config(var), (None, None));
    assert_eq!(ler_default_config("sem bloco"), (None, None));
    // Fora do defaultConfig não conta.
    assert_eq!(
        ler_default_config("versionCode 3\nandroid { defaultConfig { } }"),
        (None, None)
    );
}

fn projeto(versao_codigo: &str) -> (tempfile::TempDir, Vec<String>) {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("app")).unwrap();
    std::fs::write(
        d.path().join("app/build.gradle"),
        format!("plugins {{ id 'com.android.application' }}\nandroid {{\n  defaultConfig {{\n    {versao_codigo}\n  }}\n}}\n"),
    )
    .unwrap();
    (d, vec!["app/build.gradle".to_string()])
}

fn rodar_com_codigo(versao_codigo: &str) -> ResultadoValidador {
    let (d, arquivos) = projeto(versao_codigo);
    let c = ctx_em(
        d.path(),
        arquivos,
        Perfil::Padrao,
        Visibilidade::Privada,
        vec![Stack::Android],
    );
    let e = gravar(
        d.path(),
        "app.apk",
        &apk(&manifesto(None, Some(false)), "Loja", false, true),
    );
    let (v, _) = verificador(ResultadoApksigner::Verificado);
    rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c)
}

#[test]
fn artefato_com_versao_menor_que_a_do_codigo_esta_defasado() {
    let r = rodar_com_codigo("versionCode 8\n    versionName \"1.0.8\"");
    assert_eq!(regras(&r), ["android-artifact.outdated"]);
    let r = rodar_com_codigo("versionCode 7\n    versionName \"1.0.7\"");
    assert!(r.criticas.is_empty(), "{:?}", r.criticas);
    assert!(r.cobertura.fora.is_empty(), "{:?}", r.cobertura.fora);
}

#[test]
fn versao_desconhecida_no_codigo_vira_nota_e_nao_critica() {
    let r = rodar_com_codigo("versionCode = rootProject.ext.codigo");
    assert!(r.criticas.is_empty(), "{:?}", r.criticas);
    assert!(r.nao_verificados.is_empty(), "{:?}", r.nao_verificados);
    assert_eq!(r.cobertura.fora.len(), 1);
    assert_eq!(
        r.cobertura.fora[0].motivo.chave(),
        "android-artifact.code_version_unknown"
    );
}

// ---- GitHub: último Release, Releases antigos em público, download com limites ----

use repoguard::conectores::android_artifact::releases::{DonoDaArea, FonteGithub};
use repoguard::conectores::github::alvo::Alvo;
use repoguard::conectores::github::http::{
    ClienteHttp, ErroDownload, ErroHttp, Resposta, Token, destino_permitido,
};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

#[derive(Default)]
struct Falso {
    json: HashMap<String, (u16, serde_json::Value)>,
    assets: HashMap<String, Vec<u8>>,
    pedidos: Mutex<Vec<String>>,
    destinos: Mutex<Vec<PathBuf>>,
}

impl Falso {
    fn com(mut self, caminho: &str, status: u16, v: serde_json::Value) -> Self {
        self.json.insert(caminho.to_string(), (status, v));
        self
    }
    fn asset(mut self, id: u64, bytes: Vec<u8>) -> Self {
        self.assets
            .insert(format!("/repos/dono/app/releases/assets/{id}"), bytes);
        self
    }
    fn pediu(&self, prefixo: &str) -> bool {
        self.pedidos
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.starts_with(prefixo))
    }
}

impl ClienteHttp for Falso {
    fn get(&self, caminho: &str, _t: Option<&Token>) -> Result<Resposta, ErroHttp> {
        self.pedidos.lock().unwrap().push(caminho.to_string());
        let (status, v) = self
            .json
            .get(caminho)
            .cloned()
            .unwrap_or((404, serde_json::json!({"message": "Not Found"})));
        Ok(Resposta {
            status,
            corpo: v.to_string(),
            ..Default::default()
        })
    }

    fn baixar(
        &self,
        caminho: &str,
        _t: Option<&Token>,
        destino: &Path,
        limite: u64,
        _cancelar: &AtomicBool,
    ) -> Result<u64, ErroDownload> {
        self.pedidos.lock().unwrap().push(caminho.to_string());
        self.destinos.lock().unwrap().push(destino.to_path_buf());
        let b = self.assets.get(caminho).ok_or(ErroDownload::Status(404))?;
        if b.len() as u64 > limite {
            return Err(ErroDownload::AcimaDoLimite);
        }
        std::fs::write(destino, b).map_err(|_| ErroDownload::Gravacao)?;
        Ok(b.len() as u64)
    }
}

fn release(id: u64, tag: &str, assets: &[(u64, &str, u64)]) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "tag_name": tag,
        "draft": false,
        "published_at": "2026-01-02T10:00:00Z",
        "assets": assets
            .iter()
            .map(|(i, n, s)| serde_json::json!({"id": i, "name": n, "size": s}))
            .collect::<Vec<_>>(),
    })
}

fn fonte(f: Arc<Falso>, area: &DonoDaArea) -> FonteGithub {
    FonteGithub {
        alvo: Alvo::ler("dono/app").unwrap(),
        cliente: f,
        token: None,
        area: Some(area.area()),
    }
}

fn base() -> Falso {
    Falso::default().com("/repos/dono/app", 200, serde_json::json!({"id": 1}))
}

fn rodar_github(f: Arc<Falso>, perfil: Perfil, vis: Visibilidade) -> ResultadoValidador {
    let d = tempfile::tempdir().unwrap();
    let c = ctx_em(d.path(), vec![], perfil, vis, vec![Stack::Android]);
    let (v, _) = verificador(ResultadoApksigner::Verificado);
    // `padrao()` exige a stack Android, que o contexto tem.
    // A pasta dos downloads é do "orquestrador" (este teste): some quando `area` é solto.
    let area = DonoDaArea::criar().unwrap();
    let a = AndroidArtifact::padrao()
        .com_github(fonte(f, &area))
        .com_verificador(v);
    let r = rodar(a, c);
    drop(area);
    r
}

#[test]
fn ultimo_release_com_apk_de_debug_e_baixado_lido_e_apagado() {
    let bytes = apk(
        &manifesto(Some(true), Some(false)),
        "Android Debug",
        false,
        true,
    );
    let f = Arc::new(
        base()
            .com(
                "/repos/dono/app/releases/latest",
                200,
                release(
                    10,
                    "v1.0.7",
                    &[
                        (77, "app-release.apk", bytes.len() as u64),
                        (78, "notas.txt", 3),
                    ],
                ),
            )
            .asset(77, bytes),
    );
    let r = rodar_github(Arc::clone(&f), Perfil::Padrao, Visibilidade::Privada);
    assert_eq!(
        regras(&r),
        [
            "android-artifact.debug-certificate",
            "android-artifact.debuggable"
        ]
    );
    assert!(
        r.criticas
            .iter()
            .all(|c| c.local.arquivo.as_deref() == Some("v1.0.7/app-release.apk"))
    );
    // Privado: só o último Release; nenhuma listagem dos antigos.
    assert!(!f.pediu("/repos/dono/app/releases?"));
    // O nome temporário é numérico e o arquivo some no fim.
    let destinos = f.destinos.lock().unwrap().clone();
    assert_eq!(destinos.len(), 1);
    assert_eq!(destinos[0].file_name().unwrap(), "1.apk");
    assert!(!destinos[0].exists());
    assert!(!destinos[0].parent().unwrap().exists());
}

#[test]
fn publico_lista_os_releases_antigos_inseguros() {
    let limpo = apk(&manifesto(None, Some(false)), "Loja", false, true);
    let debug = apk(
        &manifesto(Some(true), Some(false)),
        "Android Debug",
        false,
        true,
    );
    let ultimo = release(30, "v3", &[(1, "app.apk", limpo.len() as u64)]);
    let f = Arc::new(
        base()
            .com("/repos/dono/app/releases/latest", 200, ultimo.clone())
            .com(
                "/repos/dono/app/releases?per_page=20",
                200,
                serde_json::json!([
                    ultimo,
                    release(20, "v2", &[(2, "app.apk", limpo.len() as u64)]),
                    release(10, "v1", &[(3, "app-debug.apk", debug.len() as u64)]),
                    {"id": 5, "tag_name": "rascunho", "draft": true, "assets": []},
                ]),
            )
            .asset(1, limpo.clone())
            .asset(2, limpo)
            .asset(3, debug),
    );
    let r = rodar_github(Arc::clone(&f), Perfil::Padrao, Visibilidade::Publica);
    assert_eq!(regras(&r), ["android-artifact.insecure-old-release"]);
    let c = &r.criticas[0];
    assert_eq!(c.local.arquivo.as_deref(), Some("v1"));
    let ev = c.evidencia.em(repoguard::i18n::Idioma::En);
    assert!(
        ev.contains("debuggable")
            && ev.contains("CN=Android Debug")
            && ev.contains("app-debug.apk"),
        "{ev}"
    );
    // Argumentos na ordem certa: a tag no começo, os assets no fim.
    assert!(
        ev.starts_with("Release v1: ") && ev.ends_with("app-debug.apk"),
        "{ev}"
    );
    assert_eq!(r.cobertura.itens_varridos, 3);
}

#[test]
fn em_privado_a_regra_publica_nao_aparece() {
    let debug = apk(
        &manifesto(Some(true), Some(false)),
        "Android Debug",
        false,
        true,
    );
    let f = Arc::new(
        base()
            .com(
                "/repos/dono/app/releases/latest",
                200,
                release(1, "v1", &[]),
            )
            .com(
                "/repos/dono/app/releases?per_page=20",
                200,
                serde_json::json!([release(0, "v0", &[(3, "a.apk", 10)])]),
            )
            .asset(3, debug),
    );
    let r = rodar_github(Arc::clone(&f), Perfil::Padrao, Visibilidade::Privada);
    assert!(
        matches!(r.estado, EstadoValidador::Pulado(_)),
        "{:?}",
        r.estado
    );
    assert!(!f.pediu("/repos/dono/app/releases?"));
}

#[test]
fn sem_release_ou_sem_asset_segue_a_regra_de_perfil() {
    let f = Arc::new(base());
    match rodar_github(Arc::clone(&f), Perfil::Padrao, Visibilidade::Privada).estado {
        EstadoValidador::Pulado(m) => assert_eq!(m.chave(), "android-artifact.no_release"),
        outro => panic!("{outro:?}"),
    }
    match rodar_github(f, Perfil::Producao, Visibilidade::Privada).estado {
        EstadoValidador::NaoVerificado(nv) => {
            assert_eq!(nv.motivo.chave(), "android-artifact.no_release")
        }
        outro => panic!("{outro:?}"),
    }
    let f = Arc::new(base().com(
        "/repos/dono/app/releases/latest",
        200,
        release(1, "v1", &[(9, "x.zip", 1)]),
    ));
    match rodar_github(f, Perfil::Producao, Visibilidade::Privada).estado {
        EstadoValidador::NaoVerificado(nv) => {
            assert_eq!(nv.motivo.chave(), "android-artifact.no_asset")
        }
        outro => panic!("{outro:?}"),
    }
}

#[test]
fn repositorio_ilegivel_e_nao_verificado_inteiro_em_qualquer_perfil() {
    let f = Arc::new(Falso::default());
    match rodar_github(f, Perfil::Poc, Visibilidade::Privada).estado {
        EstadoValidador::NaoVerificado(nv) => {
            assert_eq!(nv.motivo.chave(), "android-artifact.releases_unreadable")
        }
        outro => panic!("{outro:?}"),
    }
}

#[test]
fn asset_grande_demais_nao_e_baixado() {
    let f = Arc::new(base().com(
        "/repos/dono/app/releases/latest",
        200,
        release(1, "v1", &[(5, "enorme.apk", 400 << 20)]),
    ));
    let r = rodar_github(Arc::clone(&f), Perfil::Padrao, Visibilidade::Privada);
    assert!(!f.pediu("/repos/dono/app/releases/assets/"));
    assert!(
        matches!(r.estado, EstadoValidador::NaoVerificado(_)),
        "{:?}",
        r.estado
    );
    assert_eq!(codigos_nv(&r), ["android-artifact.too_large"]);
}

#[test]
fn download_que_falha_vira_nao_verificado_parcial() {
    let ok = apk(&manifesto(None, Some(false)), "Loja", false, true);
    let f = Arc::new(
        base()
            .com(
                "/repos/dono/app/releases/latest",
                200,
                release(1, "v1", &[(5, "a.apk", ok.len() as u64), (6, "b.aab", 10)]),
            )
            .asset(5, ok),
    );
    let r = rodar_github(f, Perfil::Padrao, Visibilidade::Privada);
    assert_eq!(r.estado, EstadoValidador::Ok);
    assert_eq!(codigos_nv(&r), ["android-artifact.download_failed"]);
}

#[test]
fn redirecionamento_so_para_hosts_de_download_do_github() {
    assert!(destino_permitido(
        "https://objects.githubusercontent.com/github-production-release-asset/1?x=1"
    ));
    assert!(destino_permitido(
        "https://release-assets.githubusercontent.com/a"
    ));
    assert!(!destino_permitido("http://objects.githubusercontent.com/a"));
    assert!(!destino_permitido(
        "https://objects.githubusercontent.com.evil.example/a"
    ));
    // Credencial embutida na URL (`usuario` + `@` + host) nunca passa.
    let com_usuario = format!("https://usuario{}objects.githubusercontent.com/a", '@');
    assert!(!destino_permitido(&com_usuario));
    assert!(!destino_permitido(
        "https://objects.githubusercontent.com:8443/a"
    ));
    assert!(!destino_permitido(
        "https://example.com/objects.githubusercontent.com"
    ));
}

// ---- apksigner ----

use repoguard::conectores::android_artifact::apksigner::{Comando, procurar};
use std::ffi::OsString;

fn vars(pares: Vec<(&'static str, OsString)>) -> impl Fn(&str) -> Option<OsString> {
    move |n: &str| pares.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone())
}

#[test]
fn apksigner_no_path_absoluto_e_no_build_tools_mais_novo() {
    let d = tempfile::tempdir().unwrap();
    let bin = d.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("apksigner"), b"#!/bin/sh\n").unwrap();
    let path = std::env::join_paths([&bin]).unwrap();
    assert_eq!(
        procurar(&vars(vec![("PATH", path)]), false),
        Some(Comando::Direto(bin.join("apksigner")))
    );
    // Entrada relativa do PATH nunca conta.
    let rel = std::env::join_paths([Path::new("bin")]).unwrap();
    assert_eq!(procurar(&vars(vec![("PATH", rel)]), false), None);
    // build-tools: a maior versão vence.
    let sdk = d.path().join("sdk");
    for v in ["30.0.3", "34.0.0", "9.0.0"] {
        let p = sdk.join("build-tools").join(v);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("apksigner"), b"").unwrap();
    }
    assert_eq!(
        procurar(&vars(vec![("ANDROID_HOME", sdk.clone().into())]), false),
        Some(Comando::Direto(sdk.join("build-tools/34.0.0/apksigner")))
    );
}

#[test]
fn no_windows_o_bat_vira_java_jar_e_sem_java_fica_ausente() {
    let d = tempfile::tempdir().unwrap();
    let bt = d.path().join("sdk/build-tools/35.0.0");
    std::fs::create_dir_all(bt.join("lib")).unwrap();
    std::fs::write(bt.join("apksigner.bat"), b"@echo off\n").unwrap();
    std::fs::write(bt.join("lib/apksigner.jar"), b"PK").unwrap();
    let sdk: OsString = d.path().join("sdk").into();
    assert_eq!(
        procurar(&vars(vec![("ANDROID_HOME", sdk.clone())]), true),
        None
    );
    let java = d.path().join("jdk");
    std::fs::create_dir_all(java.join("bin")).unwrap();
    std::fs::write(java.join("bin/java.exe"), b"").unwrap();
    assert_eq!(
        procurar(
            &vars(vec![
                ("ANDROID_HOME", sdk),
                ("JAVA_HOME", java.clone().into())
            ]),
            true
        ),
        Some(Comando::Jar {
            java: java.join("bin").join("java.exe"),
            jar: bt.join("lib").join("apksigner.jar"),
        })
    );
}

// ---- Regressões da revisão final (C1, C2, I1 a I5, M1, M4) ----

use repoguard::i18n::{Idioma, t};

fn textos_nv(r: &ResultadoValidador) -> Vec<String> {
    r.nao_verificados
        .iter()
        .map(|n| t(Idioma::En, &n.motivo))
        .collect()
}

fn evidencia(r: &ResultadoValidador, regra: &str) -> String {
    r.criticas
        .iter()
        .find(|c| c.regra == regra)
        .map(|c| c.evidencia.em(Idioma::En))
        .unwrap_or_default()
}

/// C1: o APK da revisão (240 KB, 10 mil offsets para a mesma string de 100 mil unidades) termina
/// rápido: as strings só são decodificadas quando usadas.
#[test]
fn c1_pool_repetido_sem_uso_termina_rapido() {
    let ini = std::time::Instant::now();
    let m = axml_pool_repetido(10_000, 100_000, 0);
    assert!(m.len() < 260 << 10, "{}", m.len());
    let e = ler_axml(&m).unwrap();
    assert_eq!(&*e[0].nome, "manifest");
    assert!(ini.elapsed() < Duration::from_secs(5));
}

/// C1: o mesmo índice usado milhares de vezes é decodificado uma vez só (cabe no orçamento).
#[test]
fn c1_mesmo_indice_repetido_e_decodificado_uma_vez() {
    // 1 só índice longo (n = 1): 3000 atributos, nome e valor sempre o índice 1.
    let m = axml_pool_repetido(1, 100_000, 3000);
    let e = ler_axml(&m).unwrap();
    let a = &e[1].atributos;
    assert_eq!(a.len(), 1000);
    // Compartilhado, não copiado.
    let (n0, n1) = (&a[0].nome, &a[1].nome);
    assert!(std::sync::Arc::ptr_eq(n0, n1));
}

/// C1: índices distintos apontando para a mesma string longa passam do orçamento de 16 MiB e o
/// manifesto vira `not_verified` parcial, sem abortar e sem demora.
#[test]
fn c1_pool_repetido_usado_esbarra_no_orcamento() {
    let ini = std::time::Instant::now();
    let m = axml_pool_repetido(10_000, 100_000, 5_000);
    assert_eq!(
        ler_axml(&m).unwrap_err(),
        Falha::Limite("axml: decoded strings over budget")
    );
    // O APK inteiro, pelo validador.
    let z = com_bloco(
        zip(&[("AndroidManifest.xml", &m)]),
        &bloco(&[(ID_V2, valor_v2(&[certificado("Loja", "Loja")]))]),
    );
    assert!(z.len() < 400 << 10);
    let (d, c) = ctx(Perfil::Padrao);
    let e = gravar(d.path(), "pool.apk", &z);
    let (v, _) = verificador(ResultadoApksigner::Verificado);
    let r = rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c);
    assert!(
        textos_nv(&r)
            .iter()
            .any(|t| t.contains("manifest: axml: decoded strings over budget")),
        "{:?}",
        textos_nv(&r)
    );
    assert!(
        ini.elapsed() < Duration::from_secs(10),
        "{:?}",
        ini.elapsed()
    );
}

/// C2: bloco v2 sem certificado nunca fica `ok`; o `apksigner` é chamado mesmo assim.
#[test]
fn c2_bloco_sem_certificado_e_nao_verificado_e_chama_o_apksigner() {
    let z = apk_com_bloco(&manifesto(None, Some(false)), &[(ID_V2, valor_v2(&[]))]);
    for (resultado, chamadas_esperadas) in [
        (ResultadoApksigner::Ausente, 1),
        (ResultadoApksigner::Recusado(Some(1)), 1),
    ] {
        let (d, c) = ctx(Perfil::Producao);
        let e = gravar(d.path(), "vazio.apk", &z);
        let (v, n) = verificador(resultado.clone());
        let r = rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c);
        assert_eq!(n.load(Ordering::SeqCst), chamadas_esperadas);
        assert!(!r.nao_verificados.is_empty(), "{resultado:?}: {r:?}");
        assert!(
            textos_nv(&r)
                .iter()
                .any(|t| t.contains("v2 without certificate")),
            "{:?}",
            textos_nv(&r)
        );
        if let ResultadoApksigner::Recusado(_) = resultado {
            assert!(codigos_nv(&r).contains(&"android-artifact.apksigner_rejected"));
        }
    }
}

/// C2: v1 cujo PKCS#7 não tem certificado também é `not_verified`.
#[test]
fn c2_v1_sem_certificado_e_nao_verificado() {
    let axml_ = axml(&manifesto(None, Some(false)), false);
    let p7 = pkcs7(&[]);
    let z = zip(&[("AndroidManifest.xml", &axml_), ("META-INF/CERT.RSA", &p7)]);
    let (d, c) = ctx(Perfil::Producao);
    let e = gravar(d.path(), "v1.apk", &z);
    let (v, n) = verificador(ResultadoApksigner::Ausente);
    let r = rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c);
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert!(
        textos_nv(&r)
            .iter()
            .any(|t| t.contains("pkcs7: no certificate")),
        "{:?}",
        textos_nv(&r)
    );
}

fn rodar_apk(z: &[u8]) -> ResultadoValidador {
    let (d, c) = ctx(Perfil::Padrao);
    let e = gravar(d.path(), "app.apk", z);
    let (v, _) = verificador(ResultadoApksigner::Verificado);
    rodar(AndroidArtifact::de_arquivos(vec![e]).com_verificador(v), c)
}

/// I1: debug em qualquer esquema e em qualquer signatário; a evidência nomeia o esquema.
#[test]
fn i1_debug_em_qualquer_esquema_ou_signatario() {
    let dbg = certificado("Android Debug", "Android Debug");
    let rel = certificado("Loja", "Loja");
    let m = manifesto(None, Some(false));
    // [v2: debug, v3.1: release, v3: debug]
    let r = rodar_apk(&apk_com_bloco(
        &m,
        &[
            (ID_V2, valor_v2(std::slice::from_ref(&dbg))),
            (ID_V31, valor_v3(std::slice::from_ref(&rel))),
            (ID_V3, valor_v3(std::slice::from_ref(&dbg))),
        ],
    ));
    let ev = evidencia(&r, "android-artifact.debug-certificate");
    assert!(ev.contains("v2") && ev.contains("v3"), "{ev}");
    // [v2: debug, v3: release]
    let r = rodar_apk(&apk_com_bloco(
        &m,
        &[
            (ID_V2, valor_v2(std::slice::from_ref(&dbg))),
            (ID_V3, valor_v3(std::slice::from_ref(&rel))),
        ],
    ));
    let ev = evidencia(&r, "android-artifact.debug-certificate");
    assert!(ev.contains("in the v2 signature"), "{ev}");
    // v2 com signatários [release, debug]
    let r = rodar_apk(&apk_com_bloco(
        &m,
        &[(
            ID_V2,
            valor_v2_assinantes(&[std::slice::from_ref(&rel), std::slice::from_ref(&dbg)]),
        )],
    ));
    assert!(regras(&r).contains(&"android-artifact.debug-certificate".to_string()));
    // Só release em v2 e v3: nada.
    let r = rodar_apk(&apk_com_bloco(
        &m,
        &[
            (ID_V2, valor_v2(std::slice::from_ref(&rel))),
            (ID_V3, valor_v3(std::slice::from_ref(&rel))),
        ],
    ));
    assert!(r.criticas.is_empty(), "{:?}", regras(&r));
}

/// M2: um esquema corrompido vira falha própria mesmo quando outro foi lido.
#[test]
fn m2_esquema_corrompido_nao_some_quando_outro_e_lido() {
    let rel = certificado("Loja", "Loja");
    let mut v2_ruim = valor_v2(std::slice::from_ref(&rel));
    v2_ruim[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    let z = apk_com_bloco(
        &manifesto(None, Some(false)),
        &[(ID_V2, v2_ruim), (ID_V3, valor_v3(&[rel]))],
    );
    let r = rodar_apk(&z);
    assert!(
        textos_nv(&r).iter().any(|t| t.contains("signing block")),
        "{:?}",
        textos_nv(&r)
    );
}

/// I2: uma isca `debuggable=false` sem id de recurso não encobre o `android:debuggable=true`
/// verdadeiro, no APK e no AAB.
#[test]
fn i2_isca_sem_id_nao_encobre_o_atributo_verdadeiro() {
    let m = el(
        "manifest",
        vec![("versionCode", V::I(7))],
        vec![el(
            "application",
            vec![
                ("~debuggable", V::B(false)),
                ("debuggable", V::B(true)),
                ("~allowBackup", V::B(false)),
                ("allowBackup", V::B(true)),
            ],
            vec![],
        )],
    );
    let apk_m = manifesto_de(&ler_axml(&axml(&m, false)).unwrap());
    assert_eq!(apk_m.debuggable, Campo::Valor(true));
    assert_eq!(apk_m.allow_backup, Campo::Valor(true));
    let aab_m = manifesto_de(&ler_xml_proto(&proto_manifesto(&m)).unwrap());
    assert_eq!(aab_m.debuggable, Campo::Valor(true));
    assert_eq!(aab_m.allow_backup, Campo::Valor(true));
    // Sem o verdadeiro, o nome vale (APK sem resource map).
    let so_isca = el(
        "manifest",
        vec![],
        vec![el("application", vec![("~debuggable", V::B(true))], vec![])],
    );
    let m2 = manifesto_de(&ler_axml(&axml(&so_isca, false)).unwrap());
    assert_eq!(m2.debuggable, Campo::Valor(true));
    // Pelo validador: a crítica aparece.
    let z = com_bloco(
        zip(&[("AndroidManifest.xml", &axml(&m, false))]),
        &bloco(&[(ID_V2, valor_v2(&[certificado("Loja", "Loja")]))]),
    );
    assert!(regras(&rodar_apk(&z)).contains(&"android-artifact.debuggable".to_string()));
}

/// M1: CN em UniversalString é decodificado.
#[test]
fn m1_cn_em_universal_string() {
    let mut cn = vec![];
    for ch in "Android Debug".chars() {
        cn.extend((ch as u32).to_be_bytes());
    }
    let atributo = der(
        0x31,
        &der(
            0x30,
            &[der(0x06, &[0x55, 0x04, 0x03]), der(0x1c, &cn)].concat(),
        ),
    );
    let nome_ = der(0x30, &atributo);
    let alg = der(
        0x30,
        &der(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
        ),
    );
    let validade = der(
        0x30,
        &[der(0x17, b"200101000000Z"), der(0x17, b"500101000000Z")].concat(),
    );
    let tbs = der(
        0x30,
        &[
            der(0xa0, &der(0x02, &[2])),
            der(0x02, &[1]),
            alg.clone(),
            nome_.clone(),
            validade,
            nome_,
            der(0x30, &[alg.clone(), der(0x03, &[0, 1])].concat()),
        ]
        .concat(),
    );
    let cert = der(0x30, &[tbs, alg, der(0x03, &[0, 9])].concat());
    assert!(ler_certificado(&cert).unwrap().e_debug());
}

/// M4: `<application>` de outra raiz não conta.
#[test]
fn m4_so_a_arvore_do_manifest() {
    let a = el("manifest", vec![], vec![]);
    let b = el(
        "outra",
        vec![],
        vec![el("application", vec![("debuggable", V::B(true))], vec![])],
    );
    let mut elementos = ler_axml(&axml(&a, false)).unwrap();
    elementos.extend(ler_axml(&axml(&b, false)).unwrap());
    assert_eq!(manifesto_de(&elementos).debuggable, Campo::Ausente);
}

/// I3: em público, o último Release sem APK/AAB não apaga os antigos inseguros.
#[test]
fn i3_publico_ultimo_sem_artefato_mantem_os_antigos() {
    let debug = apk(
        &manifesto(Some(true), Some(false)),
        "Android Debug",
        false,
        true,
    );
    let ultimo = serde_json::json!({
        "id": 30, "tag_name": "v3", "draft": false,
        "assets": [{"id": 9, "name": "notas.txt", "size": 3}]
    });
    for perfil in [Perfil::Padrao, Perfil::Producao] {
        let f = Arc::new(
            base()
                .com("/repos/dono/app/releases/latest", 200, ultimo.clone())
                .com(
                    "/repos/dono/app/releases?per_page=20",
                    200,
                    serde_json::json!([
                        ultimo.clone(),
                        release(10, "v1", &[(3, "app-debug.apk", debug.len() as u64)]),
                    ]),
                )
                .asset(3, debug.clone()),
        );
        let r = rodar_github(f, perfil, Visibilidade::Publica);
        assert_eq!(
            regras(&r),
            ["android-artifact.insecure-old-release"],
            "{perfil:?}: {:?}",
            r.estado
        );
    }
}

/// I3: sem "latest" (só pré-releases), a lista é lida em público.
#[test]
fn i3_publico_sem_latest_le_a_lista() {
    let debug = apk(
        &manifesto(Some(true), Some(false)),
        "Android Debug",
        false,
        true,
    );
    let mut pre = release(5, "v0.1-beta", &[(4, "app.apk", debug.len() as u64)]);
    pre["prerelease"] = serde_json::json!(true);
    let f = Arc::new(
        base()
            .com(
                "/repos/dono/app/releases?per_page=20",
                200,
                serde_json::json!([pre]),
            )
            .asset(4, debug),
    );
    let r = rodar_github(Arc::clone(&f), Perfil::Producao, Visibilidade::Publica);
    assert!(f.pediu("/repos/dono/app/releases?"));
    assert_eq!(regras(&r), ["android-artifact.insecure-old-release"]);
    // Em privado continua só o último: sem "latest", a regra de perfil.
    let r = rodar_github(Arc::clone(&f), Perfil::Padrao, Visibilidade::Privada);
    match r.estado {
        EstadoValidador::Pulado(m) => assert_eq!(m.chave(), "android-artifact.no_release"),
        outro => panic!("{outro:?}"),
    }
}

/// I4: um download lento que passa do tempo-limite do validador: o orquestrador liga a parada e apaga a
/// pasta, e o download para no próximo pedaço.
#[test]
fn i4_pasta_some_quando_o_validador_estoura_o_tempo() {
    struct Lento {
        base: Falso,
        destinos: Mutex<Vec<PathBuf>>,
        parou: Arc<AtomicBool>,
    }
    impl ClienteHttp for Lento {
        fn get(&self, c: &str, t: Option<&Token>) -> Result<Resposta, ErroHttp> {
            self.base.get(c, t)
        }
        fn baixar(
            &self,
            _caminho: &str,
            _t: Option<&Token>,
            destino: &Path,
            _limite: u64,
            cancelar: &AtomicBool,
        ) -> Result<u64, ErroDownload> {
            self.destinos.lock().unwrap().push(destino.to_path_buf());
            std::fs::write(destino, b"PK parcial").map_err(|_| ErroDownload::Gravacao)?;
            // "Pedaços" lentos: confere a parada entre eles.
            for _ in 0..200 {
                if cancelar.load(Ordering::Relaxed) {
                    self.parou.store(true, Ordering::Relaxed);
                    return Err(ErroDownload::Cancelado);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(10)
        }
    }
    let parou = Arc::new(AtomicBool::new(false));
    let lento = Arc::new(Lento {
        base: base().com(
            "/repos/dono/app/releases/latest",
            200,
            release(1, "v1", &[(7, "app.apk", 10)]),
        ),
        destinos: Mutex::new(vec![]),
        parou: Arc::clone(&parou),
    });
    let d = tempfile::tempdir().unwrap();
    let c = ctx_em(
        d.path(),
        vec![],
        Perfil::Padrao,
        Visibilidade::Privada,
        vec![Stack::Android],
    );
    let area = DonoDaArea::criar().unwrap();
    let pasta = area.area().pasta;
    let fonte = FonteGithub {
        alvo: Alvo::ler("dono/app").unwrap(),
        cliente: lento.clone(),
        token: None,
        area: Some(area.area()),
    };
    let r = executar_todos(
        vec![Box::new(AndroidArtifact::padrao().com_github(fonte)) as Box<dyn Validador>],
        c,
        Duration::from_millis(300),
    );
    assert!(matches!(r[0].estado, EstadoValidador::NaoVerificado(_)));
    assert!(pasta.exists());
    drop(area);
    assert!(!pasta.exists(), "a pasta dos downloads ficou: {pasta:?}");
    let ini = std::time::Instant::now();
    while !parou.load(Ordering::Relaxed) && ini.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(parou.load(Ordering::Relaxed), "o download não parou");
    assert_eq!(lento.destinos.lock().unwrap().len(), 1);
}

// ---- Segunda revisão (R1, R2) ----

/// R1: o manifesto da revisão (2,27 MB, 40 pools) é recusado logo no segundo pool: o orçamento de
/// decodificação é do manifesto inteiro, e um segundo pool é malformado.
#[test]
fn r1_varios_pools_sao_recusados_rapido() {
    let m = axml_varios_pools(40, 1024, 16_000);
    assert!(m.len() > 2_000_000, "{}", m.len());
    let ini = std::time::Instant::now();
    assert_eq!(
        ler_axml(&m).unwrap_err(),
        Falha::Malformado("axml: more than one string pool")
    );
    let leitura = ini.elapsed();
    assert!(leitura < Duration::from_millis(200), "{leitura:?}");
    // Pelo validador, com o APK montado antes de medir o tempo.
    let z = com_bloco(
        zip(&[("AndroidManifest.xml", &m)]),
        &bloco(&[(ID_V2, valor_v2(&[certificado("Loja", "Loja")]))]),
    );
    let ini = std::time::Instant::now();
    let r = rodar_apk(&z);
    assert!(
        textos_nv(&r)
            .iter()
            .any(|t| t.contains("manifest: axml: more than one string pool")),
        "{:?}",
        textos_nv(&r)
    );
    assert!(
        ini.elapsed() < Duration::from_secs(2),
        "{:?}",
        ini.elapsed()
    );
    // Um pool só continua valendo.
    assert!(ler_axml(&axml_varios_pools(1, 16, 100)).is_ok());
}

/// R2: a pasta que não pôde ser apagada vira aviso com o caminho, nunca some calada.
#[cfg(windows)]
#[test]
fn r2_pasta_presa_vira_aviso_com_o_caminho() {
    use repoguard::conectores::android_artifact::releases::encerrar_area;
    use std::os::windows::fs::OpenOptionsExt;
    let dono = DonoDaArea::criar().unwrap().com_tentativas(3);
    let pasta = dono.area().pasta;
    let arquivo = pasta.join("1.apk");
    std::fs::write(&arquivo, b"PK").unwrap();
    // Sem compartilhar nada: como um processo que ainda segura o arquivo.
    let preso = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&arquivo)
        .unwrap();
    let aviso = encerrar_area(Some(dono)).expect("a pasta presa precisa gerar aviso");
    let texto_aviso = t(Idioma::En, &aviso);
    let nome = pasta.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        texto_aviso.contains(&format!("<TEMP>/{nome}/")),
        "{texto_aviso}"
    );
    // Nem a pasta temporária do sistema nem a pasta pessoal aparecem.
    let temp = std::env::temp_dir();
    let temp = temp.to_string_lossy();
    let temp = temp.trim_end_matches(['\\', '/']);
    assert!(!texto_aviso.contains(temp), "{texto_aviso}");
    assert!(!texto_aviso.contains(&*pasta.parent().unwrap().to_string_lossy()));
    drop(preso);
    std::fs::remove_dir_all(&pasta).unwrap();
    // Sem nada preso, nenhum aviso.
    assert!(encerrar_area(Some(DonoDaArea::criar().unwrap())).is_none());
    assert!(encerrar_area(None).is_none());
}

/// R2: o `apksigner` que acaba deixando o arquivo preso por um instante: o validador tenta de novo e o
/// arquivo baixado some.
#[cfg(windows)]
#[test]
fn r2_arquivo_preso_depois_do_apksigner_e_apagado_com_novas_tentativas() {
    use std::os::windows::fs::OpenOptionsExt;
    let bytes = apk(&manifesto(None, Some(false)), "Loja", false, true);
    let f = Arc::new(
        base()
            .com(
                "/repos/dono/app/releases/latest",
                200,
                release(1, "v1", &[(7, "app.apk", bytes.len() as u64)]),
            )
            .asset(7, bytes),
    );
    let v: Verificador = Arc::new(|apk: &Path| {
        let preso = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(apk)
            .unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(preso);
        });
        ResultadoApksigner::Verificado
    });
    let d = tempfile::tempdir().unwrap();
    let c = ctx_em(
        d.path(),
        vec![],
        Perfil::Padrao,
        Visibilidade::Privada,
        vec![Stack::Android],
    );
    let dono = DonoDaArea::criar().unwrap();
    let a = AndroidArtifact::padrao()
        .com_github(fonte(Arc::clone(&f), &dono))
        .com_verificador(v);
    let r = rodar(a, c);
    assert_eq!(r.estado, EstadoValidador::Ok, "{r:?}");
    let destino = f.destinos.lock().unwrap()[0].clone();
    assert!(!destino.exists(), "o arquivo baixado ficou: {destino:?}");
    assert!(dono.encerrar().is_none());
}
