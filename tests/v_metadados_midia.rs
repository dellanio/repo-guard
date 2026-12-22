//! Validador `metadata` sobre vídeos, áudios, HEIF/AVIF e arquivos grandes, montados aqui.

mod comum;

use comum::RepoTeste;
use comum::midia::*;
use repoguard::conectores::Metadados;
use repoguard::conectores::metadados::formatos::{
    Achado, Falha, Formato, Tipo, formato, ler, ler_fluxo, ler_parcial,
};
use repoguard::config::ConfigProjeto;
use repoguard::escopo::montar_escopo;
use repoguard::modelo::{Perfil, Visibilidade};
use repoguard::stack;
use repoguard::validador::{Contexto, SaidaValidador, Validador};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};

const GPS: &str = "-23.5505-046.6333+760.000/";
const CHAVE_GPS: &str = "com.apple.quicktime.location.ISO6709";

fn lido(nome: &str, bytes: &[u8]) -> Result<Vec<Achado>, Falha> {
    ler(formato(nome).expect("formato conhecido"), bytes)
}

fn tipos(nome: &str, bytes: &[u8]) -> BTreeSet<Tipo> {
    lido(nome, bytes).unwrap().iter().map(|a| a.tipo).collect()
}

fn so(t: &[Tipo]) -> BTreeSet<Tipo> {
    t.iter().copied().collect()
}

fn xmp(corpo: &str) -> String {
    format!(
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF><rdf:Description>{corpo}</rdf:Description></rdf:RDF></x:xmpmeta>"
    )
}

fn xmp_autor() -> String {
    xmp("<dc:creator><rdf:Seq><rdf:li>Pessoa Exemplo</rdf:li></rdf:Seq></dc:creator>")
}

/// TIFF little-endian só com a tag Artist.
fn tiff_autor() -> Vec<u8> {
    let mut t = b"II*\0".to_vec();
    t.extend(8u32.to_le_bytes());
    t.extend(1u16.to_le_bytes());
    t.extend(0x013Bu16.to_le_bytes());
    t.extend(2u16.to_le_bytes());
    t.extend(7u32.to_le_bytes());
    t.extend(26u32.to_le_bytes());
    t.extend(0u32.to_le_bytes());
    t.extend(b"Pessoa\0");
    t
}

fn video_com_gps() -> Vec<u8> {
    video(&[pai(b"udta", &[texto_udta(b"\xA9xyz", GPS)])])
}

fn contexto(r: &RepoTeste) -> Contexto {
    let escopo = montar_escopo(r.caminho(), &[]).unwrap();
    Contexto {
        stacks: stack::detectar(&escopo),
        escopo,
        perfil: Perfil::Padrao,
        visibilidade: Visibilidade::Privada,
        config: ConfigProjeto::default(),
        denylist: None,
    }
}

fn rodar(r: &RepoTeste) -> SaidaValidador {
    Metadados.executar(&contexto(r)).unwrap()
}

fn motivos(s: &SaidaValidador) -> Vec<(String, &'static str)> {
    s.cobertura
        .fora
        .iter()
        .map(|f| (format!("{:?}", f.o_que), f.motivo.chave()))
        .collect()
}

#[test]
fn extensoes_de_midia() {
    for (nome, f) in [
        ("a.mp4", Formato::Video),
        ("a.M4V", Formato::Video),
        ("a.mov", Formato::Video),
        ("a.m4a", Formato::Audio),
        ("a.heic", Formato::Heif),
        ("a.heif", Formato::Heif),
        ("a.avif", Formato::Heif),
    ] {
        assert_eq!(formato(nome), Some(f), "{nome}");
        assert_eq!(f.limite(), 100 * 1024 * 1024);
    }
    assert_eq!(Formato::Png.limite(), 5 * 1024 * 1024);
}

#[test]
fn mp4_gps() {
    let classico = video_com_gps();
    assert_eq!(tipos("a.mp4", &classico), so(&[Tipo::Gps]));
    let chaves = video(&[meta_chaves(&[(CHAVE_GPS, GPS)])]);
    assert_eq!(tipos("a.mp4", &chaves), so(&[Tipo::Gps]));
    let em_udta = video(&[pai(b"udta", &[meta_chaves(&[(CHAVE_GPS, GPS)])])]);
    assert_eq!(tipos("a.mp4", &em_udta), so(&[Tipo::Gps]));
    let na_trilha = video(&[pai(
        b"trak",
        &[pai(b"udta", &[texto_udta(b"\xA9xyz", GPS)])],
    )]);
    assert_eq!(tipos("a.mp4", &na_trilha), so(&[Tipo::Gps]));
}

#[test]
fn loci_e_coordenadas_nulas() {
    let loci = |lon: i32, lat: i32| {
        let mut d = vec![0, 0, 0, 0, 0x15, 0xC7];
        d.extend(b"Casa\0");
        d.push(0);
        d.extend(lon.to_be_bytes());
        d.extend(lat.to_be_bytes());
        d.extend([0, 1, 0, 0]);
        d.extend(b"earth\0\0");
        video(&[pai(b"udta", &[caixa(b"loci", &d)])])
    };
    assert_eq!(
        tipos("a.mp4", &loci(-46 << 16, -23 << 16)),
        so(&[Tipo::Gps])
    );
    assert_eq!(tipos("a.mp4", &loci(0, 0)), so(&[]));
    let zero = video(&[pai(
        b"udta",
        &[texto_udta(b"\xA9xyz", "+00.0000+000.0000+12.000/")],
    )]);
    assert_eq!(tipos("a.mp4", &zero), so(&[]));
}

#[test]
fn mov_autor_e_aparelho() {
    let chaves = video(&[meta_chaves(&[
        ("com.apple.quicktime.author", "Pessoa Exemplo"),
        ("com.apple.quicktime.make", "Marca"),
        ("com.apple.quicktime.model", "Modelo 1"),
    ])]);
    assert_eq!(tipos("a.mov", &chaves), so(&[Tipo::Autor, Tipo::Aparelho]));
    let classico = video(&[pai(
        b"udta",
        &[
            texto_udta(b"\xA9ART", "Pessoa"),
            texto_udta(b"\xA9aut", "Outra"),
            texto_udta(b"\xA9mak", "Marca"),
            texto_udta(b"\xA9mod", "Modelo"),
            vec![0; 4],
        ],
    )]);
    let a = lido("a.mov", &classico).unwrap();
    assert_eq!(a.iter().filter(|a| a.tipo == Tipo::Autor).count(), 2);
    assert_eq!(a.iter().filter(|a| a.tipo == Tipo::Aparelho).count(), 2);
    let itunes = video(&[pai(
        b"udta",
        &[meta_iso(&[pai(
            b"ilst",
            &[item(b"\xA9ART", "Pessoa"), item(b"\xA9mod", "Modelo")],
        )])],
    )]);
    assert_eq!(tipos("a.mp4", &itunes), so(&[Tipo::Autor, Tipo::Aparelho]));
}

#[test]
fn caminho_de_usuario_em_valor_de_metadado() {
    let caminho = ["/ho", "me/", "maria/video.mov"].concat();
    let v = video(&[pai(b"udta", &[texto_udta(b"\xA9cmt", &caminho)])]);
    assert_eq!(tipos("a.mp4", &v), so(&[Tipo::Caminho]));
    let v = video(&[meta_chaves(&[("com.exemplo.origem", &caminho)])]);
    assert_eq!(tipos("a.m4a", &v), so(&[Tipo::Caminho]));
}

#[test]
fn xmp_em_uuid() {
    let topo = [video(&[]), uuid_xmp(&xmp_autor())].concat();
    assert_eq!(tipos("a.mp4", &topo), so(&[Tipo::Autor]));
    let no_udta = video(&[pai(b"udta", &[caixa(b"XMP_", xmp_autor().as_bytes())])]);
    assert_eq!(tipos("a.mov", &no_udta), so(&[Tipo::Autor]));
}

#[test]
fn heic_e_avif_leem_exif_e_xmp() {
    for (nome, marca) in [
        ("a.heic", b"heic"),
        ("a.heif", b"mif1"),
        ("a.avif", b"avif"),
    ] {
        for metodo in [0, 1] {
            let exif = heif(marca, &[item_exif(&tiff_autor())], metodo);
            let a = lido(nome, &exif).unwrap();
            assert_eq!(a.len(), 1, "{nome} {metodo}");
            assert_eq!(
                (a[0].tipo, a[0].valor.as_slice()),
                (Tipo::Autor, &b"Pessoa"[..])
            );
            let gps = xmp("<exif:GPSLatitude>23,33.03S</exif:GPSLatitude>");
            let x = heif(marca, &[item_xmp(&gps)], metodo);
            assert_eq!(tipos(nome, &x), so(&[Tipo::Gps]), "{nome} {metodo}");
        }
    }
    // Dados em outro item (método 2): o leitor não segue.
    let outro = heif(b"heic", &[item_exif(&tiff_autor())], 2);
    assert_eq!(lido("a.heic", &outro), Err(Falha::NaoSuportado));
}

#[test]
fn m4a_nao_acusa_artista_mas_acusa_gps() {
    let udta = pai(
        b"udta",
        &[
            meta_iso(&[pai(
                b"ilst",
                &[item(b"\xA9ART", "Banda"), item(b"\xA9aut", "Autor")],
            )]),
            texto_udta(b"\xA9ART", "Banda"),
            texto_udta(b"\xA9xyz", GPS),
        ],
    );
    let a = [video(&[udta]), uuid_xmp(&xmp_autor())].concat();
    assert_eq!(tipos("a.m4a", &a), so(&[Tipo::Gps]));
    assert_eq!(tipos("a.mp4", &a), so(&[Tipo::Gps, Tipo::Autor]));
}

/// Arquivo virtual: começo, um miolo de zeros que não está na memória e o fim; conta o que é lido.
struct Contador {
    inicio: Vec<u8>,
    meio: u64,
    fim: Vec<u8>,
    pos: u64,
    lidos: u64,
}

impl Read for Contador {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let (a, m) = (self.inicio.len() as u64, self.meio);
        let total = a + m + self.fim.len() as u64;
        let mut n = 0;
        while n < buf.len() && self.pos < total {
            buf[n] = if self.pos < a {
                self.inicio[self.pos as usize]
            } else if self.pos < a + m {
                0
            } else {
                self.fim[(self.pos - a - m) as usize]
            };
            self.pos += 1;
            n += 1;
        }
        self.lidos += n as u64;
        Ok(n)
    }
}

impl Seek for Contador {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        let total = (self.inicio.len() + self.fim.len()) as u64 + self.meio;
        self.pos = match p {
            SeekFrom::Start(x) => x,
            SeekFrom::End(x) => total.saturating_add_signed(x),
            SeekFrom::Current(x) => self.pos.saturating_add_signed(x),
        };
        Ok(self.pos)
    }
}

#[test]
fn moov_no_fim_sem_ler_o_mdat() {
    let meio: u64 = 90_000_000;
    let mut inicio = ftyp(b"isom");
    inicio.extend((meio as u32 + 8).to_be_bytes());
    inicio.extend(b"mdat");
    let fim = pai(b"moov", &[pai(b"udta", &[texto_udta(b"\xA9xyz", GPS)])]);
    let total = (inicio.len() + fim.len()) as u64 + meio;
    let mut c = Contador {
        inicio,
        meio,
        fim,
        pos: 0,
        lidos: 0,
    };
    let a = ler_fluxo(Formato::Video, &mut c, total).unwrap();
    assert_eq!(a.len(), 1);
    assert!(c.lidos < 1 << 20, "{}", c.lidos);
}

#[test]
fn tamanho_64_bits_e_caixa_ate_o_fim() {
    let udta = pai(b"udta", &[texto_udta(b"\xA9xyz", GPS)]);
    let grande = [
        ftyp(b"isom"),
        caixa_64(b"mdat", &[1; 16]),
        caixa_64(b"moov", &udta),
    ]
    .concat();
    assert_eq!(tipos("a.mp4", &grande), so(&[Tipo::Gps]));
    let mut ate_o_fim = [ftyp(b"isom"), pai(b"moov", std::slice::from_ref(&udta))].concat();
    ate_o_fim.extend([0, 0, 0, 0]);
    ate_o_fim.extend(b"mdat");
    ate_o_fim.extend([7; 100]);
    assert_eq!(tipos("a.mp4", &ate_o_fim), so(&[Tipo::Gps]));
    let mut moov_ate_o_fim = [ftyp(b"isom"), vec![0; 4], b"moov".to_vec()].concat();
    moov_ate_o_fim.extend(&udta);
    assert_eq!(tipos("a.mp4", &moov_ate_o_fim), so(&[Tipo::Gps]));
    // Sobra curta ou zeros depois da última caixa são tolerados; QuickTime antigo não tem `ftyp`.
    for sobra in [vec![1, 2, 3], vec![0; 4096]] {
        let v = [video_com_gps(), sobra].concat();
        assert_eq!(tipos("a.mp4", &v), so(&[Tipo::Gps]));
    }
    let antigo = [caixa(b"wide", &[]), pai(b"moov", &[udta])].concat();
    assert_eq!(tipos("a.mov", &antigo), so(&[Tipo::Gps]));
}

#[test]
fn caixas_hostis_sao_malformadas() {
    let com = |cauda: Vec<u8>| [ftyp(b"isom"), cauda].concat();
    let curta = com(pai(b"moov", &[[&4u32.to_be_bytes()[..], b"udta"].concat()]));
    let curta_64 = com([&1u32.to_be_bytes()[..], b"moov", &8u64.to_be_bytes()].concat());
    let alem = com(pai(
        b"moov",
        &[[&100u32.to_be_bytes()[..], b"udta"].concat()],
    ));
    let alem_do_fim = com([&u32::MAX.to_be_bytes()[..], b"moov"].concat());
    let enorme = com([&1u32.to_be_bytes()[..], b"moov", &u64::MAX.to_be_bytes()].concat());
    for (nome, v) in [
        ("curta", curta),
        ("curta 64", curta_64),
        ("além do pai", alem),
        ("além do fim", alem_do_fim),
        ("enorme", enorme),
        ("texto", b"isto nao e um video".to_vec()),
        ("vazio", Vec::new()),
        ("sem moov nem ftyp", caixa(b"free", &[0; 8])),
        ("lixo antes do moov", com(vec![1, 2, 3])),
    ] {
        assert_eq!(lido("a.mp4", &v), Err(Falha::Malformado), "{nome}");
    }
    let mut fundo = caixa(b"udta", &[]);
    for _ in 0..6 {
        fundo = caixa(b"udta", &fundo);
    }
    let oito = com(caixa(b"moov", &fundo));
    assert!(lido("a.mp4", &oito).is_ok(), "8 níveis");
    let nove = com(pai(b"moov", &[caixa(b"udta", &fundo)]));
    assert_eq!(lido("a.mp4", &nove), Err(Falha::NaoSuportado), "9 níveis");
    let muitas = com(pai(b"moov", &[caixa(b"free", &[]).repeat(100_001)]));
    assert_eq!(lido("a.mp4", &muitas), Err(Falha::NaoSuportado));
    // Tamanho declarado maior que o arquivo real: falha, sem alocar o que foi declarado.
    let v = video_com_gps();
    let r = ler_fluxo(
        Formato::Video,
        std::io::Cursor::new(&v),
        v.len() as u64 + 100,
    );
    assert_eq!(r, Err(Falha::Malformado));
}

#[test]
fn iloc_hostil_nao_gira_sem_fim() {
    // 60.000 itens com 65.535 extents de zero bytes cada.
    let mut infe = vec![2, 0, 0, 0, 0, 1, 0, 0];
    infe.extend(b"Exif\0");
    let iinf = [vec![0, 0, 0, 0, 0, 1], caixa(b"infe", &infe)].concat();
    let mut iloc = vec![1, 0, 0, 0, 0, 0];
    iloc.extend(60_000u16.to_be_bytes());
    for _ in 0..60_000 {
        iloc.extend([0, 1, 0, 0, 0, 0, 0xFF, 0xFF]);
    }
    let v = [
        ftyp(b"heic"),
        meta_iso(&[caixa(b"iinf", &iinf), caixa(b"iloc", &iloc)]),
    ]
    .concat();
    let ini = std::time::Instant::now();
    assert!(lido("a.heic", &v).is_err());
    assert!(ini.elapsed().as_secs() < 5);
}

#[test]
fn video_de_20_mb_no_historico_e_lido() {
    let r = RepoTeste::novo();
    let mut v = [ftyp(b"isom"), caixa(b"mdat", &vec![0; 20 << 20])].concat();
    v.extend(pai(
        b"moov",
        &[meta_chaves(&[
            (CHAVE_GPS, GPS),
            ("com.apple.quicktime.model", "Modelo 1"),
        ])],
    ));
    r.escrever("v.mp4", &v);
    let na_arvore = {
        r.commit("com video");
        rodar(&r)
    };
    assert_eq!(na_arvore.criticas.len(), 2, "{:?}", na_arvore.criticas);
    assert!(na_arvore.nao_verificados.is_empty());
    r.remover("v.mp4");
    r.commit("sem video");
    let s = rodar(&r);
    assert!(s.nao_verificados.is_empty(), "{:?}", motivos(&s));
    let regras: BTreeSet<&str> = s.criticas.iter().map(|c| c.regra.as_str()).collect();
    assert_eq!(
        regras,
        ["metadata.author-serial-or-path", "metadata.gps"].into()
    );
    assert!(s.criticas.iter().all(|c| c.local.commit.is_some()));
}

#[test]
fn arquivo_acima_do_limite_do_formato() {
    let r = RepoTeste::novo();
    r.commit("vazio");
    let f = std::fs::File::create(r.caminho().join("v.mp4")).unwrap();
    f.set_len(100 * 1024 * 1024 + 1).unwrap();
    r.escrever("a.png", vec![0; (5 << 20) + 1]);
    let s = rodar(&r);
    let m = motivos(&s);
    assert_eq!(m.len(), 2, "{m:?}");
    assert!(m.iter().all(|(_, k)| *k == "coverage.too_large"), "{m:?}");
}

fn ponteiro(conteudo: &[u8]) -> String {
    let oid: String = Sha256::digest(conteudo)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!(
        "version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {}\n",
        conteudo.len()
    )
}

#[test]
fn ponteiro_lfs() {
    let real = video_com_gps();
    let r = RepoTeste::novo();
    r.escrever("v.mp4", ponteiro(&real));
    r.commit("ponteiro");
    // O arquivo real, baixado pelo `git lfs pull`, está na pasta: o ponteiro fica coberto.
    r.escrever("v.mp4", &real);
    let s = rodar(&r);
    assert!(s.nao_verificados.is_empty(), "{:?}", motivos(&s));
    assert_eq!(s.criticas.len(), 1);

    // Sem o arquivo (a pasta só tem o ponteiro): não verificado, e não "malformado".
    r.escrever("v.mp4", ponteiro(&real));
    let s = rodar(&r);
    let m = motivos(&s);
    assert!(!m.is_empty(), "{s:?}");
    assert!(m.iter().all(|(_, k)| *k == "metadata.lfs_pointer"), "{m:?}");
    assert_eq!(s.nao_verificados.len(), 1);
    assert_eq!(s.nao_verificados[0].motivo.chave(), "metadata.lfs_pointer");

    // Outro conteúdo do mesmo tamanho não cobre.
    let mut outro = real.clone();
    let n = outro.len();
    outro[n - 1] ^= 1;
    r.escrever("v.mp4", &outro);
    let s = rodar(&r);
    assert!(
        motivos(&s)
            .iter()
            .any(|(_, k)| *k == "metadata.lfs_pointer"),
        "{:?}",
        motivos(&s)
    );
}

#[test]
fn ponteiro_lfs_sem_conteudo_na_pasta() {
    let r = RepoTeste::novo();
    r.escrever("a.png", ponteiro(b"conteudo que nao foi baixado"));
    r.commit("ponteiro");
    r.escrever("b.mov", ponteiro(b"outro preparado"));
    r.git(&["add", "b.mov"]);
    let s = rodar(&r);
    let m = motivos(&s);
    // Na pasta: a.png e b.mov; no histórico: a.png.
    assert_eq!(m.len(), 3, "{m:?}");
    assert!(m.iter().all(|(_, k)| *k == "metadata.lfs_pointer"), "{m:?}");
}

#[test]
fn item_repetido_ou_sem_extent_e_malformado() {
    let infe = |tipo: &[u8]| {
        let mut d = vec![2, 0, 0, 0, 0, 1, 0, 0];
        d.extend(tipo);
        d.push(0);
        if tipo == b"mime" {
            d.extend(b"application/rdf+xml\0");
        }
        caixa(b"infe", &d)
    };
    // Um item (id 1) no `iloc` versão 1, sem base, com `n` extents de 4+4 bytes.
    let iloc = |n: u16| {
        let mut d = vec![1, 0, 0, 0, 0x44, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        d.extend(n.to_be_bytes());
        if n == 1 {
            d.extend([0, 0, 0, 0, 0, 0, 0, 4]);
        }
        caixa(b"iloc", &d)
    };
    let montar = |infes: &[Vec<u8>], iloc: Vec<u8>| {
        let n = [0, 0, 0, 0, 0, infes.len() as u8];
        let iinf = caixa(b"iinf", &[n.to_vec(), infes.concat()].concat());
        [ftyp(b"heic"), meta_iso(&[iinf, iloc])].concat()
    };
    // Dois itens com o mesmo número: um esconderia o outro.
    let repetido = montar(&[infe(b"Exif"), infe(b"mime")], iloc(1));
    assert_eq!(lido("a.heic", &repetido), Err(Falha::Malformado));
    let vazio = montar(&[infe(b"mime")], iloc(0));
    assert_eq!(lido("a.heic", &vazio), Err(Falha::Malformado));
}

/// Tipos achados e a falha, se o arquivo não foi lido inteiro.
fn parcial(nome: &str, bytes: &[u8]) -> (BTreeSet<Tipo>, Option<Falha>) {
    let f = formato(nome).expect("formato conhecido");
    let (a, falha) = ler_parcial(f, std::io::Cursor::new(bytes), bytes.len() as u64);
    (a.iter().map(|a| a.tipo).collect(), falha)
}

fn udta_gps() -> Vec<u8> {
    pai(b"udta", &[texto_udta(b"\xA9xyz", GPS)])
}

#[test]
fn udta_e_meta_dentro_das_caixas_de_trilha_e_fragmento() {
    let meta = meta_chaves(&[(CHAVE_GPS, GPS)]);
    let na_tabela = |dentro: &[u8]| {
        video(&[pai(
            b"trak",
            &[pai(b"mdia", &[pai(b"minf", &[caixa(b"stbl", dentro)])])],
        )])
    };
    assert_eq!(tipos("a.mp4", &na_tabela(&udta_gps())), so(&[Tipo::Gps]));
    // Um `ilst` ali passaria de 8 níveis: não é dado como lido.
    assert_eq!(lido("a.mp4", &na_tabela(&meta)), Err(Falha::NaoSuportado));
    for dentro in [udta_gps(), meta] {
        let na_midia = video(&[pai(b"trak", &[pai(b"mdia", std::slice::from_ref(&dentro))])]);
        let no_fragmento = [
            video(&[]),
            pai(b"moof", &[pai(b"traf", std::slice::from_ref(&dentro))]),
        ]
        .concat();
        let no_meco = [video(&[]), pai(b"meco", std::slice::from_ref(&dentro))].concat();
        for v in [na_midia, no_fragmento, no_meco] {
            assert_eq!(tipos("a.mp4", &v), so(&[Tipo::Gps]));
        }
    }
}

#[test]
fn caixa_xml_do_meta() {
    let sony = concat!(
        "<?xml version=\"1.0\"?><NonRealTimeMeta>",
        "<Device manufacturer=\"Sony\" modelName=\"ILCE\" serialNo=\"0001\"/>",
        "<Creator name=\"Pessoa\"/></NonRealTimeMeta>"
    );
    let xml = [&[0; 4][..], sony.as_bytes()].concat();
    let v = [video(&[]), meta_iso(&[caixa(b"xml ", &xml)])].concat();
    assert_eq!(
        tipos("a.mp4", &v),
        so(&[Tipo::Autor, Tipo::Serial, Tipo::Aparelho])
    );
    let utf16: Vec<u8> = std::iter::once(0xFEFFu16)
        .chain(sony.encode_utf16())
        .flat_map(u16::to_be_bytes)
        .collect();
    let xml = [&[0; 4][..], &utf16].concat();
    let v = video(&[meta_iso(&[caixa(b"xml ", &xml)])]);
    assert_eq!(
        tipos("a.mp4", &v),
        so(&[Tipo::Autor, Tipo::Serial, Tipo::Aparelho])
    );
    let v = video(&[udta_gps(), meta_iso(&[caixa(b"bxml", &[0; 12])])]);
    assert_eq!(
        parcial("a.mp4", &v),
        (so(&[Tipo::Gps]), Some(Falha::NaoSuportado))
    );
}

#[test]
fn caixa_desconhecida_no_meta_nao_passa_em_silencio() {
    let v = video(&[meta_iso(&[caixa(b"ID32", &[0; 12])]), udta_gps()]);
    assert_eq!(
        parcial("a.mp4", &v),
        (so(&[Tipo::Gps]), Some(Falha::NaoSuportado))
    );
    assert_eq!(lido("a.mp4", &v), Err(Falha::NaoSuportado));
    let conhecidas: Vec<Vec<u8>> = [
        b"pitm", b"iref", b"dinf", b"ipro", b"grpl", b"mhdr", b"ctry", b"lang", b"free", b"skip",
        b"wide",
    ]
    .iter()
    .map(|t| caixa(t, &[0; 4]))
    .collect();
    assert_eq!(tipos("a.mp4", &video(&[meta_iso(&conhecidas)])), so(&[]));
}

#[test]
fn uuid_que_nao_e_xmp() {
    let outro = |id: &[u8], dados: &[u8]| caixa(b"uuid", &[id, dados].concat());
    let caminho = ["/ho", "me/", "maria/a.mp4"].concat();
    for v in [
        [video(&[]), outro(&[9; 16], caminho.as_bytes())].concat(),
        video(&[outro(&[9; 16], caminho.as_bytes())]),
    ] {
        assert_eq!(tipos("a.mp4", &v), so(&[Tipo::Caminho]));
    }
    let v = [video(&[]), outro(&[9; 16], xmp_autor().as_bytes())].concat();
    assert_eq!(tipos("a.mp4", &v), so(&[Tipo::Autor]));
    let canon = [
        0x85, 0xc0, 0xb6, 0x87, 0x82, 0x0f, 0x11, 0xe0, 0x81, 0x11, 0xf4, 0xce, 0x46, 0x2b, 0x6a,
        0x48,
    ];
    let v = video(&[outro(&canon, &[0; 8]), udta_gps()]);
    assert_eq!(
        parcial("a.mp4", &v),
        (so(&[Tipo::Gps]), Some(Falha::NaoSuportado))
    );
}

fn trilha(tipo: &[u8; 4]) -> Vec<u8> {
    let entrada = caixa(tipo, &[0; 8]);
    let stsd = caixa(b"stsd", &[&[0, 0, 0, 0, 0, 0, 0, 1][..], &entrada].concat());
    pai(
        b"trak",
        &[pai(b"mdia", &[pai(b"minf", &[pai(b"stbl", &[stsd])])])],
    )
}

#[test]
fn trilha_de_telemetria_nao_e_dada_como_lida() {
    for tipo in [b"gpmd", b"camm"] {
        // O GPS do `udta`, antes ou depois da trilha, continua acusado.
        for v in [
            video(&[udta_gps(), trilha(tipo)]),
            video(&[trilha(tipo), udta_gps()]),
        ] {
            assert_eq!(
                parcial("a.mp4", &v),
                (so(&[Tipo::Gps]), Some(Falha::NaoSuportado))
            );
        }
    }
    for tipo in [b"avc1", b"mebx", b"mp4a", b"tmcd"] {
        assert_eq!(tipos("a.mov", &video(&[trilha(tipo)])), so(&[]));
    }
}

#[test]
fn leitura_parcial_reporta_o_achado_e_o_item_nao_lido() {
    let r = RepoTeste::novo();
    r.escrever("v.mp4", video(&[udta_gps(), trilha(b"gpmd")]));
    r.commit("camera");
    r.remover("v.mp4");
    r.commit("sem");
    r.escrever("w.mp4", video(&[udta_gps(), trilha(b"camm")]));
    let s = rodar(&r);
    let arquivos: BTreeSet<&str> = s
        .criticas
        .iter()
        .filter_map(|c| c.local.arquivo.as_deref())
        .collect();
    // O mesmo valor de GPS é acusado uma vez: o da pasta.
    assert_eq!(arquivos, ["w.mp4"].into());
    let m = motivos(&s);
    assert_eq!(m.len(), 2, "{m:?}");
    assert!(m.iter().all(|(_, k)| *k == "metadata.unsupported"), "{m:?}");
    assert_eq!(s.nao_verificados.len(), 1);
}

#[test]
fn chaves_sem_diferenciar_maiusculas_e_auth_do_3gpp() {
    for chave in [
        "location",
        "location-eng",
        "Location",
        "com.android.location.iso6709",
    ] {
        let v = video(&[meta_chaves(&[(chave, GPS)])]);
        assert_eq!(tipos("a.mp4", &v), so(&[Tipo::Gps]), "{chave}");
    }
    for chave in ["author", "Artist", "com.apple.quicktime.artist"] {
        let v = video(&[meta_chaves(&[(chave, "Pessoa")])]);
        assert_eq!(tipos("a.mp4", &v), so(&[Tipo::Autor]), "{chave}");
        assert_eq!(tipos("a.m4a", &v), so(&[]), "{chave}");
    }
    for chave in [
        "make",
        "MODEL",
        "com.android.manufacturer",
        "com.android.model",
    ] {
        let v = video(&[meta_chaves(&[(chave, "Marca")])]);
        assert_eq!(tipos("a.mp4", &v), so(&[Tipo::Aparelho]), "{chave}");
    }
    let auth = |texto: &[u8]| {
        let d = [&[0, 0, 0, 0, 0x15, 0xC7][..], texto].concat();
        video(&[pai(b"udta", &[caixa(b"auth", &d)])])
    };
    let utf16 = [0xFE, 0xFF, 0, b'J', 0, b'o', 0, 0];
    let utf16_le = [0xFF, 0xFE, b'J', 0, b'o', 0, 0, 0];
    for texto in [&b"Jo\0"[..], &utf16, &utf16_le] {
        let a = lido("a.mp4", &auth(texto)).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(
            (a[0].tipo, a[0].valor.as_slice()),
            (Tipo::Autor, &b"Jo"[..])
        );
    }
    assert_eq!(tipos("a.m4a", &auth(b"Jo\0")), so(&[]));
}

#[test]
fn valores_utf16() {
    let utf16: Vec<u8> = "Jo".encode_utf16().flat_map(u16::to_be_bytes).collect();
    let dados = [&[0, 0, 0, 2, 0, 0, 0, 0][..], &utf16].concat();
    let ilst = pai(b"ilst", &[caixa(b"\xA9ART", &caixa(b"data", &dados))]);
    let com_bom = [&[0xFE, 0xFF][..], &utf16].concat();
    let mut classico = (com_bom.len() as u16).to_be_bytes().to_vec();
    classico.extend([0x15, 0xC7]);
    classico.extend(&com_bom);
    for v in [
        video(&[pai(b"udta", &[meta_iso(&[ilst])])]),
        video(&[pai(b"udta", &[caixa(b"\xA9ART", &classico)])]),
    ] {
        let a = lido("a.mp4", &v).unwrap();
        assert_eq!(a[0].valor, b"Jo");
    }
}

#[test]
fn texto_que_comeca_por_data_nao_e_caixa_data() {
    let v = video(&[pai(b"udta", &[texto_udta(b"\xA9cmt", "data de hoje")])]);
    assert_eq!(tipos("a.mp4", &v), so(&[]));
    // O desenho com caixa `data` dentro do átomo continua lido.
    let v = video(&[pai(b"udta", &[item(b"\xA9ART", "Pessoa")])]);
    assert_eq!(tipos("a.mp4", &v), so(&[Tipo::Autor]));
}

#[test]
fn caixas_repetidas_e_indice_sem_chave_sao_malformados() {
    let keys = caixa(b"keys", &[0; 8]);
    let iinf = caixa(b"iinf", &[0; 6]);
    let iloc = caixa(b"iloc", &[1, 0, 0, 0, 0, 0, 0, 0]);
    let idat = caixa(b"idat", &[0; 4]);
    for repetida in [keys, iinf, iloc, idat] {
        let v = video(&[meta_iso(&[repetida.clone(), repetida.clone()])]);
        assert_eq!(lido("a.mp4", &v), Err(Falha::Malformado), "{repetida:?}");
    }
    let mut keys = vec![0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 9];
    keys.extend(b"mdtaa");
    for indice in [0u32, 2, 0x0100_0000] {
        let ilst = pai(b"ilst", &[item(&indice.to_be_bytes(), "Pessoa")]);
        let v = video(&[meta_iso(&[caixa(b"keys", &keys), ilst])]);
        assert_eq!(lido("a.mp4", &v), Err(Falha::Malformado), "{indice}");
    }
}

#[test]
fn tamanho_zero_so_no_topo_e_zeros_ate_o_fim() {
    let zero = [&[0; 4][..], b"free", &[1; 8]].concat();
    let v = video(&[pai(b"udta", &[zero])]);
    assert_eq!(lido("a.mp4", &v), Err(Falha::Malformado));
    // Zeros seguidos de mais conteúdo não são enchimento.
    let v = [video(&[]), vec![0; 8], uuid_xmp(&xmp_autor())].concat();
    assert_eq!(lido("a.mp4", &v), Err(Falha::Malformado));
}

#[test]
fn sem_moov_nem_meta_nao_foi_lido() {
    let truncado = [ftyp(b"isom"), caixa(b"mdat", &[5; 64])].concat();
    assert_eq!(lido("a.mp4", &truncado), Err(Falha::Malformado));
    assert_eq!(lido("a.heic", &ftyp(b"heic")), Err(Falha::Malformado));
}

/// Um item de HEIF para os testes do `iloc`: número, tipo, MIME e extents `(posição, tamanho)`,
/// relativos ao começo dos dados.
struct Solto<'a> {
    id: u32,
    tipo: &'a [u8; 4],
    mime: &'a str,
    extents: Vec<(u64, u64)>,
}

/// HEIF com `iloc` na versão dada. `campo` é a largura de posição, tamanho e base; o `base_offset`
/// fica `base` bytes antes dos dados, e os extents contam a partir dele. `versao_infe` 3 usa número de
/// 32 bits.
fn heif_iloc(
    versao: u8,
    campo: usize,
    base: u64,
    versao_infe: u8,
    itens: &[Solto],
    dados: &[u8],
) -> Vec<u8> {
    let numero = |v: u64, n: usize| v.to_be_bytes()[8 - n..].to_vec();
    let id_de = if versao < 2 { 2 } else { 4 };
    let montar = |inicio: u64| {
        let mut iinf = vec![0, 0, 0, 0];
        iinf.extend((itens.len() as u16).to_be_bytes());
        for it in itens {
            let mut d = vec![versao_infe, 0, 0, 0];
            d.extend(numero(it.id.into(), if versao_infe == 3 { 4 } else { 2 }));
            d.extend([0, 0]);
            d.extend(it.tipo);
            d.push(0);
            if it.tipo == b"mime" {
                d.extend(it.mime.as_bytes());
                d.push(0);
            }
            iinf.extend(caixa(b"infe", &d));
        }
        let largura = (campo as u8) << 4 | campo as u8;
        let mut iloc = vec![versao, 0, 0, 0, largura, (campo as u8) << 4];
        iloc.extend(numero(itens.len() as u64, id_de));
        for it in itens {
            iloc.extend(numero(it.id.into(), id_de));
            if versao > 0 {
                iloc.extend([0, 0]);
            }
            iloc.extend([0, 0]);
            iloc.extend(numero(inicio.saturating_sub(base), campo));
            iloc.extend((it.extents.len() as u16).to_be_bytes());
            for (pos, tam) in &it.extents {
                iloc.extend(numero(pos + base, campo));
                iloc.extend(numero(*tam, campo));
            }
        }
        [
            ftyp(b"heic"),
            meta_iso(&[caixa(b"iinf", &iinf), caixa(b"iloc", &iloc)]),
            caixa(b"mdat", dados),
        ]
        .concat()
    };
    let inicio = montar(0).len() - dados.len();
    montar(inicio as u64)
}

fn xmp_solto(id: u32, extents: Vec<(u64, u64)>) -> Solto<'static> {
    Solto {
        id,
        tipo: b"mime",
        mime: "application/rdf+xml",
        extents,
    }
}

#[test]
fn iloc_com_varios_extents_versoes_e_campos_de_64_bits() {
    let x = xmp_autor();
    let n = x.len() as u64;
    // O XMP em três pedaços fora de ordem no `mdat`.
    let (a, resto) = x.as_bytes().split_at(10);
    let (b, c) = resto.split_at(20);
    let dados = [c, a, b].concat();
    let nc = c.len() as u64;
    let tres = vec![(nc, 10), (nc + 10, 20), (0, nc)];
    assert_eq!(10 + 20 + nc, n);
    for (versao, campo, base, versao_infe) in [
        (0, 4, 0, 2),
        (0, 4, 7, 2),
        (1, 8, 3, 2),
        (2, 4, 0, 3),
        (2, 8, 5, 3),
    ] {
        let id = if versao_infe == 3 { 70_000 } else { 1 };
        let itens = [xmp_solto(id, tres.clone())];
        let v = heif_iloc(versao, campo, base, versao_infe, &itens, &dados);
        let a = lido("a.heic", &v).unwrap();
        assert_eq!(a.len(), 1, "{versao} {campo} {base}");
        assert_eq!(a[0].valor, b"Pessoa Exemplo");
    }
}

#[test]
fn mime_de_xmp_sem_diferenciar_maiusculas_e_com_parametros() {
    let x = xmp_autor();
    for mime in [
        "Application/RDF+XML",
        "application/rdf+xml; charset=utf-8",
        "text/xml",
        "application/xml",
    ] {
        let itens = [Solto {
            id: 1,
            tipo: b"mime",
            mime,
            extents: vec![(0, x.len() as u64)],
        }];
        let v = heif_iloc(1, 4, 0, 2, &itens, x.as_bytes());
        assert_eq!(tipos("a.heic", &v), so(&[Tipo::Autor]), "{mime}");
    }
}

#[test]
fn limite_de_extents() {
    let um = vec![(0, 1); 60_000];
    let dados = *b"x";
    let v = heif_iloc(1, 4, 0, 2, &[xmp_solto(1, um.clone())], &dados);
    assert_eq!(lido("a.heic", &v), Ok(Vec::new()));
    let dois = [xmp_solto(1, um.clone()), xmp_solto(2, um)];
    let v = heif_iloc(1, 4, 0, 2, &dois, &dados);
    assert_eq!(lido("a.heic", &v), Err(Falha::NaoSuportado));
}

#[test]
fn arquivo_de_celular_continua_lido() {
    let v = [
        ftyp(b"isom"),
        caixa(b"mdat", &[1; 64]),
        pai(
            b"moov",
            &[
                caixa(b"mvhd", &[0; 100]),
                pai(
                    b"udta",
                    &[texto_udta(b"\xA9xyz", GPS), caixa(b"SDLN", b"SEQ_PLAY")],
                ),
                meta_chaves(&[
                    ("com.android.version", "15"),
                    ("com.android.capture.fps", "30"),
                ]),
                trilha(b"avc1"),
                trilha(b"mp4a"),
                trilha(b"mebx"),
            ],
        ),
    ]
    .concat();
    assert_eq!(parcial("a.mp4", &v), (so(&[Tipo::Gps]), None));
}

#[cfg(unix)]
#[test]
fn abrir_nao_segue_link_no_fim_nem_no_meio() {
    use repoguard::escopo::Escopo;
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("pasta")).unwrap();
    std::fs::write(d.path().join("pasta/v.mp4"), b"abc").unwrap();
    std::os::unix::fs::symlink(d.path().join("pasta/v.mp4"), d.path().join("link.mp4")).unwrap();
    std::os::unix::fs::symlink(d.path().join("pasta"), d.path().join("atalho")).unwrap();
    let e = Escopo::para_teste(d.path().to_path_buf(), vec![], vec![]);
    assert_eq!(e.abrir("pasta/v.mp4").map(|(_, n)| n), Some(3));
    assert!(e.abrir("link.mp4").is_none());
    assert!(e.abrir("atalho/v.mp4").is_none());
}

#[test]
fn item_numerico_sem_keys_e_malformado() {
    let numerico = item(&1u32.to_be_bytes(), "Pessoa Exemplo");
    let v = video(&[pai(b"udta", &[meta_iso(&[pai(b"ilst", &[numerico])])])]);
    assert_eq!(lido("a.mov", &v), Err(Falha::Malformado));
}

#[test]
fn video_dentro_da_foto_em_movimento_e_lido() {
    let foto = heif(b"heic", &[item_exif(&tiff_autor())], 0);
    let com = |dentro: &[u8]| [foto.clone(), caixa(b"mpvd", dentro)].concat();
    let v = com(&video_com_gps());
    assert_eq!(parcial("a.heic", &v), (so(&[Tipo::Autor, Tipo::Gps]), None));
    // As mesmas regras do topo: sem `moov` nem `meta` o vídeo de dentro não foi lido.
    let v = com(&ftyp(b"isom"));
    assert_eq!(
        parcial("a.heic", &v),
        (so(&[Tipo::Autor]), Some(Falha::Malformado))
    );
    // Um `mpvd` dentro de outro não é seguido, e isso não passa em silêncio.
    let dentro = [video(&[]), caixa(b"mpvd", &video_com_gps())].concat();
    assert_eq!(
        parcial("a.heic", &com(&dentro)),
        (so(&[Tipo::Autor]), Some(Falha::NaoSuportado))
    );
}
