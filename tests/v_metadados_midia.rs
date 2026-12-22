//! Validador `metadata` sobre vídeos, áudios, HEIF/AVIF e arquivos grandes, montados aqui.

mod comum;

use comum::RepoTeste;
use comum::midia::*;
use repoguard::conectores::Metadados;
use repoguard::conectores::metadados::formatos::{
    Achado, Falha, Formato, Tipo, formato, ler, ler_fluxo,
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
    for _ in 0..7 {
        fundo = caixa(b"udta", &fundo);
    }
    assert!(
        lido("a.mp4", &com(caixa(b"udta", &fundo[8..]))).is_ok(),
        "8 níveis"
    );
    assert_eq!(
        lido("a.mp4", &com(caixa(b"moov", &fundo))),
        Err(Falha::NaoSuportado),
        "9 níveis"
    );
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
