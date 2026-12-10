# Guia de conectores

Este guia é para quem vai acrescentar uma verificação ao repo-guard. Ele é a referência para contribuidores;
o [README](../README.md) resume o que cada conector faz hoje e as limitações conhecidas.

## O que é um conector

Um conector é uma pasta em `src/conectores/<id>/` que reúne tudo de uma verificação:

- `conector.yml`: a declaração. Diz onde o conector se aplica, quais ferramentas externas usa e descreve cada
  regra que ele pode emitir, com os textos que o relatório mostra;
- `mod.rs`: o código que faz a verificação (sabor `rust`);
- `fixtures/`: casos com falha e casos limpos usados pelos testes.

O `build.rs` lê todos os `conector.yml` e gera o catálogo de regras e a lista de validadores esperados. Uma
declaração inválida quebra o **build**, nunca o `scan`, e a mensagem diz o arquivo e o campo. Adicionar um
conector não muda o núcleo.

### Dono único

Toda regra tem um único conector dono, e só ele a emite. O id da regra começa pelo id do conector
(`segredos.segredo-no-codigo` pertence a `segredos`). Um mesmo problema nunca vira duas críticas: segredo no
código é do `segredos`, e nenhum outro conector o repete.

Se um conector emitir uma crítica de regra que não é dele, o núcleo trata como erro interno e marca aquele
conector como `nao_verificado`. Isso se chama crítica fora do dono: ela nunca some calada e nunca chega ao
relatório como achado. Por isso, se o seu conector enxerga um problema que é de outro, não o emita; deixe o
dono tratar.

## A pasta `_modelo`

`src/conectores/_modelo/` é o ponto de partida. Ela tem um `conector.yml` comentado, um `mod.rs` de exemplo e
um `LEIAME.md` curto. O `build.rs` ignora pastas que começam com `_`, e um teste confere que o modelo
continua válido. Copie a pasta para `src/conectores/<id>/` e troque `exemplo` pelo seu id, no `conector.yml`
e no `mod.rs`.

## O esquema do `conector.yml`, campo a campo

Campo desconhecido é erro: o esquema recusa qualquer chave que não esteja nesta lista.

### No conector

| Campo | O que é |
|---|---|
| `id` | Igual ao nome da pasta: minúsculas, dígitos e `-`. |
| `tipo` | `validador` (o padrão, uma verificação do `scan`) ou `nucleo`. `nucleo` só vale para `github` (comando `github check`) e `waivers` (política de exceções), que são donos de regra fora do `scan`. Um conector novo é sempre `validador`. Quem é `nucleo` não declara `stacks`, `so_publico`, `sabor`, `ferramentas` nem `ordem`. |
| `categoria` | `seguranca`, `publicacao` ou `administrativa`. Pesa no veredito quando o conector fica `nao_verificado`. |
| `stacks` | Obrigatório em `validador`, com **exatamente uma** entrada: `universal`, `python`, `node`, `typescript`, `jvm`, `kotlin`, `android`, `rust`, `go`, `conteineres`, `iac`, `github-actions`, `firebase`, `shell` ou `web-frontend`. Use `[universal]` para rodar em todo projeto. |
| `so_publico` | `true` quando o conector só roda em repositório público. Obrigatório em `validador`. |
| `estado` | `ativo` ou `planejado`. `planejado` aparece no relatório como `nao_verificado` "ainda não disponível", para que nada suma calado. Obrigatório em `validador`. |
| `sabor` | `rust` (tem `mod.rs`). `declarativo` (sem código, só a declaração e uma ferramenta do manifesto) fica para uma versão futura: hoje o build recusa. Obrigatório em `validador`. |
| `ferramentas` | Nomes de ferramentas do manifesto (`src/ferramentas/manifesto.yml`) que o conector usa, como `[gitleaks]`. Vazio quando o conector só usa código próprio. O `scan` usa essa lista para avisar, no início, quais ferramentas faltam. |
| `ordem` | Número que fixa a posição do conector no relatório e no `detect`. Sem ele, o conector vai para o fim, por id. |
| `regras` | A lista de regras do conector (abaixo). |

### Em cada regra

| Campo | O que é |
|---|---|
| `id` | `<id do conector>.<nome>`, em minúsculas, dígitos e `-`. Nunca se repete no catálogo. Famílias de scanner terminam em `.*` (por exemplo `padroes.*`). O id é contrato público: `explain` e os waivers o usam. |
| `nivel` | `critico`, `alto`, `medio`, `baixo`, `info` ou `da_origem`. `da_origem` é só para famílias de scanner, em que o nível vem da ferramenta. |
| `categoria` | Opcional. Só informe quando a regra difere da categoria do conector. |
| `so_publico` | `true` quando a regra só vale em repositório público. |
| `titulo` | Uma linha que nomeia o problema. |
| `por_que` | Uma frase sobre o risco, sem estatística que não dê para conferir na fonte. |
| `como_corrigir` | O que fazer para corrigir. |
| `como_verificar` | Como conferir depois de corrigir, por exemplo `repoguard scan --format json (filtrar a regra ...)`. |
| `fontes` | Lista de `https://`. Em regra de `seguranca`, ao menos uma fonte primária conferida (abaixo). |
| `fora_do_prefixo` | Exceção de prefixo, com a justificativa por escrito. Só vale para as regras listadas em `EXCECOES_DE_PREFIXO`, em `src/conectores/esquema.rs`: hoje, `dados-pessoais.termo-privado`, que fica no `arquivos-proibidos`. Em regra que já começa pelo id do conector, o campo é erro. Aumentar essa lista é decisão do núcleo, revisada à parte. |

Os textos (`titulo`, `por_que`, `como_corrigir`, `como_verificar`) moram só no `conector.yml` do dono. Nada de
texto de regra em código Rust.

## Sabores

- **`rust`**: o `mod.rs` implementa o trait `Validador` com id, aplicabilidade, execução, críticas e
  cobertura. O registro é uma linha em `todos()`, em `src/conectores/mod.rs`; um teste garante que toda pasta
  `rust` ativa está registrada e vice-versa.
- **`declarativo`** (numa versão futura): sem código. A declaração diz qual ferramenta do manifesto rodar, os
  argumentos (só com marcadores, nunca texto do repositório), o formato da saída e o mapa de níveis e de
  regras. Ainda não existe executor, então o build recusa o valor hoje.

## Como registrar um conector novo

1. Copie `src/conectores/_modelo/` para `src/conectores/<id>/` e ajuste o `conector.yml`.
2. No `mod.rs`, troque `Exemplo`/`"exemplo"` e implemente a verificação.
3. Em `src/conectores/mod.rs`, acrescente o `mod` (com `#[path]` se o id tiver `-`) e uma linha em `todos()`.
4. Ponha em `fixtures/` os casos com falha e os limpos, e escreva os testes em `tests/`.
5. Rode `cargo fmt`, `cargo clippy --all-targets --locked -- -D warnings` e `cargo test --locked`.

Dê às fixtures nomes que **não** casem com os arquivos que os conectores ativos procuram (`nginx.conf`,
`go.mod`, `Dockerfile` e parecidos). Use um sufixo, como `nginx.conf.fixture`, e carregue com `include_str!`.
Senão a auto-varredura do repo-guard enxerga a fixture como configuração real do projeto.

Quando um teste precisa de um valor que parece um segredo, monte-o em tempo de execução (junte pedaços com
`format!` ou `concat()`), para que o código-fonte não contenha um valor que o Gitleaks detecte.

## Como declarar uma ferramenta no `manifesto.yml`

O `repoguard` só usa a ferramenta listada em `src/ferramentas/manifesto.yml`, na versão exata do manifesto.
Uma cópia no `PATH` é ignorada, e outra versão instalada conta como ausente. O `doctor --install` baixa só
os pacotes do manifesto, e só ele usa a rede.

Para acrescentar uma ferramenta, edite apenas esse arquivo:

```yaml
ferramentas:
  - nome: exemplo-ferramenta
    versao: 1.2.3
    pacotes:
      - plataforma: linux-x64
        url: https://github.com/org/ferramenta/releases/download/v1.2.3/ferramenta_1.2.3_linux_x64.tar.gz
        sha256: <64 caracteres hexadecimais, da lista de checksums da release>
        formato: tar.gz
        membro: ferramenta
```

- `nome`: minúsculas, dígitos e `-`. É o nome que o `conector.yml` cita em `ferramentas:`.
- `versao`: a versão exata. A ferramenta é instalada em `<pasta>/<nome>/<versao>/`.
- `pacotes`: um item por plataforma suportada.
- `plataforma`: `windows-x64`, `linux-x64` ou `linux-arm64`. Uma plataforma sem pacote deixa o conector
  `nao_verificado` ali, com o motivo.
- `url`: `https://`, do pacote publicado pelo projeto da ferramenta, terminando em `.tar.gz` ou `.zip`
  conforme o `formato`.
- `sha256`: o hash do pacote. O `doctor --install` confere antes de abrir o arquivo e não instala nada se não
  bater. Copie da lista de checksums da própria release e confira você mesmo; não use um hash calculado sobre
  um download que você não verificou.
- `formato`: `tar.gz` ou `zip`.
- `membro`: o nome do binário na raiz do pacote (com `.exe` no Windows). É o único arquivo extraído.

O `build.rs` valida o manifesto, e um valor inválido quebra o build. Depois, rode `repoguard doctor --install`
e confira a ferramenta com `repoguard doctor`.

A pasta das ferramentas é `%LOCALAPPDATA%\repoguard\tools` (Windows) ou `~/.local/share/repoguard/tools`
(Linux). A variável `REPOGUARD_TOOLS_DIR` troca a pasta, e só vale caminho **absoluto**. Os testes usam isso.

## Valor que vem de fora do repositório

Quando o conector acha a configuração, mas o valor efetivo vem de fora (`${VAR}`, `$VAR`, `{env.X}`,
`os.Getenv`, `process.env`), aquele item **nunca** conta como `ok` e nunca vira crítica. Ele vai para
`conferir_a_mao`, com o arquivo, a linha, o que conferir e o motivo (cada item é um objeto no JSON). Se a
verificação inteira depende do valor externo, o conector fica `nao_verificado`.

Um `include` (ou `Include`, `import`) de arquivo fora do repositório é diferente: é limite de escopo, não valor
externo de uma diretiva. O alvo, como escrito, vai para `cobertura.fora` com o motivo "include fora do
repositório: não analisado", e não impede o veredito `seguro`.

## Fontes primárias

Em cada regra de `seguranca`, cite ao menos uma fonte primária conferida: a especificação (RFC, CWE), a
documentação oficial do software ou da plataforma, ou o repositório oficial da ferramenta. Blog, resposta de
fórum e resumo de terceiros não contam. Confira que a URL abre e diz o que a regra afirma. O build recusa
fonte que não comece por `https://`, mas só uma pessoa confere se ela é a certa.

## Testes que usam a ferramenta de verdade

Os testes comuns não usam rede nem ferramenta externa. Os que rodam o Gitleaks real (em `tests/v_segredos.rs`,
`tests/isolamento.rs` e a `auto_varredura_sem_segredos`, em `tests/cli_scan.rs`) só rodam quando
`REPOGUARD_TESTES_FERRAMENTAS=1`; sem a variável eles terminam cedo, dizendo por quê, no `stderr`. Para rodá-los:

```
REPOGUARD_TOOLS_DIR=/caminho/absoluto/ferramentas cargo run -- doctor --install
REPOGUARD_TOOLS_DIR=/caminho/absoluto/ferramentas REPOGUARD_TESTES_FERRAMENTAS=1 cargo test --locked
```

O teste `instala_gitleaks_real` (em `tests/ferramentas.rs`) baixa o Gitleaks de verdade e por isso fica marcado
`#[ignore]`: ele só roda quando pedido, com rede:

```
cargo test --locked -- --ignored instala_gitleaks_real
```

No CI a variável está ligada em todos os sistemas. Com a variável ligada e a ferramenta ausente, o teste
falha, em vez de passar sem rodar.

## Lista de aceite

Um conector só entra quando cumpre tudo:

- fixtures com falha e fixtures limpas, com nomes que não casem com os candidatos de nenhum conector;
- fontes primárias `https://` conferidas em cada regra de `seguranca`;
- cobertura honesta: o relatório diz o que foi varrido e o que ficou de fora, com o motivo, e zero achados com
  zero itens varridos vira `nao_verificado`, nunca `ok`;
- nenhum acesso à rede (só o `doctor --install` usa a rede);
- nenhuma execução de algo do repositório avaliado: nem scripts, nem hooks, nem build;
- ferramenta externa só pelo manifesto, com SHA-256, recebendo caminhos e nunca comandos montados com
  conteúdo do alvo;
- prefixo de regra igual ao id do conector;
- só emite as próprias regras; o que é de outro conector fica com ele;
- valor que vem de fora do repositório vai para `conferir_a_mao`; `include` fora do repositório vai para
  `cobertura.fora`.
