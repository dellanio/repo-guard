# repo-guard

Ferramenta de linha de comando local (`repoguard`) que orquestra scanners de segurança sobre um repositório e emite um relatório com o veredito. Escrita em Rust, em binário único. Não executa nada do repositório avaliado.

## Instalação

Requer Rust estável 1.95 ou superior. Por enquanto o repo-guard se instala compilando:

```
cargo build --release
```

O binário fica em `target/release/repoguard`. Para conferir a versão: `repoguard --version`. O repo-guard roda em Windows x64, Linux x64 e Linux ARM64.

### Ferramentas externas

Alguns conectores usam uma ferramenta externa. O binário traz um manifesto com a versão exata, a URL de cada plataforma e o SHA-256 de cada pacote. Hoje o manifesto tem o Gitleaks, usado pelo conector `segredos`.

```
repoguard doctor --install
```

O `doctor --install` baixa só as ferramentas que faltam nesta plataforma, confere o SHA-256 antes de abrir o pacote e não instala nada se o hash não bater. Não pede administrador. É o único comando que usa a rede: o `scan` é sempre offline.

- **Onde ficam:** `%LOCALAPPDATA%\repoguard\tools` no Windows e `~/.local/share/repoguard/tools` no Linux.
- **`REPOGUARD_TOOLS_DIR`:** troca essa pasta. Só vale caminho absoluto; um caminho relativo é recusado, porque resolveria contra a pasta atual, que pode ser o repositório avaliado.
- **Só a cópia do manifesto vale:** uma ferramenta do `PATH` é ignorada, e outra versão instalada conta como ausente.
- **`repoguard doctor`** sem argumentos mostra o que está instalado, o que falta e o estado da denylist.

No início do `scan`, o repo-guard confere quais ferramentas dos conectores que se aplicam ao repositório estão ausentes e avisa no stderr (o stdout fica só com o relatório):

```
Falta 1 ferramenta: gitleaks (segredos)
→ rode: repoguard doctor --install
```

Com mais de uma, a primeira linha começa por `Faltam N ferramentas`. O scan continua: os conectores afetados saem `nao_verificado`, nunca `ok`.

## Uso

```
repoguard scan [caminho] [--publico | --privado] [--format text|json|markdown] [--fail-on critico|alto|medio|baixo|never]
repoguard detect       # stacks detectadas e validadores que rodariam
repoguard explain <regra>
repoguard init
repoguard waiver add ...
repoguard doctor [--install]
```

Códigos de saída: `0` seguro ou com ressalvas; `1` inseguro, `pode_publicar = nao` ou erro administrativo; `2` não verificado, sem nenhum caso de `1`; `3` erro de uso ou do próprio repo-guard. O `1` vence o `2`. `--fail-on` muda só o código de saída.

### Conectores novos

- **`segredos`** roda o Gitleaks do manifesto sobre o código atual, o histórico e as Git Notes. O valor do segredo nunca entra em memória no repo-guard: o Gitleaks roda com `--redact`, e a evidência é `[MASCARADO:gitleaks:<regra>]`. Configuração do Gitleaks que vem do repositório avaliado (`.gitleaks.toml`, `.gitleaksignore` e os comentários de supressão inline do Gitleaks) não vale. Arquivo acima de 5.000.000 bytes não é varrido e aparece na cobertura, com o motivo.
- **`padrao-seguro`** procura regressão explícita de padrão seguro em arquivos de configuração: verificação de TLS desligada, protocolo TLS antigo e lista fixa de grupos sem pós-quântico em nginx, Apache, HAProxy, Caddy e Traefik; `GODEBUG` que enfraquece TLS no `go.mod`, `go.work` e `//go:debug`; e `rustls` sem suporte pós-quântico no `Cargo.toml`. Sem configuração, vale o padrão do runtime e não há crítica. Um valor que vem de fora do repositório (variável de ambiente, modelo) não é julgado e vai para `conferir_a_mao`; um `include` de arquivo fora do repositório não é seguido e aparece em `cobertura.fora`. Ainda **não** cobre código-fonte: as regras de código ficam para uma versão futura.

## JSON, `schema_version` 2

O JSON do `scan` traz `"schema_version": 2`. As mudanças em relação à versão 1:

- `conferir_a_mao` é uma lista de objetos, cada um com `validador`, `o_que`, `motivo`, `arquivo` e `linha` (os dois últimos podem ser `null`), em vez de uma lista de textos;
- `ferramentas_ausentes` lista as ferramentas que faltam, cada uma com `ferramenta`, `versao` e `conectores`.

## Compilar e testar

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Os testes que rodam o Gitleaks de verdade só rodam com `REPOGUARD_TESTES_FERRAMENTAS=1`, depois de `repoguard doctor --install`. Veja o [CONTRIBUTING](CONTRIBUTING.md).

## Auto-varredura no CI

O CI roda o próprio `repoguard` sobre este repositório (`scan --publico --format markdown`), com as ferramentas do manifesto instaladas, e publica o relatório no resumo da execução. Nesse relatório o `segredos` aparece como `ok` ou `com_criticas`, e o `padrao-seguro` como `ok` ou `pulado`. O passo usa `--fail-on never` até o repositório atender aos próprios critérios de publicação (`pode_publicar: sim`); até lá ele informa, mas não reprova o build.

## Limitações

- Só os conectores `segredos`, `padrao-seguro`, `arquivos-proibidos`, `higiene` e `ignores-soltos` rodam hoje. Os demais aparecem como `nao_verificado` ("ainda não disponível").
- O `padrao-seguro` não lê código-fonte (fica para uma versão futura).
- O `padrao-seguro` não segue `include` relativo de um arquivo que não é candidato (por exemplo, um
  `include snippets/tls.inc;` no nginx): esse arquivo não é analisado nem vai para `conferir_a_mao`.
- Um `include` de arquivo fora do repositório (como `include /etc/nginx/mime.types;`) não é seguido: ele
  aparece em `cobertura.fora`, com o motivo, e não muda o veredito.
- O `segredos` varre uma cópia temporária e achatada do escopo (cada arquivo numa pasta numerada). Por isso as
  listas de pastas que o Gitleaks já ignora por padrão (como `node_modules/` e `vendor/`) não se aplicam e
  podem aparecer achados a mais; nunca a menos.
- As stacks detectadas sem validador próprio saem como "avaliação parcial".
- Conteúdo que só existe no histórico (binários grandes, configuração de cliente cloud) não é avaliado nesta versão e aparece em `conferir_a_mao`.

## Para quem quer acrescentar uma verificação

Veja o [guia de conectores](docs/conectores.md).

## Licença

Apache-2.0 (provisória). Ver `LICENSE`.
