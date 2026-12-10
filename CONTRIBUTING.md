# Como contribuir

Obrigado por querer ajudar. Este arquivo é curto de propósito.

## Antes de abrir um PR

Rode, na raiz do repositório, os mesmos passos do CI:

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

O CI repete esses passos no Windows e no Linux, e depois roda os testes de novo com as ferramentas externas
instaladas. Para rodá-los na sua máquina:

```
cargo run -- doctor --install
REPOGUARD_TESTES_FERRAMENTAS=1 cargo test --locked
```

Se você trocou a pasta das ferramentas com `REPOGUARD_TOOLS_DIR`, use o mesmo valor (caminho absoluto) nos dois
comandos. Sem `REPOGUARD_TESTES_FERRAMENTAS=1`, os testes que precisam do Gitleaks real terminam cedo e
avisam por quê.

## Regras do projeto

- O `scan` é offline e nunca executa nada do repositório avaliado. Só o `doctor --install` usa a rede.
- Textos para o usuário, mensagens e documentação em português do Brasil, diretos e simples.
- Testes não usam `std::env::set_var`. Passe variáveis ao processo filho com `Command::env`.
- Sem dados pessoais, caminhos locais nem segredos reais no código, nas fixtures ou na documentação. Um valor
  de teste que pareça segredo se monta em tempo de execução.

## Commits

- Mensagem curta, em português, no formato `tipo: o que mudou` (`feat`, `fix`, `test`, `docs`, `ci`,
  `refactor`).
- Commits pequenos, cada um com o código e os testes dele.
- Sem assinaturas de agente: nenhum `Co-Authored-By` nem "Generated with" na mensagem do commit.
- Um PR por assunto.

## Conectores

Para acrescentar ou mudar uma verificação, leia o [guia de conectores](docs/conectores.md). Ele explica o
`conector.yml`, o manifesto de ferramentas externas e a lista do que um conector precisa para ser aceito.

## Segurança

Para relatar uma vulnerabilidade, não abra uma issue pública; fale com quem mantém o repositório por um canal
privado.
