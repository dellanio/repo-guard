# repo-guard

Ferramenta de linha de comando local (`repoguard`) que orquestra scanners de segurança sobre um repositório e emite um relatório com o veredito. Escrita em Rust, em binário único. Não executa nada do repositório avaliado.

## Compilar e testar

Requer Rust estável 1.95 ou superior.

```
cargo build --release
cargo test
```

O binário fica em `target/release/repoguard`. Para conferir a versão: `repoguard --version`.

## Auto-varredura no CI

O CI roda o próprio `repoguard` sobre este repositório (`scan --publico --format markdown`) e publica o relatório no resumo da execução. Esse passo usa `--fail-on never` até o repositório atender aos próprios critérios de publicação (`pode_publicar: sim`); até lá ele informa, mas não reprova o build.

## Licença

Apache-2.0 (provisória). Ver `LICENSE`.
