# repo-guard

Ferramenta de linha de comando local (`repoguard`) que orquestra scanners de segurança sobre um repositório e emite um relatório com o veredito. Escrita em Rust, em binário único. Não executa nada do repositório avaliado.

## Compilar e testar

Requer Rust estável 1.95 ou superior.

```
cargo build --release
cargo test
```

O binário fica em `target/release/repoguard`. Para conferir a versão: `repoguard --version`.

## Licença

Apache-2.0 (provisória). Ver `LICENSE`.
