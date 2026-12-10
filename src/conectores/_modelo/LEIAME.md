# Modelo de conector

Cada verificação do repo-guard é um conector: uma pasta `src/conectores/<id>/`, embutida no binário no
build (§4.2 do desenho). Esta pasta é o ponto de partida. O `build.rs` ignora pastas que começam com `_`.

O guia completo, com o esquema do `conector.yml` campo a campo, o manifesto de ferramentas e a lista de
aceite, está em [`docs/conectores.md`](../../../docs/conectores.md). Este arquivo é só o resumo.

## Como criar um conector

1. Copie esta pasta para `src/conectores/<id>/`, com `<id>` em minúsculas, dígitos e `-`.
2. No `conector.yml`, troque `exemplo` pelo id e declare as regras. Todo id de regra começa por
   `<id>.`. Os textos (`titulo`, `por_que`, `como_corrigir`, `como_verificar`) moram aqui e em nenhum
   outro lugar.
3. No `mod.rs`, troque `Exemplo`/`"exemplo"` e implemente a verificação.
4. Em `src/conectores/mod.rs`, acrescente o `mod` (com `#[path]` se o id tiver `-`) e uma linha em
   `todos()`. Um teste confere que toda pasta `rust` ativa está registrada e vice-versa.
5. Ponha casos com falha e casos limpos em `fixtures/` e os testes que os usam.

O build valida cada `conector.yml` (`src/conectores/esquema.rs`) e falha, dizendo arquivo e campo, com:
campo desconhecido, nível ou categoria inválidos, id diferente do nome da pasta, regra que não começa pelo
id do conector, id de regra repetido, fonte que não começa por `https://` e `sabor: declarativo` (aceito
só a partir do Plano 2b).

## O que um conector precisa para ser aceito

- fixtures com falha e limpas;
- ao menos uma fonte primária `https://` conferida em cada regra de `seguranca`;
- cobertura honesta: o que foi varrido e o que ficou de fora, com o motivo;
- nenhum acesso à rede e nenhuma execução de algo do repositório avaliado;
- só emite as próprias regras: crítica de regra alheia vira `nao_verificado` do conector.
