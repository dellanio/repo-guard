//! Conector `github` (§4.5 do desenho): lê as configurações do repositório na API do GitHub. Roda só com
//! alvo explícito (`repoguard github check` ou `scan --github`); o `scan` comum continua offline.

pub mod alvo;
pub mod api;
pub mod http;
