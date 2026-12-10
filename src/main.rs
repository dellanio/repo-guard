use clap::Parser;

/// Orquestra scanners de segurança locais e emite um relatório sobre um repositório.
#[derive(Parser)]
#[command(name = "repoguard", version)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
}
