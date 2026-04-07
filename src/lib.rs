use anyhow::Result;
use clap::{Args, Parser, Subcommand};
pub mod commands;
pub use commands::reseal;
pub use commands::seal;
pub use commands::unseal;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Seal(SealArgs),
    Unseal,
    Reseal,
}

#[derive(Args)]
pub struct SealArgs {
    /// Weak:   use PCR0
    /// Strong: use PCR0,2,4,8,9
    #[arg(long)]
    pub weak: bool,

    #[arg(short, long)]
    pub key_file: String,
}

pub fn main() -> Result<()> {
    if matches!(std::env::var("TSS2_LOG").as_deref(), Ok("") | Err(_)) {
        std::env::set_var("TSS2_LOG", "all+NONE");
    }

    let cli = Cli::parse();

    match cli.command {
        Commands::Seal(args) => seal::seal(args.weak, args.key_file)?,
        Commands::Unseal => unseal::unseal()?,
        Commands::Reseal => reseal::reseal()?,
    }

    Ok(())
}
