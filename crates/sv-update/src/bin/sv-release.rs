use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "sv-release", about = "SmartVPN release signing tools")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate an Ed25519 release keypair. Refuses to overwrite existing keys.
    Keygen {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Print the public key that must be compiled into the app.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    /// Sign the exact bytes of latest.json.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify a signed manifest with an explicit public key.
    Verify {
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long = "sig")]
        signature: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Keygen { dir } => keygen(&dir),
        Command::Pubkey { key } => {
            let secret = read_secret(&key)?;
            println!("{}", sv_update::public_key_from_secret(&secret)?);
            Ok(())
        }
        Command::Sign { key, input, output } => {
            let secret = read_secret(&key)?;
            let body = fs::read(&input).with_context(|| format!("read {}", input.display()))?;
            let signature = sv_update::sign_bytes(&body, &secret)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)
                .with_context(|| format!("create {}", output.display()))?;
            writeln!(file, "{signature}")?;
            println!("signed {} -> {}", input.display(), output.display());
            Ok(())
        }
        Command::Verify {
            pubkey,
            input,
            signature,
        } => {
            let public = fs::read_to_string(&pubkey)
                .with_context(|| format!("read {}", pubkey.display()))?;
            let sig = fs::read_to_string(&signature)
                .with_context(|| format!("read {}", signature.display()))?;
            let body = fs::read(&input).with_context(|| format!("read {}", input.display()))?;
            let manifest = sv_update::verify_and_parse(&body, &sig, public.trim())?;
            println!("verified {} v{}", manifest.product, manifest.version);
            Ok(())
        }
    }
}

fn keygen(dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let secret_path = dir.join("ed25519.secret");
    let public_path = dir.join("ed25519.pub");
    if secret_path.exists() || public_path.exists() {
        bail!(
            "refusing to overwrite {} or {}",
            secret_path.display(),
            public_path.display()
        );
    }

    let (secret, public) = sv_update::generate_keypair();
    write_new(&secret_path, &secret)?;
    write_new(&public_path, &public)?;
    restrict_to_current_user(&secret_path)?;

    println!("secret: {}", secret_path.display());
    println!("public: {}", public_path.display());
    println!("public key: {public}");
    println!("back up the secret key offline; losing it means no future signed releases");
    Ok(())
}

fn read_secret(path: &Path) -> anyhow::Result<String> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let text = text.trim();
    if text.is_empty() {
        bail!("{} is empty", path.display());
    }
    Ok(text.to_string())
}

fn write_new(path: &Path, text: &str) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    writeln!(file, "{text}")?;
    Ok(())
}

#[cfg(windows)]
fn restrict_to_current_user(path: &Path) -> anyhow::Result<()> {
    let user = std::env::var("USERNAME").context("USERNAME is not set")?;
    let status = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("{user}:F"))
        .status()
        .context("run icacls")?;
    if !status.success() {
        bail!("icacls could not restrict {}", path.display());
    }
    Ok(())
}

#[cfg(not(windows))]
fn restrict_to_current_user(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}
