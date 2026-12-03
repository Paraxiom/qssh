//! QSSH Password Management Tool

use clap::Parser;
use qssh::auth::PasswordAuthManager;
use std::path::PathBuf;
use zeroize::Zeroize;

#[derive(Parser, Debug)]
#[clap(name = "qssh-passwd")]
#[clap(about = "Manage QSSH user passwords")]
struct Args {
    /// Username to set password for
    username: String,

    /// Password file path (default: /etc/qssh/passwords)
    #[clap(short = 'f', long)]
    file: Option<String>,

    /// Delete user password
    #[clap(short = 'd', long)]
    delete: bool,

    /// Check if user exists
    #[clap(short = 'c', long)]
    check: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let password_file = args.file
        .unwrap_or_else(|| "/etc/qssh/passwords".to_string());

    let manager = PasswordAuthManager::new(PathBuf::from(&password_file));

    // Load existing passwords. If they cannot be read, nothing is written:
    // saving would replace the file with what was read of it.
    if let Err(e) = manager.load_passwords().await {
        eprintln!("qssh-passwd: {}", e);
        std::process::exit(2);
    }

    if args.check {
        // Check if user has a password set
        eprint!("Enter password to verify: ");
        let mut password = rpassword::read_password().unwrap();

        let result = manager.verify_password(&args.username, &password).await;
        password.zeroize();

        match result {
            Ok(true) => {
                println!("Password correct for user {}", args.username);
                std::process::exit(0);
            }
            Ok(false) => {
                println!("Invalid password or user not found");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("Error verifying password: {}", e);
                std::process::exit(2);
            }
        }
    } else if args.delete {
        // The entry is taken out of the file. (Until 0.7.0 this stored
        // the empty password instead.)
        match manager.remove_password(&args.username).await {
            Ok(true) => {
                println!("Password deleted for user {}", args.username);
            }
            Ok(false) => {
                println!("User {} had no password", args.username);
            }
            Err(e) => {
                eprintln!("Failed to delete password: {}", e);
                std::process::exit(1);
            }
        }
    } else {
        // Set password for user
        eprint!("Enter new password for {}: ", args.username);
        let mut password = rpassword::read_password().unwrap();

        eprint!("Confirm password: ");
        let mut confirm = rpassword::read_password().unwrap();

        if password != confirm {
            password.zeroize();
            confirm.zeroize();
            eprintln!("Passwords do not match");
            std::process::exit(1);
        }
        confirm.zeroize();

        if password.is_empty() {
            eprintln!("Password cannot be empty");
            std::process::exit(1);
        }

        // Set the password
        let result = manager.set_password(&args.username, &password).await;
        password.zeroize();

        match result {
            Ok(()) => {
                println!("Password set for user {}", args.username);
                println!("Password file: {}", password_file);
            }
            Err(e) => {
                eprintln!("Failed to set password: {}", e);
                std::process::exit(1);
            }
        }
    }
}