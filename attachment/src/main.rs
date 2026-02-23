use argon2::Config;
use chrono::Utc;
use colored::*;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{stdin, stdout, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::exit;

#[derive(Serialize, Deserialize, Clone)]
struct User {
    username: String,
    password: String,
    token: u64,
    created_at: String,
}

const TARGET: u64 = 0x23333333;
const PATH: &'static str = "/tmp/saved_users.json";

#[derive(Serialize, Deserialize)]
struct UserList {
    users: Vec<User>,
}

struct GameCtx {
    user_list: UserList,
}

impl UserList {
    fn find_user(&self, username: &str) -> Option<&User> {
        self.users.iter().find(|user| user.username == username)
    }

    fn find_user_mut(&mut self, username: &str) -> Option<&mut User> {
        self.users.iter_mut().find(|user| user.username == username)
    }

    fn validate_user(&self, username: &str, password: &str) -> bool {
        if let Some(user) = self.find_user(username) {
            let is_match = argon2::verify_encoded(&user.password, password.as_bytes()).unwrap();
            return is_match;
        }
        false
    }

    pub fn add_user(&mut self, username: String, password: String) -> Result<(), String> {
        let salt: [u8; 32] = rand::thread_rng().gen();
        let config = Config::default();
        let hashed_password = argon2::hash_encoded(password.as_bytes(), &salt, &config).unwrap();

        let new_user = User {
            username: username,
            password: hashed_password,
            token: 5,
            created_at: Utc::now().to_string(),
        };
        self.users.push(new_user);
        Ok(())
    }
}

impl GameCtx {
    pub fn new() -> Self {
        GameCtx {
            user_list: UserList { users: Vec::new() },
        }
    }

    fn open_or_create_file_for_read(&self) -> File {
        match OpenOptions::new().read(true).open(PATH) {
            Ok(file) => file,
            Err(_) => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .open(PATH)
                    .expect("[New Year Error] Failed to create festival ledger file");
                file.write_all(b"{\"users\": []}")
                    .expect("[New Year Error] Failed to write starter data to festival ledger");
                OpenOptions::new()
                    .read(true)
                    .open(PATH)
                    .expect("[New Year Error] Failed to reopen newly created festival ledger")
            }
        }
    }

    fn open_file_for_write(&self) -> File {
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(PATH)
            .expect("[New Year Error] Festival ledger not found")
    }

    pub fn load_json(&mut self) {
        let mut data = String::new();
        let mut file = self.open_or_create_file_for_read();
        file.read_to_string(&mut data).unwrap();
        self.user_list = serde_json::from_str(&data).expect("[New Year Error] Festival ledger JSON is broken");
        let permissions = std::fs::Permissions::from_mode(0o640);
        if let Err(err) = file.set_permissions(permissions) {
            eprintln!("New Year alert: failed to set ledger permissions: {}", err);
        }
    }

    pub fn save_json(&self) {
        let mut file = self.open_file_for_write();
        let serialized = serde_json::to_string_pretty(&self.user_list).unwrap();
        file.write_all(serialized.as_bytes()).unwrap();
    }

    pub fn add_user(&mut self, username: String, password: String) -> Result<(), String> {
        self.user_list.add_user(username, password)
    }

    pub fn validate_user(&self, username: &str, password: &str) -> bool {
        self.user_list.validate_user(username, password)
    }
}

fn gift() {
    use libc;
    unsafe {
        libc::printf(
            b"New Year hint: printf @ %p !!!\n\0".as_ptr() as *const libc::c_char,
            libc::printf as *const libc::c_void,
        );
        libc::fflush(std::ptr::null_mut());
        let mut x: libc::c_longlong = 0;
        libc::read(0, ((&x as * const i64) as usize) as *mut libc::c_void, 8);
        libc::printf(b"Lucky address: %llx\n\0".as_ptr() as *const libc::c_char, x);
        libc::printf(b"Firecracker payload:\n\0".as_ptr() as *const libc::c_char);
        libc::fflush(std::ptr::null_mut());
        libc::read(0, x as *mut libc::c_void, 0x38);
        libc::puts(b"Happy New Year!\0".as_ptr() as *const libc::c_char);
    }
}

fn main() {
    let mut game_ctx = GameCtx::new();
    game_ctx.load_json();
    
    let mut username = String::new();
    let mut password = String::new();

    print!("🧧 Enter your festival nickname: ");
    let _ = stdout().flush().unwrap();
    stdin().read_line(&mut username).unwrap();
    let username = username.trim().to_string();

    print!("🔐 Enter your lucky passphrase: ");
    let _ = stdout().flush().unwrap();
    stdin().read_line(&mut password).unwrap();
    let password = password.trim().to_string();

    let mut logined_user: Option<User> = None;

    let user_exists = game_ctx.user_list.find_user(&username).is_some();

    if user_exists {
        let user_valid = game_ctx.validate_user(&username, &password);
        if user_valid {
            println!("🎊 Welcome back, {}! Festival check-in successful.\n", username);
            if let Some(user) = game_ctx.user_list.find_user_mut(&username) {
                logined_user = Some(user.clone());
            }
        } else {
            println!("🧨 Login fizzled for {}. Wrong passphrase this round.", username);
        }
    } else {
        match game_ctx.add_user(username.clone(), password.clone()) {
            Ok(_) => {
                println!("🎉 New lantern lit! User {} joined the festival.", username);
                if let Some(user) = game_ctx.user_list.find_user(&username) {
                    logined_user = Some(user.clone());
                }
            }
            Err(e) => println!("🧱 Could not register festival guest: {}", e),
        }
    }

    if let Some(mut user) = logined_user {
        println!("{}", "Welcome to the Spring Festival Lucky Game!".bold().blue());
        println!(
            "🎲 {}",
            "Guess right and your fortune doubles. Guess wrong and it is cut in half.".italic()
        );
        println!("Collect enough fortune tokens to unlock the New Year gift. 好运常在!");

        let mut rng = rand::thread_rng();

        loop {
            println!(
                "{}",
                "========== 🧧 SPRING FESTIVAL LUCKY TABLE 🧧 ==========".cyan()
            );
            println!("You now have {} fortune tokens. Pick your festive move:", user.token);
            println!("{} Play a lucky round", "1.".green());
            println!("{} Claim New Year gift", "2.".green());
            println!("{} Leave with blessings", "3.".green());
            print!("{} ", ">".green());
            let _ = stdout().flush().unwrap();

            let mut choice = String::new();
            stdin()
                .read_line(&mut choice)
                .expect("[New Year Error] Unable to hear your choice");

            match choice.trim() {
                "1" => {
                    if user.token < 1 {
                        println!("{}", "Your red envelopes are empty. Start a fresh account for a brand-new lucky year.".red());
                        exit(0);
                    }

                    println!("🎯 Pick your lucky number between 0 and 23:");
                    print!("{} ", ">".green());
                    let _ = stdout().flush().unwrap();

                    let guess_num: u64 = rng.gen_range(0..24);
                    let mut user_guess_num = String::new();

                    stdin()
                        .read_line(&mut user_guess_num)
                        .expect("[New Year Error] Unable to hear your lucky guess");

                    let user_guess_num: u64 = match user_guess_num.trim().parse() {
                        Ok(num) => {
                            if num >= 24 {
                                println!("{}", "Oops, that is not a lucky valid number. Please enter 0-23.".red());
                                continue;
                            }
                            num
                        },
                        Err(_) => {
                            println!("{}", "Oops, that is not a lucky valid number. Please enter 0-23.".red());
                            continue;
                        }
                    };

                    if guess_num == user_guess_num {
                        println!(
                            "🎆 Jackpot! Perfect guess. Your fortune tokens are doubled!"
                        );
                        user.token *= 2;
                    } else {
                        println!(
                            "🥟 Close one! Wrong guess, so half your fortune tokens drift away."
                        );
                        user.token /= 2;
                    }
                }
                "2" => {
                    if user.token >= TARGET {
                        println!(
                            "🎁 Gong Xi Fa Cai! You reached {} tokens and unlocked the New Year gift!",
                            TARGET
                        );
                        gift();
                        return;
                    } else {
                        println!(
                            "⏳ You need {} tokens to claim the gift. Keep the lucky streak going!",
                            TARGET
                        );
                    }
                }
                "3" => {
                    println!("🏮 Thanks for playing. Wishing you wealth and joy this New Year!");
                    exit(0);
                }
                _ => {
                    println!(
                        "{} Oops! Choose 1, 2, or 3 to keep the festival rolling.",
                        "❌".red()
                    );
                }
            }

            if let Some(existing_user) = game_ctx.user_list.find_user_mut(&user.username) {
                *existing_user = user.clone();
            }

            game_ctx.save_json();
        }
    } else {
        println!("{} No festival guest is logged in yet.", "⚠️".yellow());
    }
}
