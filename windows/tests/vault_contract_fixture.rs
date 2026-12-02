//! Disposable CI contract double, never packaged or used as a real Vault.
use std::{
    env, fs,
    io::Write,
    process::{self, Command, Stdio},
};

const NAME: &str = "internet.vm.dataplane-auth";
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let exe = env::current_exe().unwrap();
    let dir = exe.parent().unwrap();
    let mode = fs::read_to_string(dir.join("mode.txt")).unwrap();
    match args.as_slice() {
        ["doctor", "--json"] => {
            if mode == "doctor-fail" {
                process::exit(1);
            }
            println!("{}", r#"{"ok":true,"result":{"healthy":true}}"#);
        }
        ["inspect", NAME, "--json"] => {
            let resource = if mode == "foreign-card" {
                "other-resource"
            } else {
                "2639d7c9-89f1-4381-a8b2-e1c3c69ef0d6"
            };
            println!(
                r#"{{"ok":true,"result":{{"name":"{NAME}","archived":false,"metadata_state":"described","resource":"{resource}","provider":"local","purpose":"dataplane-auth","projects":["internet"],"fields":["value"]}}}}"#
            );
        }
        ["run-stdin", "--field", "value", "--json", NAME, "--", child, "restore", settings, "--auth-stdin", ip, "--json"] => {
            if mode == "false-success" {
                println!("{}", r#"{"ok":true}"#);
                return;
            }
            if *child != r"C:\internet\internet.exe" || mode == "locked" {
                process::exit(1);
            }
            let auth = fs::read(dir.join("auth.json")).unwrap();
            let mut child = Command::new(child)
                .args(["restore", settings, "--auth-stdin", ip, "--json"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            if child.stdin.take().unwrap().write_all(&auth).is_err() {
                process::exit(1);
            }
            let code = child.wait().unwrap().code().unwrap_or(1);
            if code != 0 {
                process::exit(code);
            }
            // Deliberately do not forward child JSON: verification is independent.
            println!("{}", r#"{"ok":true}"#);
        }
        _ => process::exit(2),
    }
}
