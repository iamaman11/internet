use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn invalid_choice_does_not_exit_and_zero_exits_without_network_mutation() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_internet"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("CLI executable");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"invalid\n0\n")
        .unwrap();
    let output = child.wait_with_output().expect("menu ended");
    assert!(output.status.success(), "{:?}", output.status);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.matches("1. Windows internet mode").count(), 2);
    assert!(stdout.contains("Unknown choice"));
}

#[test]
fn repeated_menu_after_error_remains_column_aligned() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_internet"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"invalid\ninvalid\n0\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.matches("1. Windows internet mode").count(), 3);
    for line in stdout.lines().filter(|line| line.contains("sing-box:")) {
        assert!(line.starts_with("sing-box:"), "misaligned: {line:?}");
    }
    #[cfg(windows)]
    assert!(stdout.contains("\r\n"));
}
#[test]
fn menu_uses_one_column_and_explains_full_tun_scope() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_internet"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // Open menu and exact-path chooser; no network mutation is selected.
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"1\n0\n2\n3\nC:\\Apps\\Example\\demo.exe\n0\n5\n0\n0\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let first_menu = stdout.split("Choice: ").next().unwrap();
    for number in 1..=9 {
        let prefix = format!(" {:>2}. ", number);
        assert_eq!(
            first_menu
                .lines()
                .filter(|line| line.starts_with(&prefix))
                .count(),
            1,
            "option {number} must occupy its own row"
        );
    }
    assert!(first_menu.contains("  1. Windows internet mode"));
    assert!(first_menu.contains("  2. Manage applications"));
    assert!(!first_menu.contains("Add application"));
    assert!(!first_menu.contains("Remove application"));
    assert!(first_menu.contains("Windows mode:"));
    assert!(
        first_menu.contains("Windows egress: NOT TESTED (8 -> 1: desktop HTTPS; not each app)")
    );
    assert!(first_menu.contains("WSL route:     "));
    assert!(first_menu.contains("WSL TUN:       NOT CHECKED (4 -> 5: Ubuntu readback)"));
    assert!(first_menu.contains("WSL egress:    NOT TESTED"));
    let normalized = stdout.replace("\r\n", "\n");
    assert!(
        normalized.contains(
            "1. ALL Windows TUN-captured traffic -> VM (DIRECT; upstream VM IP excluded)"
        )
    );
    assert!(!normalized.contains("4. Choose DIRECT / WARP route"));
    assert!(normalized.contains("2. Choose an actually running Windows application"));
    assert!(
        normalized
            .contains("1. Start managed sing-box (safe if already running)\n2. Stop sing-box")
    );
    assert!(normalized.contains("1. Select for current Windows route (DIRECT VM / WARP)"));
    assert!(normalized.contains("3. Enter a full EXE path"));
}

#[test]
fn backup_menu_is_simple_and_has_no_implicit_action() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_internet"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"9\n0\n0\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Backup / Restore settings (Vault separate)"));
    assert!(text.contains("Settings only; existing Secret Vault is transferred separately."));
    assert!(text.contains("Restoring never starts sing-box or TUN."));
    assert!(!text.contains("Operation exit="));
}

#[test]
fn blank_enter_refreshes_main_and_returns_from_submenus_without_mutation() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_internet"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"\n8\n\n1\n\n0\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.matches("=== NETWORK DIAGNOSTICS ===").count(), 1);
    assert!(text.contains("4. Full infrastructure (includes untested provider resources)"));
    assert!(text.contains("2. Ubuntu native WireGuard: real HTTPS and VM IPv4"));
    assert!(text.contains("3. Six external proxies: real HTTPS through DIRECT / WARP"));
    assert!(!text.contains("Unknown choice."));
    assert!(!text.contains("Operation exit="));
    assert!(text.matches("1. Windows internet mode").count() >= 4);
}

#[test]
fn invalid_diagnostic_choice_does_not_invoke_network_or_exit() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_internet"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"8\n9\n0\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Unknown diagnostic option; no operation executed."));
    assert!(!text.contains("Operation exit="));
    assert!(text.matches("1. Windows internet mode").count() >= 2);
}

#[test]
fn end_of_input_exits_without_repeating_forever() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_internet"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("CLI executable");
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("menu ended");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout)
            .unwrap()
            .matches("1. Windows internet mode")
            .count(),
        1
    );
}

#[test]
fn wsl_menu_reports_native_tun_without_claiming_unverified_egress() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_internet"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("CLI executable");
    child.stdin.take().unwrap().write_all(b"4\n0\n0\n").unwrap();
    let output = child.wait_with_output().expect("menu ended");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("=== WSL / UBUNTU ==="));
    assert!(stdout.contains("Network: UNKNOWN | Native kernel WireGuard: UNKNOWN"));
    assert!(stdout.contains("Route selected:"));
    assert!(stdout.contains("Public IPv4: NOT TESTED (option 4 runs a real HTTPS request)"));
    assert!(stdout.contains("1. WSL native TUN ON"));
    assert!(stdout.contains("2. WSL native TUN OFF"));
    assert!(stdout.contains("3. Choose WSL DIRECT / WARP route"));
    assert!(stdout.contains("4. Test WSL IPv4 HTTPS egress via native WireGuard"));
    assert!(stdout.contains("5. Show WSL TUN state (read-only, no HTTPS)"));
    assert!(!stdout.contains("6. Test legacy explicit WSL proxy (not native TUN)"));
    assert!(stdout.contains("Legacy explicit proxy diagnostics remain available via the CLI."));
    assert!(!stdout.contains("WSL channel:   HEALTHY"));
}
