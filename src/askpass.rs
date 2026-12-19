use crate::util::OSASCRIPT;
use std::process::Command;

const SCRIPT: [&str; 7] = [
    "on run argv",
    "try",
    "set r to display dialog (item 1 of argv) with title \"ssh-vault\" buttons {\"Deny\", \"Allow\"} default button \"Deny\" cancel button \"Deny\" with icon caution giving up after 60",
    "return (button returned of r) & \"/\" & (gave up of r)",
    "on error",
    "return \"denied\"",
    "end try",
];

pub fn run() -> i32 {
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("SSH_VAULT_TEST_ASKPASS") {
        return if v == "allow" { 0 } else { 1 };
    }

    if std::env::var("SSH_ASKPASS_PROMPT").as_deref() != Ok("confirm") {
        return 1;
    }
    let prompt = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "Allow SSH key use?".into());

    let mut c = Command::new(OSASCRIPT);
    for line in SCRIPT {
        c.arg("-e").arg(line);
    }
    c.arg("-e").arg("end run").arg(prompt);
    match c.output() {
        Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "Allow/false" => 0,
        _ => 1,
    }
}
