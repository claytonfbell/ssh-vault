use std::fmt::Display;
use std::io::{self, IsTerminal};

const GREEN: &str = "1;32";
const CYAN: &str = "36";
const BRIGHT_CYAN: &str = "1;36";
const YELLOW: &str = "1;33";
const RED: &str = "1;31";

#[derive(Clone, Copy)]
pub enum Level {
    Success,
    Info,
    Timer,
    Warning,
    Failure,
    Locked,
}

impl Level {
    fn icon(self) -> &'static str {
        match self {
            Self::Success => "✅",
            Self::Info => "ℹ️",
            Self::Timer => "🕒",
            Self::Warning => "⚠️",
            Self::Failure => "❌",
            Self::Locked => "🔒",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Self::Success => GREEN,
            Self::Info => CYAN,
            Self::Timer => CYAN,
            Self::Warning => YELLOW,
            Self::Failure => RED,
            Self::Locked => BRIGHT_CYAN,
        }
    }
}

fn colors_enabled(is_terminal: bool, no_color: bool, term_is_dumb: bool) -> bool {
    is_terminal && !no_color && !term_is_dumb
}

fn terminal_colors_enabled(is_terminal: bool) -> bool {
    let no_color = std::env::var_os("NO_COLOR").is_some();
    let term_is_dumb = std::env::var("TERM")
        .map(|term| term == "dumb")
        .unwrap_or(false);
    colors_enabled(is_terminal, no_color, term_is_dumb)
}

fn paint(text: &str, color: &str, enabled: bool) -> String {
    if enabled {
        format!("\x1b[{color}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

fn paint_stdout(text: &str, color: &str) -> String {
    paint(
        text,
        color,
        terminal_colors_enabled(io::stdout().is_terminal()),
    )
}

fn paint_stderr(text: &str, color: &str) -> String {
    paint(
        text,
        color,
        terminal_colors_enabled(io::stderr().is_terminal()),
    )
}

pub fn status(level: Level, message: impl Display) {
    println!("{} {}", paint_stdout(level.icon(), level.color()), message);
}

pub fn field(label: &str, value: impl Display) {
    let label = format!("{label}:");
    println!("  {}{}", paint_stdout(&format!("{label:<10}"), CYAN), value);
}

pub fn field_status(level: Level, label: &str, value: impl Display) {
    let label = format!("{label}:");
    println!(
        "  {}{} {}",
        paint_stdout(&format!("{label:<10}"), CYAN),
        paint_stdout(level.icon(), level.color()),
        value
    );
}

pub fn section(title: &str) {
    let heading = format!("== {title} ==");
    println!("\n{}", paint_stdout(&heading, BRIGHT_CYAN));
}

pub fn error(message: impl Display) {
    eprintln!("{} {}", paint_stderr("❌ error:", RED), message);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colors_need_a_terminal_and_respect_overrides() {
        assert!(colors_enabled(true, false, false));
        assert!(!colors_enabled(false, false, false));
        assert!(!colors_enabled(true, true, false));
        assert!(!colors_enabled(true, false, true));
    }

    #[test]
    fn locked_status_uses_a_padlock() {
        assert_eq!(Level::Locked.icon(), "🔒");
    }

    #[test]
    fn timer_status_uses_a_clock() {
        assert_eq!(Level::Timer.icon(), "🕒");
    }

    #[test]
    fn paint_leaves_text_plain_when_colors_are_disabled() {
        assert_eq!(paint("hello", CYAN, false), "hello");
    }

    #[test]
    fn paint_wraps_text_with_ansi_when_colors_are_enabled() {
        assert_eq!(paint("hello", CYAN, true), "\x1b[36mhello\x1b[0m");
    }
}
