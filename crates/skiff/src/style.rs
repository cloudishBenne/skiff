use anstyle::{Color, RgbColor, Style};
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

/// Semantic palette loaded from `~/.config/cloudishbenne/cli-style.toml` with
/// built-in cloudishBenne dark defaults.
#[derive(Clone, Debug)]
pub struct Palette {
    pub primary: RgbColor,
    pub secondary: RgbColor,
    pub success: RgbColor,
    pub next: RgbColor,
    pub warn: RgbColor,
    pub err: RgbColor,
    pub muted: RgbColor,
    pub sym_ok: String,
    pub sym_next: String,
    pub sym_warn: String,
    pub sym_err: String,
    pub sym_info: String,
}

impl Default for Palette {
    fn default() -> Self {
        Self {
            primary: RgbColor(0x73, 0x9a, 0xff),
            secondary: RgbColor(0xb3, 0x91, 0xff),
            success: RgbColor(0x4a, 0xde, 0x80),
            next: RgbColor(0x11, 0xa0, 0xe1),
            warn: RgbColor(0xf7, 0xa0, 0x4c),
            err: RgbColor(0xff, 0x71, 0x6c),
            muted: RgbColor(0xa9, 0xab, 0xb1),
            sym_ok: "✓".to_owned(),
            sym_next: "→".to_owned(),
            sym_warn: "!".to_owned(),
            sym_err: "✗".to_owned(),
            sym_info: "·".to_owned(),
        }
    }
}

/// Per-stream TTY/color-aware renderer obeying `docs/CLI_STYLE.md`.
#[derive(Clone, Debug)]
pub struct Renderer {
    palette: Palette,
    bold_ok: bool,
    color_ok: bool,
}

impl Renderer {
    /// Constructs a renderer for `stderr` respecting `NO_COLOR`, `--no-color`,
    /// `TERM=dumb`, and actual TTY capability.
    #[must_use]
    pub fn for_stderr(no_color_flag: bool) -> Self {
        let is_tty = io::stderr().is_terminal();
        let term_dumb = env::var("TERM").is_ok_and(|t| t == "dumb");
        let no_color_env = env::var("NO_COLOR").is_ok_and(|v| !v.is_empty());
        Self::with_caps(
            Palette::load_default(),
            is_tty,
            no_color_flag || no_color_env,
            term_dumb,
        )
    }

    /// Constructs a renderer with explicit capabilities (pure & deterministic for tests).
    #[must_use]
    pub const fn with_caps(
        palette: Palette,
        is_tty: bool,
        no_color: bool,
        term_dumb: bool,
    ) -> Self {
        if !is_tty || term_dumb {
            return Self {
                palette,
                bold_ok: false,
                color_ok: false,
            };
        }
        Self {
            palette,
            bold_ok: true,
            color_ok: !no_color,
        }
    }

    #[must_use]
    pub fn paint(&self, text: &str, style: Style) -> String {
        if !self.bold_ok && !self.color_ok {
            return text.to_owned();
        }
        format!("{style}{text}{style:#}")
    }

    fn style_fg(&self, color: RgbColor, bold: bool) -> Style {
        let mut style = Style::new();
        if bold && self.bold_ok {
            style = style.bold();
        }
        if self.color_ok {
            style = style.fg_color(Some(Color::Rgb(color)));
        }
        style
    }

    #[must_use]
    pub fn header(&self, title: &str, subtitle: &str) -> String {
        let title_styled = self.paint(title, self.style_fg(self.palette.primary, true));
        if subtitle.is_empty() {
            title_styled
        } else {
            let sub_styled = self.paint(subtitle, self.style_fg(self.palette.muted, false));
            format!("{title_styled} {sub_styled}")
        }
    }

    #[must_use]
    pub fn section(&self, heading: &str) -> String {
        let style = if self.bold_ok {
            Style::new().bold()
        } else {
            Style::new()
        };
        self.paint(heading, style)
    }

    #[must_use]
    pub fn ok_line(&self, message: &str) -> String {
        let sym = self.paint(
            &self.palette.sym_ok,
            self.style_fg(self.palette.success, false),
        );
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn next_line(&self, message: &str) -> String {
        let sym = self.paint(
            &self.palette.sym_next,
            self.style_fg(self.palette.next, false),
        );
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn warn_line(&self, message: &str) -> String {
        let sym = self.paint(
            &self.palette.sym_warn,
            self.style_fg(self.palette.warn, false),
        );
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn err_line(&self, message: &str) -> String {
        let sym = self.paint(
            &self.palette.sym_err,
            self.style_fg(self.palette.err, false),
        );
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn info_line(&self, message: &str) -> String {
        let sym = self.paint(
            &self.palette.sym_info,
            self.style_fg(self.palette.muted, false),
        );
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn dim(&self, text: &str) -> String {
        self.paint(text, self.style_fg(self.palette.muted, false))
    }

    /// Writes a full framed document to `stderr` with leading and trailing blank line.
    pub fn emit_stderr_block(&self, lines: &[String]) {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr);
        for line in lines {
            let _ = writeln!(stderr, "{line}");
        }
        let _ = writeln!(stderr);
    }
}

impl Palette {
    /// Loads `~/.config/cloudishbenne/cli-style.toml` if present; otherwise returns defaults.
    #[must_use]
    pub fn load_default() -> Self {
        let mut palette = Self::default();
        let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
            return palette;
        };
        let path = home.join(".config/cloudishbenne/cli-style.toml");
        let Ok(content) = fs::read_to_string(path) else {
            return palette;
        };
        let Ok(doc) = content.parse::<toml::Table>() else {
            return palette;
        };

        let theme_name = env::var("CB_THEME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                doc.get("meta")
                    .and_then(toml::Value::as_table)
                    .and_then(|m| m.get("theme"))
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "dark".to_owned());

        if let Some(symbols) = doc.get("symbols").and_then(toml::Value::as_table) {
            if let Some(s) = symbols.get("ok").and_then(toml::Value::as_str) {
                s.clone_into(&mut palette.sym_ok);
            }
            if let Some(s) = symbols.get("next").and_then(toml::Value::as_str) {
                s.clone_into(&mut palette.sym_next);
            }
            if let Some(s) = symbols.get("warn").and_then(toml::Value::as_str) {
                s.clone_into(&mut palette.sym_warn);
            }
            if let Some(s) = symbols.get("err").and_then(toml::Value::as_str) {
                s.clone_into(&mut palette.sym_err);
            }
            if let Some(s) = symbols.get("info").and_then(toml::Value::as_str) {
                s.clone_into(&mut palette.sym_info);
            }
        }

        if let Some(themes) = doc.get("themes").and_then(toml::Value::as_table)
            && let Some(t) = themes
                .get(&theme_name)
                .or_else(|| themes.get("dark"))
                .and_then(toml::Value::as_table)
        {
            if let Some(c) = t
                .get("primary")
                .and_then(toml::Value::as_str)
                .and_then(parse_hex)
            {
                palette.primary = c;
            }
            if let Some(c) = t
                .get("secondary")
                .and_then(toml::Value::as_str)
                .and_then(parse_hex)
            {
                palette.secondary = c;
            }
            if let Some(c) = t
                .get("success")
                .and_then(toml::Value::as_str)
                .and_then(parse_hex)
            {
                palette.success = c;
            }
            if let Some(c) = t
                .get("next")
                .and_then(toml::Value::as_str)
                .and_then(parse_hex)
            {
                palette.next = c;
            }
            if let Some(c) = t
                .get("tertiary")
                .and_then(toml::Value::as_str)
                .and_then(parse_hex)
            {
                palette.warn = c;
            }
            if let Some(c) = t
                .get("destructive")
                .and_then(toml::Value::as_str)
                .and_then(parse_hex)
            {
                palette.err = c;
            }
            if let Some(c) = t
                .get("muted_foreground")
                .and_then(toml::Value::as_str)
                .and_then(parse_hex)
            {
                palette.muted = c;
            }
        }

        palette
    }
}

fn parse_hex(raw: &str) -> Option<RgbColor> {
    let hex = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if hex.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some(RgbColor(r, g, b))
}

#[cfg(test)]
mod tests {
    use super::{Palette, Renderer};

    #[test]
    fn non_tty_and_term_dumb_emit_zero_ansi() {
        for r in [
            Renderer::with_caps(Palette::default(), false, false, false),
            Renderer::with_caps(Palette::default(), true, false, true),
        ] {
            let line = r.ok_line("ready");
            assert!(!line.contains('\x1b'));
            assert_eq!(line, "  ✓ ready");
            assert!(!r.section("Status").contains('\x1b'));
        }
    }

    #[test]
    fn no_color_suppresses_color_but_keeps_bold_on_tty() {
        let r = Renderer::with_caps(Palette::default(), true, true, false);
        let ok = r.ok_line("ready");
        assert!(!ok.contains("38;2;"), "semantic color must be suppressed");
        let heading = r.section("Status");
        assert!(
            heading.contains("\x1b[1m"),
            "bold may remain on capable TTY"
        );
    }

    #[test]
    fn tty_with_color_emits_truecolor_semantic_escapes() {
        let r = Renderer::with_caps(Palette::default(), true, false, false);
        let ok = r.ok_line("ready");
        assert!(ok.contains("38;2;74;222;128"));
    }
}
