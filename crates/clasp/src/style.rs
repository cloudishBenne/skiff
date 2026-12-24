use anstream::{AutoStream, ColorChoice};
use anstyle::{Color, RgbColor, Style};
use clap::Command;
use clap::builder::Styles;
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

/// Semantic palette loaded from `~/.config/cloudishbenne/cli-style.toml` with
/// built-in cloudishBenne Material You Dark defaults.
#[derive(Clone, Debug, Eq, PartialEq)]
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
    pub sym_focus_bar: String,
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
            sym_focus_bar: "▎".to_owned(),
        }
    }
}

impl Palette {
    /// Loads `~/.config/cloudishbenne/cli-style.toml` if present; otherwise returns defaults.
    #[must_use]
    pub fn load_default() -> Self {
        let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
            return Self::default();
        };
        let path = home.join(".config/cloudishbenne/cli-style.toml");
        let Ok(content) = fs::read_to_string(path) else {
            return Self::default();
        };
        let env_theme = env::var("CB_THEME")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        Self::parse_toml_str(&content, env_theme.as_deref())
    }

    /// Parses a `cli-style.toml` document in a single pass without requiring an external TOML
    /// parser crate.
    #[must_use]
    pub fn parse_toml_str(content: &str, theme_override: Option<&str>) -> Self {
        #[derive(Default)]
        struct ThemeOverrides {
            primary: Option<RgbColor>,
            secondary: Option<RgbColor>,
            success: Option<RgbColor>,
            next: Option<RgbColor>,
            warn: Option<RgbColor>,
            err: Option<RgbColor>,
            muted: Option<RgbColor>,
        }

        let mut palette = Self::default();
        let mut file_theme: Option<&str> = None;
        let mut section = "";
        let mut themes: Vec<(&str, ThemeOverrides)> = Vec::new();
        let mut active_theme_idx: Option<usize> = None;

        for raw_line in content.lines() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if let Some(hdr) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = hdr.trim();
                active_theme_idx = section.strip_prefix("themes.").map(|name| {
                    if let Some(idx) = themes.iter().position(|(existing, _)| *existing == name) {
                        idx
                    } else {
                        themes.push((name, ThemeOverrides::default()));
                        themes.len() - 1
                    }
                });
                continue;
            }
            let Some((key, val)) = parse_kv_str(line) else {
                continue;
            };
            if let Some(idx) = active_theme_idx {
                if let Some(color) = parse_hex(val) {
                    let overrides = &mut themes[idx].1;
                    match key {
                        "primary" => overrides.primary = Some(color),
                        "secondary" => overrides.secondary = Some(color),
                        "success" => overrides.success = Some(color),
                        "next" => overrides.next = Some(color),
                        "tertiary" => overrides.warn = Some(color),
                        "destructive" => overrides.err = Some(color),
                        "muted_foreground" => overrides.muted = Some(color),
                        _ => {}
                    }
                }
                continue;
            }
            match section {
                "meta" if key == "theme" && !val.trim().is_empty() => {
                    file_theme = Some(val.trim());
                }
                "symbols" if is_safe_symbol(val) => match key {
                    "ok" => val.clone_into(&mut palette.sym_ok),
                    "next" => val.clone_into(&mut palette.sym_next),
                    "warn" => val.clone_into(&mut palette.sym_warn),
                    "err" => val.clone_into(&mut palette.sym_err),
                    "info" => val.clone_into(&mut palette.sym_info),
                    "focus_bar" => val.clone_into(&mut palette.sym_focus_bar),
                    _ => {}
                },
                _ => {}
            }
        }

        let target_theme = theme_override.or(file_theme).unwrap_or("dark");
        let chosen = themes
            .iter()
            .find(|(name, _)| *name == target_theme)
            .or_else(|| themes.iter().find(|(name, _)| *name == "dark"));
        if let Some((_, overrides)) = chosen {
            if let Some(c) = overrides.primary {
                palette.primary = c;
            }
            if let Some(c) = overrides.secondary {
                palette.secondary = c;
            }
            if let Some(c) = overrides.success {
                palette.success = c;
            }
            if let Some(c) = overrides.next {
                palette.next = c;
            }
            if let Some(c) = overrides.warn {
                palette.warn = c;
            }
            if let Some(c) = overrides.err {
                palette.err = c;
            }
            if let Some(c) = overrides.muted {
                palette.muted = c;
            }
        }

        palette
    }

    /// Builds `clap::builder::Styles` mapped from this palette's Material You semantic colors.
    ///
    /// Returns [`Styles::plain()`] (0 ANSI) when `color_enabled` is `false`.
    #[must_use]
    pub fn clap_styles(&self, color_enabled: bool) -> Styles {
        if !color_enabled {
            return Styles::plain();
        }
        Styles::styled()
            .header(Style::new().bold().fg_color(Some(Color::Rgb(self.primary))))
            .usage(Style::new().bold().fg_color(Some(Color::Rgb(self.primary))))
            .literal(Style::new().bold().fg_color(Some(Color::Rgb(self.next))))
            .placeholder(Style::new().fg_color(Some(Color::Rgb(self.secondary))))
            .valid(Style::new().bold().fg_color(Some(Color::Rgb(self.success))))
            .invalid(Style::new().bold().fg_color(Some(Color::Rgb(self.warn))))
            .error(Style::new().bold().fg_color(Some(Color::Rgb(self.err))))
            .context(Style::new().fg_color(Some(Color::Rgb(self.muted))))
            .context_value(Style::new().fg_color(Some(Color::Rgb(self.secondary))))
    }
}

/// Returns `true` if `--no-color` appears in `argv` before any `--` argument terminator.
#[must_use]
pub fn argv_has_no_color(argv: &[String]) -> bool {
    for arg in argv.iter().skip(1) {
        if arg == "--" {
            break;
        }
        if arg == "--no-color" {
            return true;
        }
    }
    false
}

/// Pure strict color contract: returns `true` ONLY when the stream is a TTY and neither
/// `NO_COLOR`/`--no-color` nor `TERM=dumb` suppresses styling.
#[must_use]
pub const fn color_enabled(is_tty: bool, no_color: bool, term_dumb: bool) -> bool {
    is_tty && !no_color && !term_dumb
}

/// Reads standard color suppression environment variables (`NO_COLOR` non-empty, `TERM=dumb`).
#[must_use]
pub fn env_color_suppression() -> (bool, bool) {
    let no_color_env = env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let term_dumb = env::var("TERM").is_ok_and(|t| t == "dumb");
    (no_color_env, term_dumb)
}

/// Applies `Palette`-derived styles and strict color policy to a `clap::Command`.
#[must_use]
pub fn style_clap_command(cmd: Command, palette: &Palette, enable_color: bool) -> Command {
    let choice = if enable_color {
        clap::ColorChoice::Always
    } else {
        clap::ColorChoice::Never
    };
    cmd.styles(palette.clap_styles(enable_color)).color(choice)
}

/// Renders a `clap::Error` respecting strict per-stream color capability (0 ANSI when disabled).
#[must_use]
pub fn render_clap_error(err: &clap::Error, enable_color: bool) -> String {
    if enable_color {
        err.render().ansi().to_string()
    } else {
        err.render().to_string()
    }
}

/// Per-invocation terminal/color context that queries TTY and environment color suppression
/// once and loads `~/.config/cloudishbenne/cli-style.toml` lazily only when color is enabled
/// and styled output or a styled `clap` error is actually rendered.
#[derive(Clone, Debug)]
pub struct StyleContext {
    stdout_tty: bool,
    stderr_tty: bool,
    env_suppressed: bool,
    palette: Arc<OnceLock<Palette>>,
    loader: fn() -> Palette,
}

impl StyleContext {
    /// Probes `stdout`/`stderr` TTY status and color suppression environment variables once.
    #[must_use]
    pub fn detect() -> Self {
        let (no_color_env, term_dumb) = env_color_suppression();
        Self::with_caps_and_loader(
            io::stdout().is_terminal(),
            io::stderr().is_terminal(),
            no_color_env || term_dumb,
            Palette::load_default,
        )
    }

    /// Constructs a `StyleContext` with explicit terminal/environment capabilities and palette loader.
    #[must_use]
    pub fn with_caps_and_loader(
        stdout_tty: bool,
        stderr_tty: bool,
        env_suppressed: bool,
        loader: fn() -> Palette,
    ) -> Self {
        Self {
            stdout_tty,
            stderr_tty,
            env_suppressed,
            palette: Arc::new(OnceLock::new()),
            loader,
        }
    }

    fn palette(&self) -> &Palette {
        self.palette.get_or_init(self.loader)
    }

    /// Parses a `clap::Parser` from `argv`, deferring `cli-style.toml` loading until a styled
    /// help/version/error message is actually rendered to a color-capable TTY.
    ///
    /// # Errors
    /// Returns the intended process exit code (`0` for `--help`/`--version`, `2` for usage errors)
    /// after writing the formatted output to the appropriate stream (`stdout` or `stderr`).
    pub fn parse_cli<T: clap::Parser>(&self, argv: &[String]) -> Result<T, i32> {
        let no_color = argv_has_no_color(argv) || self.env_suppressed;
        let plain_cmd = T::command()
            .styles(Styles::plain())
            .color(clap::ColorChoice::Never);

        let err = match plain_cmd.try_get_matches_from(argv) {
            Ok(matches) => match T::from_arg_matches(&matches) {
                Ok(parsed) => return Ok(parsed),
                Err(err) => err,
            },
            Err(err) => err,
        };

        let target_tty = if err.use_stderr() {
            self.stderr_tty
        } else {
            self.stdout_tty
        };
        let allow = color_enabled(target_tty, no_color, false);
        if allow {
            let styled_cmd = style_clap_command(T::command(), self.palette(), true);
            let styled_err = match styled_cmd.try_get_matches_from(argv) {
                Ok(matches) => match T::from_arg_matches(&matches) {
                    Ok(parsed) => return Ok(parsed),
                    Err(styled_err) => styled_err,
                },
                Err(styled_err) => styled_err,
            };
            emit_clap_error(&styled_err, true);
            Err(styled_err.exit_code())
        } else {
            emit_clap_error(&err, false);
            Err(err.exit_code())
        }
    }

    /// Constructs a `stderr` renderer sharing this context's TTY/env probes and lazy palette.
    #[must_use]
    pub fn renderer_stderr(&self, no_color_flag: bool) -> Renderer {
        self.renderer_for(self.stderr_tty, no_color_flag)
    }

    /// Constructs a `stdout` renderer sharing this context's TTY/env probes and lazy palette.
    #[must_use]
    pub fn renderer_stdout(&self, no_color_flag: bool) -> Renderer {
        self.renderer_for(self.stdout_tty, no_color_flag)
    }

    fn renderer_for(&self, is_tty: bool, no_color_flag: bool) -> Renderer {
        let ansi_ok = color_enabled(is_tty, no_color_flag || self.env_suppressed, false);
        if ansi_ok {
            Renderer {
                palette: PaletteSource::Lazy {
                    cell: Arc::clone(&self.palette),
                    loader: self.loader,
                },
                ansi_ok: true,
            }
        } else {
            Renderer {
                palette: PaletteSource::Eager(Palette::default()),
                ansi_ok: false,
            }
        }
    }
}

/// Parses a `clap::Parser` from `argv` with `cli-style.toml` colors and strict 0-ANSI fallback
/// on `NO_COLOR`, `--no-color`, `TERM=dumb`, or non-TTY output streams.
///
/// # Errors
/// Returns the intended process exit code (`0` for `--help`/`--version`, `2` for usage errors)
/// after writing the formatted output to the appropriate stream (`stdout` or `stderr`).
#[allow(clippy::needless_pass_by_value)]
pub fn parse_cli_styled<T: clap::Parser>(argv: Vec<String>) -> Result<T, i32> {
    StyleContext::detect().parse_cli(&argv)
}

fn emit_clap_error(err: &clap::Error, enable_color: bool) {
    let text = render_clap_error(err, enable_color);
    let choice = if enable_color {
        ColorChoice::Always
    } else {
        ColorChoice::Never
    };
    if err.use_stderr() {
        let mut stream = AutoStream::new(io::stderr().lock(), choice);
        let _ = stream.write_all(text.as_bytes());
        let _ = stream.flush();
    } else {
        let mut stream = AutoStream::new(io::stdout().lock(), choice);
        let _ = stream.write_all(text.as_bytes());
        let _ = stream.flush();
    }
}

#[derive(Clone, Debug)]
enum PaletteSource {
    Eager(Palette),
    Lazy {
        cell: Arc<OnceLock<Palette>>,
        loader: fn() -> Palette,
    },
}

/// Per-stream TTY/color-aware renderer obeying `cli-style.toml` and strict 0-ANSI suppression.
#[derive(Clone, Debug)]
pub struct Renderer {
    palette: PaletteSource,
    ansi_ok: bool,
}

impl Renderer {
    /// Constructs a renderer for `stderr` respecting `NO_COLOR`, `--no-color`,
    /// `TERM=dumb`, and actual TTY capability.
    #[must_use]
    pub fn for_stderr(no_color_flag: bool) -> Self {
        StyleContext::detect().renderer_stderr(no_color_flag)
    }

    /// Creates a renderer targeting `stdout`.
    #[must_use]
    pub fn for_stdout(no_color_flag: bool) -> Self {
        StyleContext::detect().renderer_stdout(no_color_flag)
    }

    /// Constructs a renderer with explicit capabilities (pure & deterministic for tests).
    ///
    /// Strict contract: when `!is_tty`, `no_color`, or `term_dumb`, emits **zero ANSI escapes**.
    #[must_use]
    pub const fn with_caps(
        palette: Palette,
        is_tty: bool,
        no_color: bool,
        term_dumb: bool,
    ) -> Self {
        Self {
            palette: PaletteSource::Eager(palette),
            ansi_ok: is_tty && !no_color && !term_dumb,
        }
    }

    fn palette(&self) -> &Palette {
        match &self.palette {
            PaletteSource::Eager(palette) => palette,
            PaletteSource::Lazy { cell, loader } => cell.get_or_init(*loader),
        }
    }

    #[must_use]
    pub const fn ansi_enabled(&self) -> bool {
        self.ansi_ok
    }

    #[must_use]
    pub fn paint(&self, text: &str, style: Style) -> String {
        if !self.ansi_ok {
            return text.to_owned();
        }
        format!("{style}{text}{style:#}")
    }

    fn style_fg(&self, color: RgbColor, bold: bool) -> Style {
        if !self.ansi_ok {
            return Style::new();
        }
        let mut style = Style::new().fg_color(Some(Color::Rgb(color)));
        if bold {
            style = style.bold();
        }
        style
    }

    #[must_use]
    pub fn header(&self, title: &str, subtitle: &str) -> String {
        let palette = self.palette();
        let bar = self.paint(
            &palette.sym_focus_bar,
            self.style_fg(palette.secondary, false),
        );
        let title_styled = self.paint(title, self.style_fg(palette.primary, true));
        if subtitle.is_empty() {
            format!("{bar} {title_styled}")
        } else {
            let sub_styled = self.paint(subtitle, self.style_fg(palette.muted, false));
            format!("{bar} {title_styled} {sub_styled}")
        }
    }

    #[must_use]
    pub fn section(&self, heading: &str) -> String {
        let style = if self.ansi_ok {
            Style::new().bold()
        } else {
            Style::new()
        };
        self.paint(heading, style)
    }

    #[must_use]
    pub fn ok_line(&self, message: &str) -> String {
        let palette = self.palette();
        let sym = self.paint(&palette.sym_ok, self.style_fg(palette.success, false));
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn next_line(&self, message: &str) -> String {
        let palette = self.palette();
        let sym = self.paint(&palette.sym_next, self.style_fg(palette.next, false));
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn warn_line(&self, message: &str) -> String {
        let palette = self.palette();
        let sym = self.paint(&palette.sym_warn, self.style_fg(palette.warn, false));
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn err_line(&self, message: &str) -> String {
        let palette = self.palette();
        let sym = self.paint(&palette.sym_err, self.style_fg(palette.err, false));
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn info_line(&self, message: &str) -> String {
        let palette = self.palette();
        let sym = self.paint(&palette.sym_info, self.style_fg(palette.muted, false));
        format!("  {sym} {message}")
    }

    #[must_use]
    pub fn dim(&self, text: &str) -> String {
        let palette = self.palette();
        self.paint(text, self.style_fg(palette.muted, false))
    }

    /// Writes a single line to `stderr` through `anstream` respecting this renderer's ANSI policy.
    pub fn emit_stderr_line(&self, line: &str) {
        let choice = if self.ansi_ok {
            ColorChoice::Always
        } else {
            ColorChoice::Never
        };
        let mut stderr = AutoStream::new(io::stderr().lock(), choice);
        let _ = writeln!(stderr, "{line}");
    }

    /// Writes a full framed document to `stderr` with leading and trailing blank line.
    pub fn emit_stderr_block(&self, lines: &[String]) {
        let choice = if self.ansi_ok {
            ColorChoice::Always
        } else {
            ColorChoice::Never
        };
        let mut stderr = AutoStream::new(io::stderr().lock(), choice);
        let _ = writeln!(stderr);
        for line in lines {
            let _ = writeln!(stderr, "{line}");
        }
        let _ = writeln!(stderr);
    }

    /// Writes a full framed document to `stdout` with leading and trailing blank line.
    pub fn emit_stdout_block(&self, lines: &[String]) {
        let choice = if self.ansi_ok {
            ColorChoice::Always
        } else {
            ColorChoice::Never
        };
        let mut stdout = AutoStream::new(io::stdout().lock(), choice);
        let _ = writeln!(stdout);
        for line in lines {
            let _ = writeln!(stdout, "{line}");
        }
        let _ = writeln!(stdout);
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..idx];
        }
    }
    line
}

fn parse_kv_str(line: &str) -> Option<(&str, &str)> {
    let (key, raw_val) = line.split_once('=')?;
    let key = key.trim();
    let raw_val = raw_val.trim();
    let inner = raw_val.strip_prefix('"')?.strip_suffix('"')?;
    Some((key, inner))
}

fn is_safe_symbol(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(char::is_control)
}

fn parse_hex(raw: &str) -> Option<RgbColor> {
    let hex = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some(RgbColor(r, g, b))
}

#[cfg(test)]
mod tests {
    use super::{
        Palette, Renderer, argv_has_no_color, color_enabled, render_clap_error, style_clap_command,
    };
    use anstyle::RgbColor;
    use clap::{Arg, Command};

    #[test]
    fn non_tty_term_dumb_and_no_color_emit_zero_ansi() {
        for r in [
            Renderer::with_caps(Palette::default(), false, false, false),
            Renderer::with_caps(Palette::default(), true, false, true),
            Renderer::with_caps(Palette::default(), true, true, false),
        ] {
            assert!(!r.ansi_enabled());
            for rendered in [
                r.header("skiff status", "workstation"),
                r.section("Status"),
                r.ok_line("ready"),
                r.next_line("skiff connect"),
                r.warn_line("offline"),
                r.err_line("failed"),
                r.info_line("probing"),
                r.dim("detail"),
            ] {
                assert!(
                    !rendered.contains('\x1b'),
                    "unexpected ANSI escape in {rendered:?}"
                );
            }
            assert_eq!(r.header("skiff status", "ws"), "▎ skiff status ws");
            assert_eq!(r.ok_line("ready"), "  ✓ ready");
        }
    }

    #[test]
    fn tty_with_color_emits_truecolor_semantic_escapes() {
        let r = Renderer::with_caps(Palette::default(), true, false, false);
        assert!(r.ansi_enabled());
        assert!(r.ok_line("ready").contains("38;2;74;222;128"));
        assert!(r.header("skiff", "ws").contains("38;2;115;154;255"));
        assert!(r.header("skiff", "ws").contains("▎"));
    }

    #[test]
    fn clap_styles_emit_palette_colors_when_enabled_and_zero_ansi_when_suppressed() {
        let palette = Palette::default();
        let make_cmd = || {
            Command::new("demo")
                .about("Short description")
                .arg(Arg::new("target").long("target").value_name("PROFILE"))
                .subcommand(Command::new("ping").about("Check broker"))
        };

        // Colored TTY case
        let styled_err = style_clap_command(make_cmd(), &palette, true)
            .try_get_matches_from(["demo", "--help"])
            .unwrap_err();
        let colored_help = render_clap_error(&styled_err, true);
        assert!(
            colored_help.contains("38;2;115;154;255"),
            "header/usage should use palette primary (#739aff): {colored_help:?}"
        );
        assert!(
            colored_help.contains("38;2;17;160;225"),
            "literal flags/commands should use palette next (#11a0e1): {colored_help:?}"
        );
        assert!(
            colored_help.contains("38;2;179;145;255"),
            "placeholders should use palette secondary (#b391ff): {colored_help:?}"
        );

        // Suppressed cases: NO_COLOR / --no-color / TERM=dumb / non-TTY
        for allow in [
            color_enabled(false, false, false),
            color_enabled(true, true, false),
            color_enabled(true, false, true),
        ] {
            assert!(!allow);
            let plain_err = style_clap_command(make_cmd(), &palette, allow)
                .try_get_matches_from(["demo", "--help"])
                .unwrap_err();
            let plain_help = render_clap_error(&plain_err, allow);
            assert!(
                !plain_help.contains('\x1b'),
                "suppressed help must contain zero ANSI: {plain_help:?}"
            );

            let bad_arg_err = style_clap_command(make_cmd(), &palette, allow)
                .try_get_matches_from(["demo", "--does-not-exist"])
                .unwrap_err();
            let plain_bad = render_clap_error(&bad_arg_err, allow);
            assert!(
                !plain_bad.contains('\x1b'),
                "suppressed error must contain zero ANSI: {plain_bad:?}"
            );
        }
    }

    #[test]
    fn argv_no_color_respects_double_dash_terminator() {
        assert!(argv_has_no_color(&[
            "skiff".to_owned(),
            "--no-color".to_owned(),
            "--help".to_owned(),
        ]));
        assert!(!argv_has_no_color(&[
            "skiff".to_owned(),
            "exec".to_owned(),
            "--".to_owned(),
            "ls".to_owned(),
            "--no-color".to_owned(),
        ]));
    }

    #[test]
    fn parses_cli_style_toml_themes_and_symbols() {
        let sample = r##"
[meta]
theme = "dark-high-contrast"

[symbols]
ok = "OK"
focus_bar = "|"

[themes.dark]
primary = "#739aff"

[themes.dark-high-contrast]
primary = "#dee5ff" # high contrast cobalt
destructive = "#ffdedb"
"##;
        let pal = Palette::parse_toml_str(sample, None);
        assert_eq!(pal.primary, RgbColor(0xde, 0xe5, 0xff));
        assert_eq!(pal.err, RgbColor(0xff, 0xde, 0xdb));
        assert_eq!(pal.sym_ok, "OK");
        assert_eq!(pal.sym_focus_bar, "|");

        let override_pal = Palette::parse_toml_str(sample, Some("dark"));
        assert_eq!(override_pal.primary, RgbColor(0x73, 0x9a, 0xff));
    }

    #[test]
    fn rejects_control_chars_in_symbols_and_non_ascii_6byte_hex_without_panic() {
        let malicious = "[symbols]\nok = \"\x1b[31mEVIL\"\nfocus_bar = \"a\nb\"\n\n\
                         [themes.dark]\nprimary = \"#äöü\"\nsecondary = \"äöü\"\n";
        let pal = Palette::parse_toml_str(malicious, None);
        assert_eq!(pal.sym_ok, "✓");
        assert_eq!(pal.sym_focus_bar, "▎");
        assert_eq!(pal.primary, Palette::default().primary);
        assert_eq!(pal.secondary, Palette::default().secondary);

        let r = Renderer::with_caps(pal, true, true, false);
        assert!(!r.ok_line("safe").contains('\x1b'));
        assert!(!r.header("skiff", "ws").contains('\x1b'));
    }

    #[test]
    fn style_context_loads_palette_lazily_and_never_when_color_disabled() {
        use super::StyleContext;
        use clap::Parser;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug, Parser)]
        #[command(name = "demo")]
        struct DemoCli {
            #[arg(long)]
            no_color: bool,
            #[arg(long)]
            flag: bool,
        }

        static DISABLED_LOADS: AtomicUsize = AtomicUsize::new(0);
        fn count_disabled_load() -> Palette {
            DISABLED_LOADS.fetch_add(1, Ordering::SeqCst);
            Palette::default()
        }

        static LAZY_LOADS: AtomicUsize = AtomicUsize::new(0);
        fn count_lazy_load() -> Palette {
            LAZY_LOADS.fetch_add(1, Ordering::SeqCst);
            Palette::default()
        }

        // Disabled via env suppression, non-TTY, or --no-color: zero palette loads even on output.
        for (stdout_tty, stderr_tty, env_suppressed, no_color_flag) in [
            (false, false, false, false),
            (true, true, true, false),
            (true, true, false, true),
        ] {
            let ctx = StyleContext::with_caps_and_loader(
                stdout_tty,
                stderr_tty,
                env_suppressed,
                count_disabled_load,
            );
            let argv = vec!["demo".to_owned(), "--flag".to_owned()];
            let parsed: DemoCli = ctx.parse_cli(&argv).expect("parse ok");
            assert!(parsed.flag);
            let err_r = ctx.renderer_stderr(no_color_flag);
            let out_r = ctx.renderer_stdout(no_color_flag);
            assert!(!err_r.ansi_enabled());
            assert!(!out_r.ansi_enabled());
            assert!(!err_r.ok_line("ok").contains('\x1b'));
            assert!(!out_r.header("demo", "sub").contains('\x1b'));
        }
        assert_eq!(DISABLED_LOADS.load(Ordering::SeqCst), 0);

        // Enabled TTY: parsing + constructing renderers loads 0 times until styled output renders.
        let ctx = StyleContext::with_caps_and_loader(true, true, false, count_lazy_load);
        let argv = vec!["demo".to_owned(), "--flag".to_owned()];
        let parsed: DemoCli = ctx.parse_cli(&argv).expect("parse ok");
        assert!(parsed.flag);
        let err_r = ctx.renderer_stderr(false);
        let out_r = ctx.renderer_stdout(false);
        assert!(err_r.ansi_enabled());
        assert!(out_r.ansi_enabled());
        assert_eq!(LAZY_LOADS.load(Ordering::SeqCst), 0);

        // Rendering across both stderr and stdout renderers loads palette exactly once.
        assert!(err_r.ok_line("ready").contains("38;2;74;222;128"));
        assert!(out_r.header("demo", "ws").contains("38;2;115;154;255"));
        assert_eq!(LAZY_LOADS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn single_pass_parse_toml_handles_section_order_and_fallbacks() {
        let sample = r##"
[themes.dark]
primary = "#112233"

[themes.custom]
primary = "#abcdef"
tertiary = "#fedcba"

[meta]
theme = "custom"
"##;
        let pal = Palette::parse_toml_str(sample, None);
        assert_eq!(pal.primary, RgbColor(0xab, 0xcd, 0xef));
        assert_eq!(pal.warn, RgbColor(0xfe, 0xdc, 0xba));

        // Unknown theme falls back to themes.dark.
        let fallback = Palette::parse_toml_str(sample, Some("nonexistent"));
        assert_eq!(fallback.primary, RgbColor(0x11, 0x22, 0x33));

        // Present but empty theme table does NOT fall back to themes.dark.
        let empty_theme = "[themes.dark]\nprimary = \"#112233\"\n[themes.empty]\n";
        let chosen = Palette::parse_toml_str(empty_theme, Some("empty"));
        assert_eq!(chosen.primary, Palette::default().primary);
    }
}
