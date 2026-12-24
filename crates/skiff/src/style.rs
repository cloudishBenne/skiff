//! Re-exports the shared `cli-style.toml` palette, `clap` styles, and strict 0-ANSI renderer.

pub use clasp::style::{
    Palette, Renderer, StyleContext, argv_has_no_color, color_enabled, env_color_suppression,
    parse_cli_styled, render_clap_error, style_clap_command,
};
