/// Supported shells for `skiff completions <shell>`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionShell {
    Bash,
    Fish,
    Zsh,
}

/// Renders a zero-dependency completion script for `skiff` with dynamic profile lookup.
#[must_use]
pub fn render_completions(shell: CompletionShell) -> &'static str {
    match shell {
        CompletionShell::Bash => BASH_COMPLETION,
        CompletionShell::Fish => FISH_COMPLETION,
        CompletionShell::Zsh => ZSH_COMPLETION,
    }
}

const BASH_COMPLETION: &str = r#"# bash completion for skiff
_skiff_profiles() {
    skiff profiles --json 2>/dev/null | sed -n 's/^[[:space:]]*"name":[[:space:]]*"\([^"]*\)".*/\1/p'
}

_skiff_completions() {
    local cur prev sub
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    sub="${COMP_WORDS[1]:-}"

    local subs="connect wake exec clip status doctor profiles ls sessions init completions"

    if [[ $COMP_CWORD -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "$subs --config --json --no-color --verbose --help --version" -- "$cur") )
        return 0
    fi

    case "$prev" in
        --config|-f|--file)
            COMPREPLY=( $(compgen -f -- "$cur") )
            return 0
            ;;
        --target)
            COMPREPLY=( $(compgen -W "$(_skiff_profiles)" -- "$cur") )
            return 0
            ;;
    esac

    case "$sub" in
        connect)
            if [[ $cur == -* ]]; then
                COMPREPLY=( $(compgen -W "-s --session --clasp --allow-clasp-get --clasp-max-gets --allow-clasp-open --clasp-max-opens -L --local-forward --wake-lock --dry-run --no-reconnect --json --no-color --verbose" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "$(_skiff_profiles)" -- "$cur") )
            fi
            ;;
        wake)
            if [[ $cur == -* ]]; then
                COMPREPLY=( $(compgen -W "--no-wait --timeout --json --no-color --verbose" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "$(_skiff_profiles)" -- "$cur") )
            fi
            ;;
        exec)
            if [[ $cur == -* ]]; then
                COMPREPLY=( $(compgen -W "--wake -t --tty --clasp --allow-clasp-open --clasp-max-opens -L --local-forward --wake-lock --dry-run --json --no-color --verbose" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "$(_skiff_profiles)" -- "$cur") )
            fi
            ;;
        clip)
            COMPREPLY=( $(compgen -W "--local --ssh -t --tty --target --wake -f --file --no-source --sanitize-urls --no-redact --no-clipboard --print-transcript --max-bytes --json --no-color --verbose" -- "$cur") )
            ;;
        status|doctor|sessions)
            if [[ $cur == -* ]]; then
                COMPREPLY=( $(compgen -W "--json --no-color --verbose" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "$(_skiff_profiles)" -- "$cur") )
            fi
            ;;
        profiles|ls)
            COMPREPLY=( $(compgen -W "--probe --json --no-color --verbose" -- "$cur") )
            ;;
        init)
            COMPREPLY=( $(compgen -W "--path --force --json --no-color" -- "$cur") )
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash fish zsh" -- "$cur") )
            ;;
    esac
}

complete -F _skiff_completions skiff
"#;

const FISH_COMPLETION: &str = r#"# fish completion for skiff
function __skiff_profiles
    skiff profiles --json 2>/dev/null | string match -r '"name":\s*"([^"]+)"' | string replace -r '^"name":\s*"([^"]+)"$' '$1'
end

set -l __skiff_subs connect wake exec clip status doctor profiles ls sessions init completions

complete -c skiff -f
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a connect -d "Converge and attach to remote Zellij"
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a wake -d "Send UDP WoL and wait for SSH"
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a exec -d "Run a single remote command over SSH"
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a clip -d "Run Bash from clipboard/stdin locally or over SSH"
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a status -d "Probe home path, host, and SSH banner"
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a doctor -d "Run local and remote diagnostics"
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a profiles -d "List configured host profiles"
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a sessions -d "List active remote Zellij sessions"
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a init -d "Create synthetic config.toml (0600)"
complete -c skiff -n "not __fish_seen_subcommand_from $__skiff_subs" -a completions -d "Print shell completions"

# Global flags
complete -c skiff -l config -r -F -d "Path to config.toml"
complete -c skiff -l json -d "Emit machine-readable JSON"
complete -c skiff -l no-color -d "Disable semantic colors"
complete -c skiff -s v -l verbose -d "Verbose diagnostic output"

# Profile arguments
complete -c skiff -n "__fish_seen_subcommand_from connect wake exec status doctor sessions" -a "(__skiff_profiles)" -d "Configured profile"

# Subcommand flags
complete -c skiff -n "__fish_seen_subcommand_from connect" -s s -l session -r -d "Override remote Zellij session"
complete -c skiff -n "__fish_seen_subcommand_from connect" -l clasp -d "Enable Clasp SSH clipboard bridge"
complete -c skiff -n "__fish_seen_subcommand_from connect" -l allow-clasp-get -d "Allow bounded remote clasp get"
complete -c skiff -n "__fish_seen_subcommand_from connect" -l clasp-max-gets -r -d "Finite clasp get budget"
complete -c skiff -n "__fish_seen_subcommand_from connect" -l allow-clasp-open -d "Allow bounded remote clasp open URLs"
complete -c skiff -n "__fish_seen_subcommand_from connect" -l clasp-max-opens -r -d "Finite clasp open budget"
complete -c skiff -n "__fish_seen_subcommand_from connect" -s L -l local-forward -r -d "Loopback-only local port forward"
complete -c skiff -n "__fish_seen_subcommand_from connect" -l wake-lock -d "Hold termux-wake-lock during session"
complete -c skiff -n "__fish_seen_subcommand_from connect" -l dry-run -d "Print resolved SSH command without connecting"
complete -c skiff -n "__fish_seen_subcommand_from connect" -l no-reconnect -d "Disable automatic reconvergence"

complete -c skiff -n "__fish_seen_subcommand_from wake" -l no-wait -d "Send WoL without waiting"
complete -c skiff -n "__fish_seen_subcommand_from wake" -l timeout -r -d "Override wait timeout (seconds)"

complete -c skiff -n "__fish_seen_subcommand_from exec" -l wake -d "Wake and converge target before executing"
complete -c skiff -n "__fish_seen_subcommand_from exec" -s t -l tty -d "Allocate interactive remote TTY"
complete -c skiff -n "__fish_seen_subcommand_from exec" -l clasp -d "Enable Clasp clipboard/URL bridge"
complete -c skiff -n "__fish_seen_subcommand_from exec" -l allow-clasp-open -d "Allow bounded remote clasp open URLs"
complete -c skiff -n "__fish_seen_subcommand_from exec" -l clasp-max-opens -r -d "Finite clasp open budget"
complete -c skiff -n "__fish_seen_subcommand_from exec" -s L -l local-forward -r -d "Loopback-only local port forward"
complete -c skiff -n "__fish_seen_subcommand_from exec" -l wake-lock -d "Hold termux-wake-lock during exec"
complete -c skiff -n "__fish_seen_subcommand_from exec" -l dry-run -d "Print resolved SSH command without executing"

complete -c skiff -n "__fish_seen_subcommand_from clip" -l local -d "Run locally (runclip)"
complete -c skiff -n "__fish_seen_subcommand_from clip" -l ssh -d "Run remotely over SSH (sshclip)"
complete -c skiff -n "__fish_seen_subcommand_from clip" -s t -l tty -d "Interactive TTY mode (no I/O capture)"
complete -c skiff -n "__fish_seen_subcommand_from clip" -l target -r -a "(__skiff_profiles)" -d "Target profile or SSH alias"
complete -c skiff -n "__fish_seen_subcommand_from clip" -l wake -d "Wake target before remote clip"
complete -c skiff -n "__fish_seen_subcommand_from clip" -s f -l file -r -F -d "Read Bash script from file"
complete -c skiff -n "__fish_seen_subcommand_from clip" -l no-source -d "Omit source in transcript"
complete -c skiff -n "__fish_seen_subcommand_from clip" -l sanitize-urls -d "Defang http(s) URLs in transcript"
complete -c skiff -n "__fish_seen_subcommand_from clip" -l no-redact -d "Disable secret redaction in transcript"
complete -c skiff -n "__fish_seen_subcommand_from clip" -l no-clipboard -d "Skip writing transcript to clipboard"
complete -c skiff -n "__fish_seen_subcommand_from clip" -l print-transcript -d "Print formatted transcript"

complete -c skiff -n "__fish_seen_subcommand_from profiles ls" -l probe -d "Probe live reachability for every profile"
complete -c skiff -n "__fish_seen_subcommand_from init" -l path -r -F -d "Destination config path"
complete -c skiff -n "__fish_seen_subcommand_from init" -l force -d "Overwrite existing config"
complete -c skiff -n "__fish_seen_subcommand_from completions" -a "bash fish zsh" -d "Shell dialect"
"#;

const ZSH_COMPLETION: &str = r#"#compdef skiff
_skiff_profiles() {
    local -a profiles
    profiles=(${(f)"$(skiff profiles --json 2>/dev/null | sed -n 's/^[[:space:]]*"name":[[:space:]]*"\([^"]*\)".*/\1/p')"})
    _describe 'profile' profiles
}

_skiff() {
    local -a commands
    commands=(
        'connect:Converge and attach to remote Zellij session'
        'wake:Send UDP WoL and wait for host/SSH readiness'
        'exec:Execute a single remote command over SSH'
        'clip:Run Bash from clipboard/stdin locally or over SSH'
        'status:Probe home path, host, and SSH banner'
        'doctor:Run local and remote diagnostics'
        'profiles:List configured profiles'
        'sessions:List active remote Zellij sessions'
        'init:Generate synthetic config.toml (mode 0600)'
        'completions:Generate shell completions'
    )

    _arguments -C \
        '--config[Path to config.toml]:file:_files' \
        '--json[Emit machine-readable JSON]' \
        '--no-color[Disable semantic colors]' \
        '(-v --verbose)'{-v,--verbose}'[Verbose diagnostic output]' \
        '1:command:->cmd' \
        '*::arg:->args'

    case "$state" in
        cmd)
            _describe 'command' commands
            ;;
        args)
            case "$words[1]" in
                connect)
                    _arguments '1:profile:_skiff_profiles' '(-s --session)'{-s,--session}'[Override Zellij session]:name:' '--clasp[Enable Clasp bridge]' '--allow-clasp-get[Allow bounded clasp get]' '--clasp-max-gets[Finite get budget]:count:' '--allow-clasp-open[Allow bounded clasp open]' '--clasp-max-opens[Finite open budget]:count:' '*'{-L,--local-forward}'[Loopback-only local port forward]:spec:' '--wake-lock[Hold termux-wake-lock]' '--dry-run[Print command only]' '--no-reconnect[Disable reconnect]'
                    ;;
                wake)
                    _arguments '1:profile:_skiff_profiles' '--no-wait[Do not wait]' '--timeout[Wait timeout seconds]:seconds:'
                    ;;
                exec)
                    _arguments '--wake[Wake before exec]' '(-t --tty)'{-t,--tty}'[Allocate TTY]' '--clasp[Enable Clasp bridge]' '--allow-clasp-open[Allow bounded clasp open]' '--clasp-max-opens[Finite open budget]:count:' '*'{-L,--local-forward}'[Loopback-only local port forward]:spec:' '--wake-lock[Hold termux-wake-lock]' '--dry-run[Print command only]' '1:profile:_skiff_profiles'
                    ;;
                clip)
                    _arguments '--local[Run locally]' '--ssh[Run over SSH]' '(-t --tty)'{-t,--tty}'[Interactive TTY mode]' '--target[Target profile]:profile:_skiff_profiles' '--wake[Wake before run]' '(-f --file)'{-f,--file}'[Script file]:file:_files' '--no-source[Omit source]' '--sanitize-urls[Defang URLs]' '--no-redact[Disable secret redaction]' '--no-clipboard[Skip clipboard]' '--print-transcript[Print transcript]'
                    ;;
                status|doctor|sessions)
                    _arguments '1:profile:_skiff_profiles'
                    ;;
                profiles|ls)
                    _arguments '--probe[Probe all profiles]'
                    ;;
                init)
                    _arguments '--path[Config path]:file:_files' '--force[Overwrite existing]'
                    ;;
                completions)
                    _arguments '1:shell:(bash fish zsh)'
                    ;;
            esac
            ;;
    esac
}

compdef _skiff skiff
"#;

#[cfg(test)]
mod tests {
    use super::{CompletionShell, render_completions};

    #[test]
    fn renders_non_empty_completions_for_all_shells() {
        for (shell, needle) in [
            (
                CompletionShell::Bash,
                "complete -F _skiff_completions skiff",
            ),
            (CompletionShell::Fish, "complete -c skiff"),
            (CompletionShell::Zsh, "#compdef skiff"),
        ] {
            let script = render_completions(shell);
            assert!(script.contains(needle));
            assert!(script.contains("exec"));
            assert!(script.contains("profiles"));
            assert!(script.contains("sessions"));
        }
    }
}
