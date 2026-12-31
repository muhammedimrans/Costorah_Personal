//! A command without what the shell takes away before it reads the words: line ends that end nothing, comments, and quotes
//! that are only text (`"it's"`). The checks look at the text as it was written and at this one, and the stricter answer
//! counts (`judge.rs`). So nothing here can make an answer milder.

use aineb_core::lazy::Regex;
use std::sync::OnceLock;

/// A line for sh, bash or zsh. Nothing when it stays the same.
pub fn unix(text: &str) -> Option<String> {
    if !text.contains(['\\', '#', '\'', '"']) {
        return None;
    }
    let c: Vec<char> = text.chars().collect();
    let newline = |i: usize| match (c.get(i), c.get(i + 1)) {
        (Some('\n'), _) => 1,
        (Some('\r'), Some('\n')) => 2,
        _ => 0,
    };
    let mut out = String::with_capacity(text.len());
    // what is open: `"`, `(`, and `$(` (here `s`) or a backtick inside quotes, where the words are commands again. Those are
    // written as if the quotes ended before them: `"a $(b)"` as `"a "$(b)""`
    let mut open: Vec<char> = vec![];
    // `<<END`: the lines that follow are a text, up to END
    let mut texts: Vec<String> = vec![];
    let mut i = 0;
    while i < c.len() {
        let quoted = open.last() == Some(&'"');
        match c[i] {
            '\\' if c.get(i + 1) == Some(&'\n') => i += 2,
            '\\' if matches!(c.get(i + 1), Some('"' | '\'')) => {
                out.push(' ');
                i += 2;
            }
            '\\' => {
                out.extend(&c[i..(i + 2).min(c.len())]);
                i += 2;
            }
            '"' => {
                if quoted {
                    open.pop();
                } else {
                    open.push('"');
                }
                out.push('"');
                i += 1;
            }
            '$' if c.get(i + 1) == Some(&'(') => {
                open.push(if quoted { 's' } else { '(' });
                out.push_str(if quoted { "\"$(" } else { "$(" });
                i += 2;
            }
            '`' if quoted || open.last() == Some(&'`') => {
                if quoted {
                    open.push('`');
                    out.push_str("\"`");
                } else {
                    open.pop();
                    out.push_str("`\"");
                }
                i += 1;
            }
            '\'' if quoted => {
                out.push(' ');
                i += 1;
            }
            '\'' => {
                // `$'it\'s'` is the one kind with a backslash
                let slash = i > 0 && c[i - 1] == '$';
                let mut k = i + 1;
                while k < c.len() && c[k] != '\'' {
                    k += if slash && c[k] == '\\' { 2 } else { 1 };
                }
                let k = k.min(c.len());
                out.push('\'');
                out.extend(c[i + 1..k].iter().map(|&x| if matches!(x, '"' | '\'') { ' ' } else { x }));
                out.push('\'');
                i = k + 1;
            }
            x if quoted => {
                out.push(x);
                i += 1;
            }
            '(' => {
                open.push('(');
                out.push('(');
                i += 1;
            }
            ')' => {
                let inside = open.last() == Some(&'s');
                if inside || open.last() == Some(&'(') {
                    open.pop();
                }
                out.push_str(if inside { ")\"" } else { ")" });
                i += 1;
            }
            '#' if i == 0 || c[i - 1].is_whitespace() || ";(|&".contains(c[i - 1]) => i = (i..c.len()).find(|&k| newline(k) > 0).unwrap_or(c.len()),
            '<' if c.get(i + 1) == Some(&'<') && c.get(i + 2) != Some(&'<') && (i == 0 || c[i - 1] != '<') => {
                let rest: String = c[i + 2..].iter().take(80).collect();
                static E: OnceLock<Regex> = OnceLock::new();
                let e = E.get_or_init(|| crate::pattern(r#"^-?[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|\\?([\w.!-]+))"#).unwrap());
                let m = e.captures(&rest);
                if let Some(m) = &m {
                    texts.extend((1..4).find_map(|n| m.get(n)).map(|x| x.as_str().to_string()));
                }
                let n = 2 + m.map_or(0, |m| m[0].chars().count());
                out.extend(&c[i..i + n]);
                i += n;
            }
            '\n' if !texts.is_empty() => {
                out.push('\n');
                i += 1;
                for end in texts.drain(..) {
                    // where the line with nothing but END begins and stops
                    let (mut k, mut found) = (i, None);
                    while k < c.len() {
                        let stop = (k..c.len()).find(|&x| c[x] == '\n').unwrap_or(c.len());
                        if c[k..stop].iter().collect::<String>().trim() == end {
                            found = Some(stop);
                            break;
                        }
                        k = stop + 1;
                    }
                    if let Some(stop) = found {
                        // (a shell may get it to run: there too a line can go on)
                        let t: String = c[i..stop].iter().map(|&x| if matches!(x, '"' | '\'') { ' ' } else { x }).collect();
                        out.push_str(&t.replace("\\\n", ""));
                        i = stop;
                    }
                }
            }
            x => {
                out.push(x);
                i += 1;
            }
        }
    }
    (out != text).then_some(out)
}

/// What a shell gets to run as a text: `bash <<END ... END`, `eval "$(cat <<END ... END)"`.
pub fn for_a_shell(text: &str) -> Vec<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| crate::pattern(r#"(?m)(?:\b(?:ba|z|da|k)?sh\b[^\n<]*|(?:^|[\s;|&(])(?:eval|source|\.|(?:ba|z|da|k)?sh)\s[^\n]*)<<-?[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|\\?([\w.!-]+))[^\n]*\n"#).unwrap());
    r.captures_iter(text)
        .take(8)
        .filter_map(|m| {
            let end = (1..4).find_map(|n| m.get(n))?.as_str();
            let lines: Vec<&str> = text[m.get(0)?.end()..].lines().take_while(|l| l.trim() != end).collect();
            Some(lines.join("\n")).filter(|t| !t.trim().is_empty())
        })
        .collect()
}

/// The same in PowerShell: `iex @'...'@`, `@'...'@ | powershell -`.
pub fn for_powershell(text: &str) -> Vec<String> {
    static R: OnceLock<[Regex; 2]> = OnceLock::new();
    let [runs, body] = R.get_or_init(|| {
        [r"(?i)\b(?:iex|invoke-expression|powershell|pwsh|scriptblock)\b", r#"(?s)@['\x{2018}-\x{201b}]\r?\n(.*?)\n['\x{2018}-\x{201b}]@|@["\x{201c}-\x{201e}]\r?\n(.*?)\n["\x{201c}-\x{201e}]@"#].map(|p| crate::pattern(p).unwrap())
    });
    if !text.contains('@') || !runs.is_match(text) {
        return vec![];
    }
    body.captures_iter(text).take(8).filter_map(|m| m.get(1).or(m.get(2))).map(|m| m.as_str().to_string()).filter(|t| !t.trim().is_empty()).collect()
}

/// The commands in `$(...)` and between backticks.
pub fn inner(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let (mut out, mut i) = (vec![], 0);
    while i < c.len() && out.len() < 20 {
        let end = match (c[i], c.get(i + 1)) {
            ('$', Some('(')) => {
                let mut deep = 0;
                (i + 1..c.len()).find(|&k| {
                    deep += match c[k] {
                        '(' => 1,
                        ')' => -1,
                        _ => 0,
                    };
                    deep == 0
                })
            }
            ('`', _) => (i + 1..c.len()).find(|&k| c[k] == '`'),
            _ => None,
        };
        if let Some(e) = end {
            let from = if c[i] == '$' { i + 2 } else { i + 1 };
            let t: String = c[from..e].iter().collect();
            if t.len() < text.len() && !t.trim().is_empty() {
                out.push(t);
            }
            i = if c[i] == '$' { i + 1 } else { e };
        }
        i += 1;
    }
    out
}

/// A PowerShell text without what its shell takes away before it reads the commands: a backtick at the end of a line (the
/// line goes on), comments, `` `" `` inside a text in quotes, and a single `'` or `"` in the other kind of quotes. Curly
/// quotes count as straight ones there, and `"a $(b c)"` is written `"a "$(b c)""`. Nothing when there is none of that. When
/// the quotes do not add up, only the lines are put together, all of them.
pub fn powershell(text: &str) -> Option<String> {
    if !text.contains(|c: char| matches!(c, '`' | '#' | '\'' | '"' | '\u{2018}'..='\u{201e}')) {
        return None;
    }
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 8);
    if commands(&c, 0, &mut out, 0) != Some(c.len()) {
        static R: OnceLock<Regex> = OnceLock::new();
        out = R.get_or_init(|| crate::pattern(r"`(?:\r\n|\r|\n)").unwrap()).replace_all(text, " ").into_owned();
    }
    (out != text).then_some(out)
}

/// 1 for `'`, 2 for `"`, with the curly ones
fn quote(x: char) -> u8 {
    match x {
        '\'' | '\u{2018}'..='\u{201b}' => 1,
        '"' | '\u{201c}'..='\u{201e}' => 2,
        _ => 0,
    }
}

/// How many characters the line end at `i` has.
fn newline(c: &[char], i: usize) -> usize {
    match (c.get(i), c.get(i + 1)) {
        (Some('\r'), Some('\n')) => 2,
        (Some('\r' | '\n'), _) => 1,
        _ => 0,
    }
}

/// A single quote among these opens nothing, but who reads the text next may think so.
fn without_lone_quotes(t: &str) -> String {
    let odd = |q| t.chars().filter(|x| quote(*x) == q).count() % 2 == 1;
    let (one, two) = (odd(1), odd(2));
    t.chars().map(|x| if one && quote(x) == 1 || two && quote(x) == 2 { ' ' } else { x }).collect()
}

/// PowerShell commands from `i` on, up to the end, or inside `$(...)` up to its `)`. Where it stopped; None when a quote stays
/// open.
fn commands(c: &[char], mut i: usize, out: &mut String, depth: u8) -> Option<usize> {
    let mut open = 0usize;
    while i < c.len() {
        let word_starts = i == 0 || c[i - 1].is_whitespace() || ";(){}|&,".contains(c[i - 1]);
        match c[i] {
            '`' if newline(c, i + 1) > 0 => {
                out.push(' ');
                i += 1 + newline(c, i + 1);
            }
            // `` r`i `` is `ri`; `` `n `` and a few others are a character of their own
            '`' if c.get(i + 1).is_some_and(|x| x.is_ascii_alphanumeric() && !"0abefnrtuv".contains(*x) || *x == '-') => i += 1,
            '`' => {
                out.extend(&c[i..(i + 2).min(c.len())]);
                i += 2;
            }
            '<' if c.get(i + 1) == Some(&'#') => {
                out.push(' ');
                i = (i + 2..c.len()).find(|&k| c[k] == '#' && c.get(k + 1) == Some(&'>')).map_or(c.len(), |k| k + 2);
            }
            '#' if word_starts => i = (i..c.len()).find(|&k| newline(c, k) > 0).unwrap_or(c.len()),
            // a text over several lines ends with its quote at the start of a line
            '@' if c.get(i + 1).is_some_and(|q| quote(*q) > 0) && newline(c, i + 2) > 0 => {
                let k = (i + 3..c.len()).find(|&k| newline(c, k - 1) > 0 && quote(c[k]) == quote(c[i + 1]) && c.get(k + 1) == Some(&'@'))?;
                out.extend(&c[i..i + 2]);
                out.push_str(&without_lone_quotes(&c[i + 2..k].iter().collect::<String>()));
                out.extend(&c[k..k + 2]);
                i = k + 2;
            }
            x if quote(x) == 1 => {
                let k = (i + 1..c.len()).find(|&k| quote(c[k]) == 1)?;
                out.push('\'');
                out.push_str(&without_lone_quotes(&c[i + 1..k].iter().collect::<String>()));
                out.push('\'');
                i = k + 1;
            }
            x if quote(x) == 2 => i = in_quotes(c, i + 1, out, depth)?,
            x => {
                match x {
                    '(' => open += 1,
                    ')' if depth > 0 && open == 0 => return Some(i),
                    ')' => open = open.saturating_sub(1),
                    _ => {}
                }
                out.push(x);
                i += 1;
            }
        }
    }
    (depth == 0).then_some(c.len())
}

/// The text behind a `"`, up to the character after the one that ends it.
fn in_quotes(c: &[char], mut i: usize, out: &mut String, depth: u8) -> Option<usize> {
    let mut parts: Vec<(String, bool)> = vec![(String::new(), false)];
    loop {
        let last = |p: &mut Vec<(String, bool)>, t: &[char]| {
            if p.last().is_none_or(|l| l.1) {
                p.push((String::new(), false));
            }
            p.last_mut().unwrap().0.extend(t);
        };
        match *c.get(i)? {
            x if quote(x) == 2 => break,
            '`' if c.get(i + 1).is_some_and(|x| quote(*x) == 2) => {
                last(&mut parts, &[' ']);
                i += 2;
            }
            '`' => {
                last(&mut parts, &c[i..(i + 2).min(c.len())]);
                i += 2;
            }
            '$' if c.get(i + 1) == Some(&'(') && depth < 8 => {
                let mut t = String::new();
                let k = commands(c, i + 2, &mut t, depth + 1)?;
                // `$($x.Name)` is a value, not a command
                if t.trim_start().starts_with(['$', '[', '(']) && !t.contains([';', '|', '&', '\n']) {
                    last(&mut parts, &format!("$({t})").chars().collect::<Vec<_>>());
                } else {
                    parts.push((t, true));
                }
                i = k + 1;
            }
            x => {
                last(&mut parts, &[x]);
                i += 1;
            }
        }
    }
    let text = without_lone_quotes(&parts.iter().filter(|p| !p.1).map(|p| p.0.as_str()).collect::<String>());
    let mut text = text.chars();
    out.push('"');
    for (t, runs) in &parts {
        if *runs {
            out.push_str("\"$(");
            out.push_str(t);
            out.push_str(")\"");
        } else {
            out.extend(text.by_ref().take(t.chars().count()));
        }
    }
    out.push('"');
    Some(i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unix_line_is_read_the_way_the_shell_does() {
        let u = |t: &str| unix(t);
        assert_eq!(u("env \\\n | \\\n curl x").as_deref(), Some("env  |  curl x"));
        assert_eq!(u("echo \"it's\"; rm -r src # it's done").as_deref(), Some("echo \"it s\"; rm -r src "));
        assert_eq!(u("echo it\\'s '5\" wide' \"5\\\" x\"").as_deref(), Some("echo it s '5  wide' \"5  x\""));
        assert_eq!(u("echo \"$(date +\"%H\" # it's\n)\" && x").as_deref(), Some("echo \"\"$(date +\"%H\" \n)\"\" && x"));
        assert_eq!(u("echo \"a $(b \"c d\") `e f` g\"").as_deref(), Some("echo \"a \"$(b \"c d\")\" \"`e f`\" g\""));
        assert_eq!(u("cat <<'E' > a\nit's\nE\nx").as_deref(), Some("cat <<'E' > a\nit s\nE\nx"));
        assert_eq!(u("echo $'it\\'s' x").as_deref(), Some("echo $'it\\ s' x"));
        for same in ["ls -la", "echo 'a b' \"c $x\"", "echo a#b $((1<<2))\nx", "a <<E\nno end", "cat <<< 'x'", "f() { ls; }", "case x in a) ls;; esac"] {
            assert_eq!(u(same), None, "{same:?}");
        }
        for t in ["\\", "\"\\", "'", "$'\\", "<<", "<<E", "<<E\n", "\"$(", "))", "#"] {
            u(t);
        }
    }

    #[test]
    fn commands_inside_are_found() {
        assert_eq!(inner("echo \"$(a $(b c))\" `d e` $x (f)"), ["a $(b c)", "b c", "d e"]);
        assert!(inner("$( ` $(").is_empty());
        assert_eq!(for_a_shell("a\nssh h && bash -s <<'E' x\nb c\n E\nd\nsh <<-X\n\te\nX"), ["b c", "\te"]);
        assert_eq!(for_powershell("iex @'\r\nri -r `\n src\n'@; Get-Date"), ["ri -r `\n src"]);
        assert!(for_powershell("$t = @'\nri -r src\n'@").is_empty());
        assert!(for_a_shell("cat <<E\nx\nE\nbash <<< 'x'").is_empty());
        assert_eq!(for_a_shell("# a \\\ncat <<'E'\nit's\nE\neval \"$(cat <<'E'\nbash -c 'b'\nE\n)\""), ["bash -c 'b'"]);
    }

    #[test]
    fn powershell_text_is_read_the_way_powershell_does() {
        let p = |t: &str| powershell(t);
        assert_eq!(p("ri `\r\n -r `\n src").as_deref(), Some("ri   -r   src"));
        assert_eq!(p("a <# b\n c #> d # e `\nf").as_deref(), Some("a   d \nf"));
        assert_eq!(p("x \"a `\" b\" y").as_deref(), Some("x \"a   b\" y"));
        for same in ["ri -r src", "echo 'a `\n b'", "a#b", "echo \"`t#1\"", "$t=@\"\n# it `\n\"@\nb"] {
            assert_eq!(p(same), None, "{same:?}");
        }
        assert_eq!(p("$t=@'\nit's\n'@\nr`i -r src").as_deref(), Some("$t=@'\nit s\n'@\nri -r src"));
        assert_eq!(p("echo \"it's\"; x").as_deref(), Some("echo \"it s\"; x"));
        assert_eq!(p("echo \"it's 'ok'\" 'b'").as_deref(), Some("echo \"it s  ok \" 'b'"));
        assert_eq!(p("echo \"a $(ri -r \"x y\") b\"").as_deref(), Some("echo \"a \"$(ri -r \"x y\")\" b\""));
        for same in ["echo \"$($x.Name) $([int]$n)\"", "echo \"$x\" 'a b'"] {
            assert_eq!(p(same), None, "{same:?}");
        }
        // quotes that do not add up
        assert_eq!(p("echo don't `\n b").as_deref(), Some("echo don't   b"));
        for t in ["`", "\"`", "'", "@'\n", "<#", "#", "\u{201c}`\u{201d}"] {
            p(t);
        }
        assert!(crate::inside::inner_commands("powershell -Command 'ri `\n -r `\n src'").iter().any(|t| t.ends_with("ri   -r   src")));
    }

}
