//! A command without what the shell takes away before it reads the words: line ends that end nothing, comments, and quotes
//! that are only text (`"it's"`). The checks look at the text as it was written and at this one, and the stricter answer
//! counts (`judge.rs`). So nothing here can make an answer milder.

use regex::Regex;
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
    // what is open: `"`, or `(` (also `$(` inside quotes, where the words are commands again)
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
                open.push('(');
                out.push_str("$(");
                i += 2;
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
                if open.last() == Some(&'(') {
                    open.pop();
                }
                out.push(')');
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
                        out.extend(c[i..stop].iter().map(|&x| if matches!(x, '"' | '\'') { ' ' } else { x }));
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

/// A PowerShell text without what its shell takes away before it reads the commands: a backtick at the end of a line (the
/// line goes on), comments, `` `" `` inside a text in quotes, and a single `'` or `"` in the other kind of quotes. Curly
/// quotes count as straight ones there. Nothing when there is none of that. When the quotes do
/// not add up, only the lines are put together, all of them.
pub fn powershell(text: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| crate::pattern(r"`(?:\r\n|\r|\n)").unwrap());
    if !text.contains(|c: char| matches!(c, '`' | '#' | '\'' | '"' | '\u{2018}'..='\u{201e}')) {
        return None;
    }
    let c: Vec<char> = text.chars().collect();
    let kind = |x: char| match x {
        '\'' | '\u{2018}'..='\u{201b}' => 1,
        '"' | '\u{201c}'..='\u{201e}' => 2,
        _ => 0,
    };
    let newline = |i: usize| match (c.get(i), c.get(i + 1)) {
        (Some('\r'), Some('\n')) => 2,
        (Some('\r' | '\n'), _) => 1,
        _ => 0,
    };
    let end = |from: usize, a: char, b: char| (from..c.len()).find(|&k| c[k] == a && c.get(k + 1) == Some(&b)).map(|k| k + 2);
    let (mut out, mut i) = (String::with_capacity(text.len()), 0);
    while i < c.len() {
        let from = i;
        let word_starts = i == 0 || c[i - 1].is_whitespace() || ";(){}|&,".contains(c[i - 1]);
        i = match c[i] {
            '`' if newline(i + 1) > 0 => {
                out.push(' ');
                i += 1 + newline(i + 1);
                continue;
            }
            // `` r`i `` is `ri`; `` `n `` and a few others are a character of their own
            '`' if c.get(i + 1).is_some_and(|x| x.is_ascii_alphanumeric() && !"0abefnrtuv".contains(*x) || *x == '-') => {
                i += 1;
                continue;
            }
            '`' => (i + 2).min(c.len()),
            '<' if c.get(i + 1) == Some(&'#') => {
                out.push(' ');
                i = end(i + 2, '#', '>').unwrap_or(c.len());
                continue;
            }
            '#' if word_starts => {
                i = (i..c.len()).find(|&k| newline(k) > 0).unwrap_or(c.len());
                continue;
            }
            // a text over several lines ends with its quote at the start of a line
            '@' if c.get(i + 1).is_some_and(|q| kind(*q) > 0) && newline(i + 2) > 0 => match (i + 3..c.len()).find(|&k| newline(k - 1) > 0 && kind(c[k]) == kind(c[i + 1]) && c.get(k + 1) == Some(&'@')) {
                Some(k) => {
                    // `it's` in there opens nothing, but who reads this next may think so
                    let odd = |q| c[i + 2..k].iter().filter(|x| kind(**x) == q).count() % 2 == 1;
                    let (one, two) = (odd(1), odd(2));
                    out.extend(&c[i..i + 2]);
                    out.extend(c[i + 2..k].iter().map(|&x| if one && kind(x) == 1 || two && kind(x) == 2 { ' ' } else { x }));
                    out.extend(&c[k..k + 2]);
                    i = k + 2;
                    continue;
                }
                None => return Some(r.replace_all(text, " ").into_owned()).filter(|t| t != text),
            },
            q if kind(q) > 0 => {
                out.push(if kind(q) == 1 { '\'' } else { '"' });
                let inside = out.len();
                let mut k = i + 1;
                while k < c.len() && kind(c[k]) != kind(q) {
                    if c[k] == '`' && c.get(k + 1).is_some_and(|x| kind(*x) == 2) && kind(q) == 2 {
                        out.push(' ');
                        k += 2;
                    } else if c[k] == '`' && kind(q) == 2 && k + 1 < c.len() {
                        out.extend(&c[k..k + 2]);
                        k += 2;
                    } else {
                        out.push(c[k]);
                        k += 1;
                    }
                }
                if k >= c.len() {
                    return Some(r.replace_all(text, " ").into_owned()).filter(|t| t != text);
                }
                // the same for `"it's"`
                if out[inside..].chars().filter(|x| kind(*x) == 3 - kind(q)).count() % 2 == 1 {
                    let t: String = out[inside..].chars().map(|x| if kind(x) == 3 - kind(q) { ' ' } else { x }).collect();
                    out.truncate(inside);
                    out.push_str(&t);
                }
                out.push(if kind(q) == 1 { '\'' } else { '"' });
                i = k + 1;
                continue;
            }
            _ => i + 1,
        };
        out.extend(&c[from..i]);
    }
    (out != text).then_some(out)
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
        assert_eq!(u("echo \"$(date +\"%H\" # it's\n)\" && x").as_deref(), Some("echo \"$(date +\"%H\" \n)\" && x"));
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
        // quotes that do not add up
        assert_eq!(p("echo don't `\n b").as_deref(), Some("echo don't   b"));
        for t in ["`", "\"`", "'", "@'\n", "<#", "#", "\u{201c}`\u{201d}"] {
            p(t);
        }
        assert!(crate::inside::inner_commands("powershell -Command 'ri `\n -r `\n src'").contains(&"ri   -r   src".to_string()));
    }

}
