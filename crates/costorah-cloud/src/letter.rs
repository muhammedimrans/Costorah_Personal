//! What an e-mail looks like: the plain text, and the same words as a page with the logo.
//!
//! The logo travels inside the message. Nothing is loaded from a server when the mail is opened, so nobody learns
//! that it was read, and it shows without "display images".

use crate::rand_bytes;
use base64::Engine;

const LOGO: &[u8] = include_bytes!("web/mail-logo.png");
/// The longest line inside a message (RFC 2045: 76 characters).
const LINE: usize = 76;

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// Quoted-printable (RFC 2045), so any text goes through every mail server in short lines.
fn quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for (i, line) in s.split('\n').enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        let (bytes, mut width) = (line.as_bytes(), 0);
        for (k, &b) in bytes.iter().enumerate() {
            let plain = (b.is_ascii_graphic() && b != b'=') || (b == b' ' && k + 1 < bytes.len());
            let piece = if plain { (b as char).to_string() } else { format!("={b:02X}") };
            if width + piece.len() >= LINE {
                out.push_str("=\r\n");
                width = 0;
            }
            width += piece.len();
            out.push_str(&piece);
        }
    }
    out
}

/// A paragraph of the text. `like this` becomes a command, and the code of the mail gets a box of its own.
fn paragraph(p: &str, code: Option<&str>) -> String {
    let words = |s: &str| {
        let s = escape(s.trim()).replace('\n', "<br>");
        if s.matches('`').count() % 2 != 0 {
            return s;
        }
        s.split('`').enumerate().map(|(i, x)| if i % 2 == 1 { format!("<code style=\"font-family:Consolas,Menlo,monospace;font-size:14px\">{x}</code>") } else { x.to_string() }).collect()
    };
    let text = |s: String| {
        if s.is_empty() {
            s
        } else {
            format!("<p class=\"t\" style=\"margin:0 0 16px;font-size:16px;line-height:25px;color:#121414\">{s}</p>\n")
        }
    };
    match code.and_then(|c| p.split_once(c).map(|(a, b)| (a, c, b))) {
        Some((before, c, after)) => format!(
            "{}<p class=\"c\" style=\"margin:0 0 20px;padding:18px 12px;border-radius:14px;background:#e4f2c0;color:#121414;font-family:Consolas,Menlo,monospace;font-size:32px;line-height:38px;font-weight:bold;letter-spacing:4px;text-align:center;white-space:nowrap\">{}</p>\n{}",
            text(words(before)),
            escape(c),
            text(words(after))
        ),
        None => text(words(p)),
    }
}

/// The page. Tables and styles on each element, because mail programs drop most of the rest.
pub(crate) fn html(subject: &str, body: &str, code: Option<&str>) -> String {
    // the first paragraph with the code shows it, and no other
    let mut code = code;
    let text: String = body.split("\n\n").map(|p| paragraph(p, if code.is_some_and(|c| p.contains(c)) { code.take() } else { None })).collect();
    let subject = escape(subject);
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><title>{subject}</title>
<style>@media (prefers-color-scheme:dark){{.b{{background:#0f1110!important}}.k{{background:#181b1a!important;border-color:#2c312f!important}}.t,.h{{color:#edede6!important}}.c{{background:#2b3714!important;color:#edede6!important}}.q{{color:#a5a8a0!important}}}}</style></head>
<body class="b" style="margin:0;padding:0;background:#eeeee7">
<table role="presentation" class="b" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#eeeee7;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"><tr><td align="center" style="padding:32px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;text-align:left">
<tr><td style="padding:0 8px 18px"><table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
<td><img src="cid:logo@costorah" width="40" height="40" alt="" style="display:block;border:0"></td>
<td class="h" style="padding-left:12px;font-size:19px;font-weight:bold;color:#121414">Costorah Personal</td></tr></table></td></tr>
<tr><td class="k" style="padding:30px 28px 14px;background:#ffffff;border:1px solid #e2e2da;border-radius:20px">
<h1 class="h" style="margin:0 0 18px;font-size:23px;line-height:30px;color:#121414">{subject}</h1>
{text}</td></tr>
<tr><td class="q" style="padding:18px 8px 0;font-size:13px;line-height:20px;color:#6b6c66">{FOOTER}</td></tr>
</table></td></tr></table></body></html>
"#
    )
}

const FOOTER: &str = "Costorah never asks for your codes or passkeys in an e-mail, on the phone or in a chat.";

/// "Wed, 30 Dec 2026 10:15:00 +0000"
fn date(t: i64) -> String {
    let day = crate::plans::day(t);
    let mut d = day.split(' ');
    let (n, month, year) = (d.next().unwrap_or(""), d.next().unwrap_or(""), d.next().unwrap_or(""));
    let week = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][t.div_euclid(86_400).rem_euclid(7) as usize];
    let s = t.rem_euclid(86_400);
    format!("{week}, {n} {} {year} {:02}:{:02}:{:02} +0000", &month[..3], s / 3600, s / 60 % 60, s % 60)
}

/// The whole message, ready for the mail command. The caller has checked the headers for control characters.
pub(crate) fn message(from: &str, to: &str, subject: &str, body: &str, code: Option<&str>, t: i64) -> Vec<u8> {
    let id: String = rand_bytes::<16>().iter().map(|b| format!("{b:02x}")).collect();
    let host = from.rsplit_once('@').map(|(_, h)| h.trim_end_matches('>').trim()).filter(|h| !h.is_empty()).unwrap_or("localhost");
    let logo = base64::engine::general_purpose::STANDARD.encode(LOGO);
    let logo: Vec<&str> = logo.as_bytes().chunks(LINE).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
    let (a, r) = (format!("a-{id}"), format!("r-{id}"));
    [
        &format!("From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {}\r\nMessage-ID: <{id}@{host}>\r\nAuto-Submitted: auto-generated", date(t)),
        &format!("MIME-Version: 1.0\r\nContent-Type: multipart/alternative;\r\n boundary=\"{a}\"\r\n\r\n--{a}"),
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n",
        &quoted(&format!("{body}\n\n{FOOTER}")),
        &format!("--{a}\r\nContent-Type: multipart/related; type=\"text/html\";\r\n boundary=\"{r}\"\r\n\r\n--{r}"),
        "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n",
        &quoted(&html(subject, body, code)),
        &format!("--{r}\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <logo@costorah>\r\nContent-Disposition: inline; filename=\"costorah.png\"\r\n"),
        &logo.join("\r\n"),
        &format!("--{r}--\r\n--{a}--\r\n"),
    ]
    .join("\r\n")
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_letter_has_both_forms_and_loads_nothing() {
        let body = "Your Costorah sign-in code is 1234 5678\n\nA passkey named \"<img src=https://bad.example>\" 1234 5678.\n\nRun `aineb-agent logout`. Grüße";
        let page = html("Your code", body, Some("1234 5678"));
        assert_eq!(page.matches("class=\"c\"").count(), 1, "the code has one box");
        assert!(page.contains(">1234 5678</p>") && page.contains("&lt;img src=https://bad.example&gt;") && page.contains(">aineb-agent logout</code>"));
        assert!(!page.contains("<img src=h") && !page.contains("href") && page.matches("src=\"").count() == 1, "only the logo inside the message");

        let m = String::from_utf8(message("Costorah <support@costorah.com>", "x@y", "Your code", body, Some("1234 5678"), 1_798_625_700)).unwrap();
        assert!(m.contains("\r\nDate: Wed, 30 Dec 2026 10:15:00 +0000\r\nMessage-ID: <") && m.contains("@costorah.com>\r\n"));
        assert!(m.contains("Your Costorah sign-in code is 1234 5678\r\n"), "the plain text can be read as it is");
        assert!(m.contains("Gr=C3=BC=C3=9Fe") && m.is_ascii());
        assert!(m.split("\r\n").skip(9).all(|l| l.len() <= LINE && !l.contains('\n')), "short lines");
        assert!(m.len() < 60_000, "fits the pipe to the mail command: {}", m.len());
    }
}
