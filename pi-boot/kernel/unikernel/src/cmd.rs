//! Command parsing: total, allocation free, panic free (Kani).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Command<'a> {
    Empty,
    Help,
    Info,
    Uptime,
    Echo(&'a [u8]),
    Crc(&'a [u8]),
    Reboot,
    Unknown(&'a [u8]),
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' '] = s {
        s = rest;
    }
    s
}

/// Split at the first space: (word, rest with leading spaces removed).
fn split(s: &[u8]) -> (&[u8], &[u8]) {
    match s.iter().position(|&b| b == b' ') {
        Some(i) => {
            let (w, r) = s.split_at(i);
            (w, trim(r))
        }
        None => (s, &[]),
    }
}

pub fn parse(line: &[u8]) -> Command<'_> {
    let (word, rest) = split(trim(line));
    match word {
        b"" => Command::Empty,
        b"help" => Command::Help,
        b"info" => Command::Info,
        b"uptime" => Command::Uptime,
        b"echo" => Command::Echo(rest),
        b"crc" => Command::Crc(rest),
        b"reboot" => Command::Reboot,
        _ => Command::Unknown(word),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses() {
        assert_eq!(parse(b"  echo  hi there "), Command::Echo(b"hi there"));
        assert_eq!(parse(b"crc"), Command::Crc(b""));
        assert_eq!(parse(b"   "), Command::Empty);
        assert_eq!(parse(b"bogus x"), Command::Unknown(b"bogus"));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn within(outer: &[u8], inner: &[u8]) -> bool {
        let o = outer.as_ptr() as usize;
        let i = inner.as_ptr() as usize;
        inner.is_empty() || (i >= o && i + inner.len() <= o + outer.len())
    }

    /// parse never panics, and any text it returns is a sub-slice of the
    /// input with no leading or trailing spaces.
    #[kani::proof]
    #[kani::unwind(10)]
    fn parse_total() {
        let buf: [u8; 8] = kani::any();
        let n: usize = kani::any_where(|n| *n <= 8);
        let line = &buf[..n];
        match parse(line) {
            Command::Echo(t) | Command::Crc(t) | Command::Unknown(t) => {
                assert!(within(line, t));
                assert!(t.first() != Some(&b' ') && t.last() != Some(&b' '));
            }
            _ => {}
        }
    }
}
