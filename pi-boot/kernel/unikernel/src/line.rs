//! A fixed-size line editor. It never allocates and never panics (Kani).

/// What the caller should do after feeding one byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// Nothing to show.
    None,
    /// Echo this byte.
    Echo(u8),
    /// Erase one character on screen.
    Erase,
    /// The buffer is full; the byte was dropped.
    Full,
    /// Enter was pressed; the line is in `as_bytes()`.
    Done,
}

pub struct Line<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for Line<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Line<N> {
    pub const fn new() -> Self {
        Line { buf: [0; N], len: 0 }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    pub fn feed(&mut self, b: u8) -> Event {
        match b {
            b'\r' | b'\n' => Event::Done,
            0x08 | 0x7f => {
                if self.len > 0 {
                    self.len -= 1;
                    Event::Erase
                } else {
                    Event::None
                }
            }
            0x20..=0x7e => match self.buf.get_mut(self.len) {
                Some(slot) => {
                    *slot = b;
                    self.len += 1;
                    Event::Echo(b)
                }
                None => Event::Full,
            },
            _ => Event::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn edit() {
        let mut l = Line::<4>::new();
        for &b in b"abX\x7fcde" {
            l.feed(b);
        }
        assert_eq!(l.as_bytes(), b"abcd");
        assert_eq!(l.feed(b'\r'), Event::Done);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Any sequence of bytes keeps `len <= N`, keeps the contents printable,
    /// and only `\r`/`\n` end a line.
    #[kani::proof]
    #[kani::unwind(10)]
    fn feed_invariants() {
        let mut l = Line::<4>::new();
        let input: [u8; 8] = kani::any();
        for &b in input.iter() {
            let before = l.len();
            let ev = l.feed(b);
            assert!(l.len() <= 4);
            match ev {
                Event::Echo(c) => { assert!(c == b && l.len() == before + 1); }
                Event::Erase => { assert!(l.len() + 1 == before); }
                Event::Done => { assert!(b == b'\r' || b == b'\n'); }
                Event::Full => { assert!(before == 4 && l.len() == 4); }
                Event::None => { assert!(l.len() == before); }
            }
            for &c in l.as_bytes() {
                assert!((0x20..=0x7e).contains(&c));
            }
        }
    }
}
