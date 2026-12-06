//! A flattened device tree writer (devicetree specification v0.4, §5),
//! into fixed buffers: the guest's DTB is built here, not copied from the
//! host's, so the guest is told about exactly the hardware it is given.

const STRUCT_MAX: usize = 4096;
const STRINGS_MAX: usize = 1024;

pub struct Fdt {
    st: [u8; STRUCT_MAX],
    st_len: usize,
    strs: [u8; STRINGS_MAX],
    strs_len: usize,
}

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;

impl Fdt {
    pub const fn new() -> Fdt {
        Fdt { st: [0; STRUCT_MAX], st_len: 0, strs: [0; STRINGS_MAX], strs_len: 0 }
    }

    fn put(&mut self, b: &[u8]) {
        let end = self.st_len + b.len();
        assert!(end <= STRUCT_MAX, "fdt: structure block full");
        self.st[self.st_len..end].copy_from_slice(b);
        self.st_len = end;
    }

    fn pad(&mut self) {
        while self.st_len % 4 != 0 {
            self.put(&[0]);
        }
    }

    fn u32(&mut self, v: u32) {
        self.put(&v.to_be_bytes());
    }

    /// The offset of `name` in the strings block, adding it if absent.
    fn string(&mut self, name: &str) -> u32 {
        let n = name.as_bytes();
        let mut i = 0;
        while i < self.strs_len {
            let mut j = i;
            while self.strs[j] != 0 {
                j += 1;
            }
            if &self.strs[i..j] == n {
                return i as u32;
            }
            i = j + 1;
        }
        let at = self.strs_len;
        assert!(at + n.len() + 1 <= STRINGS_MAX, "fdt: strings block full");
        self.strs[at..at + n.len()].copy_from_slice(n);
        self.strs[at + n.len()] = 0;
        self.strs_len = at + n.len() + 1;
        at as u32
    }

    pub fn begin(&mut self, name: &str) {
        self.u32(FDT_BEGIN_NODE);
        self.put(name.as_bytes());
        self.put(&[0]);
        self.pad();
    }

    pub fn end(&mut self) {
        self.u32(FDT_END_NODE);
    }

    pub fn prop(&mut self, name: &str, value: &[u8]) {
        let off = self.string(name);
        self.u32(FDT_PROP);
        self.u32(value.len() as u32);
        self.u32(off);
        self.put(value);
        self.pad();
    }

    pub fn prop_empty(&mut self, name: &str) {
        self.prop(name, &[]);
    }

    pub fn prop_cells(&mut self, name: &str, cells: &[u32]) {
        let off = self.string(name);
        self.u32(FDT_PROP);
        self.u32((cells.len() * 4) as u32);
        self.u32(off);
        for &c in cells {
            self.u32(c);
        }
    }

    /// One or more strings, each NUL-terminated (a string list).
    pub fn prop_strs(&mut self, name: &str, strs: &[&str]) {
        let len: usize = strs.iter().map(|s| s.len() + 1).sum();
        let off = self.string(name);
        self.u32(FDT_PROP);
        self.u32(len as u32);
        self.u32(off);
        for s in strs {
            self.put(s.as_bytes());
            self.put(&[0]);
        }
        self.pad();
    }

    /// Write the blob to `out`; its length.
    pub fn finish(&mut self, out: &mut [u8]) -> usize {
        self.u32(FDT_END);
        let hdr = 40;
        let rsv = hdr; // memory reservation block: one empty entry (16 bytes)
        let st = rsv + 16;
        let strs = st + self.st_len;
        let total = strs + self.strs_len;
        assert!(total <= out.len(), "fdt: output too small");
        let fields: [u32; 10] = [
            0xd00d_feed,
            total as u32,
            st as u32,
            strs as u32,
            rsv as u32,
            17, // version
            16, // last compatible version
            0,  // boot CPU
            self.strs_len as u32,
            self.st_len as u32,
        ];
        for (i, f) in fields.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&f.to_be_bytes());
        }
        out[rsv..st].fill(0);
        out[st..strs].copy_from_slice(&self.st[..self.st_len]);
        out[strs..total].copy_from_slice(&self.strs[..self.strs_len]);
        total
    }
}
