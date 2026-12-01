//! Iteration helpers over the verified `Slots` table. They only read slots and
//! hand out `&mut T` for live ones (`get_mut`), so they cannot add, drop or
//! move an entry: every change to which slots are live goes through the
//! verified `insert`, `remove` and `clear`.

use crate::slots::Slots;

pub trait SlotsExt<T> {
    /// The live entries, in slot order.
    fn live<'a>(&'a self) -> impl Iterator<Item = &'a T> where T: 'a;
    /// The first live entry that satisfies `f`.
    fn find_mut(&mut self, f: impl Fn(&T) -> bool) -> Option<&mut T>;
    /// Run `f` on every live entry.
    fn for_each_mut(&mut self, f: impl FnMut(&mut T));
}

impl<T> SlotsExt<T> for Slots<T> {
    fn live<'a>(&'a self) -> impl Iterator<Item = &'a T> where T: 'a {
        (0..self.len()).filter_map(|i| self.get(i))
    }

    fn find_mut(&mut self, f: impl Fn(&T) -> bool) -> Option<&mut T> {
        let i = (0..self.len()).find(|&i| self.get(i).is_some_and(&f))?;
        self.get_mut(i)
    }

    fn for_each_mut(&mut self, mut f: impl FnMut(&mut T)) {
        for i in 0..self.len() {
            if let Some(x) = self.get_mut(i) {
                f(x);
            }
        }
    }
}
