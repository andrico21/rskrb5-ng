//! The collections that profile decoding walks, each reached only through counting calls.
//!
//! The linearity tests of `Config::parse` bound one unit of work for every element a walk
//! yields and for every keyed lookup and positional access. The fields are private to this
//! module and no method hands out a collection while the profile is decoded into it, so a
//! scan written anywhere else in the decoder is a counting walk: a quadratic scan cannot run
//! uncounted. Outside `cfg(test)` nothing is counted.

use alloc::collections::{BTreeMap, btree_map};
use core::borrow::Borrow;

/// A map that is walked and probed only through counting calls.
#[derive(Default)]
pub(super) struct CountedMap<K, V>(BTreeMap<K, V>);

impl<K: Ord, V> CountedMap<K, V> {
    /// The entry of `key`, to build the map; adding is not counted.
    pub(super) fn entry(&mut self, key: K) -> btree_map::Entry<'_, K, V> {
        self.0.entry(key)
    }

    /// Add `value` at `key` and return the value it replaced; adding is not counted.
    pub(super) fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.0.insert(key, value)
    }

    /// Every entry in key order, one unit each.
    pub(super) fn walk(&self) -> impl Iterator<Item = (&K, &V)> {
        self.0.iter().inspect(|_entry| {
            #[cfg(test)]
            super::fork_tests::bump(&super::fork_tests::DECODE_WORK);
        })
    }

    /// The value at `key`: one lookup.
    pub(super) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        #[cfg(test)]
        super::fork_tests::bump(&super::fork_tests::DECODE_WORK);
        self.0.get(key)
    }

    /// Whether the map holds `key`: one lookup.
    pub(super) fn contains<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        #[cfg(test)]
        super::fork_tests::bump(&super::fork_tests::DECODE_WORK);
        self.0.contains_key(key)
    }

    /// Take the value at `key` out of the map: one lookup.
    pub(super) fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        #[cfg(test)]
        super::fork_tests::bump(&super::fork_tests::DECODE_WORK);
        self.0.remove(key)
    }
}

/// A list that is walked and indexed only through counting calls.
pub(super) struct CountedList<T>(Vec<T>);

// Not derived: a derive would demand `T: Default` of the empty list.
impl<T> Default for CountedList<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> CountedList<T> {
    /// Add `item` at the end; adding is not counted.
    pub(super) fn push(&mut self, item: T) {
        self.0.push(item);
    }

    /// Every item in order, one unit each.
    pub(super) fn walk(&self) -> impl Iterator<Item = &T> {
        self.0.iter().inspect(|_item| {
            #[cfg(test)]
            super::fork_tests::bump(&super::fork_tests::DECODE_WORK);
        })
    }

    /// The item at `position`: one access.
    pub(super) fn at_mut(&mut self, position: usize) -> Option<&mut T> {
        #[cfg(test)]
        super::fork_tests::bump(&super::fork_tests::DECODE_WORK);
        self.0.get_mut(position)
    }

    /// The list, once the profile is decoded into it.
    pub(super) fn into_vec(self) -> Vec<T> {
        self.0
    }
}
