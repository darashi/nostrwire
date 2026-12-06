use crate::prelude::*;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::ops::Deref;

/// A set of values sorted ascending with no duplicates, held in one
/// allocation of exactly their size, as each value set of a
/// [`Filter`](crate::Filter) is. Converting a vector, an array or an iterator
/// sorts the values and drops duplicates.
///
/// ```
/// use nostrwire::SortedSet;
///
/// let kinds = SortedSet::from([7, 1, 7, 0]);
/// assert_eq!(*kinds, [0, 1, 7]);
/// assert!(kinds.contains(&1));
/// assert!(!kinds.contains(&2));
///
/// let values: SortedSet<String> = ["b", "a", "b"].map(String::from).into();
/// assert_eq!(*values, ["a", "b"]);
/// assert!(values.contains("b"));
/// assert!(!values.contains("c"));
/// ```
// Not a BTreeSet: a B-tree allocates a node of eleven entries even for one
// value, which let a request of many small tag conditions allocate far more
// than its size, and its search was slower than this one over a sorted slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortedSet<T>(Box<[T]>);

impl<T> SortedSet<T> {
    /// Whether `value` is one of the values.
    // A binary search that branches. The standard one selects each half
    // without branching, so every step waits for the comparison before it,
    // and over 300 strings it took three times as long. Speculating past
    // mispredicted branches is faster.
    pub fn contains<Q: Ord + ?Sized>(&self, value: &Q) -> bool
    where
        T: Borrow<Q>,
    {
        let (mut low, mut high) = (0, self.0.len());
        while low < high {
            let middle = low + (high - low) / 2;
            match self.0[middle].borrow().cmp(value) {
                Ordering::Less => low = middle + 1,
                Ordering::Greater => high = middle,
                Ordering::Equal => return true,
            }
        }
        false
    }
}

impl<T> Default for SortedSet<T> {
    fn default() -> Self {
        Self(Box::default())
    }
}

impl<T: Ord> From<Vec<T>> for SortedSet<T> {
    fn from(mut values: Vec<T>) -> Self {
        values.sort_unstable();
        values.dedup();
        Self(values.into_boxed_slice())
    }
}

impl<T: Ord, const N: usize> From<[T; N]> for SortedSet<T> {
    fn from(values: [T; N]) -> Self {
        Vec::from(values).into()
    }
}

impl<T: Ord> FromIterator<T> for SortedSet<T> {
    fn from_iter<I: IntoIterator<Item = T>>(values: I) -> Self {
        values.into_iter().collect::<Vec<_>>().into()
    }
}

impl<T> Deref for SortedSet<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

/// The values in ascending order, moved out without cloning.
///
/// ```
/// use nostrwire::SortedSet;
///
/// let values = SortedSet::from(["b".to_owned(), "a".to_owned()]);
/// let owned: Vec<String> = values.into_iter().collect();
/// assert_eq!(owned, ["a", "b"]);
/// ```
impl<T> IntoIterator for SortedSet<T> {
    type Item = T;
    type IntoIter = alloc::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_vec().into_iter()
    }
}

impl<'a, T> IntoIterator for &'a SortedSet<T> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}
