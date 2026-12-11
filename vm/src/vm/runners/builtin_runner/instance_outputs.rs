use crate::Felt252;
use std::collections::HashMap;

/// A permutation computes a whole output tuple at once. In ordinary execution
/// instances occupy consecutive indices in one segment. Keep sparse or foreign
/// indices separate so a large offset never forces a correspondingly large Vec.
#[derive(Debug, Clone)]
pub(super) struct InstanceOutputs<const N: usize> {
    segment: Option<isize>,
    consecutive: Vec<[Felt252; N]>,
    sparse: HashMap<(isize, usize), [Felt252; N]>,
}

impl<const N: usize> Default for InstanceOutputs<N> {
    fn default() -> Self {
        Self {
            segment: None,
            consecutive: Vec::new(),
            sparse: HashMap::new(),
        }
    }
}

impl<const N: usize> InstanceOutputs<N> {
    pub(super) fn get(&self, segment: isize, instance: usize) -> Option<&[Felt252; N]> {
        if self.segment == Some(segment) && instance < self.consecutive.len() {
            return self.consecutive.get(instance);
        }
        self.sparse.get(&(segment, instance))
    }

    /// Called only on a cache miss, after the complete instance was evaluated.
    pub(super) fn insert(&mut self, segment: isize, instance: usize, values: [Felt252; N]) {
        if self.segment.is_none() && instance == 0 {
            self.segment = Some(segment);
        }
        if self.segment == Some(segment) && instance == self.consecutive.len() {
            self.consecutive.push(values);
            while let Some(next) = self.sparse.remove(&(segment, self.consecutive.len())) {
                self.consecutive.push(next);
            }
        } else {
            self.sparse.insert((segment, instance), values);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_order_instances_join_dense_prefix_without_aliasing_other_segments() {
        let mut outputs = InstanceOutputs::<2>::default();
        let pair = |n: u32| [Felt252::from(n), Felt252::from(n + 1)];
        for (seg, index, value) in [(7, 2, 20), (-1, 0, 40), (-1, 3, 70), (7, usize::MAX, 50)] {
            outputs.insert(seg, index, pair(value));
        }
        outputs.insert(-1, 2, pair(60));
        outputs.insert(-1, 1, pair(80));
        assert_eq!(outputs.consecutive.len(), 4);
        assert_eq!(outputs.sparse.len(), 2);
        for (seg, index, value) in [(-1, 3, 70), (7, 2, 20), (-1, 2, 60), (7, usize::MAX, 50)] {
            assert_eq!(
                outputs.get(seg, index),
                Some(&pair(value)),
                "segment {seg}, instance {index}"
            );
        }
        assert_eq!(outputs.get(7, 0), None);
    }
}
