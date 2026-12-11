use super::{HashMap, MathError, Memory, MemoryCell, Relocatable};

const MIN_SEARCH: usize = 32;

pub(super) struct SetIndex {
    base: Relocatable,
    width: usize,
    indexed: usize,
    first: HashMap<[MemoryCell; 2], usize>,
}

impl Memory {
    pub(crate) fn find_set_element(
        &mut self,
        base: Relocatable,
        needle: Relocatable,
        width: usize,
        count: usize,
    ) -> Result<Option<usize>, MathError> {
        if let Some(result) = self.try_find_set_element(base, needle, width, count) {
            return Ok(result);
        }
        // Keep the hint's arithmetic and early-match behavior on unusual layouts.
        for i in 0..count {
            if self.mem_eq(needle, (base + width * i)?, width) {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }

    fn try_find_set_element(
        &mut self,
        base: Relocatable,
        needle: Relocatable,
        width: usize,
        count: usize,
    ) -> Option<Option<usize>> {
        if !(1..=2).contains(&width) || count < MIN_SEARCH {
            return None;
        }
        // Even candidates outside the allocation must still raise original arithmetic errors.
        base.offset.checked_add((count - 1).checked_mul(width)?)?;
        let source = self
            .get_segment_cells(needle.segment_index)?
            .get(needle.offset..)?
            .get(..width)?;
        let mut key = [MemoryCell::NONE; 2];
        key[..width].copy_from_slice(source);
        // The needle is complete. A truncated or absent row never equals it.
        let cells = self
            .data
            .get(usize::try_from(base.segment_index).ok()?)?
            .get(base.offset..)?;
        let rows = count.min(cells.len() / width);
        let cells = &cells[..rows * width];
        let scan = |start: usize| {
            cells[start * width..]
                .chunks_exact(width)
                .position(|row| row == &key[..width])
                .map(|relative| start + relative)
        };
        let active = &mut self.set_index;
        if active
            .as_ref()
            .is_none_or(|set| (set.base, set.width) != (base, width))
        {
            let result = scan(0);
            // Prime the index only after a search actually examined a long prefix.
            if result.map_or(rows, |i| i + 1) >= MIN_SEARCH {
                *active = Some(SetIndex {
                    base,
                    width,
                    indexed: 0,
                    first: HashMap::new(),
                });
            }
            return Some(result);
        }
        let set = active.as_mut()?;
        if let Some(&first) = set.first.get(&key) {
            return Some((first < rows).then_some(first));
        }
        // Accessed integer cells in a permanent segment can neither be overwritten
        // nor deleted, and relocation only replaces temporary pointers.
        while set.indexed < rows {
            let start = set.indexed * width;
            let row = &cells[start..start + width];
            if row
                .iter()
                .any(|c| !c.is_accessed() || c.as_felt().is_none())
            {
                break;
            }
            let mut element = [MemoryCell::NONE; 2];
            element[..width].copy_from_slice(row);
            if set.first.try_reserve(1).is_err() {
                break;
            }
            let i = set.indexed;
            set.first.entry(element).or_insert(i);
            set.indexed += 1;
            if element == key {
                return Some(Some(i));
            }
        }
        Some(scan(set.indexed.min(rows)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{types::relocatable::MaybeRelocatable, Felt252};

    fn indexed_memory() -> Memory {
        let mut m = Memory::new();
        m.data.resize(3, Vec::new());
        m.temp_data.resize(1, Vec::new());
        m
    }

    fn put(
        m: &mut Memory,
        seg: isize,
        offset: usize,
        value: impl Into<MaybeRelocatable>,
        accessed: bool,
    ) {
        let p = (seg, offset).into();
        m.insert(p, value.into()).unwrap();
        if accessed {
            m.mark_as_accessed(p);
        }
    }

    fn check(
        m: &mut Memory,
        base: Relocatable,
        needle: Relocatable,
        width: usize,
        count: usize,
    ) -> Option<usize> {
        let expected = (0..count).find(|i| m.mem_eq(needle, (base + width * *i).unwrap(), width));
        let answer = m.find_set_element(base, needle, width, count).unwrap();
        assert_eq!(
            answer, expected,
            "base={base} needle={needle} width={width} count={count}"
        );
        answer
    }

    #[test]
    fn tuple_index_matches_first_full_raw_key_with_growth_and_shrinkage() {
        let mut m = indexed_memory();
        for i in 0..100 {
            put(&mut m, 0, i * 2, 3u64, true);
            put(&mut m, 0, i * 2 + 1, (i % 41) as u64, true);
        }
        let base = (0, 0).into();
        for w in [1, 2, 3] {
            for n in [0, 7, 32, 55, 120, 67, 150] {
                for q in [0, 2, 55, 71, 99, 199, 200, 201] {
                    check(&mut m, base, (0, q).into(), w, n);
                }
            }
        }
        check(&mut m, base, (0, 1).into(), 2, 80);
        check(&mut m, base, (0, 1).into(), 2, 80);
        assert!(m.set_index.as_ref().unwrap().indexed >= 80);
        put(&mut m, 2, 0, 3u64, true);
        put(&mut m, 2, 1, 39u64, false);
        assert_eq!(check(&mut m, base, (2, 0).into(), 2, 72), None);
        m.mark_as_accessed((2, 1).into());
        assert_eq!(check(&mut m, base, (2, 0).into(), 2, 72), Some(39));
        assert_eq!(check(&mut m, base, (2, 0).into(), 2, 35), None);
    }

    #[test]
    fn unstable_prefix_retries_after_insertion_deletion_flags_and_relocation() {
        let mut m = indexed_memory();
        for i in 0..100 {
            if i == 37 {
                continue;
            }
            if i == 44 {
                put(&mut m, 0, i, Relocatable::from((-1, 0)), true);
            } else {
                put(&mut m, 0, i, i as u64, i != 41);
            }
        }
        put(&mut m, 2, 0, 71u64, true);
        let b = (0, 0).into();
        let q = (2, 0).into();
        for _ in 0..2 {
            assert_eq!(check(&mut m, b, q, 1, 100), Some(71));
        }
        assert_eq!(m.set_index.as_ref().unwrap().indexed, 37);
        put(&mut m, 0, 37, 1000u64, true);
        m.delete_unaccessed((0, 41).into()).unwrap();
        put(&mut m, 0, 41, 71u64, false);
        assert_eq!(check(&mut m, b, q, 1, 100), Some(71));
        m.mark_as_accessed((0, 41).into());
        assert_eq!(check(&mut m, b, q, 1, 100), Some(41));
        assert_eq!(check(&mut m, b, (0, 93).into(), 1, 100), Some(93));
        assert_eq!(m.set_index.as_ref().unwrap().indexed, 44);
        assert!(m.delete_unaccessed((0, 41).into()).is_err());
        m.add_relocation_rule((-1, 0).into(), Felt252::from(71u64).into())
            .unwrap();
        m.relocate_memory().unwrap();
        assert_eq!(check(&mut m, b, q, 1, 100), Some(41));
        assert_eq!(check(&mut m, b, (0, 99).into(), 1, 100), Some(99));
        assert_eq!(m.set_index.as_ref().unwrap().indexed, 100);
        for q in [(0, 99), (0, 100), (0, 101), (-1, 37), (12, 0)] {
            check(&mut m, b, q.into(), 2, 140);
        }
    }

    #[test]
    fn early_matches_only_build_as_much_index_as_they_use() {
        let mut m = indexed_memory();
        for i in 0..400 {
            put(&mut m, 0, i, i as u64, true);
        }
        let base = (0, 0).into();
        for _ in 0..4 {
            assert_eq!(check(&mut m, base, base, 1, 400), Some(0));
            assert!(m.set_index.is_none());
        }
        check(&mut m, base, (0, 399).into(), 1, 400);
        assert_eq!(m.set_index.as_ref().unwrap().indexed, 0);
        for _ in 0..4 {
            assert_eq!(check(&mut m, base, base, 1, 400), Some(0));
            assert_eq!(m.set_index.as_ref().unwrap().indexed, 1);
        }
    }

    #[test]
    fn raw_bits_are_part_of_the_key_and_unusual_needles_keep_slice_semantics() {
        let mut m = indexed_memory();
        let other_zero = Felt252::from_raw([1 << 60, 0, 0, 0]);
        for i in 0..90 {
            put(&mut m, 0, i, i as u64 + 1, true);
        }
        put(&mut m, 0, 90, Felt252::ZERO, true);
        put(&mut m, 0, 91, other_zero, true);
        put(&mut m, 2, 0, other_zero, true);
        put(&mut m, 2, 1, Felt252::ZERO, true);
        let b = (0, 0).into();
        for _ in 0..4 {
            assert_eq!(check(&mut m, b, (2, 0).into(), 1, 92), Some(91));
            assert_eq!(check(&mut m, b, (2, 1).into(), 1, 92), Some(90));
        }
        assert_eq!(check(&mut m, b, (2, 2).into(), 1, 150), Some(92));
        assert_eq!(check(&mut m, b, (2, 3).into(), 1, 150), Some(93));
        let short = (0, 91).into();
        assert_eq!(check(&mut m, b, short, 3, 150), None);
        // Replacing an entire Memory also replaces its cached prefix.
        let mut new = indexed_memory();
        for i in 0..100 {
            put(&mut new, 0, i, Felt252::ZERO, true);
        }
        std::mem::swap(&mut m, &mut new);
        assert!(m.set_index.is_none());
        assert_eq!(check(&mut m, b, b, 1, 100), Some(0));
    }

    #[test]
    fn overflow_and_match_before_overflow_preserve_the_original_search() {
        let mut m = indexed_memory();
        let base = Relocatable::from((0, usize::MAX - 3));
        assert_eq!(m.find_set_element(base, base, 2, 47), Ok(Some(0)));
        put(&mut m, 2, 0, 3u64, true);
        let actual = m.find_set_element(base, (2, 0).into(), 2, 47);
        assert_eq!(actual, Err((base + 4usize).unwrap_err()));
    }
}
