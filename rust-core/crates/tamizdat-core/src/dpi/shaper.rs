//! Outer-record shaping for H2/TLS payloads — port of Go `shaper.go`.

use std::io::{self, Write};

use super::random_int;

/// Traffic shaper. Data-path per-record jitter was deliberately removed in Go
/// (`P0.4`) because it degrades RTT divergence; the type stays for API parity.
#[derive(Debug, Default, Clone, Copy)]
pub struct Shaper;

impl Shaper {
    pub fn new(_jitter: bool, _max_jitter_ms: i64) -> Self {
        Self
    }

    pub fn write<W: Write>(&self, w: &mut W, data: &[u8]) -> io::Result<usize> {
        w.write(data)
    }

    /// Split an already-formed payload across multiple writes when a record
    /// fragmenter is enabled.
    pub fn fragment_write<W: Write>(
        &self,
        w: &mut W,
        fragmenter: Option<&RecordFragmenter>,
        data: &[u8],
    ) -> io::Result<usize> {
        let Some(fragmenter) = fragmenter.filter(|f| f.enabled()) else {
            return self.write(w, data);
        };
        let mut total = 0;
        for frag in fragmenter.fragment(data) {
            total += self.write(w, frag)?;
        }
        Ok(total)
    }
}

/// Splits payloads into 2..=4 randomized sub-slices without heap copies.
#[derive(Debug, Default, Clone, Copy)]
pub struct RecordFragmenter {
    enabled: bool,
}

impl RecordFragmenter {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Split `data` into 2..=4 non-empty sub-slices aliasing `data`.
    pub fn fragment<'a>(&self, data: &'a [u8]) -> Vec<&'a [u8]> {
        if !self.enabled || data.len() < 64 {
            return vec![data];
        }

        let mut num_fragments = random_int(2, 5);
        if num_fragments > data.len() / 16 {
            num_fragments = 2;
        }

        let mut fragments = Vec::with_capacity(num_fragments);
        let mut remaining = data;

        let mut i = 0;
        while i < num_fragments.saturating_sub(1) && remaining.len() > 16 {
            let avg_size = remaining.len() / (num_fragments - i);
            let split_size = random_int(avg_size / 2, avg_size * 3 / 2 + 1)
                .min(remaining.len() - 16)
                .max(1);
            let (head, tail) = remaining.split_at(split_size);
            fragments.push(head);
            remaining = tail;
            i += 1;
        }

        if !remaining.is_empty() {
            fragments.push(remaining);
        }

        fragments
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn disabled_or_short_returns_whole_input() {
        let data = sample(4096);
        assert_eq!(
            RecordFragmenter::new(false).fragment(&data),
            vec![&data[..]]
        );

        let short = sample(63);
        assert_eq!(
            RecordFragmenter::new(true).fragment(&short),
            vec![&short[..]]
        );
    }

    #[test]
    fn fragments_reassemble_and_alias_input() {
        let rf = RecordFragmenter::new(true);
        for len in [64usize, 65, 128, 1000, 4096, 65_535] {
            let data = sample(len);
            let base = data.as_ptr() as usize;
            let end = base + data.len();
            for _ in 0..30 {
                let frags = rf.fragment(&data);
                assert!((2..=4).contains(&frags.len()));
                let joined: Vec<u8> = frags.iter().flat_map(|f| f.iter().copied()).collect();
                assert_eq!(joined, data);
                for f in &frags {
                    assert!(!f.is_empty());
                    let p = f.as_ptr() as usize;
                    assert!(p >= base && p + f.len() <= end);
                }
            }
        }
    }

    #[test]
    fn each_fragment_is_a_separate_write() {
        struct Counting {
            writes: usize,
            total: usize,
        }
        impl Write for Counting {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                self.total += buf.len();
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let shaper = Shaper::new(false, 0);
        let enabled = RecordFragmenter::new(true);
        let data = sample(2048);
        let mut w = Counting {
            writes: 0,
            total: 0,
        };
        let n = shaper
            .fragment_write(&mut w, Some(&enabled), &data)
            .unwrap();
        assert_eq!(n, data.len());
        assert_eq!(w.total, data.len());
        assert!((2..=4).contains(&w.writes));
    }
}
