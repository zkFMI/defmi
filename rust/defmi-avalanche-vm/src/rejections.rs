//! Why this node refused a transaction, for the client that asks afterwards.
//!
//! The reasons are local to a node and are not consensus state. The log holds
//! a bounded number of them and forgets the oldest first: a transaction that
//! was just refused is always answerable, however many came before it.

use std::collections::BTreeMap;

use crate::id::Id;

pub struct RejectionLog {
    capacity: usize,
    recorded: u64,
    by_id: BTreeMap<Id, (u64, String)>,
    by_age: BTreeMap<u64, Id>,
}

impl RejectionLog {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            recorded: 0,
            by_id: BTreeMap::new(),
            by_age: BTreeMap::new(),
        }
    }

    /// Records the latest refusal of `id`, replacing an earlier one.
    pub fn record(&mut self, id: Id, reason: String) {
        self.forget(&id);
        let age = self.recorded;
        self.recorded += 1;
        self.by_id.insert(id, (age, reason));
        self.by_age.insert(age, id);
        while self.by_id.len() > self.capacity {
            let Some((_, oldest)) = self.by_age.pop_first() else {
                break;
            };
            self.by_id.remove(&oldest);
        }
    }

    /// Drops the refusal of a transaction that is pending again or accepted.
    pub fn forget(&mut self, id: &Id) {
        if let Some((age, _)) = self.by_id.remove(id) {
            self.by_age.remove(&age);
        }
    }

    pub fn reason(&self, id: &Id) -> Option<&str> {
        self.by_id.get(id).map(|(_, reason)| reason.as_str())
    }

    pub fn clear(&mut self) {
        self.by_id.clear();
        self.by_age.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> Id {
        Id([byte; 32])
    }

    fn held(log: &RejectionLog, bytes: &[u8]) -> Vec<u8> {
        bytes
            .iter()
            .copied()
            .filter(|byte| log.reason(&id(*byte)).is_some())
            .collect()
    }

    #[test]
    fn a_full_log_forgets_the_oldest_refusal_whatever_the_identifiers() {
        // Refusals arrive with falling identifiers, so the newest always has
        // the smallest one: forgetting by identifier would drop the refusal
        // that was just recorded.
        let mut log = RejectionLog::new(3);
        for byte in [9, 8, 7, 6, 5] {
            log.record(id(byte), format!("refused {byte}"));
            assert!(
                log.reason(&id(byte)).is_some(),
                "refusal {byte} was just recorded"
            );
        }
        assert_eq!(held(&log, &[9, 8, 7, 6, 5]), vec![7, 6, 5]);

        // And with rising identifiers the oldest is the smallest.
        let mut log = RejectionLog::new(3);
        for byte in [1, 2, 3, 4, 5] {
            log.record(id(byte), format!("refused {byte}"));
        }
        assert_eq!(held(&log, &[1, 2, 3, 4, 5]), vec![3, 4, 5]);
    }

    #[test]
    fn a_repeated_refusal_is_the_newest_and_keeps_its_latest_reason() {
        let mut log = RejectionLog::new(2);
        log.record(id(1), "first".into());
        log.record(id(2), "second".into());
        log.record(id(1), "first, again".into());
        log.record(id(3), "third".into());
        assert_eq!(log.reason(&id(1)), Some("first, again"));
        assert_eq!(log.reason(&id(2)), None);
        assert_eq!(log.reason(&id(3)), Some("third"));
    }

    #[test]
    fn a_forgotten_refusal_frees_its_place() {
        let mut log = RejectionLog::new(2);
        log.record(id(1), "first".into());
        log.record(id(2), "second".into());
        log.forget(&id(1));
        log.forget(&id(7));
        log.record(id(3), "third".into());
        assert_eq!(held(&log, &[1, 2, 3]), vec![2, 3]);

        log.clear();
        assert_eq!(held(&log, &[1, 2, 3]), Vec::<u8>::new());
        log.record(id(4), "fourth".into());
        assert_eq!(log.reason(&id(4)), Some("fourth"));
    }
}
