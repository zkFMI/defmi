
use std::{collections::BTreeMap, sync::Mutex};

use super::*;

#[derive(Default)]
struct MemoryStorage {
    inner: Mutex<MemoryStorageInner>,
}

#[derive(Default)]
struct MemoryStorageInner {
    values: BTreeMap<Vec<u8>, Vec<u8>>,
    has_calls: usize,
    put_calls: usize,
    get_calls: usize,
    fail_on_put: Option<usize>,
    maximum_put_bytes: usize,
    maximum_get_key_bytes: usize,
    maximum_get_value_bytes: usize,
}

impl MemoryStorage {
    #[cfg(feature = "research-cocode")]
    fn set_fail_on_put(&self, call: Option<usize>) {
        self.inner.lock().expect("memory store lock").fail_on_put = call;
    }

    fn put_calls(&self) -> usize {
        self.inner.lock().expect("memory store lock").put_calls
    }

    fn remove(&self, key: &[u8]) {
        self.inner
            .lock()
            .expect("memory store lock")
            .values
            .remove(key);
    }

    fn mutate(&self, key: &[u8], mutation: impl FnOnce(&mut Vec<u8>)) {
        let mut inner = self.inner.lock().expect("memory store lock");
        mutation(inner.values.get_mut(key).expect("stored chunk"));
    }
}

impl ChunkStorage for MemoryStorage {
    async fn has(&self, key: &[u8]) -> Result<bool, PersistedStateError> {
        let mut inner = self.inner.lock().expect("memory store lock");
        inner.has_calls += 1;
        Ok(inner.values.contains_key(key))
    }

    async fn get(&self, key: &[u8]) -> Result<Vec<u8>, PersistedStateError> {
        let mut inner = self.inner.lock().expect("memory store lock");
        inner.get_calls += 1;
        inner.maximum_get_key_bytes = inner.maximum_get_key_bytes.max(key.len());
        let value = inner
            .values
            .get(key)
            .cloned()
            .ok_or(PersistedStateError::Database(DbError::NotFound))?;
        inner.maximum_get_value_bytes = inner.maximum_get_value_bytes.max(value.len());
        Ok(value)
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), PersistedStateError> {
        let mut inner = self.inner.lock().expect("memory store lock");
        inner.put_calls += 1;
        if inner.fail_on_put == Some(inner.put_calls) {
            return Err(PersistedStateError::Database(DbError::Closed));
        }
        inner.maximum_put_bytes = inner.maximum_put_bytes.max(key.len() + value.len());
        inner.values.insert(key.to_vec(), value.to_vec());
        Ok(())
    }
}

#[tokio::test]
async fn state_larger_than_rpc_limit_crosses_boundary_in_bounded_calls() {
    let storage = MemoryStorage::default();
    let bytes = vec![0xa5; DEFAULT_MAX_MESSAGE_BYTES + 1];
    let manifest =
        StateManifest::build(ENCODING_CANONICAL_STATE, &bytes, &bytes).expect("large manifest");
    for (hash, chunk) in manifest
        .chunk_hashes
        .iter()
        .zip(bytes.chunks(PERSISTED_STATE_CHUNK_BYTES))
    {
        put_immutable(&storage, &state_chunk_key(*hash), chunk)
            .await
            .expect("bounded chunk put");
    }
    let head = manifest.encode().expect("manifest head");
    assert!(head.len() < DEFAULT_MAX_MESSAGE_BYTES);
    assert!(storage.put_calls() > 1);

    let restored = load_payload(&storage, &manifest)
        .await
        .expect("restore oversized payload");
    assert_eq!(restored, bytes);
    let inner = storage.inner.lock().expect("memory store lock");
    assert!(inner.maximum_put_bytes < DEFAULT_MAX_MESSAGE_BYTES);
    assert!(inner.maximum_get_key_bytes < DEFAULT_MAX_MESSAGE_BYTES);
    assert!(inner.maximum_get_value_bytes < DEFAULT_MAX_MESSAGE_BYTES);
}

#[tokio::test]
async fn canonical_state_and_legacy_state_restore_exactly() {
    let storage = MemoryStorage::default();
    let mut expected = State::default();
    expected.applied_transactions.insert([7; 32]);
    expected.transition_count = 1;
    let legacy = expected.encode().expect("legacy state bytes");
    assert_eq!(
        load_state_from(&storage, &legacy)
            .await
            .expect("legacy restore"),
        expected
    );

    let staged = stage_state_in(&storage, &expected, None)
        .await
        .expect("stage manifest state");
    assert_eq!(
        load_state_from(&storage, &staged.head)
            .await
            .expect("manifest restore"),
        expected
    );
}

#[cfg(not(feature = "research-cocode"))]
#[tokio::test]
async fn default_build_stages_exact_legacy_head_without_chunk_io() {
    let storage = MemoryStorage::default();
    let mut state = State::default();
    state.applied_transactions.insert([0x2a; 32]);
    state.transition_count = 1;
    let expected = state.encode().expect("legacy state bytes");

    let staged = stage_state_in(&storage, &state, None)
        .await
        .expect("stage default state");

    assert_eq!(staged.head, expected);
    let inner = storage.inner.lock().expect("memory store lock");
    assert_eq!(inner.has_calls, 0);
    assert_eq!(inner.put_calls, 0);
}

#[tokio::test]
async fn multiple_historical_heads_remain_independently_loadable() {
    let storage = MemoryStorage::default();
    let mut first_state = State::default();
    first_state.applied_transactions.insert([3; 32]);
    first_state.transition_count = 1;
    let first = stage_state_in(&storage, &first_state, None)
        .await
        .expect("stage first history state");

    let mut second_state = first_state.clone();
    second_state.applied_transactions.insert([4; 32]);
    second_state.transition_count = 2;
    let second = stage_state_in(&storage, &second_state, None)
        .await
        .expect("stage second history state");
    assert_ne!(first.head, second.head);

    let heads = BTreeMap::from([(41_u64, first.head), (42_u64, second.head)]);
    assert_eq!(
        load_state_from(&storage, heads.get(&41).expect("height 41 head"))
            .await
            .expect("load height 41"),
        first_state
    );
    assert_eq!(
        load_state_from(&storage, heads.get(&42).expect("height 42 head"))
            .await
            .expect("load height 42"),
        second_state
    );
}

#[tokio::test]
async fn missing_short_and_tampered_state_chunks_are_rejected() {
    let storage = MemoryStorage::default();
    let bytes = vec![0x31; PERSISTED_STATE_CHUNK_BYTES + 19];
    let manifest =
        StateManifest::build(ENCODING_CANONICAL_STATE, &bytes, &bytes).expect("manifest");
    for (hash, chunk) in manifest
        .chunk_hashes
        .iter()
        .zip(bytes.chunks(PERSISTED_STATE_CHUNK_BYTES))
    {
        put_immutable(&storage, &state_chunk_key(*hash), chunk)
            .await
            .expect("stage chunk");
    }
    let first = state_chunk_key(manifest.chunk_hashes[0]);

    storage.remove(&first);
    let missing = load_payload(&storage, &manifest)
        .await
        .expect_err("missing chunk must fail")
        .to_string();
    assert!(missing.contains("missing"));

    storage
        .put(&first, &bytes[..PERSISTED_STATE_CHUNK_BYTES])
        .await
        .expect("restore first chunk");
    storage.mutate(&first, |chunk| {
        chunk.pop();
    });
    let short = load_payload(&storage, &manifest)
        .await
        .expect_err("short chunk must fail")
        .to_string();
    assert!(short.contains("expected"));

    storage
        .put(&first, &bytes[..PERSISTED_STATE_CHUNK_BYTES])
        .await
        .expect("restore first chunk");
    storage.mutate(&first, |chunk| chunk[0] ^= 1);
    let tampered = load_payload(&storage, &manifest)
        .await
        .expect_err("tampered chunk must fail")
        .to_string();
    assert!(tampered.contains("digest mismatch"));
}

#[test]
fn malformed_manifest_count_is_rejected_before_reads() {
    let bytes = vec![0x44; PERSISTED_STATE_CHUNK_BYTES + 1];
    let manifest =
        StateManifest::build(ENCODING_CANONICAL_STATE, &bytes, &bytes).expect("manifest");
    let mut malformed = manifest.encode().expect("head");
    let count_offset = 8 + 2 + 1 + 4 + 8 + 32 + 8 + 32;
    malformed[count_offset..count_offset + 4].copy_from_slice(&3_u32.to_be_bytes());
    let error = StateManifest::decode(&malformed)
        .expect_err("wrong count must fail")
        .to_string();
    assert!(error.contains("chunk count") || error.contains("manifest length"));
}

#[cfg(feature = "research-cocode")]
#[tokio::test]
async fn interrupted_staging_cannot_produce_a_new_publishable_head() {
    let storage = MemoryStorage::default();
    let mut old_state = State::default();
    old_state.applied_transactions.insert([1; 32]);
    old_state.transition_count = 1;
    let active = stage_state_in(&storage, &old_state, None)
        .await
        .expect("stage active state");
    let mut accepted_heads = BTreeMap::from([(8_u64, active.head)]);
    let mut last_accepted_height = 8_u64;

    let mut new_state = old_state.clone();
    new_state.applied_transactions.insert([2; 32]);
    new_state.transition_count = 2;
    storage.set_fail_on_put(Some(storage.put_calls() + 1));
    let error = stage_state_in(&storage, &new_state, None)
        .await
        .expect_err("interrupted staging must fail");
    assert!(matches!(
        error,
        PersistedStateError::Database(DbError::Closed)
    ));

    // No new head was returned to the caller's accepted-metadata batch, so
    // neither the last-accepted pointer nor its head can advance.
    assert_eq!(last_accepted_height, 8);
    assert!(!accepted_heads.contains_key(&9));
    assert_eq!(
        load_state_from(
            &storage,
            accepted_heads
                .get(&last_accepted_height)
                .expect("accepted height head"),
        )
        .await
        .expect("restore active after interruption"),
        old_state
    );
    // Keep the explicit metadata variables mutable to model that only a
    // successful final atomic batch would update both together.
    accepted_heads.remove(&9);
    last_accepted_height = *accepted_heads.keys().next_back().expect("accepted height");
    assert_eq!(last_accepted_height, 8);
}

#[cfg(feature = "research-cocode")]
#[tokio::test]
async fn research_proof_blobs_are_deduplicated_and_rehydrated_exactly() {
    let storage = MemoryStorage::default();
    let proof = vec![0x6d; crate::research_cocode::PROOF_CHUNK_BYTES + 17];
    let state = State {
        research_cocode: crate::research_cocode::ResearchCoCodeState::persistence_fixture(&proof),
        ..State::default()
    };
    let canonical_len = state.encode().expect("canonical state").len();

    let first = stage_state_in(&storage, &state, None)
        .await
        .expect("stage projected state");
    let first_puts = storage.put_calls();
    let manifest = StateManifest::decode(&first.head).expect("manifest");
    assert_eq!(manifest.encoding, ENCODING_RESEARCH_BLOB_REFERENCES);
    assert!(manifest.payload_len < canonical_len as u64);
    assert_eq!(
        load_state_from(&storage, &first.head)
            .await
            .expect("rehydrate state"),
        state
    );

    let second = stage_state_in(&storage, &state, Some((&state, &first.head)))
        .await
        .expect("restage identical state");
    assert_eq!(second.head, first.head);
    assert_eq!(storage.put_calls(), first_puts);
}

#[cfg(feature = "research-cocode")]
#[tokio::test]
async fn missing_and_tampered_research_proof_blobs_are_rejected() {
    let storage = MemoryStorage::default();
    let proof = vec![0x73; crate::research_cocode::PROOF_CHUNK_BYTES + 9];
    let state = State {
        research_cocode: crate::research_cocode::ResearchCoCodeState::persistence_fixture(&proof),
        ..State::default()
    };
    let staged = stage_state_in(&storage, &state, None)
        .await
        .expect("stage projected state");
    let blobs = state.research_cocode.persisted_proof_chunks();
    let blob = &blobs[0];
    let key = proof_blob_key(decode_sha512(blob.sha512).expect("digest"));

    storage.remove(&key);
    let missing = load_state_from(&storage, &staged.head)
        .await
        .expect_err("missing proof blob must fail")
        .to_string();
    assert!(missing.contains("missing"));

    storage
        .put(&key, blob.bytes)
        .await
        .expect("restore proof blob");
    storage.mutate(&key, |bytes| bytes[0] ^= 1);
    let tampered = load_state_from(&storage, &staged.head)
        .await
        .expect_err("tampered proof blob must fail")
        .to_string();
    assert!(tampered.contains("digest mismatch"));
}
