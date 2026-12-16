use super::*;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResearchCoCodeState {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    policies: BTreeMap<String, DeploymentPolicy>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    books: BTreeMap<String, ResearchBookRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) uploads: BTreeMap<String, ProofUploadRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    receipts: BTreeMap<String, SettlementReceipt>,
}

impl ResearchCoCodeState {
    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
            && self.books.is_empty()
            && self.uploads.is_empty()
            && self.receipts.is_empty()
    }

    pub fn policy(&self, deployment_id: &str) -> Option<&DeploymentPolicy> {
        self.policies.get(deployment_id)
    }

    pub fn book(&self, deployment_id: &str, book_id: &str) -> Option<&ResearchBookRecord> {
        self.books.get(&book_key(deployment_id, book_id))
    }

    pub fn receipt(&self, operation_id: &str) -> Option<&SettlementReceipt> {
        self.receipts.get(operation_id)
    }

    pub fn uploaded_chunks(&self, operation_id: &str) -> Option<usize> {
        self.uploads
            .get(operation_id)
            .map(|upload| upload.chunks.len())
    }

    pub(crate) fn persisted_proof_chunks(&self) -> Vec<PersistedProofChunk<'_>> {
        self.uploads
            .iter()
            .flat_map(|(operation_id, upload)| {
                upload
                    .chunks
                    .iter()
                    .enumerate()
                    .map(move |(index, chunk)| PersistedProofChunk {
                        operation_id,
                        index,
                        sha512: &chunk.sha512,
                        bytes: &chunk.bytes,
                    })
            })
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.policies.len() > MAX_POLICIES
            || self.books.len() > MAX_BOOKS
            || self.uploads.len() > MAX_ACTIVE_UPLOADS
            || self.receipts.len() > MAX_RECEIPTS
        {
            return Err("research CoCode state exceeds its configured bounds".into());
        }
        for (key, policy) in &self.policies {
            policy.validate()?;
            if key != &policy.deployment_id {
                return Err("research policy is stored under the wrong deployment".into());
            }
        }
        for (key, book) in &self.books {
            book.genesis.validate()?;
            validate_hex_128(&book.commitment, "authoritative book commitment")?;
            if key != &book_key(&book.genesis.deployment_id, &book.genesis.book_id)
                || !self.policies.contains_key(&book.genesis.deployment_id)
                || (book.sequence == 0 && book.commitment != book.genesis.initial_commitment)
                || (book.sequence == 0
                    && (book.last_operation_id.is_some() || book.last_proof_sha512.is_some()))
                || (book.sequence > 0
                    && (book.last_operation_id.is_none() || book.last_proof_sha512.is_none()))
            {
                return Err("research book record is malformed or orphaned".into());
            }
            if let Some(operation_id) = &book.last_operation_id {
                validate_id(operation_id, "last operation ID")?;
            }
            if let Some(digest) = &book.last_proof_sha512 {
                validate_hex_128(digest, "last proof digest")?;
            }
        }
        let mut uploading_books = BTreeSet::new();
        let mut reserved_proof_bytes = 0usize;
        for (operation_id, upload) in &self.uploads {
            upload.validate()?;
            reserved_proof_bytes = reserved_proof_bytes
                .checked_add(
                    usize::try_from(upload.manifest.proof_len)
                        .map_err(|_| "research proof reservation exceeds this platform")?,
                )
                .ok_or_else(|| "research proof reservation total overflow".to_string())?;
            if reserved_proof_bytes > MAX_PROOF_BYTES {
                return Err(
                    "active research proof reservations exceed the global 256 MiB budget".into(),
                );
            }
            let statement = &upload.manifest.statement;
            if operation_id != &statement.operation_id
                || self.receipts.contains_key(operation_id)
                || !uploading_books.insert(book_key(&statement.deployment_id, &statement.book_id))
            {
                return Err(
                    "research proof upload is duplicated or stored under the wrong key".into(),
                );
            }
            let expected = self.authoritative_statement(&upload.manifest)?;
            if statement != &expected {
                return Err("research proof upload is stale relative to its book".into());
            }
        }
        for (operation_id, receipt) in &self.receipts {
            validate_receipt(receipt)?;
            if operation_id != &receipt.operation_id
                || self
                    .book(&receipt.deployment_id, &receipt.book_id)
                    .is_none_or(|book| book.sequence < receipt.sequence)
            {
                return Err("research settlement receipt is malformed or orphaned".into());
            }
        }
        Ok(())
    }

    pub(crate) fn validate_for_deployment_crypto(
        &self,
        deployment_crypto_policy: &DeploymentCryptoPolicy,
    ) -> Result<(), String> {
        deployment_crypto_policy
            .validate()
            .map_err(|error| error.to_string())?;
        if self
            .policies
            .values()
            .any(|policy| policy.deployment_id != deployment_crypto_policy.deployment_id)
            || self
                .books
                .values()
                .any(|book| book.genesis.deployment_id != deployment_crypto_policy.deployment_id)
            || self.uploads.values().any(|upload| {
                upload.manifest.statement.deployment_id != deployment_crypto_policy.deployment_id
            })
            || self
                .receipts
                .values()
                .any(|receipt| receipt.deployment_id != deployment_crypto_policy.deployment_id)
        {
            return Err(
                "research CoCode deployment differs from the fresh genesis crypto policy".into(),
            );
        }
        if deployment_crypto_policy.mode == PqcMode::On {
            for policy in self.policies.values() {
                let pin = policy
                    .trusted_query_roster_sha512
                    .as_deref()
                    .ok_or_else(|| {
                        "PQC-on research CoCode requires a pinned query-agreement-v2 roster"
                            .to_string()
                    })?;
                let expected = DeploymentPolicy::native_query_agreement(
                    deployment_crypto_policy.deployment_id.clone(),
                    pin,
                )?;
                if policy != &expected {
                    return Err(
                        "PQC-on research CoCode rejects legacy proof policy entry points".into(),
                    );
                }
            }
        }
        Ok(())
    }

    pub(crate) fn root_digest(&self) -> [u8; 32] {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct UploadView<'a> {
            manifest: &'a ProofManifest,
            chunks: Vec<(&'a str, usize)>,
        }
        let uploads = self
            .uploads
            .iter()
            .map(|(id, upload)| {
                (
                    id,
                    UploadView {
                        manifest: &upload.manifest,
                        chunks: upload
                            .chunks
                            .iter()
                            .map(|chunk| (chunk.sha512.as_str(), chunk.len()))
                            .collect(),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        let value = json!({
            "policies": self.policies,
            "books": self.books,
            "uploads": uploads,
            "receipts": self.receipts,
        });
        action_digest(STATE_DOMAIN, &value).expect("validated research state serializes")
    }

    pub(super) fn authoritative_statement(
        &self,
        manifest: &ProofManifest,
    ) -> Result<SettlementStatement, String> {
        let supplied = &manifest.statement;
        let policy = self
            .policy(&supplied.deployment_id)
            .ok_or_else(|| "research proof names an unregistered deployment".to_string())?;
        if policy.deployment_mode != manifest.deployment_mode {
            return Err("research proof mixes deployment modes".into());
        }
        let book = self
            .book(&supplied.deployment_id, &supplied.book_id)
            .ok_or_else(|| "research proof names an unregistered book".to_string())?;
        let sequence = book
            .sequence
            .checked_add(1)
            .ok_or_else(|| "research book sequence overflow".to_string())?;
        Ok(SettlementStatement {
            deployment_id: policy.deployment_id.clone(),
            book_id: book.genesis.book_id.clone(),
            operation_id: supplied.operation_id.clone(),
            sequence,
            before_commitment: book.commitment.clone(),
            after_commitment: supplied.after_commitment.clone(),
            no_fill: supplied.no_fill,
        })
    }

    pub(super) fn insert_policy(&mut self, policy: DeploymentPolicy) -> Result<(), String> {
        policy.validate()?;
        if self.policies.len() >= MAX_POLICIES || self.policies.contains_key(&policy.deployment_id)
        {
            return Err(
                "research deployment policy is already registered or capacity is full".into(),
            );
        }
        self.policies.insert(policy.deployment_id.clone(), policy);
        Ok(())
    }

    pub(super) fn insert_book(&mut self, genesis: ResearchBookGenesis) -> Result<(), String> {
        genesis.validate()?;
        if !self.policies.contains_key(&genesis.deployment_id) {
            return Err("research book deployment policy is not registered".into());
        }
        let key = book_key(&genesis.deployment_id, &genesis.book_id);
        if self.books.len() >= MAX_BOOKS || self.books.contains_key(&key) {
            return Err("research book is already registered or capacity is full".into());
        }
        self.books.insert(
            key,
            ResearchBookRecord {
                commitment: genesis.initial_commitment.clone(),
                sequence: 0,
                last_operation_id: None,
                last_proof_sha512: None,
                genesis,
            },
        );
        Ok(())
    }

    pub(super) fn begin(&mut self, manifest: ProofManifest) -> Result<(), String> {
        manifest.validate()?;
        let reserved_proof_bytes = self.uploads.values().try_fold(
            usize::try_from(manifest.proof_len)
                .map_err(|_| "research proof reservation exceeds this platform")?,
            |reserved, upload| {
                reserved
                    .checked_add(
                        usize::try_from(upload.manifest.proof_len)
                            .map_err(|_| "research proof reservation exceeds this platform")?,
                    )
                    .ok_or_else(|| "research proof reservation total overflow".to_string())
            },
        )?;
        if reserved_proof_bytes > MAX_PROOF_BYTES {
            return Err(
                "active research proof reservations exceed the global 256 MiB budget".into(),
            );
        }
        let operation_id = manifest.statement.operation_id.clone();
        let key = book_key(
            &manifest.statement.deployment_id,
            &manifest.statement.book_id,
        );
        if self.uploads.len() >= MAX_ACTIVE_UPLOADS
            || self.uploads.contains_key(&operation_id)
            || self.receipts.contains_key(&operation_id)
            || self.uploads.values().any(|upload| {
                book_key(
                    &upload.manifest.statement.deployment_id,
                    &upload.manifest.statement.book_id,
                ) == key
            })
        {
            return Err(
                "research proof operation is replayed or its book is already uploading".into(),
            );
        }
        if manifest.statement != self.authoritative_statement(&manifest)? {
            return Err("research proof statement is stale or not authoritative".into());
        }
        self.uploads.insert(
            operation_id,
            ProofUploadRecord {
                manifest,
                chunks: Vec::new(),
            },
        );
        Ok(())
    }

    pub(super) fn append(&mut self, chunk: ProofChunkUpload) -> Result<(), String> {
        let bytes = chunk.decoded()?;
        let upload = self
            .uploads
            .get_mut(&chunk.operation_id)
            .ok_or_else(|| "research proof upload is not active".to_string())?;
        let statement = &upload.manifest.statement;
        if chunk.deployment_id != statement.deployment_id
            || chunk.book_id != statement.book_id
            || chunk.proof_sha512 != upload.manifest.proof_sha512
            || chunk.index as usize != upload.chunks.len()
            || bytes.len() != upload.manifest.expected_chunk_len(chunk.index)?
        {
            return Err(
                "research proof chunk is out of order or belongs to another manifest".into(),
            );
        }
        upload
            .chunks
            .push(StoredProofChunk::new(bytes, &chunk.chunk_sha512)?);
        Ok(())
    }

    pub(super) fn verify_and_commit(
        &mut self,
        request: &CommitRequest,
    ) -> Result<SettlementReceipt, String> {
        request.validate()?;
        if self.receipts.contains_key(&request.statement.operation_id) {
            return Err("research settlement operation was already committed".into());
        }
        let upload = self
            .uploads
            .get(&request.statement.operation_id)
            .ok_or_else(|| "research proof upload is not active".to_string())?;
        let expected = self.authoritative_statement(&upload.manifest)?;
        if request.statement != expected
            || upload.manifest.statement != expected
            || request.proof_sha512 != upload.manifest.proof_sha512
        {
            return Err("research commit differs from its authoritative proof manifest".into());
        }
        let proof = upload.assemble()?;
        // This is the actual trial verifier.  The expected statement is rebuilt
        // from the canonical policy/book and the governance-approved transition;
        // no statement is extracted from or trusted to the proof.
        self.policies
            .get(&expected.deployment_id)
            .ok_or_else(|| "research deployment policy disappeared".to_string())?
            .verify_proof(&proof, &expected)
            .map_err(|error| format!("research CoCode proof verification failed: {error}"))?;
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err("research settlement receipt capacity is full".into());
        }
        let receipt = SettlementReceipt {
            deployment_id: expected.deployment_id.clone(),
            book_id: expected.book_id.clone(),
            operation_id: expected.operation_id.clone(),
            sequence: expected.sequence,
            before_commitment: expected.before_commitment.clone(),
            after_commitment: expected.after_commitment.clone(),
            no_fill: expected.no_fill,
            proof_sha512: request.proof_sha512.clone(),
        };
        let book = self
            .books
            .get_mut(&book_key(&expected.deployment_id, &expected.book_id))
            .expect("authoritative statement required the book");
        book.commitment = expected.after_commitment;
        book.sequence = expected.sequence;
        book.last_operation_id = Some(expected.operation_id.clone());
        book.last_proof_sha512 = Some(request.proof_sha512.clone());
        self.uploads.remove(&expected.operation_id);
        self.receipts.insert(expected.operation_id, receipt.clone());
        Ok(receipt)
    }
}

#[cfg(test)]
impl ResearchCoCodeState {
    pub(crate) fn persistence_fixture(proof: &[u8]) -> Self {
        const DEPLOYMENT: &str = "persistence-fixture-deployment";
        const BOOK: &str = "persistence-fixture-book";
        const OPERATION: &str = "persistence-fixture-operation";
        let initial_commitment = "11".repeat(64);
        let mut state = Self::default();
        state
            .insert_policy(DeploymentPolicy::native_v1(DEPLOYMENT))
            .expect("fixture policy");
        state
            .insert_book(ResearchBookGenesis::new(
                DEPLOYMENT,
                BOOK,
                [
                    AccountAssetHandle::new("asset-seller-account", "traded-asset"),
                    AccountAssetHandle::new("asset-buyer-account", "traded-asset"),
                    AccountAssetHandle::new("cash-buyer-account", "cash-asset"),
                    AccountAssetHandle::new("cash-seller-account", "cash-asset"),
                ],
                initial_commitment.clone(),
            ))
            .expect("fixture book");
        let manifest = ProofManifest::from_proof(
            SettlementStatement {
                deployment_id: DEPLOYMENT.into(),
                book_id: BOOK.into(),
                operation_id: OPERATION.into(),
                sequence: 1,
                before_commitment: initial_commitment,
                after_commitment: "22".repeat(64),
                no_fill: false,
            },
            proof,
        )
        .expect("fixture manifest");
        state.begin(manifest.clone()).expect("fixture begin");
        for index in 0..manifest.chunk_count {
            state
                .append(
                    ProofChunkUpload::from_proof(&manifest, proof, index)
                        .expect("fixture proof chunk"),
                )
                .expect("fixture append");
        }
        state.validate().expect("fixture state");
        state
    }
}
