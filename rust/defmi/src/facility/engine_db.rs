use super::*;

impl DefmiFacility {
    pub fn open(
        path: impl AsRef<Path>,
        authorizer: QuorumAuthorizer,
        receipt_key: Arc<HybridSigner>,
    ) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let database = Database::open(&path)?;
        database.execute(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; \
             PRAGMA busy_timeout=5000;",
        )?;
        let version = database
            .query("PRAGMA user_version")?
            .first()
            .and_then(|row| row.first())
            .and_then(Option::as_deref)
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        if version > 16 {
            return Err(format!("unsupported DeFMI schema version {version}"));
        }
        // Reject before schema mutation. Enrollment cannot invent missing PQ
        // keys or rewrite a previously authorized verifier statement.
        let verifier_columns = database.query("PRAGMA table_info(settlement_verifiers)")?;
        let legacy_verifiers = !verifier_columns.is_empty()
            && !verifier_columns
                .iter()
                .any(|row| row.get(1).and_then(Option::as_deref) == Some("pq_committee"));
        if legacy_verifiers
            && !database
                .query("SELECT 1 FROM settlement_verifiers LIMIT 1")?
                .is_empty()
        {
            return Err("legacy settlement verifier records require explicit PQ committee enrollment; database preserved".into());
        }
        database.execute(
            "CREATE TABLE IF NOT EXISTS assets(\
                asset_id BLOB PRIMARY KEY CHECK(length(asset_id)=32),\
                code TEXT NOT NULL,kind TEXT NOT NULL,decimals INTEGER NOT NULL,\
                terms_digest BLOB NOT NULL CHECK(length(terms_digest)=32),\
                active INTEGER NOT NULL DEFAULT 1,statement BLOB NOT NULL UNIQUE);\
             CREATE TABLE IF NOT EXISTS accounts(\
                handle BLOB PRIMARY KEY CHECK(length(handle)=32),\
                asset_id BLOB NOT NULL REFERENCES assets(asset_id),\
                commitment BLOB NOT NULL CHECK(length(commitment)=32),\
                sequence INTEGER NOT NULL,opening_statement BLOB NOT NULL UNIQUE);\
             CREATE TABLE IF NOT EXISTS nullifiers(\
                nullifier BLOB PRIMARY KEY CHECK(length(nullifier)=32),\
                deadline INTEGER NOT NULL,statement BLOB NOT NULL UNIQUE);\
             CREATE TABLE IF NOT EXISTS operations(\
                operation_id BLOB PRIMARY KEY CHECK(length(operation_id)=32),\
                statement BLOB NOT NULL UNIQUE CHECK(length(statement)=32));\
             CREATE TABLE IF NOT EXISTS receipts(\
                operation_id BLOB PRIMARY KEY CHECK(length(operation_id)=32),\
                nullifier BLOB NOT NULL UNIQUE,statement BLOB NOT NULL UNIQUE,\
                receipt_json BLOB NOT NULL,receipt_digest BLOB NOT NULL UNIQUE);\
             CREATE TABLE IF NOT EXISTS product_settlement_batches(\
                batch_id BLOB PRIMARY KEY CHECK(length(batch_id)=32),\
                statement BLOB NOT NULL UNIQUE CHECK(length(statement)=32),\
                before_root BLOB NOT NULL CHECK(length(before_root)=32),\
                after_root BLOB NOT NULL CHECK(length(after_root)=32),\
                item_count INTEGER NOT NULL,first_sequence INTEGER NOT NULL,\
                last_sequence INTEGER NOT NULL,first_receipt_digest BLOB NOT NULL CHECK(length(first_receipt_digest)=32),\
                last_receipt_digest BLOB NOT NULL CHECK(length(last_receipt_digest)=32));\
             CREATE TABLE IF NOT EXISTS guarantors(\
                guarantor_id BLOB PRIMARY KEY CHECK(length(guarantor_id)=32),\
                kind TEXT NOT NULL CHECK(kind IN ('central_bank','ccp','bank','credit_provider','self')),\
                name TEXT NOT NULL,public_key BLOB NOT NULL UNIQUE CHECK(length(public_key)=32),\
                pq_public_key BLOB NOT NULL UNIQUE CHECK(length(pq_public_key)=1952),\
                risk_policy_digest BLOB NOT NULL CHECK(length(risk_policy_digest)=32),\
                active INTEGER NOT NULL DEFAULT 1,statement BLOB NOT NULL UNIQUE);\
             CREATE TABLE IF NOT EXISTS credit_facilities(\
                facility_id BLOB PRIMARY KEY CHECK(length(facility_id)=32),\
                guarantor_id BLOB NOT NULL REFERENCES guarantors(guarantor_id),\
                beneficiary_commitment BLOB NOT NULL CHECK(length(beneficiary_commitment)=32),\
                rail_asset_id BLOB NOT NULL REFERENCES assets(asset_id),\
                cap_commitment BLOB NOT NULL CHECK(length(cap_commitment)=32),\
                available_commitment BLOB NOT NULL CHECK(length(available_commitment)=32),\
                held_commitment BLOB NOT NULL CHECK(length(held_commitment)=32),\
                outstanding_commitment BLOB NOT NULL CHECK(length(outstanding_commitment)=32),\
                overlimit_commitment BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000' CHECK(length(overlimit_commitment)=32),\
                collateral_commitment BLOB NOT NULL CHECK(length(collateral_commitment)=32),\
                risk_policy_digest BLOB NOT NULL CHECK(length(risk_policy_digest)=32),\
                valid_from INTEGER NOT NULL,valid_until INTEGER NOT NULL,\
                status TEXT NOT NULL,sequence INTEGER NOT NULL,\
                grant_statement BLOB NOT NULL UNIQUE CHECK(length(grant_statement)=32));\
             CREATE TABLE IF NOT EXISTS credit_facility_scopes(\
                guarantor_id BLOB NOT NULL CHECK(length(guarantor_id)=32),\
                beneficiary_commitment BLOB NOT NULL CHECK(length(beneficiary_commitment)=32),\
                rail_asset_id BLOB NOT NULL CHECK(length(rail_asset_id)=32),\
                facility_id BLOB NOT NULL UNIQUE REFERENCES credit_facilities(facility_id),\
                PRIMARY KEY(guarantor_id,beneficiary_commitment,rail_asset_id));\
             CREATE TABLE IF NOT EXISTS credit_holds(\
                hold_id BLOB PRIMARY KEY CHECK(length(hold_id)=32),\
                facility_id BLOB NOT NULL REFERENCES credit_facilities(facility_id),\
                query_commitment BLOB NOT NULL CHECK(length(query_commitment)=32),\
                amount_commitment BLOB NOT NULL CHECK(length(amount_commitment)=32),\
                expires_at INTEGER NOT NULL,status TEXT NOT NULL,\
                settlement_digest BLOB NOT NULL CHECK(length(settlement_digest)=32),\
                created_sequence INTEGER NOT NULL,updated_sequence INTEGER NOT NULL);\
             CREATE INDEX IF NOT EXISTS credit_holds_facility_status \
                ON credit_holds(facility_id,status);\
             CREATE TABLE IF NOT EXISTS credit_operations(\
                operation_id BLOB PRIMARY KEY CHECK(length(operation_id)=32),\
                facility_id BLOB NOT NULL CHECK(length(facility_id)=32),\
                kind TEXT NOT NULL,statement BLOB NOT NULL UNIQUE CHECK(length(statement)=32));\
             CREATE TABLE IF NOT EXISTS reservation_bindings(\
                hold_id BLOB PRIMARY KEY REFERENCES credit_holds(hold_id),\
                role TEXT NOT NULL,entity_commitment BLOB NOT NULL CHECK(length(entity_commitment)=32),\
                asset_id BLOB NOT NULL REFERENCES assets(asset_id),direction INTEGER NOT NULL,\
                authorization_digest BLOB NOT NULL CHECK(length(authorization_digest)=32),\
                mandate_digest BLOB NOT NULL CHECK(length(mandate_digest)=32),\
                typed_reserve_digest BLOB NOT NULL UNIQUE CHECK(length(typed_reserve_digest)=32),\
                reserve_nullifier BLOB NOT NULL CHECK(length(reserve_nullifier)=32),\
                asset_link_proof_digest BLOB NOT NULL CHECK(length(asset_link_proof_digest)=32),\
                limit_price_commitment BLOB NOT NULL CHECK(length(limit_price_commitment)=32),\
                rfq_nullifier BLOB NOT NULL CHECK(length(rfq_nullifier)=32),\
                policy_version INTEGER NOT NULL,\
                admission_ticket_id BLOB NOT NULL CHECK(length(admission_ticket_id)=32),\
                admission_slot INTEGER NOT NULL,\
                admission_receipt_digest BLOB NOT NULL CHECK(length(admission_receipt_digest)=32),\
                admission_epoch INTEGER NOT NULL,admission_sequence INTEGER NOT NULL,\
                admission_batch_id BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000' CHECK(length(admission_batch_id)=32),\
                receipt_digest BLOB NOT NULL UNIQUE CHECK(length(receipt_digest)=32));\
             CREATE TABLE IF NOT EXISTS reservation_escrows(\
                hold_id BLOB PRIMARY KEY REFERENCES reservation_bindings(hold_id),\
                source_handle BLOB NOT NULL CHECK(length(source_handle)=32),\
                escrow_handle BLOB NOT NULL CHECK(length(escrow_handle)=32),\
                asset_id BLOB NOT NULL REFERENCES assets(asset_id),\
                amount_commitment BLOB NOT NULL CHECK(length(amount_commitment)=32),\
                source_before_commitment BLOB NOT NULL CHECK(length(source_before_commitment)=32),\
                source_after_commitment BLOB NOT NULL CHECK(length(source_after_commitment)=32),\
                source_before_sequence INTEGER NOT NULL,\
                proof_digest BLOB NOT NULL UNIQUE CHECK(length(proof_digest)=32),\
                status TEXT NOT NULL,\
                settlement_digest BLOB NOT NULL CHECK(length(settlement_digest)=32));\
             CREATE TABLE IF NOT EXISTS rfq_nullifiers(\
                rfq_nullifier BLOB PRIMARY KEY CHECK(length(rfq_nullifier)=32),\
                settlement_statement BLOB NOT NULL UNIQUE CHECK(length(settlement_statement)=32));\
             CREATE TABLE IF NOT EXISTS admission_committees(\
                venue_id BLOB NOT NULL CHECK(length(venue_id)=32),\
                epoch INTEGER NOT NULL,operation_id BLOB NOT NULL UNIQUE CHECK(length(operation_id)=32),\
                node_keys BLOB NOT NULL CHECK(length(node_keys)=224),\
                valid_from INTEGER NOT NULL,valid_until INTEGER NOT NULL,\
                statement BLOB NOT NULL UNIQUE CHECK(length(statement)=32),\
                PRIMARY KEY(venue_id,epoch));\
             CREATE TABLE IF NOT EXISTS admission_batches(\
                batch_id BLOB PRIMARY KEY CHECK(length(batch_id)=32),\
                operation_id BLOB NOT NULL UNIQUE CHECK(length(operation_id)=32),\
                venue_id BLOB NOT NULL CHECK(length(venue_id)=32),\
                epoch INTEGER NOT NULL,slot INTEGER NOT NULL,\
                batch_digest BLOB NOT NULL CHECK(length(batch_digest)=32),\
                order_digest BLOB NOT NULL CHECK(length(order_digest)=32),\
                population INTEGER NOT NULL,consumed INTEGER NOT NULL,expires_at INTEGER NOT NULL,\
                statement BLOB NOT NULL UNIQUE CHECK(length(statement)=32),\
                UNIQUE(venue_id,epoch,slot,batch_digest));\
             CREATE TABLE IF NOT EXISTS admission_batch_entries(\
                batch_id BLOB NOT NULL REFERENCES admission_batches(batch_id),\
                sequence INTEGER NOT NULL,\
                admission_digest BLOB NOT NULL CHECK(length(admission_digest)=32),\
                consumed_by BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000' CHECK(length(consumed_by)=32),\
                PRIMARY KEY(batch_id,sequence),UNIQUE(batch_id,admission_digest));\
             CREATE TABLE IF NOT EXISTS admission_operations(\
                operation_id BLOB PRIMARY KEY CHECK(length(operation_id)=32),\
                batch_id BLOB NOT NULL REFERENCES admission_batches(batch_id),\
                sequence INTEGER NOT NULL,statement BLOB NOT NULL UNIQUE CHECK(length(statement)=32));\
             CREATE TABLE IF NOT EXISTS settlement_verifiers(\
                verifier_id BLOB PRIMARY KEY CHECK(length(verifier_id)=32),\
                venue_id BLOB NOT NULL CHECK(length(venue_id)=32),\
                defmi_id BLOB NOT NULL CHECK(length(defmi_id)=32),\
                epoch INTEGER NOT NULL,\
                quote_registry_digest BLOB NOT NULL CHECK(length(quote_registry_digest)=32),\
                quote_eligibility_bits INTEGER NOT NULL,quote_span_bits INTEGER NOT NULL,\
                amount_bits INTEGER NOT NULL,price_bits INTEGER NOT NULL,\
                max_horizon INTEGER NOT NULL,frost_public_package BLOB NOT NULL,pq_committee BLOB NOT NULL,\
                valid_from INTEGER NOT NULL,valid_until INTEGER NOT NULL,\
                statement BLOB NOT NULL UNIQUE CHECK(length(statement)=32),\
                UNIQUE(venue_id,epoch));\
             CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value BLOB NOT NULL);",
        )?;
        if legacy_verifiers {
            // An empty table can acquire the column without changing a
            // verifier or any ledger entry. Reads still require valid bytes.
            database.execute("ALTER TABLE settlement_verifiers ADD COLUMN pq_committee BLOB")?;
        }
        // Schema v4 adds a separate committed over-limit balance.  Existing
        // v3 databases already have `credit_facilities`, while fresh databases
        // create the column above.  Inspecting the actual table makes this
        // migration safe for both paths and for pre-v3 databases upgraded in
        // one open.
        let has_overlimit = database
            .query("PRAGMA table_info(credit_facilities)")?
            .iter()
            .any(|row| row.get(1).and_then(Option::as_deref) == Some("overlimit_commitment"));
        if !has_overlimit {
            database.execute(
                "ALTER TABLE credit_facilities ADD COLUMN overlimit_commitment BLOB NOT NULL \
                 DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000' \
                 CHECK(length(overlimit_commitment)=32);",
            )?;
        }
        let guarantor_columns = database
            .query("PRAGMA table_info(guarantors)")?
            .into_iter()
            .filter_map(|row| row.get(1).and_then(Clone::clone))
            .collect::<BTreeSet<_>>();
        if !guarantor_columns.contains("pq_public_key")
            && !database
                .query("SELECT guarantor_id FROM guarantors LIMIT 1")?
                .is_empty()
        {
            return Err("legacy guarantor registry has no ML-DSA-65 enrollment; explicit authenticated migration is required; existing rows were preserved".into());
        }
        if !guarantor_columns.contains("kind") {
            // Schema v11 makes the economic guarantor role explicit. Legacy
            // deployments represented every external signer as a bank; that
            // is the only non-destructive migration value. Operators must
            // register new CCP/self lines explicitly rather than silently
            // reclassifying an existing legal agreement.
            database.execute(
                "ALTER TABLE guarantors ADD COLUMN kind TEXT NOT NULL DEFAULT 'bank' \
                 CHECK(kind IN ('central_bank','ccp','bank','credit_provider','self'))",
            )?;
        }
        let guarantor_schema = database
            .query("SELECT sql FROM sqlite_master WHERE type='table' AND name='guarantors'")?
            .first()
            .and_then(|row| row.first())
            .and_then(Option::as_deref)
            .ok_or_else(|| "guarantor table schema is missing".to_string())?
            .to_string();
        if !guarantor_schema.contains("credit_provider")
            || !guarantor_schema.contains("central_bank")
        {
            // Schema v15 aligns the durable constraint with every supported
            // guarantor kind, including central banks and specialist credit
            // providers, without changing any existing classification. SQLite
            // cannot widen a CHECK constraint in place, so rebuild only this
            // parent table while preserving its identifiers and the child
            // references from `credit_facilities`.
            database.execute("PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE;")?;
            for (step, sql) in [
                ("drop stale temporary table", "DROP TABLE IF EXISTS guarantors_v15"),
                (
                    "create replacement table",
                    "CREATE TABLE guarantors_v15(\
                        guarantor_id BLOB PRIMARY KEY CHECK(length(guarantor_id)=32),\
                        kind TEXT NOT NULL CHECK(kind IN ('central_bank','ccp','bank','credit_provider','self')),\
                        name TEXT NOT NULL,public_key BLOB NOT NULL UNIQUE CHECK(length(public_key)=32),\
                        risk_policy_digest BLOB NOT NULL CHECK(length(risk_policy_digest)=32),\
                        active INTEGER NOT NULL DEFAULT 1,statement BLOB NOT NULL UNIQUE)",
                ),
                (
                    "copy guarantor records",
                    "INSERT INTO guarantors_v15(\
                        guarantor_id,kind,name,public_key,risk_policy_digest,active,statement) \
                     SELECT guarantor_id,kind,name,public_key,risk_policy_digest,active,statement \
                     FROM guarantors",
                ),
                ("drop constrained table", "DROP TABLE guarantors"),
                (
                    "install replacement table",
                    "ALTER TABLE guarantors_v15 RENAME TO guarantors",
                ),
            ] {
                if let Err(error) = database.execute(sql) {
                    let _ = database.execute("ROLLBACK; PRAGMA foreign_keys=ON;");
                    return Err(format!(
                        "failed to migrate guarantor kinds while attempting to {step}: {error}"
                    ));
                }
            }
            let foreign_key_violations = match database.query("PRAGMA foreign_key_check") {
                Ok(rows) => rows,
                Err(error) => {
                    let _ = database.execute("ROLLBACK; PRAGMA foreign_keys=ON;");
                    return Err(format!(
                        "failed to validate guarantor kind migration: {error}"
                    ));
                }
            };
            if !foreign_key_violations.is_empty() {
                let _ = database.execute("ROLLBACK; PRAGMA foreign_keys=ON;");
                return Err("guarantor kind migration violates a foreign key".into());
            }
            if let Err(error) = database.execute("COMMIT") {
                let _ = database.execute("ROLLBACK; PRAGMA foreign_keys=ON;");
                return Err(format!(
                    "failed to commit guarantor kind migration: {error}"
                ));
            }
            database.execute("PRAGMA foreign_keys=ON;")?;
        }
        if !database
            .query("PRAGMA table_info(guarantors)")?
            .iter()
            .any(|row| row[1].as_deref() == Some("pq_public_key"))
        {
            database.execute("ALTER TABLE guarantors ADD COLUMN pq_public_key BLOB CHECK(length(pq_public_key)=1952)")?;
        }
        database.execute("CREATE UNIQUE INDEX IF NOT EXISTS guarantor_pq_key_unique ON guarantors(pq_public_key)")?;
        if !database.query("SELECT guarantor_id FROM guarantors WHERE pq_public_key IS NULL OR length(pq_public_key) != 1952 LIMIT 1")?.is_empty() {
            return Err("guarantor registry has missing or invalid ML-DSA-65 enrollment; authenticated migration is required".into());
        }
        for row in database.query("SELECT kind FROM guarantors")? {
            GuarantorKind::parse(row[0].as_deref().unwrap_or_default())?;
        }
        let mut reservation_columns = database
            .query("PRAGMA table_info(reservation_bindings)")?
            .into_iter()
            .filter_map(|row| row.get(1).and_then(Clone::clone))
            .collect::<BTreeSet<_>>();
        if reservation_columns.contains("admission_ticket_digest")
            && !reservation_columns.contains("admission_ticket_id")
        {
            database.execute(
                "ALTER TABLE reservation_bindings RENAME COLUMN admission_ticket_digest TO admission_ticket_id",
            )?;
            reservation_columns.remove("admission_ticket_digest");
            reservation_columns.insert("admission_ticket_id".into());
        }
        for (name, default) in [
            (
                "mandate_digest",
                "X'0000000000000000000000000000000000000000000000000000000000000000'",
            ),
            (
                "reserve_nullifier",
                "X'0000000000000000000000000000000000000000000000000000000000000000'",
            ),
            (
                "asset_link_proof_digest",
                "X'0000000000000000000000000000000000000000000000000000000000000000'",
            ),
            (
                "limit_price_commitment",
                "X'0000000000000000000000000000000000000000000000000000000000000000'",
            ),
            (
                "admission_ticket_id",
                "X'0000000000000000000000000000000000000000000000000000000000000000'",
            ),
            (
                "admission_receipt_digest",
                "X'0000000000000000000000000000000000000000000000000000000000000000'",
            ),
        ] {
            if !reservation_columns.contains(name) {
                database.execute(&format!(
                    "ALTER TABLE reservation_bindings ADD COLUMN {name} BLOB NOT NULL \
                     DEFAULT {default} CHECK(length({name})=32)"
                ))?;
            }
        }
        if !reservation_columns.contains("admission_slot") {
            database.execute(
                "ALTER TABLE reservation_bindings ADD COLUMN admission_slot INTEGER NOT NULL DEFAULT 0",
            )?;
        }
        if !reservation_columns.contains("admission_batch_id") {
            database.execute(
                "ALTER TABLE reservation_bindings ADD COLUMN admission_batch_id BLOB NOT NULL \
                 DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000' \
                 CHECK(length(admission_batch_id)=32)",
            )?;
        }
        database.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS reservation_bindings_reserve_nullifier \
             ON reservation_bindings(reserve_nullifier) WHERE reserve_nullifier != \
             X'0000000000000000000000000000000000000000000000000000000000000000';",
        )?;
        database.execute(
            "DROP INDEX IF EXISTS reservation_bindings_admission_sequence;\
             CREATE UNIQUE INDEX IF NOT EXISTS reservation_bindings_admission_ticket \
             ON reservation_bindings(admission_ticket_id) WHERE role='taker' AND \
             admission_ticket_id != X'0000000000000000000000000000000000000000000000000000000000000000';\
             CREATE UNIQUE INDEX IF NOT EXISTS reservation_bindings_admission_receipt \
             ON reservation_bindings(admission_receipt_digest) WHERE role='taker' AND \
             admission_receipt_digest != X'0000000000000000000000000000000000000000000000000000000000000000';\
             CREATE UNIQUE INDEX IF NOT EXISTS reservation_bindings_admission_sequence \
             ON reservation_bindings(admission_batch_id,admission_sequence) WHERE role='taker' AND \
             admission_batch_id != X'0000000000000000000000000000000000000000000000000000000000000000' \
             AND admission_sequence != 0;",
        )?;
        // One guarantor line per legal entity and rail is a consensus rule, not
        // an API convention.  Without this index the same entity could obtain
        // two facility IDs and reserve both in parallel, defeating the entity-
        // level cap even though each individual facility remained sound.
        database.execute(
            "INSERT OR IGNORE INTO credit_facility_scopes(\
                guarantor_id,beneficiary_commitment,rail_asset_id,facility_id) \
             SELECT guarantor_id,beneficiary_commitment,rail_asset_id,facility_id \
             FROM credit_facilities;",
        )?;
        let duplicate_scopes = database
            .query(
                "SELECT guarantor_id FROM credit_facilities GROUP BY \
                 guarantor_id,beneficiary_commitment,rail_asset_id HAVING count(*) > 1 LIMIT 1",
            )?
            .len();
        if duplicate_scopes != 0 {
            return Err(
                "existing DeFMI state contains duplicate legal-entity guarantee facilities".into(),
            );
        }
        // Every consensus operation shares one replay namespace.  Populate it
        // before installing triggers so an old database with cross-category
        // operation reuse fails migration instead of silently choosing a row.
        if version < 13 {
            database.execute(
                "INSERT OR IGNORE INTO operations(operation_id,statement) \
                 SELECT operation_id,statement FROM credit_operations;\
             INSERT OR IGNORE INTO operations(operation_id,statement) \
                 SELECT operation_id,statement FROM admission_operations;\
             INSERT OR IGNORE INTO operations(operation_id,statement) \
                 SELECT operation_id,statement FROM admission_committees;\
             INSERT OR IGNORE INTO operations(operation_id,statement) \
                 SELECT operation_id,statement FROM admission_batches;\
             INSERT OR IGNORE INTO operations(operation_id,statement) \
                 SELECT operation_id,statement FROM receipts;\
             INSERT OR IGNORE INTO operations(operation_id,statement) \
                 SELECT batch_id,statement FROM product_settlement_batches;",
            )?;
            let inconsistent_operations = database
                .query(
                    "SELECT operation_id FROM (\
                       SELECT operation_id,statement FROM credit_operations UNION ALL \
                       SELECT operation_id,statement FROM admission_operations UNION ALL \
                       SELECT operation_id,statement FROM admission_committees UNION ALL \
                       SELECT operation_id,statement FROM admission_batches UNION ALL \
                       SELECT operation_id,statement FROM receipts UNION ALL \
                       SELECT batch_id AS operation_id,statement FROM product_settlement_batches\
                     ) AS source LEFT JOIN operations USING(operation_id) \
                     WHERE operations.operation_id IS NULL \
                        OR operations.statement != source.statement LIMIT 1",
                )?
                .len();
            if inconsistent_operations != 0 {
                return Err(
                    "existing DeFMI state reuses an operation identifier or statement".into(),
                );
            }
        }
        database.execute(
            "CREATE TRIGGER IF NOT EXISTS credit_operation_registry \
                 AFTER INSERT ON credit_operations BEGIN \
                   INSERT OR IGNORE INTO operations(operation_id,statement) \
                     VALUES(NEW.operation_id,NEW.statement);\
                   SELECT CASE WHEN (SELECT statement FROM operations \
                     WHERE operation_id=NEW.operation_id) != NEW.statement \
                     THEN RAISE(ABORT,'operation identifier was reused') END;\
                 END;\
             CREATE TRIGGER IF NOT EXISTS admission_operation_registry \
                 AFTER INSERT ON admission_operations BEGIN \
                   INSERT OR IGNORE INTO operations(operation_id,statement) \
                     VALUES(NEW.operation_id,NEW.statement);\
                   SELECT CASE WHEN (SELECT statement FROM operations \
                     WHERE operation_id=NEW.operation_id) != NEW.statement \
                     THEN RAISE(ABORT,'operation identifier was reused') END;\
                 END;\
             CREATE TRIGGER IF NOT EXISTS admission_committee_operation_registry \
                 AFTER INSERT ON admission_committees BEGIN \
                   INSERT OR IGNORE INTO operations(operation_id,statement) \
                     VALUES(NEW.operation_id,NEW.statement);\
                   SELECT CASE WHEN (SELECT statement FROM operations \
                     WHERE operation_id=NEW.operation_id) != NEW.statement \
                     THEN RAISE(ABORT,'operation identifier was reused') END;\
                 END;\
             CREATE TRIGGER IF NOT EXISTS admission_batch_operation_registry \
                 AFTER INSERT ON admission_batches BEGIN \
                   INSERT OR IGNORE INTO operations(operation_id,statement) \
                     VALUES(NEW.operation_id,NEW.statement);\
                   SELECT CASE WHEN (SELECT statement FROM operations \
                     WHERE operation_id=NEW.operation_id) != NEW.statement \
                     THEN RAISE(ABORT,'operation identifier was reused') END;\
                 END;\
             CREATE TRIGGER IF NOT EXISTS receipt_operation_registry \
                 AFTER INSERT ON receipts BEGIN \
                   INSERT OR IGNORE INTO operations(operation_id,statement) \
                     VALUES(NEW.operation_id,NEW.statement);\
                   SELECT CASE WHEN (SELECT statement FROM operations \
                     WHERE operation_id=NEW.operation_id) != NEW.statement \
                     THEN RAISE(ABORT,'operation identifier was reused') END;\
                 END;\
             CREATE TRIGGER IF NOT EXISTS product_batch_operation_registry \
                 AFTER INSERT ON product_settlement_batches BEGIN \
                   INSERT OR IGNORE INTO operations(operation_id,statement) \
                     VALUES(NEW.batch_id,NEW.statement);\
                   SELECT CASE WHEN (SELECT statement FROM operations \
                     WHERE operation_id=NEW.batch_id) != NEW.statement \
                     THEN RAISE(ABORT,'operation identifier was reused') END;\
                 END;",
        )?;
        database.execute("PRAGMA user_version=16;")?;
        database.execute(&format!(
            "INSERT OR IGNORE INTO metadata(key,value) VALUES('state_root',{});\
             INSERT OR IGNORE INTO metadata(key,value) VALUES('last_receipt',{});",
            blob(&ZERO),
            blob(&ZERO)
        ))?;
        let receipt_public_key = receipt_key.public_key();
        Ok(Self {
            path,
            database: Mutex::new(database),
            authorizer,
            receipt_key,
            receipt_public_key,
        })
    }

    pub(super) fn database_size(database: &Database) -> Result<u64, String> {
        let rows = database
            .query("SELECT page_count*page_size FROM pragma_page_count(), pragma_page_size()")?;
        rows.first()
            .and_then(|row| row.first())
            .and_then(Option::as_deref)
            .ok_or_else(|| "SQLite did not report its size".to_string())?
            .parse::<u64>()
            .map_err(|error| error.to_string())
    }

    pub(super) fn calculate_root(database: &Database) -> Result<[u8; 32], String> {
        let mut hash = Sha256::new();
        hash.update(STATE_DOMAIN);
        for row in database.query(
            "SELECT hex(asset_id),code,kind,decimals,hex(terms_digest),active FROM assets ORDER BY asset_id",
        )? {
            let encoded = json!([
                row[0].as_deref().unwrap_or_default().to_ascii_lowercase(),
                row[1].as_deref().unwrap_or_default(),
                row[2].as_deref().unwrap_or_default(),
                row[3].as_deref().unwrap_or("0").parse::<u64>().map_err(|error| error.to_string())?,
                row[4].as_deref().unwrap_or_default().to_ascii_lowercase(),
                row[5].as_deref().unwrap_or("0").parse::<u64>().map_err(|error| error.to_string())?,
            ]);
            hash.update(canonical(&encoded)?);
        }
        for row in database.query(
            "SELECT hex(handle),hex(asset_id),hex(commitment),sequence FROM accounts ORDER BY handle",
        )? {
            hash.update(hex::decode(row[0].as_deref().unwrap_or_default()).map_err(|error| error.to_string())?);
            hash.update(hex::decode(row[1].as_deref().unwrap_or_default()).map_err(|error| error.to_string())?);
            hash.update(hex::decode(row[2].as_deref().unwrap_or_default()).map_err(|error| error.to_string())?);
            hash.update(row[3].as_deref().unwrap_or("0").parse::<u64>().map_err(|error| error.to_string())?.to_be_bytes());
        }
        for row in database.query(
            "SELECT hex(guarantor_id),kind,name,hex(public_key),hex(risk_policy_digest),active,hex(pq_public_key) \
             FROM guarantors ORDER BY guarantor_id",
        )? {
            let encoded = json!([
                row[0].as_deref().unwrap_or_default().to_ascii_lowercase(),
                row[1].as_deref().unwrap_or_default(),
                row[2].as_deref().unwrap_or_default(),
                row[3].as_deref().unwrap_or_default().to_ascii_lowercase(),
                row[4].as_deref().unwrap_or_default().to_ascii_lowercase(),
                row[6].as_deref().unwrap_or_default().to_ascii_lowercase(),
                row[5]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?,
            ]);
            hash.update(canonical(&encoded)?);
        }
        for row in database.query(
            "SELECT hex(facility_id),hex(guarantor_id),hex(beneficiary_commitment),\
                    hex(rail_asset_id),hex(cap_commitment),hex(available_commitment),\
                    hex(held_commitment),hex(outstanding_commitment),hex(overlimit_commitment),\
                    hex(collateral_commitment),\
                    hex(risk_policy_digest),valid_from,valid_until,status,sequence \
             FROM credit_facilities ORDER BY facility_id",
        )? {
            let columns = row
                .get(..11)
                .ok_or_else(|| "credit facility row is truncated".to_string())?;
            for column in columns {
                hash.update(
                    hex::decode(column.as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                );
            }
            hash.update(
                row[11]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            hash.update(
                row[12]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            let status = row[13].as_deref().unwrap_or_default().as_bytes();
            hash.update((status.len() as u16).to_be_bytes());
            hash.update(status);
            hash.update(
                row[14]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
        }
        for row in database.query(
            "SELECT hex(hold_id),hex(facility_id),hex(query_commitment),\
                    hex(amount_commitment),expires_at,status,hex(settlement_digest),\
                    created_sequence,updated_sequence \
             FROM credit_holds ORDER BY hold_id",
        )? {
            let columns = row
                .get(..4)
                .ok_or_else(|| "credit hold row is truncated".to_string())?;
            for column in columns {
                hash.update(
                    hex::decode(column.as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                );
            }
            hash.update(
                row[4]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            let status = row[5].as_deref().unwrap_or_default().as_bytes();
            hash.update((status.len() as u16).to_be_bytes());
            hash.update(status);
            hash.update(
                hex::decode(row[6].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            let columns = row
                .get(7..9)
                .ok_or_else(|| "credit hold sequence row is truncated".to_string())?;
            for column in columns {
                hash.update(
                    column
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        .to_be_bytes(),
                );
            }
        }
        for row in database.query(
            "SELECT hex(hold_id),role,hex(entity_commitment),hex(asset_id),direction,\
                    hex(authorization_digest),hex(mandate_digest),hex(typed_reserve_digest),\
                    hex(reserve_nullifier),hex(asset_link_proof_digest),\
                    hex(limit_price_commitment),hex(rfq_nullifier),\
                    policy_version,hex(admission_ticket_id),admission_slot,\
                    hex(admission_receipt_digest),admission_epoch,admission_sequence,\
                    hex(admission_batch_id),hex(receipt_digest) \
             FROM reservation_bindings ORDER BY hold_id",
        )? {
            hash.update(
                hex::decode(row[0].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            let role = row[1].as_deref().unwrap_or_default().as_bytes();
            hash.update((role.len() as u16).to_be_bytes());
            hash.update(role);
            for column in [2usize, 3] {
                hash.update(
                    hex::decode(row[column].as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                );
            }
            hash.update(
                row[4]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            let columns = row
                .get(5..=11)
                .ok_or_else(|| "reservation binding row is truncated".to_string())?;
            for column in columns {
                hash.update(
                    hex::decode(column.as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                );
            }
            hash.update(
                row[12]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            hash.update(
                hex::decode(row[13].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            hash.update(
                row[14]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            hash.update(
                hex::decode(row[15].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            let columns = row
                .get(16..=17)
                .ok_or_else(|| "reservation admission row is truncated".to_string())?;
            for column in columns {
                hash.update(
                    column
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        .to_be_bytes(),
                );
            }
            hash.update(
                hex::decode(row[18].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            hash.update(
                hex::decode(row[19].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
        }
        for row in database.query(
            "SELECT hex(hold_id),hex(source_handle),hex(escrow_handle),hex(asset_id),\
                    hex(amount_commitment),hex(source_before_commitment),\
                    hex(source_after_commitment),source_before_sequence,hex(proof_digest),\
                    status,hex(settlement_digest) \
             FROM reservation_escrows ORDER BY hold_id",
        )? {
            let columns = row
                .get(..7)
                .ok_or_else(|| "reservation escrow row is truncated".to_string())?;
            for column in columns {
                hash.update(
                    hex::decode(column.as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                );
            }
            hash.update(
                row[7]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            hash.update(
                hex::decode(row[8].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            let status = row[9].as_deref().unwrap_or_default().as_bytes();
            hash.update((status.len() as u16).to_be_bytes());
            hash.update(status);
            hash.update(
                hex::decode(row[10].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
        }
        for row in database.query(
            "SELECT hex(nullifier),deadline,hex(statement) FROM nullifiers ORDER BY nullifier",
        )? {
            hash.update(
                hex::decode(row[0].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            hash.update(
                row[1]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            hash.update(
                hex::decode(row[2].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
        }
        for row in database.query(
            "SELECT hex(rfq_nullifier),hex(settlement_statement) \
             FROM rfq_nullifiers ORDER BY rfq_nullifier",
        )? {
            hash.update(
                hex::decode(row[0].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            hash.update(
                hex::decode(row[1].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
        }
        for row in database.query(
            "SELECT hex(venue_id),epoch,hex(node_keys),valid_from,valid_until,hex(statement) \
             FROM admission_committees ORDER BY venue_id,epoch",
        )? {
            hash.update(
                hex::decode(row[0].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            hash.update(
                row[1]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            hash.update(
                hex::decode(row[2].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            for column in [3usize, 4] {
                hash.update(
                    row[column]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        .to_be_bytes(),
                );
            }
            hash.update(
                hex::decode(row[5].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
        }
        for row in database.query(
            "SELECT hex(batch_id),hex(venue_id),epoch,slot,hex(batch_digest),\
                    hex(order_digest),population,consumed,expires_at,hex(statement) \
             FROM admission_batches ORDER BY batch_id",
        )? {
            for column in [0usize, 1, 4, 5] {
                hash.update(
                    hex::decode(row[column].as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                );
            }
            for column in [2usize, 3, 6, 7, 8] {
                hash.update(
                    row[column]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        .to_be_bytes(),
                );
            }
            hash.update(
                hex::decode(row[9].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
        }
        for row in database.query(
            "SELECT hex(batch_id),sequence,hex(admission_digest),hex(consumed_by) \
             FROM admission_batch_entries ORDER BY batch_id,sequence",
        )? {
            hash.update(
                hex::decode(row[0].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            hash.update(
                row[1]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            for column in [2usize, 3] {
                hash.update(
                    hex::decode(row[column].as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                );
            }
        }
        for row in database.query(
            "SELECT hex(venue_id),hex(defmi_id),epoch,hex(quote_registry_digest),\
                    quote_eligibility_bits,quote_span_bits,amount_bits,price_bits,max_horizon,\
                    hex(frost_public_package),valid_from,valid_until,hex(statement),hex(pq_committee) \
             FROM settlement_verifiers ORDER BY verifier_id",
        )? {
            for column in [0usize, 1] {
                hash.update(
                    hex::decode(row[column].as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                );
            }
            hash.update(
                row[2]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    .to_be_bytes(),
            );
            hash.update(
                hex::decode(row[3].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
            for (column, field) in row.iter().enumerate().take(9).skip(4) {
                let value = field
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?;
                if column <= 7 {
                    let value = u16::try_from(value)
                        .map_err(|_| "stored settlement verifier width is invalid".to_string())?;
                    hash.update(value.to_be_bytes());
                } else {
                    hash.update(value.to_be_bytes());
                }
            }
            let frost_package = hex::decode(row[9].as_deref().unwrap_or_default())
                .map_err(|error| error.to_string())?;
            hash.update((frost_package.len() as u64).to_be_bytes());
            hash.update(frost_package);
            let pq_committee: zkpi::QuorumPolicy = serde_json::from_slice(
                &hex::decode(row[13].as_deref().unwrap_or_default()).map_err(|error| error.to_string())?
            ).map_err(|error| format!("stored PQ committee is invalid: {error}"))?;
            hash.update(pq_committee.digest().map_err(|error| error.to_string())?);
            for column in [10usize, 11] {
                hash.update(
                    row[column]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        .to_be_bytes(),
                );
            }
            hash.update(
                hex::decode(row[12].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            );
        }
        for row in database.query(
            "SELECT hex(operation_id),hex(statement) FROM operations ORDER BY operation_id",
        )? {
            for column in row
                .get(..2)
                .ok_or_else(|| "operation replay-protection row is truncated".to_string())?
            {
                hash.update(
                    hex::decode(column.as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                );
            }
        }
        Ok(hash.finalize().into())
    }
}
