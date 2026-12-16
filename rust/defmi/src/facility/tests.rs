use super::*;

#[cfg(test)]
mod schema_tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn populated_legacy_verifier_is_preserved_without_implicit_pq_enrollment() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy-verifier.sqlite3");
        let database = Database::open(&path).unwrap();
        database.execute(
            "CREATE TABLE settlement_verifiers(verifier_id BLOB PRIMARY KEY, frost_public_package BLOB NOT NULL);\
             INSERT INTO settlement_verifiers VALUES(X'01',X'0203'); PRAGMA user_version=15;"
        ).unwrap();
        drop(database);
        let node =
            crate::governance::GovernanceSigner::generate("node-1", 0, i64::MAX as u64).unwrap();
        let authorizer = QuorumAuthorizer::new(
            BTreeMap::from([("node-1".into(), node.verifying_key())]),
            1,
            1,
            "test:legacy-verifier",
        )
        .unwrap();
        let error = DefmiFacility::open(
            &path,
            authorizer,
            zkfmi_crypto::test_support::hybrid_signer(&[2; 32]),
        )
        .err()
        .expect("missing PQ enrollment must fail closed");
        assert!(error.contains("explicit PQ committee enrollment"));
        let database = Database::open(&path).unwrap();
        assert_eq!(
            database.query("PRAGMA user_version").unwrap()[0][0].as_deref(),
            Some("15")
        );
        assert_eq!(
            database
                .query(
                    "SELECT hex(verifier_id),hex(frost_public_package) FROM settlement_verifiers"
                )
                .unwrap(),
            vec![vec![Some("01".into()), Some("0203".into())]]
        );
        assert_eq!(
            database
                .query("PRAGMA table_info(settlement_verifiers)")
                .unwrap()
                .len(),
            2
        );
        assert!(database
            .query("SELECT name FROM sqlite_master WHERE name='assets'")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn legacy_guarantor_table_requires_explicit_pq_enrollment_without_deleting_rows() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy-v14.sqlite3");
        let legacy_signer = SigningKey::generate(&mut OsRng);
        let legacy = Database::open(&path).unwrap();
        legacy
            .execute(
                "CREATE TABLE guarantors(\
                    guarantor_id BLOB PRIMARY KEY CHECK(length(guarantor_id)=32),\
                    kind TEXT NOT NULL CHECK(kind IN ('ccp','bank','self')),\
                    name TEXT NOT NULL,public_key BLOB NOT NULL UNIQUE CHECK(length(public_key)=32),\
                    risk_policy_digest BLOB NOT NULL CHECK(length(risk_policy_digest)=32),\
                    active INTEGER NOT NULL DEFAULT 1,statement BLOB NOT NULL UNIQUE);\
                 PRAGMA user_version=14;",
            )
            .unwrap();
        legacy
            .execute(&format!(
                "INSERT INTO guarantors(\
                    guarantor_id,kind,name,public_key,risk_policy_digest,active,statement)\
                 VALUES({},'bank','Legacy bank',{},{},1,{})",
                blob(&[1; 32]),
                blob(&legacy_signer.verifying_key().to_bytes()),
                blob(&[2; 32]),
                blob(&[3; 32]),
            ))
            .unwrap();
        drop(legacy);

        let node =
            crate::governance::GovernanceSigner::generate("node-1", 0, i64::MAX as u64).unwrap();
        let authorizer = QuorumAuthorizer::new(
            BTreeMap::from([("node-1".into(), node.verifying_key())]),
            1,
            1,
            "defmi:test:migration",
        )
        .unwrap();
        let error = DefmiFacility::open(
            &path,
            authorizer,
            Arc::new(HybridSigner::generate().unwrap()),
        )
        .err()
        .expect("legacy guarantor enrollment must fail closed");
        assert!(error.contains("explicit authenticated migration"));
        let database = Database::open(&path).unwrap();
        assert_eq!(
            database
                .query("SELECT kind,name,hex(public_key) FROM guarantors")
                .unwrap(),
            vec![vec![
                Some("bank".into()),
                Some("Legacy bank".into()),
                Some(hex::encode_upper(legacy_signer.verifying_key().to_bytes()))
            ]]
        );
        assert_eq!(
            database.query("PRAGMA user_version").unwrap()[0][0].as_deref(),
            Some("14")
        );
        assert!(!database
            .query("PRAGMA table_info(guarantors)")
            .unwrap()
            .iter()
            .any(|row| row[1].as_deref() == Some("pq_public_key")));
    }
}
