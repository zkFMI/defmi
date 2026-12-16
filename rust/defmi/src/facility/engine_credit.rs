use super::*;

impl DefmiFacility {
    pub fn register_asset(
        &self,
        asset: &AssetDefinition,
        approval: &QuorumApproval,
    ) -> Result<(), String> {
        asset.body()?;
        let statement = asset.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        let existing = database.query(&format!(
            "SELECT hex(statement) FROM assets WHERE asset_id={}",
            blob(&asset.asset_id)
        ))?;
        if let Some(row) = existing.first() {
            let same = hex::decode(row[0].as_deref().unwrap_or_default())
                .map_err(|error| error.to_string())?
                == statement;
            return if same {
                Ok(())
            } else {
                Err("asset identifier was reused for another definition".into())
            };
        }
        let root = Self::calculate_root(&database)?;
        self.require_quorum(&statement, &root, approval)?;
        database
            .execute(&format!(
                "INSERT INTO assets(asset_id,code,kind,decimals,terms_digest,statement) VALUES({},{},{},{},{},{})",
                blob(&asset.asset_id), quoted(&asset.code), quoted(asset.kind.as_str()), asset.decimals,
                blob(&asset.terms_digest), blob(&statement)
            ))
            .map_err(|_| "asset or authorization is already registered".to_string())
    }

    pub fn open_account(
        &self,
        opening: &AccountOpening,
        approval: &QuorumApproval,
    ) -> Result<(), String> {
        opening.body()?;
        let statement = opening.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        let existing = database.query(&format!(
            "SELECT hex(opening_statement) FROM accounts WHERE handle={}",
            blob(&opening.handle)
        ))?;
        if let Some(row) = existing.first() {
            let same = hex::decode(row[0].as_deref().unwrap_or_default())
                .map_err(|error| error.to_string())?
                == statement;
            return if same {
                Ok(())
            } else {
                Err("account handle was reused for another opening".into())
            };
        }
        let root = Self::calculate_root(&database)?;
        self.require_quorum(&statement, &root, approval)?;
        let asset = database.query(&format!(
            "SELECT active FROM assets WHERE asset_id={}",
            blob(&opening.asset_id)
        ))?;
        if asset
            .first()
            .and_then(|row| row.first())
            .and_then(Option::as_deref)
            != Some("1")
        {
            return Err("account asset is unknown or inactive".into());
        }
        database
            .execute(&format!(
                "INSERT INTO accounts(handle,asset_id,commitment,sequence,opening_statement) VALUES({},{},{},0,{})",
                blob(&opening.handle), blob(&opening.asset_id), blob(&opening.commitment), blob(&statement)
            ))
            .map_err(|_| "account or issuance authorization already exists".to_string())
    }

    pub fn register_guarantor(
        &self,
        guarantor: &GuarantorDefinition,
        approval: &QuorumApproval,
    ) -> Result<(), String> {
        guarantor.body()?;
        let statement = guarantor.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        let existing = database.query(&format!(
            "SELECT hex(statement) FROM guarantors WHERE guarantor_id={}",
            blob(&guarantor.guarantor_id)
        ))?;
        if let Some(row) = existing.first() {
            let same = parse_hex32(row[0].as_deref().unwrap_or_default(), "guarantor statement")?
                == statement;
            return if same {
                Ok(())
            } else {
                Err("guarantor identifier was reused for another definition".into())
            };
        }
        let root = Self::calculate_root(&database)?;
        self.require_quorum(&statement, &root, approval)?;
        database
            .execute(&format!(
                "INSERT INTO guarantors(guarantor_id,kind,name,public_key,pq_public_key,risk_policy_digest,statement) \
                 VALUES({},{},{},{},{},{},{})",
                blob(&guarantor.guarantor_id),
                quoted(guarantor.kind.as_str()),
                quoted(&guarantor.name),
                blob(&guarantor.public_key),
                blob(&guarantor.pq_public_key),
                blob(&guarantor.risk_policy_digest),
                blob(&statement),
            ))
            .map_err(|_| "guarantor or public key is already registered".to_string())
    }

    pub(super) fn credit_operation(
        database: &Database,
        operation_id: &[u8; 32],
        statement: &[u8; 32],
    ) -> Result<bool, String> {
        let rows = database.query(&format!(
            "SELECT hex(statement) FROM credit_operations WHERE operation_id={}",
            blob(operation_id)
        ))?;
        let Some(row) = rows.first() else {
            return Ok(false);
        };
        if parse_hex32(
            row[0].as_deref().unwrap_or_default(),
            "credit operation statement",
        )? != *statement
        {
            return Err("credit operation identifier was reused for another transition".into());
        }
        Ok(true)
    }

    pub(super) fn load_credit_facility(
        database: &Database,
        facility_id: &[u8; 32],
    ) -> Result<Option<CreditFacilitySnapshot>, String> {
        let rows = database.query(&format!(
            "SELECT hex(facility_id),hex(guarantor_id),hex(beneficiary_commitment),\
                    hex(rail_asset_id),hex(cap_commitment),hex(available_commitment),\
                    hex(held_commitment),hex(outstanding_commitment),hex(overlimit_commitment),\
                    hex(collateral_commitment),\
                    hex(risk_policy_digest),valid_from,valid_until,status,sequence \
             FROM credit_facilities WHERE facility_id={}",
            blob(facility_id)
        ))?;
        rows.first()
            .map(|row| {
                Ok(CreditFacilitySnapshot {
                    facility_id: parse_hex32(row[0].as_deref().unwrap_or_default(), "facility_id")?,
                    guarantor_id: parse_hex32(
                        row[1].as_deref().unwrap_or_default(),
                        "guarantor_id",
                    )?,
                    beneficiary_commitment: parse_hex32(
                        row[2].as_deref().unwrap_or_default(),
                        "beneficiary_commitment",
                    )?,
                    rail_asset_id: parse_hex32(
                        row[3].as_deref().unwrap_or_default(),
                        "rail_asset_id",
                    )?,
                    cap_commitment: parse_hex32(
                        row[4].as_deref().unwrap_or_default(),
                        "cap_commitment",
                    )?,
                    available_commitment: parse_hex32(
                        row[5].as_deref().unwrap_or_default(),
                        "available_commitment",
                    )?,
                    held_commitment: parse_hex32(
                        row[6].as_deref().unwrap_or_default(),
                        "held_commitment",
                    )?,
                    outstanding_commitment: parse_hex32(
                        row[7].as_deref().unwrap_or_default(),
                        "outstanding_commitment",
                    )?,
                    overlimit_commitment: parse_hex32(
                        row[8].as_deref().unwrap_or_default(),
                        "overlimit_commitment",
                    )?,
                    collateral_commitment: parse_hex32(
                        row[9].as_deref().unwrap_or_default(),
                        "collateral_commitment",
                    )?,
                    risk_policy_digest: parse_hex32(
                        row[10].as_deref().unwrap_or_default(),
                        "risk_policy_digest",
                    )?,
                    valid_from: row[11]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                    valid_until: row[12]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                    status: CreditFacilityStatus::parse(row[13].as_deref().unwrap_or_default())?,
                    sequence: row[14]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                })
            })
            .transpose()
    }

    pub fn grant_credit_facility(
        &self,
        grant: &CreditFacilityGrant,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<CreditFacilitySnapshot, String> {
        grant.unsigned_body()?;
        let statement = grant.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            if Self::credit_operation(&database, &grant.operation_id, &statement)? {
                return Self::load_credit_facility(&database, &grant.facility_id)?
                    .ok_or_else(|| "idempotent credit grant has no facility state".to_string());
            }
            if now > grant.valid_until || now > i64::MAX as u64 {
                return Err("credit facility grant has expired or cannot be stored".into());
            }
            let before_root = Self::calculate_root(&database)?;
            self.require_quorum(&statement, &before_root, approval)?;
            let guarantor_rows = database.query(&format!(
                "SELECT hex(public_key),hex(risk_policy_digest),active,hex(pq_public_key) FROM guarantors \
                 WHERE guarantor_id={}",
                blob(&grant.guarantor_id)
            ))?;
            let guarantor = guarantor_rows
                .first()
                .ok_or_else(|| "credit facility names an unknown guarantor".to_string())?;
            if guarantor[2].as_deref() != Some("1") {
                return Err("credit facility guarantor is inactive".into());
            }
            if parse_hex32(
                guarantor[1].as_deref().unwrap_or_default(),
                "risk_policy_digest",
            )? != grant.risk_policy_digest
            {
                return Err("credit facility uses an unregistered risk policy".into());
            }
            verify_guarantor_signature(
                &parse_hex32(
                    guarantor[0].as_deref().unwrap_or_default(),
                    "guarantor public key",
                )?,
                &hex::decode(guarantor[3].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
                &grant.guarantor_message()?,
                &grant.guarantor_signature,
            )?;
            if database
                .query(&format!(
                    "SELECT active FROM assets WHERE asset_id={}",
                    blob(&grant.rail_asset_id)
                ))?
                .first()
                .and_then(|row| row.first())
                .and_then(Option::as_deref)
                != Some("1")
            {
                return Err("credit facility asset rail is unknown or inactive".into());
            }
            if Self::load_credit_facility(&database, &grant.facility_id)?.is_some() {
                return Err("credit facility identifier is already registered".into());
            }
            if !database
                .query(&format!(
                    "SELECT hex(facility_id) FROM credit_facility_scopes WHERE \
                     guarantor_id={} AND beneficiary_commitment={} AND rail_asset_id={}",
                    blob(&grant.guarantor_id),
                    blob(&grant.beneficiary_commitment),
                    blob(&grant.rail_asset_id),
                ))?
                .is_empty()
            {
                return Err(
                    "this guarantor already has a facility for the legal entity and asset rail"
                        .into(),
                );
            }
            database.execute(&format!(
                "INSERT INTO credit_facilities(\
                    facility_id,guarantor_id,beneficiary_commitment,rail_asset_id,\
                    cap_commitment,available_commitment,held_commitment,\
                    outstanding_commitment,overlimit_commitment,collateral_commitment,risk_policy_digest,\
                    valid_from,valid_until,status,sequence,grant_statement) \
                 VALUES({},{},{},{},{},{},{},{},{},{},{},{},{},'active',0,{})",
                blob(&grant.facility_id),
                blob(&grant.guarantor_id),
                blob(&grant.beneficiary_commitment),
                blob(&grant.rail_asset_id),
                blob(&grant.cap_commitment),
                blob(&grant.available_commitment),
                blob(&grant.held_commitment),
                blob(&grant.outstanding_commitment),
                blob(&ZERO),
                blob(&grant.collateral_commitment),
                blob(&grant.risk_policy_digest),
                grant.valid_from,
                grant.valid_until,
                blob(&statement),
            ))?;
            database.execute(&format!(
                "INSERT INTO credit_facility_scopes(\
                    guarantor_id,beneficiary_commitment,rail_asset_id,facility_id) \
                 VALUES({},{},{},{})",
                blob(&grant.guarantor_id),
                blob(&grant.beneficiary_commitment),
                blob(&grant.rail_asset_id),
                blob(&grant.facility_id),
            ))?;
            database.execute(&format!(
                "INSERT INTO credit_operations(operation_id,facility_id,kind,statement) \
                 VALUES({},{},'grant',{})",
                blob(&grant.operation_id),
                blob(&grant.facility_id),
                blob(&statement),
            ))?;
            Self::load_credit_facility(&database, &grant.facility_id)?
                .ok_or_else(|| "credit facility was not stored".to_string())
        })();
        match result {
            Ok(snapshot) => {
                database.execute("COMMIT")?;
                Ok(snapshot)
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }

    /// Apply a proved facility transition inside the caller's SQL transaction.
    /// Authorization and idempotency are intentionally outside: standalone,
    /// bound-reserve, and product-settlement statements authorize different
    /// envelopes while sharing exactly one state-transition implementation.
    pub(super) fn apply_credit_transition(
        database: &Database,
        transition: &CreditFacilityTransition,
        operation_statement: &[u8; 32],
        operation_kind: &str,
        now: u64,
    ) -> Result<CreditFacilitySnapshot, String> {
        if now > i64::MAX as u64 || transition.expires_at > i64::MAX as u64 {
            return Err("credit reservation time cannot be stored".into());
        }
        let facility = Self::load_credit_facility(database, &transition.facility_id)?
            .ok_or_else(|| "credit transition names an unknown facility".to_string())?;
        if facility.sequence != transition.before_sequence
            || facility.available_commitment != transition.before_available_commitment
            || facility.held_commitment != transition.before_held_commitment
            || facility.outstanding_commitment != transition.before_outstanding_commitment
        {
            return Err("credit transition was proved against stale facility state".into());
        }
        match transition.kind {
            CreditTransitionKind::Hold => {
                if facility.status != CreditFacilityStatus::Active
                    || now < facility.valid_from
                    || now > facility.valid_until
                {
                    return Err("credit facility is not active for a new RFQ".into());
                }
                if transition.expires_at < now || transition.expires_at > facility.valid_until {
                    return Err("credit hold expiry is outside the facility validity".into());
                }
                if transition.before_outstanding_commitment
                    != transition.after_outstanding_commitment
                {
                    return Err("creating a hold cannot change settled debt".into());
                }
                if !database
                    .query(&format!(
                        "SELECT 1 FROM credit_holds WHERE hold_id={}",
                        blob(&transition.hold_id)
                    ))?
                    .is_empty()
                {
                    return Err("RFQ hold identifier is already registered".into());
                }
                database.execute(&format!(
                    "INSERT INTO credit_holds(\
                        hold_id,facility_id,query_commitment,amount_commitment,\
                        expires_at,status,settlement_digest,created_sequence,updated_sequence) \
                     VALUES({},{},{},{},{},'active',{}, {}, {})",
                    blob(&transition.hold_id),
                    blob(&transition.facility_id),
                    blob(&transition.query_commitment),
                    blob(&transition.amount_commitment),
                    transition.expires_at,
                    blob(&ZERO),
                    transition.before_sequence + 1,
                    transition.before_sequence + 1,
                ))?;
            }
            CreditTransitionKind::Release | CreditTransitionKind::Consume => {
                let rows = database.query(&format!(
                    "SELECT hex(facility_id),hex(query_commitment),hex(amount_commitment),\
                            expires_at,status FROM credit_holds WHERE hold_id={}",
                    blob(&transition.hold_id)
                ))?;
                let hold = rows
                    .first()
                    .ok_or_else(|| "credit transition names an unknown RFQ hold".to_string())?;
                if parse_hex32(hold[0].as_deref().unwrap_or_default(), "hold facility_id")?
                    != transition.facility_id
                    || parse_hex32(
                        hold[1].as_deref().unwrap_or_default(),
                        "hold query_commitment",
                    )? != transition.query_commitment
                    || parse_hex32(
                        hold[2].as_deref().unwrap_or_default(),
                        "hold amount_commitment",
                    )? != transition.amount_commitment
                    || hold[3]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        != transition.expires_at
                    || hold[4].as_deref() != Some("active")
                {
                    return Err("credit hold context is stale or does not match the RFQ".into());
                }
                if transition.kind == CreditTransitionKind::Release {
                    if now <= transition.expires_at {
                        return Err(
                            "an RFQ hold cannot be released before its signed expiry".into()
                        );
                    }
                    if transition.before_outstanding_commitment
                        != transition.after_outstanding_commitment
                    {
                        return Err("releasing a hold cannot change settled debt".into());
                    }
                } else if now > transition.expires_at {
                    return Err("an expired RFQ hold cannot be consumed".into());
                }
                let status = if transition.kind == CreditTransitionKind::Release {
                    "released"
                } else {
                    "consumed"
                };
                database.execute(&format!(
                    "UPDATE credit_holds SET status={},settlement_digest={},updated_sequence={} \
                     WHERE hold_id={}",
                    quoted(status),
                    blob(&transition.settlement_digest),
                    transition.before_sequence + 1,
                    blob(&transition.hold_id),
                ))?;
            }
        }
        database.execute(&format!(
            "UPDATE credit_facilities SET available_commitment={},held_commitment={},\
                    outstanding_commitment={},sequence=sequence+1 \
             WHERE facility_id={} AND sequence={}",
            blob(&transition.after_available_commitment),
            blob(&transition.after_held_commitment),
            blob(&transition.after_outstanding_commitment),
            blob(&transition.facility_id),
            transition.before_sequence,
        ))?;
        let changed = database
            .query("SELECT changes()")?
            .first()
            .and_then(|row| row.first())
            .and_then(Option::as_deref)
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        if changed != 1 {
            return Err("credit facility compare-and-swap lost a concurrent update".into());
        }
        database.execute(&format!(
            "INSERT INTO credit_operations(operation_id,facility_id,kind,statement) \
             VALUES({},{},{},{})",
            blob(&transition.operation_id),
            blob(&transition.facility_id),
            quoted(operation_kind),
            blob(operation_statement),
        ))?;
        Self::load_credit_facility(database, &transition.facility_id)?
            .ok_or_else(|| "credit facility disappeared during transition".to_string())
    }

    pub fn transition_credit_facility(
        &self,
        transition: &CreditFacilityTransition,
        relation_proof: &CreditFacilityRelationProof,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<CreditFacilitySnapshot, String> {
        transition.body()?;
        relation_proof.verify(transition)?;
        let statement = transition.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            if Self::credit_operation(&database, &transition.operation_id, &statement)? {
                return Self::load_credit_facility(&database, &transition.facility_id)?.ok_or_else(
                    || "idempotent credit transition has no facility state".to_string(),
                );
            }
            let before_root = Self::calculate_root(&database)?;
            self.require_quorum(&statement, &before_root, approval)?;
            Self::apply_credit_transition(
                &database,
                transition,
                &statement,
                transition.kind.as_str(),
                now,
            )
        })();
        match result {
            Ok(snapshot) => {
                database.execute("COMMIT")?;
                Ok(snapshot)
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }

    pub fn amend_credit_facility(
        &self,
        amendment: &CreditFacilityAmendment,
        relation_proof: &CreditFacilityAmendmentProof,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<CreditFacilitySnapshot, String> {
        relation_proof.verify(amendment)?;
        let statement = amendment.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            if Self::credit_operation(&database, &amendment.operation_id, &statement)? {
                return Self::load_credit_facility(&database, &amendment.facility_id)?.ok_or_else(
                    || "idempotent credit amendment has no facility state".to_string(),
                );
            }
            if !crate::signed_time_has_arrived(amendment.effective_at, now)
                || amendment.after_valid_until < now
                || amendment.after_valid_until > i64::MAX as u64
            {
                return Err(
                    "credit amendment is not effective, has expired, or cannot be stored".into(),
                );
            }
            let before_root = Self::calculate_root(&database)?;
            self.require_quorum(&statement, &before_root, approval)?;
            let facility = Self::load_credit_facility(&database, &amendment.facility_id)?
                .ok_or_else(|| "credit amendment names an unknown facility".to_string())?;
            if facility.status == CreditFacilityStatus::Closed
                || facility.status == CreditFacilityStatus::Defaulted
            {
                return Err("closed or defaulted facility cannot be amended".into());
            }
            if facility.sequence != amendment.before_sequence
                || facility.cap_commitment != amendment.before_cap_commitment
                || facility.available_commitment != amendment.before_available_commitment
                || facility.held_commitment != amendment.before_held_commitment
                || facility.outstanding_commitment != amendment.before_outstanding_commitment
                || facility.overlimit_commitment != amendment.before_overlimit_commitment
                || facility.collateral_commitment != amendment.before_collateral_commitment
                || facility.risk_policy_digest != amendment.before_risk_policy_digest
                || facility.valid_until != amendment.before_valid_until
            {
                return Err("credit amendment was proved against stale facility state".into());
            }
            if amendment.after_valid_until < facility.valid_from {
                return Err("credit amendment ends before the facility starts".into());
            }
            let guarantor_rows = database.query(&format!(
                "SELECT hex(public_key),hex(risk_policy_digest),active,hex(pq_public_key) FROM guarantors \
                 WHERE guarantor_id={}",
                blob(&facility.guarantor_id)
            ))?;
            let guarantor = guarantor_rows
                .first()
                .ok_or_else(|| "credit facility guarantor is missing".to_string())?;
            if guarantor[2].as_deref() != Some("1") {
                return Err("inactive guarantor cannot amend a facility".into());
            }
            if parse_hex32(
                guarantor[1].as_deref().unwrap_or_default(),
                "guarantor risk policy",
            )? != amendment.after_risk_policy_digest
            {
                return Err("credit amendment uses an unregistered guarantor risk policy".into());
            }
            verify_guarantor_signature(
                &parse_hex32(
                    guarantor[0].as_deref().unwrap_or_default(),
                    "guarantor public key",
                )?,
                &hex::decode(guarantor[3].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
                &amendment.guarantor_message()?,
                &amendment.guarantor_signature,
            )?;
            let next_status = if amendment.mode == CreditAmendmentMode::OverLimit {
                CreditFacilityStatus::Frozen
            } else {
                facility.status
            };
            database.execute(&format!(
                "UPDATE credit_facilities SET cap_commitment={},available_commitment={},\
                        overlimit_commitment={},collateral_commitment={},risk_policy_digest={},\
                        valid_until={},status={},sequence=sequence+1 \
                 WHERE facility_id={} AND sequence={}",
                blob(&amendment.after_cap_commitment),
                blob(&amendment.after_available_commitment),
                blob(&amendment.after_overlimit_commitment),
                blob(&amendment.after_collateral_commitment),
                blob(&amendment.after_risk_policy_digest),
                amendment.after_valid_until,
                quoted(next_status.as_str()),
                blob(&amendment.facility_id),
                amendment.before_sequence,
            ))?;
            if database
                .query("SELECT changes()")?
                .first()
                .and_then(|row| row.first())
                .and_then(Option::as_deref)
                != Some("1")
            {
                return Err("credit facility compare-and-swap lost a concurrent amendment".into());
            }
            database.execute(&format!(
                "INSERT INTO credit_operations(operation_id,facility_id,kind,statement) \
                 VALUES({},{},'amend',{})",
                blob(&amendment.operation_id),
                blob(&amendment.facility_id),
                blob(&statement),
            ))?;
            Self::load_credit_facility(&database, &amendment.facility_id)?
                .ok_or_else(|| "credit facility disappeared during amendment".to_string())
        })();
        match result {
            Ok(snapshot) => {
                database.execute("COMMIT")?;
                Ok(snapshot)
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }

    pub fn control_credit_facility(
        &self,
        control: &CreditFacilityControl,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<CreditFacilitySnapshot, String> {
        control.unsigned_body()?;
        let statement = control.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            if Self::credit_operation(&database, &control.operation_id, &statement)? {
                return Self::load_credit_facility(&database, &control.facility_id)?
                    .ok_or_else(|| "idempotent credit control has no facility state".to_string());
            }
            if !crate::signed_time_has_arrived(control.effective_at, now) {
                return Err("credit control is not yet effective or cannot be stored".into());
            }
            let before_root = Self::calculate_root(&database)?;
            self.require_quorum(&statement, &before_root, approval)?;
            let facility = Self::load_credit_facility(&database, &control.facility_id)?
                .ok_or_else(|| "credit control names an unknown facility".to_string())?;
            if facility.sequence != control.before_sequence {
                return Err("credit control was signed against stale facility state".into());
            }
            let guarantor_rows = database.query(&format!(
                "SELECT hex(public_key),active,hex(pq_public_key) FROM guarantors WHERE guarantor_id={}",
                blob(&facility.guarantor_id)
            ))?;
            let guarantor = guarantor_rows
                .first()
                .ok_or_else(|| "credit facility guarantor is missing".to_string())?;
            if guarantor[1].as_deref() != Some("1") {
                return Err("inactive guarantor cannot control a facility".into());
            }
            verify_guarantor_signature(
                &parse_hex32(
                    guarantor[0].as_deref().unwrap_or_default(),
                    "guarantor public key",
                )?,
                &hex::decode(guarantor[2].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?,
                &control.guarantor_message()?,
                &control.guarantor_signature,
            )?;
            match control.action {
                CreditControlAction::Activate
                    if facility.status != CreditFacilityStatus::Frozen =>
                {
                    return Err("only a frozen facility can be reactivated".into());
                }
                CreditControlAction::Activate if facility.overlimit_commitment != ZERO => {
                    return Err(
                        "over-limit facility must be rehabilitated before activation".into(),
                    );
                }
                CreditControlAction::Freeze if facility.status != CreditFacilityStatus::Active => {
                    return Err("only an active facility can be frozen".into());
                }
                CreditControlAction::Close
                    if facility.held_commitment != ZERO
                        || facility.outstanding_commitment != ZERO
                        || facility.overlimit_commitment != ZERO =>
                {
                    return Err(
                        "facility with holds, debt, or an over-limit balance cannot be closed"
                            .into(),
                    );
                }
                CreditControlAction::Default if facility.status == CreditFacilityStatus::Closed => {
                    return Err("closed facility cannot enter default".into());
                }
                _ => {}
            }
            database.execute(&format!(
                "UPDATE credit_facilities SET status={},sequence=sequence+1 \
                 WHERE facility_id={} AND sequence={}",
                quoted(control.action.status().as_str()),
                blob(&control.facility_id),
                control.before_sequence,
            ))?;
            if database
                .query("SELECT changes()")?
                .first()
                .and_then(|row| row.first())
                .and_then(Option::as_deref)
                != Some("1")
            {
                return Err("credit facility compare-and-swap lost a concurrent control".into());
            }
            database.execute(&format!(
                "INSERT INTO credit_operations(operation_id,facility_id,kind,statement) \
                 VALUES({},{},{},{})",
                blob(&control.operation_id),
                blob(&control.facility_id),
                quoted(control.action.as_str()),
                blob(&statement),
            ))?;
            Self::load_credit_facility(&database, &control.facility_id)?
                .ok_or_else(|| "credit facility disappeared during control".to_string())
        })();
        match result {
            Ok(snapshot) => {
                database.execute("COMMIT")?;
                Ok(snapshot)
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }

    pub fn credit_facility(
        &self,
        facility_id: &[u8; 32],
    ) -> Result<Option<CreditFacilitySnapshot>, String> {
        Self::load_credit_facility(
            &self.database.lock().expect("DeFMI database lock"),
            facility_id,
        )
    }

    pub(super) fn receipt_json(receipt: &SettlementReceipt) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&ReceiptWire::from_receipt(receipt)).map_err(|error| error.to_string())
    }

    pub(super) fn receipt_from_json(raw: &[u8]) -> Result<SettlementReceipt, String> {
        serde_json::from_slice::<ReceiptWire>(raw)
            .map_err(|error| error.to_string())?
            .into_receipt()
    }
}
