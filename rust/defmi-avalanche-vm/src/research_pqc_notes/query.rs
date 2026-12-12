//! Read-only queries of the note ledger, answered from an accepted state.

use std::collections::BTreeMap;

use defmi::pqc_notes::Digest512;
use serde_json::{json, Value};

use super::{field, ListedNote, ResearchPqcNotesState};

/// Notes or nullifiers one query answers, so that a reply stays under a megabyte.
const MAX_QUERY_NOTES: usize = 128;
pub const QUERY_METHODS: [&str; 4] = [
    "defmivm.researchPqcNoteLedger",
    "defmivm.listResearchPqcNotes",
    "defmivm.researchPqcNullifiers",
    "defmivm.researchPqcNoteReceipt",
];

impl ResearchPqcNotesState {
    /// Answers the read-only queries of this ledger from an accepted state.
    pub fn query(&self, method: &str, params: &Value) -> Result<Value, String> {
        match method {
            "defmivm.researchPqcNoteLedger" => Ok(json!({
                "sequence": self.sequence,
                "noteCount": self.note_count(),
                "nullifierCount": self.nullifiers.len(),
                "supply": self.supply,
                "pending": self.pending.iter().map(|(operation_id, pending)| json!({
                    "operationId": operation_id,
                    "uploadedChunks": pending.chunks.len(),
                    "chunkCount": pending.request.chunk_count(),
                })).collect::<Vec<_>>(),
                "receiptCount": self.receipts.len(),
            })),
            "defmivm.listResearchPqcNotes" => {
                let (start, count): (u64, u32) = (field(params, "start")?, field(params, "count")?);
                let notes = self
                    .notes(start, count as usize)
                    .filter(|_| count as usize <= MAX_QUERY_NOTES)
                    .ok_or(format!(
                        "the ledger does not hold that run of at most {MAX_QUERY_NOTES} notes"
                    ))?;
                let origins: BTreeMap<_, _> = self
                    .receipts
                    .iter()
                    .map(|(operation_id, receipt)| (receipt.first_output, operation_id))
                    .collect();
                let listed = notes.into_iter().zip(start..).map(|(note, position)| {
                    let (first, operation_id) = origins
                        .range(..=position)
                        .next_back()
                        .expect("validated receipts account for every note");
                    ListedNote {
                        position,
                        operation_id: **operation_id,
                        output: (position - first) as u32,
                        note: note.clone(),
                    }
                });
                Ok(json!({
                    "noteCount": self.note_count(),
                    "notes": listed.collect::<Vec<_>>(),
                }))
            }
            "defmivm.researchPqcNullifiers" => {
                let nullifiers: Vec<Digest512> = field(params, "nullifiers")?;
                if nullifiers.len() > MAX_QUERY_NOTES {
                    return Err(format!("at most {MAX_QUERY_NOTES} nullifiers per query"));
                }
                Ok(json!({
                    "spent": nullifiers.iter().map(|n| self.is_spent(n)).collect::<Vec<_>>(),
                }))
            }
            "defmivm.researchPqcNoteReceipt" => {
                let operation_id: Digest512 = field(params, "operationId")?;
                Ok(json!({ "receipt": self.receipt(&operation_id) }))
            }
            _ => Err(format!("{method} is not a PQC note query")),
        }
    }
}
