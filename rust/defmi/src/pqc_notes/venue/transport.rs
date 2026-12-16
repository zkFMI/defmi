//! Mutually authenticated post-quantum peer-to-peer TCP mesh transport for
//! distributed 7-node DeFMI venue evaluation and joint VOLE-in-the-head proving.
//!
//! Each node runs independently holding ONLY its own [`Node`] secret shares and
//! its own [`HybridSigner`] (Ed25519 + ML-DSA-65). Pairwise links establish fresh
//! ephemeral X25519 + ML-KEM-768 shared secrets authenticated by both peers'
//! pinned hybrid signing keys and protect every round frame with directional
//! AES-256-GCM (`PqChannelCipher`) with monotonic sequence counters and round AAD.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use rand_core::CryptoRngCore;
use zkfmi_crypto::{
    hybrid::{
        kem::{HybridKemEncapsulator, HybridKemKey},
        signature::{HybridSigner, HybridVerifier},
    },
    key::KeyPurpose,
    mode::DeploymentCryptoPolicy,
    sealed::PqChannelCipher,
    traits::{KemDecapsulator, KemEncapsulator, Signer, Verifier},
};
use zkfmi_voleith::shared::{self, Channel, Components, Party, Traffic};

use super::circuit::{FillFunction, Stated, DIGEST_BITS, NUMBER_BITS};
use super::relation::VenueRelation;
use super::{digest, fill_statement, FillTerms, Node, ACCESS, RESERVATION_BITS};
use crate::pqc_notes::proof::{refusal, Basis, LEVEL};
use crate::pqc_notes::{policy_encoding, Reservation, TransitionStatement};

const HANDSHAKE_DOMAIN: &[u8] = b"DEFMI:PQC-VENUE-MESH-HANDSHAKE:v1";
const CHANNEL_DOMAIN: &[u8] = b"DEFMI:PQC-VENUE-MESH-CHANNEL:v1";
const MAX_HANDSHAKE_FRAME_BYTES: usize = 64 * 1024;
const MAX_FRAME_BYTES: usize = 256 * 1024 * 1024;

/// Static pinned identity and network endpoint of one peer in the venue mesh.
#[derive(Clone, Debug)]
pub struct PqVenuePeer {
    pub index: usize,
    pub addr: SocketAddr,
    pub signing_public_key: Vec<u8>,
}

/// One party's own shares for a fill (only this single node's components).
#[derive(Clone, Copy)]
pub struct NodeFillShares<'a> {
    pub securities: &'a [u64],
    pub cash: &'a [u64],
    pub amount: &'a [u64],
    pub price: &'a [u64],
}

impl NodeFillShares<'_> {
    fn append(&self, out: &mut Vec<u64>) -> Result<(), String> {
        if self.securities.len() != RESERVATION_BITS
            || self.cash.len() != RESERVATION_BITS
            || self.amount.len() != NUMBER_BITS
            || self.price.len() != NUMBER_BITS
        {
            return Err("distributed node fill shares have wrong bit width".into());
        }
        out.extend_from_slice(self.securities);
        out.extend_from_slice(self.cash);
        out.extend_from_slice(self.amount);
        out.extend_from_slice(self.price);
        Ok(())
    }
}

struct PeerLink {
    stream: TcpStream,
    tx: PqChannelCipher,
    rx: PqChannelCipher,
}

/// Live post-quantum encrypted full-mesh channel for one venue node (`self_index`).
pub struct PqMeshChannel {
    self_index: usize,
    party_count: usize,
    links: BTreeMap<usize, PeerLink>,
}

fn write_blob(stream: &mut TcpStream, data: &[u8]) -> Result<(), String> {
    if data.len() > MAX_FRAME_BYTES {
        return Err("PQ mesh frame exceeds maximum size".into());
    }
    let len = u32::try_from(data.len()).map_err(|_| "frame length overflow")?;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|()| stream.write_all(data))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("PQ mesh write failed: {e}"))
}

fn read_blob(stream: &mut TcpStream, max_len: usize) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("PQ mesh read length failed: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err("PQ mesh incoming frame exceeds maximum size".into());
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| format!("PQ mesh read payload failed: {e}"))?;
    Ok(buf)
}

fn responder_transcript(
    session_id: &[u8; 32],
    initiator: u16,
    responder: u16,
    kem_pk: &[u8],
) -> Vec<u8> {
    let mut out = HANDSHAKE_DOMAIN.to_vec();
    out.extend_from_slice(session_id);
    out.extend_from_slice(&initiator.to_be_bytes());
    out.extend_from_slice(&responder.to_be_bytes());
    out.extend_from_slice(kem_pk);
    out
}

fn initiator_transcript(
    session_id: &[u8; 32],
    initiator: u16,
    responder: u16,
    kem_pk: &[u8],
    kem_ct: &[u8],
) -> Vec<u8> {
    let mut out = responder_transcript(session_id, initiator, responder, kem_pk);
    out.extend_from_slice(kem_ct);
    out
}

impl PqMeshChannel {
    /// Establish mutually authenticated X25519 + ML-KEM-768 + Ed25519/ML-DSA-65
    /// TCP links between `self_index` and every other peer in `peers`.
    ///
    /// Canonical ordering (`initiator < responder`) guarantees deadlock-free mesh setup:
    /// node `self_index` accepts connections from peers `< self_index` on `listener`
    /// while initiating connections to peers `> self_index`.
    pub fn connect(
        self_index: usize,
        session_id: [u8; 32],
        signer: &HybridSigner,
        listener: &TcpListener,
        peers: &[PqVenuePeer],
        io_timeout: Duration,
    ) -> Result<Self, String> {
        let party_count = peers.len();
        if self_index >= party_count || party_count < 2 {
            return Err("invalid PQ mesh peer index or count".into());
        }
        let mut peer_map = BTreeMap::new();
        for p in peers {
            if peer_map.insert(p.index, p.clone()).is_some() || p.index >= party_count {
                return Err("duplicate or out-of-range PQ mesh peer index".into());
            }
        }

        // Spawn inbound acceptor for all peers with index < self_index so outbound
        // connects to peers > self_index never deadlock on TCP handshake.
        let expected_inbound = self_index;
        let peer_map_in = peer_map.clone();
        let inbound_handle =
            std::thread::scope(|scope| -> Result<BTreeMap<usize, PeerLink>, String> {
                let accept_job = scope.spawn(move || -> Result<Vec<(usize, PeerLink)>, String> {
                    let mut accepted = Vec::with_capacity(expected_inbound);
                    for _ in 0..expected_inbound {
                        let (mut stream, _) = listener
                            .accept()
                            .map_err(|e| format!("PQ mesh accept failed: {e}"))?;
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(io_timeout));
                        let _ = stream.set_write_timeout(Some(io_timeout));

                        let claimed_id = read_blob(&mut stream, MAX_HANDSHAKE_FRAME_BYTES)?;
                        if claimed_id.len() != 2 {
                            return Err("invalid PQ mesh peer hello".into());
                        }
                        let init_u16 = u16::from_be_bytes([claimed_id[0], claimed_id[1]]);
                        let init_idx = usize::from(init_u16);
                        let peer = peer_map_in
                            .get(&init_idx)
                            .filter(|_| init_idx < self_index)
                            .ok_or("unexpected PQ mesh initiator peer")?;

                        let kem_key = HybridKemKey::generate().map_err(|e| e.to_string())?;
                        let kem_pk = kem_key.public_key();
                        let resp_msg =
                            responder_transcript(&session_id, init_u16, self_index as u16, &kem_pk);
                        let resp_sig = signer
                            .sign(KeyPurpose::Transport, &resp_msg)
                            .map_err(|e| e.to_string())?;
                        write_blob(&mut stream, &kem_pk)?;
                        write_blob(&mut stream, &resp_sig)?;

                        let kem_ct = read_blob(&mut stream, MAX_HANDSHAKE_FRAME_BYTES)?;
                        let init_sig = read_blob(&mut stream, MAX_HANDSHAKE_FRAME_BYTES)?;
                        let init_msg = initiator_transcript(
                            &session_id,
                            init_u16,
                            self_index as u16,
                            &kem_pk,
                            &kem_ct,
                        );
                        HybridVerifier
                            .verify(
                                KeyPurpose::Transport,
                                &peer.signing_public_key,
                                &init_msg,
                                &init_sig,
                            )
                            .map_err(|_| "PQ mesh initiator authentication failed".to_owned())?;
                        let shared = kem_key.decapsulate(&kem_ct).map_err(|e| e.to_string())?;
                        let tx = PqChannelCipher::from_shared_secret(
                            &shared,
                            CHANNEL_DOMAIN,
                            &session_id,
                            self_index as u16,
                            init_u16,
                        )
                        .map_err(|e| e.to_string())?;
                        let rx = PqChannelCipher::from_shared_secret(
                            &shared,
                            CHANNEL_DOMAIN,
                            &session_id,
                            init_u16,
                            self_index as u16,
                        )
                        .map_err(|e| e.to_string())?;
                        accepted.push((init_idx, PeerLink { stream, tx, rx }));
                    }
                    Ok(accepted)
                });

                let mut links = BTreeMap::new();
                for dst_idx in (self_index + 1)..party_count {
                    let peer = &peer_map[&dst_idx];
                    let mut stream = TcpStream::connect_timeout(&peer.addr, io_timeout)
                        .map_err(|e| format!("PQ mesh connect to peer {dst_idx} failed: {e}"))?;
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(io_timeout));
                    let _ = stream.set_write_timeout(Some(io_timeout));

                    let self_u16 = self_index as u16;
                    let dst_u16 = dst_idx as u16;
                    write_blob(&mut stream, &self_u16.to_be_bytes())?;

                    let kem_pk = read_blob(&mut stream, MAX_HANDSHAKE_FRAME_BYTES)?;
                    let resp_sig = read_blob(&mut stream, MAX_HANDSHAKE_FRAME_BYTES)?;
                    let resp_msg = responder_transcript(&session_id, self_u16, dst_u16, &kem_pk);
                    HybridVerifier
                        .verify(
                            KeyPurpose::Transport,
                            &peer.signing_public_key,
                            &resp_msg,
                            &resp_sig,
                        )
                        .map_err(|_| "PQ mesh responder authentication failed".to_owned())?;

                    let enc = HybridKemEncapsulator
                        .encapsulate(&kem_pk)
                        .map_err(|e| e.to_string())?;
                    let kem_ct = enc.ciphertext;
                    let shared = enc.shared_secret;
                    let init_msg =
                        initiator_transcript(&session_id, self_u16, dst_u16, &kem_pk, &kem_ct);
                    let init_sig = signer
                        .sign(KeyPurpose::Transport, &init_msg)
                        .map_err(|e| e.to_string())?;
                    write_blob(&mut stream, &kem_ct)?;
                    write_blob(&mut stream, &init_sig)?;

                    let tx = PqChannelCipher::from_shared_secret(
                        &shared,
                        CHANNEL_DOMAIN,
                        &session_id,
                        self_u16,
                        dst_u16,
                    )
                    .map_err(|e| e.to_string())?;
                    let rx = PqChannelCipher::from_shared_secret(
                        &shared,
                        CHANNEL_DOMAIN,
                        &session_id,
                        dst_u16,
                        self_u16,
                    )
                    .map_err(|e| e.to_string())?;
                    links.insert(dst_idx, PeerLink { stream, tx, rx });
                }

                let inbound = accept_job
                    .join()
                    .map_err(|_| "PQ mesh acceptor thread panicked".to_owned())??;
                for (idx, link) in inbound {
                    if links.insert(idx, link).is_some() {
                        return Err("duplicate PQ mesh peer connection".into());
                    }
                }
                Ok(links)
            })?;

        Ok(Self {
            self_index,
            party_count,
            links: inbound_handle,
        })
    }

    fn exchange_all(
        &mut self,
        aad: &[u8],
        outgoing: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, zkfmi_voleith::Error> {
        let party_count = self.party_count;
        let self_index = self.self_index;
        let mut results = vec![Vec::new(); party_count];
        results[self_index] = outgoing[self_index].clone();

        // Exchange concurrently across all pairwise TCP links using full-duplex
        // send/recv halves so arbitrarily large frames never serialize or block.
        let pairs: Vec<(usize, Result<Vec<u8>, zkfmi_voleith::Error>)> =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(self.links.len());
                for (&peer_idx, link) in self.links.iter_mut() {
                    let payload = &outgoing[peer_idx];
                    handles.push(scope.spawn(move || {
                        let res = (|| -> Result<Vec<u8>, zkfmi_voleith::Error> {
                            let tx_frame = link
                                .tx
                                .encrypt_frame(aad, payload)
                                .map_err(|_| zkfmi_voleith::Error::Disagreement)?;
                            let mut writer = link
                                .stream
                                .try_clone()
                                .map_err(|_| zkfmi_voleith::Error::Disagreement)?;
                            let rx_frame = std::thread::scope(|io_scope| {
                                let send_handle = io_scope.spawn(move || {
                                    write_blob(&mut writer, &tx_frame)
                                        .map_err(|_| zkfmi_voleith::Error::Disagreement)
                                });
                                let recv_res = read_blob(&mut link.stream, MAX_FRAME_BYTES)
                                    .map_err(|_| zkfmi_voleith::Error::Disagreement);
                                let send_res = send_handle
                                    .join()
                                    .map_err(|_| zkfmi_voleith::Error::Disagreement)?;
                                send_res?;
                                recv_res
                            })?;
                            link.rx
                                .decrypt_frame(aad, &rx_frame)
                                .map_err(|_| zkfmi_voleith::Error::Disagreement)
                        })();
                        (peer_idx, res)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or((usize::MAX, Err(zkfmi_voleith::Error::Disagreement)))
                    })
                    .collect()
            });
        for (peer_idx, res) in pairs {
            if peer_idx >= party_count {
                return Err(zkfmi_voleith::Error::Disagreement);
            }
            results[peer_idx] = res?;
        }
        Ok(results)
    }
}

impl Channel for PqMeshChannel {
    fn broadcast(
        &mut self,
        round_label: &str,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, zkfmi_voleith::Error> {
        let aad = format!("bcast:{round_label}");
        let outgoing = vec![payload.to_vec(); self.party_count];
        self.exchange_all(aad.as_bytes(), &outgoing)
    }

    fn exchange_private(
        &mut self,
        round_label: &str,
        outgoing: &[Option<Vec<u8>>],
    ) -> Result<Vec<Option<Vec<u8>>>, zkfmi_voleith::Error> {
        if outgoing.len() != self.party_count {
            return Err(zkfmi_voleith::Error::Access);
        }
        let aad = format!("priv:{round_label}");
        let wire_out: Vec<Vec<u8>> = outgoing
            .iter()
            .map(|opt| match opt {
                None => vec![0u8],
                Some(data) => {
                    let mut out = Vec::with_capacity(1 + data.len());
                    out.push(1u8);
                    out.extend_from_slice(data);
                    out
                }
            })
            .collect();
        let raw_in = self.exchange_all(aad.as_bytes(), &wire_out)?;
        let mut incoming = Vec::with_capacity(self.party_count);
        for (src, frame) in raw_in.into_iter().enumerate() {
            if src == self.self_index {
                incoming.push(None);
                continue;
            }
            match frame.first().copied() {
                Some(0) if frame.len() == 1 => incoming.push(None),
                Some(1) => incoming.push(Some(frame[1..].to_vec())),
                _ => return Err(zkfmi_voleith::Error::Disagreement),
            }
        }
        Ok(incoming)
    }
}

/// Evaluate AND draft the canonical fill `TransitionStatement` purely from this
/// node's shares over an authenticated [`Channel`] (opening ONLY the four public
/// output commitments via broadcast of their shares — zero single-process `draft_fill`).
pub fn draft_fill_node<C: Channel>(
    policy: &DeploymentCryptoPolicy,
    terms: &FillTerms<'_>,
    node_index: usize,
    node: &Node,
    shares: NodeFillShares<'_>,
    channel: &mut C,
    rng: &mut impl CryptoRngCore,
) -> Result<(TransitionStatement, Components, Traffic), String> {
    let (own_out, traffic) = evaluate_fill_node(
        policy,
        terms.securities,
        terms.cash,
        node_index,
        node,
        shares,
        channel,
        rng,
    )?;
    let pub_bits = 4 * DIGEST_BITS;
    let mut own_pub_bytes = Vec::with_capacity(pub_bits * 8);
    for &word in &own_out[..pub_bits] {
        own_pub_bytes.extend_from_slice(&word.to_be_bytes());
    }
    let all_pub_bytes = channel
        .broadcast("draft-fill-open", &own_pub_bytes)
        .map_err(refusal)?;
    let mut all_pub: Vec<Vec<u64>> = Vec::with_capacity(all_pub_bytes.len());
    for payload in all_pub_bytes {
        if payload.len() != pub_bits * 8 {
            return Err("distributed draft_fill peer returned wrong share length".into());
        }
        all_pub.push(
            payload
                .chunks_exact(8)
                .map(|c| u64::from_be_bytes(c.try_into().expect("8 bytes")))
                .collect(),
        );
    }
    let opened = shared::open(ACCESS, &all_pub).map_err(refusal)?;
    let made = |index: usize| digest(&opened[index * DIGEST_BITS..][..DIGEST_BITS]);
    let statement = fill_statement(policy, terms, [made(0)?, made(1)?, made(2)?, made(3)?])?;
    Ok((statement, own_out, traffic))
}

/// Evaluate one node's share of a fill over an authenticated distributed [`Channel`].
/// This node holds ONLY its own [`Node`] keys and [`NodeFillShares`].
#[allow(clippy::too_many_arguments)]
pub fn evaluate_fill_node<C: Channel>(
    policy: &DeploymentCryptoPolicy,
    securities: &Reservation,
    cash: &Reservation,
    node_index: usize,
    node: &Node,
    shares: NodeFillShares<'_>,
    channel: &mut C,
    rng: &mut impl CryptoRngCore,
) -> Result<(Components, Traffic), String> {
    let function = FillFunction {
        policy: policy_encoding(policy)?,
        lines: [Stated::of(securities)?, Stated::of(cash)?],
    };
    let mut inputs = Vec::new();
    shares.append(&mut inputs)?;
    let mut entropy = [0u8; 64];
    rng.fill_bytes(&mut entropy);
    let party = Party {
        keys: node.keys.clone(),
        inputs,
        entropy,
    };
    shared::evaluate_party(ACCESS, node_index, &function, &party, channel).map_err(refusal)
}

/// Jointly prove a fill as one independent node over an authenticated [`Channel`].
pub fn prove_fill_node<C: Channel>(
    statement: &TransitionStatement,
    held: &[Reservation],
    node_index: usize,
    node: &Node,
    shares: NodeFillShares<'_>,
    channel: &mut C,
    rng: &mut impl CryptoRngCore,
) -> Result<(Vec<u8>, Traffic), String> {
    let relation = VenueRelation::new(statement, Basis::Reservations(held))?
        .ok_or("this PQC release needs no proof")?;
    let mut inputs = node.key.to_vec();
    shares.append(&mut inputs)?;
    let mut entropy = [0u8; 64];
    rng.fill_bytes(&mut entropy);
    let party = Party {
        keys: node.keys.clone(),
        inputs,
        entropy,
    };
    shared::prove_party(LEVEL, ACCESS, node_index, &relation, &party, channel).map_err(refusal)
}

/// Jointly prove a venue cancellation as one independent node over an authenticated [`Channel`].
pub fn prove_cancellation_node<C: Channel>(
    statement: &TransitionStatement,
    held: &[Reservation],
    node_index: usize,
    node: &Node,
    channel: &mut C,
    rng: &mut impl CryptoRngCore,
) -> Result<(Vec<u8>, Traffic), String> {
    let relation = VenueRelation::new(statement, Basis::Reservations(held))?
        .ok_or("this PQC release needs no proof")?;
    let mut entropy = [0u8; 64];
    rng.fill_bytes(&mut entropy);
    let party = Party {
        keys: node.keys.clone(),
        inputs: node.key.to_vec(),
        entropy,
    };
    shared::prove_party(LEVEL, ACCESS, node_index, &relation, &party, channel).map_err(refusal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc_notes::proof::{self, Escrow, IssuanceTerms, Recipient, SpentNote, Window};
    use crate::pqc_notes::venue::{self, FillTerms};
    use crate::pqc_notes::{Digest512, NoteOpening, ReservationHead, SpendingKey};
    use rand_core::{OsRng, RngCore};
    use zkfmi_crypto::{
        hybrid::kem::HybridKemKey, mode::PqcMode, suite::Version, traits::KemDecapsulator,
    };

    fn fresh_id() -> Digest512 {
        let mut b = [0u8; 64];
        OsRng.fill_bytes(&mut b);
        Digest512::from_bytes(b)
    }

    #[test]
    fn seven_independent_tcp_pq_nodes_jointly_prove_fill_without_sharing_witness() {
        let policy = DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "defmi-distributed-7node-pq-tcp".to_owned(),
            mode: PqcMode::On,
        };
        let sec_asset = [0x11; 32];
        let cash_asset = [0x22; 32];
        let seller_key = SpendingKey::generate(&mut OsRng).unwrap();
        let buyer_key = SpendingKey::generate(&mut OsRng).unwrap();
        let seller_kem = HybridKemKey::generate().unwrap();
        let buyer_kem = HybridKemKey::generate().unwrap();
        let nodes = venue::deal_nodes(&mut OsRng).unwrap();
        let venue_auth = venue::authority(&policy, &nodes, &mut OsRng).unwrap();

        let make_reserved = |asset: [u8; 32], val: u64, owner: Digest512, pk: Vec<u8>| {
            let issue_terms = IssuanceTerms {
                asset_id: asset,
                amount: val,
            };
            let issued = proof::draft_issue(
                &policy,
                [0xAA; 32],
                fresh_id(),
                &issue_terms,
                &[(
                    val,
                    &Recipient {
                        owner,
                        delivery_key: pk,
                    },
                )],
                &mut OsRng,
            )
            .unwrap();
            let opening = issued.outputs.into_iter().next().unwrap();
            let window = Window {
                start: 0,
                commitments: vec![opening.commitment(&policy).unwrap()],
            };
            let op_id = fresh_id();
            let res_draft = proof::draft_reserve(
                &policy,
                [0xBB; 32],
                op_id,
                &window,
                &[SpentNote {
                    opening: &opening,
                    spending_key: if asset == sec_asset {
                        &seller_key
                    } else {
                        &buyer_key
                    },
                    position: 0,
                }],
                &Escrow {
                    value: val,
                    owner,
                    venue: venue_auth,
                    mandate: fresh_id(),
                    expires_at: 2_000_000_000,
                },
                &[],
                &mut OsRng,
            )
            .unwrap();
            let head: ReservationHead = res_draft.statement.reservation_heads[0].clone();
            let reserved_opening: NoteOpening = res_draft.outputs.into_iter().next().unwrap();
            (
                Reservation {
                    head,
                    written_by: op_id,
                },
                reserved_opening,
            )
        };

        let (sec_res, sec_open) = make_reserved(
            sec_asset,
            100,
            seller_key.commitment(&policy).unwrap(),
            seller_kem.public_key(),
        );
        let (cash_res, cash_open) = make_reserved(
            cash_asset,
            10_000,
            buyer_key.commitment(&policy).unwrap(),
            buyer_kem.public_key(),
        );

        let sec_shares = venue::deal_reservation(&sec_open, &mut OsRng).unwrap();
        let cash_shares = venue::deal_reservation(&cash_open, &mut OsRng).unwrap();
        let amount_shares = venue::deal_number(40, &mut OsRng).unwrap();
        let price_shares = venue::deal_number(101, &mut OsRng).unwrap();

        let fill_op_id = fresh_id();

        // Bind 7 independent loopback TCP listeners & generate 7 independent HybridSigners.
        let mut listeners = Vec::with_capacity(7);
        let mut signers = Vec::with_capacity(7);
        let mut peers = Vec::with_capacity(7);
        for index in 0..7 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let signer = HybridSigner::generate().unwrap();
            peers.push(PqVenuePeer {
                index,
                addr,
                signing_public_key: signer.public_key(),
            });
            listeners.push(listener);
            signers.push(signer);
        }

        // Launch 7 independent threads: each thread holds ONLY its own node/shares/signer
        // and runs BOTH distributed draft_fill_node AND distributed prove_fill_node over TCP.
        let session_id = [0x77; 32];
        let held = vec![sec_res.clone(), cash_res.clone()];
        let results: Vec<(TransitionStatement, Vec<u8>)> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(7);
            for (i, ((listener, signer), node)) in listeners
                .into_iter()
                .zip(signers.into_iter())
                .zip(nodes.into_iter())
                .enumerate()
            {
                let peers_i = peers.clone();
                let held_i = held.clone();
                let policy_i = policy.clone();
                let sec_i = sec_shares[i].clone();
                let cash_i = cash_shares[i].clone();
                let amt_i = amount_shares[i].clone();
                let price_i = price_shares[i].clone();
                handles.push(scope.spawn(move || {
                    let mut chan = PqMeshChannel::connect(
                        i,
                        session_id,
                        &signer,
                        &listener,
                        &peers_i,
                        Duration::from_secs(30),
                    )
                    .unwrap();
                    let own = NodeFillShares {
                        securities: &sec_i,
                        cash: &cash_i,
                        amount: &amt_i,
                        price: &price_i,
                    };
                    let terms_i = FillTerms {
                        canonical_parent: [0xCC; 32],
                        operation_id: fill_op_id,
                        round_id: [0xDD; 32],
                        slot: 0,
                        public_output_digest: [0xEE; 32],
                        securities: &held_i[0],
                        cash: &held_i[1],
                    };
                    let (stmt_i, _eval_out, _eval_traffic) =
                        draft_fill_node(&policy_i, &terms_i, i, &node, own, &mut chan, &mut OsRng)
                            .unwrap();
                    let (proof, _prove_traffic) =
                        prove_fill_node(&stmt_i, &held_i, i, &node, own, &mut chan, &mut OsRng)
                            .unwrap();
                    (stmt_i, proof)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        // All 7 independent nodes produce the exact same statement and verifiable joint proof.
        let (ref expected_stmt, ref expected_proof) = results[0];
        for (stmt, proof) in &results {
            assert_eq!(stmt, expected_stmt);
            assert_eq!(proof, expected_proof);
        }
        proof::verify(expected_stmt, Basis::Reservations(&held), expected_proof).unwrap();
    }
}
