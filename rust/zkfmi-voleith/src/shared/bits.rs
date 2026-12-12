//! One party's part in evaluating the circuit on shared bits.
//!
//! A product of two shared bits is the sum of all products of their components. Each party
//! adds up the products that are its to compute and shares the result afresh: into every
//! component it holds but one it puts a pseudorandom bit that the component's holders can
//! all compute, and into the last one whatever makes the sum right, which it sends to that
//! component's other holders. The new components of the product are the sums of what all
//! parties put into them.

use zeroize::Zeroizing;

use crate::shared::access::Structure;
use crate::shared::netlist::{Gate, Netlist};
use crate::xof::{Domain, Xof};

pub(crate) struct Evaluation {
    party: usize,
    /// For every gate, the components of its output that this party holds.
    wires: Zeroizing<Vec<u64>>,
    /// For every component this party holds, sixteen pseudorandom bits per committed bit,
    /// the same for every holder: bit `d` is what party `d` puts into the component when it
    /// shares that product. Empty for a component the party does not hold.
    streams: Vec<Zeroizing<Vec<u8>>>,
}

impl Evaluation {
    /// `session` must be new for every proof.
    pub fn new(netlist: &Netlist, party: usize, keys: &[Option<[u8; 32]>], session: &[u8]) -> Self {
        let streams = keys
            .iter()
            .enumerate()
            .map(|(component, key)| {
                let mut stream = Zeroizing::new(Vec::new());
                if let Some(key) = key {
                    stream.resize(2 * netlist.committed.len(), 0);
                    Xof::new(Domain::Resharing)
                        .absorb(key)
                        .absorb_u64(component as u64)
                        .absorb(session)
                        .fill(&mut stream);
                }
                stream
            })
            .collect();
        Self {
            party,
            wires: Zeroizing::new(vec![0; netlist.gates.len()]),
            streams,
        }
    }

    fn pseudorandom(&self, component: usize, position: usize) -> u16 {
        let bytes = &self.streams[component][2 * position..][..2];
        u16::from_le_bytes([bytes[0], bytes[1]])
    }

    /// For every product of the round, one bit: what this party puts into its open
    /// component. For that component's other holders only.
    pub fn multiply(&self, structure: &Structure, netlist: &Netlist, round: usize) -> Vec<u8> {
        let gates = netlist.products(round);
        let mut opened = vec![0u8; gates.len().div_ceil(8)];
        let closed = structure.held[self.party] & !(1 << structure.open[self.party]);
        for (index, gate) in gates.iter().enumerate() {
            let Gate::And(a, b) = netlist.gates[*gate as usize] else {
                unreachable!("a round's products are products");
            };
            let (x, y) = (self.wires[a as usize], self.wires[b as usize]);
            let mut bit = 0u32;
            let mut rest = x;
            while rest != 0 {
                let component = rest.trailing_zeros() as usize;
                bit ^= (y & structure.products[self.party][component]).count_ones();
                rest &= rest - 1;
            }
            let position = netlist.position(*gate);
            let mut rest = closed;
            while rest != 0 {
                let component = rest.trailing_zeros() as usize;
                bit ^= u32::from(self.pseudorandom(component, position) >> self.party);
                rest &= rest - 1;
            }
            opened[index / 8] |= ((bit & 1) as u8) << (index % 8);
        }
        opened
    }

    /// Takes in the round's messages. `opened[d]` is what party `d` returned from
    /// `multiply` if this party holds the component it is for, and nothing otherwise.
    pub fn absorb(
        &mut self,
        structure: &Structure,
        netlist: &Netlist,
        round: usize,
        opened: &[Option<&[u8]>],
    ) {
        for (index, gate) in netlist.products(round).iter().enumerate() {
            let position = netlist.position(*gate);
            let mut wire = 0u64;
            let mut rest = structure.held[self.party];
            while rest != 0 {
                let component = rest.trailing_zeros() as usize;
                rest &= rest - 1;
                let known =
                    self.pseudorandom(component, position) & structure.pseudorandom[component];
                let mut bit = known.count_ones();
                for dealer in structure.holders(component) {
                    if structure.open[dealer] == component {
                        let message = opened[dealer]
                            .expect("a component's holders get what is opened into it");
                        bit ^= u32::from(message[index / 8] >> (index % 8));
                    }
                }
                wire |= u64::from(bit & 1) << component;
            }
            self.wires[*gate as usize] = wire;
        }
    }

    /// Evaluates the gates of a round that need no message. `inputs` are this party's
    /// components of the secret inputs.
    pub fn linear(
        &mut self,
        structure: &Structure,
        netlist: &Netlist,
        round: usize,
        inputs: &[u64],
    ) {
        // A negation flips the first component, which all its holders do.
        let flip = structure.held[self.party] & 1;
        for gate in netlist.linear(round) {
            self.wires[*gate as usize] = match netlist.gates[*gate as usize] {
                Gate::Secret => inputs[netlist.input(*gate)],
                Gate::Xor(a, b) => self.wires[a as usize] ^ self.wires[b as usize],
                Gate::Not(a) => self.wires[a as usize] ^ flip,
                Gate::And(..) => unreachable!("products are not among a round's other gates"),
            };
        }
    }

    /// This party's components of every committed bit, in circuit order.
    pub fn committed(&self, netlist: &Netlist) -> Zeroizing<Vec<u64>> {
        Zeroizing::new(
            netlist
                .committed
                .iter()
                .map(|gate| self.wires[*gate as usize])
                .collect(),
        )
    }
}
