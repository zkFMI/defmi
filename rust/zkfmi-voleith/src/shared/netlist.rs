//! The circuit written down as a list of gates, and the order in which parties that share
//! its wires can evaluate it.
//!
//! Sums need no messages; a product needs one exchange. So the gates are grouped by how many
//! products lie on the longest way to them from the inputs: all products of one group can be
//! exchanged at once.

use crate::circuit::{Circuit, Core, Relation, Shape};

#[derive(Clone, Copy)]
pub(crate) enum Gate {
    Secret,
    Xor(u32, u32),
    Not(u32),
    And(u32, u32),
}

struct Recorder {
    gates: Vec<Gate>,
    shape: Shape,
}

impl Recorder {
    fn push(&mut self, gate: Gate) -> u32 {
        let wire = u32::try_from(self.gates.len()).expect("a circuit of fewer than 2^32 gates");
        self.gates.push(gate);
        wire
    }
}

impl Core for Recorder {
    type Wire = u32;
    fn secret(&mut self, _: Option<bool>) -> u32 {
        self.shape.secrets += 1;
        self.push(Gate::Secret)
    }
    fn xor(&mut self, a: u32, b: u32) -> u32 {
        self.push(Gate::Xor(a, b))
    }
    fn not(&mut self, a: u32) -> u32 {
        self.push(Gate::Not(a))
    }
    fn and(&mut self, a: u32, b: u32) -> u32 {
        self.shape.ands += 1;
        self.push(Gate::And(a, b))
    }
    // Nobody learns the value of an asserted wire while the circuit is evaluated; whether
    // the assertions hold is what the proof says.
    fn assert_zero(&mut self, _: u32) {
        self.shape.assertions += 1;
    }
}

pub(crate) struct Netlist {
    /// A gate's index is the name of its output wire.
    pub gates: Vec<Gate>,
    pub shape: Shape,
    /// The gates whose output is a committed bit, in circuit order: secret inputs and
    /// products.
    pub committed: Vec<u32>,
    /// The secret inputs, in circuit order.
    pub inputs: Vec<u32>,
    /// All gates, round after round; within a round first its products, then the rest.
    order: Vec<u32>,
    /// For every round, where its products end in `order` and where the round ends.
    bounds: Vec<(usize, usize)>,
}

impl Netlist {
    /// Nothing if the relation asserts that a constant one is zero.
    pub fn record<R: Relation>(relation: &R) -> Option<Self> {
        let mut circuit = Circuit::new(Recorder {
            gates: Vec::new(),
            shape: Shape::default(),
        });
        relation.synthesize(&mut circuit, None);
        let (Recorder { gates, shape }, contradiction) = circuit.finish();
        if contradiction {
            return None;
        }
        let mut round = vec![0u32; gates.len()];
        // Per round: how many products, how many other gates.
        let mut sizes: Vec<(usize, usize)> = vec![(0, 0)];
        let (mut committed, mut inputs) = (Vec::new(), Vec::new());
        for (index, gate) in gates.iter().enumerate() {
            let of = |wire: &u32| round[*wire as usize];
            let own = match gate {
                Gate::Secret => 0,
                Gate::Xor(a, b) => of(a).max(of(b)),
                Gate::Not(a) => of(a),
                Gate::And(a, b) => of(a).max(of(b)) + 1,
            } as usize;
            round[index] = own as u32;
            if sizes.len() <= own {
                sizes.resize(own + 1, (0, 0));
            }
            match gate {
                Gate::And(..) => sizes[own].0 += 1,
                _ => sizes[own].1 += 1,
            }
            if matches!(gate, Gate::Secret) {
                inputs.push(index as u32);
            }
            if matches!(gate, Gate::Secret | Gate::And(..)) {
                committed.push(index as u32);
            }
        }
        let mut bounds = Vec::with_capacity(sizes.len());
        let mut next = Vec::with_capacity(sizes.len());
        let mut total = 0;
        for (products, others) in &sizes {
            next.push((total, total + products));
            bounds.push((total + products, total + products + others));
            total += products + others;
        }
        let mut order = vec![0u32; gates.len()];
        for (index, gate) in gates.iter().enumerate() {
            let slots = &mut next[round[index] as usize];
            let slot = match gate {
                Gate::And(..) => &mut slots.0,
                _ => &mut slots.1,
            };
            order[*slot] = index as u32;
            *slot += 1;
        }
        Some(Self {
            gates,
            shape,
            committed,
            inputs,
            order,
            bounds,
        })
    }

    /// Rounds of evaluation. The first has no products; every later one starts with an
    /// exchange of messages.
    pub fn rounds(&self) -> usize {
        self.bounds.len()
    }

    fn start(&self, round: usize) -> usize {
        match round {
            0 => 0,
            _ => self.bounds[round - 1].1,
        }
    }

    /// The products of a round. Their inputs are known from earlier rounds.
    pub fn products(&self, round: usize) -> &[u32] {
        &self.order[self.start(round)..self.bounds[round].0]
    }

    /// The gates of a round that follow from its products, or in the first round from the
    /// inputs, without another product; in an order in which each one's inputs come first.
    pub fn linear(&self, round: usize) -> &[u32] {
        &self.order[self.bounds[round].0..self.bounds[round].1]
    }

    /// Which committed bit a secret input or a product is.
    pub fn position(&self, gate: u32) -> usize {
        self.committed
            .binary_search(&gate)
            .expect("a secret input or a product")
    }

    /// Which secret input a gate is.
    pub fn input(&self, gate: u32) -> usize {
        self.inputs.binary_search(&gate).expect("a secret input")
    }
}
