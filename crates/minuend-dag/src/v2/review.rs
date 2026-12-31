//! Separate authorization domains for review and local batch execution. One owner approves the entire anchored set.
//! Its signature cannot authorize single-unit execution or a subset of the DAG.
use super::{verify, Op, Result, VerifyingKey};
use minuend_types::{sha256, MAX_PARENTS};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_REVIEW_NODES: usize = 256;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node<A> {
    pub parents: Vec<String>,
    pub op: Op<A>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch<A> {
    pub anchor: String,
    pub nodes: Vec<Node<A>>,
    pub signature: String,
}

impl<A: Serialize> Node<A> {
    pub fn id(&self, pin: &str) -> Result<String> {
        let bytes = serde_json::to_vec(&("minuend/usdc/review-node/v2", pin, self))
            .map_err(|_| "invalid review node")?;
        Ok(hex::encode(sha256(&bytes)))
    }
}

impl<A: Serialize> Batch<A> {
    pub fn ordered(self, key: &VerifyingKey, pin: &str) -> Result<Vec<(String, Op<A>)>> {
        Ok(self
            .order_nodes(key, pin, "minuend/usdc/review-batch/v2")?
            .into_iter()
            .map(|(id, node)| (id, node.op))
            .collect())
    }

    /// Persist only a fully verified, topologically canonical batch. The node
    /// identifiers match review, but review signatures can never publish.
    pub fn canonical_commit(self, key: &VerifyingKey, pin: &str) -> Result<Self> {
        let signature = self.signature.clone();
        let ordered = self.order_nodes(key, pin, "minuend/usdc/commit-batch/v2")?;
        Ok(Self {
            anchor: pin.to_owned(),
            signature,
            nodes: ordered.into_iter().map(|(_, node)| node).collect(),
        })
    }

    /// The anchor is the independently pinned signed head. It is the only
    /// external parent. Reject incomplete graphs rather than reviewing a prefix.
    fn order_nodes(
        self,
        key: &VerifyingKey,
        pin: &str,
        domain: &str,
    ) -> Result<Vec<(String, Node<A>)>> {
        if self.anchor != pin || self.nodes.is_empty() || self.nodes.len() > MAX_REVIEW_NODES {
            return Err("wrong DAG anchor or size");
        }
        let mut by_id = BTreeMap::new();
        for node in self.nodes {
            if node.parents.is_empty()
                || node.parents.len() > MAX_PARENTS
                || !node.parents.windows(2).all(|pair| pair[0] < pair[1])
                || (node.parents.len() > 1 && node.parents.iter().any(|p| p == pin))
            {
                return Err("noncanonical DAG parents");
            }
            let id = node.id(pin)?;
            if id == pin || by_id.insert(id, node).is_some() {
                return Err("duplicate DAG node");
            }
        }
        let ids: Vec<_> = by_id.keys().collect();
        let message = serde_json::to_vec(&(domain, pin, ids)).map_err(|_| "invalid DAG batch")?;
        verify(key, &message, &self.signature)?;
        // Match Dag::ready_linearized, including its lexicographic tie break.
        let mut ready = BTreeSet::new();
        let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut degree = BTreeMap::new();
        for (id, node) in &by_id {
            if node.parents[0] == pin {
                ready.insert(id.clone());
                continue;
            }
            degree.insert(id.clone(), node.parents.len());
            for p in &node.parents {
                if !by_id.contains_key(p) {
                    return Err("missing DAG parent");
                }
                children.entry(p.clone()).or_default().push(id.clone());
            }
        }
        let mut out = Vec::with_capacity(by_id.len());
        while let Some(id) = ready.pop_first() {
            for child in children.remove(&id).unwrap_or_default() {
                let d = degree.get_mut(&child).ok_or("invalid DAG edge")?;
                *d = d.checked_sub(1).ok_or("invalid DAG degree")?;
                if *d == 0 {
                    ready.insert(child);
                }
            }
            let node = by_id.remove(&id).ok_or("missing DAG node")?;
            out.push((id, node));
        }
        if !by_id.is_empty() {
            return Err("cyclic DAG");
        }
        Ok(out)
    }
}
