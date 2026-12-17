use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ForeignKeyEdge {
    pub from_table: String,
    pub from_column: String,
    pub to_table: String,
    pub to_column: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SchemaGraph {
    pub tables: BTreeMap<String, TableSchema>,
    pub edges: Vec<ForeignKeyEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<ColumnInfo>,
    pub primary_keys: Vec<String>,
    pub row_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnInfo {
    pub name: String,
    pub col_type: String,
    pub not_null: bool,
    pub is_pk: bool,
}

impl SchemaGraph {
    /// Returns a topological order (parents before children) using Kahn's algorithm.
    /// Any remaining tables in cycles are appended deterministically.
    pub fn topological_order(&self) -> Vec<String> {
        let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
        let mut children: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for name in self.tables.keys() {
            in_degree.insert(name.clone(), 0);
            children.insert(name.clone(), BTreeSet::new());
        }

        for edge in &self.edges {
            if edge.from_table == edge.to_table {
                continue; // ignore self-loop for topological rank
            }
            if in_degree.contains_key(&edge.from_table)
                && in_degree.contains_key(&edge.to_table)
                && children
                    .get_mut(&edge.to_table)
                    .unwrap()
                    .insert(edge.from_table.clone())
            {
                *in_degree.get_mut(&edge.from_table).unwrap() += 1;
            }
        }

        let mut queue: VecDeque<String> = in_degree
            .iter()
            .filter(|(_, &deg)| deg == 0)
            .map(|(k, _)| k.clone())
            .collect();

        let mut order = Vec::new();
        let mut visited = BTreeSet::new();

        while let Some(node) = queue.pop_front() {
            if !visited.insert(node.clone()) {
                continue;
            }
            order.push(node.clone());
            if let Some(ch) = children.get(&node) {
                for c in ch {
                    let deg = in_degree.get_mut(c).unwrap();
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push_back(c.clone());
                    }
                }
            }
        }

        // Append any cyclic tables deterministically
        for name in self.tables.keys() {
            if !visited.contains(name) {
                order.push(name.clone());
            }
        }

        order
    }

    pub fn has_cycles(&self) -> bool {
        let mut in_degree: HashMap<String, usize> = HashMap::new();
        let mut children: HashMap<String, BTreeSet<String>> = HashMap::new();
        for name in self.tables.keys() {
            in_degree.insert(name.clone(), 0);
            children.insert(name.clone(), BTreeSet::new());
        }
        for edge in &self.edges {
            if edge.from_table == edge.to_table {
                return true;
            }
            if in_degree.contains_key(&edge.from_table)
                && in_degree.contains_key(&edge.to_table)
                && children
                    .get_mut(&edge.to_table)
                    .unwrap()
                    .insert(edge.from_table.clone())
            {
                *in_degree.get_mut(&edge.from_table).unwrap() += 1;
            }
        }
        let mut q: VecDeque<String> = in_degree
            .iter()
            .filter(|(_, &d)| d == 0)
            .map(|(k, _)| k.clone())
            .collect();
        let mut count = 0usize;
        while let Some(n) = q.pop_front() {
            count += 1;
            if let Some(ch) = children.get(&n) {
                for c in ch {
                    let d = in_degree.get_mut(c).unwrap();
                    *d -= 1;
                    if *d == 0 {
                        q.push_back(c.clone());
                    }
                }
            }
        }
        count < self.tables.len()
    }

    pub fn to_mermaid(&self) -> String {
        let mut out = String::from("erDiagram\n");
        for edge in &self.edges {
            out.push_str(&format!(
                "    {} ||--o{{ {} : \"{}\" \n",
                edge.to_table, edge.from_table, edge.from_column
            ));
        }
        for name in self.tables.keys() {
            let referenced = self
                .edges
                .iter()
                .any(|e| &e.from_table == name || &e.to_table == name);
            if !referenced {
                out.push_str(&format!(
                    "    {} {{\n        int standalone\n    }}\n",
                    name
                ));
            }
        }
        out
    }

    pub fn to_dot(&self) -> String {
        let mut out = String::from(
            "digraph VeilSeedSchema {\n  rankdir=LR;\n  node [shape=box, style=rounded];\n",
        );
        for (name, schema) in &self.tables {
            out.push_str(&format!(
                "  \"{}\" [label=\"{}\\n({} rows, {} cols)\"];\n",
                name,
                name,
                schema.row_count,
                schema.columns.len()
            ));
        }
        for edge in &self.edges {
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{} -> {}\"];\n",
                edge.from_table, edge.to_table, edge.from_column, edge.to_column
            ));
        }
        out.push_str("}\n");
        out
    }
}

/// Deterministic seeded SplitMix64 index sampler shared across SQLite, SQL dump, CSV, and JSONL.
pub fn deterministic_sample_indices(len: usize, target: usize, seed: u64) -> Vec<usize> {
    if target >= len {
        return (0..len).collect();
    }
    if target == 0 {
        return Vec::new();
    }
    let mut scored: Vec<(u64, usize)> = (0..len)
        .map(|idx| {
            let mut x = (idx as u64) ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^= x >> 31;
            (x, idx)
        })
        .collect();
    scored.sort_by_key(|(h, _)| *h);
    scored
        .into_iter()
        .take(target)
        .map(|(_, idx)| idx)
        .collect()
}
