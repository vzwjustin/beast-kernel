//! The dependency graph of the `spawn_agent` calls of one model turn.
//!
//! A call may carry an `id` and an `after` list of the ids of other calls of
//! the same turn. This module decides, from those labels alone, which calls
//! are refused (duplicate id, unknown id, a call that waits for itself, a
//! cycle, or a call that depends on a refused call) and how the rest are
//! levelled into waves. It starts nothing and touches no file.

use std::collections::{HashMap, VecDeque};

/// The most characters of an `id`.
pub(crate) const MAX_LABEL: usize = 32;

/// Whether `text` may be an `id`: 1 to 32 letters, digits, `-` or `_`.
pub(crate) fn valid_label(text: &str) -> bool {
    !text.is_empty()
        && text.chars().count() <= MAX_LABEL
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// One call of the turn, as the graph sees it.
pub(crate) struct Node {
    pub label: Option<String>,
    pub after: Vec<String>,
    /// Why the call is already refused for a reason unrelated to the graph, or
    /// that it was never part of the batch. Such a node can still be named by
    /// another call's `after`, which is then refused too.
    pub refused: Option<String>,
}

struct Refusal {
    /// The first reason in the chain, without the calls that passed it on.
    root: String,
    message: String,
}

pub(crate) struct Graph {
    labels: Vec<Option<String>>,
    deps: Vec<Vec<usize>>,
    refusal: Vec<Option<Refusal>>,
}

impl Graph {
    /// Check the labels of `nodes` and refuse what cannot run. A node that is
    /// refused first keeps its first reason.
    pub(crate) fn build(nodes: &[Node]) -> Self {
        let n = nodes.len();
        let mut graph = Self {
            labels: nodes.iter().map(|node| node.label.clone()).collect(),
            deps: vec![Vec::new(); n],
            refusal: nodes
                .iter()
                .map(|node| {
                    node.refused.clone().map(|text| Refusal { root: text.clone(), message: text })
                })
                .collect(),
        };
        let mut holders: HashMap<&str, Vec<usize>> = HashMap::new();
        for (at, node) in nodes.iter().enumerate() {
            if let Some(label) = &node.label {
                holders.entry(label.as_str()).or_default().push(at);
            }
        }
        for (label, at) in &holders {
            if at.len() > 1 {
                for &i in at {
                    graph.refuse(
                        i,
                        format!(
                            "the id `{label}` is used by more than one spawn_agent call of this \
                             turn, so no call can wait for it"
                        ),
                    );
                }
            }
        }
        let mut known: Vec<&str> = holders.keys().copied().collect();
        known.sort_unstable();
        for (i, node) in nodes.iter().enumerate() {
            let mut resolved: Vec<usize> = Vec::new();
            for name in &node.after {
                if graph.refusal[i].is_some() {
                    break;
                }
                if node.label.as_deref() == Some(name.as_str()) {
                    graph.refuse(i, format!("it names itself (`{name}`) in after"));
                    break;
                }
                match holders.get(name.as_str()) {
                    None => {
                        let ids = if known.is_empty() {
                            "no call of this turn has an id".to_string()
                        } else {
                            format!("ids of this turn: {}", known.join(", "))
                        };
                        graph.refuse(
                            i,
                            format!("after names `{name}`, which is not the id of a call of this turn ({ids})"),
                        );
                    }
                    Some(at) => {
                        if !resolved.contains(&at[0]) {
                            resolved.push(at[0]);
                        }
                    }
                }
            }
            if graph.refusal[i].is_none() {
                graph.deps[i] = resolved;
            }
        }
        let alive: Vec<bool> = graph.refusal.iter().map(Option::is_none).collect();
        let cycles: Vec<(usize, Vec<usize>)> = (0..n)
            .filter(|&i| alive[i])
            .filter_map(|i| cycle_through(i, &graph.deps, &alive).map(|cycle| (i, cycle)))
            .collect();
        for (i, cycle) in cycles {
            let mut names: Vec<&str> =
                cycle.iter().map(|&c| graph.labels[c].as_deref().unwrap_or("?")).collect();
            names.push(names[0]);
            graph.refuse(i, format!("it is on a dependency cycle: {}", names.join(" -> ")));
        }
        graph.propagate();
        graph
    }

    /// Refuse node `i` for `reason` unless it is refused already, and refuse
    /// what depends on it.
    pub(crate) fn refuse(&mut self, i: usize, reason: String) {
        if self.refusal[i].is_none() {
            self.refusal[i] = Some(Refusal { root: reason.clone(), message: reason });
            self.propagate();
        }
    }

    fn propagate(&mut self) {
        loop {
            let mut changed = false;
            for i in 0..self.refusal.len() {
                if self.refusal[i].is_some() {
                    continue;
                }
                let blocker = self.deps[i].iter().find_map(|&d| {
                    self.refusal[d].as_ref().map(|refusal| (d, refusal.root.clone()))
                });
                if let Some((d, root)) = blocker {
                    let label = self.labels[d].as_deref().unwrap_or("?");
                    let message = format!("it depends on `{label}`, which was refused: {root}");
                    self.refusal[i] = Some(Refusal { root, message });
                    changed = true;
                }
            }
            if !changed {
                return;
            }
        }
    }

    /// Why node `i` is refused, or `None` when it may run.
    pub(crate) fn refusal(&self, i: usize) -> Option<&str> {
        self.refusal[i].as_ref().map(|refusal| refusal.message.as_str())
    }

    /// The nodes `i` waits for directly.
    pub(crate) fn deps(&self, i: usize) -> &[usize] {
        &self.deps[i]
    }

    /// The nodes that may run, levelled: wave 0 waits for nothing, and wave k
    /// waits only for earlier waves. Each wave is in node order.
    pub(crate) fn waves(&self) -> Vec<Vec<usize>> {
        let n = self.deps.len();
        let mut level: Vec<Option<usize>> = vec![None; n];
        let mut left: Vec<usize> = (0..n).filter(|&i| self.refusal[i].is_none()).collect();
        while !left.is_empty() {
            let before = left.len();
            left.retain(|&i| {
                let below: Option<Vec<usize>> = self.deps[i].iter().map(|&d| level[d]).collect();
                match below {
                    Some(levels) => {
                        level[i] = Some(levels.into_iter().max().map_or(0, |top| top + 1));
                        false
                    }
                    None => true,
                }
            });
            // Nothing placed means a cycle, which `build` refused: stop anyway.
            if left.len() == before {
                break;
            }
        }
        let top = level.iter().flatten().max().copied();
        let mut waves = vec![Vec::new(); top.map_or(0, |top| top + 1)];
        for (i, at) in level.iter().enumerate() {
            if let Some(at) = at {
                waves[*at].push(i);
            }
        }
        waves
    }
}

/// The shortest cycle through `i` over the nodes that are `alive`, starting
/// at its lowest-numbered member, or `None`.
fn cycle_through(i: usize, deps: &[Vec<usize>], alive: &[bool]) -> Option<Vec<usize>> {
    let mut previous: Vec<Option<usize>> = vec![None; deps.len()];
    let mut seen = vec![false; deps.len()];
    let mut queue = VecDeque::new();
    for &d in &deps[i] {
        if alive[d] && !seen[d] {
            seen[d] = true;
            previous[d] = Some(i);
            queue.push_back(d);
        }
    }
    while let Some(at) = queue.pop_front() {
        if deps[at].contains(&i) {
            let mut path = vec![at];
            let mut current = at;
            while let Some(before) = previous[current] {
                if before == i {
                    break;
                }
                path.push(before);
                current = before;
            }
            path.push(i);
            path.reverse();
            let first = path.iter().enumerate().min_by_key(|(_, node)| **node).map_or(0, |p| p.0);
            path.rotate_left(first);
            return Some(path);
        }
        for &d in &deps[at] {
            if alive[d] && !seen[d] {
                seen[d] = true;
                previous[d] = Some(at);
                queue.push_back(d);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(label: Option<&str>, after: &[&str]) -> Node {
        Node {
            label: label.map(str::to_string),
            after: after.iter().map(|a| (*a).to_string()).collect(),
            refused: None,
        }
    }

    #[test]
    fn an_id_is_short_and_plain() {
        for good in ["a", "step-1", "A_b", &"x".repeat(32)] {
            assert!(valid_label(good), "{good}");
        }
        for bad in ["", "a b", "a.b", "é", &"x".repeat(33), "a/b"] {
            assert!(!valid_label(bad), "{bad}");
        }
    }

    #[test]
    fn duplicates_unknowns_and_self_waits_are_refused_and_name_the_problem() {
        let graph = Graph::build(&[
            node(Some("a"), &[]),
            node(Some("a"), &[]),
            node(Some("b"), &["zzz"]),
            node(Some("c"), &["c"]),
            node(None, &["a"]),
            node(Some("ok"), &[]),
        ]);
        assert!(graph.refusal(0).unwrap().contains("more than one"));
        assert!(graph.refusal(1).unwrap().contains("more than one"));
        assert!(graph.refusal(2).unwrap().contains("`zzz`"));
        assert!(graph.refusal(2).unwrap().contains("ids of this turn"));
        assert!(graph.refusal(3).unwrap().contains("itself"));
        assert!(graph.refusal(4).unwrap().contains("depends on `a`"));
        assert_eq!(graph.refusal(5), None);
    }

    #[test]
    fn every_call_on_a_cycle_is_refused_with_the_cycle_named_and_dependents_follow() {
        let graph = Graph::build(&[
            node(Some("a"), &["b"]),
            node(Some("b"), &["a"]),
            node(Some("c"), &["b"]),
            node(Some("d"), &[]),
        ]);
        assert!(graph.refusal(0).unwrap().contains("a -> b -> a"), "{:?}", graph.refusal(0));
        assert!(graph.refusal(1).unwrap().contains("a -> b -> a"), "{:?}", graph.refusal(1));
        let third = graph.refusal(2).unwrap();
        assert!(third.contains("depends on `b`") && third.contains("a -> b -> a"), "{third}");
        assert_eq!(graph.refusal(3), None);
        assert_eq!(graph.waves(), vec![vec![3]]);
    }

    #[test]
    fn a_diamond_is_three_waves_and_a_call_may_wait_for_a_later_one() {
        // d waits for b and c, which wait for a; a is last in call order.
        let graph = Graph::build(&[
            node(Some("d"), &["b", "c"]),
            node(Some("b"), &["a"]),
            node(Some("c"), &["a"]),
            node(Some("a"), &[]),
            node(None, &[]),
        ]);
        assert_eq!(graph.waves(), vec![vec![3, 4], vec![1, 2], vec![0]]);
        assert_eq!(graph.deps(0), &[1, 2]);
    }

    #[test]
    fn a_node_refused_later_takes_its_dependents_with_it() {
        let mut graph =
            Graph::build(&[node(Some("a"), &[]), node(Some("b"), &["a"]), node(Some("c"), &["b"])]);
        assert_eq!(graph.waves().len(), 3);
        graph.refuse(0, "no budget".into());
        assert!(graph.refusal(2).unwrap().contains("no budget"));
        assert!(graph.waves().is_empty());
        // A pre-refused node can still be named.
        let named = Graph::build(&[
            Node { label: Some("x".into()), after: Vec::new(), refused: Some("hook".into()) },
            node(None, &["x"]),
        ]);
        assert!(named.refusal(1).unwrap().contains("hook"));
    }
}
