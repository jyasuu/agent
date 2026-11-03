//! First stage of event filtering: deterministic rules the owner writes, applied before any model
//! sees an event. Cheap, predictable and auditable. The second stage (semantic judgment) belongs to
//! the Router and only ever sees events that got past this one.
use crate::config::{FilterAction, FilterRule};
use crate::store::EventMeta;

/// The rule id recorded when no rule matched.
pub const DEFAULT_RULE: &str = "(default)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The matching rule, or `DEFAULT_RULE`.
    pub rule: String,
    pub action: FilterAction,
}

/// First match wins. An event that matches nothing is admitted as `explicit_only`, the most
/// conservative way to treat it, so a missing rule can never make the agent more eager.
pub fn decide(rules: &[FilterRule], source: &str, meta: &EventMeta) -> Decision {
    for r in rules {
        if matches(r, source, meta) {
            return Decision { rule: r.id.clone(), action: r.action };
        }
    }
    Decision { rule: DEFAULT_RULE.to_string(), action: FilterAction::ExplicitOnly }
}

fn matches(r: &FilterRule, source: &str, meta: &EventMeta) -> bool {
    if r.source.as_deref().is_some_and(|s| s != source) {
        return false;
    }
    if let Some(k) = r.kind.as_deref() {
        if meta.kind.as_deref() != Some(k) {
            return false;
        }
    }
    if !r.senders.is_empty() {
        match meta.sender.as_deref() {
            Some(s) if r.senders.iter().any(|a| a == s) => {}
            _ => return false,
        }
    }
    if let Some(p) = r.thread_prefix.as_deref() {
        // `meta.thread` is what the source sent, before the core adds the source name.
        if !meta.thread.as_deref().is_some_and(|t| t.starts_with(p)) {
            return false;
        }
    }
    true
}
