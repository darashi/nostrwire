use nostrwire::{AuthEvent, Event, Filter, KindClass};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::Arc;

fn matches_search(query: &str, content: &str) -> bool {
    let content = content.to_lowercase();
    query.split_whitespace().all(|term| {
        term.split_once(':')
            .is_some_and(|(key, value)| !key.is_empty() && !value.is_empty())
            || content.contains(&term.to_lowercase())
    })
}

// Filter::matches checks the NIP-01 conditions; this relay adds NIP-50 search.
pub(super) fn matches(filter: &Filter, event: &Event) -> bool {
    filter.matches(event)
        && filter
            .search
            .as_ref()
            .is_none_or(|query| matches_search(query, &event.content))
}

fn address(event: &Event) -> Option<(u16, &[u8; 32], &str)> {
    let identifier = match KindClass::of(event.kind) {
        KindClass::Replaceable => "",
        KindClass::Addressable => event
            .tags
            .iter()
            .find(|tag| tag.name() == "d")
            .and_then(|tag| tag.values().first())
            .map_or("", String::as_str),
        _ => return None,
    };
    Some((event.kind, &event.pubkey, identifier))
}

fn newest_first(event: &Event) -> (Reverse<i64>, [u8; 32]) {
    (Reverse(event.created_at), event.id)
}

#[derive(Default)]
pub(super) struct Store {
    events: HashMap<[u8; 32], Arc<Event>>,
}

impl Store {
    // Insert a verified event. Return an OK reply reason for duplicates or stale events.
    pub(super) fn insert(&mut self, event: &Arc<Event>) -> Result<(), (bool, &'static str)> {
        if event.kind == AuthEvent::KIND {
            return Err((false, "blocked: authentication events cannot be published"));
        }
        if self.events.contains_key(&event.id) {
            return Err((true, "duplicate: already stored"));
        }
        if let Some(key) = address(event)
            && let Some(old) = self.events.values().find(|old| address(old) == Some(key))
        {
            if newest_first(event) >= newest_first(old) {
                return Err((false, "invalid: a newer event is already stored"));
            }
            let old_id = old.id;
            self.events.remove(&old_id);
        }
        if KindClass::of(event.kind) != KindClass::Ephemeral {
            self.events.insert(event.id, Arc::clone(event));
        }
        Ok(())
    }

    pub(super) fn count(&self, filters: &[Filter]) -> u64 {
        self.events
            .values()
            .filter(|event| filters.iter().any(|filter| matches(filter, event)))
            .count() as u64
    }

    pub(super) fn history(&self, filters: &[Filter]) -> Vec<&Arc<Event>> {
        let mut remaining: Vec<_> = filters
            .iter()
            .map(|f| f.limit.unwrap_or(u64::MAX))
            .collect();
        if remaining.iter().all(|&count| count == 0) {
            return Vec::new();
        }
        let mut events: Vec<_> = self.events.values().collect();
        events.sort_unstable_by_key(|event| newest_first(event));
        let mut history = Vec::new();
        for event in events {
            let mut matched = false;
            for (filter, count) in filters.iter().zip(&mut remaining) {
                if *count > 0 && matches(filter, event) {
                    *count -= 1;
                    matched = true;
                }
            }
            if matched {
                history.push(event);
            }
            if remaining.iter().all(|&count| count == 0) {
                break;
            }
        }
        history
    }
}
