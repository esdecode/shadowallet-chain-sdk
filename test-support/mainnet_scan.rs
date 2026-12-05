//! The literal-URL extractor `network_isolation.rs` runs over every test source in this repository, pulled out
//! so other tests can run the exact same detector over a sample snippet (e.g. to prove it would catch a bypass
//! attempt) without duplicating the logic.
#![allow(dead_code)]

/// URLs named by a scheme literal on this source line (`http://...`, `wss://...`, ...). Skips a bare scheme and a
/// template (`http://{host}`, `http://$HOST`), which name no service.
pub fn urls(line: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for scheme in [
        "http://",
        "https://",
        "ws://",
        "wss://",
        "ssl://",
        "tcp://",
        "electrum://",
    ] {
        for (at, _) in line.match_indices(scheme) {
            let rest = &line[at..];
            let end = rest
                .find(['"', '\'', ' ', '`', ')', ',', ';', '<', '>'])
                .unwrap_or(rest.len());
            if end > scheme.len() && !rest[scheme.len()..end].starts_with(['{', '$']) {
                found.push(&rest[..end]);
            }
        }
    }
    found
}
