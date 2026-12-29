//! How a network policy's `hosts` and `paths` entries match a connection or a
//! request. One definition, read by BLAST and by the control plane's own workers, so a
//! policy matches the same names and paths wherever its VM runs.

mod host;
mod path;
pub mod template;

pub use host::{
    canonical_host, is_any_depth, is_wildcard, readable, spans_a_top_level_domain, written,
    HostPattern,
};
pub use path::{canonical_path, is_path_wildcard, path_rule_matches, Unreadable};

/// How a VM's rules read a bare host or path, and a `*.` host. The default is
/// how a release before exact matching read them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MatchReading {
    /// A host not led by `*.` and a path not ending `/*` take in only
    /// themselves; otherwise each also takes in every name or path below it.
    pub exact: bool,
    /// `*.x` takes in every name under `x`, at any depth; otherwise the names
    /// one label under it.
    pub any_depth_wildcards: bool,
}

impl MatchReading {
    /// Both on.
    pub const EXACT: Self = Self {
        exact: true,
        any_depth_wildcards: true,
    };
}
