use crate::model::{SectionState, SectionStatus};
use std::fs;

pub fn collect() -> (Option<String>, SectionStatus) {
    for p in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(h) = fs::read_to_string(p) {
            let h = h.trim();
            if !h.is_empty() {
                return (Some(h.to_string()), SectionStatus::ok(p));
            }
        }
    }
    (
        None,
        SectionStatus::with(
            SectionState::Unavailable,
            "/proc/sys/kernel/hostname; /etc/hostname",
            "hostname not readable",
        ),
    )
}
