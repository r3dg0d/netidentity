//! Documented exit codes (see README).
pub const SUCCESS: i32 = 0;
pub const GENERAL_ERROR: i32 = 1;
pub const USAGE_OR_DEPENDENCY: i32 = 2;
pub const REFUSED: i32 = 3;
pub const CHANGES_FOUND: i32 = 4;
pub const NOT_FOUND: i32 = 5;
pub const INTERRUPTED: i32 = 130;

/// Errors that map to a specific exit code.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Dependency(String),
    #[error("{0}")]
    Usage(String),
}

impl AppError {
    pub fn code(&self) -> (i32, &'static str) {
        match self {
            AppError::NotFound(_) => (NOT_FOUND, "not_found"),
            AppError::Refused(_) => (REFUSED, "refused"),
            AppError::Dependency(_) => (USAGE_OR_DEPENDENCY, "dependency_missing"),
            AppError::Usage(_) => (USAGE_OR_DEPENDENCY, "usage"),
        }
    }
}
