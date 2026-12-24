use thiserror::Error;

#[derive(Debug, Error)]
pub enum OpError {
    #[error("invalid secret key: {0}")]
    InvalidSecretKey(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("srp error: {0}")]
    Srp(String),

    #[error("keyset error: {0}")]
    Keyset(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("vault locked")]
    Locked,

    #[error("not found: {0}")]
    NotFound(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),
}

pub type Result<T> = std::result::Result<T, OpError>;
