/// Everything that can go wrong inside the core.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a valid berid address: {0}")]
    BadAddress(String),
    #[error("no identity here yet, run `berid init` first")]
    NoIdentity,
    #[error("an identity already exists in this folder")]
    IdentityExists,
    #[error("wrong passphrase, or the data file is damaged")]
    Unlock,
    #[error("unknown contact: {0}")]
    UnknownContact(String),
    #[error("the name \"{0}\" already belongs to another contact")]
    NameTaken(String),
    #[error("not a valid contact name: use 1-40 characters, without control characters")]
    BadName,
    #[error("you cannot message your own address")]
    SelfMessage,
    #[error("message is empty or too long (the limit is {0} bytes)")]
    MessageSize(usize),
    #[error("not a valid relay address: {0}")]
    BadRelay(String),
    #[error("this address is not registered on the relay")]
    NotRegistered,
    #[error("the relay refused the request ({status}): {message}")]
    Relay { status: u16, message: String },
    #[error("connection failed: {0}")]
    Network(String),
    #[error(
        "somebody on the way tried to open the encrypted connection to {0} and was refused. \
         This is usually a company proxy or a virus scanner"
    )]
    Intercepted(String),
    #[error("the relay returned a key that does not belong to this address")]
    KeyMismatch,
    #[error("encryption error: {0}")]
    Mls(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("damaged data: {0}")]
    Data(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn mls<E: std::fmt::Display>(e: E) -> Error {
    Error::Mls(e.to_string())
}

pub(crate) fn data<E: std::fmt::Display>(e: E) -> Error {
    Error::Data(e.to_string())
}
