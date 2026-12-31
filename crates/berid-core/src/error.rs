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
    #[error("there is no such chat")]
    UnknownChat,
    #[error("only the person who made the group can do this")]
    NotAdmin,
    #[error("a group needs 1 to {0} other people")]
    RoomSize(usize),
    #[error("the file is empty or larger than {0} MB")]
    FileSize(usize),
    #[error("this file has not arrived completely")]
    FileMissing,
    #[error("this is not a berid backup")]
    BadBackup,
    #[error("you are no longer in this chat")]
    Left,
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

impl Error {
    /// A short name that does not change, for programs that translate messages.
    pub fn code(&self) -> &'static str {
        match self {
            Error::BadAddress(_) => "bad_address",
            Error::NoIdentity => "no_identity",
            Error::IdentityExists => "identity_exists",
            Error::Unlock => "unlock",
            Error::UnknownContact(_) => "unknown_contact",
            Error::NameTaken(_) => "name_taken",
            Error::BadName => "bad_name",
            Error::UnknownChat => "unknown_chat",
            Error::NotAdmin => "not_admin",
            Error::RoomSize(_) => "room_size",
            Error::FileSize(_) => "file_size",
            Error::FileMissing => "file_missing",
            Error::BadBackup => "bad_backup",
            Error::Left => "left",
            Error::SelfMessage => "self_message",
            Error::MessageSize(_) => "message_size",
            Error::BadRelay(_) => "bad_relay",
            Error::NotRegistered => "not_registered",
            Error::Relay { status: 429, .. } => "slow_down",
            Error::Relay { status: 507, .. } => "mailbox_full",
            Error::Relay { .. } => "relay",
            Error::Network(_) => "network",
            Error::Intercepted(_) => "intercepted",
            Error::KeyMismatch => "key_mismatch",
            Error::Mls(_) => "mls",
            Error::Io(_) => "io",
            Error::Data(_) => "data",
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn mls<E: std::fmt::Display>(e: E) -> Error {
    Error::Mls(e.to_string())
}

pub(crate) fn data<E: std::fmt::Display>(e: E) -> Error {
    Error::Data(e.to_string())
}
