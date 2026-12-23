//! Error type for the vendored unwolf modules. Upstream derives
//! this with thiserror; the fathom port writes the Display and
//! Error impls by hand (this tree carries no thiserror) with the
//! same variants and the same message strings.

use std::fmt;
use std::path::{Path, PathBuf};

/// Errors returned by the library.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The archive structure is inconsistent. With a plaintext DXA v8 header
    /// this is also how a wrong key shows up.
    Format(String),

    NotDxArchive,

    Unsupported(String),

    NoMatchingMode(PathBuf),

    Config {
        path: PathBuf,
        message: String,
    },

    UnsafePath(String),

    Game(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Error::Format(message) => write!(f, "invalid archive data: {message}"),
            Error::NotDxArchive => write!(f, "not a DX archive"),
            Error::Unsupported(message) => write!(f, "unsupported: {message}"),
            Error::NoMatchingMode(path) => {
                write!(f, "no decryption mode matches {}", path.display())
            }
            Error::Config { path, message } => {
                write!(f, "configuration file {}: {message}", path.display())
            }
            Error::UnsafePath(path) => write!(f, "unsafe path in archive: {path:?}"),
            Error::Game(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn format(msg: impl Into<String>) -> Self {
        Self::Format(msg.into())
    }

    pub(crate) fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}

/// Attach a path to I/O errors.
pub(crate) trait IoContext<T> {
    fn at(self, path: impl AsRef<Path>) -> Result<T>;
}

impl<T> IoContext<T> for std::io::Result<T> {
    fn at(self, path: impl AsRef<Path>) -> Result<T> {
        self.map_err(|e| Error::io(path, e))
    }
}
