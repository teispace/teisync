//! [`KeyDir`]: field keys as files in a directory, sealed under a master key.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use teisync_crypto::field::{unwrap_key, wrap_key};
use teisync_crypto::keys::Secret as Secret32;
use teisync_foundation::FieldKeyName;

use crate::{CipherError, CipherFuture, FieldCipher, NewKey};

/// Field keys in a directory: one file per key, sealed under a master key the operator holds elsewhere (an
/// environment variable, a secret mount).
///
/// ```text
/// <dir>/<tenant>/<last byte of the scope's id>/<scope code>-<scope id>-<generation>.key     the sealed key
///                                              …-<generation>.destroyed                     empty: it was destroyed
/// ```
///
/// - The directory must not be inside what backs the database up: a destroyed key has to be gone from the backups
///   too. Back it up on its own and keep those copies only as long as a destroyed key may linger.
/// - Every node needs the same directory: a shared volume with hard links (NFS has them). Without one, use a key
///   service.
/// - Losing the directory loses every encrypted field.
#[derive(Debug, Clone)]
pub struct KeyDir {
    inner: Arc<Inner>,
}

struct Inner {
    dir: PathBuf,
    master: Secret32,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyDir").field("dir", &self.dir).finish_non_exhaustive()
    }
}

impl KeyDir {
    /// Keys in `dir` (made if missing, readable by this user only), sealed under `master`: 32 random bytes.
    pub fn open(dir: impl Into<PathBuf>, master: Secret32) -> Result<Self, CipherError> {
        let dir = dir.into();
        make_dir(&dir).map_err(|e| io_error(&e))?;
        Ok(Self { inner: Arc::new(Inner { dir, master }) })
    }

    /// Runs `f` off the async threads: it syncs files to disk.
    fn blocking<T: Send + 'static>(
        &self,
        name: &FieldKeyName,
        f: impl FnOnce(&Inner, &FieldKeyName) -> Result<T, CipherError> + Send + 'static,
    ) -> CipherFuture<'static, T> {
        let (inner, name) = (self.inner.clone(), *name);
        Box::pin(async move {
            let run = tokio::task::spawn_blocking(move || f(&inner, &name));
            run.await.map_err(|_| CipherError::Unavailable("the key task stopped".into()))?
        })
    }
}

impl FieldCipher for KeyDir {
    fn create<'a>(&'a self, name: &'a FieldKeyName) -> CipherFuture<'a, NewKey> {
        self.blocking(name, |d, n| Ok(NewKey { secret: d.create(n)?, wrapped: Vec::new() }))
    }

    fn open<'a>(&'a self, name: &'a FieldKeyName, _wrapped: &'a [u8]) -> CipherFuture<'a, Secret32> {
        self.blocking(name, Inner::read)
    }

    fn destroy<'a>(&'a self, name: &'a FieldKeyName) -> CipherFuture<'a, ()> {
        self.blocking(name, Inner::destroy)
    }
}

impl Inner {
    /// The key's file and the mark left when it is destroyed.
    fn paths(&self, name: &FieldKeyName) -> (PathBuf, PathBuf) {
        let (code, id) = name.scope.to_parts();
        // Time-ordered ids share their first bytes, so the last one spreads them.
        let dir = self.dir.join(hex(name.tenant.as_bytes())).join(hex(&id[15..]));
        let file = format!("{code}-{}-{}", hex(&id), name.generation);
        (dir.join(format!("{file}.key")), dir.join(format!("{file}.destroyed")))
    }

    fn read(&self, name: &FieldKeyName) -> Result<Secret32, CipherError> {
        let (key, mark) = self.paths(name);
        // The mark first: a destroy that stopped halfway leaves both.
        if exists(&mark)? {
            return Err(CipherError::Destroyed);
        }
        match fs::read(&key) {
            Ok(sealed) => unwrap_key(&self.master, name, &sealed)
                .map_err(|_| CipherError::Refused("a key file doesn't open with this master key".into())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Destroyed between the two looks.
                Err(if exists(&mark)? { CipherError::Destroyed } else { CipherError::Missing })
            }
            Err(e) => Err(io_error(&e)),
        }
    }

    fn create(&self, name: &FieldKeyName) -> Result<Secret32, CipherError> {
        // Made already: by another node, or before a database write that failed.
        match self.read(name) {
            Err(CipherError::Missing) => {}
            found => return found,
        }
        let random = |_| CipherError::Unavailable("no randomness".into());
        let secret = Secret32::random().map_err(random)?;
        let sealed = wrap_key(&self.master, name, &secret).map_err(random)?;
        let (key, mark) = self.paths(name);
        let made = self.write_new(&key, &sealed).map_err(|e| io_error(&e))?;
        // A destroy that came meanwhile has left its mark and may have looked for the file before it was there.
        if exists(&mark)? {
            remove(&key).map_err(|e| io_error(&e))?;
            return Err(CipherError::Destroyed);
        }
        if made { Ok(secret) } else { self.read(name) }
    }

    fn destroy(&self, name: &FieldKeyName) -> Result<(), CipherError> {
        let (key, mark) = self.paths(name);
        let run = || {
            self.write_new(&mark, b"")?;
            remove(&key)
        };
        run().map_err(|e| io_error(&e))
    }

    /// Writes a whole new file that survives a crash, or leaves the one there (`false`).
    fn write_new(&self, path: &Path, bytes: &[u8]) -> io::Result<bool> {
        let Some(parent) = path.parent() else { return Err(io::ErrorKind::InvalidInput.into()) };
        make_dir(parent)?;
        let nonce = Secret32::random().map_err(|_| io::Error::other("no randomness"))?;
        let temp = parent.join(format!("{}.tmp", hex(&nonce.expose()[..16])));
        let written = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&temp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            // A link, unlike a rename, never replaces a file another node just made.
            match fs::hard_link(&temp, path) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(e),
            }
        })();
        let _ = fs::remove_file(&temp);
        let made = written?;
        // The file's name must be on disk too, up to the key directory itself.
        for dir in parent.ancestors().take_while(|d| d.starts_with(&self.dir)) {
            sync_dir(dir)?;
        }
        Ok(made)
    }
}

fn exists(path: &Path) -> Result<bool, CipherError> {
    path.try_exists().map_err(|e| io_error(&e))
}

/// Removes a file, for good once it returns; a missing one is fine.
fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => path.parent().map_or(Ok(()), sync_dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn make_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Directories are synced on Unix only; elsewhere the file system keeps its own order.
fn sync_dir(dir: &Path) -> io::Result<()> {
    if cfg!(unix) { File::open(dir)?.sync_all() } else { Ok(()) }
}

/// The error without the path, which names a tenant and a person.
fn io_error(e: &io::Error) -> CipherError {
    CipherError::Unavailable(format!("the key directory: {}", e.kind()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use teisync_foundation::{FieldKeyScope, SpaceId, TenantId};

    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("teisync-keys-{}", uuid::Uuid::new_v4())))
        }
        fn keys(&self, master: u8) -> KeyDir {
            KeyDir::open(&self.0, Secret32::from_bytes([master; 32])).unwrap()
        }
        fn files(&self) -> Vec<PathBuf> {
            fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
                for e in fs::read_dir(dir).unwrap() {
                    let path = e.unwrap().path();
                    if path.is_dir() { walk(&path, out) } else { out.push(path) }
                }
            }
            let mut out = Vec::new();
            walk(&self.0, &mut out);
            out
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn name(id: u8, generation: u32) -> FieldKeyName {
        FieldKeyName { tenant: TenantId::from_bytes([1; 16]), scope: FieldKeyScope::Subject([id; 16]), generation }
    }

    #[tokio::test]
    async fn a_key_is_kept_sealed_and_opens_again() {
        let temp = Temp::new();
        let made = temp.keys(1).create(&name(7, 1)).await.unwrap();
        assert!(made.wrapped.is_empty(), "the database keeps nothing");
        let again = temp.keys(1);
        assert_eq!(again.open(&name(7, 1), &[]).await.unwrap(), made.secret, "after a restart");
        assert_eq!(again.create(&name(7, 1)).await.unwrap().secret, made.secret, "made once");
        let other = again.create(&name(8, 1)).await.unwrap().secret;
        assert_ne!(other, made.secret);
        let space = FieldKeyName { scope: FieldKeyScope::Space(SpaceId::from_bytes([7; 16])), ..name(7, 1) };
        assert_ne!(again.create(&space).await.unwrap().secret, made.secret, "a space with a person's id");

        let files = temp.files();
        assert_eq!(files.len(), 3, "no temporary files left: {files:?}");
        for f in &files {
            let bytes = fs::read(f).unwrap();
            assert!(!bytes.windows(32).any(|w| w == made.secret.expose()), "sealed on disk");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(fs::metadata(f).unwrap().permissions().mode() & 0o077, 0, "for this user only");
            }
        }
        let wrong = temp.keys(2).open(&name(7, 1), &[]).await;
        assert!(matches!(wrong, Err(CipherError::Refused(_))), "another master key: {wrong:?}");
        assert!(!format!("{again:?}").contains("[1, 1"), "the master key is never printed");
    }

    #[tokio::test]
    async fn a_destroyed_key_never_comes_back() {
        let temp = Temp::new();
        let keys = temp.keys(1);
        keys.create(&name(7, 1)).await.unwrap();
        keys.create(&name(8, 1)).await.unwrap();
        assert_eq!(keys.open(&name(9, 1), &[]).await, Err(CipherError::Missing), "never made is not destroyed");

        keys.destroy(&name(7, 1)).await.unwrap();
        keys.destroy(&name(7, 1)).await.unwrap();
        assert_eq!(keys.open(&name(7, 1), &[]).await, Err(CipherError::Destroyed));
        assert_eq!(keys.create(&name(7, 1)).await.unwrap_err(), CipherError::Destroyed);
        assert!(keys.open(&name(8, 1), &[]).await.is_ok(), "the others stay");
        keys.create(&name(7, 2)).await.unwrap();
        // One never made is destroyed too: a server may be about to make it.
        keys.destroy(&name(9, 1)).await.unwrap();
        assert_eq!(keys.create(&name(9, 1)).await.unwrap_err(), CipherError::Destroyed);

        let left = temp.files();
        assert_eq!(left.iter().filter(|f| f.extension().is_some_and(|e| e == "key")).count(), 2, "{left:?}");
        // A destroy that stopped before removing the file still counts.
        let half = name(8, 1);
        let (_, mark) = keys.inner.paths(&half);
        fs::write(mark, b"").unwrap();
        assert_eq!(keys.open(&half, &[]).await, Err(CipherError::Destroyed));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_servers_agree_on_one_key() {
        let temp = Temp::new();
        let nodes: Vec<KeyDir> = (0..8).map(|_| temp.keys(1)).collect();
        for round in 1..=20 {
            let n = name(3, round);
            let tasks: Vec<_> = nodes
                .iter()
                .cloned()
                .map(|k| tokio::spawn(async move { k.create(&n).await.map(|k| k.secret) }))
                .collect();
            let mut got = Vec::new();
            for t in tasks {
                got.push(t.await.unwrap().unwrap());
            }
            assert!(got.iter().all(|s| *s == got[0]), "round {round}");
        }
        // Destroyed while it is being made: whoever wins, it ends destroyed.
        for round in 100..=120 {
            let n = name(3, round);
            let (a, b) = (nodes[0].clone(), nodes[1].clone());
            let made = tokio::spawn(async move { a.create(&n).await.map(|_| ()) });
            let gone = tokio::spawn(async move { b.destroy(&n).await });
            gone.await.unwrap().unwrap();
            let _ = made.await.unwrap();
            assert_eq!(nodes[2].open(&n, &[]).await, Err(CipherError::Destroyed), "round {round}");
            assert!(!nodes[2].inner.paths(&n).0.exists(), "round {round}: no key file left");
        }
    }
}
