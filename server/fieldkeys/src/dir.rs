//! [`KeyDir`]: field keys as files in a directory, sealed under a master key or by a key service.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use teisync_crypto::field::{unwrap_key, wrap_key};
use teisync_crypto::keys::Secret as Secret32;
use teisync_foundation::FieldKeyName;

use crate::{CipherError, CipherFuture, FieldCipher, NewKey, hex};

/// What seals the keys in a [`KeyDir`].
pub trait Sealer: Send + Sync + std::fmt::Debug {
    /// Seals `key`, the secret of the field key `name`, so that it opens only as `name`.
    fn seal<'a>(&'a self, name: &'a FieldKeyName, key: &'a Secret32) -> CipherFuture<'a, Vec<u8>>;

    /// Opens what [`Sealer::seal`] sealed for the same name. An error is never taken for a destroyed key.
    fn open<'a>(&'a self, name: &'a FieldKeyName, sealed: &'a [u8]) -> CipherFuture<'a, Secret32>;
}

/// A master key the server holds: 32 random bytes the operator keeps elsewhere (an environment variable, a secret
/// mount).
pub struct MasterKey(Secret32);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(…)")
    }
}

impl MasterKey {
    /// The key.
    pub const fn new(key: Secret32) -> Self {
        Self(key)
    }
}

impl Sealer for MasterKey {
    fn seal<'a>(&'a self, name: &'a FieldKeyName, key: &'a Secret32) -> CipherFuture<'a, Vec<u8>> {
        let sealed = wrap_key(&self.0, name, key).map_err(|_| CipherError::Unavailable("no randomness".into()));
        Box::pin(async move { sealed })
    }

    fn open<'a>(&'a self, name: &'a FieldKeyName, sealed: &'a [u8]) -> CipherFuture<'a, Secret32> {
        let key = unwrap_key(&self.0, name, sealed)
            .map_err(|_| CipherError::Refused("a key file doesn't open with this master key".into()));
        Box::pin(async move { key })
    }
}

/// Field keys in a directory: one file per key, sealed under a [`MasterKey`] or by a key service
/// ([`crate::AwsKms`]).
///
/// ```text
/// <dir>/teisync-field-keys                                                              marks a key directory
/// <dir>/<tenant>/<last byte of the scope's id>/<scope code>-<scope id>-<generation>.key     the sealed key
///                                              …-<generation>.destroyed                     empty: it was destroyed
/// ```
///
/// - One directory per sync database: a destroy for one would reach the other's data.
/// - The directory must not be inside what backs the database up: a destroyed key has to be gone from the backups
///   too. Back it up on its own and keep those copies only as long as a destroyed key may linger.
/// - Every node needs the same directory: a shared volume with hard links (NFS has them). Without one, use a key
///   service.
/// - Losing the directory loses every encrypted field.
#[derive(Debug, Clone)]
pub struct KeyDir {
    inner: Arc<Inner>,
    sealer: Arc<dyn Sealer>,
}

/// The files, whatever sealed them.
#[derive(Debug)]
struct Inner {
    dir: PathBuf,
}

/// The file that marks a key directory. When it is gone (an unmounted volume), nothing is read, made or destroyed.
const MARKER: &str = "teisync-field-keys";

impl KeyDir {
    /// Keys in `dir`, sealed under `master`: 32 random bytes. The directory must have been set up
    /// ([`KeyDir::set_up`]): an empty one may be the mount point of a volume that isn't there.
    pub fn open(dir: impl Into<PathBuf>, master: Secret32) -> Result<Self, CipherError> {
        Self::open_sealed_by(dir, Arc::new(MasterKey::new(master)))
    }

    /// [`KeyDir::open`], with keys sealed by `sealer`.
    pub fn open_sealed_by(dir: impl Into<PathBuf>, sealer: Arc<dyn Sealer>) -> Result<Self, CipherError> {
        let inner = Inner { dir: dir.into() };
        if !exists(&inner.dir.join(MARKER))? {
            return Err(CipherError::Refused("the directory isn't a key directory, or its volume isn't there".into()));
        }
        Ok(Self { inner: Arc::new(inner), sealer })
    }

    /// [`KeyDir::open`], setting a missing or empty directory up first (readable by this user only). Only for a
    /// database that has no keys yet: anywhere else an empty directory is the wrong one. One that holds anything but
    /// key files is refused.
    pub fn set_up(dir: impl Into<PathBuf>, master: Secret32) -> Result<Self, CipherError> {
        Self::set_up_sealed_by(dir, Arc::new(MasterKey::new(master)))
    }

    /// [`KeyDir::set_up`], with keys sealed by `sealer`.
    pub fn set_up_sealed_by(dir: impl Into<PathBuf>, sealer: Arc<dyn Sealer>) -> Result<Self, CipherError> {
        let inner = Inner { dir: dir.into() };
        let marker = inner.dir.join(MARKER);
        let set_up = || {
            make_dir(&inner.dir)?;
            if marker.try_exists()? {
                return Ok(true);
            }
            for entry in fs::read_dir(&inner.dir)? {
                let name = entry?.file_name();
                let name = name.to_string_lossy();
                // A new file system's own; another node setting up at the same time, or a crash while it did.
                let ours = name == "lost+found" || (name.starts_with(&format!("{MARKER}.")) && name.ends_with(".tmp"));
                if !ours {
                    return Ok(false);
                }
            }
            inner.write_new(&marker, b"")?;
            Ok(true)
        };
        if !set_up().map_err(|e| io_error(&e))? {
            return Err(CipherError::Refused("the directory holds files that aren't field keys".into()));
        }
        Ok(Self { inner: Arc::new(inner), sealer })
    }

    /// Runs `f` off the async threads: it syncs files to disk.
    fn blocking<T: Send + 'static>(
        &self,
        name: &FieldKeyName,
        f: impl FnOnce(&Inner, &FieldKeyName) -> Result<T, CipherError> + Send + 'static,
    ) -> CipherFuture<'static, T> {
        let (inner, name) = (self.inner.clone(), *name);
        Box::pin(async move {
            let run = tokio::task::spawn_blocking(move || {
                if !exists(&inner.dir.join(MARKER))? {
                    return Err(CipherError::Unavailable("the key directory isn't there".into()));
                }
                f(&inner, &name)
            });
            run.await.map_err(|_| CipherError::Unavailable("the key task stopped".into()))?
        })
    }

    async fn create_key(&self, name: &FieldKeyName) -> Result<NewKey, CipherError> {
        // Made already: by another node, or before a database write that failed.
        let (secret, existed) = match self.blocking(name, Inner::read_synced).await {
            Ok(sealed) => (self.sealer.open(name, &sealed).await?, true),
            Err(CipherError::Missing) => {
                let secret = Secret32::random().map_err(|_| CipherError::Unavailable("no randomness".into()))?;
                let sealed = self.sealer.seal(name, &secret).await?;
                match self.blocking(name, move |d, n| d.place(n, &sealed)).await? {
                    None => (secret, false),
                    // Another node was faster: the file there is the key.
                    Some(theirs) => (self.sealer.open(name, &theirs).await?, true),
                }
            }
            Err(e) => return Err(e),
        };
        Ok(NewKey { secret, wrapped: Vec::new(), existed })
    }

    async fn open_key(&self, name: &FieldKeyName) -> Result<Secret32, CipherError> {
        let sealed = self.blocking(name, Inner::read).await?;
        self.sealer.open(name, &sealed).await
    }
}

impl FieldCipher for KeyDir {
    fn create<'a>(&'a self, name: &'a FieldKeyName) -> CipherFuture<'a, NewKey> {
        Box::pin(self.create_key(name))
    }

    fn open<'a>(&'a self, name: &'a FieldKeyName, _wrapped: &'a [u8]) -> CipherFuture<'a, Secret32> {
        Box::pin(self.open_key(name))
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

    /// The sealed key.
    fn read(&self, name: &FieldKeyName) -> Result<Vec<u8>, CipherError> {
        let (key, mark) = self.paths(name);
        // The mark first: a destroy that stopped halfway leaves both.
        if exists(&mark)? {
            return Err(CipherError::Destroyed);
        }
        match fs::read(&key) {
            Ok(sealed) => Ok(sealed),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Destroyed between the two looks.
                Err(if exists(&mark)? { CipherError::Destroyed } else { CipherError::Missing })
            }
            Err(e) => Err(io_error(&e)),
        }
    }

    /// The sealed key, for a caller about to seal values with it: whoever made it may not have synced its name yet.
    fn read_synced(&self, name: &FieldKeyName) -> Result<Vec<u8>, CipherError> {
        let sealed = self.read(name)?;
        self.sync_up(&self.paths(name).0).map_err(|e| io_error(&e))?;
        Ok(sealed)
    }

    /// Files a newly sealed key. `None` when it is the key now; the one there when another node filed one first.
    fn place(&self, name: &FieldKeyName, sealed: &[u8]) -> Result<Option<Vec<u8>>, CipherError> {
        let (key, mark) = self.paths(name);
        let made = self.write_new(&key, sealed).map_err(|e| io_error(&e))?;
        // A destroy that came meanwhile has left its mark and may have looked for the file before it was there.
        if exists(&mark)? {
            remove(&key).map_err(|e| io_error(&e))?;
            return Err(CipherError::Destroyed);
        }
        if made { Ok(None) } else { self.read_synced(name).map(Some) }
    }

    fn destroy(&self, name: &FieldKeyName) -> Result<(), CipherError> {
        let (key, mark) = self.paths(name);
        let run = || {
            self.write_new(&mark, b"")?;
            // A crash while the key was made may have left its bytes under a temporary name.
            for temp in temps(&key)? {
                remove(&temp)?;
            }
            remove(&key)
        };
        run().map_err(|e| io_error(&e))
    }

    /// Writes a whole new file that survives a crash, or leaves the one there (`false`).
    fn write_new(&self, path: &Path, bytes: &[u8]) -> io::Result<bool> {
        let Some(parent) = path.parent() else { return Err(io::ErrorKind::InvalidInput.into()) };
        make_dir(parent)?;
        let nonce = Secret32::random().map_err(|_| io::Error::other("no randomness"))?;
        let mut temp = path.as_os_str().to_owned();
        temp.push(format!(".{}.tmp", hex(&nonce.expose()[..16])));
        let temp = PathBuf::from(temp);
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
        // A second name for a key would outlive its destruction. (A destroy may have removed it already.)
        let removed = remove(&temp);
        let made = written?;
        removed?;
        self.sync_up(path)?;
        Ok(made)
    }

    /// Puts a file's name on disk: syncs the directories from it up to the key directory itself.
    fn sync_up(&self, path: &Path) -> io::Result<()> {
        path.ancestors().skip(1).take_while(|d| d.starts_with(&self.dir)).try_for_each(sync_dir)
    }
}

/// The temporary files [`Inner::write_new`] made for `path` and a crash left behind.
fn temps(path: &Path) -> io::Result<Vec<PathBuf>> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let file = entry.file_name();
        let rest = file.to_str().and_then(|f| f.strip_prefix(name));
        if rest.is_some_and(|r| r.starts_with('.') && r.strip_suffix(".tmp").is_some()) {
            out.push(entry.path());
        }
    }
    Ok(out)
}

fn exists(path: &Path) -> Result<bool, CipherError> {
    path.try_exists().map_err(|e| io_error(&e))
}

/// Removes a file, for good once it returns. A missing one is fine, but whoever removed it may not have synced yet.
fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => path.parent().map_or(Ok(()), sync_dir),
    }
}

/// Makes a directory and its missing parents, their names on disk once it returns.
fn make_dir(dir: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    for d in dir.ancestors().filter(|d| !d.as_os_str().is_empty()) {
        if d.try_exists()? {
            break;
        }
        missing.push(d);
    }
    if missing.is_empty() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    for d in missing {
        let parent = d.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        sync_dir(parent)?;
    }
    Ok(())
}

/// Directories are synced on Unix only; elsewhere the file system keeps its own order.
fn sync_dir(dir: &Path) -> io::Result<()> {
    if cfg!(unix) { File::open(dir)?.sync_all() } else { Ok(()) }
}

/// The error without the path, which names a tenant and a person.
fn io_error(e: &io::Error) -> CipherError {
    CipherError::Unavailable(format!("the key directory: {}", e.kind()))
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
            KeyDir::set_up(&self.0, Secret32::from_bytes([master; 32])).unwrap()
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
        assert!(made.wrapped.is_empty() && !made.existed, "the database keeps nothing");
        let again = temp.keys(1);
        assert_eq!(again.open(&name(7, 1), &[]).await.unwrap(), made.secret, "after a restart");
        let twice = again.create(&name(7, 1)).await.unwrap();
        assert!(twice.secret == made.secret && twice.existed, "made once");
        let other = again.create(&name(8, 1)).await.unwrap().secret;
        assert_ne!(other, made.secret);
        let space = FieldKeyName { scope: FieldKeyScope::Space(SpaceId::from_bytes([7; 16])), ..name(7, 1) };
        assert_ne!(again.create(&space).await.unwrap().secret, made.secret, "a space with a person's id");

        let files = temp.files();
        assert_eq!(files.len(), 4, "three keys and the marker, no temporary files: {files:?}");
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

    #[tokio::test]
    async fn a_destroy_finds_what_a_crash_left() {
        let temp = Temp::new();
        let keys = temp.keys(1);
        for id in [7, 8] {
            keys.create(&name(id, 1)).await.unwrap();
            // Killed between the link and the removal of the temporary name.
            let (key, _) = keys.inner.paths(&name(id, 1));
            fs::hard_link(&key, format!("{}.00ff.tmp", key.display())).unwrap();
        }
        // Generation 11 shares a prefix with generation 1.
        keys.create(&name(7, 11)).await.unwrap();
        keys.destroy(&name(7, 1)).await.unwrap();
        let of = |n: &FieldKeyName| {
            let stem = keys.inner.paths(n).0.with_extension("");
            let stem = format!("{}.", stem.display());
            temp.files().into_iter().filter(|f| f.to_str().unwrap().starts_with(&stem)).count()
        };
        assert_eq!(of(&name(7, 1)), 1, "only the mark");
        assert_eq!((of(&name(8, 1)), of(&name(7, 11))), (2, 1), "the others are left alone");
    }

    #[tokio::test]
    async fn the_wrong_directory_is_not_taken_for_an_empty_one() {
        let temp = Temp::new();
        let keys = temp.keys(1);
        keys.create(&name(7, 1)).await.unwrap();
        // The volume goes away under a running server: its mount point is empty.
        let away = temp.0.with_extension("away");
        fs::rename(&temp.0, &away).unwrap();
        fs::create_dir(&temp.0).unwrap();
        let gone = |r: Result<(), CipherError>| assert!(matches!(r, Err(CipherError::Unavailable(_))), "{r:?}");
        gone(keys.open(&name(7, 1), &[]).await.map(|_| ()));
        gone(keys.create(&name(8, 1)).await.map(|_| ()));
        gone(keys.destroy(&name(7, 1)).await);
        assert_eq!(temp.files(), Vec::<PathBuf>::new(), "nothing written to the mount point");
        // A server started on the mount point, for a database that has keys, doesn't take it.
        let master = || Secret32::from_bytes([1; 32]);
        assert!(matches!(KeyDir::open(&temp.0, master()), Err(CipherError::Refused(_))));
        assert_eq!(temp.files(), Vec::<PathBuf>::new(), "and leaves no mark there");
        fs::remove_dir_all(&temp.0).unwrap();
        fs::rename(&away, &temp.0).unwrap();
        assert!(keys.open(&name(7, 1), &[]).await.is_ok());

        let other = Temp::new();
        fs::create_dir(&other.0).unwrap();
        fs::write(other.0.join("data.db"), b"x").unwrap();
        let refused = KeyDir::set_up(&other.0, master());
        assert!(matches!(refused, Err(CipherError::Refused(_))), "{refused:?}");

        // A new volume's own directory, and another node's half-made mark, are fine to set up in.
        let fresh = Temp::new();
        fs::create_dir_all(fresh.0.join("lost+found")).unwrap();
        fs::write(fresh.0.join(format!("{MARKER}.00ff.tmp")), b"").unwrap();
        KeyDir::set_up(&fresh.0, master()).unwrap();
        assert!(KeyDir::open(&fresh.0, master()).is_ok());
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
