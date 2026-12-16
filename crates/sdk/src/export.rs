//! Export (#174): a space's data and files in a zip, and back into a local space.

use std::path::Path;
use std::sync::PoisonError;

use teisync_store::{EXPORT_JSON, Export, StoreError, ZipWriter, read_zip};

use crate::{Client, Error, SpaceId};

/// What [`Client::export_to`] wrote.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct ExportReport {
    /// Records, kv entries and series exported.
    pub items: usize,
    /// Files packed.
    pub files: usize,
    /// Files that couldn't be read (not on this device and not downloadable now): listed in the export as
    /// `missing`, without their bytes.
    pub missing_files: usize,
}

impl Client {
    /// Writes what this device holds of `space` to a zip at `dest`: `export.json` (format `teisync-export` v1, see
    /// `docs/design.md` §8b) with the space's live records, kv entries and series by collection and field name,
    /// and each file the data refers to under `files/`, decrypted. Private spaces are exported as this device
    /// reads them, so this is the export for data the server can't read. Files not on this device are downloaded;
    /// one that can't be is listed as missing. `dest` appears only once complete.
    pub async fn export_to(&self, space: SpaceId, dest: &Path) -> Result<ExportReport, Error> {
        let mut export = self.store.lock().unwrap_or_else(PoisonError::into_inner).export_space(space)?;
        let items = export.collections.values().map(|c| c.records.len() + c.entries.len() + c.series.len()).sum();
        let mut zip = ZipWriter::new(Vec::new());
        let mut report = ExportReport { items, ..ExportReport::default() };
        self.pack_files(&mut export, &mut zip, &mut report).await?;
        zip.add(EXPORT_JSON, &export.to_json().map_err(StoreError::from)?).map_err(StoreError::File)?;
        let bytes = zip.finish().map_err(StoreError::File)?;
        let mut part = dest.as_os_str().to_owned();
        part.push(".part");
        std::fs::write(&part, bytes).map_err(StoreError::File)?;
        std::fs::rename(&part, dest).map_err(StoreError::File)?;
        Ok(report)
    }

    /// Reads a zip written by [`Client::export_to`] into a new local space (kind `import`), keeping record ids, and
    /// returns it: a way back in, to look at or [`Client::import_local`] into a space that syncs. File values keep
    /// referring to the account's files; the zip holds their bytes.
    pub fn import_from(&self, src: &Path) -> Result<SpaceId, Error> {
        let zip = std::fs::read(src).map_err(StoreError::File)?;
        let mut files = read_zip(&zip).map_err(StoreError::from)?;
        let json = files.remove(EXPORT_JSON).ok_or_else(|| StoreError::Invalid(format!("no {EXPORT_JSON}")))?;
        let export = Export::from_json(&json).map_err(StoreError::from)?;
        Ok(self.store.lock().unwrap_or_else(PoisonError::into_inner).import_export(&export)?)
    }

    #[cfg(feature = "files")]
    async fn pack_files(
        &self,
        export: &mut Export,
        zip: &mut ZipWriter<Vec<u8>>,
        report: &mut ExportReport,
    ) -> Result<(), Error> {
        use teisync_blobs::BlobRef;
        use teisync_foundation::Value;
        use teisync_store::ExportedFile;

        let values: Vec<Value> = export.blobs().into_iter().cloned().collect();
        if values.is_empty() {
            return Ok(());
        }
        let files = self.files()?;
        for value in values {
            let Value::Blob(b) = &value else { continue };
            let Ok(blob) = BlobRef::from_bytes(b) else { continue };
            let path = format!("files/{}", crate::http::hex(blob.blob_id.as_bytes()));
            let mut f = ExportedFile::new(path, value.clone(), blob.name.clone(), blob.media_type.clone(), blob.size);
            if let Ok(bytes) = files.fetch(b).await {
                zip.add(&f.path, &bytes).map_err(StoreError::File)?;
                report.files += 1;
            } else {
                f.path.clear();
                f.missing = true;
                report.missing_files += 1;
            }
            export.files.push(f);
        }
        Ok(())
    }

    /// Without files, there are no files to pack.
    #[cfg(not(feature = "files"))]
    #[allow(clippy::unused_self, reason = "the same call as with files")]
    fn pack_files(
        &self,
        _: &mut Export,
        _: &mut ZipWriter<Vec<u8>>,
        _: &mut ExportReport,
    ) -> std::future::Ready<Result<(), Error>> {
        std::future::ready(Ok(()))
    }
}
