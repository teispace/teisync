//! Upload policies of `blob` fields (design §9): the largest file (`max_bytes`) and the media types it may have
//! (`types`). The device checks them before it stages a file, and the server again when it hands out upload URLs
//! and when the file is committed. A field's `retain` says how long the server keeps a file after its commit.

use crate::model::{Field, FieldType, Schema};

/// The longest media type or pattern accepted (RFC 6838 allows 127 characters on each side of the `/`).
pub const MAX_MEDIA_TYPE: usize = 255;

/// What a `blob` field accepts.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct FilePolicy {
    /// The largest file in bytes (its plaintext size); `None` for no limit beyond the server's.
    pub max_bytes: Option<u64>,
    /// Media type patterns (`image/*`, `application/pdf`); empty accepts any.
    pub types: Vec<String>,
    /// How long the server keeps the file after its commit, in milliseconds; `None` until it is released.
    pub retain_ms: Option<u64>,
}

/// Why a file doesn't fit a field's [`FilePolicy`].
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FileRefusal {
    /// Larger than `max_bytes`.
    #[error("the file is larger than the field's {max} bytes")]
    TooLarge {
        /// The field's `max_bytes`.
        max: u64,
    },
    /// Its media type matches none of the field's `types`.
    #[error("the field takes {allowed}, not {media_type:?}")]
    Type {
        /// The file's media type.
        media_type: String,
        /// The field's `types`, comma-separated.
        allowed: String,
    },
}

impl FilePolicy {
    /// Whether it limits anything (size, type or how long the file is kept).
    pub fn is_open(&self) -> bool {
        self.max_bytes.is_none() && self.types.is_empty() && self.retain_ms.is_none()
    }

    /// Whether `media_type` is one the policy takes: always, when it names no types; else a well-formed media type
    /// ([`valid_media_type`]) that one of them matches.
    pub fn takes_type(&self, media_type: &str) -> bool {
        self.types.is_empty()
            || (valid_media_type(media_type) && self.types.iter().any(|p| media_type_matches(p, media_type)))
    }

    /// Why a file of `size` bytes and `media_type` can't go in the field, or `Ok` when it can.
    pub fn check(&self, size: u64, media_type: &str) -> Result<(), FileRefusal> {
        if let Some(max) = self.max_bytes
            && size > max
        {
            return Err(FileRefusal::TooLarge { max });
        }
        if !self.takes_type(media_type) {
            return Err(FileRefusal::Type { media_type: media_type.to_owned(), allowed: self.types.join(", ") });
        }
        Ok(())
    }
}

impl Field {
    /// Its upload policy (open for fields that aren't blobs).
    pub fn file_policy(&self) -> FilePolicy {
        FilePolicy { max_bytes: self.max_bytes, types: self.types.clone(), retain_ms: self.retain_ms }
    }
}

impl Schema {
    /// The blob field `collection.field` (by its name or an alias), live (not retired or local).
    pub fn blob_field(&self, collection: &str, field: &str) -> Option<&Field> {
        self.collection(collection)?.field_named(field).filter(|f| f.ty == FieldType::Blob && !f.retired && !f.local)
    }

    /// The loosest policy among the schema's live blob fields: what an upload that names no field gets, so leaving
    /// the field out never gets past every field's limits. A field with no limit makes that limit open (and one
    /// without `retain` keeps files until released).
    pub fn loosest_file_policy(&self) -> FilePolicy {
        let mut fields = self
            .collections
            .values()
            .flat_map(|c| c.fields.values())
            .filter(|f| f.ty == FieldType::Blob && !f.retired && !f.local)
            .peekable();
        if fields.peek().is_none() {
            return FilePolicy::default();
        }
        let (mut max, mut types, mut any_type, mut retain) = (Some(0u64), Vec::<String>::new(), false, Some(0u64));
        let most = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        for f in fields {
            max = most(max, f.max_bytes);
            retain = most(retain, f.retain_ms);
            if f.types.is_empty() {
                any_type = true;
            }
            for t in &f.types {
                if !types.contains(t) {
                    types.push(t.clone());
                }
            }
        }
        FilePolicy { max_bytes: max, types: if any_type { Vec::new() } else { types }, retain_ms: retain }
    }
}

/// A field's `retain` in milliseconds: a whole number of seconds (`s`), minutes (`m`), hours (`h`) or days (`d`),
/// from one second to 36500 days.
pub fn parse_retain(s: &str) -> Option<u64> {
    let unit = match s.as_bytes().last()? {
        b's' => 1_000,
        b'm' => 60_000,
        b'h' => 3_600_000,
        b'd' => 86_400_000,
        _ => return None,
    };
    let n: u64 = s.get(..s.len() - 1)?.parse().ok()?;
    let ms = n.checked_mul(unit)?;
    (1_000..=36_500 * 86_400_000).contains(&ms).then_some(ms)
}

/// Whether `media_type` (`image/png`, parameters ignored, any case) matches `pattern` (`image/png`, `image/*` or
/// `*/*`).
pub fn media_type_matches(pattern: &str, media_type: &str) -> bool {
    let essence = media_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let Some((ty, sub)) = essence.split_once('/') else { return false };
    let Some((pty, psub)) = pattern.split_once('/') else { return false };
    let pty = pty.to_ascii_lowercase();
    let psub = psub.to_ascii_lowercase();
    (pty == "*" && psub == "*") || (pty == ty && (psub == "*" || psub == sub))
}

/// Whether `s` is a media type: `type/subtype` of RFC 6838 name characters, optionally followed by parameters
/// (`; charset=utf-8`) of printable ASCII.
pub fn valid_media_type(s: &str) -> bool {
    let (essence, params) = s.split_once(';').unwrap_or((s, ""));
    s.len() <= MAX_MEDIA_TYPE
        && essence.split_once('/').is_some_and(|(t, sub)| name(t) && name(sub))
        && params.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

/// Whether `s` is a pattern a field's `types` may hold: a media type without parameters, `type/*` or `*/*`.
pub fn valid_media_pattern(s: &str) -> bool {
    s.len() <= MAX_MEDIA_TYPE
        && s.split_once('/').is_some_and(|(t, sub)| (t == "*" && sub == "*") || (name(t) && (sub == "*" || name(sub))))
}

/// An RFC 6838 `restricted-name`: 1–127 of `A-Z a-z 0-9 ! # $ & - ^ _ . +`, starting with a letter or digit.
fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 127
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
}

#[cfg(test)]
#[allow(clippy::needless_raw_string_hashes)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_media_types() {
        assert!(media_type_matches("image/*", "image/png"));
        assert!(media_type_matches("image/*", "IMAGE/JPEG; q=1"));
        assert!(media_type_matches("image/png", "image/png"));
        assert!(media_type_matches("*/*", "application/pdf"));
        assert!(!media_type_matches("image/png", "image/jpeg"));
        assert!(!media_type_matches("image/*", "video/mp4"));
        assert!(!media_type_matches("image/*", "image"));
        assert!(!media_type_matches("image/*", "imagex/png"));
        // A policy takes only well-formed types, so what the device accepts is what it can send.
        let p = FilePolicy { types: vec!["image/*".into()], ..FilePolicy::default() };
        assert!(p.takes_type("image/png") && !p.takes_type("image/png ") && !p.takes_type("image/png; n=\u{e9}"));
    }

    #[test]
    fn media_types_and_patterns_are_checked() {
        assert!(valid_media_type("image/png"));
        assert!(valid_media_type("text/plain; charset=utf-8"));
        assert!(valid_media_type("application/vnd.api+json"));
        assert!(!valid_media_type("image"));
        assert!(!valid_media_type("image/"));
        assert!(!valid_media_type("image/png\r\nx: y"));
        assert!(!valid_media_type("ima ge/png"));
        assert!(valid_media_pattern("image/*"));
        assert!(valid_media_pattern("*/*"));
        assert!(!valid_media_pattern("*/png"));
        assert!(!valid_media_pattern("image/png; q=1"));
    }

    #[test]
    fn policies_refuse_large_files_and_other_types() {
        let p = FilePolicy { max_bytes: Some(10), types: vec!["image/*".into()], retain_ms: None };
        assert_eq!(p.check(10, "image/png"), Ok(()));
        assert_eq!(p.check(11, "image/png"), Err(FileRefusal::TooLarge { max: 10 }));
        assert!(matches!(p.check(1, "video/mp4"), Err(FileRefusal::Type { .. })));
        assert_eq!(FilePolicy::default().check(u64::MAX, "x/y"), Ok(()));
    }

    #[test]
    fn retention_is_minutes_hours_or_days() {
        assert_eq!(parse_retain("24h"), Some(86_400_000));
        assert_eq!(parse_retain("365d"), Some(365 * 86_400_000));
        assert_eq!(parse_retain("1m"), Some(60_000));
        assert_eq!(parse_retain("30s"), Some(30_000));
        assert_eq!(parse_retain("0s"), None);
        assert_eq!(parse_retain("0d"), None);
        assert_eq!(parse_retain("36501d"), None);
        assert_eq!(parse_retain("12"), None);
        assert_eq!(parse_retain("1.5h"), None);
        assert_eq!(parse_retain("-1d"), None);
        assert_eq!(parse_retain("h"), None);
        let s = Schema::from_toml(
            r#"
version = 1
[collections.story]
id = 1
fields = { media = { tag = 1, type = "blob", retain = "24h" }, cover = { tag = 2, type = "blob", retain = "365d" } }
"#,
        )
        .unwrap();
        assert_eq!(s.blob_field("story", "media").and_then(|f| f.retain_ms), Some(86_400_000));
        assert_eq!(s.loosest_file_policy().retain_ms, Some(365 * 86_400_000));
        let bad =
            |f: &str| Schema::from_toml(&format!("version = 1\n[collections.c]\nid = 1\nfields = {{ f = {f} }}\n"));
        assert!(bad(r#"{ tag = 1, type = "blob", retain = "1w" }"#).is_err());
        assert!(bad(r#"{ tag = 1, type = "text", retain = "1d" }"#).is_err());
        assert!(bad(r#"{ tag = 1, type = "blob", retain = "1d" }"#).is_ok());
    }

    #[test]
    fn the_loosest_policy_covers_every_field() {
        let s = Schema::from_toml(
            r#"
version = 1
[collections.post]
id = 1
fields = { photo = { tag = 1, type = "blob", max_bytes = 100, types = ["image/*"] }, clip = { tag = 2, type = "blob", max_bytes = 1000, types = ["video/mp4", "image/*"] } }
"#,
        )
        .unwrap();
        let p = s.loosest_file_policy();
        assert_eq!(p.max_bytes, Some(1000));
        // Fields in name order: `clip` before `photo`.
        assert_eq!(p.types, vec!["video/mp4".to_owned(), "image/*".to_owned()]);
        assert_eq!(s.blob_field("post", "photo").map(Field::file_policy).and_then(|p| p.max_bytes), Some(100));
        assert!(s.blob_field("post", "nope").is_none());
        let renamed = Schema::from_toml(
            r#"
version = 1
[collections.post]
id = 1
fields = { image = { tag = 1, type = "blob", max_bytes = 100, aliases = ["photo"] }, old = { tag = 2, type = "blob", retired = true } }
"#,
        )
        .unwrap();
        assert_eq!(renamed.blob_field("post", "photo").map(|f| f.name.as_str()), Some("image"), "an alias");
        assert!(renamed.blob_field("post", "old").is_none(), "retired");
        let open = Schema::from_toml(
            r#"
version = 1
[collections.post]
id = 1
fields = { photo = { tag = 1, type = "blob", max_bytes = 100 }, doc = { tag = 2, type = "blob" } }
"#,
        )
        .unwrap();
        assert!(open.loosest_file_policy().is_open());
    }
}
