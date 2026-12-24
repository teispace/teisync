//! Variants of images made on this device (design §9): a thumbnail or preview of each image attached to a blob field
//! whose schema says how (`variants = { thumb = { max = 256, format = "webp" } }`), each attached as its own file in
//! the original's mode, so a list fetches thumbnails without the originals. Sealed files can only be scaled where
//! they are open, so the device makes them for every mode, and the server never decodes an image.
//!
//! With the `variants` feature (the pure-Rust `image` crate, JPEG, PNG and WebP only); without it nothing is made.
//! Decoding is bounded (files up to 64 MiB, sides up to 16384 pixels, 256 MiB of memory per decode; 24 MiB and
//! 160 MiB on iOS and Android): a file past the bounds, or one that doesn't decode, gets no variants and is attached
//! as it is. EXIF orientation is applied first, so variants and `dims` are the way up the photo is shown. The work
//! happens in the attach call, like sealing: hosts call attach off their main thread.

use std::collections::BTreeMap;

use teisync_schema::VariantSpec;

/// The largest file this device decodes to make variants (less on phones, whose apps the system ends for memory).
#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub(crate) const MAX_SOURCE_BYTES: u64 = 64 << 20;
/// The largest file this device decodes to make variants (less on phones, whose apps the system ends for memory).
#[cfg(any(target_os = "ios", target_os = "android"))]
pub(crate) const MAX_SOURCE_BYTES: u64 = 24 << 20;
/// The longest side of an image this device decodes.
#[cfg(feature = "variants")]
pub(crate) const MAX_SIDE: u32 = 16_384;
/// The most memory one decode may take (a 48-megapixel photo in RGB fits phones' bound; RGBA a little less).
#[cfg(all(feature = "variants", not(any(target_os = "ios", target_os = "android"))))]
pub(crate) const MAX_ALLOC: u64 = 256 << 20;
/// The most memory one decode may take (a 48-megapixel photo in RGB fits phones' bound; RGBA a little less).
#[cfg(all(feature = "variants", any(target_os = "ios", target_os = "android")))]
pub(crate) const MAX_ALLOC: u64 = 160 << 20;

/// One variant made.
#[derive(Debug)]
pub(crate) struct Made {
    /// Its name in the field's `variants`.
    pub(crate) name: String,
    /// Its encoded bytes.
    pub(crate) bytes: Vec<u8>,
    /// Their media type.
    pub(crate) media_type: &'static str,
    /// Its width in pixels.
    pub(crate) width: u32,
    /// Its height in pixels.
    pub(crate) height: u32,
}

/// Whether variants are worth trying for a file: the field asks for some, this build makes them, and the file is an
/// image small enough to decode.
pub(crate) fn wanted(specs: &BTreeMap<String, VariantSpec>, media_type: &str, size: u64) -> bool {
    cfg!(feature = "variants")
        && !specs.is_empty()
        && size <= MAX_SOURCE_BYTES
        && media_type.trim_start().get(..6).is_some_and(|t| t.eq_ignore_ascii_case("image/"))
}

/// The image's width and height and the variants `specs` asks for; `None` when it doesn't decode within the bounds.
/// A variant that fails to encode is left out.
#[cfg(feature = "variants")]
pub(crate) fn make(bytes: &[u8], specs: &BTreeMap<String, VariantSpec>) -> Option<((u32, u32), Vec<Made>)> {
    use image::{DynamicImage, GenericImageView, ImageDecoder, ImageReader, Limits};
    let mut reader = ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_ALLOC);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().ok()?;
    // A camera's sideways JPEG (EXIF orientation) is turned upright, as viewers show it.
    let orientation = decoder.orientation().ok();
    let mut img = DynamicImage::from_decoder(decoder).ok()?;
    if let Some(o) = orientation {
        img.apply_orientation(o);
    }
    let dims = img.dimensions();
    let mut out = Vec::new();
    for (name, spec) in specs {
        let scaled = if dims.0.max(dims.1) > spec.max {
            // Fits the box, keeping the aspect ratio.
            img.resize(spec.max, spec.max, image::imageops::FilterType::Triangle)
        } else {
            img.clone()
        };
        let (width, height) = scaled.dimensions();
        if let Some(bytes) = encode(&scaled, spec.format) {
            out.push(Made { name: name.clone(), bytes, media_type: spec.format.media_type(), width, height });
        }
    }
    Some((dims, out))
}

/// Without the `variants` feature, nothing is made.
#[cfg(not(feature = "variants"))]
pub(crate) fn make(_bytes: &[u8], _specs: &BTreeMap<String, VariantSpec>) -> Option<((u32, u32), Vec<Made>)> {
    None
}

#[cfg(feature = "variants")]
fn encode(img: &image::DynamicImage, format: teisync_schema::VariantFormat) -> Option<Vec<u8>> {
    use image::{DynamicImage, ImageFormat};
    use teisync_schema::VariantFormat;
    let mut out = std::io::Cursor::new(Vec::new());
    match format {
        VariantFormat::Png => img.write_to(&mut out, ImageFormat::Png).ok()?,
        VariantFormat::Webp => DynamicImage::ImageRgba8(img.to_rgba8()).write_to(&mut out, ImageFormat::WebP).ok()?,
        // JPEG has no alpha, and quality 80 keeps thumbnails small. Any format a later schema names is JPEG here.
        _ => {
            let rgb = img.to_rgb8();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 80).encode_image(&rgb).ok()?;
        }
    }
    Some(out.into_inner())
}

#[cfg(all(test, feature = "variants"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_schema::VariantFormat;

    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let img = image::RgbaImage::from_fn(width, height, |x, y| image::Rgba([x as u8, y as u8, 128, 255]));
        let mut out = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img).write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn variants_fit_their_box_in_their_format() {
        let specs: BTreeMap<String, VariantSpec> = [
            ("thumb".to_owned(), VariantSpec { max: 64, format: VariantFormat::Webp }),
            ("preview".to_owned(), VariantSpec { max: 1024, format: VariantFormat::Jpeg }),
            ("small".to_owned(), VariantSpec { max: 32, format: VariantFormat::Png }),
        ]
        .into();
        let (dims, made) = make(&png(400, 200), &specs).unwrap();
        assert_eq!(dims, (400, 200));
        let by: BTreeMap<&str, &Made> = made.iter().map(|m| (m.name.as_str(), m)).collect();
        assert_eq!((by["thumb"].width, by["thumb"].height), (64, 32));
        assert_eq!(by["thumb"].media_type, "image/webp");
        assert_eq!((by["small"].width, by["small"].height), (32, 16));
        // Never scaled up.
        assert_eq!((by["preview"].width, by["preview"].height), (400, 200));
        for m in &made {
            let back = image::load_from_memory(&m.bytes).unwrap();
            assert_eq!((back.width(), back.height()), (m.width, m.height), "{}", m.name);
        }
        assert!(wanted(&specs, "image/png", 10));
        assert!(!wanted(&specs, "video/mp4", 10));
        assert!(!wanted(&specs, "image/png", MAX_SOURCE_BYTES + 1));
    }

    #[test]
    fn exif_orientation_turns_the_photo_upright() {
        use image::ImageEncoder;
        // A 40 x 20 JPEG whose EXIF says to turn it 90 degrees (orientation 6), as phones save portrait photos.
        let img = image::RgbImage::from_fn(40, 20, |x, _| image::Rgb([x as u8 * 6, 0, 0]));
        let exif = [
            b'M', b'M', 0, 42, 0, 0, 0, 8, // TIFF header, big-endian, first IFD at 8
            0, 1, // one entry
            0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 6, 0, 0, // Orientation, SHORT, 1, value 6
            0, 0, 0, 0, // no next IFD
        ];
        let mut out = Vec::new();
        let mut enc = image::codecs::jpeg::JpegEncoder::new(&mut out);
        enc.set_exif_metadata(exif.to_vec()).unwrap();
        enc.write_image(img.as_raw(), 40, 20, image::ExtendedColorType::Rgb8).unwrap();
        let specs: BTreeMap<String, VariantSpec> =
            [("thumb".to_owned(), VariantSpec { max: 16, format: VariantFormat::Png })].into();
        let (dims, made) = make(&out, &specs).unwrap();
        assert_eq!(dims, (20, 40), "the size as shown");
        assert_eq!((made[0].width, made[0].height), (8, 16));
    }

    #[test]
    fn what_doesnt_decode_gets_none() {
        let specs: BTreeMap<String, VariantSpec> =
            [("thumb".to_owned(), VariantSpec { max: 64, format: VariantFormat::Jpeg })].into();
        assert!(make(b"not an image", &specs).is_none());
        // A header that claims a huge image is refused by the limits, not decoded.
        let mut huge = png(1, 1);
        // IHDR width and height (bytes 16..24) set to 100000 x 100000; the CRC no longer matches either way.
        huge[16..20].copy_from_slice(&100_000u32.to_be_bytes());
        huge[20..24].copy_from_slice(&100_000u32.to_be_bytes());
        assert!(make(&huge, &specs).is_none());
    }
}
