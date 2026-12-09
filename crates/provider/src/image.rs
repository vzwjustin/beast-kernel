//! An image a request carries.
//!
//! The bytes are checked when the part is made: the media type must be one
//! the adapters document (PNG, JPEG, GIF, WebP), the data must be valid base64,
//! and a file's type is read from its first bytes, never from its name. A file
//! comes only through the workspace path jail, so a path that leaves the
//! workspace, or a file that is not an image (a `.env`, a key), is refused.

use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use beast_kernel::{resolve_in_workspace, BeastError};

/// The most bytes of image one part may hold. Providers set their own, lower,
/// limits; this only stops an accident.
pub const MAX_IMAGE_BYTES: usize = 20 * 1024 * 1024;

const MEDIA_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// One image: its media type and its bytes as standard base64.
#[derive(Clone, PartialEq, Eq)]
pub struct ImagePart {
    media_type: String,
    data: String,
}

impl std::fmt::Debug for ImagePart {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ImagePart")
            .field("media_type", &self.media_type)
            .field("base64_chars", &self.data.len())
            .finish()
    }
}

impl ImagePart {
    /// An image from base64 text the caller already holds. The data is decoded
    /// to check it and to confirm its first bytes are the named type.
    pub fn from_base64(media_type: &str, data: &str) -> Result<Self, String> {
        let media_type = media_type.trim().to_ascii_lowercase();
        if !MEDIA_TYPES.contains(&media_type.as_str()) {
            return Err(format!(
                "image media type {media_type:?} is not one of {}",
                MEDIA_TYPES.join(", ")
            ));
        }
        let data: String = data.split_whitespace().collect();
        let bytes =
            STANDARD.decode(&data).map_err(|error| format!("image data is not base64: {error}"))?;
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(format!("image is {} bytes; the limit is {MAX_IMAGE_BYTES}", bytes.len()));
        }
        match sniff(&bytes) {
            Some(found) if found == media_type => {}
            Some(found) => {
                return Err(format!("image data is {found} but was declared {media_type}"))
            }
            None => return Err("image data does not start like a PNG, JPEG, GIF or WebP".into()),
        }
        Ok(Self { media_type, data })
    }

    /// An image read from a file inside `workspace`, through the path jail.
    /// The type comes from the file's first bytes.
    pub fn from_workspace_file(workspace: &Path, path: &Path) -> Result<Self, BeastError> {
        let full = resolve_in_workspace(workspace, path)?;
        let meta = std::fs::metadata(&full)?;
        if !meta.is_file() {
            return Err(BeastError::Invalid(format!("{} is not a file", path.display())));
        }
        if meta.len() > MAX_IMAGE_BYTES as u64 {
            return Err(BeastError::Invalid(format!(
                "{} is {} bytes; the image limit is {MAX_IMAGE_BYTES}",
                path.display(),
                meta.len()
            )));
        }
        let bytes = std::fs::read(&full)?;
        let media_type = sniff(&bytes).ok_or_else(|| {
            BeastError::Invalid(format!(
                "{} is not a PNG, JPEG, GIF or WebP image (its first bytes were checked, not its name)",
                path.display()
            ))
        })?;
        Ok(Self { media_type: media_type.into(), data: STANDARD.encode(&bytes) })
    }

    #[must_use]
    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    /// The bytes as standard base64.
    #[must_use]
    pub fn base64(&self) -> &str {
        &self.data
    }

    /// `data:<type>;base64,<data>`, the form OpenAI chat takes in `image_url.url`.
    #[must_use]
    pub fn data_url(&self) -> String {
        format!("data:{};base64,{}", self.media_type, self.data)
    }
}

fn sniff(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::ImagePart;
    use std::path::Path;

    const PNG: [u8; 12] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];

    #[test]
    fn base64_is_checked_for_type_and_content() {
        let part = ImagePart::from_base64("IMAGE/PNG", "iVBORw0KGgo=").unwrap();
        assert_eq!(part.media_type(), "image/png");
        assert_eq!(part.data_url(), "data:image/png;base64,iVBORw0KGgo=");
        assert!(ImagePart::from_base64("image/svg+xml", "iVBORw0KGgo=").is_err());
        assert!(ImagePart::from_base64("image/png", "not base64!!").is_err());
        // Valid base64 of text is not an image, and a declared type must match.
        assert!(ImagePart::from_base64("image/png", "aGVsbG8gd29ybGQ=").is_err());
        let error = ImagePart::from_base64("image/jpeg", "iVBORw0KGgo=").unwrap_err();
        assert!(error.contains("declared image/jpeg"), "{error}");
        assert!(!format!("{part:?}").contains("iVBOR"));
    }

    #[test]
    fn a_file_comes_through_the_workspace_jail_and_is_typed_by_its_bytes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shot.dat"), PNG).unwrap();
        let part = ImagePart::from_workspace_file(dir.path(), Path::new("shot.dat")).unwrap();
        assert_eq!(part.media_type(), "image/png");

        // A text file named like an image is not one.
        std::fs::write(dir.path().join("fake.png"), "TOKEN=hidden\n").unwrap();
        let error = ImagePart::from_workspace_file(dir.path(), Path::new("fake.png")).unwrap_err();
        assert!(error.to_string().contains("not a PNG"), "{error}");

        // Outside the workspace, by `..` or by an absolute path, is refused.
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("o.png"), PNG).unwrap();
        assert!(ImagePart::from_workspace_file(dir.path(), &outside.path().join("o.png")).is_err());
        assert!(ImagePart::from_workspace_file(dir.path(), Path::new("../o.png")).is_err());
        assert!(ImagePart::from_workspace_file(dir.path(), Path::new("missing.png")).is_err());
    }
}
