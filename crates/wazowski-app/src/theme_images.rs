//! Theme image storage and theme packages.
//!
//! Images picked for a custom theme are copied into `theme-images/` in the
//! config dir, named after their content (so renaming a theme moves nothing and
//! identical images are stored once), and removed when no theme uses them.
//!
//! A theme exports as a `.wztheme` file: the theme plus its images, base64
//! encoded, in one TOML document. Imports are untrusted input: Wazowski picks
//! the stored file names itself, accepts only known image formats that decode,
//! and caps the size.

use crate::theme::{BgImage, Theme};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Largest image accepted (each), and largest total for an imported package.
pub const MAX_IMAGE_BYTES: u64 = 50 * 1024 * 1024;

const PACKAGE_KIND: &str = "wazowski-theme";
pub const EXTENSION: &str = "wztheme";

#[derive(Serialize, Deserialize)]
struct Package {
    kind: String,
    version: u32,
    theme: Theme,
    /// Stored file name -> base64 of the image bytes.
    #[serde(default)]
    images: BTreeMap<String, String>,
}

/// Stable 64-bit FNV-1a hash (content-addressed names must not change between
/// builds, unlike std's hasher).
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3))
}

/// The file extension for a supported image, judged by its content (never
/// by a file name), or an error for anything else.
fn image_extension(bytes: &[u8]) -> Result<&'static str, String> {
    use image::ImageFormat as F;
    let format = image::guess_format(bytes).map_err(|_| "not a recognized image".to_owned())?;
    let ext = match format {
        F::Png => "png",
        F::Jpeg => "jpg",
        F::Gif => "gif",
        F::WebP => "webp",
        F::Bmp => "bmp",
        other => return Err(format!("{other:?} images aren't supported")),
    };
    // Make sure it really decodes (header and dimensions).
    image::ImageReader::with_format(std::io::Cursor::new(bytes), format)
        .into_dimensions()
        .map_err(|e| format!("the image is damaged ({e})"))?;
    Ok(ext)
}

/// Stores image bytes in `dir` under a content-derived name; returns its path.
pub fn store_bytes(dir: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err(format!("the image is larger than {} MB", MAX_IMAGE_BYTES / (1024 * 1024)));
    }
    let ext = image_extension(bytes)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let path = dir.join(format!("{:016x}.{ext}", fnv1a(bytes)));
    if !path.exists() {
        // Write then rename, so a crash can't leave a half-written image under
        // its final name.
        let tmp = path.with_extension("part");
        std::fs::write(&tmp, bytes)
            .and_then(|()| std::fs::rename(&tmp, &path))
            .map_err(|e| format!("could not save the image: {e}"))?;
    }
    Ok(path)
}

/// Copies an image file into `dir` (see [`store_bytes`]).
pub fn store_file(dir: &Path, src: &Path) -> Result<PathBuf, String> {
    let size = std::fs::metadata(src).map_err(|e| format!("could not read {}: {e}", src.display()))?.len();
    if size > MAX_IMAGE_BYTES {
        return Err(format!("{} is larger than {} MB", src.display(), MAX_IMAGE_BYTES / (1024 * 1024)));
    }
    let bytes = std::fs::read(src).map_err(|e| format!("could not read {}: {e}", src.display()))?;
    store_bytes(dir, &bytes).map_err(|e| format!("{}: {e}", src.display()))
}

fn images_mut(theme: &mut Theme) -> impl Iterator<Item = &mut Option<BgImage>> {
    [&mut theme.terminal_image, &mut theme.sidebar_image].into_iter()
}

/// Copies images that custom themes still reference from elsewhere on disk
/// (themes made before images were stored) into `dir`. A missing file is left
/// as is (the theme shows no image). Returns whether anything changed.
pub fn adopt(themes: &mut [Theme], dir: &Path) -> bool {
    let mut changed = false;
    for theme in themes {
        for img in images_mut(theme).flatten() {
            if img.path.parent() != Some(dir)
                && img.path.is_file()
                && let Ok(stored) = store_file(dir, &img.path)
            {
                img.path = stored;
                changed = true;
            }
        }
    }
    changed
}

/// Deletes stored images that no custom theme uses any more.
pub fn cleanup(themes: &[Theme], dir: &Path) {
    let used: Vec<&Path> = themes
        .iter()
        .flat_map(|t| [&t.terminal_image, &t.sidebar_image])
        .flatten()
        .map(|i| i.path.as_path())
        .collect();
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && !used.contains(&path.as_path()) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Writes `theme` and its images to a `.wztheme` file.
pub fn export(theme: &Theme, dest: &Path) -> Result<(), String> {
    let mut theme = theme.clone();
    let mut images = BTreeMap::new();
    for img in images_mut(&mut theme).flatten() {
        let bytes = std::fs::read(&img.path).map_err(|e| format!("could not read {}: {e}", img.path.display()))?;
        // Inside the package an image is referred to by its stored name only.
        let name = format!("{:016x}.{}", fnv1a(&bytes), image_extension(&bytes)?);
        images.insert(name.clone(), base64::engine::general_purpose::STANDARD.encode(&bytes));
        img.path = PathBuf::from(name);
    }
    let package = Package { kind: PACKAGE_KIND.into(), version: 1, theme, images };
    let text = toml::to_string(&package).map_err(|e| e.to_string())?;
    std::fs::write(dest, text).map_err(|e| format!("could not write {}: {e}", dest.display()))
}

/// Reads a `.wztheme` package (or a plain theme `.toml`), storing its images in
/// `dir`. Returns the theme and any warnings (images that were left out).
pub fn import(src: &Path, dir: &Path) -> Result<(Theme, Vec<String>), String> {
    let size = std::fs::metadata(src).map_err(|e| e.to_string())?.len();
    // Base64 is 4/3 the size of the images it holds.
    if size > MAX_IMAGE_BYTES * 4 / 3 + 1024 * 1024 {
        return Err(format!("the file is larger than {} MB", MAX_IMAGE_BYTES / (1024 * 1024)));
    }
    let text = std::fs::read_to_string(src).map_err(|e| e.to_string())?;
    let mut warnings = Vec::new();
    if let Ok(package) = toml::from_str::<Package>(&text)
        && package.kind == PACKAGE_KIND
    {
        let mut theme = package.theme;
        for slot in images_mut(&mut theme) {
            let Some(img) = slot else { continue };
            let key = img.path.to_string_lossy().into_owned();
            let stored = package
                .images
                .get(&key)
                .ok_or_else(|| "it's missing from the file".to_owned())
                .and_then(|b64| {
                    base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| "it's not valid data".to_owned())
                })
                .and_then(|bytes| store_bytes(dir, &bytes));
            match stored {
                Ok(path) => img.path = path,
                Err(e) => {
                    warnings.push(format!("Left out an image: {e}."));
                    *slot = None;
                }
            }
        }
        return Ok((theme, warnings));
    }
    // A plain theme file (exported before packages existed): its images are
    // paths on the machine that wrote it.
    let mut theme: Theme = toml::from_str(&text).map_err(|e| e.to_string())?;
    for slot in images_mut(&mut theme) {
        let Some(img) = slot else { continue };
        match store_file(dir, &img.path) {
            Ok(path) => img.path = path,
            Err(e) => {
                warnings.push(format!("Left out an image: {e}."));
                *slot = None;
            }
        }
    }
    Ok((theme, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(dir: &Path, name: &str, shade: u8) -> PathBuf {
        let path = dir.join(name);
        image::RgbaImage::from_pixel(3, 2, image::Rgba([shade, 0, 0, 255])).save(&path).unwrap();
        path
    }

    #[test]
    fn stores_by_content_and_rejects_non_images() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("theme-images");
        let a = store_file(&store, &png(tmp.path(), "a.png", 10)).unwrap();
        let b = store_file(&store, &png(tmp.path(), "copy-of-a.png", 10)).unwrap();
        assert_eq!(a, b, "identical images share one copy");
        assert_eq!(a.parent(), Some(store.as_path()));
        assert_eq!(a.extension().unwrap(), "png");

        let fake = tmp.path().join("evil.png");
        std::fs::write(&fake, b"#!/bin/sh\necho hi\n").unwrap();
        assert!(store_file(&store, &fake).is_err());
    }

    #[test]
    fn package_round_trips_images_and_cleanup_removes_unused() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        let mut theme = crate::theme::find(crate::theme::MATRIX, &[]).renamed("Mine".into());
        theme.terminal_image = Some(BgImage::new(store_file(&store, &png(tmp.path(), "t.png", 1)).unwrap()));
        theme.sidebar_image = Some(BgImage::new(store_file(&store, &png(tmp.path(), "s.png", 2)).unwrap()));

        let file = tmp.path().join("mine.wztheme");
        export(&theme, &file).unwrap();
        // The package names images only, never local paths.
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains(tmp.path().to_str().unwrap()));

        let other = tmp.path().join("other-store");
        let (back, warnings) = import(&file, &other).unwrap();
        assert!(warnings.is_empty());
        let t = back.terminal_image.as_ref().unwrap();
        assert_eq!(t.path.parent(), Some(other.as_path()));
        assert_eq!(std::fs::read(&t.path).unwrap(), std::fs::read(&theme.terminal_image.unwrap().path).unwrap());

        // Only the terminal image is still used: the sidebar copy is removed.
        let mut kept = back.clone();
        kept.sidebar_image = None;
        cleanup(&[kept], &other);
        assert!(t.path.exists());
        assert!(!back.sidebar_image.unwrap().path.exists());
    }

    #[test]
    fn import_drops_bad_images_and_adopt_copies_outside_files() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        let mut theme = crate::theme::find(crate::theme::DARK, &[]).renamed("X".into());
        theme.terminal_image = Some(BgImage::new("0000.png".into()));
        let package = Package {
            kind: PACKAGE_KIND.into(),
            version: 1,
            theme: theme.clone(),
            images: [("0000.png".to_owned(), base64::engine::general_purpose::STANDARD.encode(b"not an image"))]
                .into(),
        };
        let file = tmp.path().join("bad.wztheme");
        std::fs::write(&file, toml::to_string(&package).unwrap()).unwrap();
        let (back, warnings) = import(&file, &store).unwrap();
        assert!(back.terminal_image.is_none());
        assert_eq!(warnings.len(), 1);

        // A theme pointing at a file elsewhere gets a stored copy.
        theme.terminal_image = Some(BgImage::new(png(tmp.path(), "outside.png", 7)));
        let mut themes = vec![theme];
        assert!(adopt(&mut themes, &store));
        assert_eq!(themes[0].terminal_image.as_ref().unwrap().path.parent(), Some(store.as_path()));
        assert!(!adopt(&mut themes, &store), "already stored");
    }
}
