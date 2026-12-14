//! Background images for themes (terminal area and side panel): static
//! PNG/JPEG/BMP/WebP or animated GIF/WebP/APNG, decoded off the UI thread and
//! cached as textures.

use crate::jobs::{Job, JobState};
use crate::theme::{BgImage, ImageFit};
use egui::{Color32, Rect, TextureHandle, TextureOptions, pos2, vec2};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Longest side a frame is scaled down to.
const MAX_SIDE: u32 = 1920;
/// Upper bound on decoded pixel data for one image (all frames), so a huge
/// animated GIF can't eat gigabytes of memory.
const MAX_BYTES: u64 = 192 * 1024 * 1024;
/// Shortest frame delay honored (browsers do the same with 0/10 ms GIF delays).
const MIN_DELAY: f64 = 0.02;

/// A decoded image: one or more frames and their delays (seconds).
pub struct Loaded {
    frames: Vec<(TextureHandle, f64)>,
    total: f64,
    size: egui::Vec2,
}

enum Slot {
    Loading(Job<Result<Loaded, String>>),
    Ready(Loaded),
    Failed,
}

/// Cache of loaded background images, keyed by file path.
#[derive(Default)]
pub struct BgImages {
    slots: HashMap<PathBuf, Slot>,
}

impl BgImages {
    /// Drops images no longer used by the theme.
    pub fn retain(&mut self, keep: &[&Path]) {
        self.slots.retain(|p, _| keep.contains(&p.as_path()));
    }

    /// Paints `img` over `rect` (clipped to it). Starts loading it the first
    /// time; returns an error message once if it can't be loaded.
    pub fn paint(&mut self, ui: &egui::Ui, rect: Rect, img: &BgImage) -> Option<String> {
        let slot = self.slots.entry(img.path.clone()).or_insert_with(|| {
            let path = img.path.clone();
            let ctx = ui.ctx().clone();
            Slot::Loading(Job::spawn_waking(ui.ctx(), move || load(&ctx, &path)))
        });
        let mut error = None;
        if let Slot::Loading(job) = slot {
            match job.check() {
                JobState::Pending => return None,
                JobState::Done(Ok(loaded)) => *slot = Slot::Ready(loaded),
                JobState::Done(Err(e)) => {
                    error = Some(e);
                    *slot = Slot::Failed;
                }
                JobState::Lost => {
                    error = Some(format!("Could not load {}.", img.path.display()));
                    *slot = Slot::Failed;
                }
            }
        }
        if let Slot::Ready(loaded) = slot {
            paint_loaded(ui, rect, img, loaded);
        }
        error
    }
}

fn paint_loaded(ui: &egui::Ui, rect: Rect, img: &BgImage, loaded: &Loaded) {
    let texture = if loaded.frames.len() > 1 {
        // Pick the frame for the current time and wake up for the next one.
        let time = ui.input(|i| i.time) % loaded.total;
        let mut acc = 0.0;
        let mut pick = &loaded.frames[0];
        for frame in &loaded.frames {
            acc += frame.1;
            pick = frame;
            if time < acc {
                break;
            }
        }
        ui.ctx().request_repaint_after(Duration::from_secs_f64((acc - time).max(MIN_DELAY)));
        &pick.0
    } else {
        &loaded.frames[0].0
    };
    let (dest, uv) = placement(rect, loaded.size, img);
    let tint = Color32::WHITE.gamma_multiply(img.opacity.clamp(0.0, 1.0));
    ui.painter_at(rect).image(texture.id(), dest, uv, tint);
}

/// Where to draw an image of `size` in `rect`, and which part of it (UV).
fn placement(rect: Rect, size: egui::Vec2, img: &BgImage) -> (Rect, Rect) {
    let full = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
    if size.x <= 0.0 || size.y <= 0.0 {
        return (rect, full);
    }
    let sx = rect.width() / size.x;
    let sy = rect.height() / size.y;
    match img.fit {
        ImageFit::Stretch => (rect, full),
        ImageFit::Cover => (Rect::from_center_size(rect.center(), size * sx.max(sy)), full),
        ImageFit::Contain => (Rect::from_center_size(rect.center(), size * sx.min(sy)), full),
        // The texture repeats, so UVs past 1.0 tile it at its natural size.
        ImageFit::Tile => (rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(sx, sy))),
        ImageFit::Place => {
            // Cover about `scale` of the area (by area, so the share holds for
            // any aspect ratio), but never overflow it.
            let share = img.scale.clamp(0.01, 1.0);
            let s = (share * rect.area() / (size.x * size.y)).sqrt().min(sx.min(sy));
            (img.anchor.align().align_size_within_rect(size * s, rect), full)
        }
    }
}

/// Decodes an image file (all frames if animated) and uploads it as textures.
fn load(ctx: &egui::Context, path: &Path) -> Result<Loaded, String> {
    let frames = decode(path).map_err(|e| format!("Could not load the image {}: {e}", path.display()))?;
    let Some(first) = frames.first() else {
        return Err(format!("{} has no image data.", path.display()));
    };
    let size = vec2(first.0.width() as f32, first.0.height() as f32);
    let name = path.display().to_string();
    let frames: Vec<(TextureHandle, f64)> = frames
        .into_iter()
        .enumerate()
        .map(|(i, (buf, delay))| {
            let image = egui::ColorImage::from_rgba_unmultiplied(
                [buf.width() as usize, buf.height() as usize],
                buf.as_raw(),
            );
            (ctx.load_texture(format!("bg:{name}#{i}"), image, TextureOptions::LINEAR_REPEAT), delay)
        })
        .collect();
    let total = frames.iter().map(|f| f.1).sum::<f64>().max(MIN_DELAY);
    Ok(Loaded { frames, total, size })
}

type Frames = Vec<(image::RgbaImage, f64)>;

fn decode(path: &Path) -> Result<Frames, String> {
    use image::{AnimationDecoder, ImageFormat};
    let err = |e: image::ImageError| e.to_string();
    let open = || std::fs::File::open(path).map(std::io::BufReader::new).map_err(|e| e.to_string());
    let reader = image::ImageReader::open(path).map_err(|e| e.to_string())?.with_guessed_format().map_err(|e| e.to_string())?;
    let animated: Option<image::Frames> = match reader.format() {
        Some(ImageFormat::Gif) => Some(image::codecs::gif::GifDecoder::new(open()?).map_err(err)?.into_frames()),
        Some(ImageFormat::WebP) => {
            let d = image::codecs::webp::WebPDecoder::new(open()?).map_err(err)?;
            d.has_animation().then(|| d.into_frames())
        }
        Some(ImageFormat::Png) => {
            let d = image::codecs::png::PngDecoder::new(open()?).map_err(err)?;
            if d.is_apng().map_err(err)? { Some(d.apng().map_err(err)?.into_frames()) } else { None }
        }
        _ => None,
    };
    let mut frames: Frames = Vec::new();
    match animated {
        Some(iter) => {
            let mut bytes = 0u64;
            for frame in iter {
                let frame = frame.map_err(err)?;
                let (n, d) = frame.delay().numer_denom_ms();
                let delay = (n as f64 / d.max(1) as f64 / 1000.0).max(MIN_DELAY);
                let buf = shrink(frame.into_buffer(), MAX_SIDE);
                bytes += buf.as_raw().len() as u64;
                frames.push((buf, delay));
                // Over budget: keep the frames so far rather than fail.
                if bytes > MAX_BYTES {
                    break;
                }
            }
        }
        None => frames.push((shrink(reader.decode().map_err(err)?.into_rgba8(), MAX_SIDE), 0.0)),
    }
    Ok(frames)
}

/// Scales `img` down (keeping its aspect ratio) so its longest side is at most `max`.
fn shrink(img: image::RgbaImage, max: u32) -> image::RgbaImage {
    let (w, h) = img.dimensions();
    if w <= max && h <= max {
        return img;
    }
    let s = max as f32 / w.max(h) as f32;
    let (nw, nh) = (((w as f32 * s) as u32).max(1), ((h as f32 * s) as u32).max(1));
    image::imageops::resize(&img, nw, nh, image::imageops::FilterType::Triangle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_fits() {
        use crate::theme::Anchor;
        let rect = Rect::from_min_size(pos2(0.0, 0.0), vec2(200.0, 100.0));
        let mut img = BgImage::new("x".into());
        let size = vec2(100.0, 100.0);
        img.fit = ImageFit::Cover;
        assert_eq!(placement(rect, size, &img).0.size(), vec2(200.0, 200.0));
        img.fit = ImageFit::Contain;
        let (d, _) = placement(rect, size, &img);
        assert_eq!(d.size(), vec2(100.0, 100.0));
        assert_eq!(d.center(), rect.center());
        img.fit = ImageFit::Tile;
        assert_eq!(placement(rect, vec2(50.0, 50.0), &img).1.max, pos2(4.0, 2.0));

        // Bottom right at 20%: a fifth of the area, flush with the corner.
        img.fit = ImageFit::Place;
        img.anchor = Anchor::BottomRight;
        img.scale = 0.2;
        let (d, _) = placement(rect, size, &img);
        assert!((d.area() - 0.2 * rect.area()).abs() < 0.5);
        assert_eq!(d.max, rect.max);
        // A huge share is capped so the image still fits inside.
        img.scale = 1.0;
        img.anchor = Anchor::TopLeft;
        let (d, _) = placement(rect, size, &img);
        assert_eq!(d, Rect::from_min_size(rect.min, vec2(100.0, 100.0)));
    }

    #[test]
    fn decodes_static_and_animated_images() {
        let dir = tempfile::tempdir().unwrap();
        // Static PNG, scaled down to the size cap.
        let png = dir.path().join("a.png");
        image::RgbaImage::from_pixel(40, 20, image::Rgba([1, 2, 3, 255])).save(&png).unwrap();
        let frames = decode(&png).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(shrink(frames[0].0.clone(), 10).dimensions(), (10, 5));

        // Two-frame GIF keeps both frames and their delays.
        let gif = dir.path().join("b.gif");
        {
            let file = std::fs::File::create(&gif).unwrap();
            let mut enc = image::codecs::gif::GifEncoder::new(file);
            for c in [0u8, 255] {
                let buf = image::RgbaImage::from_pixel(4, 4, image::Rgba([c, c, c, 255]));
                let delay = image::Delay::from_numer_denom_ms(100, 1);
                enc.encode_frame(image::Frame::from_parts(buf, 0, 0, delay)).unwrap();
            }
        }
        let frames = decode(&gif).unwrap();
        assert_eq!(frames.len(), 2);
        assert!((frames[0].1 - 0.1).abs() < 1e-6);
    }
}
