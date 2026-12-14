//! Background images for themes (terminal area and side panel): static
//! PNG/JPEG/BMP/WebP or animated GIF/WebP/APNG, decoded off the UI thread.
//!
//! Animations that fit in [`CACHE_BYTES`] once decoded are kept as textures
//! (looping costs nothing). Bigger ones play as a stream: a thread decodes a
//! few frames ahead into a small queue and the UI shows them through a single
//! texture, so memory stays flat however long the animation is. A loop plays at
//! most [`MAX_LOOP_SECS`] before starting over.

use crate::jobs::{Job, JobState};
use crate::theme::{BgImage, ImageFit};
use egui::{Color32, ColorImage, Rect, TextureHandle, TextureOptions, pos2, vec2};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::time::Duration;

/// Longest side a frame is scaled down to.
const MAX_SIDE: u32 = 1920;
/// Decoded size up to which an animation is kept in memory in full.
const CACHE_BYTES: u64 = 256 * 1024 * 1024;
/// Longest stretch of an animation played before it loops back to the start.
pub const MAX_LOOP_SECS: f64 = 300.0;
/// Frames a streaming animation decodes ahead of what's shown.
const STREAM_AHEAD: usize = 4;
/// Shortest frame delay honored (browsers do the same with 0/10 ms GIF delays).
const MIN_DELAY: f64 = 0.02;

const OPTIONS: TextureOptions = TextureOptions::LINEAR_REPEAT;

/// A loaded image, ready to paint.
pub struct Loaded {
    anim: Anim,
    size: egui::Vec2,
}

enum Anim {
    Still(TextureHandle),
    /// Every frame as a texture, with its delay (seconds); `total` = loop length.
    Cached { frames: Vec<(TextureHandle, f64)>, total: f64 },
    /// Frames arrive from a decoder thread; `due` is when (UI time) the next
    /// frame should replace the current one. Dropping it stops the thread.
    Stream { texture: TextureHandle, frames: Receiver<(ColorImage, f64)>, due: f64 },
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

fn paint_loaded(ui: &egui::Ui, rect: Rect, img: &BgImage, loaded: &mut Loaded) {
    let now = ui.input(|i| i.time);
    let repaint = |secs: f64| ui.ctx().request_repaint_after(Duration::from_secs_f64(secs.max(MIN_DELAY)));
    let texture = match &mut loaded.anim {
        Anim::Still(texture) => &*texture,
        Anim::Cached { frames, total } => {
            // Pick the frame for the current time and wake up for the next one.
            let time = now % *total;
            let mut acc = 0.0;
            let mut pick = &frames[0];
            for frame in frames.iter() {
                acc += frame.1;
                pick = frame;
                if time < acc {
                    break;
                }
            }
            repaint(acc - time);
            &pick.0
        }
        Anim::Stream { texture, frames, due } => {
            if now >= *due {
                match frames.try_recv() {
                    Ok((image, delay)) => {
                        texture.set(image, OPTIONS);
                        // Paced from now (not the old due time), so a stall
                        // doesn't make the following frames race to catch up.
                        *due = now + delay;
                    }
                    // The decoder is a little behind: check again shortly.
                    Err(TryRecvError::Empty) => *due = now + MIN_DELAY,
                    // The decoder stopped (file gone or damaged): hold the frame.
                    Err(TryRecvError::Disconnected) => *due = f64::INFINITY,
                }
            }
            if due.is_finite() {
                repaint(*due - now);
            }
            &*texture
        }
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

fn color_image(buf: &image::RgbaImage) -> ColorImage {
    ColorImage::from_rgba_unmultiplied([buf.width() as usize, buf.height() as usize], buf.as_raw())
}

/// Loads an image: a still, a fully cached animation, or a streaming one.
fn load(ctx: &egui::Context, path: &Path) -> Result<Loaded, String> {
    let fail = |e: String| format!("Could not load the image {}: {e}", path.display());
    let name = format!("bg:{}", path.display());
    let Some(frames) = animation(path).map_err(fail)? else {
        let still = shrink(decode_still(path).map_err(fail)?, MAX_SIDE);
        let size = vec2(still.width() as f32, still.height() as f32);
        let texture = ctx.load_texture(name, color_image(&still), OPTIONS);
        return Ok(Loaded { anim: Anim::Still(texture), size });
    };
    match first_pass(frames).map_err(fail)? {
        FirstPass::Complete(frames) => {
            let Some(first) = frames.first() else {
                return Err(format!("{} has no image data.", path.display()));
            };
            let size = vec2(first.0.width() as f32, first.0.height() as f32);
            let total = frames.iter().map(|f| f.1).sum::<f64>().max(MIN_DELAY);
            let frames = frames
                .iter()
                .enumerate()
                .map(|(i, (buf, delay))| (ctx.load_texture(format!("{name}#{i}"), color_image(buf), OPTIONS), *delay))
                .collect();
            Ok(Loaded { anim: Anim::Cached { frames, total }, size })
        }
        FirstPass::TooBig(first) => {
            let size = vec2(first.width() as f32, first.height() as f32);
            let texture = ctx.load_texture(name, color_image(&first), OPTIONS);
            let (tx, rx) = sync_channel(STREAM_AHEAD);
            let path = path.to_path_buf();
            std::thread::spawn(move || stream(&path, &tx));
            Ok(Loaded { anim: Anim::Stream { texture, frames: rx, due: 0.0 }, size })
        }
    }
}

enum FirstPass {
    /// The whole loop (up to [`MAX_LOOP_SECS`]) fits in [`CACHE_BYTES`].
    Complete(Frames),
    /// Too big to keep: stream it instead. Holds the first frame to show.
    TooBig(image::RgbaImage),
}

/// Decodes frames until the loop ends, [`MAX_LOOP_SECS`] of it has been read,
/// or the frames outgrow [`CACHE_BYTES`].
fn first_pass(frames: image::Frames<'static>) -> Result<FirstPass, String> {
    let mut out: Frames = Vec::new();
    let (mut bytes, mut secs) = (0u64, 0.0);
    for frame in frames {
        let (buf, delay) = frame_data(frame.map_err(|e| e.to_string())?);
        bytes += buf.as_raw().len() as u64;
        secs += delay;
        out.push((buf, delay));
        if bytes > CACHE_BYTES {
            return Ok(FirstPass::TooBig(out.swap_remove(0).0));
        }
        if secs >= MAX_LOOP_SECS {
            break;
        }
    }
    Ok(FirstPass::Complete(out))
}

/// The streaming decoder: plays the animation into `tx` forever (restarting at
/// the end, or after [`MAX_LOOP_SECS`]). The bounded queue blocks it while the
/// UI isn't showing frames; it exits when the UI side is dropped or the file
/// can't be decoded any more.
fn stream(path: &Path, tx: &SyncSender<(ColorImage, f64)>) {
    loop {
        let Ok(Some(frames)) = animation(path) else { return };
        let (mut secs, mut any) = (0.0, false);
        for frame in frames {
            let Ok(frame) = frame else { break };
            let (buf, delay) = frame_data(frame);
            if tx.send((color_image(&buf), delay)).is_err() {
                return;
            }
            any = true;
            secs += delay;
            if secs >= MAX_LOOP_SECS {
                break;
            }
        }
        if !any {
            return;
        }
    }
}

/// A frame's (scaled) pixels and its delay in seconds.
fn frame_data(frame: image::Frame) -> (image::RgbaImage, f64) {
    let (n, d) = frame.delay().numer_denom_ms();
    let delay = (n as f64 / d.max(1) as f64 / 1000.0).max(MIN_DELAY);
    (shrink(frame.into_buffer(), MAX_SIDE), delay)
}

type Frames = Vec<(image::RgbaImage, f64)>;

/// The frames of an animated GIF/WebP/APNG, or `None` for a still image.
fn animation(path: &Path) -> Result<Option<image::Frames<'static>>, String> {
    use image::{AnimationDecoder, ImageFormat};
    let err = |e: image::ImageError| e.to_string();
    let open = || std::fs::File::open(path).map(std::io::BufReader::new).map_err(|e| e.to_string());
    let format = image::ImageReader::open(path)
        .map_err(|e| e.to_string())?
        .with_guessed_format()
        .map_err(|e| e.to_string())?
        .format();
    Ok(match format {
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
    })
}

fn decode_still(path: &Path) -> Result<image::RgbaImage, String> {
    let reader = image::ImageReader::open(path).map_err(|e| e.to_string())?;
    let reader = reader.with_guessed_format().map_err(|e| e.to_string())?;
    Ok(reader.decode().map_err(|e| e.to_string())?.into_rgba8())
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
        // Static PNG: not an animation.
        let png = dir.path().join("a.png");
        image::RgbaImage::from_pixel(40, 20, image::Rgba([1, 2, 3, 255])).save(&png).unwrap();
        assert!(animation(&png).unwrap().is_none());
        assert_eq!(decode_still(&png).unwrap().dimensions(), (40, 20));
        assert_eq!(shrink(decode_still(&png).unwrap(), 10).dimensions(), (10, 5));

        // Two-frame GIF: fully cached, with its delays.
        let gif = dir.path().join("b.gif");
        write_gif(&gif, 2, 100);
        let FirstPass::Complete(frames) = first_pass(animation(&gif).unwrap().unwrap()).unwrap() else {
            panic!("small animation should be cached");
        };
        assert_eq!(frames.len(), 2);
        assert!((frames[0].1 - 0.1).abs() < 1e-6);

        // A loop longer than the cap is cut at the cap (6 minutes of 1 s frames).
        let long = dir.path().join("long.gif");
        write_gif(&long, 360, 1000);
        let FirstPass::Complete(frames) = first_pass(animation(&long).unwrap().unwrap()).unwrap() else {
            panic!("tiny frames should be cached");
        };
        assert_eq!(frames.len(), MAX_LOOP_SECS as usize);
    }

    #[test]
    fn stream_loops_the_animation() {
        let dir = tempfile::tempdir().unwrap();
        let gif = dir.path().join("s.gif");
        write_gif(&gif, 3, 50);
        let (tx, rx) = sync_channel(STREAM_AHEAD);
        let path = gif.clone();
        let worker = std::thread::spawn(move || stream(&path, &tx));
        // More frames than the file has: it started over from the beginning.
        let got: Vec<f64> = (0..7).map(|_| rx.recv().unwrap().1).collect();
        assert!(got.iter().all(|d| (d - 0.05).abs() < 1e-6));
        drop(rx);
        worker.join().unwrap();
    }

    fn write_gif(path: &Path, frames: u32, delay_ms: u32) {
        let file = std::fs::File::create(path).unwrap();
        let mut enc = image::codecs::gif::GifEncoder::new(file);
        for i in 0..frames {
            let c = (i * 37 % 256) as u8;
            let buf = image::RgbaImage::from_pixel(4, 4, image::Rgba([c, c, c, 255]));
            let delay = image::Delay::from_numer_denom_ms(delay_ms, 1);
            enc.encode_frame(image::Frame::from_parts(buf, 0, 0, delay)).unwrap();
        }
    }
}
