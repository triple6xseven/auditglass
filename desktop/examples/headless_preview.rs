//! Capture actual egui workbench layout without an OS window or GPU.
//! This is a deterministic *software preview* of synthesized UI geometry,
//! not a screenshot of the native Windows/Linux compositor or a performance test.
//! Only the built-in synthetic demo is rendered; no artifacts are opened.
//!
//! cargo run --manifest-path desktop/Cargo.toml --example headless_preview -- /tmp/auditglass-preview.png

use auditglass_desktop::{app::Workbench, egui};
use egui::epaint::{ClippedPrimitive, Primitive, Vertex};
use egui::{
    Color32, ImageData, Pos2, Rect, TextureFilter, TextureId, TextureOptions, TextureWrapMode,
};
use image::ImageEncoder as _;
use std::{
    collections::HashMap,
    error::Error,
    fs::OpenOptions,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

const WIDTH: usize = 1220;
const HEIGHT: usize = 800;
// Color32 texture and vertex colors are premultiplied sRGBA. egui_glow's
// shader multiplies them in gamma space and blends premultiplied outputs.
type Pixel = [f32; 4];

fn channels(color: Color32) -> Pixel {
    color.to_array().map(|value| f32::from(value) / 255.0)
}

fn lerp(a: Pixel, b: Pixel, t: f32) -> Pixel {
    std::array::from_fn(|i| a[i] + (b[i] - a[i]) * t)
}

struct Texture {
    size: [usize; 2],
    pixels: Vec<Color32>,
    options: TextureOptions,
}

impl Texture {
    fn at(&self, x: i32, y: i32) -> Pixel {
        let x = x.clamp(0, self.size[0] as i32 - 1) as usize;
        let y = y.clamp(0, self.size[1] as i32 - 1) as usize;
        channels(self.pixels[y * self.size[0] + x])
    }

    fn sample(&self, uv: Pos2) -> Pixel {
        let x = uv.x * self.size[0] as f32 - 0.5;
        let y = uv.y * self.size[1] as f32 - 0.5;
        if self.options.magnification == TextureFilter::Nearest {
            return self.at(x.round() as i32, y.round() as i32);
        }
        let x0 = x.floor() as i32;
        let y0 = y.floor() as i32;
        let top = lerp(
            self.at(x0, y0),
            self.at(x0 + 1, y0),
            x.fract().rem_euclid(1.0),
        );
        let bottom = lerp(
            self.at(x0, y0 + 1),
            self.at(x0 + 1, y0 + 1),
            x.fract().rem_euclid(1.0),
        );
        lerp(top, bottom, y.fract().rem_euclid(1.0))
    }
}

fn update_textures(
    textures: &mut HashMap<TextureId, Texture>,
    delta: &mut egui::TexturesDelta,
) -> Result<(), Box<dyn Error>> {
    let updates = std::mem::take(&mut delta.set);
    for (id, patches) in updates {
        for patch in patches {
            if patch.options.wrap_mode != TextureWrapMode::ClampToEdge
                || patch.options.mipmap_mode.is_some()
                || patch.options.magnification != patch.options.minification
            {
                return Err("unsupported texture options in this preview".into());
            }
            let ImageData::Color(image) = patch.image;
            let size = image.resolution();
            if size[0] == 0 || size[1] == 0 {
                return Err("empty texture".into());
            }
            if let Some([x, y]) = patch.pos {
                let texture = textures
                    .get_mut(&id)
                    .ok_or("partial update without texture")?;
                if x + size[0] > texture.size[0] || y + size[1] > texture.size[1] {
                    return Err("out-of-bounds texture update".into());
                }
                for row in 0..size[1] {
                    let start = (y + row) * texture.size[0] + x;
                    let dest = &mut texture.pixels[start..start + size[0]];
                    let src = &image.pixels()[row * size[0]..(row + 1) * size[0]];
                    dest.copy_from_slice(src);
                }
                texture.options = patch.options;
            } else {
                textures.insert(
                    id,
                    Texture {
                        size,
                        pixels: image.pixels().to_vec(),
                        options: patch.options,
                    },
                );
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Bounds {
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
}

impl Bounds {
    fn from_clip(rect: Rect) -> Self {
        // Match egui_glow's clip-to-integer scissor at 1 pixel per point.
        let x0 = (rect.min.x.round() as i32).clamp(0, WIDTH as i32);
        let y0 = (rect.min.y.round() as i32).clamp(0, HEIGHT as i32);
        Self {
            x0,
            y0,
            x1: (rect.max.x.round() as i32).clamp(x0, WIDTH as i32),
            y1: (rect.max.y.round() as i32).clamp(y0, HEIGHT as i32),
        }
    }

    fn intersect(self, other: Self) -> Self {
        Self {
            x0: self.x0.max(other.x0),
            y0: self.y0.max(other.y0),
            x1: self.x1.min(other.x1),
            y1: self.y1.min(other.y1),
        }
    }
}

fn edge(a: Pos2, b: Pos2, p: Pos2) -> f64 {
    let x = f64::from(b.x) - f64::from(a.x);
    let y = f64::from(b.y) - f64::from(a.y);
    x * (f64::from(p.y) - f64::from(a.y)) - y * (f64::from(p.x) - f64::from(a.x))
}

// Screen Y increases downward. With positive oriented area, include only
// top/left edges so adjacent triangles do not double-blend shared pixels.
fn top_left(a: Pos2, b: Pos2) -> bool {
    b.y < a.y || (b.y == a.y && b.x > a.x)
}

fn inside(value: f64, include_edge: bool) -> bool {
    value > 0.0 || (value == 0.0 && include_edge)
}

fn blend(dst: &mut Pixel, source: Pixel) {
    let keep = 1.0 - source[3];
    for i in 0..4 {
        dst[i] = (source[i] + dst[i] * keep).clamp(0.0, 1.0);
    }
}

fn triangle(
    canvas: &mut [Pixel],
    clip: Bounds,
    texture: &Texture,
    a: Vertex,
    mut b: Vertex,
    mut c: Vertex,
) {
    let mut area = edge(a.pos, b.pos, c.pos);
    if !area.is_finite() || area.abs() < f64::EPSILON {
        return;
    }
    if area < 0.0 {
        std::mem::swap(&mut b, &mut c);
        area = -area;
    }
    let left = a.pos.x.min(b.pos.x).min(c.pos.x);
    let top = a.pos.y.min(b.pos.y).min(c.pos.y);
    let right = a.pos.x.max(b.pos.x).max(c.pos.x);
    let bottom = a.pos.y.max(b.pos.y).max(c.pos.y);
    let bounds = clip.intersect(Bounds {
        x0: left.floor() as i32,
        y0: top.floor() as i32,
        x1: right.ceil() as i32,
        y1: bottom.ceil() as i32,
    });
    let edge0 = top_left(b.pos, c.pos);
    let edge1 = top_left(c.pos, a.pos);
    let edge2 = top_left(a.pos, b.pos);
    let ca = channels(a.color);
    let cb = channels(b.color);
    let cc = channels(c.color);

    for y in bounds.y0..bounds.y1 {
        for x in bounds.x0..bounds.x1 {
            let p = Pos2::new(x as f32 + 0.5, y as f32 + 0.5);
            let e0 = edge(b.pos, c.pos, p);
            let e1 = edge(c.pos, a.pos, p);
            let e2 = edge(a.pos, b.pos, p);
            if !(inside(e0, edge0) && inside(e1, edge1) && inside(e2, edge2)) {
                continue;
            }
            let w0 = (e0 / area) as f32;
            let w1 = (e1 / area) as f32;
            let w2 = (e2 / area) as f32;
            let uv = Pos2::new(
                a.uv.x * w0 + b.uv.x * w1 + c.uv.x * w2,
                a.uv.y * w0 + b.uv.y * w1 + c.uv.y * w2,
            );
            let texel = texture.sample(uv);
            let source = std::array::from_fn(|i| (ca[i] * w0 + cb[i] * w1 + cc[i] * w2) * texel[i]);
            blend(&mut canvas[y as usize * WIDTH + x as usize], source);
        }
    }
}

fn render_meshes(
    textures: &HashMap<TextureId, Texture>,
    primitives: &[ClippedPrimitive],
) -> Result<(Vec<Pixel>, usize), Box<dyn Error>> {
    let mut canvas = vec![channels(Color32::from_rgb(18, 19, 23)); WIDTH * HEIGHT];
    let mut count = 0;
    for clipped in primitives {
        let bounds = Bounds::from_clip(clipped.clip_rect);
        match &clipped.primitive {
            Primitive::Mesh(mesh) => {
                let texture = textures
                    .get(&mesh.texture_id)
                    .ok_or("missing mesh texture")?;
                for [i, j, k] in mesh.triangles() {
                    triangle(
                        &mut canvas,
                        bounds,
                        texture,
                        mesh.vertices[i as usize],
                        mesh.vertices[j as usize],
                        mesh.vertices[k as usize],
                    );
                    count += 1;
                }
            }
            Primitive::Clear(rect) => {
                let clear = bounds.intersect(Bounds::from_clip(*rect));
                for y in clear.y0..clear.y1 {
                    for x in clear.x0..clear.x1 {
                        canvas[y as usize * WIDTH + x as usize] = [0.0; 4];
                    }
                }
            }
            // Do not silently substitute a fake image if egui introduces an
            // actual custom render callback into the workbench.
            Primitive::Callback(_) => {
                return Err("custom paint callback unsupported by preview".into());
            }
        }
    }
    Ok((canvas, count))
}

fn save_png(path: &Path, canvas: &[Pixel]) -> Result<(), Box<dyn Error>> {
    // The preview is composited to an opaque dark backdrop. No source pixels
    // are serialized; this framebuffer contains only the synthetic demo UI.
    let mut rgb = Vec::with_capacity(WIDTH * HEIGHT * 3);
    let clear = channels(Color32::from_rgb(18, 19, 23));
    for pixel in canvas {
        for i in 0..3 {
            rgb.push(
                ((pixel[i] + clear[i] * (1.0 - pixel[3])).clamp(0.0, 1.0) * 255.0).round() as u8,
            );
        }
    }
    let file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let mut writer = BufWriter::new(file);
    image::codecs::png::PngEncoder::new(&mut writer).write_image(
        &rgb,
        WIDTH as u32,
        HEIGHT as u32,
        image::ExtendedColorType::Rgb8,
    )?;
    writer.flush()?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args_os().skip(1);
    let path = arguments.next().map(PathBuf::from).unwrap_or_else(|| {
        std::env::temp_dir().join(format!("auditglass-headless-{}.png", std::process::id()))
    });
    if arguments.next().is_some() {
        return Err("expected at most one explicit PNG output path".into());
    }
    let ctx = egui::Context::default();
    let mut workbench = Workbench::new(&ctx, true, false);
    let mut textures = HashMap::new();
    let mut final_image = None;
    for frame in 0..3 {
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(
                Pos2::ZERO,
                egui::vec2(WIDTH as f32, HEIGHT as f32),
            )),
            max_texture_side: Some(4096),
            time: Some(f64::from(frame) / 60.0),
            ..Default::default()
        };
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .native_pixels_per_point = Some(1.0);
        let egui::FullOutput {
            shapes,
            mut textures_delta,
            pixels_per_point,
            ..
        } = ctx.run_ui(input, |ui| workbench.render(ui));
        let frees = std::mem::take(&mut textures_delta.free);
        assert_eq!(pixels_per_point, 1.0, "software painter expects 1x DPI");
        update_textures(&mut textures, &mut textures_delta)?;
        if frame == 2 {
            let primitives = ctx.tessellate(shapes, pixels_per_point);
            let (canvas, triangles) = render_meshes(&textures, &primitives)?;
            println!(
                "Software egui preview: {} clipped primitives; {} triangles; {} textures",
                primitives.len(),
                triangles,
                textures.len()
            );
            if triangles < 100 {
                return Err("workbench did not produce expected UI geometry".into());
            }
            final_image = Some(canvas);
        }
        for id in frees {
            textures.remove(&id);
        }
    }

    save_png(&path, &final_image.ok_or("no frame was rendered")?)?;
    println!(
        "Created synthetic headless PNG {} ({}x{})",
        path.display(),
        WIDTH,
        HEIGHT
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_diagonal_does_not_double_blend_or_leave_cracks() {
        let texture = Texture {
            size: [1, 1],
            pixels: vec![Color32::WHITE],
            options: TextureOptions::LINEAR,
        };
        let mut canvas = vec![[0.0; 4]; WIDTH * HEIGHT];
        let vertex = |x, y| Vertex {
            pos: Pos2::new(x, y),
            uv: Pos2::new(0.5, 0.5),
            color: Color32::from_rgba_premultiplied(100, 50, 25, 128),
        };
        let clip = Bounds {
            x0: 0,
            y0: 0,
            x1: 2,
            y1: 2,
        };
        let a = vertex(0.0, 0.0);
        let b = vertex(2.0, 0.0);
        let c = vertex(2.0, 2.0);
        let d = vertex(0.0, 2.0);
        triangle(&mut canvas, clip, &texture, a, b, c);
        triangle(&mut canvas, clip, &texture, a, d, c); // opposite winding
        let expected = channels(a.color);
        for at in [0, 1, WIDTH, WIDTH + 1] {
            for (actual, want) in canvas[at].iter().zip(expected) {
                assert!((actual - want).abs() < 0.00001);
            }
        }
        assert_eq!(canvas[2], [0.0; 4]);
    }
}
