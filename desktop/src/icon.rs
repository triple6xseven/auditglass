//! Original AuditGlass split-prism mark. No external artwork or runtime assets.
use crate::egui;

pub const SIZE: usize = 64;

fn rounded(x: f32, y: f32, inset: f32, radius: f32) -> bool {
    let center_min = inset + radius;
    let center_max = SIZE as f32 - center_min;
    let dx = x - x.clamp(center_min, center_max);
    let dy = y - y.clamp(center_min, center_max);
    dx * dx + dy * dy <= radius * radius
}

fn polygon(x: f32, y: f32, vertices: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut previous = vertices[vertices.len() - 1];
    for &current in vertices {
        if (previous.1 > y) != (current.1 > y)
            && x < (current.0 - previous.0) * (y - previous.1) / (current.1 - previous.1)
                + previous.0
        {
            inside = !inside;
        }
        previous = current;
    }
    inside
}

fn sample(x: f32, y: f32) -> [u8; 4] {
    if !rounded(x, y, 2.0, 13.0) {
        return [0, 0, 0, 0];
    }
    if !rounded(x, y, 3.0, 12.0) {
        return [39, 67, 94, 255];
    }
    // Large, solid facets remain distinct at 16 px. The gap is intentional.
    if polygon(
        x,
        y,
        &[
            (32.0, 10.0),
            (12.0, 50.0),
            (23.0, 50.0),
            (32.0, 30.0),
            (36.0, 22.0),
        ],
    ) {
        return [100, 226, 249, 255];
    }
    if polygon(
        x,
        y,
        &[(36.0, 22.0), (53.0, 50.0), (42.0, 50.0), (32.0, 30.0)],
    ) {
        return [53, 134, 233, 255];
    }
    if polygon(
        x,
        y,
        &[(27.0, 40.0), (37.0, 40.0), (41.0, 47.0), (23.0, 47.0)],
    ) {
        return [172, 245, 255, 255];
    }
    [11, 20, 34, 255]
}

/// Supersample the vector-like mark once at startup, in unmultiplied RGBA.
pub fn rgba() -> Vec<u8> {
    let mut pixels = Vec::with_capacity(SIZE * SIZE * 4);
    for y in 0..SIZE {
        for x in 0..SIZE {
            let mut rgb = [0u32; 3];
            let mut opaque = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let color = sample(
                        x as f32 + (sx as f32 + 0.5) / 4.0,
                        y as f32 + (sy as f32 + 0.5) / 4.0,
                    );
                    if color[3] != 0 {
                        opaque += 1;
                        for (sum, component) in rgb.iter_mut().zip(color) {
                            *sum += u32::from(component);
                        }
                    }
                }
            }
            for sum in rgb {
                pixels.push(if opaque == 0 { 0 } else { (sum / opaque) as u8 });
            }
            pixels.push((opaque * 255 / 16) as u8);
        }
    }
    pixels
}

pub fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: rgba(),
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_icon_is_bounded_transparent_and_deterministic() {
        let icon = window_icon();
        assert_eq!((icon.width, icon.height), (64, 64));
        assert_eq!(icon.rgba.len(), SIZE * SIZE * 4);
        assert_eq!(&icon.rgba[..4], &[0, 0, 0, 0]);
        assert!(icon.rgba.chunks_exact(4).any(|p| p == [100, 226, 249, 255]));
        assert!(icon.rgba.chunks_exact(4).any(|p| p == [53, 134, 233, 255]));
        assert_eq!(icon.rgba, rgba());
    }
}
