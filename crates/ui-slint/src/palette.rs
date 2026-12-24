//! Tonal palette derived from the accent by shifting hue and saturation in HSL.
use crate::Palette;
use slint::Color;

/// The default accent and the colours designed for it.
pub const ACCENT: u32 = 0x80D4C8;
pub const ACCENTS: [u32; 7] = [ACCENT, 0x8AB4F8, 0xB9A7F2, 0xF2A7C3, 0xF0A98A, 0xE6C675, 0x9BD48A];

fn color(rgb: u32) -> Color {
    Color::from_argb_encoded(0xFF00_0000 | rgb)
}

/// Hue 0..360, saturation and lightness 0..1.
fn hsl(c: Color) -> (f32, f32, f32) {
    let [r, g, b] = [c.red(), c.green(), c.blue()].map(|v| v as f32 / 255.0);
    let (max, min) = (r.max(g).max(b), r.min(g).min(b));
    let (l, d) = ((max + min) / 2.0, max - min);
    if d == 0.0 {
        return (0.0, 0.0, l);
    }
    let h = if max == r { ((g - b) / d).rem_euclid(6.0) } else if max == g { (b - r) / d + 2.0 } else { (r - g) / d + 4.0 };
    (h * 60.0, d / (1.0 - (2.0 * l - 1.0).abs()), l)
}

fn from_hsl((h, s, l): (f32, f32, f32)) -> Color {
    let a = s * l.min(1.0 - l);
    let f = |n: f32| {
        let k = (n + h / 30.0).rem_euclid(12.0);
        ((l - a * (k - 3.0).min(9.0 - k).clamp(-1.0, 1.0)) * 255.0).round() as u8
    };
    Color::from_rgb_u8(f(0.0), f(8.0), f(4.0))
}

pub fn parse(hex: &str) -> Color {
    let rgb = hex.strip_prefix('#').filter(|h| h.len() == 6).and_then(|h| u32::from_str_radix(h, 16).ok());
    color(rgb.unwrap_or(ACCENT))
}

pub fn to_hex(c: Color) -> String {
    format!("#{:02X}{:02X}{:02X}", c.red(), c.green(), c.blue())
}

pub fn palette(accent: Color) -> Palette {
    let (base, new) = (hsl(color(ACCENT)), hsl(accent));
    let shift = |rgb| {
        let (h, s, l) = hsl(color(rgb));
        from_hsl(((h + new.0 - base.0).rem_euclid(360.0), (s * new.1 / base.1).min(1.0), l))
    };
    Palette {
        accent,
        canvas: shift(0x0A0F0E),
        rail: shift(0x111A18),
        pill: shift(0x223A36),
        card: shift(0x16211F),
        border: shift(0x2B3F3B),
        text: shift(0xE2ECEA),
        muted: shift(0x93A8A4),
        on_accent: shift(0x06201C),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_accent_gives_the_designed_colours() {
        let p = palette(parse("#80D4C8"));
        assert_eq!([p.canvas, p.rail, p.pill, p.accent].map(to_hex), ["#0A0F0E", "#111A18", "#223A36", "#80D4C8"]);
        assert_eq!([p.card, p.border, p.text, p.muted, p.on_accent].map(to_hex), ["#16211F", "#2B3F3B", "#E2ECEA", "#93A8A4", "#06201C"]);
        // blue accent, blue sidebar with the same lightness
        let rail = palette(parse("#8AB4F8")).rail;
        assert!(rail.blue() > rail.green() && rail.green() > rail.red());
        assert_eq!(parse("nonsense"), color(ACCENT));
    }
}
