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
    let [r, g, b] = channels(c);
    let (max, min) = (r.max(g).max(b), r.min(g).min(b));
    let (l, d) = ((max + min) / 2.0, max - min);
    if d == 0.0 {
        return (0.0, 0.0, l);
    }
    let h = if max == r { ((g - b) / d).rem_euclid(6.0) } else if max == g { (b - r) / d + 2.0 } else { (r - g) / d + 4.0 };
    (h * 60.0, d / (1.0 - (2.0 * l - 1.0).abs()), l)
}

/// Channels 0..1.
fn from_hsl((h, s, l): (f32, f32, f32)) -> [f32; 3] {
    let a = s * l.min(1.0 - l);
    [0.0, 8.0, 4.0].map(|n: f32| {
        let k = (n + h / 30.0).rem_euclid(12.0);
        l - a * (k - 3.0).min(9.0 - k).clamp(-1.0, 1.0)
    })
}

/// Relative luminance (WCAG), which decides the contrast.
fn luminance(rgb: [f32; 3]) -> f32 {
    let [r, g, b] = rgb.map(|v| if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) });
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn channels(c: Color) -> [f32; 3] {
    [c.red(), c.green(), c.blue()].map(|v| v as f32 / 255.0)
}

/// `#RRGGBB`, with or without the `#`.
pub fn parse_hex(s: &str) -> Option<Color> {
    let h = s.trim().trim_start_matches('#');
    let ok = h.len() == 6 && h.bytes().all(|c| c.is_ascii_hexdigit());
    ok.then(|| u32::from_str_radix(h, 16).ok().map(color)).flatten()
}

pub fn parse(hex: &str) -> Color {
    parse_hex(hex).unwrap_or(color(ACCENT))
}

pub fn to_hex(c: Color) -> String {
    format!("#{:02X}{:02X}{:02X}", c.red(), c.green(), c.blue())
}

/// The default scheme with the hue and saturation of `seed`. Luminance stays, so text is readable with any seed.
pub fn palette(seed: Color) -> Palette {
    let (base, new) = (hsl(color(ACCENT)), hsl(seed));
    let shift = |rgb| {
        let (h, s, _) = hsl(color(rgb));
        let (h, s) = ((h + new.0 - base.0).rem_euclid(360.0), (s * new.1 / base.1).min(1.0));
        let target = luminance(channels(color(rgb)));
        let (mut low, mut high) = (0.0, 1.0);
        for _ in 0..20 {
            let l = (low + high) / 2.0;
            if luminance(from_hsl((h, s, l))) < target { low = l } else { high = l }
        }
        let [r, g, b] = from_hsl((h, s, high)).map(|v| (v * 255.0).round() as u8);
        Color::from_rgb_u8(r, g, b)
    };
    Palette {
        seed,
        primary: shift(0x80D4C8),
        on_primary: shift(0x0A3731),
        primary_container: shift(0x264C46),
        on_primary_container: shift(0x9CF1E4),
        secondary_container: shift(0x334B47),
        on_secondary_container: shift(0xCCE8E3),
        surface: shift(0x0E1513),
        surface_container_low: shift(0x161D1C),
        surface_container: shift(0x1A2120),
        surface_container_high: shift(0x252B2A),
        surface_container_highest: shift(0x303635),
        on_surface: shift(0xDDE4E1),
        on_surface_variant: shift(0xBEC9C6),
        outline: shift(0x899390),
        outline_variant: shift(0x3F4947),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_seed_gives_the_designed_colours() {
        let p = palette(parse("#80D4C8"));
        assert_eq!([p.surface, p.surface_container, p.primary_container, p.primary].map(to_hex), ["#0E1513", "#1A2120", "#264C46", "#80D4C8"]);
        assert_eq!([p.on_surface, p.on_surface_variant, p.outline_variant, p.on_primary].map(to_hex), ["#DDE4E1", "#BEC9C6", "#3F4947", "#0A3731"]);
        let rail = palette(parse("#8AB4F8")).surface_container_low;
        assert!(rail.blue() > rail.green() && rail.green() > rail.red());
    }

    #[test]
    fn any_seed_is_readable() {
        for seed in ["#000000", "#FFFFFF", "#0000FF", "#FFFF00", "#F2A7C3", "#400010"] {
            let p = palette(parse(seed));
            for (text, back) in [
                (p.on_primary, p.primary),
                (p.on_primary_container, p.primary_container),
                (p.on_secondary_container, p.secondary_container),
                (p.on_surface_variant, p.surface_container_highest),
                (p.primary, p.surface_container),
            ] {
                let (a, b) = (luminance(channels(text)), luminance(channels(back)));
                assert!((a.max(b) + 0.05) / (a.min(b) + 0.05) >= 4.5, "{seed}: {} on {}", to_hex(text), to_hex(back));
            }
        }
    }

    #[test]
    fn reads_hex() {
        assert_eq!(parse_hex(" f2a7c3 "), parse_hex("#F2A7C3"));
        assert!(["", "#FFF", "#+12345", "nonsense"].iter().all(|s| parse_hex(s).is_none()));
        assert_eq!(parse("nonsense"), color(ACCENT));
    }
}
