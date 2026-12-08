//! Look & feel: fonts (Inter, JetBrains Mono, bundled symbol fonts), light/dark palettes,
//! spacing and corner radii. Everything here is applied once at startup / on theme change.

use eframe::egui::{
    self, epaint::Shadow, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin,
    Stroke, TextStyle, Theme, ThemePreference, Visuals,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// User's theme choice (stored in settings).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ThemeChoice {
    #[default]
    System,
    Light,
    /// Soft slate grey: between light and dark.
    Medium,
    Dark,
}

impl ThemeChoice {
    pub const ALL: [ThemeChoice; 4] = [ThemeChoice::System, ThemeChoice::Light, ThemeChoice::Medium, ThemeChoice::Dark];

    pub fn label(self) -> &'static str {
        match self {
            ThemeChoice::System => "Follow system",
            ThemeChoice::Light => "Light",
            ThemeChoice::Medium => "Medium (soft grey)",
            ThemeChoice::Dark => "Dark",
        }
    }

    fn preference(self) -> ThemePreference {
        match self {
            ThemeChoice::System => ThemePreference::System,
            ThemeChoice::Light => ThemePreference::Light,
            // Medium is a dark-mode palette (light text on grey).
            ThemeChoice::Medium | ThemeChoice::Dark => ThemePreference::Dark,
        }
    }
}

/// Font family for headings / emphasized UI text.
pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

/// Medium theme active (it uses egui's dark slot with a softer palette).
static MEDIUM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn medium() -> bool {
    MEDIUM.load(std::sync::atomic::Ordering::Relaxed)
}

/// Brand accent (orange: primary buttons, active tab underline, links, selection).
pub fn accent(dark: bool) -> Color32 {
    if dark { Color32::from_rgb(231, 110, 49) } else { Color32::from_rgb(208, 86, 24) }
}

/// Which of the three palettes is on screen right now.
fn current(dark: bool) -> Palette {
    match (dark, medium()) {
        (false, _) => Palette::Light,
        (true, true) => Palette::Medium,
        (true, false) => Palette::Dark,
    }
}

/// Darkest surface: toolbar, status bar (the window "chrome").
pub fn chrome(dark: bool) -> Color32 {
    match current(dark) {
        Palette::Medium => Color32::from_rgb(36, 33, 31),
        Palette::Dark => Color32::from_rgb(18, 17, 16),
        Palette::Light => Color32::from_rgb(250, 249, 247),
    }
}

/// Raised surface: sidebar, cards, dialogs.
pub fn raised(dark: bool) -> Color32 {
    match current(dark) {
        Palette::Medium => Color32::from_rgb(46, 43, 40),
        Palette::Dark => Color32::from_rgb(27, 25, 24),
        Palette::Light => Color32::from_rgb(245, 243, 240),
    }
}

/// Hairline between surfaces.
pub fn border(dark: bool) -> Color32 {
    match current(dark) {
        Palette::Medium => Color32::from_rgb(66, 61, 57),
        Palette::Dark => Color32::from_rgb(52, 49, 46),
        Palette::Light => Color32::from_rgb(226, 221, 216),
    }
}

/// Install fonts, styles and the theme preference.
pub fn install(ctx: &egui::Context, choice: ThemeChoice) {
    ctx.set_fonts(fonts());
    apply_styles(ctx, choice);
}

/// Spacing, text styles and palettes for both egui theme slots. The dark slot holds the
/// Medium palette while Medium is chosen.
fn apply_styles(ctx: &egui::Context, choice: ThemeChoice) {
    let med = choice == ThemeChoice::Medium;
    MEDIUM.store(med, std::sync::atomic::Ordering::Relaxed);
    for theme in [Theme::Light, Theme::Dark] {
        ctx.style_mut_of(theme, |style| {
            style.text_styles = [
                (TextStyle::Small, FontId::new(11.0, FontFamily::Proportional)),
                (TextStyle::Body, FontId::new(13.0, FontFamily::Proportional)),
                (TextStyle::Button, FontId::new(13.0, FontFamily::Proportional)),
                (TextStyle::Heading, FontId::new(17.0, semibold())),
                (TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace)),
            ]
            .into();
            let s = &mut style.spacing;
            s.item_spacing = egui::vec2(8.0, 6.0);
            s.button_padding = egui::vec2(10.0, 4.0);
            s.interact_size.y = 26.0;
            s.indent = 14.0;
            s.window_margin = Margin::same(16);
            s.menu_margin = Margin::same(6);
            s.combo_width = 120.0;
            style.visuals = match theme {
                Theme::Light => visuals(Palette::Light),
                Theme::Dark if med => visuals(Palette::Medium),
                Theme::Dark => visuals(Palette::Dark),
            };
        });
    }
    ctx.set_theme(choice.preference());
}

pub fn set_choice(ctx: &egui::Context, choice: ThemeChoice) {
    apply_styles(ctx, choice);
}

fn fonts() -> FontDefinitions {
    let mut f = FontDefinitions::default();
    let add = |f: &mut FontDefinitions, name: &str, bytes: &'static [u8]| {
        f.font_data.insert(name.to_owned(), Arc::new(FontData::from_static(bytes)));
    };
    add(&mut f, "Inter", include_bytes!("../assets/fonts/Inter-Regular.ttf"));
    add(&mut f, "Inter-SemiBold", include_bytes!("../assets/fonts/Inter-SemiBold.ttf"));
    add(&mut f, "JetBrainsMono", include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf"));
    // Symbols/emoji used by the UI (☰ 📊 🔑 …), bundled so they render the same on every OS.
    add(&mut f, "NotoEmoji", epaint_default_fonts::NOTO_EMOJI_REGULAR);
    add(&mut f, "EmojiIcon", epaint_default_fonts::EMOJI_ICON);

    let fallbacks: Vec<String> = ["NotoEmoji", "EmojiIcon"].iter().map(|s| s.to_string()).collect();
    let prop = f.families.entry(FontFamily::Proportional).or_default();
    let mut list = vec!["Inter".to_string()];
    list.extend(prop.iter().cloned());
    list.extend(fallbacks.iter().cloned());
    *prop = list;

    let mono = f.families.entry(FontFamily::Monospace).or_default();
    let mut list = vec!["JetBrainsMono".to_string()];
    list.extend(mono.iter().cloned());
    list.extend(fallbacks.iter().cloned());
    *mono = list;

    let mut semi = vec!["Inter-SemiBold".to_string()];
    semi.extend(f.families[&FontFamily::Proportional].iter().skip(1).cloned());
    f.families.insert(semibold(), semi);
    f
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Palette {
    Light,
    Medium,
    Dark,
}

fn visuals(palette: Palette) -> Visuals {
    let dark = palette != Palette::Light;
    let mut v = if dark { Visuals::dark() } else { Visuals::light() };
    let c = |r, g, b| Color32::from_rgb(r, g, b);
    let accent = accent(dark);

    // Warm, slightly brown greys (pgjumbo-like), one accent.
    // (panel, window, input bg, faint rows, border, text, weak text, hover, pressed)
    let (panel, window, input, faint, border, text, weak, hover, pressed) = if palette == Palette::Medium {
        (
            c(41, 38, 35),
            c(46, 43, 40),
            c(33, 30, 28),
            c(44, 41, 38),
            c(66, 61, 57),
            c(236, 233, 229),
            c(172, 165, 159),
            c(58, 54, 50),
            c(70, 65, 60),
        )
    } else if dark {
        (
            c(22, 20, 19),
            c(27, 25, 24),
            c(19, 17, 16),
            c(26, 24, 23),
            c(52, 49, 46),
            c(241, 238, 234),
            c(165, 158, 152),
            c(40, 37, 35),
            c(52, 49, 46),
        )
    } else {
        (
            c(255, 255, 255),
            c(245, 243, 240),
            c(255, 255, 255),
            c(249, 247, 245),
            c(226, 221, 216),
            c(28, 25, 23),
            c(110, 103, 97),
            c(236, 232, 228),
            c(226, 221, 216),
        )
    };

    v.panel_fill = panel;
    v.window_fill = window;
    v.extreme_bg_color = input;
    v.text_edit_bg_color = Some(input);
    v.faint_bg_color = faint;
    v.code_bg_color = match palette {
        Palette::Medium => c(54, 50, 46),
        Palette::Dark => c(33, 31, 29),
        Palette::Light => c(243, 240, 237),
    };
    v.window_stroke = Stroke::new(1.0, border);
    v.override_text_color = Some(text);
    v.weak_text_color = Some(weak);
    v.hyperlink_color = accent;
    v.selection.bg_fill = accent.linear_multiply(if dark { 0.32 } else { 0.18 });
    v.selection.stroke = Stroke::new(1.0, accent);
    v.warn_fg_color = c(217, 145, 40);
    v.error_fg_color = if dark { c(248, 113, 113) } else { c(220, 38, 38) };
    v.window_corner_radius = CornerRadius::same(8);
    v.menu_corner_radius = CornerRadius::same(6);
    let shadow_alpha = match palette {
        Palette::Dark => 110,
        Palette::Medium => 80,
        Palette::Light => 38,
    };
    v.window_shadow = Shadow { offset: [0, 8], blur: 28, spread: 0, color: Color32::from_black_alpha(shadow_alpha) };
    v.popup_shadow = Shadow { offset: [0, 4], blur: 16, spread: 0, color: Color32::from_black_alpha(shadow_alpha) };
    v.striped = true;
    v.indent_has_left_vline = false;
    v.collapsing_header_frame = false;

    let r = CornerRadius::same(6);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = panel;
    w.noninteractive.weak_bg_fill = panel;
    w.noninteractive.bg_stroke = Stroke::new(1.0, border);
    w.noninteractive.fg_stroke = Stroke::new(1.0, text);
    w.noninteractive.corner_radius = r;

    // "Ghost" buttons: a hairline border, almost the surface colour.
    w.inactive.bg_fill = match palette {
        Palette::Medium => c(50, 46, 43),
        Palette::Dark => c(29, 27, 26),
        Palette::Light => c(255, 255, 255),
    };
    w.inactive.weak_bg_fill = w.inactive.bg_fill;
    w.inactive.bg_stroke = Stroke::new(1.0, border);
    w.inactive.fg_stroke = Stroke::new(1.0, text);
    w.inactive.corner_radius = r;

    w.hovered.bg_fill = hover;
    w.hovered.weak_bg_fill = hover;
    w.hovered.bg_stroke = Stroke::new(1.0, border);
    w.hovered.fg_stroke = Stroke::new(1.5, text);
    w.hovered.corner_radius = r;
    w.hovered.expansion = 0.0;

    w.active.bg_fill = pressed;
    w.active.weak_bg_fill = pressed;
    w.active.bg_stroke = Stroke::new(1.0, accent);
    w.active.fg_stroke = Stroke::new(1.5, text);
    w.active.corner_radius = r;
    w.active.expansion = 0.0;

    w.open.bg_fill = hover;
    w.open.weak_bg_fill = hover;
    w.open.bg_stroke = Stroke::new(1.0, border);
    w.open.fg_stroke = Stroke::new(1.0, text);
    w.open.corner_radius = r;
    v
}

/// Colour of table (accent orange) / view (violet) icons.
pub fn primary(ui: &egui::Ui, text: &str) -> egui::Button<'static> {
    let dark = ui.visuals().dark_mode;
    egui::Button::new(egui::RichText::new(text.to_owned()).color(Color32::WHITE).family(semibold()))
        .fill(accent(dark))
        .stroke(Stroke::NONE)
}

/// Thin vertical divider for toolbars.
pub fn vsep(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(1.0, 18.0), egui::Sense::hover());
    ui.painter().vline(rect.center().x, rect.y_range(), Stroke::new(1.0, border(ui.visuals().dark_mode)));
}


/// RGBA window / dock icon rendered in software.
pub fn icon_rgba(size: u32) -> Vec<u8> {
    let s = size as f32;
    let mut out = vec![0u8; (size * size * 4) as usize];
    let (c, rot) = ((s / 2.0, s / 2.0), -0.45f32);
    let (rx, ry, w) = (s * 0.42, s * 0.10, s * 0.045);
    let corner = s * 0.22;
    let (sn, co) = rot.sin_cos();
    let n = 4; // supersampling
    for py in 0..size {
        for px in 0..size {
            let (mut tile, mut white) = (0.0f32, 0.0f32);
            let mut grad = 0.0f32;
            for sy in 0..n {
                for sx in 0..n {
                    let x = px as f32 + (sx as f32 + 0.5) / n as f32;
                    let y = py as f32 + (sy as f32 + 0.5) / n as f32;
                    // Rounded square (with a small margin like macOS icons).
                    let m = s * 0.06;
                    let qx = (x - c.0).abs() - (s / 2.0 - m - corner);
                    let qy = (y - c.1).abs() - (s / 2.0 - m - corner);
                    let d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - corner;
                    if d > 0.0 {
                        continue;
                    }
                    tile += 1.0;
                    grad += y / s;
                    // Planet, orbit (back half hidden by the planet, front half with a gap), moon.
                    let (dx, dy) = (x - c.0, y - c.1);
                    let planet = dx * dx + dy * dy <= (s * 0.19).powi(2);
                    let lx = dx * co + dy * sn;
                    let ly = -dx * sn + dy * co;
                    let f = (lx / rx).powi(2) + (ly / ry).powi(2) - 1.0;
                    let g = ((2.0 * lx / (rx * rx)).powi(2) + (2.0 * ly / (ry * ry)).powi(2)).sqrt();
                    let dist = (f / g).abs();
                    let ring = dist <= w / 2.0;
                    let gap = dist <= w * 1.1;
                    let front = ly >= 0.0;
                    let mut on = planet;
                    if front && gap {
                        on = false;
                    }
                    if ring && (front || !planet) {
                        on = true;
                    }
                    let t = 36.0 / 64.0 * std::f32::consts::TAU;
                    let (mx, my) = (rx * t.cos(), ry * t.sin());
                    let (mx, my) = (c.0 + mx * co - my * sn, c.1 + mx * sn + my * co);
                    on |= (x - mx).powi(2) + (y - my).powi(2) <= (s * 0.055).powi(2);
                    if on {
                        white += 1.0;
                    }
                }
            }
            if tile == 0.0 {
                continue;
            }
            let k = (n * n) as f32;
            let g = grad / tile; // 0 top → 1 bottom
            let (r1, g1, b1) = (70.0, 150.0, 240.0);
            let (r2, g2, b2) = (30.0, 90.0, 200.0);
            let mix = |a: f32, b: f32| a + (b - a) * g;
            let wf = white / tile;
            let px_c = |base: f32| (base * (1.0 - wf) + 255.0 * wf).round() as u8;
            let i = ((py * size + px) * 4) as usize;
            out[i] = px_c(mix(r1, r2));
            out[i + 1] = px_c(mix(g1, g2));
            out[i + 2] = px_c(mix(b1, b2));
            out[i + 3] = (tile / k * 255.0).round() as u8;
        }
    }
    out
}

/// The app icon as a PNG file (RGBA, uncompressed deflate) — enough for `install.sh` to
/// build the .app / desktop icon without an image crate.
pub fn icon_png(size: u32) -> Vec<u8> {
    let rgba = icon_rgba(size);
    // Raw scanlines, each prefixed with filter type 0.
    let row = (size * 4) as usize;
    let mut raw = Vec::with_capacity((row + 1) * size as usize);
    for y in 0..size as usize {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * row..(y + 1) * row]);
    }
    // zlib stream of stored (uncompressed) deflate blocks.
    let mut z = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    while let Some(c) = chunks.next() {
        z.push(if chunks.peek().is_none() { 1 } else { 0 });
        let n = c.len() as u16;
        z.extend_from_slice(&n.to_le_bytes());
        z.extend_from_slice(&(!n).to_le_bytes());
        z.extend_from_slice(c);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &x in &raw {
        a = (a + x as u32) % 65_521;
        b = (b + a) % 65_521;
    }
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());

    let mut out = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let mut chunk = |kind: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc32(&out[start..]).to_be_bytes());
    };
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    chunk(b"IHDR", &ihdr);
    chunk(b"IDAT", &z);
    chunk(b"IEND", &[]);
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 == 1 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
        }
    }
    !c
}
