use std::collections::HashSet;
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;
#[cfg(target_arch = "wasm32")]
use web_time::Instant;

use cm_core::DEFAULT_TERMINAL_FONT_FAMILY;
use cosmic_text::{
    Attrs, Buffer, CacheKey, CacheKeyFlags, Fallback, Family, FontSystem, Metrics,
    PlatformFallback, Shaping, Style, SwashCache, SwashContent, Weight, Wrap, fontdb,
};
use unicode_script::Script;

use super::{CellMetrics, FONT_BOLD, FONT_BOLD_ITALIC, FONT_ITALIC, FONT_REGULAR, FONT_SYMBOLS};

const BUNDLED_BASE_FAMILY: &str = "JetBrains Mono";
const SYMBOLS_FAMILY: &str = "Symbols Nerd Font Mono";
const PRIMARY_METRICS_SAMPLE: char = 'M';

/// Map the persisted legacy default alias (`"JetBrainsMono Nerd Font Mono"`)
/// onto the unpatched bundled `"JetBrains Mono"` base family so Powerline and
/// Nerd Font glyphs come from the single `SymbolsNerdFontMono-Regular.ttf`
/// fallback without changing the user-facing setting value.
fn fontdb_family_name(requested: &str) -> &str {
    if requested.eq_ignore_ascii_case(DEFAULT_TERMINAL_FONT_FAMILY) {
        BUNDLED_BASE_FAMILY
    } else {
        requested
    }
}

fn extend_with_new<T: Eq + Hash>(set: &mut HashSet<T>, items: impl IntoIterator<Item = T>) -> bool {
    let before = set.len();
    set.extend(items);
    set.len() != before
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum FontStyle {
    Regular,
    Bold,
    Italic,
    BoldItalic,
}

impl FontStyle {
    fn weight_and_style(self) -> (Weight, Style) {
        match self {
            Self::Regular => (Weight::NORMAL, Style::Normal),
            Self::Bold => (Weight::BOLD, Style::Normal),
            Self::Italic => (Weight::NORMAL, Style::Italic),
            Self::BoldItalic => (Weight::BOLD, Style::Italic),
        }
    }

    fn attrs(self, family: &str) -> Attrs<'_> {
        let (weight, style) = self.weight_and_style();
        Attrs::new()
            .family(Family::Name(family))
            .weight(weight)
            .style(style)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GlyphSource {
    BundledBase,
    BundledSymbols,
    SystemFallback { family: Box<str> },
    Missing,
}

#[derive(Debug, Clone)]
pub(super) enum GlyphPixels {
    Mask(Vec<u8>),
    Color(Vec<u8>),
}

#[derive(Debug, Clone)]
pub(super) struct RasterizedLayer {
    pub width: u32,
    pub height: u32,
    pub left: i32,
    /// Offset above the primary baseline.
    pub top: i32,
    pub pixels: GlyphPixels,
}

#[derive(Debug, Clone)]
pub(super) struct RasterizedCluster {
    pub layers: Vec<RasterizedLayer>,
    pub source: GlyphSource,
}

impl RasterizedCluster {
    fn missing() -> Self {
        Self {
            layers: Vec::new(),
            source: GlyphSource::Missing,
        }
    }

    fn has_ink(&self) -> bool {
        self.layers.iter().any(|layer| match &layer.pixels {
            GlyphPixels::Mask(data) => data.iter().any(|&alpha| alpha != 0),
            GlyphPixels::Color(data) => data
                .chunks_exact(4)
                .any(|rgba| rgba.get(3).is_some_and(|&alpha| alpha != 0)),
        })
    }
}

pub(super) struct FontRequest<'a> {
    pub grapheme: &'a str,
    pub style: FontStyle,
    pub physical_px: f32,
    pub preferred_family: &'a str,
}

pub(super) trait FontBackend: Send {
    fn primary_metrics(
        &mut self,
        preferred_family: &str,
        physical_px: f32,
    ) -> Result<CellMetrics, String>;

    fn rasterize(&mut self, request: FontRequest<'_>) -> Result<RasterizedCluster, String>;
}

struct FontSystemInner {
    backend: Box<dyn FontBackend>,
    families: Vec<String>,
}

/// Process-wide terminal font owner. Starts instantly from bundled faces via
/// [`Self::shared_fast_startup`] and can atomically upgrade in place once a
/// background OS font scan finishes; each renderer keeps only its own bounded
/// grapheme atlas.
pub struct TerminalFontSystem {
    inner: Mutex<FontSystemInner>,
    #[cfg(not(target_arch = "wasm32"))]
    os_scan_started: AtomicBool,
    os_fonts_loaded: AtomicBool,
    sync_scan_guard: Mutex<()>,
}

impl std::fmt::Debug for TerminalFontSystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let families = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .families
            .clone();
        f.debug_struct("TerminalFontSystem")
            .field("families", &families)
            .finish_non_exhaustive()
    }
}

impl TerminalFontSystem {
    /// Construct (or fetch) the shared process font system initialized
    /// immediately from the 5 bundled faces only (`< 1 ms`, zero OS font
    /// directory scans).
    #[must_use]
    pub fn shared_fast_startup() -> Arc<Self> {
        static SHARED: OnceLock<Arc<TerminalFontSystem>> = OnceLock::new();
        SHARED
            .get_or_init(|| {
                let started = Instant::now();
                let backend = CosmicTextBackend::new_bundled_only();
                let families = vec![DEFAULT_TERMINAL_FONT_FAMILY.to_owned()];
                tracing::info!(
                    elapsed_ms = started.elapsed().as_millis(),
                    family_count = families.len(),
                    "constructed bundled-only terminal font system"
                );
                Arc::new(Self {
                    inner: Mutex::new(FontSystemInner {
                        backend: Box::new(backend),
                        families,
                    }),
                    #[cfg(not(target_arch = "wasm32"))]
                    os_scan_started: AtomicBool::new(false),
                    os_fonts_loaded: AtomicBool::new(false),
                    sync_scan_guard: Mutex::new(()),
                })
            })
            .clone()
    }

    /// Construct the shared production font system with full synchronous OS
    /// font discovery. Cheap after the first call.
    #[must_use]
    pub fn shared() -> Arc<Self> {
        let fonts = Self::shared_fast_startup();
        fonts.ensure_os_fonts_loaded_sync();
        fonts
    }

    fn ensure_os_fonts_loaded_sync(&self) {
        if self.os_fonts_loaded.load(Ordering::Acquire) {
            return;
        }
        let _guard = self
            .sync_scan_guard
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.os_fonts_loaded.load(Ordering::Acquire) {
            return;
        }
        #[cfg(not(target_arch = "wasm32"))]
        self.os_scan_started.store(true, Ordering::Release);
        let started = Instant::now();
        let mut backend = CosmicTextBackend::new();
        let families = backend.available_monospace_families();
        let family_count = families.len();
        self.install_backend(Box::new(backend), families);
        self.os_fonts_loaded.store(true, Ordering::Release);
        tracing::info!(
            elapsed_ms = started.elapsed().as_millis(),
            family_count,
            "constructed terminal font system"
        );
    }

    /// Spawn a single named background thread (`"terminal-font-scan"`) to
    /// enumerate OS fonts, atomically upgrade `fonts`, and invoke `on_ready`.
    ///
    /// Guarded by an `AtomicBool` so at most one background scan runs per
    /// `TerminalFontSystem` instance.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn spawn_os_font_scan(fonts: Arc<Self>, on_ready: impl FnOnce() + Send + 'static) {
        if fonts.os_fonts_loaded.load(Ordering::Acquire)
            || fonts.os_scan_started.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let spawn_fonts = Arc::clone(&fonts);
        let spawn_result = std::thread::Builder::new()
            .name("terminal-font-scan".to_owned())
            .spawn(move || {
                let started = Instant::now();
                let mut backend = CosmicTextBackend::new();
                let families = backend.available_monospace_families();
                let family_count = families.len();
                spawn_fonts.install_backend(Box::new(backend), families);
                spawn_fonts.os_fonts_loaded.store(true, Ordering::Release);
                tracing::info!(
                    elapsed_ms = started.elapsed().as_millis(),
                    family_count,
                    "completed background OS terminal font scan"
                );
                on_ready();
            });
        if let Err(error) = spawn_result {
            fonts.os_scan_started.store(false, Ordering::Release);
            tracing::warn!(%error, "failed to spawn background terminal font scan thread");
        }
    }

    fn install_backend(&self, backend: Box<dyn FontBackend>, families: Vec<String>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.backend = backend;
        inner.families = families;
    }

    /// Usable monospace families: bundled default first, all remaining names sorted and
    /// deduplicated case-insensitively.
    #[must_use]
    pub fn available_monospace_families(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .families
            .clone()
    }

    pub(crate) fn resolve_family(&self, requested: &str) -> String {
        let trimmed = requested.trim();
        if trimmed.eq_ignore_ascii_case(BUNDLED_BASE_FAMILY) {
            return BUNDLED_BASE_FAMILY.to_owned();
        }
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .families
            .iter()
            .find(|family| family.eq_ignore_ascii_case(trimmed))
            .cloned()
            .unwrap_or_else(|| DEFAULT_TERMINAL_FONT_FAMILY.to_owned())
    }

    pub(super) fn primary_metrics(&self, family: &str, px: f32) -> CellMetrics {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .backend
            .primary_metrics(family, px)
            .or_else(|_| {
                inner
                    .backend
                    .primary_metrics(DEFAULT_TERMINAL_FONT_FAMILY, px)
            })
            .expect("bundled default font must provide terminal metrics")
    }

    pub(super) fn rasterize(&self, request: FontRequest<'_>) -> RasterizedCluster {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .backend
            .rasterize(request)
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "terminal grapheme rasterization failed");
                RasterizedCluster::missing()
            })
    }

    #[cfg(test)]
    pub(super) fn with_test_backend(
        backend: impl FontBackend + 'static,
        families: Vec<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(FontSystemInner {
                backend: Box::new(backend),
                families,
            }),
            #[cfg(not(target_arch = "wasm32"))]
            os_scan_started: AtomicBool::new(false),
            os_fonts_loaded: AtomicBool::new(false),
            sync_scan_guard: Mutex::new(()),
        })
    }
}

struct TerminalFallback {
    platform: PlatformFallback,
    common: Vec<&'static str>,
}

impl TerminalFallback {
    fn new() -> Self {
        let platform = PlatformFallback;
        let mut common = Vec::with_capacity(platform.common_fallback().len() + 1);
        common.push(SYMBOLS_FAMILY);
        common.extend(
            platform
                .common_fallback()
                .iter()
                .copied()
                .filter(|family| !family.eq_ignore_ascii_case(SYMBOLS_FAMILY)),
        );
        Self { platform, common }
    }
}

impl Fallback for TerminalFallback {
    fn common_fallback(&self) -> &[&'static str] {
        &self.common
    }

    fn forbidden_fallback(&self) -> &[&'static str] {
        self.platform.forbidden_fallback()
    }

    fn script_fallback(&self, script: Script, locale: &str) -> &[&'static str] {
        self.platform.script_fallback(script, locale)
    }
}

struct PrimaryFontMetrics {
    cell: CellMetrics,
    advance_em: f32,
}

fn is_powerline_glyph(ch: char) -> bool {
    matches!(ch as u32, 0xE0A0..=0xE0DF)
}

fn is_variation_selector(ch: char) -> bool {
    matches!(ch as u32, 0xFE0E | 0xFE0F)
}

fn mask_image_data(image: &cosmic_text::SwashImage) -> Option<Vec<u8>> {
    match image.content {
        SwashContent::Mask => Some(image.data.clone()),
        SwashContent::SubpixelMask => Some(
            image
                .data
                .chunks_exact(4)
                .map(|rgba| rgba.iter().copied().max().unwrap_or(0))
                .collect(),
        ),
        SwashContent::Color => None,
    }
}

fn crop_nonzero_alpha(data: &[u8], width: u32, height: u32) -> Option<(u32, u32, u32, u32)> {
    let mut min_x = width;
    let mut min_y = height;
    let mut max_x = 0u32;
    let mut max_y = 0u32;
    let mut any = false;
    for y in 0..height {
        let row = &data[(y * width) as usize..((y + 1) * width) as usize];
        for (x, &alpha) in row.iter().enumerate() {
            if alpha != 0 {
                let x = x as u32;
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
                any = true;
            }
        }
    }
    any.then_some((min_x, min_y, max_x - min_x + 1, max_y - min_y + 1))
}

/// Area-average resample a cropped single-channel alpha mask into `(dst_w, dst_h)`.
fn resample_mask_area(
    src: &[u8],
    src_stride: u32,
    crop: (u32, u32, u32, u32),
    dst_w: u32,
    dst_h: u32,
) -> Vec<u8> {
    let (crop_x, crop_y, crop_w, crop_h) = crop;
    let mut out = vec![0u8; (dst_w * dst_h) as usize];
    if crop_w == 0 || crop_h == 0 || dst_w == 0 || dst_h == 0 {
        return out;
    }
    let scale_x = crop_w as f32 / dst_w as f32;
    let scale_y = crop_h as f32 / dst_h as f32;
    for dy in 0..dst_h {
        let sy0 = crop_y as f32 + dy as f32 * scale_y;
        let sy1 = crop_y as f32 + (dy + 1) as f32 * scale_y;
        let iy0 = sy0.floor().max(0.0) as u32;
        let iy1 = sy1.ceil().min((crop_y + crop_h) as f32) as u32;
        for dx in 0..dst_w {
            let sx0 = crop_x as f32 + dx as f32 * scale_x;
            let sx1 = crop_x as f32 + (dx + 1) as f32 * scale_x;
            let ix0 = sx0.floor().max(0.0) as u32;
            let ix1 = sx1.ceil().min((crop_x + crop_w) as f32) as u32;
            let mut acc = 0.0f32;
            let mut weight = 0.0f32;
            for sy in iy0..iy1 {
                let wy = (sy1.min((sy + 1) as f32) - sy0.max(sy as f32)).max(0.0);
                if wy == 0.0 {
                    continue;
                }
                let row_off = (sy * src_stride) as usize;
                for sx in ix0..ix1 {
                    let wx = (sx1.min((sx + 1) as f32) - sx0.max(sx as f32)).max(0.0);
                    let w = wx * wy;
                    if w > 0.0 {
                        acc += f32::from(src[row_off + sx as usize]) * w;
                        weight += w;
                    }
                }
            }
            let val = if weight > 0.0 {
                (acc / weight).round().clamp(0.0, 255.0) as u8
            } else {
                0
            };
            out[(dy * dst_w + dx) as usize] = val;
        }
    }
    out
}

struct CosmicTextBackend {
    primary: FontSystem,
    retry: Option<FontSystem>,
    swash: SwashCache,
    bundled_base: HashSet<fontdb::ID>,
    bundled_symbols: HashSet<fontdb::ID>,
    symbols_face_id: Option<fontdb::ID>,
    quarantined: HashSet<fontdb::ID>,
    face_bound: usize,
    first_retry_construction: Option<Duration>,
}

impl CosmicTextBackend {
    fn bundled_font_sources() -> impl Iterator<Item = fontdb::Source> {
        [
            FONT_REGULAR,
            FONT_BOLD,
            FONT_ITALIC,
            FONT_BOLD_ITALIC,
            FONT_SYMBOLS,
        ]
        .into_iter()
        .map(|bytes| fontdb::Source::Binary(Arc::new(bytes.to_vec())))
    }

    /// Construct a backend containing strictly the 5 embedded binary faces
    /// with zero OS font directory scans (`< 1 ms`).
    fn new_bundled_only() -> Self {
        let mut db = fontdb::Database::new();
        for source in Self::bundled_font_sources() {
            db.load_font_source(source);
        }
        Self::from_locale_and_db("en-US".to_owned(), db)
    }

    fn new() -> Self {
        let initial = FontSystem::new_with_fonts(Self::bundled_font_sources());
        let (locale, db) = initial.into_locale_and_db();
        Self::from_locale_and_db(locale, db)
    }

    fn from_locale_and_db(locale: String, mut db: fontdb::Database) -> Self {
        let mut bundled_base = HashSet::new();
        let mut bundled_symbols = HashSet::new();
        let mut symbols_face_id = None;
        for face in db.faces() {
            let bundled = matches!(face.source, fontdb::Source::Binary(_));
            if !bundled {
                continue;
            }
            if face.families.iter().any(|(name, _)| {
                name.eq_ignore_ascii_case(BUNDLED_BASE_FAMILY)
                    || name.eq_ignore_ascii_case(DEFAULT_TERMINAL_FONT_FAMILY)
            }) {
                bundled_base.insert(face.id);
            } else if face
                .families
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(SYMBOLS_FAMILY))
            {
                bundled_symbols.insert(face.id);
                if symbols_face_id.is_none() {
                    symbols_face_id = Some(face.id);
                }
            }
        }
        // `new_with_fonts` scans the OS before adding supplied binaries. Remove installed
        // duplicates of the bundled family names (and legacy alias) so CSS matching cannot
        // put an arbitrary system copy ahead of ConMan's pinned faces.
        let installed_duplicates = db
            .faces()
            .filter(|face| !matches!(face.source, fontdb::Source::Binary(_)))
            .filter(|face| {
                face.families.iter().any(|(name, _)| {
                    name.eq_ignore_ascii_case(DEFAULT_TERMINAL_FONT_FAMILY)
                        || name.eq_ignore_ascii_case(BUNDLED_BASE_FAMILY)
                        || name.eq_ignore_ascii_case(SYMBOLS_FAMILY)
                })
            })
            .map(|face| face.id)
            .collect::<Vec<_>>();
        for id in installed_duplicates {
            db.remove_face(id);
        }
        let face_bound = db.len();
        let primary =
            FontSystem::new_with_locale_and_db_and_fallback(locale, db, TerminalFallback::new());
        Self {
            primary,
            retry: None,
            swash: SwashCache::new(),
            bundled_base,
            bundled_symbols,
            symbols_face_id,
            quarantined: HashSet::new(),
            face_bound,
            first_retry_construction: None,
        }
    }

    fn available_monospace_families(&mut self) -> Vec<String> {
        let mut families = self
            .primary
            .db()
            .faces()
            .filter(|face| face.monospaced)
            .flat_map(|face| face.families.iter().map(|(name, _)| name.clone()))
            .filter(|name| !name.trim().is_empty())
            .collect::<Vec<_>>();
        families.sort_by(|a, b| {
            a.to_ascii_lowercase()
                .cmp(&b.to_ascii_lowercase())
                .then_with(|| a.cmp(b))
        });
        families.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        families.retain(|family| Self::metrics_for(&mut self.primary, family, 16.0).is_ok());
        families.retain(|family| {
            !family.eq_ignore_ascii_case(DEFAULT_TERMINAL_FONT_FAMILY)
                && !family.eq_ignore_ascii_case(BUNDLED_BASE_FAMILY)
        });
        families.insert(0, DEFAULT_TERMINAL_FONT_FAMILY.to_owned());
        families
    }

    fn primary_font_metrics(
        system: &mut FontSystem,
        preferred_family: &str,
        physical_px: f32,
    ) -> Result<PrimaryFontMetrics, String> {
        let family = Family::Name(fontdb_family_name(preferred_family));
        let id = system
            .db()
            .query(&fontdb::Query {
                families: &[family],
                weight: Weight::NORMAL,
                stretch: fontdb::Stretch::Normal,
                style: Style::Normal,
            })
            .ok_or_else(|| format!("font family not found: {preferred_family}"))?;
        let font = system
            .get_font(id, Weight::NORMAL)
            .ok_or_else(|| format!("font face failed to load: {preferred_family}"))?;
        let swash = font.as_swash();
        let metrics = swash.metrics(&[]);
        let units = f32::from(metrics.units_per_em).max(1.0);
        let scale = physical_px / units;
        let glyph_metrics = swash.glyph_metrics(&[]);
        let charmap = swash.charmap();
        let missing = (b' '..=b'~')
            .map(char::from)
            .filter(|&ch| charmap.map(ch) == 0)
            .map(|ch| ch.escape_default().to_string())
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Err(format!(
                "font family lacks required terminal ASCII glyphs: {preferred_family} ({})",
                missing.join(", ")
            ));
        }
        let sample = charmap.map(PRIMARY_METRICS_SAMPLE);
        debug_assert_ne!(sample, 0, "validated primary metrics glyph must be mapped");
        let advance_units = glyph_metrics.advance_width(sample);
        let advance = advance_units * scale;
        let ascent = metrics.ascent * scale;
        // Swash exposes descent as a positive magnitude, while CellMetrics follows the
        // conventional signed baseline coordinate used by the renderer (below = negative).
        let descent = -(metrics.descent.abs() * scale);
        Ok(PrimaryFontMetrics {
            cell: CellMetrics {
                cell_w: advance.ceil().max(1.0) as u32,
                cell_h: (ascent - descent).ceil().max(1.0) as u32,
                baseline: ascent.round() as i32,
                ascent,
                descent,
            },
            advance_em: advance_units / units,
        })
    }

    fn metrics_for(
        system: &mut FontSystem,
        preferred_family: &str,
        physical_px: f32,
    ) -> Result<CellMetrics, String> {
        Self::primary_font_metrics(system, preferred_family, physical_px).map(|m| m.cell)
    }

    /// Directly route codepoints missing from the primary `(family, weight, style)` face
    /// to `SymbolsNerdFontMono-Regular.ttf` at `Weight::NORMAL` (`Style::Normal`) before
    /// any OS fallback font can hijack them (e.g. Bold/Variable OS fonts with PUA glyphs),
    /// and scale/align the resulting layer to the primary [`CellMetrics`].
    fn try_rasterize_bundled_symbols(
        &mut self,
        request: &FontRequest<'_>,
    ) -> Option<RasterizedCluster> {
        let symbols_id = self.symbols_face_id?;
        let mut chars = request
            .grapheme
            .chars()
            .filter(|&ch| !is_variation_selector(ch));
        let ch = chars.next()?;
        if chars.next().is_some() || ch.is_whitespace() {
            return None;
        }

        // Check whether the requested primary face already covers this glyph.
        let (weight, style) = request.style.weight_and_style();
        let primary_family = Family::Name(fontdb_family_name(request.preferred_family));
        if let Some(primary_id) = self.primary.db().query(&fontdb::Query {
            families: &[primary_family],
            weight,
            stretch: fontdb::Stretch::Normal,
            style,
        }) && let Some(primary_font) = self.primary.get_font(primary_id, weight)
            && primary_font.as_swash().charmap().map(ch) != 0
        {
            return None;
        }

        let symbols_font = self.primary.get_font(symbols_id, Weight::NORMAL)?;
        let (sym_gid, sym_upm, sym_asc, sym_desc, sym_adv) = {
            let sym_swash = symbols_font.as_swash();
            let gid = sym_swash.charmap().map(ch);
            if gid == 0 {
                return None;
            }
            let metrics = sym_swash.metrics(&[]);
            let upm = f32::from(metrics.units_per_em).max(1.0);
            let asc = metrics.ascent;
            let desc = metrics.descent.abs();
            let adv = sym_swash.glyph_metrics(&[]).advance_width(gid);
            (gid, upm, asc, desc, adv)
        };
        drop(symbols_font);

        let primary = Self::primary_font_metrics(
            &mut self.primary,
            request.preferred_family,
            request.physical_px,
        )
        .ok()?;
        let cell_w = primary.cell.cell_w;
        let cell_h = primary.cell.cell_h;
        let baseline = primary.cell.baseline;
        let sym_adv_em = (sym_adv / sym_upm).max(0.01);
        let sym_h_em = ((sym_asc + sym_desc) / sym_upm).max(0.01);

        let layer = if is_powerline_glyph(ch) {
            // Render 2x supersampled so resampling tightly to [cell_w, cell_h]
            // produces crisp full-height Powerline caps with zero top/bottom notches
            // and zero overflow into col+1.
            let render_px = ((cell_h as f32 / sym_h_em) * 2.0).max(8.0);
            let (key, _, _) = CacheKey::new(
                symbols_id,
                sym_gid,
                render_px,
                (0.0, 0.0),
                Weight::NORMAL,
                CacheKeyFlags::empty(),
            );
            let image = self.swash.get_image(&mut self.primary, key).clone()?;
            let src_w = image.placement.width;
            let src_h = image.placement.height;
            let mask = mask_image_data(&image)?;
            let (crop_x, crop_y, crop_w, crop_h) = crop_nonzero_alpha(&mask, src_w, src_h)?;

            let dst_h = cell_h;
            let prop_w = (crop_w as f32 * (dst_h as f32 / crop_h as f32)).round() as u32;
            let dst_w = prop_w.clamp(1, cell_w);

            // Determine flush-left / flush-right / centered alignment from the
            // glyph's horizontal position within the symbols em-box.
            let sym_px_scale = render_px / sym_upm;
            let x0_em = (image.placement.left + crop_x as i32) as f32 / (sym_adv * sym_px_scale);
            let x1_em =
                (image.placement.left + (crop_x + crop_w) as i32) as f32 / (sym_adv * sym_px_scale);
            let left = if x0_em <= 0.08 && x1_em < 0.92 {
                0
            } else if x1_em >= 0.92 && x0_em > 0.08 {
                cell_w as i32 - dst_w as i32
            } else {
                (cell_w as i32 - dst_w as i32) / 2
            };

            let resampled =
                resample_mask_area(&mask, src_w, (crop_x, crop_y, crop_w, crop_h), dst_w, dst_h);
            RasterizedLayer {
                width: dst_w,
                height: dst_h,
                left,
                top: baseline,
                pixels: GlyphPixels::Mask(resampled),
            }
        } else {
            // Standard 1-cell Nerd Font icon: scale by primary_advance_em / sym_advance_em
            // (~0.60x for JetBrains Mono), center horizontally in [0, cell_w], and align
            // the symbols midline to the primary cell midline.
            let scale = (primary.advance_em / sym_adv_em).max(0.01);
            let icon_px = (request.physical_px * scale).max(1.0);
            let (key, _, _) = CacheKey::new(
                symbols_id,
                sym_gid,
                icon_px,
                (0.0, 0.0),
                Weight::NORMAL,
                CacheKeyFlags::empty(),
            );
            let image = self.swash.get_image(&mut self.primary, key).clone()?;
            let raw_w = image.placement.width;
            let raw_h = image.placement.height;
            let mask = mask_image_data(&image)?;
            let (crop_x, crop_y, crop_w, crop_h) = crop_nonzero_alpha(&mask, raw_w, raw_h)?;

            let sym_center_above_baseline = ((sym_asc - sym_desc) / 2.0) * (icon_px / sym_upm);
            let primary_center_above_baseline = (primary.cell.ascent + primary.cell.descent) / 2.0;
            let y_shift =
                (primary_center_above_baseline - sym_center_above_baseline).round() as i32;
            let crop_top = image.placement.top - crop_y as i32 + y_shift;

            let (dst_w, dst_h, pixels) = if crop_w > cell_w || crop_h > cell_h {
                let fit = (cell_w as f32 / crop_w as f32).min(cell_h as f32 / crop_h as f32);
                let dw = ((crop_w as f32 * fit).floor() as u32).clamp(1, cell_w);
                let dh = ((crop_h as f32 * fit).floor() as u32).clamp(1, cell_h);
                let resampled =
                    resample_mask_area(&mask, raw_w, (crop_x, crop_y, crop_w, crop_h), dw, dh);
                (dw, dh, resampled)
            } else if crop_x == 0 && crop_y == 0 && crop_w == raw_w && crop_h == raw_h {
                (crop_w, crop_h, mask)
            } else {
                let mut cropped = Vec::with_capacity((crop_w * crop_h) as usize);
                for y in crop_y..crop_y + crop_h {
                    let start = (y * raw_w + crop_x) as usize;
                    cropped.extend_from_slice(&mask[start..start + crop_w as usize]);
                }
                (crop_w, crop_h, cropped)
            };

            let left = (cell_w as i32 - dst_w as i32) / 2;
            let top = if dst_h != crop_h {
                baseline - (cell_h as i32 - dst_h as i32) / 2
            } else {
                crop_top
                    .min(baseline)
                    .max(baseline - (cell_h as i32 - dst_h as i32))
            };
            RasterizedLayer {
                width: dst_w,
                height: dst_h,
                left,
                top,
                pixels: GlyphPixels::Mask(pixels),
            }
        };

        Some(RasterizedCluster {
            layers: vec![layer],
            source: GlyphSource::BundledSymbols,
        })
    }

    fn shape_and_rasterize(
        system: &mut FontSystem,
        swash: &mut SwashCache,
        request: &FontRequest<'_>,
        bundled_base: &HashSet<fontdb::ID>,
        bundled_symbols: &HashSet<fontdb::ID>,
    ) -> (RasterizedCluster, HashSet<fontdb::ID>, bool) {
        let metrics = Metrics::new(request.physical_px, request.physical_px * 1.4);
        let mut buffer = Buffer::new_empty(metrics);
        buffer.set_wrap(Wrap::None);
        buffer.set_size(None, Some(metrics.line_height));
        buffer.set_text(
            request.grapheme,
            &request
                .style
                .attrs(fontdb_family_name(request.preferred_family)),
            Shaping::Advanced,
            None,
        );
        buffer.shape_until_scroll(system, false);

        let glyphs = buffer
            .layout_runs()
            .flat_map(|run| run.glyphs.iter().cloned())
            .collect::<Vec<_>>();
        let has_advance = glyphs.iter().any(|glyph| glyph.w > f32::EPSILON);
        if glyphs.is_empty() || glyphs.iter().any(|glyph| glyph.glyph_id == 0) {
            return (RasterizedCluster::missing(), HashSet::new(), has_advance);
        }

        let mut layers = Vec::new();
        let mut empty_installed = HashSet::new();
        let mut source = GlyphSource::BundledBase;
        for glyph in glyphs {
            let font_id = glyph.font_id;
            let family = system
                .db()
                .face(font_id)
                .and_then(|face| face.families.first().map(|(name, _)| name.clone()))
                .unwrap_or_else(|| "unknown".to_owned());
            let installed = system
                .db()
                .face(font_id)
                .is_some_and(|face| !matches!(face.source, fontdb::Source::Binary(_)));
            if bundled_symbols.contains(&font_id) {
                source = GlyphSource::BundledSymbols;
            } else if !bundled_base.contains(&font_id) {
                source = GlyphSource::SystemFallback {
                    family: family.into_boxed_str(),
                };
            }

            let physical = glyph.physical((0.0, 0.0), 1.0);
            let Some(image) = swash.get_image(system, physical.cache_key).clone() else {
                if installed {
                    empty_installed.insert(font_id);
                }
                continue;
            };
            let pixels = match image.content {
                SwashContent::Mask => GlyphPixels::Mask(image.data),
                SwashContent::Color => GlyphPixels::Color(image.data),
                SwashContent::SubpixelMask => {
                    let mask = image
                        .data
                        .chunks_exact(4)
                        .map(|rgba| rgba.iter().copied().max().unwrap_or(0))
                        .collect();
                    GlyphPixels::Mask(mask)
                }
            };
            let layer = RasterizedLayer {
                width: image.placement.width,
                height: image.placement.height,
                left: physical.x + image.placement.left,
                top: image.placement.top - physical.y,
                pixels,
            };
            let has_ink = match &layer.pixels {
                GlyphPixels::Mask(data) => data.iter().any(|&alpha| alpha != 0),
                GlyphPixels::Color(data) => data
                    .chunks_exact(4)
                    .any(|rgba| rgba.get(3).is_some_and(|&alpha| alpha != 0)),
            };
            if has_ink {
                layers.push(layer);
            } else if installed {
                empty_installed.insert(font_id);
            }
        }
        let cluster = RasterizedCluster { layers, source };
        (cluster, empty_installed, has_advance)
    }

    fn rebuild_retry(&mut self) {
        let started = Instant::now();
        let locale = self.primary.locale().to_owned();
        let mut db = self.primary.db().clone();
        for &id in &self.quarantined {
            db.remove_face(id);
        }
        self.retry = Some(FontSystem::new_with_locale_and_db_and_fallback(
            locale,
            db,
            TerminalFallback::new(),
        ));
        self.swash = SwashCache::new();
        let elapsed = started.elapsed();
        if self.first_retry_construction.is_none() {
            self.first_retry_construction = Some(elapsed);
            tracing::info!(
                elapsed_ms = elapsed.as_millis(),
                quarantined_faces = self.quarantined.len(),
                "constructed terminal font retry system"
            );
        }
    }

    fn notdef(&mut self, request: &FontRequest<'_>) -> RasterizedCluster {
        let (weight, style) = request.style.weight_and_style();
        let family = Family::Name(fontdb_family_name(request.preferred_family));
        let Some(id) = self.primary.db().query(&fontdb::Query {
            families: &[family],
            weight,
            stretch: fontdb::Stretch::Normal,
            style,
        }) else {
            return RasterizedCluster::missing();
        };
        let (key, x, y) = CacheKey::new(
            id,
            0,
            request.physical_px,
            (0.0, 0.0),
            weight,
            CacheKeyFlags::empty(),
        );
        let Some(image) = self.swash.get_image(&mut self.primary, key).clone() else {
            return RasterizedCluster::missing();
        };
        let pixels = match image.content {
            SwashContent::Mask => GlyphPixels::Mask(image.data),
            SwashContent::Color => GlyphPixels::Color(image.data),
            SwashContent::SubpixelMask => return RasterizedCluster::missing(),
        };
        RasterizedCluster {
            layers: vec![RasterizedLayer {
                width: image.placement.width,
                height: image.placement.height,
                left: x + image.placement.left,
                top: image.placement.top - y,
                pixels,
            }],
            source: GlyphSource::Missing,
        }
    }
}

impl FontBackend for CosmicTextBackend {
    fn primary_metrics(
        &mut self,
        preferred_family: &str,
        physical_px: f32,
    ) -> Result<CellMetrics, String> {
        Self::metrics_for(&mut self.primary, preferred_family, physical_px)
    }

    fn rasterize(&mut self, request: FontRequest<'_>) -> Result<RasterizedCluster, String> {
        let whitespace = request.grapheme.chars().all(char::is_whitespace);
        if !whitespace && let Some(cluster) = self.try_rasterize_bundled_symbols(&request) {
            return Ok(cluster);
        }
        let (cluster, empty_faces, has_advance) = Self::shape_and_rasterize(
            &mut self.primary,
            &mut self.swash,
            &request,
            &self.bundled_base,
            &self.bundled_symbols,
        );
        // Default-ignorable and other zero-advance clusters are successful blanks. They have
        // no visual intent, so an empty raster is not evidence that a selected installed face
        // is broken and must never trigger quarantine/database reconstruction.
        if whitespace || cluster.has_ink() || !has_advance {
            return Ok(cluster);
        }

        let already_quarantined = empty_faces
            .iter()
            .any(|face| self.quarantined.contains(face));
        if extend_with_new(&mut self.quarantined, empty_faces) {
            self.rebuild_retry();
        } else if !already_quarantined || self.retry.is_none() {
            return Ok(self.notdef(&request));
        }

        // Every unsuccessful iteration must quarantine at least one new face. The database is
        // finite, so hostile input cannot loop forever or retry the same face.
        for _ in 0..self.face_bound {
            let retry = self.retry.as_mut().expect("retry system just constructed");
            let (cluster, empty_faces, has_advance) = Self::shape_and_rasterize(
                retry,
                &mut self.swash,
                &request,
                &self.bundled_base,
                &self.bundled_symbols,
            );
            if cluster.has_ink() || !has_advance {
                return Ok(cluster);
            }
            if !extend_with_new(&mut self.quarantined, empty_faces) {
                return Ok(self.notdef(&request));
            }
            self.rebuild_retry();
        }
        Ok(self.notdef(&request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_fallback_puts_symbols_first() {
        let fallback = TerminalFallback::new();
        assert_eq!(fallback.common_fallback().first(), Some(&SYMBOLS_FAMILY));
        assert_eq!(
            &fallback.common_fallback()[1..],
            PlatformFallback.common_fallback()
        );
    }

    #[test]
    fn quarantine_progress_requires_a_new_face() {
        let mut quarantine = HashSet::new();
        assert!(extend_with_new(&mut quarantine, [7_u32]));
        assert!(!extend_with_new(&mut quarantine, [7_u32]));
        assert!(extend_with_new(&mut quarantine, [7_u32, 9_u32]));
        assert_eq!(quarantine, HashSet::from([7, 9]));
    }

    #[test]
    fn standalone_default_ignorables_do_not_quarantine_or_build_a_retry_system() {
        let mut backend = CosmicTextBackend::new();
        for grapheme in ["\u{200d}", "\u{fe0f}"] {
            let before = backend.quarantined.clone();
            let _ = backend
                .rasterize(FontRequest {
                    grapheme,
                    style: FontStyle::Regular,
                    physical_px: 16.0,
                    preferred_family: DEFAULT_TERMINAL_FONT_FAMILY,
                })
                .expect("a zero-advance default-ignorable must be a successful blank");
            assert_eq!(backend.quarantined, before, "{grapheme} quarantined a face");
            assert!(
                backend.retry.is_none(),
                "{grapheme} constructed an unnecessary retry system"
            );
        }
    }

    #[test]
    #[ignore = "profiling aid; run explicitly with --ignored --nocapture"]
    fn profile_font_system_construction() {
        let started = Instant::now();
        let mut backend = CosmicTextBackend::new();
        let families = backend.available_monospace_families();
        eprintln!(
            "cold terminal FontSystem construction: {:?} ({} usable monospace families)",
            started.elapsed(),
            families.len()
        );
    }

    #[test]
    fn family_list_is_default_first_sorted_and_case_insensitively_unique() {
        let mut backend = CosmicTextBackend::new();
        let families = backend.available_monospace_families();
        assert_eq!(
            families.first().map(String::as_str),
            Some(DEFAULT_TERMINAL_FONT_FAMILY)
        );
        assert!(
            families[1..]
                .windows(2)
                .all(|pair| { pair[0].to_ascii_lowercase() <= pair[1].to_ascii_lowercase() })
        );
        assert!(
            families
                .windows(2)
                .all(|pair| !pair[0].eq_ignore_ascii_case(&pair[1]))
        );
    }

    #[test]
    fn symbols_fallback_is_not_offered_as_a_terminal_primary() {
        let mut backend = CosmicTextBackend::new();
        let families = backend.available_monospace_families();
        assert!(
            !families
                .iter()
                .any(|family| family.eq_ignore_ascii_case(SYMBOLS_FAMILY))
        );
    }

    #[test]
    fn bundled_metrics_preserve_the_renderer_negative_descent_contract() {
        let mut backend = CosmicTextBackend::new();
        for (physical_px, expected_height) in [(14.0, 19), (21.0, 28), (28.0, 37)] {
            let metrics = CosmicTextBackend::metrics_for(
                &mut backend.primary,
                DEFAULT_TERMINAL_FONT_FAMILY,
                physical_px,
            )
            .expect("bundled default metrics");

            assert!(
                metrics.descent <= 0.0,
                "CellMetrics descent is a signed offset below the baseline: {metrics:?}"
            );
            assert_eq!(metrics.cell_h, expected_height, "{physical_px}px metrics");
            assert!(
                metrics.baseline < metrics.cell_h as i32,
                "the baseline must remain inside its own row: {metrics:?}"
            );
        }
    }

    #[test]
    fn primary_metrics_rejects_a_face_missing_printable_ascii_coverage() {
        let mut backend = CosmicTextBackend::new();
        let id = backend
            .primary
            .db()
            .query(&fontdb::Query {
                families: &[Family::Name(SYMBOLS_FAMILY)],
                weight: Weight::NORMAL,
                stretch: fontdb::Stretch::Normal,
                style: Style::Normal,
            })
            .expect("bundled symbols face must exist");
        let font = backend
            .primary
            .get_font(id, Weight::NORMAL)
            .expect("bundled symbols face must load");
        let charmap = font.as_swash().charmap();
        assert!(
            (b' '..=b'~').map(char::from).any(|ch| charmap.map(ch) == 0),
            "test fixture must exercise a missing ASCII glyph"
        );
        assert!(
            CosmicTextBackend::metrics_for(&mut backend.primary, SYMBOLS_FAMILY, 16.0).is_err(),
            "primary metrics must never use glyph 0/.notdef"
        );
    }

    #[test]
    #[ignore = "requires installed system fallback fonts"]
    fn system_fallback_prompt_glyphs() {
        let mut backend = CosmicTextBackend::new();
        for grapheme in ["\u{e0a2}", "\u{e0b0}", "🐧", "🏠", "✅"] {
            let cluster = backend
                .rasterize(FontRequest {
                    grapheme,
                    style: FontStyle::Regular,
                    physical_px: 20.0,
                    preferred_family: DEFAULT_TERMINAL_FONT_FAMILY,
                })
                .expect("installed-font smoke must not error");
            eprintln!(
                "{grapheme}: source={:?}, layers={}",
                cluster.source,
                cluster.layers.len()
            );
            assert!(cluster.has_ink(), "{grapheme} produced no visible pixels");
            match grapheme {
                "\u{e0a2}" | "\u{e0b0}" => assert!(matches!(
                    cluster.source,
                    GlyphSource::BundledBase | GlyphSource::BundledSymbols
                )),
                _ => assert!(matches!(cluster.source, GlyphSource::SystemFallback { .. })),
            }
        }
        if let Some(elapsed) = backend.first_retry_construction {
            eprintln!("first retry FontSystem construction: {elapsed:?}");
        }
    }

    #[test]
    fn bundled_only_provides_metrics_rasterizes_ascii_and_symbols_and_upgrades_cleanly() {
        let mut backend = CosmicTextBackend::new_bundled_only();
        let families = backend.available_monospace_families();
        assert_eq!(
            families.first().map(String::as_str),
            Some(DEFAULT_TERMINAL_FONT_FAMILY),
            "bundled default family must be at index 0"
        );
        assert!(
            !families
                .iter()
                .any(|family| family.eq_ignore_ascii_case(SYMBOLS_FAMILY)),
            "symbols fallback must not be offered as a primary family"
        );

        let metrics = backend
            .primary_metrics(DEFAULT_TERMINAL_FONT_FAMILY, 16.0)
            .expect("bundled-only metrics must succeed");
        assert!(metrics.cell_w > 0 && metrics.cell_h > 0);
        assert!(metrics.descent <= 0.0);

        for grapheme in ["A", "~"] {
            let cluster = backend
                .rasterize(FontRequest {
                    grapheme,
                    style: FontStyle::Regular,
                    physical_px: 16.0,
                    preferred_family: DEFAULT_TERMINAL_FONT_FAMILY,
                })
                .expect("bundled-only ASCII rasterization must succeed");
            assert!(cluster.has_ink(), "{grapheme} must rasterize with ink");
            assert_eq!(cluster.source, GlyphSource::BundledBase);
        }

        for grapheme in ["\u{e0a2}", "\u{e0b0}", "\u{ea60}"] {
            let cluster = backend
                .rasterize(FontRequest {
                    grapheme,
                    style: FontStyle::Regular,
                    physical_px: 16.0,
                    preferred_family: DEFAULT_TERMINAL_FONT_FAMILY,
                })
                .expect("bundled-only Nerd Font rasterization must succeed");
            assert!(cluster.has_ink(), "{grapheme} must rasterize with ink");
            assert!(
                matches!(
                    cluster.source,
                    GlyphSource::BundledBase | GlyphSource::BundledSymbols
                ),
                "{grapheme} must come from bundled fonts, got {:?}",
                cluster.source
            );
        }

        // Verify atomic upgrade on TerminalFontSystem (re-resolving a custom family).
        let fonts = TerminalFontSystem::with_test_backend(
            backend,
            vec![DEFAULT_TERMINAL_FONT_FAMILY.to_owned()],
        );
        assert_eq!(
            fonts.available_monospace_families(),
            vec![DEFAULT_TERMINAL_FONT_FAMILY.to_owned()]
        );
        assert_eq!(
            fonts.resolve_family("Cascadia Mono"),
            DEFAULT_TERMINAL_FONT_FAMILY
        );

        let upgraded_backend = CosmicTextBackend::new_bundled_only();
        fonts.install_backend(
            Box::new(upgraded_backend),
            vec![
                DEFAULT_TERMINAL_FONT_FAMILY.to_owned(),
                "Cascadia Mono".to_owned(),
                "Fira Code".to_owned(),
            ],
        );
        assert_eq!(
            fonts.available_monospace_families(),
            vec![
                DEFAULT_TERMINAL_FONT_FAMILY.to_owned(),
                "Cascadia Mono".to_owned(),
                "Fira Code".to_owned(),
            ]
        );
        assert_eq!(fonts.resolve_family("cascadia mono"), "Cascadia Mono");
        assert_eq!(fonts.resolve_family("Fira Code"), "Fira Code");
    }

    #[test]
    fn all_four_bundled_weights_load_with_matching_monospace_advance() {
        let mut backend = CosmicTextBackend::new_bundled_only();
        assert_eq!(
            backend.bundled_base.len(),
            4,
            "expected Regular, Bold, Italic, and BoldItalic bundled base faces"
        );
        assert_eq!(
            backend.bundled_symbols.len(),
            1,
            "expected exactly one bundled symbols fallback face"
        );

        let mut seen_ids = HashSet::new();
        let mut expected_advance = None;
        for style in [
            FontStyle::Regular,
            FontStyle::Bold,
            FontStyle::Italic,
            FontStyle::BoldItalic,
        ] {
            let (weight, slant) = style.weight_and_style();
            let id = backend
                .primary
                .db()
                .query(&fontdb::Query {
                    families: &[Family::Name(BUNDLED_BASE_FAMILY)],
                    weight,
                    stretch: fontdb::Stretch::Normal,
                    style: slant,
                })
                .expect("bundled weight must resolve");
            assert!(
                backend.bundled_base.contains(&id),
                "{style:?} must resolve to a bundled base face"
            );
            assert!(
                seen_ids.insert(id),
                "{style:?} must resolve to a distinct face id"
            );
            let font = backend
                .primary
                .get_font(id, weight)
                .expect("bundled face must load");
            let swash = font.as_swash();
            let metrics = swash.metrics(&[]);
            let glyph_metrics = swash.glyph_metrics(&[]);
            let charmap = swash.charmap();
            let m_glyph = charmap.map(PRIMARY_METRICS_SAMPLE);
            assert_ne!(m_glyph, 0, "{style:?} must map 'M'");
            let advance = glyph_metrics.advance_width(m_glyph);
            assert_eq!(metrics.units_per_em, 1000, "{style:?} units_per_em");
            if let Some(expected) = expected_advance {
                assert_eq!(advance, expected, "{style:?} advance width mismatch");
            } else {
                expected_advance = Some(advance);
            }
            for ch in ' '..='~' {
                let gid = charmap.map(ch);
                assert_ne!(gid, 0, "{style:?} missing printable ASCII {ch:?}");
                assert_eq!(
                    glyph_metrics.advance_width(gid),
                    advance,
                    "{style:?} non-monospace advance for {ch:?}"
                );
            }
        }
        assert_eq!(expected_advance, Some(600.0));
    }

    #[test]
    fn nerd_font_pua_and_powerline_fall_back_to_symbols_for_both_family_names() {
        let mut backend = CosmicTextBackend::new_bundled_only();
        for family in [DEFAULT_TERMINAL_FONT_FAMILY, BUNDLED_BASE_FAMILY] {
            for style in [
                FontStyle::Regular,
                FontStyle::Bold,
                FontStyle::Italic,
                FontStyle::BoldItalic,
            ] {
                for grapheme in ["A", "~", "─", "│", "┌", "\u{E0B0}", "\u{E0A0}"] {
                    let cluster = backend
                        .rasterize(FontRequest {
                            grapheme,
                            style,
                            physical_px: 16.0,
                            preferred_family: family,
                        })
                        .expect("base glyph rasterization must succeed");
                    assert!(
                        cluster.has_ink(),
                        "{grapheme} ({family}, {style:?}) must have ink"
                    );
                    assert_eq!(
                        cluster.source,
                        GlyphSource::BundledBase,
                        "{grapheme} ({family}, {style:?}) must come from JetBrains Mono base"
                    );
                }

                for grapheme in ["\u{E0B4}", "\u{EAB4}", "\u{F07B}", "\u{F113}", "\u{EA60}"] {
                    let cluster = backend
                        .rasterize(FontRequest {
                            grapheme,
                            style,
                            physical_px: 16.0,
                            preferred_family: family,
                        })
                        .expect("symbols fallback rasterization must succeed");
                    assert!(
                        cluster.has_ink(),
                        "{grapheme} ({family}, {style:?}) must produce visible pixels"
                    );
                    assert_eq!(
                        cluster.source,
                        GlyphSource::BundledSymbols,
                        "{grapheme} ({family}, {style:?}) must fall back to SymbolsNerdFontMono"
                    );
                }
            }
        }
    }

    #[test]
    fn bundled_font_selection_supports_legacy_alias_and_jetbrains_mono() {
        let mut backend = CosmicTextBackend::new_bundled_only();
        let families = backend.available_monospace_families();
        assert_eq!(families, vec![DEFAULT_TERMINAL_FONT_FAMILY.to_owned()]);
        assert!(
            !families
                .iter()
                .any(|f| f.eq_ignore_ascii_case(BUNDLED_BASE_FAMILY)),
            "Settings dropdown must not duplicate unpatched {BUNDLED_BASE_FAMILY}"
        );
        let alias_metrics = backend
            .primary_metrics(DEFAULT_TERMINAL_FONT_FAMILY, 16.0)
            .expect("legacy alias metrics");
        let base_metrics = backend
            .primary_metrics(BUNDLED_BASE_FAMILY, 16.0)
            .expect("JetBrains Mono metrics");
        assert_eq!(alias_metrics, base_metrics);

        let fonts = TerminalFontSystem::with_test_backend(backend, families);
        assert_eq!(
            fonts.resolve_family("JetBrainsMono Nerd Font Mono"),
            DEFAULT_TERMINAL_FONT_FAMILY
        );
        assert_eq!(
            fonts.resolve_family("jetbrainsmono nerd font mono"),
            DEFAULT_TERMINAL_FONT_FAMILY
        );
        assert_eq!(fonts.resolve_family("JetBrains Mono"), BUNDLED_BASE_FAMILY);
        assert_eq!(fonts.resolve_family("jetbrains mono"), BUNDLED_BASE_FAMILY);
        assert_eq!(
            fonts.resolve_family("Unknown Missing Font"),
            DEFAULT_TERMINAL_FONT_FAMILY
        );
    }

    /// Build a minimal valid TrueType font containing a solid square glyph for
    /// the requested codepoints, with the specified family name and weight/style.
    fn build_synthetic_ttf(family: &str, weight: u16, italic: bool, codepoints: &[u32]) -> Vec<u8> {
        let mut tables: Vec<([u8; 4], Vec<u8>)> = Vec::new();
        let bold = weight >= 700;
        let mac_style = (u16::from(bold)) | (u16::from(italic) << 1);
        let fs_selection: u16 = (if italic { 0x0001 } else { 0 })
            | (if bold { 0x0020 } else { 0 })
            | (if !bold && !italic { 0x0040 } else { 0 });

        // head (54 bytes)
        let mut head = vec![0u8; 54];
        head[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        head[12..16].copy_from_slice(&0x5F0F_3CF5u32.to_be_bytes());
        head[16..18].copy_from_slice(&0x000Bu16.to_be_bytes());
        head[18..20].copy_from_slice(&1000u16.to_be_bytes());
        head[40..44].copy_from_slice(&1000i32.to_be_bytes());
        head[44..46].copy_from_slice(&mac_style.to_be_bytes());
        head[50..52].copy_from_slice(&1i16.to_be_bytes()); // long loca
        tables.push((*b"head", head));

        // hhea (36 bytes)
        let mut hhea = vec![0u8; 36];
        hhea[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        hhea[4..6].copy_from_slice(&800i16.to_be_bytes());
        hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes());
        hhea[10..12].copy_from_slice(&1000u16.to_be_bytes());
        hhea[34..36].copy_from_slice(&2u16.to_be_bytes());
        tables.push((*b"hhea", hhea));

        // maxp (32 bytes)
        let mut maxp = vec![0u8; 32];
        maxp[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        maxp[4..6].copy_from_slice(&2u16.to_be_bytes()); // 2 glyphs: .notdef, square
        maxp[6..8].copy_from_slice(&4u16.to_be_bytes());
        maxp[8..10].copy_from_slice(&1u16.to_be_bytes());
        tables.push((*b"maxp", maxp));

        // OS/2 (96 bytes, v4)
        let mut os2 = vec![0u8; 96];
        os2[0..2].copy_from_slice(&4u16.to_be_bytes());
        os2[4..6].copy_from_slice(&weight.to_be_bytes());
        os2[6..8].copy_from_slice(&5u16.to_be_bytes());
        os2[62..64].copy_from_slice(&fs_selection.to_be_bytes());
        os2[64..66].copy_from_slice(&0x0020u16.to_be_bytes());
        os2[66..68].copy_from_slice(&0xFFFFu16.to_be_bytes());
        os2[68..70].copy_from_slice(&800i16.to_be_bytes());
        os2[70..72].copy_from_slice(&(-200i16).to_be_bytes());
        os2[74..76].copy_from_slice(&800u16.to_be_bytes());
        os2[76..78].copy_from_slice(&200u16.to_be_bytes());
        tables.push((*b"OS/2", os2));

        // hmtx (2 hmetrics)
        let mut hmtx = Vec::new();
        for _ in 0..2 {
            hmtx.extend_from_slice(&1000u16.to_be_bytes());
            hmtx.extend_from_slice(&0i16.to_be_bytes());
        }
        tables.push((*b"hmtx", hmtx));

        // glyf: glyph 0 empty, glyph 1 solid square (0,0)-(900,800)
        let mut glyf = Vec::new();
        glyf.extend_from_slice(&1i16.to_be_bytes()); // 1 contour
        glyf.extend_from_slice(&0i16.to_be_bytes());
        glyf.extend_from_slice(&0i16.to_be_bytes());
        glyf.extend_from_slice(&900i16.to_be_bytes());
        glyf.extend_from_slice(&800i16.to_be_bytes());
        glyf.extend_from_slice(&3u16.to_be_bytes()); // endPtsOfContours[0] = 3
        glyf.extend_from_slice(&0u16.to_be_bytes()); // instructionLength
        glyf.extend_from_slice(&[0x01, 0x01, 0x01, 0x01]); // flags: on-curve
        // x deltas: 0, +900, 0, -900
        for v in [0i16, 900, 0, -900] {
            glyf.extend_from_slice(&v.to_be_bytes());
        }
        // y deltas: 0, 0, +800, 0
        for v in [0i16, 0, 800, 0] {
            glyf.extend_from_slice(&v.to_be_bytes());
        }
        while glyf.len() % 4 != 0 {
            glyf.push(0);
        }
        let g1_len = glyf.len() as u32;
        tables.push((*b"glyf", glyf));

        // loca (long format, 3 entries)
        let mut loca = Vec::new();
        for off in [0u32, 0, g1_len] {
            loca.extend_from_slice(&off.to_be_bytes());
        }
        tables.push((*b"loca", loca));

        // cmap format 12 mapping all requested codepoints to gid 1
        let mut sorted = codepoints.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut f12 = Vec::new();
        f12.extend_from_slice(&12u16.to_be_bytes());
        f12.extend_from_slice(&0u16.to_be_bytes());
        let f12_len = (16 + sorted.len() * 12) as u32;
        f12.extend_from_slice(&f12_len.to_be_bytes());
        f12.extend_from_slice(&0u32.to_be_bytes());
        f12.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
        for cp in &sorted {
            f12.extend_from_slice(&cp.to_be_bytes());
            f12.extend_from_slice(&cp.to_be_bytes());
            f12.extend_from_slice(&1u32.to_be_bytes());
        }
        let mut cmap = Vec::new();
        cmap.extend_from_slice(&0u16.to_be_bytes()); // version
        cmap.extend_from_slice(&1u16.to_be_bytes()); // 1 subtable
        cmap.extend_from_slice(&3u16.to_be_bytes()); // platform Windows
        cmap.extend_from_slice(&10u16.to_be_bytes()); // UCS-4
        cmap.extend_from_slice(&12u32.to_be_bytes()); // offset
        cmap.extend_from_slice(&f12);
        tables.push((*b"cmap", cmap));

        // post v3.0
        let mut post = vec![0u8; 32];
        post[0..4].copy_from_slice(&0x0003_0000u32.to_be_bytes());
        post[12..16].copy_from_slice(&1u32.to_be_bytes()); // isFixedPitch
        tables.push((*b"post", post));

        // name table (IDs 1, 2, 4, 6)
        let subfamily = match (bold, italic) {
            (true, true) => "Bold Italic",
            (true, false) => "Bold",
            (false, true) => "Italic",
            (false, false) => "Regular",
        };
        let full = format!("{family} {subfamily}");
        let ps = format!("{}-{}", family.replace(' ', ""), subfamily.replace(' ', ""));
        let records = [(1u16, family), (2, subfamily), (4, &full), (6, &ps)];
        let mut strings = Vec::new();
        let mut name = Vec::new();
        name.extend_from_slice(&0u16.to_be_bytes());
        name.extend_from_slice(&(records.len() as u16).to_be_bytes());
        name.extend_from_slice(&((6 + records.len() * 12) as u16).to_be_bytes());
        for (nid, text) in records {
            let off = strings.len() as u16;
            for ch in text.encode_utf16() {
                strings.extend_from_slice(&ch.to_be_bytes());
            }
            let len = strings.len() as u16 - off;
            name.extend_from_slice(&3u16.to_be_bytes()); // Windows
            name.extend_from_slice(&1u16.to_be_bytes()); // Unicode BMP
            name.extend_from_slice(&0x0409u16.to_be_bytes()); // en-US
            name.extend_from_slice(&nid.to_be_bytes());
            name.extend_from_slice(&len.to_be_bytes());
            name.extend_from_slice(&off.to_be_bytes());
        }
        name.extend_from_slice(&strings);
        tables.push((*b"name", name));

        tables.sort_by_key(|(tag, _)| *tag);
        let n = tables.len() as u16;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        let dir_end = 12 + tables.len() * 16;
        let mut offset = dir_end;
        let mut body = Vec::new();
        for (tag, data) in &tables {
            let padded_len = (data.len() + 3) & !3;
            out.extend_from_slice(tag);
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&(offset as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            body.extend_from_slice(data);
            body.resize(body.len() + (padded_len - data.len()), 0);
            offset += padded_len;
        }
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn bold_and_bold_italic_pua_route_to_bundled_symbols_even_with_os_bold_pua_font() {
        let pua_cps: &[u32] = &[
            0xE0A3, 0xE0B4, 0xE0B6, 0xEA60, 0xEAB4, 0xEF00, 0xF001, 0xF002, 0xF005, 0xF07B,
        ];
        let mut db = fontdb::Database::new();
        for source in CosmicTextBackend::bundled_font_sources() {
            db.load_font_source(source);
        }
        // Inject synthetic Bold and BoldItalic PUA-capable fonts that would beat
        // weight-400 SymbolsNerdFontMono if cosmic-text fallback were used directly.
        db.load_font_data(build_synthetic_ttf("FakeOSBoldPUA", 700, false, pua_cps));
        db.load_font_data(build_synthetic_ttf("FakeOSBoldPUA", 700, true, pua_cps));
        assert!(
            db.faces()
                .any(|f| f.families.iter().any(|(n, _)| n == "FakeOSBoldPUA")),
            "synthetic Bold PUA font must be loaded in fontdb"
        );

        let mut backend = CosmicTextBackend::from_locale_and_db("en-US".to_owned(), db);
        for style in [
            FontStyle::Regular,
            FontStyle::Bold,
            FontStyle::Italic,
            FontStyle::BoldItalic,
        ] {
            for &cp in pua_cps {
                let grapheme = char::from_u32(cp).unwrap().to_string();
                let cluster = backend
                    .rasterize(FontRequest {
                        grapheme: &grapheme,
                        style,
                        physical_px: 16.0,
                        preferred_family: DEFAULT_TERMINAL_FONT_FAMILY,
                    })
                    .expect("PUA rasterization must succeed");
                assert!(
                    cluster.has_ink(),
                    "U+{cp:04X} ({style:?}) must produce visible ink"
                );
                assert_eq!(
                    cluster.source,
                    GlyphSource::BundledSymbols,
                    "U+{cp:04X} ({style:?}) must resolve to SymbolsNerdFontMono, never FakeOSBoldPUA"
                );
            }
        }
    }

    #[test]
    fn scaled_symbols_icons_and_powerline_fit_cell_bounds() {
        let mut backend = CosmicTextBackend::new_bundled_only();
        let px = 16.0;
        let metrics = backend
            .primary_metrics(DEFAULT_TERMINAL_FONT_FAMILY, px)
            .expect("primary metrics at 16px");
        let cell_w = metrics.cell_w as i32;
        let cell_h = metrics.cell_h as i32;
        let baseline = metrics.baseline;

        // Standard 1-cell Nerd Font icons: must stay strictly inside [0, cell_w) x [0, cell_h).
        for ch in ['\u{F07B}', '\u{EAB4}'] {
            let s = ch.to_string();
            let cluster = backend
                .rasterize(FontRequest {
                    grapheme: &s,
                    style: FontStyle::Regular,
                    physical_px: px,
                    preferred_family: DEFAULT_TERMINAL_FONT_FAMILY,
                })
                .expect("icon rasterize");
            assert_eq!(cluster.source, GlyphSource::BundledSymbols);
            assert_eq!(cluster.layers.len(), 1);
            let layer = &cluster.layers[0];
            let x0 = layer.left;
            let x1 = layer.left + layer.width as i32;
            let y0 = baseline - layer.top;
            let y1 = y0 + layer.height as i32;
            eprintln!(
                "U+{:04X}: cell={}x{} baseline={} -> x=[{}, {}) y=[{}, {}) w={} h={}",
                ch as u32, cell_w, cell_h, baseline, x0, x1, y0, y1, layer.width, layer.height
            );
            assert!(
                x0 >= 0 && x1 <= cell_w,
                "U+{:04X} overflowed x=[{x0}, {x1}) vs cell_w={cell_w}",
                ch as u32
            );
            assert!(
                y0 >= 0 && y1 <= cell_h,
                "U+{:04X} overflowed y=[{y0}, {y1}) vs cell_h={cell_h}",
                ch as u32
            );
        }

        // Powerline caps: must span full cell_h (zero top/bottom notches) and fit strictly inside [0, cell_w).
        for ch in ['\u{E0B4}', '\u{E0B6}'] {
            let s = ch.to_string();
            let cluster = backend
                .rasterize(FontRequest {
                    grapheme: &s,
                    style: FontStyle::Regular,
                    physical_px: px,
                    preferred_family: DEFAULT_TERMINAL_FONT_FAMILY,
                })
                .expect("powerline rasterize");
            assert_eq!(cluster.source, GlyphSource::BundledSymbols);
            assert_eq!(cluster.layers.len(), 1);
            let layer = &cluster.layers[0];
            let x0 = layer.left;
            let x1 = layer.left + layer.width as i32;
            let y0 = baseline - layer.top;
            let y1 = y0 + layer.height as i32;
            eprintln!(
                "U+{:04X}: cell={}x{} baseline={} -> x=[{}, {}) y=[{}, {}) w={} h={}",
                ch as u32, cell_w, cell_h, baseline, x0, x1, y0, y1, layer.width, layer.height
            );
            assert!(
                x0 >= 0 && x1 <= cell_w,
                "U+{:04X} overflowed x=[{x0}, {x1}) vs cell_w={cell_w}",
                ch as u32
            );
            assert_eq!(y0, 0, "U+{:04X} left a top notch", ch as u32);
            assert_eq!(y1, cell_h, "U+{:04X} left a bottom notch", ch as u32);
        }
    }

    #[test]
    fn installed_duplicates_are_evicted_case_insensitively() {
        let dir = std::env::temp_dir().join(format!("conman-font-evict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let font_path = dir.join("dup.ttf");
        std::fs::write(
            &font_path,
            build_synthetic_ttf("jetbrains mono", 400, false, &[0x41]),
        )
        .expect("write temp font");

        let mut db = fontdb::Database::new();
        for source in CosmicTextBackend::bundled_font_sources() {
            db.load_font_source(source);
        }
        db.load_font_file(&font_path).expect("load temp file font");
        let dup_before = db
            .faces()
            .filter(|f| !matches!(f.source, fontdb::Source::Binary(_)))
            .count();
        assert_eq!(dup_before, 1);

        let backend = CosmicTextBackend::from_locale_and_db("en-US".to_owned(), db);
        let dup_after = backend
            .primary
            .db()
            .faces()
            .filter(|f| !matches!(f.source, fontdb::Source::Binary(_)))
            .count();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            dup_after, 0,
            "differently cased OS duplicate must be evicted"
        );
    }
}
