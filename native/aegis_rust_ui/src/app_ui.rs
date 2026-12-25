use crate::glass_engine::{GlassCard, GlassSlider, GlassToggle, GlassTransition, Material, Shape, Spring, SpringParams};
use crate::glass_renderer::{BackdropTheme, GlassPanelDesc};
use crate::models::{UiAction, UiSnapshot};
use egui::{
    Align, Align2, Color32, CornerRadius, FontId, Frame, Layout, Margin, Pos2, Rect, RichText,
    ScrollArea, Sense, Stroke, Ui, Vec2,
};

pub struct AegisEguiApp {
    pub state: UiSnapshot,
    pub actions: Vec<UiAction>,
    pub panels: Vec<GlassPanelDesc>,
    pub last_touch: Option<Pos2>,
    pub touch_glow: f32,
    pub insets: [f32; 4], // top, bottom, left, right in logical points
    pub time: f32,
    pub last_frame_time: f32,
    pub dock_tab_spring: Spring,
    pub mode_chip_spring: Spring,
    pub activity_subtab_spring: Spring,
    pub theme_tab_spring: Spring,
    pub sensitivity_slider: f32,
    pub archive_depth_slider: f32,
    pub transition: GlassTransition,
    styles_configured: bool,
    last_dark: bool,
}

impl Default for AegisEguiApp {
    fn default() -> Self {
        Self {
            state: UiSnapshot::default(),
            actions: Vec::new(),
            panels: Vec::new(),
            last_touch: None,
            touch_glow: 0.0,
            insets: [28.0, 24.0, 0.0, 0.0],
            time: 0.0,
            last_frame_time: 0.0,
            dock_tab_spring: Spring::with_params(0.0, SpringParams::smooth()),
            mode_chip_spring: Spring::with_params(0.0, SpringParams::smooth()),
            activity_subtab_spring: Spring::with_params(0.0, SpringParams::smooth()),
            theme_tab_spring: Spring::with_params(0.0, SpringParams::smooth()),
            sensitivity_slider: 0.85,
            archive_depth_slider: 0.60,
            transition: GlassTransition::new(),
            styles_configured: false,
            last_dark: true,
        }
    }
}

#[derive(Clone, Copy)]
struct Palette {
    dark: bool,
    text: Color32,
    muted: Color32,
    safe: Color32,
    warning: Color32,
    threat: Color32,
    info: Color32,
    accent: Color32,
}

impl Palette {
    fn for_dark(dark: bool) -> Self {
        if dark {
            Self {
                dark,
                text: Color32::from_rgb(245, 245, 247),
                muted: Color32::from_rgb(140, 140, 145),
                safe: Color32::from_rgb(100, 190, 130),
                warning: Color32::from_rgb(210, 150, 60),
                threat: Color32::from_rgb(210, 70, 70),
                info: Color32::from_rgb(100, 150, 210),
                accent: Color32::from_rgb(180, 180, 185),
            }
        } else {
            Self {
                dark,
                text: Color32::from_rgb(16, 28, 42),
                muted: Color32::from_rgb(66, 86, 106),
                safe: Color32::from_rgb(12, 146, 98),
                warning: Color32::from_rgb(196, 124, 10),
                threat: Color32::from_rgb(208, 42, 66),
                info: Color32::from_rgb(22, 116, 208),
                accent: Color32::from_rgb(10, 148, 118),
            }
        }
    }
}

impl AegisEguiApp {
    pub fn backdrop_theme(&self) -> BackdropTheme {
        let dark = self.state.is_dark;

        if dark {
            BackdropTheme {
                dark: true,
                accent: [0.12, 0.12, 0.15],
                secondary: [0.06, 0.06, 0.08],
                base_top: [0.0, 0.0, 0.0],
                base_bot: [0.0, 0.0, 0.0],
            }
        } else {
            BackdropTheme {
                dark: false,
                accent: [0.28, 0.86, 0.68],
                secondary: [0.36, 0.68, 0.98],
                base_top: [0.86, 0.95, 0.94],
                base_bot: [0.82, 0.90, 0.96],
            }
        }
    }

    pub fn handle_back(&mut self) -> bool {
        if self.state.show_license_dialog {
            self.actions.push(UiAction::CloseLicenses);
            return true;
        }
        if self.state.rules_import_error_detail.is_some() {
            self.actions.push(UiAction::DismissImportError);
            return true;
        }
        if self.state.show_removal_dialog {
            self.actions.push(UiAction::DismissRemovalDialog);
            return true;
        }
        if self.state.removal_summary.is_some() {
            self.actions.push(UiAction::DismissRemovalSummary);
            return true;
        }
        if !self.state.scan_progress.active && self.state.destination != "PROTECT" {
            self.actions.push(UiAction::Navigate {
                destination: "PROTECT".into(),
            });
            return true;
        }
        false
    }

    pub fn build_frame(&mut self, ctx: &egui::Context, screen_rect: Rect, dt: f32) {
        self.time += dt;
        if self.touch_glow > 0.0 {
            self.touch_glow = (self.touch_glow - dt * 2.2).max(0.0);
        }
        self.panels.clear();

        // Step ziuus/liquid-glass spring physics
        self.dock_tab_spring.update(dt);
        self.mode_chip_spring.update(dt);
        self.activity_subtab_spring.update(dt);
        self.theme_tab_spring.update(dt);
        self.transition.update(dt);

        let target_tab = match self.state.destination.as_str() {
            "ACTIVITY" => 1.0,
            "DATABASE" => 2.0,
            "SETTINGS" => 3.0,
            _ => 0.0,
        };
        self.dock_tab_spring.set_target(target_tab);

        let target_mode = match self.state.selected_scan_mode.as_str() {
            "FULL" => 1.0,
            "APPS" => 2.0,
            "CUSTOM" => 3.0,
            _ => 0.0,
        };
        self.mode_chip_spring.set_target(target_mode);

        let target_subtab = match self.state.activity_tab.as_str() {
            "HISTORY" => 1.0,
            "QUARANTINE" => 2.0,
            _ => 0.0,
        };
        self.activity_subtab_spring.set_target(target_subtab);

        let target_theme = match self.state.theme_mode.as_str() {
            "DARK" => 1.0,
            "LIGHT" => 2.0,
            _ => 0.0,
        };
        self.theme_tab_spring.set_target(target_theme);

        let dark = self.state.is_dark;
        if !self.styles_configured || self.last_dark != dark {
            configure_styles(ctx, dark);
            self.styles_configured = true;
            self.last_dark = dark;
        }

        let pal = Palette::for_dark(dark);
        let top_pad = self.insets[0].max(16.0);
        let bottom_pad = self.insets[1].max(14.0);
        let left_pad = self.insets[2];
        let right_pad = self.insets[3];

        let dock_h = if self.state.scan_progress.active || self.state.is_checking_initial_rules {
            0.0
        } else {
            72.0
        };

        let content_top = screen_rect.min.y + top_pad;
        let content_bottom = screen_rect.max.y - bottom_pad - if dock_h > 0.0 { dock_h + 18.0 } else { 0.0 };
        let content_rect = Rect::from_min_max(
            Pos2::new(screen_rect.min.x + left_pad, content_top),
            Pos2::new(screen_rect.max.x - right_pad, content_bottom),
        );

        let full_clip = screen_rect;

        egui::Area::new(egui::Id::unique("aegis_main_area"))
            .fixed_pos(content_rect.min)
            .constrain(false)
            .show(ctx, |ui| {
                ui.set_min_size(content_rect.size());
                ui.set_max_size(content_rect.size());

                if self.state.is_checking_initial_rules {
                    self.render_loading(ui, content_rect, pal, full_clip);
                } else if self.state.scan_progress.active {
                    self.render_active_scan(ui, content_rect, pal, full_clip);
                } else {
                    ScrollArea::vertical()
                        .id_salt(format!("scroll_{}", self.state.destination))
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let scroll_clip = ui.clip_rect().intersect(content_rect);
                            let pad = 16.0;
                            ui.add_space(6.0);
                            Frame::NONE
                                .inner_margin(Margin::symmetric(pad as i8, 6))
                                .show(ui, |ui| {
                                    ui.set_width((content_rect.width() - pad * 2.0).max(200.0));
                                    match self.state.destination.as_str() {
                                        "ACTIVITY" => self.render_activity(ui, pal, scroll_clip),
                                        "DATABASE" => self.render_database(ui, pal, scroll_clip),
                                        "SETTINGS" => self.render_settings(ui, pal, scroll_clip),
                                        _ => self.render_protect(ui, pal, scroll_clip),
                                    }
                                    ui.add_space(20.0);
                                });
                        });
                }
            });

        if dock_h > 0.0 {
            self.render_bottom_dock(ctx, screen_rect, pal, bottom_pad, dock_h);
        }

        if let Some(msg) = self.state.status_snackbar.clone() {
            self.render_snackbar(ctx, screen_rect, pal, bottom_pad + dock_h + 26.0, &msg);
        }

        if self.state.show_removal_dialog {
            self.render_removal_dialog(ctx, screen_rect, pal);
        } else if self.state.removal_summary.is_some() {
            self.render_removal_summary_dialog(ctx, screen_rect, pal);
        } else if self.state.rules_import_error_detail.is_some() {
            self.render_import_error_dialog(ctx, screen_rect, pal);
        } else if self.state.show_license_dialog {
            self.render_license_dialog(ctx, screen_rect, pal);
        }
    }

    fn push_glass(&mut self, mut panel: GlassPanelDesc) {
        if let Some(pos) = self.last_touch {
            if self.touch_glow > 0.01 && panel.rect.expand(24.0).contains(pos) {
                panel.glow_pos = Some(pos);
                panel.glow_intensity = self.touch_glow;
            }
        }
        self.panels.push(panel);
    }

    fn glass_card(
        &mut self,
        ui: &mut Ui,
        clip: Rect,
        pal: Palette,
        tint: Option<(Color32, f32)>,
        radius: f32,
        add_contents: impl FnOnce(&mut Self, &mut Ui),
    ) -> egui::InnerResponse<()> {
        let resp = Frame::NONE
            .inner_margin(Margin::same(16))
            .corner_radius(CornerRadius::same(radius.round() as u8))
            .show(ui, |ui| add_contents(self, ui));

        let mut p = GlassPanelDesc::card(resp.response.rect, clip, pal.dark).radius(radius);
        if let Some((c, a)) = tint {
            p = p.tinted(c, a);
        }
        if resp.response.rect.intersects(clip) {
            self.push_glass(p);
        }
        resp
    }

    fn render_loading(&mut self, ui: &mut Ui, rect: Rect, pal: Palette, clip: Rect) {
        let card_size = Vec2::new((rect.width() - 48.0).min(340.0), 170.0);
        let card_rect = Rect::from_center_size(rect.center(), card_size);
        let mut p = GlassPanelDesc::card(card_rect, clip, pal.dark).radius(32.0);
        p.blur = 24.0;
        p.refraction = 28.0;
        p.dispersion = 0.65;
        self.push_glass(p);

        ui.scope_builder(egui::UiBuilder::new().max_rect(card_rect), |ui| {
            ui.with_layout(Layout::top_down(Align::Center), |ui| {
                ui.add_space(34.0);
                ui.spinner();
                ui.add_space(16.0);
                ui.label(
                    RichText::new("AegisGuard")
                        .size(22.0)
                        .strong()
                        .color(pal.text),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Loading built-in YARA-X rules…")
                        .size(13.5)
                        .color(pal.muted),
                );
            });
        });
    }

    fn render_protect(&mut self, ui: &mut Ui, pal: Palette, clip: Rect) {
        let has_threats = !self.state.threats.is_empty();
        let db_ready = self.state.db_status.is_ready;
        let status_color = if has_threats {
            pal.threat
        } else if !db_ready {
            pal.warning
        } else {
            pal.safe
        };

        // Top Header row with Liquid Glass engine pill
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("AegisGuard")
                    .size(28.0)
                    .strong()
                    .color(pal.text),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let badge = Frame::NONE
                    .inner_margin(Margin::symmetric(12, 6))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("YARA-X · Liquid Glass")
                                .size(11.0)
                                .strong()
                                .color(status_color),
                        );
                    });
                let pill = GlassPanelDesc::card(badge.response.rect, clip, pal.dark)
                    .radius(999.0)
                    .tinted(status_color, if pal.dark { 0.24 } else { 0.20 });
                self.push_glass(pill);
            });
        });
        ui.add_space(2.0);
        ui.label(
            RichText::new(format!(
                "{} · {} active rule{}",
                self.state.runtime_label.if_empty("VirusTotal YARA-X v1.25.0"),
                format_count(self.state.db_status.total_signatures),
                if self.state.db_status.total_signatures == 1 { "" } else { "s" }
            ))
            .size(12.5)
            .color(pal.muted),
        );
        ui.add_space(16.0);

        // Hero Liquid Glass Shield Orb card
        let hero_h = 228.0;
        let (hero_rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), hero_h), Sense::hover());
        let hero_glass = GlassPanelDesc::card(hero_rect, clip, pal.dark)
            .radius(34.0)
            .tinted(status_color, if pal.dark { 0.22 } else { 0.16 });
        self.push_glass(hero_glass);

        // Animated liquid-glass shield orb inside hero
        let orb_center = Pos2::new(hero_rect.center().x, hero_rect.min.y + 82.0);
        let pulse = (self.time * 2.2).sin() * 0.5 + 0.5;
        let orb_radius = 52.0 + pulse * 4.0;
        let orb_rect = Rect::from_center_size(orb_center, Vec2::splat(orb_radius * 2.0));
        let mut orb_glass = GlassPanelDesc::card(orb_rect, clip, pal.dark)
            .radius(orb_radius)
            .tinted(status_color, if pal.dark { 0.42 } else { 0.34 });
        orb_glass.dispersion = 0.85;
        orb_glass.refraction = 30.0;
        orb_glass.blur = 10.0;
        orb_glass.rim = 1.0;
        orb_glass.inner_glow = 0.42;
        self.push_glass(orb_glass);

        // Draw crisp vector shield glyph inside the orb
        let painter = ui.painter();
        painter.circle_stroke(
            orb_center,
            orb_radius + 10.0 + pulse * 8.0,
            Stroke::new(1.5, status_color.gamma_multiply(0.32 - pulse * 0.16)),
        );
        draw_shield_glyph(painter, orb_center, 25.0, status_color, has_threats);

        let title = if has_threats {
            format!("{} Threat{} Found", self.state.threats.len(), if self.state.threats.len() == 1 { "" } else { "s" })
        } else if !db_ready {
            "Rules Pack Cleared".to_string()
        } else {
            "Device Protected".to_string()
        };
        let subtitle = if has_threats {
            "Review and quarantine or delete detected items immediately.".to_string()
        } else if !db_ready {
            "Open Rules to restore the built-in YARA-Forge Core & EICAR rules.".to_string()
        } else {
            format!(
                "{} rulesets loaded ({} rules) · {} apps monitored",
                self.state.db_status.custom_rule_files.max(2),
                format_count(self.state.db_status.total_signatures),
                self.state.installed_apps_count
            )
        };

        let text_area = Rect::from_min_max(
            Pos2::new(hero_rect.min.x + 16.0, hero_rect.min.y + 148.0),
            Pos2::new(hero_rect.max.x - 16.0, hero_rect.max.y - 12.0),
        );
        ui.scope_builder(egui::UiBuilder::new().max_rect(text_area), |ui| {
            ui.with_layout(Layout::top_down(Align::Center), |ui| {
                ui.label(RichText::new(title).size(23.0).strong().color(pal.text));
                ui.add_space(4.0);
                ui.label(RichText::new(subtitle).size(12.5).color(pal.muted));
            });
        });

        ui.add_space(12.0);

        // Defense strategy pills
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
            self.glass_status_pill(
                ui,
                clip,
                pal,
                if self.state.settings.background_monitor_enabled { "Real-Time ON" } else { "Real-Time OFF" },
                self.state.settings.background_monitor_enabled,
            );
            self.glass_status_pill(
                ui,
                clip,
                pal,
                if self.state.settings.honeypot_enabled { "Canary ON" } else { "Canary OFF" },
                self.state.settings.honeypot_enabled,
            );
            self.glass_status_pill(
                ui,
                clip,
                pal,
                if self.state.settings.in_flight_download_guard_enabled { "In-Flight ON" } else { "In-Flight OFF" },
                self.state.settings.in_flight_download_guard_enabled,
            );
        });

        ui.add_space(14.0);

        // Sliding glass pill between scan mode buttons (ziuus/liquid-glass spring physics)
        let modes = [
            ("QUICK", "Quick"),
            ("FULL", "Full"),
            ("APPS", "Apps"),
            ("CUSTOM", "Folder"),
        ];
        let total_w = ui.available_width();
        let track_h = 46.0;
        let (track_rect, _) = ui.allocate_exact_size(Vec2::new(total_w, track_h), Sense::hover());

        let track_glass = GlassPanelDesc::card(track_rect, clip, pal.dark)
            .radius(track_h * 0.5)
            .tinted(Color32::from_rgb(18, 18, 22), if pal.dark { 0.40 } else { 0.20 });
        self.push_glass(track_glass);

        let chip_w = (total_w - 8.0) / modes.len() as f32;
        let slide_mode_idx = self.mode_chip_spring.value.clamp(0.0, 3.0);
        let pill_x = track_rect.min.x + 4.0 + slide_mode_idx * chip_w;
        let sliding_pill_rect = Rect::from_min_size(
            Pos2::new(pill_x, track_rect.min.y + 4.0),
            Vec2::new(chip_w, track_h - 8.0),
        );
        let mut sliding_pill = GlassPanelDesc::card(sliding_pill_rect, clip, pal.dark)
            .radius((track_h - 8.0) * 0.5)
            .tinted(pal.accent, if pal.dark { 0.38 } else { 0.30 });
        sliding_pill.blur = 10.0;
        sliding_pill.dispersion = 0.65;
        sliding_pill.refraction = 20.0;
        sliding_pill.rim = 0.95;
        self.push_glass(sliding_pill);

        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(track_rect), |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for (idx, (code, label)) in modes.iter().enumerate() {
                    let cell_rect = Rect::from_min_size(
                        Pos2::new(track_rect.min.x + 4.0 + idx as f32 * chip_w, track_rect.min.y),
                        Vec2::new(chip_w, track_h),
                    );
                    let resp = ui.allocate_rect(cell_rect, Sense::click());
                    let is_active = (self.mode_chip_spring.target - idx as f32).abs() < 0.1;
                    ui.painter().text(
                        cell_rect.center(),
                        Align2::CENTER_CENTER,
                        *label,
                        FontId::proportional(if is_active { 13.0 } else { 12.0 }),
                        if is_active { pal.text } else { pal.muted },
                    );
                    if resp.clicked() {
                        if *code == "CUSTOM" {
                            self.actions.push(UiAction::PickCustomFolder);
                        } else {
                            self.actions.push(UiAction::SelectScanMode { mode: (*code).into() });
                        }
                    }
                }
            });
        });

        ui.add_space(14.0);

        // Primary expressive glass action button
        let primary_label = if has_threats {
            "Review & Remove Threats"
        } else if !db_ready {
            "Open Rules Database"
        } else {
            match self.state.selected_scan_mode.as_str() {
                "FULL" => "Start Full Device Scan",
                "APPS" => "Scan Installed Apps",
                "CUSTOM" => "Scan Custom Folder",
                _ => "Start Quick Scan",
            }
        };
        let primary_color = if has_threats { pal.threat } else if !db_ready { pal.warning } else { pal.safe };
        if self.glass_primary_button(ui, clip, pal, primary_label, primary_color, 58.0) {
            if has_threats {
                self.actions.push(UiAction::OpenActivityTab { tab: "THREATS".into() });
            } else if !db_ready {
                self.actions.push(UiAction::Navigate { destination: "DATABASE".into() });
            } else if self.state.selected_scan_mode == "CUSTOM" {
                self.actions.push(UiAction::PickCustomFolder);
            } else {
                self.actions.push(UiAction::StartScan { force_full: false });
            }
        }

        if db_ready {
            ui.add_space(10.0);
            if self.glass_secondary_button(ui, clip, pal, "Force Full Rescan (Ignore Cache)", 48.0) {
                self.actions.push(UiAction::StartScan { force_full: true });
            }
        }

        // Permission callouts when missing
        if !self.state.diagnostics.has_all_files_access {
            ui.add_space(12.0);
            self.glass_card(ui, clip, pal, Some((pal.warning, 0.22)), 24.0, |app, ui| {
                ui.label(
                    RichText::new("All Files Access Needed")
                        .size(15.0)
                        .strong()
                        .color(pal.warning),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Grant storage permission so YARA-X can scan Downloads, Documents, and custom folders completely.")
                        .size(12.5)
                        .color(pal.muted),
                );
                ui.add_space(10.0);
                if ui
                    .add_sized(
                        [ui.available_width(), 44.0],
                        egui::Button::new(RichText::new("Grant All Files Access").strong().color(pal.text))
                            .fill(pal.warning.gamma_multiply(0.32))
                            .corner_radius(CornerRadius::same(14)),
                    )
                    .clicked()
                {
                    app.actions.push(UiAction::RequestStorage);
                }
            });
        }

        // Last scan summary card
        ui.add_space(12.0);
        if let Some(last) = self.state.latest_scan.clone() {
            let outcome_color = match last.status.as_str() {
                "THREATS_FOUND" => pal.threat,
                "CLEAN" => pal.safe,
                _ => pal.warning,
            };
            self.glass_card(ui, clip, pal, Some((outcome_color, 0.14)), 24.0, |_app, ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Latest Scan").size(15.0).strong().color(pal.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(&last.status).size(11.5).strong().color(outcome_color));
                    });
                });
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "{} files · {} apps · {} · {} threat(s)",
                        last.files_scanned,
                        last.apps_scanned,
                        format_bytes(last.total_bytes_scanned),
                        last.threats_found_count
                    ))
                    .size(13.0)
                    .color(pal.muted),
                );
                ui.add_space(2.0);
                ui.label(RichText::new(last.db_version_summary).size(11.5).color(pal.muted));
            });
        }

        // Quick stats row
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let w = ((ui.available_width() - 10.0) / 2.0).max(100.0);
            let r1 = ui.allocate_exact_size(Vec2::new(w, 84.0), Sense::click());
            self.push_glass(GlassPanelDesc::card(r1.0, clip, pal.dark).radius(22.0));
            ui.scope_builder(egui::UiBuilder::new().max_rect(r1.0.shrink(14.0)), |ui| {
                ui.label(RichText::new("ACTIVE THREATS").size(10.5).color(pal.muted));
                ui.add_space(4.0);
                ui.label(
                    RichText::new(self.state.threats.len().to_string())
                        .size(26.0)
                        .strong()
                        .color(if has_threats { pal.threat } else { pal.safe }),
                );
            });
            if r1.1.clicked() {
                self.actions.push(UiAction::OpenActivityTab { tab: "THREATS".into() });
            }

            ui.add_space(10.0);
            let r2 = ui.allocate_exact_size(Vec2::new(w, 84.0), Sense::click());
            self.push_glass(GlassPanelDesc::card(r2.0, clip, pal.dark).radius(22.0));
            ui.scope_builder(egui::UiBuilder::new().max_rect(r2.0.shrink(14.0)), |ui| {
                ui.label(RichText::new("QUARANTINED").size(10.5).color(pal.muted));
                ui.add_space(4.0);
                ui.label(
                    RichText::new(self.state.quarantine.len().to_string())
                        .size(26.0)
                        .strong()
                        .color(pal.info),
                );
            });
            if r2.1.clicked() {
                self.actions.push(UiAction::OpenActivityTab { tab: "QUARANTINE".into() });
            }
        });
    }

    fn render_active_scan(&mut self, ui: &mut Ui, rect: Rect, pal: Palette, clip: Rect) {
        let prog = self.state.scan_progress.clone();
        let done = (prog.scanned_files + prog.apps_scanned) as f32;
        let total = (prog.total_files + prog.total_apps).max(1) as f32;
        let frac = if prog.preparing {
            ((self.time * 0.5).sin() * 0.5 + 0.5) * 0.25 + 0.08
        } else {
            (done / total).clamp(0.0, 1.0)
        };

        let card_rect = rect.shrink2(Vec2::new(20.0, 40.0));
        let glass = GlassPanelDesc::card(card_rect, clip, pal.dark)
            .radius(34.0)
            .tinted(pal.info, if pal.dark { 0.22 } else { 0.16 });
        self.push_glass(glass);

        ui.scope_builder(egui::UiBuilder::new().max_rect(card_rect.shrink(22.0)), |ui| {
            ui.with_layout(Layout::top_down(Align::Center), |ui| {
                ui.add_space(14.0);
                ui.label(
                    RichText::new(format!("{} Scan Active", prog.mode))
                        .size(22.0)
                        .strong()
                        .color(pal.text),
                );
                ui.add_space(4.0);
                ui.label(RichText::new(&prog.phase_label).size(13.0).color(pal.muted));
                ui.add_space(28.0);

                // Animated liquid glass radar ring
                let (orb_rect, _) = ui.allocate_exact_size(Vec2::splat(168.0), Sense::hover());
                let c = orb_rect.center();
                let mut orb = GlassPanelDesc::card(orb_rect, clip, pal.dark)
                    .radius(84.0)
                    .tinted(if prog.threats_found > 0 { pal.threat } else { pal.info }, 0.34);
                orb.refraction = 32.0;
                orb.dispersion = 0.85;
                self.push_glass(orb);

                let painter = ui.painter();
                let sweep = self.time * 2.6;
                for ring in 0..3 {
                    let r = 44.0 + ring as f32 * 22.0;
                    painter.circle_stroke(c, r, Stroke::new(1.5, pal.info.gamma_multiply(0.28)));
                }
                let tip = c + Vec2::new(sweep.cos(), sweep.sin()) * 78.0;
                painter.line_segment([c, tip], Stroke::new(3.0, pal.safe));
                painter.text(
                    c,
                    Align2::CENTER_CENTER,
                    if prog.preparing { "…".into() } else { format!("{}%", (frac * 100.0).round() as i32) },
                    FontId::proportional(34.0),
                    pal.text,
                );

                ui.add_space(26.0);
                let pb = egui::ProgressBar::new(frac)
                    .fill(if prog.threats_found > 0 { pal.threat } else { pal.safe })
                    .corner_radius(CornerRadius::same(10));
                ui.add_sized([ui.available_width(), 14.0], pb);
                ui.add_space(18.0);

                ui.label(
                    RichText::new(format!(
                        "{} / {} files  ·  {} / {} apps  ·  {}",
                        prog.scanned_files,
                        prog.total_files,
                        prog.apps_scanned,
                        prog.total_apps,
                        format_bytes(prog.scanned_bytes)
                    ))
                    .size(13.0)
                    .color(pal.text),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!("Threats found: {}", prog.threats_found))
                        .size(14.0)
                        .strong()
                        .color(if prog.threats_found > 0 { pal.threat } else { pal.safe }),
                );
                ui.add_space(10.0);
                let path_tail = shorten_tail(&prog.current_path, 48);
                ui.label(RichText::new(path_tail).size(11.0).monospace().color(pal.muted));

                ui.add_space(28.0);
                if self.glass_primary_button(ui, clip, pal, "Stop Scan", pal.threat, 54.0) {
                    self.actions.push(UiAction::CancelScan);
                }
            });
        });
    }

    fn render_activity(&mut self, ui: &mut Ui, pal: Palette, clip: Rect) {
        ui.label(RichText::new("Activity").size(28.0).strong().color(pal.text));
        ui.add_space(10.0);

        let tabs = [
            ("THREATS", format!("Threats ({})", self.state.threats.len())),
            ("HISTORY", "History".into()),
            ("QUARANTINE", format!("Vault ({})", self.state.quarantine.len())),
        ];
        let target_tab = match self.state.activity_tab.as_str() {
            "HISTORY" => 1.0,
            "QUARANTINE" => 2.0,
            _ => 0.0,
        };
        self.activity_subtab_spring.set_target(target_tab);

        let track_h = 44.0;
        let track_w = ui.available_width();
        let (track_rect, _) = ui.allocate_exact_size(Vec2::new(track_w, track_h), Sense::hover());
        self.push_glass(
            GlassPanelDesc::card(track_rect, clip, pal.dark)
                .radius(track_h * 0.5)
                .tinted(Color32::from_rgb(10, 10, 12), 0.70),
        );

        let tab_w = (track_rect.width() - 8.0) / 3.0;
        let slide_idx = self.activity_subtab_spring.value.clamp(0.0, 2.0);
        let pill_rect = Rect::from_min_size(
            Pos2::new(track_rect.min.x + 4.0 + slide_idx * tab_w, track_rect.min.y + 4.0),
            Vec2::new(tab_w, track_h - 8.0),
        );
        let mut pill = GlassPanelDesc::card(pill_rect, clip, pal.dark)
            .radius((track_h - 8.0) * 0.5)
            .tinted(pal.accent, if pal.dark { 0.38 } else { 0.30 });
        pill.blur = 12.0;
        pill.dispersion = 0.65;
        pill.refraction = 20.0;
        pill.rim = 0.95;
        self.push_glass(pill);

        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(track_rect), |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for (idx, (code, label)) in tabs.iter().enumerate() {
                    let cell_rect = Rect::from_min_size(
                        Pos2::new(track_rect.min.x + 4.0 + idx as f32 * tab_w, track_rect.min.y),
                        Vec2::new(tab_w, track_h),
                    );
                    let resp = ui.allocate_rect(cell_rect, Sense::click());
                    let is_active = (self.activity_subtab_spring.target - idx as f32).abs() < 0.1;
                    ui.painter().text(
                        cell_rect.center(),
                        Align2::CENTER_CENTER,
                        label,
                        FontId::proportional(if is_active { 12.5 } else { 11.5 }),
                        if is_active { pal.text } else { pal.muted },
                    );
                    if resp.clicked() {
                        self.actions.push(UiAction::OpenActivityTab { tab: (*code).into() });
                    }
                }
            });
        });
        ui.add_space(14.0);

        match self.state.activity_tab.as_str() {
            "HISTORY" => self.render_history_tab(ui, pal, clip),
            "QUARANTINE" => self.render_quarantine_tab(ui, pal, clip),
            _ => self.render_threats_tab(ui, pal, clip),
        }
    }

    fn render_threats_tab(&mut self, ui: &mut Ui, pal: Palette, clip: Rect) {
        if self.state.threats.is_empty() {
            self.glass_card(ui, clip, pal, Some((pal.safe, 0.16)), 26.0, |_app, ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(14.0);
                    ui.label(RichText::new("No Active Threats").size(19.0).strong().color(pal.safe));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Your device is clear. Run a scan anytime or test detection with eicar.txt.")
                            .size(13.0)
                            .color(pal.muted),
                    );
                    ui.add_space(14.0);
                });
            });
            return;
        }

        ui.horizontal(|ui| {
            if self.glass_chip_button(ui, clip, pal, "Select All", 104.0, 40.0, false, pal.accent) {
                self.actions.push(UiAction::SelectAllThreats);
            }
            if self.glass_chip_button(ui, clip, pal, "Clear", 76.0, 40.0, false, pal.muted) {
                self.actions.push(UiAction::ClearThreatSelection);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let label = if self.state.selected_threat_ids.is_empty() {
                    "Remove All".to_string()
                } else {
                    format!("Remove ({})", self.state.selected_threat_ids.len())
                };
                if ui
                    .add_sized(
                        [124.0, 42.0],
                        egui::Button::new(RichText::new(label).strong().color(Color32::WHITE))
                            .fill(pal.threat)
                            .corner_radius(CornerRadius::same(14)),
                    )
                    .clicked()
                {
                    self.actions.push(UiAction::OpenRemovalDialog);
                }
            });
        });
        ui.add_space(12.0);

        let threats = self.state.threats.clone();
        let selected_ids = self.state.selected_threat_ids.clone();
        for threat in threats {
            let sev_color = severity_color(&threat.severity, pal);
            let is_selected = selected_ids.contains(&threat.id);
            self.glass_card(ui, clip, pal, Some((sev_color, if is_selected { 0.28 } else { 0.14 })), 24.0, |app, ui| {
                ui.horizontal(|ui| {
                    let mut checked = is_selected;
                    if ui.checkbox(&mut checked, "").changed() && !threat.is_system_protected {
                        app.actions.push(UiAction::ToggleThreat { id: threat.id });
                    }
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&threat.display_title).size(15.5).strong().color(pal.text));
                        ui.label(
                            RichText::new(format!("{} · {}", threat.severity, threat.category))
                                .size(11.5)
                                .strong()
                                .color(sev_color),
                        );
                    });
                });
                ui.add_space(6.0);
                ui.label(RichText::new(&threat.detection_reason).size(12.5).color(pal.text));
                ui.add_space(4.0);
                ui.label(
                    RichText::new(shorten_tail(&threat.file_path, 60))
                        .size(11.0)
                        .monospace()
                        .color(pal.muted),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Ignore").color(pal.muted)).clicked() {
                        app.actions.push(UiAction::IgnoreThreat { id: threat.id });
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(format_bytes(threat.size_bytes)).size(11.5).color(pal.muted));
                    });
                });
            });
            ui.add_space(10.0);
        }
    }

    fn render_history_tab(&mut self, ui: &mut Ui, pal: Palette, clip: Rect) {
        if self.state.history.is_empty() {
            self.glass_card(ui, clip, pal, None, 24.0, |_app, ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(12.0);
                    ui.label(RichText::new("No Scan History Yet").size(16.0).strong().color(pal.text));
                    ui.add_space(12.0);
                });
            });
            return;
        }
        ui.horizontal(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.glass_chip_button(ui, clip, pal, "Clear History", 120.0, 40.0, false, pal.muted) {
                    self.actions.push(UiAction::ClearHistory);
                }
            });
        });
        ui.add_space(10.0);

        for item in self.state.history.clone() {
            let color = match item.status.as_str() {
                "THREATS_FOUND" => pal.threat,
                "CLEAN" => pal.safe,
                _ => pal.warning,
            };
            self.glass_card(ui, clip, pal, Some((color, 0.12)), 22.0, |_app, ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{} Scan", item.mode)).size(15.0).strong().color(pal.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(&item.status).size(11.5).strong().color(color));
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "{} files · {} apps · {} · {} threat(s)",
                        item.files_scanned,
                        item.apps_scanned,
                        format_bytes(item.total_bytes_scanned),
                        item.threats_found_count
                    ))
                    .size(12.5)
                    .color(pal.muted),
                );
                ui.label(RichText::new(item.db_version_summary).size(11.0).color(pal.muted));
            });
            ui.add_space(10.0);
        }
    }

    fn render_quarantine_tab(&mut self, ui: &mut Ui, pal: Palette, clip: Rect) {
        if self.state.quarantine.is_empty() {
            self.glass_card(ui, clip, pal, None, 24.0, |_app, ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(12.0);
                    ui.label(RichText::new("Quarantine Vault Empty").size(16.0).strong().color(pal.text));
                    ui.add_space(4.0);
                    ui.label(RichText::new("Isolated threats appear safely here.").size(12.5).color(pal.muted));
                    ui.add_space(12.0);
                });
            });
            return;
        }
        for q in self.state.quarantine.clone() {
            self.glass_card(ui, clip, pal, Some((pal.info, 0.16)), 22.0, |app, ui| {
                ui.label(RichText::new(&q.file_name).size(15.0).strong().color(pal.text));
                ui.label(RichText::new(&q.display_title).size(12.5).color(pal.info));
                ui.label(
                    RichText::new(shorten_tail(&q.original_path, 58))
                        .size(11.0)
                        .monospace()
                        .color(pal.muted),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Restore").color(pal.safe)).clicked() {
                        app.actions.push(UiAction::RestoreQuarantine { id: q.id });
                    }
                    if ui.button(RichText::new("Delete Permanently").color(pal.threat)).clicked() {
                        app.actions.push(UiAction::DeleteQuarantine { id: q.id });
                    }
                });
            });
            ui.add_space(10.0);
        }
    }

    fn render_database(&mut self, ui: &mut Ui, pal: Palette, clip: Rect) {
        ui.label(RichText::new("YARA-X Rules").size(28.0).strong().color(pal.text));
        ui.add_space(4.0);
        ui.label(
            RichText::new("Built-in YARA-Forge Core + EICAR & Mobile rules pre-installed in /files/customrules/.")
                .size(13.0)
                .color(pal.muted),
        );
        ui.add_space(14.0);

        let ready = self.state.db_status.is_ready;
        let status_color = if ready { pal.safe } else { pal.warning };
        self.glass_card(ui, clip, pal, Some((status_color, 0.20)), 28.0, |app, ui| {
            ui.label(
                RichText::new(if ready { "Rules Ready Offline" } else { "Built-in Rules Cleared" })
                    .size(20.0)
                    .strong()
                    .color(pal.text),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "{} · {} file(s) · {}",
                    app.state.db_status.version_summary,
                    app.state.db_status.custom_rule_files,
                    format_bytes(app.state.db_status.total_size_bytes)
                ))
                .size(13.0)
                .color(pal.muted),
            );

            if app.state.is_updating_db {
                ui.add_space(12.0);
                let frac = (app.state.db_update_percent as f32 / 100.0).clamp(0.05, 1.0);
                ui.add_sized([ui.available_width(), 10.0], egui::ProgressBar::new(frac).fill(status_color));
                ui.label(RichText::new(&app.state.db_update_component).size(11.5).color(pal.muted));
            }

            ui.add_space(14.0);
            let is_updating = app.state.is_updating_db;
            if app.glass_primary_button(
                ui,
                clip,
                pal,
                if is_updating { "Restoring…" } else { "Restore Built-in Core + EICAR Rules" },
                pal.safe,
                52.0,
            ) && !is_updating
            {
                app.actions.push(UiAction::RestoreCoreRules);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let w = ((ui.available_width() - 8.0) / 2.0).max(100.0);
                if app.glass_chip_button(ui, clip, pal, "Import (.yar/.zip)", w, 46.0, false, pal.info) {
                    app.actions.push(UiAction::ImportRules);
                }
                if app.glass_chip_button(ui, clip, pal, "Clear Rules", w, 46.0, false, pal.threat) {
                    app.actions.push(UiAction::ClearRules);
                }
            });
        });

        if let Some(fb) = self.state.update_feedback.clone() {
            ui.add_space(10.0);
            let c = if self.state.update_feedback_is_error { pal.threat } else { pal.safe };
            self.glass_card(ui, clip, pal, Some((c, 0.16)), 20.0, |_app, ui| {
                ui.label(RichText::new(fb).size(12.5).color(pal.text));
            });
        }

        ui.add_space(14.0);
        ui.label(RichText::new("LOADED RULE FILES").size(11.5).strong().color(pal.muted));
        ui.add_space(8.0);
        for comp in self.state.db_status.components.clone() {
            self.glass_card(ui, clip, pal, None, 22.0, |_app, ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&comp.display_name).size(14.5).strong().color(pal.text));
                        ui.label(
                            RichText::new(format!(
                                "{} · {} · {}",
                                comp.file_name,
                                format_bytes(comp.size_bytes),
                                comp.build_date
                            ))
                            .size(11.5)
                            .color(pal.muted),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{} rules", format_count(comp.signature_count)))
                                .size(12.5)
                                .strong()
                                .color(if comp.installed { pal.safe } else { pal.warning }),
                        );
                    });
                });
            });
            ui.add_space(8.0);
        }

        ui.add_space(10.0);
        self.glass_card(ui, clip, pal, None, 22.0, |app, ui| {
            ui.label(RichText::new("Engine Self-Check").size(15.5).strong().color(pal.text));
            ui.add_space(4.0);
            ui.label(
                RichText::new("Creates a harmless verification file and scans it through YARA-X to confirm all rules compile cleanly.")
                    .size(12.5)
                    .color(pal.muted),
            );
            ui.add_space(10.0);
            if app.glass_secondary_button(ui, clip, pal, "Run YARA-X Health Check", 46.0) {
                app.actions.push(UiAction::RunHealthCheck);
            }
            if app.state.eicar_sample_active {
                ui.add_space(6.0);
                if ui.button("Remove Test Sample").clicked() {
                    app.actions.push(UiAction::RemoveHealthCheck);
                }
            }
        });

        ui.add_space(10.0);
        self.glass_card(ui, clip, pal, None, 22.0, |app, ui| {
            let auto_u = app.state.settings.auto_update_enabled;
            let wifi_u = app.state.settings.wifi_only_update;
            app.toggle_row(ui, pal, "Auto-check for updates", auto_u, "auto_update");
            ui.separator();
            app.toggle_row(ui, pal, "Wi-Fi only updates", wifi_u, "wifi_only");
        });
    }

    fn render_settings(&mut self, ui: &mut Ui, pal: Palette, clip: Rect) {
        ui.label(RichText::new("Settings").size(28.0).strong().color(pal.text));
        ui.add_space(12.0);

        ui.label(RichText::new("REAL-TIME PROTECTION").size(11.5).strong().color(pal.muted));
        ui.add_space(6.0);
        self.glass_card(ui, clip, pal, None, 24.0, |app, ui| {
            let bg = app.state.settings.background_monitor_enabled;
            let inf = app.state.settings.in_flight_download_guard_enabled;
            let hp = app.state.settings.honeypot_enabled;
            let ov = app.state.settings.overlay_alerts_enabled;
            let soi = app.state.settings.scan_on_install;
            app.toggle_row(ui, pal, "Background Download Shield", bg, "background_monitor");
            ui.separator();
            app.toggle_row(ui, pal, "In-Flight Download Blocker", inf, "in_flight_guard");
            ui.separator();
            app.toggle_row(ui, pal, "Ransomware Canary Honeypot", hp, "honeypot");
            ui.separator();
            app.toggle_row(ui, pal, "Overlay Threat Alerts", ov, "overlay_alerts");
            ui.separator();
            app.toggle_row(ui, pal, "Scan Newly Installed Apps", soi, "scan_on_install");
        });

        ui.add_space(12.0);
        ui.label(RichText::new("SCAN ENGINE").size(11.5).strong().color(pal.muted));
        ui.add_space(6.0);
        self.glass_card(ui, clip, pal, None, 24.0, |app, ui| {
            let sa = app.state.settings.scan_archives;
            let dp = app.state.settings.detect_pua;
            let fs = app.state.settings.fast_scan_enabled;
            let cached = app.state.cached_clean_count;
            app.toggle_row(ui, pal, "Scan Archives & APKs", sa, "scan_archives");
            ui.separator();
            app.toggle_row(ui, pal, "Detect PUA / Adware", dp, "detect_pua");
            ui.separator();
            app.toggle_row(ui, pal, "Fast Scan Cache", fs, "fast_scan");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{cached} cached clean file(s)"))
                        .size(12.0)
                        .color(pal.muted),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Clear Cache").clicked() {
                        app.actions.push(UiAction::ClearCleanCache);
                    }
                });
            });
        });

        ui.add_space(12.0);
        ui.label(RichText::new("PERMISSIONS & ELEVATION").size(11.5).strong().color(pal.muted));
        ui.add_space(6.0);
        self.glass_card(ui, clip, pal, None, 24.0, |app, ui| {
            let p_stor = app.state.diagnostics.has_all_files_access;
            let p_not = app.state.has_notification_permission;
            let p_bat = app.state.diagnostics.ignoring_battery;
            let p_ov = app.state.diagnostics.can_draw_overlays;
            let u_sh = app.state.settings.use_shizuku;
            let u_rt = app.state.settings.use_root;
            app.perm_row(ui, pal, "All Files Access", p_stor, UiAction::RequestStorage);
            ui.separator();
            app.perm_row(ui, pal, "Notifications", p_not, UiAction::RequestNotifications);
            ui.separator();
            app.perm_row(ui, pal, "Battery Unrestricted", p_bat, UiAction::RequestBattery);
            ui.separator();
            app.perm_row(ui, pal, "Draw Over Other Apps", p_ov, UiAction::RequestOverlay);
            ui.separator();
            app.toggle_row(ui, pal, "Use Shizuku Removal", u_sh, "use_shizuku");
            ui.separator();
            app.toggle_row(ui, pal, "Use Root Removal", u_rt, "use_root");
            ui.add_space(6.0);
            if ui.button("Grant Shizuku Permission").clicked() {
                app.actions.push(UiAction::RequestShizuku);
            }
        });

        ui.add_space(12.0);
        ui.label(RichText::new("APPEARANCE & LIQUID GLASS").size(11.5).strong().color(pal.muted));
        ui.add_space(6.0);
        self.glass_card(ui, clip, pal, None, 24.0, |app, ui| {
            ui.horizontal(|ui| {
                let w = ((ui.available_width() - 16.0) / 3.0).max(70.0);
                for (code, label) in [("SYSTEM", "System"), ("DARK", "Dark"), ("LIGHT", "Light")] {
                    let selected = app.state.theme_mode == code;
                    if app.glass_chip_button(ui, clip, pal, label, w, 44.0, selected, pal.accent) {
                        app.actions.push(UiAction::SetTheme { mode: code.into() });
                    }
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new("UI: Rust egui 0.38 · Liquid Glass: MasterKPG/rust-glass v0.4.0 WGSL optics")
                    .size(11.5)
                    .color(pal.muted),
            );
        });

        ui.add_space(12.0);
        self.glass_card(ui, clip, pal, None, 24.0, |app, ui| {
            ui.horizontal(|ui| {
                let w = ((ui.available_width() - 8.0) / 2.0).max(90.0);
                if app.glass_chip_button(ui, clip, pal, "Verify Canaries", w, 44.0, false, pal.safe) {
                    app.actions.push(UiAction::VerifyHoneypots);
                }
                if app.glass_chip_button(ui, clip, pal, "Clear Incidents", w, 44.0, false, pal.muted) {
                    app.actions.push(UiAction::ClearHoneypotIncidents);
                }
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let w = ((ui.available_width() - 8.0) / 2.0).max(90.0);
                if app.glass_chip_button(ui, clip, pal, "Clean Popup", w, 42.0, false, pal.safe) {
                    app.actions.push(UiAction::PreviewCleanPopup);
                }
                if app.glass_chip_button(ui, clip, pal, "Alert Preview", w, 42.0, false, pal.threat) {
                    app.actions.push(UiAction::PreviewMalwareOverlay);
                }
            });
            ui.add_space(8.0);
            if app.glass_secondary_button(ui, clip, pal, "Open-Source Licenses & Notices", 44.0) {
                app.actions.push(UiAction::OpenLicenses);
            }
        });
    }

    fn render_bottom_dock(
        &mut self,
        ctx: &egui::Context,
        screen_rect: Rect,
        pal: Palette,
        bottom_pad: f32,
        dock_h: f32,
    ) {
        let dock_w = (screen_rect.width() - 28.0).min(460.0);
        let dock_rect = Rect::from_center_size(
            Pos2::new(screen_rect.center().x, screen_rect.max.y - bottom_pad - dock_h * 0.5 - 6.0),
            Vec2::new(dock_w, dock_h),
        );
        self.push_glass(GlassPanelDesc::dock(dock_rect, screen_rect, pal.dark));

        let items = [
            ("PROTECT", "Protect"),
            ("ACTIVITY", "Activity"),
            ("DATABASE", "Rules"),
            ("SETTINGS", "Settings"),
        ];
        let tab_w = dock_rect.width() / items.len() as f32;

        // Sliding liquid glass indicator using ziuus/liquid-glass spring physics
        let slide_tab_idx = self.dock_tab_spring.value.clamp(0.0, 3.0);
        let pill_x = dock_rect.min.x + slide_tab_idx * tab_w;
        let pill_rect = Rect::from_min_size(
            Pos2::new(pill_x + 6.0, dock_rect.min.y + 7.0),
            Vec2::new(tab_w - 12.0, dock_h - 14.0),
        );
        let mut pill = GlassPanelDesc::card(pill_rect, screen_rect, pal.dark)
            .radius(pill_rect.height() * 0.5)
            .tinted(pal.accent, if pal.dark { 0.36 } else { 0.28 });
        pill.blur = 10.0;
        pill.dispersion = 0.75;
        pill.refraction = 20.0;
        pill.rim = 0.95;
        self.push_glass(pill);

        egui::Area::new(egui::Id::unique("aegis_bottom_dock"))
            .fixed_pos(dock_rect.min)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                ui.set_min_size(dock_rect.size());
                ui.set_max_size(dock_rect.size());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    for (idx, (code, label)) in items.iter().enumerate() {
                        let is_active = (self.dock_tab_spring.target - idx as f32).abs() < 0.1;
                        let cell_rect = Rect::from_min_size(
                            Pos2::new(dock_rect.min.x + idx as f32 * tab_w, dock_rect.min.y),
                            Vec2::new(tab_w, dock_h),
                        );

                        let resp = ui.allocate_rect(cell_rect, Sense::click());
                        let fg = if is_active { pal.text } else { pal.muted };
                        let dot_color = if is_active { pal.accent } else { pal.muted.gamma_multiply(0.55) };
                        let painter = ui.painter();
                        let icon_pos = Pos2::new(cell_rect.center().x, cell_rect.min.y + 24.0);
                        draw_nav_icon(painter, *code, icon_pos, dot_color, is_active);
                        if *code == "ACTIVITY" && !self.state.threats.is_empty() {
                            let badge_pos = icon_pos + Vec2::new(14.0, -9.0);
                            painter.circle_filled(badge_pos, 8.5, pal.threat);
                            painter.text(
                                badge_pos,
                                Align2::CENTER_CENTER,
                                self.state.threats.len().min(99).to_string(),
                                FontId::proportional(9.5),
                                Color32::WHITE,
                            );
                        }
                        painter.text(
                            Pos2::new(cell_rect.center().x, cell_rect.max.y - 18.0),
                            Align2::CENTER_CENTER,
                            *label,
                            FontId::proportional(if selected { 11.5 } else { 11.0 }),
                            fg,
                        );
                        if resp.clicked() {
                            self.actions.push(UiAction::Navigate { destination: (*code).into() });
                        }
                    }
                });
            });
    }

    fn render_snackbar(&mut self, ctx: &egui::Context, screen_rect: Rect, pal: Palette, y_offset: f32, msg: &str) {
        let w = (screen_rect.width() - 36.0).min(460.0);
        let rect = Rect::from_center_size(
            Pos2::new(screen_rect.center().x, screen_rect.max.y - y_offset - 22.0),
            Vec2::new(w, 48.0),
        );
        self.push_glass(
            GlassPanelDesc::card(rect, screen_rect, pal.dark)
                .radius(24.0)
                .tinted(pal.info, if pal.dark { 0.34 } else { 0.24 }),
        );
        egui::Area::new(egui::Id::unique("aegis_snackbar"))
            .fixed_pos(rect.min)
            .order(egui::Order::Tooltip)
            .show(ctx, |ui| {
                ui.set_min_size(rect.size());
                ui.set_max_size(rect.size());
                ui.horizontal_centered(|ui| {
                    ui.add_space(16.0);
                    ui.label(RichText::new(msg).size(12.5).color(pal.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_space(8.0);
                        if ui.button("OK").clicked() {
                            self.actions.push(UiAction::ConsumeSnackbar);
                        }
                    });
                });
            });
    }

    fn render_removal_dialog(&mut self, ctx: &egui::Context, screen_rect: Rect, pal: Palette) {
        self.modal_shell(ctx, screen_rect, pal, "Remove Selected Threats", |app, ui| {
            ui.label(
                RichText::new(format!(
                    "Choose how to handle {} selected threat(s).",
                    app.state.selected_threat_ids.len().max(app.state.threats.len())
                ))
                .size(13.0)
                .color(pal.muted),
            );
            ui.add_space(14.0);
            if app.glass_primary_button_inner(ui, pal, "Move to Quarantine (Recommended)", pal.info, 48.0) {
                app.actions.push(UiAction::ConfirmRemoval {
                    quarantine: true,
                    elevated: app.state.can_elevate,
                });
            }
            ui.add_space(8.0);
            if app.glass_primary_button_inner(ui, pal, "Delete Permanently", pal.threat, 48.0) {
                app.actions.push(UiAction::ConfirmRemoval {
                    quarantine: false,
                    elevated: app.state.can_elevate,
                });
            }
            ui.add_space(8.0);
            if ui.add_sized([ui.available_width(), 44.0], egui::Button::new("Cancel")).clicked() {
                app.actions.push(UiAction::DismissRemovalDialog);
            }
        });
    }

    fn render_removal_summary_dialog(&mut self, ctx: &egui::Context, screen_rect: Rect, pal: Palette) {
        let summary = self.state.removal_summary.clone().unwrap();
        self.modal_shell(ctx, screen_rect, pal, &summary.title, |app, ui| {
            ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                for m in &summary.messages {
                    ui.label(RichText::new(m).size(12.5).color(pal.muted));
                    ui.add_space(6.0);
                }
            });
            ui.add_space(10.0);
            if app.glass_primary_button_inner(ui, pal, "Done", pal.safe, 46.0) {
                app.actions.push(UiAction::DismissRemovalSummary);
            }
        });
    }

    fn render_import_error_dialog(&mut self, ctx: &egui::Context, screen_rect: Rect, pal: Palette) {
        let title = self
            .state
            .rules_import_error_title
            .clone()
            .unwrap_or_else(|| "YARA-X Rules Error".into());
        let detail = self.state.rules_import_error_detail.clone().unwrap_or_default();
        self.modal_shell(ctx, screen_rect, pal, &title, |app, ui| {
            ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                ui.label(RichText::new(detail).size(11.5).monospace().color(pal.threat));
            });
            ui.add_space(12.0);
            if app.glass_primary_button_inner(ui, pal, "Choose Another File", pal.info, 46.0) {
                app.actions.push(UiAction::DismissImportError);
                app.actions.push(UiAction::ImportRules);
            }
            ui.add_space(6.0);
            if ui.add_sized([ui.available_width(), 42.0], egui::Button::new("Close")).clicked() {
                app.actions.push(UiAction::DismissImportError);
            }
        });
    }

    fn render_license_dialog(&mut self, ctx: &egui::Context, screen_rect: Rect, pal: Palette) {
        let text = self.state.license_text.clone();
        self.modal_shell(ctx, screen_rect, pal, "Open-Source Notices", |app, ui| {
            ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "UI Framework: egui / egui-wgpu 0.38 (MIT / Apache-2.0)\nLiquid Glass Shaders: MasterKPG/rust-glass v0.4.0 (MIT / Apache-2.0)\nScanner Engine: VirusTotal YARA-X v1.25.0 (BSD-3-Clause)\n\n",
                    )
                    .size(11.5)
                    .strong()
                    .color(pal.accent),
                );
                ui.label(RichText::new(text).size(11.0).monospace().color(pal.muted));
            });
            ui.add_space(10.0);
            if app.glass_primary_button_inner(ui, pal, "Close", pal.accent, 46.0) {
                app.actions.push(UiAction::CloseLicenses);
            }
        });
    }

    fn modal_shell(
        &mut self,
        ctx: &egui::Context,
        screen_rect: Rect,
        pal: Palette,
        title: &str,
        body: impl FnOnce(&mut Self, &mut Ui),
    ) {
        let w = (screen_rect.width() - 40.0).min(420.0);
        let h = (screen_rect.height() * 0.56).clamp(240.0, 440.0);
        let rect = Rect::from_center_size(screen_rect.center(), Vec2::new(w, h));
        let mut glass = GlassPanelDesc::card(rect, screen_rect, pal.dark)
            .radius(30.0)
            .tinted(if pal.dark { Color32::from_rgb(16, 26, 38) } else { Color32::from_rgb(248, 252, 255) }, 0.72);
        glass.blur = 28.0;
        glass.shadow = 0.55;
        glass.dispersion = 0.55;
        self.push_glass(glass);

        egui::Area::new(egui::Id::unique("aegis_modal_dim"))
            .fixed_pos(screen_rect.min)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                let painter = ui.painter();
                painter.rect_filled(screen_rect, 0.0, Color32::from_black_alpha(120));
            });

        egui::Area::new(egui::Id::unique("aegis_modal_body"))
            .fixed_pos(rect.min)
            .order(egui::Order::Tooltip)
            .show(ctx, |ui| {
                ui.set_min_size(rect.size());
                ui.set_max_size(rect.size());
                Frame::NONE.inner_margin(Margin::same(22)).show(ui, |ui| {
                    ui.label(RichText::new(title).size(20.0).strong().color(pal.text));
                    ui.add_space(12.0);
                    body(self, ui);
                });
            });
    }

    fn glass_status_pill(&mut self, ui: &mut Ui, clip: Rect, pal: Palette, label: &str, active: bool) {
        let color = if active { pal.safe } else { pal.muted };
        let resp = Frame::NONE.inner_margin(Margin::symmetric(12, 6)).show(ui, |ui| {
            ui.label(RichText::new(label).size(11.5).strong().color(color));
        });
        let p = GlassPanelDesc::card(resp.response.rect, clip, pal.dark)
            .radius(999.0)
            .tinted(color, if active { 0.22 } else { 0.10 });
        if resp.response.rect.intersects(clip) {
            self.push_glass(p);
        }
    }

    fn glass_chip_button(
        &mut self,
        ui: &mut Ui,
        clip: Rect,
        pal: Palette,
        label: &str,
        w: f32,
        h: f32,
        selected: bool,
        tint: Color32,
    ) -> bool {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
        if rect.intersects(clip) {
            let mut p = GlassPanelDesc::card(rect, clip, pal.dark)
                .radius(rect.height() * 0.5)
                .tinted(tint, if selected { 0.36 } else { 0.12 });
            p.blur = if selected { 12.0 } else { 16.0 };
            self.push_glass(p);
        }
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            FontId::proportional(12.5),
            if selected { pal.text } else { pal.muted },
        );
        resp.clicked()
    }

    fn glass_primary_button(
        &mut self,
        ui: &mut Ui,
        clip: Rect,
        pal: Palette,
        label: &str,
        color: Color32,
        h: f32,
    ) -> bool {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::click());
        if rect.intersects(clip) {
            let mut p = GlassPanelDesc::card(rect, clip, pal.dark)
                .radius(rect.height() * 0.5)
                .tinted(color, if pal.dark { 0.60 } else { 0.56 });
            p.rim = 0.96;
            p.dispersion = 0.72;
            p.refraction = 24.0;
            self.push_glass(p);
        }
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            FontId::proportional(16.0),
            Color32::WHITE,
        );
        resp.clicked()
    }

    fn glass_primary_button_inner(
        &self,
        ui: &mut Ui,
        _pal: Palette,
        label: &str,
        color: Color32,
        h: f32,
    ) -> bool {
        ui.add_sized(
            [ui.available_width(), h],
            egui::Button::new(RichText::new(label).size(14.5).strong().color(Color32::WHITE))
                .fill(color.gamma_multiply(0.86))
                .corner_radius(CornerRadius::same((h * 0.5) as u8)),
        )
        .clicked()
    }

    fn glass_secondary_button(
        &mut self,
        ui: &mut Ui,
        clip: Rect,
        pal: Palette,
        label: &str,
        h: f32,
    ) -> bool {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::click());
        if rect.intersects(clip) {
            self.push_glass(
                GlassPanelDesc::card(rect, clip, pal.dark).radius(rect.height() * 0.5),
            );
        }
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            FontId::proportional(13.5),
            pal.text,
        );
        resp.clicked()
    }

    fn toggle_row(&mut self, ui: &mut Ui, pal: Palette, label: &str, value: bool, key: &str) {
        ui.horizontal(|ui| {
            ui.set_min_height(42.0);
            ui.label(RichText::new(label).size(13.5).color(pal.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let mut v = value;
                if ui.checkbox(&mut v, "").changed() {
                    self.actions.push(UiAction::ToggleSetting {
                        key: key.into(),
                        value: v,
                    });
                }
            });
        });
    }

    fn perm_row(&mut self, ui: &mut Ui, pal: Palette, label: &str, granted: bool, action: UiAction) {
        ui.horizontal(|ui| {
            ui.set_min_height(42.0);
            ui.label(RichText::new(label).size(13.5).color(pal.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if granted {
                    ui.label(RichText::new("Granted").size(12.0).strong().color(pal.safe));
                } else if ui.button(RichText::new("Grant").color(pal.warning)).clicked() {
                    self.actions.push(action);
                }
            });
        });
    }
}

fn configure_styles(ctx: &egui::Context, dark: bool) {
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.window_fill = Color32::TRANSPARENT;
    visuals.extreme_bg_color = Color32::TRANSPARENT;
    visuals.faint_bg_color = Color32::from_rgba_unmultiplied(255, 255, 255, if dark { 16 } else { 42 });
    visuals.widgets.noninteractive.bg_fill = Color32::TRANSPARENT;
    visuals.widgets.inactive.bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, if dark { 24 } else { 90 });
    visuals.widgets.hovered.bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, if dark { 42 } else { 130 });
    visuals.widgets.active.bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, if dark { 58 } else { 160 });
    ctx.set_visuals(visuals);
}

fn draw_shield_glyph(painter: &egui::Painter, center: Pos2, size: f32, color: Color32, alert: bool) {
    let pts = vec![
        Pos2::new(center.x, center.y - size),
        Pos2::new(center.x + size * 0.78, center.y - size * 0.56),
        Pos2::new(center.x + size * 0.68, center.y + size * 0.24),
        Pos2::new(center.x, center.y + size),
        Pos2::new(center.x - size * 0.68, center.y + size * 0.24),
        Pos2::new(center.x - size * 0.78, center.y - size * 0.56),
    ];
    painter.add(egui::Shape::convex_polygon(
        pts.clone(),
        color.gamma_multiply(0.28),
        Stroke::new(2.8, color),
    ));
    if alert {
        painter.line_segment(
            [Pos2::new(center.x, center.y - 8.0), Pos2::new(center.x, center.y + 4.0)],
            Stroke::new(3.0, Color32::WHITE),
        );
        painter.circle_filled(Pos2::new(center.x, center.y + 11.0), 2.2, Color32::WHITE);
    } else {
        painter.line_segment(
            [Pos2::new(center.x - 9.0, center.y + 1.0), Pos2::new(center.x - 2.0, center.y + 8.0)],
            Stroke::new(3.0, Color32::WHITE),
        );
        painter.line_segment(
            [Pos2::new(center.x - 2.0, center.y + 8.0), Pos2::new(center.x + 11.0, center.y - 7.0)],
            Stroke::new(3.0, Color32::WHITE),
        );
    }
}

fn draw_nav_icon(painter: &egui::Painter, code: &str, c: Pos2, color: Color32, _selected: bool) {
    let stroke = Stroke::new(2.0, color);
    match code {
        "PROTECT" => draw_shield_glyph(painter, c, 9.5, color, false),
        "ACTIVITY" => {
            painter.circle_stroke(c, 8.5, stroke);
            painter.line_segment([c, Pos2::new(c.x, c.y - 4.5)], stroke);
            painter.line_segment([c, Pos2::new(c.x + 4.0, c.y + 1.5)], stroke);
        }
        "DATABASE" => {
            painter.rect_stroke(Rect::from_center_size(c, Vec2::new(15.0, 16.0)), 4.0, stroke, egui::StrokeKind::Inside);
            painter.line_segment([Pos2::new(c.x - 5.0, c.y - 2.0), Pos2::new(c.x + 5.0, c.y - 2.0)], stroke);
            painter.line_segment([Pos2::new(c.x - 5.0, c.y + 3.0), Pos2::new(c.x + 5.0, c.y + 3.0)], stroke);
        }
        _ => {
            painter.circle_stroke(c, 6.5, stroke);
            painter.circle_filled(c, 2.5, color);
        }
    }
}

fn severity_color(sev: &str, pal: Palette) -> Color32 {
    match sev {
        "CRITICAL" | "HIGH" => pal.threat,
        "MEDIUM" => pal.warning,
        "LOW" => pal.info,
        _ => pal.safe,
    }
}

fn format_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn shorten_tail(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let tail: String = s.chars().rev().take(max_chars.saturating_sub(1)).collect();
        format!("…{}", tail.chars().rev().collect::<String>())
    }
}

trait StrExt {
    fn if_empty<'a>(&'a self, fallback: &'a str) -> &'a str;
}

impl StrExt for String {
    fn if_empty<'a>(&'a self, fallback: &'a str) -> &'a str {
        if self.trim().is_empty() { fallback } else { self.as_str() }
    }
}
