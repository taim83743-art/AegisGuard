pub mod app_ui;
pub mod glass_engine;
pub mod glass_renderer;
pub mod models;

use app_ui::AegisEguiApp;
use egui::{Event, Modifiers, MouseWheelUnit, PointerButton, Pos2, RawInput, Rect, Vec2};
use glass_renderer::GlassRenderer;
use models::UiSnapshot;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

use jni::objects::{JClass, JObject, JString};
use jni::sys::{jboolean, jfloat, jint, jlong, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;

#[cfg(target_os = "android")]
pub type NativeWindowPtr = *mut ndk_sys::ANativeWindow;
#[cfg(not(target_os = "android"))]
pub type NativeWindowPtr = *mut std::ffi::c_void;

pub struct EngineState {
    egui_ctx: egui::Context,
    app: AegisEguiApp,
    renderer: Option<GlassRenderer>,
    native_window: NativeWindowPtr,
    pending_events: Vec<Event>,
    pending_actions: VecDeque<String>,
    width_px: u32,
    height_px: u32,
    density: f32,
    last_frame: Instant,
    pointer_down: bool,
    pointer_start: Pos2,
    last_pointer: Pos2,
    is_dragging_scroll: bool,
}

unsafe impl Send for EngineState {}

impl EngineState {
    fn new() -> Self {
        Self {
            egui_ctx: egui::Context::default(),
            app: AegisEguiApp::default(),
            renderer: None,
            native_window: std::ptr::null_mut(),
            pending_events: Vec::new(),
            pending_actions: VecDeque::new(),
            width_px: 1080,
            height_px: 2400,
            density: 2.75,
            last_frame: Instant::now(),
            pointer_down: false,
            pointer_start: Pos2::ZERO,
            last_pointer: Pos2::ZERO,
            is_dragging_scroll: false,
        }
    }

    fn set_surface(
        &mut self,
        window: NativeWindowPtr,
        width: u32,
        height: u32,
        density: f32,
    ) {
        self.clear_surface();
        self.native_window = window;
        self.width_px = width.max(64);
        self.height_px = height.max(64);
        self.density = density.max(1.0);
        if !window.is_null() {
            match unsafe { GlassRenderer::new(window as *mut std::ffi::c_void, self.width_px, self.height_px) } {
                Ok(r) => {
                    self.renderer = Some(r);
                    log::info!(
                        "AegisGuard Rust Liquid Glass renderer ready ({}x{}, d={})",
                        self.width_px,
                        self.height_px,
                        self.density
                    );
                }
                Err(e) => {
                    log::error!("Failed to initialize wgpu Liquid Glass renderer: {e}");
                }
            }
        }
    }

    fn clear_surface(&mut self) {
        self.renderer = None;
        if !self.native_window.is_null() {
            #[cfg(target_os = "android")]
            unsafe {
                ndk_sys::ANativeWindow_release(self.native_window);
            }
            self.native_window = std::ptr::null_mut();
        }
    }

    fn handle_touch(&mut self, action: i32, x_px: f32, y_px: f32) {
        let pos = Pos2::new(x_px / self.density, y_px / self.density);
        match action {
            // MotionEvent.ACTION_DOWN = 0
            0 => {
                self.pointer_down = true;
                self.pointer_start = pos;
                self.last_pointer = pos;
                self.is_dragging_scroll = false;
                self.app.last_touch = Some(pos);
                self.app.touch_glow = 1.0;
                self.pending_events.push(Event::PointerMoved(pos));
                self.pending_events.push(Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                });
            }
            // MotionEvent.ACTION_MOVE = 2
            2 => {
                if self.pointer_down {
                    let total_dy = (pos.y - self.pointer_start.y).abs();
                    if !self.is_dragging_scroll && total_dy > 10.0 {
                        self.is_dragging_scroll = true;
                        self.pending_events.push(Event::PointerButton {
                            pos: self.last_pointer,
                            button: PointerButton::Primary,
                            pressed: false,
                            modifiers: Modifiers::NONE,
                        });
                    }
                    if self.is_dragging_scroll {
                        let dy = pos.y - self.last_pointer.y;
                        self.pending_events.push(Event::MouseWheel {
                            unit: MouseWheelUnit::Point,
                            delta: Vec2::new(0.0, dy),
                            phase: egui::TouchPhase::Move,
                            source: egui::MouseWheelSource::Trackpad,
                            modifiers: Modifiers::NONE,
                        });
                    } else {
                        self.pending_events.push(Event::PointerMoved(pos));
                    }
                    self.app.last_touch = Some(pos);
                    self.app.touch_glow = 0.85;
                    self.last_pointer = pos;
                }
            }
            // ACTION_UP = 1, ACTION_CANCEL = 3
            1 | 3 => {
                if self.pointer_down && !self.is_dragging_scroll {
                    self.pending_events.push(Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed: false,
                        modifiers: Modifiers::NONE,
                    });
                }
                self.pointer_down = false;
                self.is_dragging_scroll = false;
                self.pending_events.push(Event::PointerGone);
            }
            _ => {}
        }
    }

    fn render_frame(&mut self) -> bool {
        let now = Instant::now();
        let dt = now.duration_since(self.last_frame).as_secs_f32().clamp(0.001, 0.05);
        self.last_frame = now;

        let ppp = self.density.max(1.0);
        let screen_rect = Rect::from_min_size(
            Pos2::ZERO,
            Vec2::new(self.width_px as f32 / ppp, self.height_px as f32 / ppp),
        );

        let raw_input = RawInput {
            screen_rect: Some(screen_rect),
            events: std::mem::take(&mut self.pending_events),
            predicted_dt: dt,
            ..Default::default()
        };

        let ctx = self.egui_ctx.clone();
        let app = &mut self.app;
        let full_output = ctx.run_ui(raw_input, |ui| {
            app.build_frame(ui.ctx(), screen_rect, dt);
        });

        for act in self.app.actions.drain(..) {
            if let Ok(json) = serde_json::to_string(&act) {
                self.pending_actions.push_back(json);
            }
        }

        if let Some(renderer) = self.renderer.as_mut() {
            let theme = self.app.backdrop_theme();
            if let Err(e) = renderer.render(
                self.app.time,
                ppp,
                theme,
                &self.app.panels,
                &ctx,
                full_output,
            ) {
                log::error!("Liquid Glass render error: {e}");
            }
        } else {
            let mut full_output = full_output;
            full_output.textures_delta.clear();
        }

        true
    }
}

impl Drop for EngineState {
    fn drop(&mut self) {
        self.clear_surface();
    }
}

fn with_state<R>(handle: jlong, f: impl FnOnce(&mut EngineState) -> R) -> Option<R> {
    if handle == 0 {
        return None;
    }
    let mutex = unsafe { &*(handle as *const Mutex<EngineState>) };
    let mut guard = mutex.lock().ok()?;
    Some(f(&mut guard))
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeCreate(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    #[cfg(target_os = "android")]
    let _ = android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag("AegisRustUI"),
    );
    let boxed = Box::new(Mutex::new(EngineState::new()));
    Box::into_raw(boxed) as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeSetSurface(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    surface: JObject,
    width: jint,
    height: jint,
    density: jfloat,
) {
    #[cfg(target_os = "android")]
    let win = if surface.is_null() {
        std::ptr::null_mut()
    } else {
        unsafe {
            ndk_sys::ANativeWindow_fromSurface(env.get_raw().cast(), surface.as_raw().cast())
        }
    };
    #[cfg(not(target_os = "android"))]
    let win: NativeWindowPtr = {
        let _ = (env, surface);
        std::ptr::null_mut()
    };
    with_state(handle, |s| {
        s.set_surface(win, width.max(1) as u32, height.max(1) as u32, density);
    });
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeResize(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
    width: jint,
    height: jint,
    density: jfloat,
) {
    with_state(handle, |s| {
        s.width_px = width.max(64) as u32;
        s.height_px = height.max(64) as u32;
        s.density = density.max(1.0);
        if let Some(r) = s.renderer.as_mut() {
            r.resize(s.width_px, s.height_px);
        }
    });
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeClearSurface(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    with_state(handle, |s| s.clear_surface());
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeSetInsets(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
    top_px: jfloat,
    bottom_px: jfloat,
    left_px: jfloat,
    right_px: jfloat,
) {
    with_state(handle, |s| {
        let d = s.density.max(1.0);
        s.app.insets = [top_px / d, bottom_px / d, left_px / d, right_px / d];
    });
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeUpdateStateJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    json: JString,
) {
    let text: String = match env.get_string(&json) {
        Ok(s) => s.into(),
        Err(_) => return,
    };
    if let Ok(parsed) = serde_json::from_str::<UiSnapshot>(&text) {
        with_state(handle, |s| {
            s.app.state = parsed;
        });
    } else {
        log::warn!("Failed to parse UI snapshot JSON");
    }
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeTouchEvent(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
    action: jint,
    x_px: jfloat,
    y_px: jfloat,
) {
    with_state(handle, |s| s.handle_touch(action, x_px, y_px));
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeBackPressed(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    let handled = with_state(handle, |s| s.app.handle_back()).unwrap_or(false);
    if handled { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeRenderFrame(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    let ok = with_state(handle, |s| s.render_frame()).unwrap_or(false);
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativePollAction(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jni::sys::jstring {
    let next = with_state(handle, |s| s.pending_actions.pop_front()).flatten();
    match next {
        Some(json) => env
            .new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_example_ui_RustUiBridge_nativeDestroy(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        unsafe {
            let _ = Box::from_raw(handle as *mut Mutex<EngineState>);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_egui_builds_all_tabs_with_liquid_glass_panels() {
        let mut app = AegisEguiApp::default();
        app.state.is_dark = true;
        app.state.db_status.is_ready = true;
        app.state.db_status.total_signatures = 5094;
        app.state.db_status.custom_rule_files = 2;
        app.state.db_status.version_summary = "YARA-Forge Core · 5094 rules".into();
        let ctx = egui::Context::default();
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(412.0, 915.0));

        for dest in ["PROTECT", "ACTIVITY", "DATABASE", "SETTINGS"] {
            app.state.destination = dest.into();
            let raw = RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| {
                app.build_frame(ui.ctx(), screen, 0.016);
            });
            out.textures_delta.clear();
            assert!(
                !app.panels.is_empty(),
                "Expected Liquid Glass panels on tab {dest}"
            );
        }
    }
}
