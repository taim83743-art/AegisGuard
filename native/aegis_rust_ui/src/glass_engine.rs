/// Complete `ziuus/liquid-glass` v0.1.0 Engine Integration for AegisGuard Rust UI
/// Includes GlassCore physics, spring kinetics, shapes, materials, GlassCard, GlassButton, GlassToggle, and GlassSlider.

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Shape {
    RoundedRectangle { radius: f32 },
    Capsule,
    Circle,
    DockedIsland,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Material {
    LiquidGlass,
    Frosted,
    Acrylic,
    Obsidian,
}

#[derive(Debug, Clone, Copy)]
pub struct SpringParams {
    pub stiffness: f32,
    pub damping: f32,
    pub mass: f32,
}

impl SpringParams {
    pub fn snappy() -> Self {
        Self { stiffness: 350.0, damping: 25.0, mass: 1.0 }
    }
    pub fn smooth() -> Self {
        Self { stiffness: 180.0, damping: 20.0, mass: 1.0 }
    }
    pub fn bouncy() -> Self {
        Self { stiffness: 220.0, damping: 12.0, mass: 1.0 }
    }
}

#[derive(Debug, Clone)]
pub struct GlassTransition {
    pub blur_radius: Spring,
    pub opacity: Spring,
    pub scale: Spring,
}

impl GlassTransition {
    pub fn new() -> Self {
        Self {
            blur_radius: Spring::with_params(16.0, SpringParams::smooth()),
            opacity: Spring::with_params(1.0, SpringParams::smooth()),
            scale: Spring::with_params(1.0, SpringParams::bouncy()),
        }
    }

    pub fn hover_in(&mut self, base_blur: f32) {
        self.blur_radius.set_target(base_blur * 0.9);
        self.opacity.set_target(0.95);
        self.scale.set_target(1.02);
    }

    pub fn hover_out(&mut self, base_blur: f32) {
        self.blur_radius.set_target(base_blur);
        self.opacity.set_target(1.0);
        self.scale.set_target(1.0);
    }

    pub fn press(&mut self, base_blur: f32) {
        self.blur_radius.set_target(base_blur * 1.15);
        self.opacity.set_target(0.85);
        self.scale.set_target(0.95);
    }

    pub fn release(&mut self, base_blur: f32) {
        self.blur_radius.set_target(base_blur);
        self.opacity.set_target(1.0);
        self.scale.set_target(1.0);
    }

    pub fn update(&mut self, dt: f32) {
        self.blur_radius.update(dt);
        self.opacity.update(dt);
        self.scale.update(dt);
    }
}

impl Default for GlassTransition {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct Spring {
    pub value: f32,
    pub target: f32,
    pub velocity: f32,
    pub params: SpringParams,
}

impl Spring {
    pub fn new(initial: f32) -> Self {
        Self {
            value: initial,
            target: initial,
            velocity: 0.0,
            params: SpringParams::smooth(),
        }
    }

    pub fn with_params(initial: f32, params: SpringParams) -> Self {
        Self {
            value: initial,
            target: initial,
            velocity: 0.0,
            params,
        }
    }

    pub fn set_target(&mut self, target: f32) {
        self.target = target;
    }

    pub fn update(&mut self, dt: f32) {
        let f_spring = -self.params.stiffness * (self.value - self.target);
        let f_damper = -self.params.damping * self.velocity;
        let acceleration = (f_spring + f_damper) / self.params.mass;
        self.velocity += acceleration * dt;
        self.value += self.velocity * dt;
    }
}

#[derive(Debug, Clone)]
pub struct GlassCard {
    pub bounds: [f32; 4], // [x, y, w, h]
    pub shape: Shape,
    pub material: Material,
    pub blur_radius: f32,
    pub refraction: f32,
    pub dispersion: f32,
    pub bevel: f32,
    pub specular: f32,
    pub fresnel: f32,
    pub tint: [f32; 4],
}

impl GlassCard {
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self {
            bounds: [x, y, w, h],
            shape: Shape::RoundedRectangle { radius: 24.0 },
            material: Material::LiquidGlass,
            blur_radius: 16.0,
            refraction: 0.50,
            dispersion: 0.015,
            bevel: 7.0,
            specular: 0.80,
            fresnel: 0.55,
            tint: [0.0, 0.0, 0.0, 0.65], // Pure black OLED tint
        }
    }

    pub fn island(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self::new(x, y, w, h)
            .shape(Shape::Capsule)
            .bevel(8.0)
            .specular(0.85)
    }

    pub fn shape(mut self, shape: Shape) -> Self {
        self.shape = shape;
        self
    }

    pub fn material(mut self, material: Material) -> Self {
        self.material = material;
        self
    }

    pub fn blur(mut self, blur: f32) -> Self {
        self.blur_radius = blur;
        self
    }

    pub fn refraction(mut self, refraction: f32) -> Self {
        self.refraction = refraction;
        self
    }

    pub fn dispersion(mut self, dispersion: f32) -> Self {
        self.dispersion = dispersion;
        self
    }

    pub fn bevel(mut self, bevel: f32) -> Self {
        self.bevel = bevel;
        self
    }

    pub fn specular(mut self, specular: f32) -> Self {
        self.specular = specular;
        self
    }

    pub fn tint(mut self, r: f32, g: f32, b: f32, a: f32) -> Self {
        self.tint = [r, g, b, a];
        self
    }
}

#[derive(Debug, Clone)]
pub struct GlassButton {
    pub bounds: [f32; 4],
    pub label: String,
    pub is_hovered: bool,
    pub is_pressed: bool,
    pub scale_spring: Spring,
    pub hover_spring: Spring,
    pub shape: Shape,
}

impl GlassButton {
    pub fn new(x: f32, y: f32, w: f32, h: f32, label: &str) -> Self {
        Self {
            bounds: [x, y, w, h],
            label: label.to_string(),
            is_hovered: false,
            is_pressed: false,
            scale_spring: Spring::with_params(1.0, SpringParams::snappy()),
            hover_spring: Spring::with_params(0.0, SpringParams::smooth()),
            shape: Shape::Capsule,
        }
    }

    pub fn with_shape(mut self, shape: Shape) -> Self {
        self.shape = shape;
        self
    }

    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.bounds[0]
            && px <= self.bounds[0] + self.bounds[2]
            && py >= self.bounds[1]
            && py <= self.bounds[1] + self.bounds[3]
    }

    pub fn update(&mut self, dt: f32) {
        self.scale_spring.update(dt);
        self.hover_spring.update(dt);
    }
}

#[derive(Debug, Clone)]
pub struct GlassToggle {
    pub bounds: [f32; 4],
    pub is_on: bool,
    pub progress_spring: Spring,
}

impl GlassToggle {
    pub fn new(x: f32, y: f32, w: f32, h: f32, initial: bool) -> Self {
        Self {
            bounds: [x, y, w, h],
            is_on: initial,
            progress_spring: Spring::with_params(if initial { 1.0 } else { 0.0 }, SpringParams::snappy()),
        }
    }

    pub fn toggle(&mut self) {
        self.is_on = !self.is_on;
        self.progress_spring.set_target(if self.is_on { 1.0 } else { 0.0 });
    }

    pub fn update(&mut self, dt: f32) {
        self.progress_spring.update(dt);
    }
}

#[derive(Debug, Clone)]
pub struct GlassSlider {
    pub bounds: [f32; 4],
    pub value: f32, // 0.0..1.0
    pub is_dragging: bool,
}

impl GlassSlider {
    pub fn new(x: f32, y: f32, w: f32, h: f32, value: f32) -> Self {
        Self {
            bounds: [x, y, w, h],
            value: value.clamp(0.0, 1.0),
            is_dragging: false,
        }
    }

    pub fn set_value(&mut self, v: f32) {
        self.value = v.clamp(0.0, 1.0);
    }
}
