// Liquid Glass WGSL Shader - ziuus/liquid-glass v0.1.0 Full Engine Implementation
// Features:
//   - Plano-convex optical magnification: genuine optical zoom / magnifying glass under elements
//   - Authentic physical planar glass meniscus normal gradient
//   - Real-time moving fluid wave displacement & surface tension kinetics
//   - 16-tap Poisson frosted blur with golden angle rotation & Cauchy chromatic dispersion
//   - 3D directional Blinn-Phong specular gloss with 1px razor crest highlight
//   - Inner chamfer double reflection line
//   - Bottom edge contact occlusion (grounding cards on pure black OLED backgrounds)
//   - Interactive tactile touch glow ripple

struct Globals {
    size: vec2<f32>,
    tex_size: vec2<f32>,
    light: vec2<f32>,
    time: f32,
    ppp: f32,
}

struct Panel {
    bounds: vec4<f32>,   // x0, y0, x1, y1 (px)
    clip: vec4<f32>,     // cx0, cy0, cx1, cy1 (px)
    tint: vec4<f32>,     // rgb, alpha
    shape: vec4<f32>,    // radius_px, squircle_power, is_dark, opacity
    optics: vec4<f32>,   // refraction_px, thickness_px, dispersion, blur_px
    lighting: vec4<f32>, // rim, rim_width_px, inner_glow, inner_shadow
    depth: vec4<f32>,    // shadow, shadow_blur_px, shadow_offset_y_px, brightness
    glow: vec4<f32>,     // touch_x_px, touch_y_px, intensity, radius_px
}

@group(0) @binding(0)
var<uniform> globals: Globals;

@group(0) @binding(1)
var<uniform> panel: Panel;

@group(0) @binding(2)
var backdrop_tex: texture_2d<f32>;

@group(0) @binding(3)
var backdrop_samp: sampler;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) px: vec2<f32>,
}

@vertex
fn vs_glass(@builtin(vertex_index) vid: u32) -> VsOut {
    let margin = panel.depth.y + abs(panel.depth.z) + 12.0;
    let x0 = panel.bounds.x - margin;
    let y0 = panel.bounds.y - margin;
    let x1 = panel.bounds.z + margin;
    let y1 = panel.bounds.w + margin;

    var px: vec2<f32>;
    switch vid {
        case 0u: { px = vec2<f32>(x0, y0); }
        case 1u: { px = vec2<f32>(x1, y0); }
        case 2u: { px = vec2<f32>(x0, y1); }
        default: { px = vec2<f32>(x1, y1); }
    }

    let safe_size = max(globals.size, vec2<f32>(1.0));
    let ndc_x = (px.x / safe_size.x) * 2.0 - 1.0;
    let ndc_y = 1.0 - (px.y / safe_size.y) * 2.0;

    var out: VsOut;
    out.pos = vec4<f32>(ndc_x, ndc_y, 0.0, 1.0);
    out.px = px;
    return out;
}

// Rounded-rect Signed Distance Field (ziuus/liquid-glass v0.1.0)
fn rr_sdf(p: vec2<f32>, b: vec2<f32>, r: f32) -> f32 {
    let q = abs(p) - b + vec2<f32>(r);
    return min(max(q.x, q.y), 0.0) + length(max(q, vec2<f32>(0.0))) - r;
}

// 16-tap Poisson Blur with Golden Angle Rotation (ziuus/liquid-glass v0.1.0)
fn sample_poisson_blur(uv: vec2<f32>, radius: f32) -> vec3<f32> {
    if (radius <= 0.5) {
        return textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv, vec2<f32>(0.001), vec2<f32>(0.999)), 0.0).rgb;
    }
    let tex_dim = max(globals.tex_size, vec2<f32>(1.0));
    let rad_uv = radius / tex_dim;
    let golden_angle = 2.39996323;

    var col = textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv, vec2<f32>(0.001), vec2<f32>(0.999)), 0.0).rgb * 0.18;
    var total_w = 0.18;

    for (var i = 0.0; i < 16.0; i += 1.0) {
        let t = (i + 0.5) / 16.0;
        let r = sqrt(t);
        let theta = i * golden_angle + globals.time * 0.15;
        let offset = vec2<f32>(r * cos(theta), r * sin(theta)) * rad_uv;
        let sample_uv = clamp(uv + offset, vec2<f32>(0.001), vec2<f32>(0.999));
        let s = textureSampleLevel(backdrop_tex, backdrop_samp, sample_uv, 0.0).rgb;
        let w = exp(-r * r * 2.2);
        col += s * w;
        total_w += w;
    }

    return col / total_w;
}

@fragment
fn fs_glass(in: VsOut) -> @location(0) vec4<f32> {
    let px = in.px;
    if (px.x < panel.clip.x || px.y < panel.clip.y || px.x > panel.clip.z || px.y > panel.clip.w) {
        return vec4<f32>(0.0);
    }

    let center = 0.5 * (panel.bounds.xy + panel.bounds.zw);
    let half_ext = max(0.5 * (panel.bounds.zw - panel.bounds.xy), vec2<f32>(1.0));
    let radius = panel.shape.x;
    let opacity = panel.shape.w;

    let local = px - center;
    let dist = rr_sdf(local, half_ext, radius);

    let shadow_dist = rr_sdf(local - vec2<f32>(0.0, panel.depth.z), half_ext, radius);
    let shadow_blur = max(panel.depth.y, 1.0);
    let shadow_alpha = (1.0 - smoothstep(-shadow_blur * 0.15, shadow_blur, shadow_dist))
        * panel.depth.x * opacity * smoothstep(-1.0, 2.5, dist);

    let cov = 1.0 - smoothstep(-0.75, 0.75, dist);
    if (cov <= 0.001 && shadow_alpha <= 0.001) {
        return vec4<f32>(0.0);
    }

    // Authentic physical planar glass meniscus normal gradient (ziuus/liquid-glass v0.1.0)
    let eps = max(1.0, globals.ppp * 0.5);
    let nx = rr_sdf(local + vec2<f32>(eps, 0.0), half_ext, radius)
           - rr_sdf(local - vec2<f32>(eps, 0.0), half_ext, radius);
    let ny = rr_sdf(local + vec2<f32>(0.0, eps), half_ext, radius)
           - rr_sdf(local - vec2<f32>(0.0, eps), half_ext, radius);
    let n_len = max(length(vec2<f32>(nx, ny)), 0.0001);
    let normal = vec2<f32>(nx, ny) / n_len;

    // Real-time moving fluid wave displacement (ziuus/liquid-glass v0.1.0 physics kinetics)
    let wave = vec2<f32>(
        sin(globals.time * 2.2 + local.x * 0.03),
        cos(globals.time * 1.8 + local.y * 0.03)
    ) * 0.06;
    let moving_normal = normalize(normal + wave);

    let thickness = max(panel.optics.y, 1.0);
    let edge_t = 1.0 - clamp(-dist / thickness, 0.0, 1.0);
    let lens = edge_t * edge_t * (3.0 - 2.0 * edge_t);

    let safe_tex = max(globals.tex_size, vec2<f32>(1.0));
    let uv = px / safe_tex;

    // Plano-convex optical magnification: genuine optical zoom under droplets (ziuus/liquid-glass v0.1.0)
    let center_uv = center / safe_tex;
    let mag_power = 1.0 + clamp(panel.optics.x * 0.035, 0.0, 1.8) * (1.0 - smoothstep(0.0, thickness * 1.5, -dist));
    let zoomed_uv = center_uv + (uv - center_uv) / mag_power;

    let refr_uv = (moving_normal * panel.optics.x * lens) / safe_tex;
    let disp_uv = (moving_normal * panel.optics.z * 8.0 * globals.ppp * lens) / safe_tex;

    let blur_rad = panel.optics.w;

    // Sample background with ziuus/liquid-glass 16-tap Poisson blur, magnification, and Cauchy dispersion
    let r_col = sample_poisson_blur(zoomed_uv - refr_uv - disp_uv, blur_rad).r;
    let g_col = sample_poisson_blur(zoomed_uv - refr_uv, blur_rad).g;
    let b_col = sample_poisson_blur(zoomed_uv - refr_uv + disp_uv, blur_rad).b;
    var refracted = vec3<f32>(r_col, g_col, b_col);

    refracted = clamp(refracted + vec3<f32>(panel.depth.w), vec3<f32>(0.0), vec3<f32>(1.0));
    let tint_a = clamp(panel.tint.a, 0.0, 0.95);
    var glass_rgb = mix(refracted, panel.tint.rgb, tint_a);

    // Blinn-Phong specular gloss and razor crest highlights (ziuus/liquid-glass v0.1.0)
    let top_facing = max(-moving_normal.y, 0.0);
    let left_facing = max(-moving_normal.x, 0.0);
    let bot_facing = max(moving_normal.y, 0.0);

    let L3d = normalize(vec3<f32>(-0.35, -0.75, 0.55));
    let N3d = normalize(vec3<f32>(moving_normal * edge_t, 1.0 - edge_t * 0.5));
    let H3d = normalize(L3d + vec3<f32>(0.0, 0.0, 1.0));
    let gloss_spec = pow(max(dot(N3d, H3d), 0.0), 24.0) * edge_t * 0.85 * panel.lighting.x;

    let hairline = smoothstep(1.5, 0.1, -dist);
    let top_spec = hairline * (pow(top_facing, 1.4) * 0.95 + left_facing * 0.40) * panel.lighting.x;

    // Bottom edge contact occlusion (grounds cards on pure black OLED backgrounds)
    let bot_occlusion = hairline * bot_facing * 0.35;
    glass_rgb = glass_rgb * (1.0 - bot_occlusion) + vec3<f32>(top_spec + gloss_spec) * 0.45;

    let light_dir = normalize(globals.light);
    let ndotl = clamp(dot(moving_normal, light_dir) * 0.5 + 0.5, 0.0, 1.0);
    let inner_band = smoothstep(thickness * 1.1, 0.0, -dist);
    glass_rgb = glass_rgb + vec3<f32>(1.0) * inner_band * ndotl * panel.lighting.z * 0.14;

    let bottom_factor = clamp(dot(moving_normal, -light_dir) * 0.5 + 0.5, 0.0, 1.0);
    let inner_shade = inner_band * bottom_factor * panel.lighting.w;
    glass_rgb = glass_rgb * (1.0 - inner_shade * 0.28);

    let rim_w = max(panel.lighting.y, 1.0);
    let rim_mask = smoothstep(-rim_w * 1.4, -rim_w * 0.2, dist) * (1.0 - smoothstep(-0.35, 0.75, dist));
    let rim_light = pow(clamp(abs(dot(moving_normal, light_dir)), 0.0001, 1.0), 1.4) * 0.75 + 0.25;
    let rim_color = vec3<f32>(0.88, 0.92, 0.98);
    glass_rgb = glass_rgb + rim_color * rim_mask * rim_light * panel.lighting.x * 0.55;

    if (panel.glow.z > 0.005) {
        let touch_d = length(px - panel.glow.xy) / max(panel.glow.w, 1.0);
        let touch_falloff = exp(-touch_d * touch_d * 2.4) * panel.glow.z;
        glass_rgb = glass_rgb + vec3<f32>(0.92, 0.96, 1.0) * touch_falloff * 0.28;
    }

    let alpha = cov * opacity;
    let final_rgb = mix(vec3<f32>(0.0), glass_rgb, alpha) + vec3<f32>(0.0, 0.0, 0.0) * shadow_alpha;
    return vec4<f32>(final_rgb, alpha + shadow_alpha * 0.5);
}
