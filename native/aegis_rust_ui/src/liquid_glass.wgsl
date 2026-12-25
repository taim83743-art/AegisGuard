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
    let margin = panel.depth.y + abs(panel.depth.z) + 10.0;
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

fn sdf_squircle(p: vec2<f32>, half_ext: vec2<f32>, radius: f32, power: f32) -> f32 {
    let r = clamp(radius, 1.0, min(half_ext.x, half_ext.y));
    let q = abs(p) - (half_ext - vec2<f32>(r));
    let outside = max(q, vec2<f32>(0.0));
    let n = clamp(power, 2.0, 5.0);
    let safe_out = max(outside, vec2<f32>(0.0001));
    let corner = pow(pow(safe_out.x, n) + pow(safe_out.y, n), 1.0 / n);
    let inside = min(max(q.x, q.y), 0.0);
    return corner + inside - r;
}

fn sample_backdrop(uv: vec2<f32>, lod: f32) -> vec3<f32> {
    let clamped = clamp(uv, vec2<f32>(0.001), vec2<f32>(0.999));
    return textureSampleLevel(backdrop_tex, backdrop_samp, clamped, lod).rgb;
}

@fragment
fn fs_glass(in: VsOut) -> @location(0) vec4<f32> {
    let px = in.px;
    // Scroll viewport clip mask.
    if (px.x < panel.clip.x || px.y < panel.clip.y || px.x > panel.clip.z || px.y > panel.clip.w) {
        return vec4<f32>(0.0);
    }

    let center = 0.5 * (panel.bounds.xy + panel.bounds.zw);
    let half_ext = max(0.5 * (panel.bounds.zw - panel.bounds.xy), vec2<f32>(1.0));
    let radius = panel.shape.x;
    let power = panel.shape.y;
    let is_dark = panel.shape.z;
    let opacity = panel.shape.w;

    let local = px - center;
    let dist = sdf_squircle(local, half_ext, radius, power);

    // Soft drop shadow beneath the glass element.
    let shadow_dist = sdf_squircle(local - vec2<f32>(0.0, panel.depth.z), half_ext, radius, power);
    let shadow_blur = max(panel.depth.y, 1.0);
    let shadow_alpha = (1.0 - smoothstep(-shadow_blur * 0.15, shadow_blur, shadow_dist))
        * panel.depth.x * opacity * smoothstep(-1.0, 2.5, dist);

    // Antialiased glass body coverage.
    let cov = 1.0 - smoothstep(-0.75, 0.75, dist);
    if (cov <= 0.001 && shadow_alpha <= 0.001) {
        return vec4<f32>(0.0);
    }

    // Analytic SDF normal for lensing & specular rim highlights.
    let eps = max(1.0, globals.ppp * 0.5);
    let nx = sdf_squircle(local + vec2<f32>(eps, 0.0), half_ext, radius, power)
           - sdf_squircle(local - vec2<f32>(eps, 0.0), half_ext, radius, power);
    let ny = sdf_squircle(local + vec2<f32>(0.0, eps), half_ext, radius, power)
           - sdf_squircle(local - vec2<f32>(0.0, eps), half_ext, radius, power);
    let n_len = max(length(vec2<f32>(nx, ny)), 0.0001);
    let normal = vec2<f32>(nx, ny) / n_len;

    // Edge proximity band controlling refraction bevel depth.
    let thickness = max(panel.optics.y, 1.0);
    let edge_t = 1.0 - clamp(-dist / thickness, 0.0, 1.0);
    let lens = edge_t * edge_t * (3.0 - 2.0 * edge_t);

    let safe_tex = max(globals.tex_size, vec2<f32>(1.0));
    let uv = px / safe_tex;
    let refr_uv = (normal * panel.optics.x * lens) / safe_tex;
    let disp_uv = (normal * panel.optics.z * 6.0 * globals.ppp * lens) / safe_tex;

    // Mip level derived from requested blur radius.
    let lod = clamp(log2(max(panel.optics.w * 0.35, 1.0)), 0.0, 5.0);

    // Chromatic RGB dispersion sampling across the blurred mip chain.
    let r = sample_backdrop(uv - refr_uv - disp_uv, lod).r;
    let g = sample_backdrop(uv - refr_uv, lod).g;
    let b = sample_backdrop(uv - refr_uv + disp_uv, lod).b;
    var refracted = vec3<f32>(r, g, b);

    // Frost saturation/brightness adjustment and surface tint.
    refracted = clamp(refracted + vec3<f32>(panel.depth.w), vec3<f32>(0.0), vec3<f32>(1.0));
    let tint_a = clamp(panel.tint.a, 0.0, 0.92);
    var glass_rgb = mix(refracted, panel.tint.rgb, tint_a);

    // Inner ambient top-edge glow and soft bottom inner shadow.
    let light_dir = normalize(globals.light);
    let ndotl = clamp(dot(normal, light_dir) * 0.5 + 0.5, 0.0, 1.0);
    let inner_band = smoothstep(thickness * 1.1, 0.0, -dist);
    glass_rgb = glass_rgb + vec3<f32>(1.0) * inner_band * ndotl * panel.lighting.z * mix(0.28, 0.16, is_dark);

    let bottom_factor = clamp(dot(normal, -light_dir) * 0.5 + 0.5, 0.0, 1.0);
    let inner_shade = inner_band * bottom_factor * panel.lighting.w;
    glass_rgb = glass_rgb * (1.0 - inner_shade * mix(0.18, 0.34, is_dark));

    // Specular rim border with subtle chromatic glint.
    let rim_w = max(panel.lighting.y, 1.0);
    let rim_mask = smoothstep(-rim_w * 1.4, -rim_w * 0.2, dist) * (1.0 - smoothstep(-0.35, 0.75, dist));
    let rim_light = pow(clamp(abs(dot(normal, light_dir)), 0.0001, 1.0), 1.4) * 0.75 + 0.25;
    let rim_color = mix(vec3<f32>(0.90, 0.96, 1.0), vec3<f32>(1.0, 0.98, 0.96), ndotl);
    glass_rgb = glass_rgb + rim_color * rim_mask * rim_light * panel.lighting.x * mix(0.85, 0.62, is_dark);

    // Interactive touch glow ripple.
    if (panel.glow.z > 0.005) {
        let touch_d = length(px - panel.glow.xy) / max(panel.glow.w, 1.0);
        let touch_falloff = exp(-touch_d * touch_d * 2.4) * panel.glow.z;
        glass_rgb = glass_rgb + vec3<f32>(0.92, 0.98, 1.0) * touch_falloff * mix(0.22, 0.30, is_dark);
    }

    // Premultiplied composite of shadow behind glass body.
    let body_a = cov * opacity;
    let sh_rgb = vec3<f32>(0.01, 0.02, 0.04) * shadow_alpha;
    let out_rgb = glass_rgb * body_a + sh_rgb * (1.0 - body_a);
    let out_a = body_a + shadow_alpha * (1.0 - body_a);
    return vec4<f32>(clamp(out_rgb, vec3<f32>(0.0), vec3<f32>(1.0)), clamp(out_a, 0.0, 1.0));
}
