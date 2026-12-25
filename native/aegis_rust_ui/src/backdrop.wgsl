struct BackdropUniform {
    size: vec2<f32>,
    time: f32,
    dark: f32,
    accent: vec4<f32>,
    secondary: vec4<f32>,
    base_top: vec4<f32>,
    base_bot: vec4<f32>,
}

@group(0) @binding(0)
var<uniform> u: BackdropUniform;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
}

@vertex
fn vs_main(@builtin(vertex_index) vid: u32) -> VsOut {
    var out: VsOut;
    let x = f32((vid << 1u) & 2u);
    let y = f32(vid & 2u);
    out.uv = vec2<f32>(x, 1.0 - y);
    out.pos = vec4<f32>(x * 2.0 - 1.0, y * 2.0 - 1.0, 0.0, 1.0);
    return out;
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let aspect = max(u.size.x, 1.0) / max(u.size.y, 1.0);
    let uv = in.uv;
    let p = vec2<f32>((uv.x - 0.5) * aspect, uv.y - 0.5);

    let t = u.time * 0.28;
    var color = mix(u.base_top.rgb, u.base_bot.rgb, smoothstep(0.0, 1.0, uv.y));

    // Three slowly drifting aurora orbs so Liquid Glass panels refract rich color behind them.
    let c1 = vec2<f32>(sin(t * 0.9) * 0.28 * aspect, -0.22 + cos(t * 0.7) * 0.08);
    let c2 = vec2<f32>(-0.26 * aspect + cos(t * 0.6) * 0.14, 0.18 + sin(t * 0.8) * 0.12);
    let c3 = vec2<f32>(0.22 * aspect + sin(t * 0.5 + 1.7) * 0.12, 0.34 + cos(t * 0.65 + 1.0) * 0.09);

    let d1 = length(p - c1);
    let d2 = length(p - c2);
    let d3 = length(p - c3);

    let w1 = exp(-d1 * d1 * 4.2);
    let w2 = exp(-d2 * d2 * 3.6);
    let w3 = exp(-d3 * d3 * 4.8);

    let strength = mix(0.46, 0.58, u.dark);
    color = color + u.accent.rgb * w1 * strength;
    color = color + u.secondary.rgb * w2 * (strength * 0.85);
    color = color + mix(u.accent.rgb, u.secondary.rgb, 0.55) * w3 * (strength * 0.65);

    // Subtle soft radial vignette for depth behind frosted dock and header.
    let vig = smoothstep(1.25, 0.15, length(p * vec2<f32>(0.9, 0.75)));
    let vig_mix = mix(0.92, 0.78, u.dark);
    color = color * mix(vig_mix, 1.0, vig);

    // Faint diagonal caustic shimmer.
    let band = sin((uv.x * 5.0 + uv.y * 3.0) + t * 1.4) * 0.5 + 0.5;
    color = color + (u.accent.rgb * 0.025 + u.secondary.rgb * 0.02) * band;

    return vec4<f32>(clamp(color, vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
}
