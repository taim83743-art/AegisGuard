@group(0) @binding(0)
var src_tex: texture_2d<f32>;

@group(0) @binding(1)
var src_samp: sampler;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
}

@vertex
fn vs_blur(@builtin(vertex_index) vid: u32) -> VsOut {
    var out: VsOut;
    let x = f32((vid << 1u) & 2u);
    let y = f32(vid & 2u);
    out.uv = vec2<f32>(x, 1.0 - y);
    out.pos = vec4<f32>(x * 2.0 - 1.0, y * 2.0 - 1.0, 0.0, 1.0);
    return out;
}

@fragment
fn fs_blur(in: VsOut) -> @location(0) vec4<f32> {
    let dims = vec2<f32>(textureDimensions(src_tex, 0));
    let texel = 1.0 / max(dims, vec2<f32>(1.0));
    let uv = in.uv;

    // 9-tap tent filter downsample for smooth mip-chain Liquid Glass blur.
    var sum = textureSample(src_tex, src_samp, uv) * 4.0;
    sum = sum + textureSample(src_tex, src_samp, uv + vec2<f32>( texel.x,  0.0)) * 2.0;
    sum = sum + textureSample(src_tex, src_samp, uv + vec2<f32>(-texel.x,  0.0)) * 2.0;
    sum = sum + textureSample(src_tex, src_samp, uv + vec2<f32>( 0.0,  texel.y)) * 2.0;
    sum = sum + textureSample(src_tex, src_samp, uv + vec2<f32>( 0.0, -texel.y)) * 2.0;
    sum = sum + textureSample(src_tex, src_samp, uv + vec2<f32>( texel.x,  texel.y));
    sum = sum + textureSample(src_tex, src_samp, uv + vec2<f32>(-texel.x,  texel.y));
    sum = sum + textureSample(src_tex, src_samp, uv + vec2<f32>( texel.x, -texel.y));
    sum = sum + textureSample(src_tex, src_samp, uv + vec2<f32>(-texel.x, -texel.y));
    return sum * (1.0 / 16.0);
}
