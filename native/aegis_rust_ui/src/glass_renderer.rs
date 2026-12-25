use bytemuck::{Pod, Zeroable};
use egui::{Color32, Rect};
use std::num::NonZeroU64;

#[derive(Clone, Debug)]
pub struct GlassPanelDesc {
    pub rect: Rect,
    pub clip: Rect,
    pub radius: f32,
    pub tint: Color32,
    pub tint_alpha: f32,
    pub blur: f32,
    pub refraction: f32,
    pub dispersion: f32,
    pub rim: f32,
    pub shadow: f32,
    pub inner_glow: f32,
    pub inner_shadow: f32,
    pub squircle_power: f32,
    pub glow_pos: Option<egui::Pos2>,
    pub glow_intensity: f32,
    pub brightness: f32,
    pub is_dark: bool,
    pub opacity: f32,
}

impl GlassPanelDesc {
    pub fn card(rect: Rect, clip: Rect, is_dark: bool) -> Self {
        Self {
            rect,
            clip,
            radius: 24.0,
            tint: if is_dark {
                Color32::from_rgb(20, 32, 46)
            } else {
                Color32::from_rgb(245, 250, 255)
            },
            tint_alpha: if is_dark { 0.42 } else { 0.56 },
            blur: 18.0,
            refraction: 20.0,
            dispersion: 0.42,
            rim: if is_dark { 0.72 } else { 0.90 },
            shadow: if is_dark { 0.34 } else { 0.16 },
            inner_glow: if is_dark { 0.20 } else { 0.34 },
            inner_shadow: if is_dark { 0.22 } else { 0.08 },
            squircle_power: 3.4,
            glow_pos: None,
            glow_intensity: 0.0,
            brightness: 0.0,
            is_dark,
            opacity: 1.0,
        }
    }

    pub fn tinted(mut self, color: Color32, alpha: f32) -> Self {
        self.tint = color;
        self.tint_alpha = alpha;
        self
    }

    pub fn radius(mut self, r: f32) -> Self {
        self.radius = r;
        self
    }

    pub fn dock(rect: Rect, clip: Rect, is_dark: bool) -> Self {
        let mut p = Self::card(rect, clip, is_dark);
        p.radius = rect.height() * 0.5;
        p.blur = 26.0;
        p.refraction = 28.0;
        p.dispersion = 0.65;
        p.rim = if is_dark { 0.88 } else { 0.96 };
        p.shadow = if is_dark { 0.46 } else { 0.24 };
        p.tint_alpha = if is_dark { 0.48 } else { 0.62 };
        p
    }
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct BackdropUniform {
    size: [f32; 2],
    time: f32,
    dark: f32,
    accent: [f32; 4],
    secondary: [f32; 4],
    base_top: [f32; 4],
    base_bot: [f32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct GlobalsUniform {
    size: [f32; 2],
    tex_size: [f32; 2],
    light: [f32; 2],
    time: f32,
    ppp: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct GlassPanelUniform {
    bounds: [f32; 4],
    clip: [f32; 4],
    tint: [f32; 4],
    shape: [f32; 4],
    optics: [f32; 4],
    lighting: [f32; 4],
    depth: [f32; 4],
    glow: [f32; 4],
}

const MAX_PANELS: usize = 72;
const BACKDROP_MIPS: u32 = 6;
const BACKDROP_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba8Unorm;

#[derive(Clone, Copy)]
pub struct BackdropTheme {
    pub dark: bool,
    pub accent: [f32; 3],
    pub secondary: [f32; 3],
    pub base_top: [f32; 3],
    pub base_bot: [f32; 3],
}

pub struct GlassRenderer {
    pub device: wgpu::Device,
    pub queue: wgpu::Queue,
    pub surface: wgpu::Surface<'static>,
    pub config: wgpu::SurfaceConfiguration,
    pub egui_renderer: egui_wgpu::Renderer,

    backdrop_pipeline: wgpu::RenderPipeline,
    surface_backdrop_pipeline: wgpu::RenderPipeline,
    backdrop_buf: wgpu::Buffer,
    backdrop_bg: wgpu::BindGroup,

    blur_pipeline: wgpu::RenderPipeline,
    blur_bgl: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,

    glass_pipeline: wgpu::RenderPipeline,
    glass_bgl: wgpu::BindGroupLayout,
    globals_buf: wgpu::Buffer,
    panel_buf: wgpu::Buffer,
    panel_stride: u64,

    backdrop_tex: wgpu::Texture,
    backdrop_full_view: wgpu::TextureView,
    backdrop_mip_views: Vec<wgpu::TextureView>,
    blur_bgs: Vec<wgpu::BindGroup>,
    glass_bg: wgpu::BindGroup,

    width: u32,
    height: u32,
}

impl GlassRenderer {
    pub unsafe fn new(
        window: *mut std::ffi::c_void,
        width: u32,
        height: u32,
    ) -> Result<Self, String> {
        let width = width.max(64);
        let height = height.max(64);

        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
            backends: wgpu::Backends::VULKAN | wgpu::Backends::GL,
            ..wgpu::InstanceDescriptor::new_without_display_handle()
        });

        let raw_window = raw_window_handle::AndroidNdkWindowHandle::new(
            std::ptr::NonNull::new(window)
                .ok_or_else(|| "ANativeWindow pointer is null".to_string())?,
        );
        let raw_display = raw_window_handle::AndroidDisplayHandle::new();

        let target = wgpu::SurfaceTargetUnsafe::RawHandle {
            raw_display_handle: Some(raw_window_handle::RawDisplayHandle::Android(raw_display)),
            raw_window_handle: raw_window_handle::RawWindowHandle::AndroidNdk(raw_window),
        };

        let surface = instance
            .create_surface_unsafe(target)
            .map_err(|e| format!("create_surface_unsafe failed: {e}"))?;

        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::LowPower,
            compatible_surface: Some(&surface),
            force_fallback_adapter: false,
            apply_limit_buckets: false,
        }))
        .map_err(|e| format!("No compatible GPU adapter found: {e}"))?;

        log::info!("AegisGuard Rust UI using GPU adapter: {:?}", adapter.get_info());

        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("aegis_glass_device"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::downlevel_webgl2_defaults()
                .using_resolution(adapter.limits()),
            ..Default::default()
        }))
        .map_err(|e| format!("request_device failed: {e}"))?;

        let caps = surface.get_capabilities(&adapter);
        let surface_format = caps
            .formats
            .iter()
            .copied()
            .find(|f| !f.is_srgb())
            .unwrap_or_else(|| caps.formats[0]);

        let config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format: surface_format,
            width,
            height,
            present_mode: wgpu::PresentMode::Fifo,
            alpha_mode: caps
                .alpha_modes
                .first()
                .copied()
                .unwrap_or(wgpu::CompositeAlphaMode::Opaque),
            color_space: wgpu::SurfaceColorSpace::Auto,
            view_formats: vec![],
            desired_maximum_frame_latency: 2,
        };
        surface.configure(&device, &config);

        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("glass_linear_sampler"),
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            mipmap_filter: wgpu::MipmapFilterMode::Linear,
            ..Default::default()
        });

        // 1. Ambient Backdrop pipeline
        let backdrop_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("backdrop_shader"),
            source: wgpu::ShaderSource::Wgsl(include_str!("backdrop.wgsl").into()),
        });
        let backdrop_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("backdrop_bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            }],
        });
        let backdrop_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("backdrop_uniform"),
            size: std::mem::size_of::<BackdropUniform>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let backdrop_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("backdrop_bg"),
            layout: &backdrop_bgl,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: backdrop_buf.as_entire_binding(),
            }],
        });
        let backdrop_pl = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("backdrop_pl"),
            bind_group_layouts: &[Some(&backdrop_bgl)],
            ..Default::default()
        });
        let backdrop_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("backdrop_pipeline"),
            layout: Some(&backdrop_pl),
            vertex: wgpu::VertexState {
                module: &backdrop_shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &backdrop_shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: BACKDROP_FORMAT,
                    blend: None,
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: Default::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });
        let surface_backdrop_pipeline =
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some("surface_backdrop_pipeline"),
                layout: Some(&backdrop_pl),
                vertex: wgpu::VertexState {
                    module: &backdrop_shader,
                    entry_point: Some("vs_main"),
                    buffers: &[],
                    compilation_options: Default::default(),
                },
                fragment: Some(wgpu::FragmentState {
                    module: &backdrop_shader,
                    entry_point: Some("fs_main"),
                    targets: &[Some(wgpu::ColorTargetState {
                        format: surface_format,
                        blend: None,
                        write_mask: wgpu::ColorWrites::ALL,
                    })],
                    compilation_options: Default::default(),
                }),
                primitive: wgpu::PrimitiveState::default(),
                depth_stencil: None,
                multisample: wgpu::MultisampleState::default(),
                multiview_mask: None,
                cache: None,
            });

        // 2. Liquid Glass shader + separate tent-filter blur shader (from MasterKPG/rust-glass v0.4.0)
        let glass_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("rust_glass_shader"),
            source: wgpu::ShaderSource::Wgsl(include_str!("liquid_glass.wgsl").into()),
        });
        let blur_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("rust_glass_blur_shader"),
            source: wgpu::ShaderSource::Wgsl(include_str!("blur.wgsl").into()),
        });

        let blur_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("blur_bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });
        let blur_pl = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("blur_pl"),
            bind_group_layouts: &[Some(&blur_bgl)],
            ..Default::default()
        });
        let blur_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("blur_pipeline"),
            layout: Some(&blur_pl),
            vertex: wgpu::VertexState {
                module: &blur_shader,
                entry_point: Some("vs_blur"),
                buffers: &[],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &blur_shader,
                entry_point: Some("fs_blur"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: BACKDROP_FORMAT,
                    blend: None,
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: Default::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        // 3. Liquid Glass panel pipeline (dynamic uniform buffer offset per panel)
        let align = device.limits().min_uniform_buffer_offset_alignment.max(256) as u64;
        let raw_size = std::mem::size_of::<GlassPanelUniform>() as u64;
        let panel_stride = ((raw_size + align - 1) / align) * align;

        let globals_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("glass_globals"),
            size: std::mem::size_of::<GlobalsUniform>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let panel_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("glass_panels"),
            size: panel_stride * MAX_PANELS as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let glass_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("glass_bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: true,
                        min_binding_size: NonZeroU64::new(raw_size),
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });
        let glass_pl = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("glass_pl"),
            bind_group_layouts: &[Some(&glass_bgl)],
            ..Default::default()
        });
        let glass_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("glass_pipeline"),
            layout: Some(&glass_pl),
            vertex: wgpu::VertexState {
                module: &glass_shader,
                entry_point: Some("vs_glass"),
                buffers: &[],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &glass_shader,
                entry_point: Some("fs_glass"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: surface_format,
                    blend: Some(wgpu::BlendState::PREMULTIPLIED_ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: Default::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleStrip,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let (backdrop_tex, backdrop_full_view, backdrop_mip_views, blur_bgs, glass_bg) =
            create_backdrop_resources(
                &device,
                &blur_bgl,
                &glass_bgl,
                &sampler,
                &globals_buf,
                &panel_buf,
                raw_size,
                width,
                height,
            );

        let egui_renderer = egui_wgpu::Renderer::new(&device, surface_format, Default::default());

        Ok(Self {
            device,
            queue,
            surface,
            config,
            egui_renderer,
            backdrop_pipeline,
            surface_backdrop_pipeline,
            backdrop_buf,
            backdrop_bg,
            blur_pipeline,
            blur_bgl,
            sampler,
            glass_pipeline,
            glass_bgl,
            globals_buf,
            panel_buf,
            panel_stride,
            backdrop_tex,
            backdrop_full_view,
            backdrop_mip_views,
            blur_bgs,
            glass_bg,
            width,
            height,
        })
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        let width = width.max(64);
        let height = height.max(64);
        if width == self.width && height == self.height {
            return;
        }
        self.width = width;
        self.height = height;
        self.config.width = width;
        self.config.height = height;
        self.surface.configure(&self.device, &self.config);

        let raw_size = std::mem::size_of::<GlassPanelUniform>() as u64;
        let (tex, full, mips, blur_bgs, glass_bg) = create_backdrop_resources(
            &self.device,
            &self.blur_bgl,
            &self.glass_bgl,
            &self.sampler,
            &self.globals_buf,
            &self.panel_buf,
            raw_size,
            width,
            height,
        );
        self.backdrop_tex = tex;
        self.backdrop_full_view = full;
        self.backdrop_mip_views = mips;
        self.blur_bgs = blur_bgs;
        self.glass_bg = glass_bg;
    }

    pub fn render(
        &mut self,
        time: f32,
        ppp: f32,
        theme: BackdropTheme,
        panels: &[GlassPanelDesc],
        egui_ctx: &egui::Context,
        mut full_output: egui::FullOutput,
    ) -> Result<(), String> {
        let frame = match self.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(f) => f,
            wgpu::CurrentSurfaceTexture::Suboptimal(f) => f,
            wgpu::CurrentSurfaceTexture::Timeout
            | wgpu::CurrentSurfaceTexture::Occluded
            | wgpu::CurrentSurfaceTexture::Validation => {
                for (id, deltas) in &full_output.textures_delta.set {
                    for delta in deltas {
                        self.egui_renderer
                            .update_texture(&self.device, &self.queue, *id, delta);
                    }
                }
                for id in &full_output.textures_delta.free {
                    self.egui_renderer.free_texture(id);
                }
                full_output.textures_delta.clear();
                return Ok(());
            }
            wgpu::CurrentSurfaceTexture::Outdated | wgpu::CurrentSurfaceTexture::Lost => {
                self.surface.configure(&self.device, &self.config);
                for (id, deltas) in &full_output.textures_delta.set {
                    for delta in deltas {
                        self.egui_renderer
                            .update_texture(&self.device, &self.queue, *id, delta);
                    }
                }
                for id in &full_output.textures_delta.free {
                    self.egui_renderer.free_texture(id);
                }
                full_output.textures_delta.clear();
                return Ok(());
            }
        };

        let target_view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());

        // Update uniforms
        let backdrop_u = BackdropUniform {
            size: [self.width as f32, self.height as f32],
            time,
            dark: if theme.dark { 1.0 } else { 0.0 },
            accent: [theme.accent[0], theme.accent[1], theme.accent[2], 1.0],
            secondary: [theme.secondary[0], theme.secondary[1], theme.secondary[2], 1.0],
            base_top: [theme.base_top[0], theme.base_top[1], theme.base_top[2], 1.0],
            base_bot: [theme.base_bot[0], theme.base_bot[1], theme.base_bot[2], 1.0],
        };
        self.queue
            .write_buffer(&self.backdrop_buf, 0, bytemuck::bytes_of(&backdrop_u));

        let globals_u = GlobalsUniform {
            size: [self.width as f32, self.height as f32],
            tex_size: [self.width as f32, self.height as f32],
            light: [-0.45, -0.89],
            time,
            ppp,
        };
        self.queue
            .write_buffer(&self.globals_buf, 0, bytemuck::bytes_of(&globals_u));

        let panel_count = panels.len().min(MAX_PANELS);
        for (i, p) in panels.iter().take(panel_count).enumerate() {
            let glow_pos = p
                .glow_pos
                .map(|g| [g.x * ppp, g.y * ppp])
                .unwrap_or([0.0, 0.0]);
            let u = GlassPanelUniform {
                bounds: [
                    p.rect.min.x * ppp,
                    p.rect.min.y * ppp,
                    p.rect.max.x * ppp,
                    p.rect.max.y * ppp,
                ],
                clip: [
                    p.clip.min.x * ppp,
                    p.clip.min.y * ppp,
                    p.clip.max.x * ppp,
                    p.clip.max.y * ppp,
                ],
                tint: [
                    p.tint.r() as f32 / 255.0,
                    p.tint.g() as f32 / 255.0,
                    p.tint.b() as f32 / 255.0,
                    p.tint_alpha,
                ],
                shape: [
                    p.radius * ppp,
                    p.squircle_power,
                    if p.is_dark { 1.0 } else { 0.0 },
                    p.opacity,
                ],
                optics: [p.refraction * ppp, 20.0 * ppp, p.dispersion, p.blur * ppp],
                lighting: [p.rim, 1.35 * ppp, p.inner_glow, p.inner_shadow],
                depth: [p.shadow, 18.0 * ppp, 6.0 * ppp, p.brightness],
                glow: [glow_pos[0], glow_pos[1], p.glow_intensity, 90.0 * ppp],
            };
            self.queue.write_buffer(
                &self.panel_buf,
                i as u64 * self.panel_stride,
                bytemuck::bytes_of(&u),
            );
        }

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("aegis_glass_encoder"),
            });

        // Pass 1: Ambient security backdrop into mip 0
        {
            let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("backdrop_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &self.backdrop_mip_views[0],
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                ..Default::default()
            });
            rpass.set_pipeline(&self.backdrop_pipeline);
            rpass.set_bind_group(0, &self.backdrop_bg, &[]);
            rpass.draw(0..3, 0..1);
        }

        // Pass 2: Tent-filter mip downsample chain from rust-glass v0.4.0
        for mip in 1..self.backdrop_mip_views.len() {
            let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("blur_downsample_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &self.backdrop_mip_views[mip],
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                ..Default::default()
            });
            rpass.set_pipeline(&self.blur_pipeline);
            rpass.set_bind_group(0, &self.blur_bgs[mip - 1], &[]);
            rpass.draw(0..3, 0..1);
        }

        // Pass 3: Render animated ambient backdrop directly to swapchain
        {
            let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("surface_base_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &target_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                ..Default::default()
            });
            rpass.set_pipeline(&self.surface_backdrop_pipeline);
            rpass.set_bind_group(0, &self.backdrop_bg, &[]);
            rpass.draw(0..3, 0..1);
        }

        // Pass 4: Real rust-glass v0.4.0 refractive Liquid Glass panels behind egui widgets
        if panel_count > 0 {
            let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("liquid_glass_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &target_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Load,
                        store: wgpu::StoreOp::Store,
                    },
                })],
                ..Default::default()
            });
            rpass.set_pipeline(&self.glass_pipeline);
            for i in 0..panel_count {
                let offset = (i as u64 * self.panel_stride) as u32;
                rpass.set_bind_group(0, &self.glass_bg, &[offset]);
                rpass.draw(0..4, 0..1);
            }
        }

        // Pass 5: egui UI rendered crisply on top of the Liquid Glass surfaces
        let clipped_primitives = egui_ctx.tessellate(full_output.shapes, ppp);
        let screen_desc = egui_wgpu::ScreenDescriptor {
            size_in_pixels: [self.width, self.height],
            pixels_per_point: ppp,
        };

        for (id, deltas) in &full_output.textures_delta.set {
            for delta in deltas {
                self.egui_renderer
                    .update_texture(&self.device, &self.queue, *id, delta);
            }
        }
        let user_cmds = self.egui_renderer.update_buffers(
            &self.device,
            &self.queue,
            &mut encoder,
            &clipped_primitives,
            &screen_desc,
        );

        {
            let rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("egui_overlay_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &target_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Load,
                        store: wgpu::StoreOp::Store,
                    },
                })],
                ..Default::default()
            });
            let mut rpass = rpass.forget_lifetime();
            self.egui_renderer
                .render(&mut rpass, &clipped_primitives, &screen_desc);
        }

        for id in &full_output.textures_delta.free {
            self.egui_renderer.free_texture(id);
        }
        full_output.textures_delta.clear();

        self.queue
            .submit(user_cmds.into_iter().chain(std::iter::once(encoder.finish())));
        self.queue.present(frame);
        Ok(())
    }
}

fn create_backdrop_resources(
    device: &wgpu::Device,
    blur_bgl: &wgpu::BindGroupLayout,
    glass_bgl: &wgpu::BindGroupLayout,
    sampler: &wgpu::Sampler,
    globals_buf: &wgpu::Buffer,
    panel_buf: &wgpu::Buffer,
    raw_panel_size: u64,
    width: u32,
    height: u32,
) -> (
    wgpu::Texture,
    wgpu::TextureView,
    Vec<wgpu::TextureView>,
    Vec<wgpu::BindGroup>,
    wgpu::BindGroup,
) {
    let max_mips = width
        .max(height)
        .ilog2()
        .saturating_add(1)
        .min(BACKDROP_MIPS)
        .max(1);

    let tex = device.create_texture(&wgpu::TextureDescriptor {
        label: Some("glass_backdrop_tex"),
        size: wgpu::Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        },
        mip_level_count: max_mips,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: BACKDROP_FORMAT,
        usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
        view_formats: &[],
    });

    let full_view = tex.create_view(&wgpu::TextureViewDescriptor::default());
    let mut mip_views = Vec::with_capacity(max_mips as usize);
    for mip in 0..max_mips {
        mip_views.push(tex.create_view(&wgpu::TextureViewDescriptor {
            base_mip_level: mip,
            mip_level_count: Some(1),
            ..Default::default()
        }));
    }

    let mut blur_bgs = Vec::with_capacity((max_mips.saturating_sub(1)) as usize);
    for mip in 0..max_mips.saturating_sub(1) {
        blur_bgs.push(device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("blur_bg"),
            layout: blur_bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::TextureView(&mip_views[mip as usize]),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::Sampler(sampler),
                },
            ],
        }));
    }

    let glass_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("glass_bg"),
        layout: glass_bgl,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: globals_buf.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: wgpu::BindingResource::Buffer(wgpu::BufferBinding {
                    buffer: panel_buf,
                    offset: 0,
                    size: NonZeroU64::new(raw_panel_size),
                }),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: wgpu::BindingResource::TextureView(&full_view),
            },
            wgpu::BindGroupEntry {
                binding: 3,
                resource: wgpu::BindingResource::Sampler(sampler),
            },
        ],
    });

    (tex, full_view, mip_views, blur_bgs, glass_bg)
}
