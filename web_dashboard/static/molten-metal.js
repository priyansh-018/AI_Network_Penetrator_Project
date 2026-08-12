/**
 * MoltenMetal – Vanilla JS WebGL caustic/filament background effect.
 * Ported from the React Bits MoltenMetal component.
 * Requires OGL (loaded as ES module from CDN).
 *
 * Usage:
 *   import { Renderer, Program, Mesh, Triangle } from 'ogl';
 *   // then:
 *   const mm = new MoltenMetal(containerEl, { Renderer, Program, Mesh, Triangle }, options);
 *   // later:
 *   mm.destroy();
 */

/* ── helpers ─────────────────────────────────────────────────────────────── */

function hexToRgb(hex) {
  const r = /^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(hex);
  if (!r) return [1, 1, 1];
  return [parseInt(r[1], 16) / 255, parseInt(r[2], 16) / 255, parseInt(r[3], 16) / 255];
}

function colorModeToFloat(mode) {
  return mode === 'ember' ? 1 : mode === 'frost' ? 2 : 0;
}

/* ── GLSL ────────────────────────────────────────────────────────────────── */

const VERTEX = `#version 300 es
in vec2 position;
void main() {
  gl_Position = vec4(position, 0.0, 1.0);
}
`;

const FRAGMENT = `#version 300 es
precision highp float;
uniform vec2 iResolution;
uniform float iTime;
uniform float uSpeed;
uniform float uScale;
uniform float uDetail;
uniform float uGlow;
uniform float uCoreSize;
uniform float uSwirl;
uniform float uFold;
uniform float uBlackPoint;
uniform float uBrightness;
uniform float uColorMode;
uniform float uGrain;
uniform float uGrainIntensity;
uniform float uOpacity;
uniform vec2 uMouse;
uniform float uMouseStrength;
uniform bool uEnableMouse;
uniform vec3 uColor1;
uniform vec3 uColor2;
uniform vec3 uColor3;
out vec4 fragColor;

float hash(vec2 p) {
  return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453);
}

void main() {
  float time = iTime * uSpeed;
  vec2 p = uScale * ((gl_FragCoord.xy - 0.5 * iResolution.xy) / iResolution.y) - 0.5;

  vec2 drift = vec2(0.0);
  if (uEnableMouse) {
    drift = (uMouse - 0.5) * uMouseStrength * 2.0;
  }
  p += drift;

  vec2 i = p;
  float c = 0.0;
  float r = length(p + vec2(sin(time), sin(time * 0.3 + 5.0)) * 0.5);
  float d = length(p);
  float rot = d + time + p.x * uSwirl;

  float cosRot = cos(rot);
  mat2 warp = mat2(cos(rot - sin(time / 5.0)), sin(rot), -sin(cosRot - time), cosRot) * uFold;
  float glowCore = uGlow * uCoreSize;

  for (float n = 0.0; n < 8.0; n++) {
    if (n >= uDetail) break;
    p *= warp;
    float t = r - time / (n + 3.0);
    i -= p + vec2(cos(t - i.x - r) + sin(t + i.y), sin(t - i.y) + cos(t + i.x) + r);
    c += glowCore / length(vec2(sin(i.x + t), cos(i.y + t)));
  }

  c /= 6.0;

  float intensity = max(c - uBlackPoint, 0.0) * uBrightness;
  float g = clamp(intensity, 0.0, 1.0);

  float mid = 0.5;
  if (uColorMode > 1.5) {
    mid = 0.65;
  } else if (uColorMode > 0.5) {
    mid = 0.35;
  }

  vec3 col = mix(uColor1, uColor2, smoothstep(0.0, mid, g));
  col = mix(col, uColor3, smoothstep(mid, 1.0, g));

  float a = g;
  if (uGrain > 0.5) {
    float gr = hash(gl_FragCoord.xy + iTime);
    a += (gr - 0.5) * uGrainIntensity;
  }
  a = clamp(a, 0.0, 1.0) * uOpacity;
  fragColor = vec4(col * a, a);
}
`;

/* ── MoltenMetal class ───────────────────────────────────────────────────── */

class MoltenMetal {
  /**
   * @param {HTMLElement} container
   * @param {Object}      ogl       – { Renderer, Program, Mesh, Triangle } from OGL
   * @param {Object}      opts      – all the props from the React version
   */
  constructor(container, ogl, opts = {}) {
    this._container = container;
    const {
      color1 = '#0a0118',
      color2 = '#7c3aed',
      color3 = '#38bdf8',
      speed = 0.25,
      scale = 4,
      detail = 3,
      glow = 1.6,
      coreSize = 0.1,
      swirl = 1,
      fold = -0.2,
      blackPoint = 0.05,
      brightness = 1.3,
      colorMode = 'molten',
      grain = true,
      grainIntensity = 0.05,
      mouseInteraction = true,
      mouseStrength = 0.3,
      opacity = 0.6
    } = opts;

    /* renderer */
    const renderer = new ogl.Renderer({
      webgl: 2,
      alpha: true,
      premultipliedAlpha: true,
      antialias: false,
      dpr: Math.min(window.devicePixelRatio || 1, 2)
    });

    const gl = renderer.gl;
    gl.clearColor(0, 0, 0, 0);
    const canvas = gl.canvas;
    canvas.style.width = '100%';
    canvas.style.height = '100%';
    canvas.style.display = 'block';
    container.appendChild(canvas);

    /* program */
    const geometry = new ogl.Triangle(gl);
    const program = new ogl.Program(gl, {
      vertex: VERTEX,
      fragment: FRAGMENT,
      uniforms: {
        iTime:            { value: 0 },
        iResolution:      { value: new Float32Array([1, 1]) },
        uSpeed:           { value: speed },
        uScale:           { value: scale },
        uDetail:          { value: detail },
        uGlow:            { value: glow },
        uCoreSize:        { value: Math.max(coreSize, 0.001) },
        uSwirl:           { value: swirl },
        uFold:            { value: fold },
        uBlackPoint:      { value: blackPoint },
        uBrightness:      { value: brightness },
        uColorMode:       { value: colorModeToFloat(colorMode) },
        uGrain:           { value: grain ? 1 : 0 },
        uGrainIntensity:  { value: grainIntensity },
        uOpacity:         { value: opacity },
        uMouse:           { value: new Float32Array([0.5, 0.5]) },
        uMouseStrength:   { value: mouseStrength },
        uEnableMouse:     { value: mouseInteraction },
        uColor1:          { value: new Float32Array(hexToRgb(color1)) },
        uColor2:          { value: new Float32Array(hexToRgb(color2)) },
        uColor3:          { value: new Float32Array(hexToRgb(color3)) }
      }
    });

    const mesh = new ogl.Mesh(gl, { geometry, program });

    /* store refs */
    this._renderer = renderer;
    this._program  = program;
    this._mesh     = mesh;
    this._gl       = gl;
    this._canvas   = canvas;
    this._raf      = 0;
    this._isVisible     = true;
    this._isPageVisible = !document.hidden;
    this._t0 = performance.now();

    /* ── resize ─────────────────────────────────────────────────────────── */
    const setSize = () => {
      const rect = container.getBoundingClientRect();
      const w = Math.max(1, Math.floor(rect.width));
      const h = Math.max(1, Math.floor(rect.height));
      renderer.setSize(w, h);
      const res = program.uniforms.iResolution.value;
      res[0] = gl.drawingBufferWidth;
      res[1] = gl.drawingBufferHeight;
      renderer.render({ scene: mesh });
    };

    this._ro = new ResizeObserver(setSize);
    this._ro.observe(container);
    setSize();

    /* ── mouse ──────────────────────────────────────────────────────────── */
    const targetMouse  = [0.5, 0.5];
    const currentMouse = [0.5, 0.5];

    this._onMouseMove = e => {
      const rect = canvas.getBoundingClientRect();
      targetMouse[0] = (e.clientX - rect.left) / rect.width;
      targetMouse[1] = 1.0 - (e.clientY - rect.top) / rect.height;
    };
    this._onMouseLeave = () => { targetMouse[0] = 0.5; targetMouse[1] = 0.5; };

    window.addEventListener('mousemove',  this._onMouseMove);
    window.addEventListener('mouseleave', this._onMouseLeave);

    /* ── animation loop ─────────────────────────────────────────────────── */
    const loop = t => {
      program.uniforms.iTime.value = (t - this._t0) * 0.001;
      currentMouse[0] += 0.05 * (targetMouse[0] - currentMouse[0]);
      currentMouse[1] += 0.05 * (targetMouse[1] - currentMouse[1]);
      program.uniforms.uMouse.value[0] = currentMouse[0];
      program.uniforms.uMouse.value[1] = currentMouse[1];
      renderer.render({ scene: mesh });
      this._raf = requestAnimationFrame(loop);
    };

    const tryStart = () => {
      if (this._isVisible && this._isPageVisible && this._raf === 0)
        this._raf = requestAnimationFrame(loop);
    };
    const tryStop = () => {
      if (this._raf !== 0) { cancelAnimationFrame(this._raf); this._raf = 0; }
    };
    this._tryStart = tryStart;
    this._tryStop  = tryStop;

    /* ── visibility ─────────────────────────────────────────────────────── */
    this._io = new IntersectionObserver(([entry]) => {
      this._isVisible = entry.isIntersecting;
      this._isVisible ? tryStart() : tryStop();
    }, { threshold: 0 });
    this._io.observe(container);

    this._onVisibility = () => {
      this._isPageVisible = !document.hidden;
      this._isPageVisible ? tryStart() : tryStop();
    };
    document.addEventListener('visibilitychange', this._onVisibility);

    tryStart();
  }

  /* ── cleanup ──────────────────────────────────────────────────────────── */
  destroy() {
    this._tryStop();
    this._ro.disconnect();
    this._io.disconnect();
    document.removeEventListener('visibilitychange', this._onVisibility);
    window.removeEventListener('mousemove',  this._onMouseMove);
    window.removeEventListener('mouseleave', this._onMouseLeave);
    try { this._container.removeChild(this._canvas); } catch {}
    this._gl.getExtension('WEBGL_lose_context')?.loseContext();
  }
}

/* ── export for ES module usage ─────────────────────────────────────────── */
export default MoltenMetal;
