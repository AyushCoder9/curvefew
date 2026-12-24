import { BLUR, FULL, HOUSE_V, houseF, OUT, PLATES, SCENE, SPRITE_F, SPRITE_V } from "./shaders";

/** Everything the scroll position controls. Lengths marked "screen" are in half screen heights. */
export type View = {
  x: number; // camera
  z: number; // camera distance, as a factor of the distance that fits the town
  sea: number; // screen height of the waterline
  dusk: number;
  bellX: number; // screen, -1 left to 1 right
  bellTop: number; // screen
  bellSize: number; // screen height of the bell
  metal: number; // 0 hologram, 1 bronze
  engrave: number;
  plates: number;
  boats: number;
  year: number;
  gates: number;
};

const vary = (i: number) => {
  const x = Math.sin(i * 91.7 + 3.3) * 43758.5453;
  return x - Math.floor(x);
};
const clamp = (v: number, a = 0, b = 1) => Math.min(b, Math.max(a, v));
const FOC = 1.75;
const BOATS = 30;

type Program = { p: WebGLProgram; u: Record<string, WebGLUniformLocation | null> };
type Target = { f: WebGLFramebuffer; t: WebGLTexture[]; w: number; h: number; d?: WebGLRenderbuffer };

export type World = ReturnType<typeof createWorld>;

/** Throws when the browser cannot draw it well, so the page can show pictures instead. */
export function createWorld(canvas: HTMLCanvasElement, count: number, year: number[], still: boolean) {
  const ctx = canvas.getContext("webgl2", { antialias: false, alpha: false, powerPreference: "high-performance" });
  if (!ctx) throw new Error("no WebGL 2");
  const gl = ctx;
  if (!gl.getExtension("EXT_color_buffer_float") && !gl.getExtension("EXT_color_buffer_half_float"))
    throw new Error("no float targets");
  gl.getExtension("OES_texture_float_linear");
  const who = gl.getExtension("WEBGL_debug_renderer_info");
  const software = who
    ? /swiftshader|llvmpipe|software|basic render/i.test(String(gl.getParameter(who.UNMASKED_RENDERER_WEBGL)))
    : false;

  function program(vs: string, fs: string): Program {
    const p = gl.createProgram();
    for (const [kind, src] of [
      [gl.VERTEX_SHADER, vs],
      [gl.FRAGMENT_SHADER, fs],
    ] as const) {
      const s = gl.createShader(kind);
      if (!s) throw new Error("no shader");
      gl.shaderSource(s, src);
      gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s) ?? "shader");
      gl.attachShader(p, s);
    }
    gl.bindAttribLocation(p, 0, "p");
    gl.linkProgram(p);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p) ?? "link");
    const u: Program["u"] = {};
    for (let i = 0; i < gl.getProgramParameter(p, gl.ACTIVE_UNIFORMS); i++) {
      const name = gl.getActiveUniform(p, i)?.name.replace("[0]", "") ?? "";
      u[name] = gl.getUniformLocation(p, name);
    }
    return { p, u };
  }
  const scene = program(FULL, SCENE);
  const house = program(HOUSE_V, houseF(count));
  const plates = program(FULL, PLATES);
  const blur = program(FULL, BLUR);
  const out = program(FULL, OUT);
  const sprite = program(SPRITE_V, SPRITE_F);

  const aside = () => (phone ? 0 : 0.4 * (W / H)); // half screen heights to the right of centre
  const buffer = (data: Float32Array<ArrayBuffer>, usage: number = gl.STATIC_DRAW) => {
    const b = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, b);
    gl.bufferData(gl.ARRAY_BUFFER, data, usage);
    return b;
  };
  const attribute = (q: Program, name: string, size: number, stride: number, offset: number, each = 0) => {
    const l = gl.getAttribLocation(q.p, name);
    if (l < 0) return;
    gl.enableVertexAttribArray(l);
    gl.vertexAttribPointer(l, size, gl.FLOAT, false, stride, offset);
    gl.vertexAttribDivisor(l, each);
  };

  const quad = gl.createVertexArray();
  gl.bindVertexArray(quad);
  buffer(new Float32Array([-1, -1, 3, -1, -1, 3]));
  attribute(scene, "p", 2, 0, 0);

  // One house: four walls, two gables, two roof slopes. The shader stretches it.
  const mesh: number[] = [];
  const face = (a: number[], b: number[], c: number[], d: number[], n: number[]) => {
    for (const q of [a, b, c, a, c, d]) mesh.push(...q, ...n);
  };
  face([-1, 0, 1], [1, 0, 1], [1, 1, 1], [-1, 1, 1], [0, 0, 1]);
  face([1, 0, -1], [-1, 0, -1], [-1, 1, -1], [1, 1, -1], [0, 0, -1]);
  face([1, 0, 1], [1, 0, -1], [1, 1, -1], [1, 1, 1], [1, 0, 0]);
  face([-1, 0, -1], [-1, 0, 1], [-1, 1, 1], [-1, 1, -1], [-1, 0, 0]);
  for (const s of [1, -1]) mesh.push(-1, 1.0002, s, 0, 0, s, 1, 1.0002, s, 0, 0, s, 0, 2, s, 0, 0, s);
  face([1.06, 1.0002, 1.05], [1.06, 1.0002, -1.05], [0, 2.02, -1.05], [0, 2.02, 1.05], [0.7, 0.7, 0]);
  face([-1.06, 1.0002, -1.05], [-1.06, 1.0002, 1.05], [0, 2.02, 1.05], [0, 2.02, -1.05], [-0.7, 0.7, 0]);
  const town = gl.createVertexArray();
  gl.bindVertexArray(town);
  buffer(new Float32Array(mesh));
  attribute(house, "p", 3, 24, 0);
  attribute(house, "n", 3, 24, 12);
  const townInstances = gl.createBuffer();
  let houses = 0;
  const spot = Array.from({ length: count }, () => ({ x: 0, z: 0, w: 0, h: 0 }));

  const sprites = gl.createVertexArray();
  gl.bindVertexArray(sprites);
  buffer(new Float32Array([-1, -1, 1, -1, 1, 1, -1, -1, 1, 1, -1, 1]));
  attribute(sprite, "p", 2, 0, 0);
  const spriteInstances = gl.createBuffer();
  const spriteData = new Float32Array((year.length + BOATS + 2) * 8);
  gl.bindBuffer(gl.ARRAY_BUFFER, spriteInstances);
  gl.bufferData(gl.ARRAY_BUFFER, spriteData.byteLength, gl.DYNAMIC_DRAW);
  attribute(sprite, "a", 4, 32, 0, 1);
  attribute(sprite, "b", 4, 32, 16, 1);

  let phone = false;
  let half = 6;
  function layout() {
    const a: number[] = [];
    const rows = phone ? 2 : 1;
    const per = Math.ceil(count / rows);
    const span = phone ? 6.3 : 11.6;
    half = span / 2;
    for (let i = 0; i < count; i++) {
      const r = Math.floor(i / per);
      const w = span / per;
      const x = -span / 2 + w * ((i % per) + 0.5) + (r ? w * 0.35 : 0);
      const h = (phone ? 0.62 : 0.72) + vary(i) * 0.62 + (r ? 0.72 : 0);
      const z = -r * 1.1 - vary(i + 40) * 0.25;
      const width = w * (0.86 + 0.1 * vary(i + 9));
      spot[i] = { x, z, w: width, h };
      a.push(x, z, width, 0.8, h, 0.24 + vary(i + 5) * 0.24, i, i + 1);
    }
    for (let i = 0; i < 74; i++) {
      const x = -21 + (42 * (i + 0.5)) / 74 + vary(i + 70) * 0.3;
      a.push(x, -3.2 - vary(i + 80) * 2.4, 0.62 + vary(i + 90) * 0.35, 0.9, 0.9 + vary(i + 100) * 1.1);
      a.push(0.3 + vary(i + 110) * 0.4, -1, i + 60);
    }
    if (!phone)
      for (let i = 0; i < 22; i++) {
        const side = i % 2 ? 1 : -1;
        const x = side * (span / 2 + 0.35 + Math.floor(i / 2) * 0.62);
        a.push(x, -0.5 - vary(i + 20) * 0.6, 0.5, 0.8, 0.55 + vary(i + 31) * 0.6, 0.3, -1, i + 140);
      }
    a.push(phone ? -0.9 : 0.62, -2.6, 0.5, 0.5, 1.75, 1.05, -1, 200);
    houses = a.length / 8;
    gl.bindVertexArray(town);
    gl.bindBuffer(gl.ARRAY_BUFFER, townInstances);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(a), gl.STATIC_DRAW);
    attribute(house, "a", 4, 32, 0, 1);
    attribute(house, "b", 4, 32, 16, 1);
  }

  let W = 0;
  let H = 0;
  let full: Target | undefined;
  let glow: Target[] = [];
  function target(w: number, h: number, textures: number, depth: boolean): Target {
    const f = gl.createFramebuffer();
    gl.bindFramebuffer(gl.FRAMEBUFFER, f);
    const t: WebGLTexture[] = [];
    for (let i = 0; i < textures; i++) {
      const x = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, x);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA16F, w, h, 0, gl.RGBA, gl.HALF_FLOAT, null);
      for (const [k, v] of [
        [gl.TEXTURE_MIN_FILTER, gl.LINEAR],
        [gl.TEXTURE_MAG_FILTER, gl.LINEAR],
        [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE],
        [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE],
      ] as const)
        gl.texParameteri(gl.TEXTURE_2D, k, v);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0 + i, gl.TEXTURE_2D, x, 0);
      t.push(x);
    }
    let d: WebGLRenderbuffer | undefined;
    if (depth) {
      d = gl.createRenderbuffer();
      gl.bindRenderbuffer(gl.RENDERBUFFER, d);
      gl.renderbufferStorage(gl.RENDERBUFFER, gl.DEPTH_COMPONENT24, w, h);
      gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, d);
    }
    gl.drawBuffers(t.map((_, i) => gl.COLOR_ATTACHMENT0 + i));
    if (gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE)
      throw new Error("cannot draw off screen");
    return { f, t, w, h, d };
  }
  const drop = (t?: Target) => {
    if (!t) return;
    gl.deleteFramebuffer(t.f);
    for (const x of t.t) gl.deleteTexture(x);
    if (t.d) gl.deleteRenderbuffer(t.d);
  };
  let detail = 1;
  let shown = { w: 0, h: 0 };
  function resize() {
    const r = canvas.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return;
    shown = { w: r.width, h: r.height };
    const d = Math.min(devicePixelRatio || 1, 1.75) * detail;
    const w = Math.max(2, Math.round(r.width * d));
    const h = Math.max(2, Math.round(r.height * d));
    const small = r.width < 620;
    if (small !== phone || !houses) {
      phone = small;
      layout();
    }
    if (w === W && h === H) return;
    W = canvas.width = w;
    H = canvas.height = h;
    drop(full);
    glow.forEach(drop);
    full = target(W, H, 2, true);
    glow = [0, 1, 2, 3].map(() => target(Math.max(1, W >> 2), Math.max(1, H >> 2), 1, false));
  }

  // The inscription on the bell.
  const words = gl.createTexture();
  function engrave(text: string) {
    const c = document.createElement("canvas");
    c.width = 4096;
    c.height = 320;
    const x = c.getContext("2d");
    if (!x) return;
    x.fillStyle = "#000";
    x.fillRect(0, 0, c.width, c.height);
    x.fillStyle = "#fff";
    x.textBaseline = "middle";
    const lines = text.split("\n");
    x.font = `700 ${lines.length > 1 ? 122 : 200}px Piazzolla, Georgia, serif`;
    lines.forEach((l, i) => {
      // Repeat each line and stretch the gaps so it runs exactly once around the bell.
      const w = x.measureText(l).width;
      const n = Math.max(1, Math.floor(c.width / (w + 120)));
      for (let k = 0; k < n; k++) {
        const at = (c.width / n) * k;
        x.fillText(l, at + 40, (c.height / lines.length) * (i + 0.55));
        x.fillText("·", at + w + 40 + (c.width / n - w) / 2 - 20, (c.height / lines.length) * (i + 0.55));
      }
    });
    gl.bindTexture(gl.TEXTURE_2D, words);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, gl.RED, gl.UNSIGNED_BYTE, c);
    gl.generateMipmap(gl.TEXTURE_2D);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
  }
  engrave("CURVEFEW");

  const lit = new Float32Array(count).fill(1);
  const mirror = new Float32Array(count).fill(1);
  let time = still ? 7 : 0;
  let swing = 0;
  const self = {
    view: null as View | null,
    dark: new Float32Array(count), // 1 means the window should be out
    ghost: new Float32Array(count), // 1 means its reflection should be out
    holesA: new Float32Array(20),
    holesB: new Float32Array(20),
    platesAt: { x: 0, y: 0, s: 0.7 },
    yaw: 0,
    pick: -1,
    pointer: { x: 0, y: 0 },
    phone: () => phone,
    swing: () => swing,
    software,
    engrave,
    ring,
    screen,
    bell,
    houseAt,
    gates,
    resize,
    frame,
    detail: () => detail,
    destroy,
  };

  let speed = 0;
  let rang = -99;
  function ring(force = 1) {
    if (still) return;
    rang = time;
    speed += 1.15 * force;
  }

  // Camera numbers for the current view.
  const cam = { x: 0, y: 1.05, z: 11, panX: 0, panY: 0 };
  function aim(v: View) {
    const asp = W / H;
    cam.z = clamp((half * 1.06 * FOC) / asp, 6.6, 12.5) * v.z;
    cam.x = v.x + self.pointer.x * 0.12;
    cam.y = 1.05;
    cam.panX = 0;
    cam.panY = (-cam.y * FOC) / (cam.z - 0.45) - v.sea;
  }
  function bell(): { x: number; y: number; s: number } {
    const v = self.view;
    if (!v) return { x: 0, y: 0, s: 0 };
    const k = cam.z / FOC;
    return {
      x: cam.x + v.bellX * (W / H) * k,
      y: cam.y + (v.bellTop + cam.panY) * k,
      s: (v.bellSize * k) / 7.35,
    };
  }
  function gates() {
    return { z: cam.z - 7, gx: phone ? 0.85 : 1.7, w: phone ? 0.62 : 0.95, xc: cam.x + (aside() * 7) / FOC };
  }
  /** Where a point of the world appears on the page, in CSS pixels. */
  function screen(x: number, y: number, z: number): [number, number] {
    const d = cam.z - z;
    return [
      ((((x - cam.x) * FOC) / d / (W / H) + 1) / 2) * shown.w,
      (1 - (((y - cam.y) * FOC) / d - cam.panY + 1) / 2) * shown.h,
    ];
  }
  function houseAt(px: number, py: number): number {
    for (let i = 0; i < count; i++) {
      const s = spot[i];
      if (!s) continue;
      const [x0, y0] = screen(s.x - s.w / 2, s.h + 0.35, s.z + 0.4);
      const [x1, y1] = screen(s.x + s.w / 2, 0, s.z + 0.4);
      if (px >= x0 && px <= x1 && py >= y0 && py <= y1) return i;
    }
    return -1;
  }
  function matrix(): Float32Array<ArrayBuffer> {
    const n = 0.1;
    const f = 80;
    const asp = W / H;
    const A = (f + n) / (n - f);
    const B = (2 * f * n) / (n - f);
    const P = [FOC / asp, 0, 0, 0, 0, FOC, 0, 0, cam.panX / asp, cam.panY, A, -1, 0, 0, B, 0];
    const V = [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, -cam.x, -cam.y, -cam.z, 1];
    const o = new Float32Array(16);
    for (let c = 0; c < 4; c++)
      for (let r = 0; r < 4; r++)
        for (let k = 0; k < 4; k++) o[c * 4 + r] = (o[c * 4 + r] ?? 0) + (P[k * 4 + r] ?? 0) * (V[c * 4 + k] ?? 0);
    return o;
  }

  function common(q: Program, v: View) {
    gl.useProgram(q.p);
    const { u } = q;
    if (u.R) gl.uniform2f(u.R, W, H);
    if (u.T) gl.uniform1f(u.T, time);
    if (u.uDusk) gl.uniform1f(u.uDusk, v.dusk);
    if (u.uAsp) gl.uniform1f(u.uAsp, W / H);
    if (u.uRing) gl.uniform1f(u.uRing, time > rang ? Math.exp(-(time - rang) * 0.9) : 0);
    if (u.uCam) gl.uniform3f(u.uCam, cam.x, cam.y, cam.z);
  }

  function soften(from: WebGLTexture, a: Target, b: Target) {
    gl.useProgram(blur.p);
    gl.viewport(0, 0, a.w, a.h);
    for (let i = 0; i < 4; i++) {
      const to = i % 2 ? b : a;
      gl.bindFramebuffer(gl.FRAMEBUFFER, to.f);
      gl.bindTexture(gl.TEXTURE_2D, i === 0 ? from : ((i % 2 ? a : b).t[0] ?? null));
      gl.uniform1f(blur.u.uPre ?? null, i === 0 ? 1 : 0);
      const k = 1 + (i >> 1) * 1.6;
      gl.uniform2f(blur.u.D ?? null, i % 2 ? 0 : k / a.w, i % 2 ? k / a.h : 0);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }
  }

  function drawSprites(v: View, m: Float32Array<ArrayBuffer>) {
    let n = 0;
    const put = (x: number, y: number, z: number, w: number, h: number, kind: number, alpha: number, tone: number) => {
      spriteData.set([x, y, z, w, h, kind, alpha, tone], n * 8);
      n++;
    };
    if (v.year > 0.01) {
      const wide = phone ? 2.6 : (0.98 * (W / H) * 6.2) / FOC;
      const zc = cam.z - 6.2;
      const xc = cam.x + (aside() * 6.2) / FOC;
      year.forEach((d, i) => {
        const t = i / (year.length - 1);
        const rise = clamp(v.year * 2.2 - t * 1.2);
        const h = (0.04 + Math.min(d, 1.2) * 1.9) * rise * (phone ? 0.75 : 1);
        put(
          xc + (t - 0.5) * wide,
          0,
          zc,
          (wide / year.length) * 0.36,
          Math.max(h, 0.001),
          2,
          clamp(v.year * 1.5),
          d > 0.3 ? 0 : 1,
        );
      });
    }
    if (v.gates > 0.01) {
      const { z, gx, w, xc } = gates();
      put(xc - gx, 0, z, w, 0.95, 1, v.gates, 0);
      put(xc + gx, 0, z, w, 0.95, 1, v.gates, 1);
      // Every boat tries the new gate on the right once. One in three does not fit and turns to the old one.
      const list: [number, number, number, number][] = [];
      for (let i = 0; i < 11; i++) {
        const u = (time / 15 + i / 11) % 1;
        const turns = i % 3 === 1;
        const near = z + 3.6;
        let x: number;
        let zz: number;
        let tone = 0;
        const start = xc + (vary(i + 3) - 0.5) * 1.4;
        if (!turns || u < 0.42) {
          const k = clamp(u / (turns ? 0.42 : 0.6));
          x = start + (xc + gx - start) * k * k * (3 - 2 * k);
          zz = near + (z + (turns ? 0.45 : -2.2) - near) * (turns ? k : clamp(u / 0.95));
          tone = !turns && zz < z ? 1 : 0;
        } else {
          const k = clamp((u - 0.42) / 0.36);
          const s = k * k * (3 - 2 * k);
          x = xc + gx - 2 * gx * s;
          zz = z + 0.45 + Math.sin(k * Math.PI) * 0.9 - clamp((u - 0.76) / 0.24) * 2.6;
        }
        const a = v.gates * clamp(u * 12) * clamp((1 - u) * 9);
        list.push([zz, x, a, tone]);
      }
      list.sort((p, q) => p[0] - q[0]);
      for (const [zz, x, a, tone] of list) put(x, 0, zz, 0.42, 0.6, 0, a, tone);
    } else if (v.boats > 0.01) {
      const list = Array.from({ length: BOATS }, (_, i) => {
        const z = cam.z - 3.4 - (1 - i / BOATS) * 8;
        const reach = ((cam.z - z) / FOC) * (W / H) * 1.05;
        const k = (vary(i + 11) * 2 + time * 0.006 * (vary(i + 5) - 0.3)) % 2; // 0 left to 2 right
        const x = cam.x + (phone ? k - 1 : -0.22 + k * 0.6) * reach;
        const a = clamp(Math.sin(time * (0.16 + 0.12 * vary(i)) + i * 2.4) * 1.6 + 0.35);
        return [z, x, a] as const;
      });
      for (const [z, x, a] of list) put(x, 0, z, 0.42, 0.6, 0, a * v.boats, 0);
    }
    if (!n) return;
    common(sprite, v);
    gl.uniformMatrix4fv(sprite.u.M ?? null, false, m);
    gl.bindVertexArray(sprites);
    gl.bindBuffer(gl.ARRAY_BUFFER, spriteInstances);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, spriteData, 0, n * 8);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, n);
    gl.disable(gl.BLEND);
  }

  function draw(v: View) {
    const [g0, g1, g2, g3] = glow;
    if (!full || !g0 || !g1 || !g2 || !g3) return;
    aim(v);
    const b = bell();
    const m = matrix();
    gl.bindFramebuffer(gl.FRAMEBUFFER, full.f);
    gl.viewport(0, 0, W, H);
    gl.disable(gl.DEPTH_TEST);
    common(scene, v);
    gl.uniform2f(scene.u.uPan ?? null, cam.panX, cam.panY);
    gl.uniform1f(scene.u.uFoc ?? null, FOC);
    gl.uniform1f(scene.u.uSwing ?? null, swing);
    gl.uniform1f(scene.u.uMetal ?? null, v.metal);
    gl.uniform1f(scene.u.uYaw ?? null, self.yaw);
    gl.uniform1f(scene.u.uEngrave ?? null, v.engrave);
    gl.uniform3f(scene.u.uBell ?? null, b.x, b.y, v.bellTop - v.bellSize > 1.25 || v.bellSize < 0.02 ? 0 : b.s);
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, words);
    gl.uniform1i(scene.u.uText ?? null, 0);
    gl.bindVertexArray(quad);
    gl.drawArrays(gl.TRIANGLES, 0, 3);

    gl.enable(gl.DEPTH_TEST);
    gl.clear(gl.DEPTH_BUFFER_BIT);
    common(house, v);
    gl.uniformMatrix4fv(house.u.M ?? null, false, m);
    gl.uniform1fv(house.u.L ?? null, lit);
    gl.uniform1fv(house.u.Q ?? null, mirror);
    gl.uniform1f(house.u.uPick ?? null, self.pick);
    gl.bindVertexArray(town);
    gl.drawArraysInstanced(gl.TRIANGLES, 0, mesh.length / 6, houses);
    gl.disable(gl.DEPTH_TEST);
    gl.bindVertexArray(quad);

    if (v.plates > 0.002) {
      common(plates, v);
      const p = self.platesAt;
      gl.uniform4f(plates.u.uPl ?? null, p.x * (W / H), p.y, p.s, 0);
      gl.uniform1f(plates.u.uShow ?? null, v.plates);
      gl.uniform2f(
        plates.u.uSway ?? null,
        -0.03 + Math.sin(time * 0.5) * 0.012 - self.pointer.x * 0.03,
        0.022 + Math.cos(time * 0.4) * 0.01 - self.pointer.y * 0.02,
      );
      gl.uniform1fv(plates.u.uA ?? null, self.holesA);
      gl.uniform1fv(plates.u.uB ?? null, self.holesB);
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      gl.disable(gl.BLEND);
    }

    const [real, seen] = full.t;
    if (!real || !seen) return;
    let split = false;
    for (let i = 0; i < count; i++) split ||= Math.abs((lit[i] ?? 0) - (mirror[i] ?? 0)) > 0.01;
    soften(real, g0, g1);
    if (split) soften(seen, g2, g3);

    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    gl.viewport(0, 0, W, H);
    common(out, v);
    [real, g1.t[0], seen, (split ? g3 : g1).t[0]].forEach((t, i) => {
      gl.activeTexture(gl.TEXTURE0 + i);
      gl.bindTexture(gl.TEXTURE_2D, t ?? null);
    });
    gl.uniform1i(out.u.S ?? null, 0);
    gl.uniform1i(out.u.G ?? null, 1);
    gl.uniform1i(out.u.S2 ?? null, 2);
    gl.uniform1i(out.u.G2 ?? null, 3);
    gl.uniform1f(out.u.uSea ?? null, (v.sea + 1) / 2);
    gl.uniform1f(out.u.uRx ?? null, (v.bellX + 1) / 2);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    gl.activeTexture(gl.TEXTURE0);
    drawSprites(v, m);
  }

  let slow = 0;
  let fast = 0;
  /** Draws one frame. The detail drops by itself on slower devices. */
  function frame(dt: number) {
    const v = self.view;
    if (!v || !full) return;
    if (!still) {
      if (dt > 0.027) slow++;
      else if (dt < 0.02) fast++;
      if (slow + fast > 45) {
        if (slow > 30 && detail > 0.5) {
          detail = Math.max(0.5, detail - 0.17);
          resize();
        }
        slow = fast = 0;
      }
      time += Math.min(dt, 0.04);
    }
    const step = Math.min(dt, 0.033);
    speed += -7.5 * Math.sin(swing) * step - 0.62 * speed * step;
    if (!still) swing += speed * step;
    const b = bell();
    for (let i = 0; i < count; i++) {
      const wait = Math.abs((spot[i]?.x ?? 0) - b.x) / 5.2 + 0.12;
      const heard = still || time - rang > wait;
      const aimAt = 1 - (self.dark[i] ?? 0);
      const now = lit[i] ?? 1;
      const go = aimAt < now && !heard ? now : aimAt;
      let next = still ? go : now + (go - now) * Math.min(1, (go > now ? 1.7 : 7) * step);
      if (!still && go < 0.5 && next > 0.12 && next < 0.9) next *= 0.82 + 0.36 * Math.random();
      lit[i] = next;
      const ghost = next * (1 - (self.ghost[i] ?? 0));
      const m = mirror[i] ?? 1;
      mirror[i] = still ? ghost : m + (ghost - m) * Math.min(1, 6 * step);
    }
    draw(v);
  }

  function destroy() {
    drop(full);
    glow.forEach(drop);
  }

  resize();
  return self;
}
