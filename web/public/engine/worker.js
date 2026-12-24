// Runs the Go engine off the main thread. It loads itself and nothing else.
importScripts("wasm_exec.js");

const waiting = [];
let ready = false;

self.curvefew = {
  ready() {
    ready = true;
    postMessage({ ready: true });
    for (const m of waiting.splice(0)) run(m);
  },
};

function run({ id, call, arg }) {
  const t = performance.now();
  const reply = JSON.parse(self.curvefew[call](JSON.stringify(arg ?? null)));
  postMessage({ id, reply, ms: performance.now() - t });
}

onmessage = (e) => (ready ? run(e.data) : waiting.push(e.data));

(async () => {
  const go = new Go();
  const { instance } = await WebAssembly.instantiateStreaming(fetch("curvefew.wasm"), go.importObject);
  await go.run(instance);
})().catch((e) => postMessage({ failed: String(e) }));
