import type { View } from "@/scene/world";

const base: View = {
  x: -3.75,
  z: 1.5,
  sea: -0.5,
  dusk: 0.62,
  bellX: 0.4,
  bellTop: 0.8,
  bellSize: 0.72,
  metal: 0,
  engrave: 0,
  plates: 0,
  boats: 0,
  year: 0,
  gates: 0,
};

/** One view per scene. t runs from 0 to 1 while the scene is on screen. */
export const SCENES = [
  { id: "dusk", tall: 125 },
  { id: "agree", tall: 230 },
  { id: "sea", tall: 200 },
  { id: "rehearse", tall: 200 },
  { id: "water", tall: 190 },
  { id: "one-try", tall: 180 },
  { id: "ring", tall: 170 },
  { id: "proof", tall: 170 },
] as const;

const ease = (t: number, a: number, b: number) => {
  const k = Math.min(1, Math.max(0, (t - a) / (b - a)));
  return k * k * (3 - 2 * k);
};

export function viewOf(scene: number, t: number, phone: boolean): View {
  // On a wide screen the lit town sits on the right, so the words are over dark rooftops.
  const wide: ((t: number) => Partial<View>)[] = [
    () => ({}),
    () => ({ x: -5.2, z: 0.95, sea: -0.74, dusk: 0.84, bellTop: 2.4, plates: 1 }),
    (t) => ({
      x: -4.2,
      z: 2,
      sea: 0.02,
      dusk: 0.86,
      bellX: 0.72,
      bellTop: 0.86,
      bellSize: 0.3,
      boats: 1 - ease(t, 0.42, 0.55),
      year: ease(t, 0.42, 0.7),
    }),
    () => ({ dusk: 0.8, bellX: 0.36, bellTop: 0.84 }),
    () => ({ x: -3.4, z: 1.42, sea: 0.16, dusk: 0.9, bellX: 0.62, bellTop: 0.94, bellSize: 0.24 }),
    () => ({ x: -4, z: 1.75, sea: 0.08, dusk: 0.74, bellX: 0.72, bellTop: 0.88, bellSize: 0.28, gates: 1 }),
    (t) => ({ sea: -0.66, dusk: 0.42, bellX: 0.4, bellTop: 0.88, bellSize: 0.98, metal: ease(t, 0.12, 0.6) }),
    () => ({ z: 1.6, sea: -0.9, dusk: 0, bellX: 0.4, bellTop: 0.92, bellSize: 1.42, metal: 1, engrave: 1 }),
  ];
  const tall: ((t: number) => Partial<View>)[] = [
    () => ({ z: 1.12, sea: -0.27, bellX: 0.42, bellTop: 0.27, bellSize: 0.29 }),
    () => ({ x: -0.6, z: 0.7, sea: -0.8, dusk: 0.8, bellX: 0.4, bellTop: 2.4, bellSize: 0.5, plates: 1 }),
    (t) => ({
      z: 1.4,
      sea: 0.4,
      dusk: 0.86,
      bellX: 0.5,
      bellTop: 0.94,
      bellSize: 0.22,
      boats: 1 - ease(t, 0.42, 0.55),
      year: ease(t, 0.42, 0.7),
    }),
    () => ({ sea: -0.3, dusk: 0.8, bellX: 0.0, bellTop: 0.84, bellSize: 0.62 }),
    () => ({ sea: 0.3, dusk: 0.9, bellX: 0.4, bellTop: 0.95, bellSize: 0.3 }),
    () => ({ z: 1.35, sea: 0.18, dusk: 0.72, bellX: 0.0, bellTop: 0.92, bellSize: 0.32, gates: 1 }),
    (t) => ({ sea: -0.34, dusk: 0.42, bellX: 0, bellTop: 0.86, bellSize: 0.84, metal: ease(t, 0.12, 0.6) }),
    () => ({ z: 1.2, sea: -0.5, dusk: 0.02, bellX: 0, bellTop: 0.9, bellSize: 0.92, metal: 1, engrave: 1 }),
  ];
  return { ...base, ...(phone ? { x: 0, z: 1 } : {}), ...(phone ? tall : wide)[scene]?.(t) };
}

export function mix(a: View, b: View, k: number): View {
  const out = { ...a };
  for (const key of Object.keys(a) as (keyof View)[]) out[key] = a[key] + (b[key] - a[key]) * k;
  return out;
}

/** Two brass plates: four rows of five holes. The client is Node 20, the server closes holes one by one. */
export const ROWS = ["Version", "Cipher", "Key exchange", "Signature"] as const;
export const CLIENT_HOLES = [0, 0, 1, 1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 0];
export const SERVER_STEPS: { close: number[]; row: number; text: string }[] = [
  { close: [2], row: 0, text: "The server stops accepting TLS 1.2. Light still comes through TLS 1.3." },
  { close: [6, 7], row: 1, text: "It drops two older ciphers. Two still match." },
  {
    close: [11, 12, 13],
    row: 2,
    text: "It keeps only post-quantum key exchange. This program has none, so that row goes dark and it is locked out.",
  },
];
export const SERVER_HOLES = [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 0, 1];
