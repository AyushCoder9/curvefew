"use client";
import type { Kind } from "./words";

type House = { name: string; kind: Kind };

const vary = (i: number) => {
  const x = Math.sin(i * 91.7 + 3.3) * 43758.5453;
  return x - Math.floor(x);
};
const WORDS: Record<Kind, string> = {
  fine: "no change",
  "extra-trip": "needs a second try",
  weaker: "connects, but weaker",
  "locked-out": "locked out",
  "still-out": "could not connect before either",
  unknown: "can’t tell",
};

/** Every program is a house, always in the same place. Windows show what happens to it. */
export function Street({ rows, picked, onPick }: { rows: House[]; picked?: string; onPick?: (r: House) => void }) {
  const all = [...rows].sort((a, b) => a.name.localeCompare(b.name, "en", { numeric: true }));
  return (
    <ul className="street" aria-label="Programs">
      {all.map((r, i) => {
        const tall = vary(i) > 0.45;
        const h = tall ? 96 + vary(i + 7) * 14 : 70 + vary(i + 7) * 12;
        const top = 122 - h;
        const windows = tall ? 3 : 2;
        return (
          <li key={r.name}>
            <button
              type="button"
              data-kind={r.kind}
              aria-pressed={picked === r.name}
              aria-label={`${r.name}: ${WORDS[r.kind]}`}
              title={r.name}
              onClick={() => onPick?.(r)}
            >
              <svg viewBox="0 0 42 122" aria-hidden="true">
                <path className="wall" d={`M1 122V${top + 15}L21 ${top}L41 ${top + 15}V122Z`} />
                {Array.from({ length: windows * 2 }, (_, k) => {
                  const x = 8 + (k % 2) * 15;
                  const y = top + 23 + (k >> 1) * 24;
                  return (
                    // biome-ignore lint/suspicious/noArrayIndexKey: fixed order, no state
                    <g key={k}>
                      <rect className="glass" x={x} y={y} width="11" height="15" />
                      <path className="half" d={`M${x} ${y}h11v15Z`} />
                    </g>
                  );
                })}
              </svg>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

const KEY: [Kind, string][] = [
  ["fine", "No change"],
  ["extra-trip", "Extra round trip"],
  ["weaker", "Connects, but weaker"],
  ["locked-out", "Locked out"],
];

export function Key({ counts }: { counts: Partial<Record<Kind, number>> }) {
  return (
    <ul className="key">
      {KEY.filter(([k]) => k !== "extra-trip" || counts[k]).map(([k, label]) => (
        <li key={k} data-kind={k}>
          <Pane kind={k} />
          {label} ({counts[k] ?? 0})
        </li>
      ))}
    </ul>
  );
}

export function Pane({ kind }: { kind: Kind }) {
  return (
    <svg className="pane" data-kind={kind} viewBox="0 0 13 17" width="13" height="17" aria-hidden="true">
      <rect className="glass" x="1" y="1" width="11" height="15" />
      <path className="half" d="M1 1h11v15Z" />
    </svg>
  );
}
