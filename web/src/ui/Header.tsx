import { BellMark } from "./BellMark";

export function Header({ night = false, here }: { night?: boolean; here?: "demo" | "atlas" | "docs" | "dashboard" }) {
  return (
    <header className={night ? "top night" : "top"}>
      <a className="skip" href="#content">
        Skip to content
      </a>
      <a className="brand" href="/">
        <BellMark />
        Curvefew
      </a>
      <nav aria-label="Main">
        {(["demo", "atlas", "docs", "dashboard"] as const).map((p) => (
          <a key={p} href={`/${p}`} aria-current={here === p ? "page" : undefined}>
            {(p[0] ?? "").toUpperCase() + p.slice(1)}
          </a>
        ))}
      </nav>
    </header>
  );
}
