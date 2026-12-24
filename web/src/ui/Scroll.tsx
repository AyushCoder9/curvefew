import type { ReactNode } from "react";

/** A wide table or chart. It takes keyboard focus, so it can be scrolled without a mouse. */
export function Scroll({ label, children }: { label: string; children: ReactNode }) {
  return (
    // biome-ignore lint/a11y/noNoninteractiveTabindex: people without a mouse need to scroll it
    <section className="scroll" aria-label={label} tabIndex={0}>
      {children}
    </section>
  );
}
