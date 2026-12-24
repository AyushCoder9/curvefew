import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";
import "./globals.css";

const display = localFont({
  src: "../fonts/piazzolla.woff2",
  weight: "500 800",
  variable: "--display",
  display: "swap",
  adjustFontFallback: "Times New Roman",
});
const text = localFont({ src: "../fonts/commissioner.woff2", weight: "400 700", variable: "--text", display: "swap" });

const title = "Curvefew: retire old encryption without locking anyone out";
const description =
  "Curvefew replays your real clients against your real server with tomorrow’s encryption settings. See who would be locked out and who would quietly lose protection, before you change anything.";

export const metadata: Metadata = {
  metadataBase: new URL("https://curvefew.vercel.app"),
  title: { default: title, template: "%s | Curvefew" },
  description,
  openGraph: {
    title,
    description,
    url: "/",
    siteName: "Curvefew",
    type: "website",
    images: [{ url: "/share.jpg", width: 1200, height: 630, alt: "A harbour town at dusk under a glowing bell" }],
  },
  twitter: { card: "summary_large_image", title, description },
};
export const viewport: Viewport = { themeColor: "#0d2530", viewportFit: "cover" };

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${display.variable} ${text.variable}`}>
      <body>{children}</body>
    </html>
  );
}
