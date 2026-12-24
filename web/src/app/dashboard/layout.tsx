import type { Metadata } from "next";
import "@/demo/demo.css";
import "@/dashboard/dashboard.css";
import { Footer } from "@/ui/Footer";
import { Header } from "@/ui/Header";

export const metadata: Metadata = { title: "Dashboard", robots: { index: false } };

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <Header here="dashboard" />
      {children}
      <Footer />
    </>
  );
}
