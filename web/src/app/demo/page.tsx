import type { Metadata } from "next";
import { Demo } from "@/demo/Demo";
import "@/demo/demo.css";
import { Footer } from "@/ui/Footer";
import { Header } from "@/ui/Header";

export const metadata: Metadata = {
  title: "Demo",
  description:
    "Change a real nginx settings file and watch 26 real programs try to connect. Everything runs in your browser.",
};

export default function Page() {
  return (
    <>
      <Header here="demo" />
      <Demo />
      <Footer />
    </>
  );
}
