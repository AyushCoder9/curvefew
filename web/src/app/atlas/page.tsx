import type { Metadata } from "next";
import { Footer } from "@/ui/Footer";
import { Header } from "@/ui/Header";
import { Atlas } from "./Atlas";
import "./atlas.css";

export const metadata: Metadata = {
  title: "Atlas",
  description: "Which versions of Java, Python, Node, curl and others get in when a server tightens its encryption.",
};

export default function Page() {
  return (
    <>
      <Header here="atlas" />
      <Atlas />
      <Footer />
    </>
  );
}
