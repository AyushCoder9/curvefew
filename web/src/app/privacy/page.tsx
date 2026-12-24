import type { Metadata } from "next";
import { Footer } from "@/ui/Footer";
import { Header } from "@/ui/Header";

export const metadata: Metadata = { title: "Privacy", description: "What this website and Curvefew know about you." };

export default function Page() {
  return (
    <>
      <Header />
      <main id="content" className="page">
        <h1>What we know about you</h1>
        <p>Very little. This site has no analytics, no ads and no tracking cookies.</p>
        <h2>The demo</h2>
        <p>
          Settings you type and files you drop in are read inside your browser tab. They are not uploaded. Close the tab
          and they are gone.
        </p>
        <p>
          “Would you get in?” asks our server for your browser’s encryption fingerprint, which our web host works out
          from your connection. It is the same for everyone with your browser version. We don’t store it.
        </p>
        <h2>The program on your machine</h2>
        <p>
          It keeps kinds of clients and how often each was seen. It never keeps addresses, site names, keys or content.
          If your log names partners, the names are scrambled with a secret that stays on your machine.
        </p>
        <h2>The dashboard, if you choose to use it</h2>
        <p>
          We store the name you type or your public GitHub name, your passkey’s public half, and what your machines
          send: kinds of client, daily counts, results and scrambled partner codes. One cookie keeps you signed in for
          12 hours. Counts are deleted after 13 months. If you sign in with GitHub, we also store your GitHub account
          number. We don’t store your email or anything that gives access to your account. “Delete everything” in
          Settings removes your team and all of its data right away.
        </p>
        <h2>Who runs the servers</h2>
        <p>
          Vercel serves this site and keeps short-lived technical logs, including addresses, to run it and stop abuse.
          Neon hosts the dashboard’s database in Singapore. We don’t sell or share anything.
        </p>
      </main>
      <Footer />
    </>
  );
}
