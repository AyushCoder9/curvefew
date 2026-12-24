import { Header } from "@/ui/Header";

export default function NotFound() {
  return (
    <>
      <Header />
      <main id="content" style={{ padding: "72px var(--gut)", minHeight: "60vh" }}>
        <h1 style={{ fontSize: "2.6rem" }}>Nobody lives at this address</h1>
        <p style={{ marginTop: 14 }}>
          The page may have moved. Go back to the <a href="/">home page</a> or open the <a href="/demo">demo</a>.
        </p>
      </main>
    </>
  );
}
