import { Home } from "@/home/Home";
import { Footer } from "@/ui/Footer";
import { Header } from "@/ui/Header";

export default function Page() {
  return (
    <>
      <Header night />
      <div id="content">
        <Home />
      </div>
      <Footer />
    </>
  );
}
