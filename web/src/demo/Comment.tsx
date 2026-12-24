import { Scroll } from "@/ui/Scroll";

/** Shows the exact comment text the check posts, headings and table included. */
export function Comment({ text }: { text: string }) {
  const lines = text.trim().split("\n");
  const cells = (l: string) =>
    l
      .split("|")
      .slice(1, -1)
      .map((c) => c.trim());
  const table = lines.filter((l) => l.startsWith("|"));
  const words = lines.filter((l) => l && !l.startsWith("|"));
  return (
    <div className="comment">
      {words.map((l) =>
        l.startsWith("## ") ? (
          <h3 key={l}>{l.slice(3)}</h3>
        ) : (
          <p key={l}>{l.replaceAll("**", "").replace(/^> /, "")}</p>
        ),
      )}
      {table.length > 2 && (
        <Scroll label="Clients in the comment">
          <table>
            <thead>
              <tr>
                {cells(table[0] ?? "").map((c) => (
                  <th scope="col" key={c}>
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {table.slice(2).map((l) => (
                <tr key={l}>
                  {cells(l).map((c, i) =>
                    i === 0 ? (
                      <th scope="row" key={c}>
                        {c}
                      </th>
                    ) : (
                      // biome-ignore lint/suspicious/noArrayIndexKey: fixed order, no state
                      <td key={`${i}${c}`}>{c}</td>
                    ),
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </Scroll>
      )}
    </div>
  );
}
