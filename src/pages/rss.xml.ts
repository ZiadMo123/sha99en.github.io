import rss from "@astrojs/rss";
import type { APIContext } from "astro";
import { published, href } from "../lib/data";
export async function GET(ctx: APIContext) {
  const all = (
    await Promise.all(
      (["writeups", "notes"] as const).map(async (name) =>
        (await published(name)).map((p) => ({
          title: p.data.title,
          description: p.data.summary,
          pubDate: p.data.date,
          link: href(name + "/" + p.id + "/"),
        })),
      ),
    )
  )
    .flat()
    .sort((a, b) => +b.pubDate - +a.pubDate);
  return rss({
    title: "Ziad’s Lab",
    description: "Cybersecurity writeups and field notes",
    site: new URL(href(), ctx.site),
    items: all,
  });
}
