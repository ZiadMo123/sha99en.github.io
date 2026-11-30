import { defineConfig } from "astro/config";
import mdx from "@astrojs/mdx";
import sitemap from "@astrojs/sitemap";

export default defineConfig({
  site: process.env.SITE_URL || "http://localhost:4321",
  base: process.env.BASE_PATH || "/",
  trailingSlash: "always",
  build: { inlineStylesheets: "always" },
  integrations: [
    mdx(),
    sitemap({ filter: (url) => !url.includes("/preview/") }),
  ],
  markdown: { shikiConfig: { theme: "github-dark" } },
});
