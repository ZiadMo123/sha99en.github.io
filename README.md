# Ziad’s Lab

## Run locally

Use Node.js 22.12 or newer and npm.

```sh
npm ci
npm run dev
```

Open the local URL printed by Astro. The development server includes the private article preview at /preview/article/. Run `npm run check` for TypeScript and Astro diagnostics. Run `npm run build` and then `npm run preview` to inspect the production output.

## Add an article

Copy the starter in `src/content/writeups/article-layout.mdx` to a new filename, or add a .md file in the same directory. The filename becomes the slug. Notes belong in `src/content/notes/`. Each entry requires a title, date, summary, and category. Add tags, OS (Windows, Linux, Other), difficulty, featured, attackPath, or mitre as needed. For lessons use the category “Lessons learned”. Use Windows, Linux, Active Directory, or Web as a category or tag for the matching filters.

Keep work in progress as `draft: true`. To include a post, set `draft: false` and set status to `allowed` or `retired` after confirming publication permission. Rebuild. The index, command results, previous/next links, RSS, and sitemap update from the collection.

Use Markdown fenced code blocks for copy controls. Level-two headings populate the contents sidebar. MDX supports the three Callout variants shown in the starter. Keep screenshots next to the article, reference them with Markdown image syntax and a descriptive alt, or use a relative cover path and coverAlt. Astro processes local images during the build.

## Update profile details

`src/lib/data.ts` contains the bio, certification verification links, timeline, and optional social profiles. Empty URLs indicate missing verification links. Add social entries when official profile URLs are available.

## GitHub Pages

A manually triggered workflow is included in .github/workflows/pages.yml. When publication is approved, select GitHub Actions as the repository’s Pages source and run “Publish approved site”. The workflow reads the Pages origin and repository base path automatically. It has no push trigger. Local builds default to localhost and the root path. Set SITE_URL and BASE_PATH to test a different origin or subpath.

No analytics, runtime API, or backend is required.
