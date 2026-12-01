import { NOTES_ENABLED } from "./features";

export const commands: Record<string, string> = {
  help: "Command index",
  whoami: "About me",
  certs: "Credentials",
  timeline: "Milestone log",
  windows_machine: "Windows / AD",
  linux_machine: "Linux writeups",
  web: "Web security",
  writeups: "All writeups",
  projects: "Lab projects",
  ...(NOTES_ENABLED ? { notes: "Field notes" } : {}),
  open: "Open a result by number",
  clear: "Clear terminal",
};
type Post = { url: string; title: string; terms: string[] };
interface Data {
  bio: string;
  certs: { date: string; name: string }[];
  timeline: string[][];
  posts: Post[];
  base: string;
}
export function mount(root: HTMLElement) {
  const data: Data = JSON.parse(root.dataset.terminal!);
  const screen = root.querySelector<HTMLElement>(".screen")!,
    input = root.querySelector("input")!;
  const history: string[] = [];
  let cursor = 0,
    saved = "",
    results: Post[] = [];
  function line(value: string, cls = "") {
    const el = document.createElement("div");
    el.textContent = value;
    el.className = cls;
    screen.append(el);
  }
  function link(title: string, url: string) {
    const a = document.createElement("a");
    a.href = url;
    a.textContent = title;
    screen.append(a, document.createElement("br"));
  }
  function run(raw: string) {
    const value = raw.trim();
    if (!value) return;
    history.push(value);
    cursor = history.length;
    saved = "";
    input.value = "";
    const [cmd, ...args] = value.toLowerCase().split(/\s+/);
    line("$ " + value, "echo");
    if (cmd === "clear") {
      screen.replaceChildren();
      results = [];
    } else if (cmd === "help") {
      const grid = document.createElement("div");
      grid.className = "quick";
      for (const [key, desc] of Object.entries(commands)) {
        const el = document.createElement("div");
        const b = document.createElement("b");
        b.textContent = key;
        el.append(b, " " + desc);
        grid.append(el);
      }
      screen.append(grid);
    } else if (cmd === "whoami") {
      line(data.bio);
      link("About Ziad", data.base + "about/");
    } else if (cmd === "certs" || cmd === "timeline") {
      (cmd === "certs"
        ? data.certs.map((c) => [c.date, c.name])
        : data.timeline
      ).forEach((row) => line(row.join(" · ")));
      link("Full timeline", data.base + "about/");
    } else if (
      ["windows_machine", "linux_machine", "web", "writeups"].includes(cmd)
    ) {
      const groups: Record<string, string[]> = {
        windows_machine: ["windows", "active directory", "ad"],
        linux_machine: ["linux"],
        web: ["web", "web security"],
      };
      results = data.posts.filter(
        (p) =>
          cmd === "writeups" || groups[cmd].some((t) => p.terms.includes(t)),
      );
      if (!results.length)
        line(
          "No published " +
            {
              windows_machine: "Windows ",
              linux_machine: "Linux ",
              web: "web ",
              writeups: "",
            }[cmd] +
            "writeups yet.",
        );
      results.forEach((p, i) => link(i + 1 + ". " + p.title, p.url));
      link("Browse writeups", data.base + "writeups/");
    } else if (cmd === "projects" || (NOTES_ENABLED && cmd === "notes")) {
      link(commands[cmd], data.base + cmd + "/");
    } else if (cmd === "open") {
      const n = Number(args[0]);
      if (args.length === 1 && /^\d+$/.test(args[0]) && results[n - 1]) {
        location.assign(results[n - 1].url);
      } else line("Choose a numbered post from the last writeup list.");
    } else line("Unknown command. Type help for the command index.");
    input.focus({ preventScroll: true });
    screen.scrollTop = screen.scrollHeight;
  }
  root.querySelector("form")!.addEventListener("submit", (e) => {
    e.preventDefault();
    run(input.value);
  });
  root
    .querySelectorAll<HTMLButtonElement>("[data-command]")
    .forEach((b) => (b.onclick = () => run(b.dataset.command!)));
  input.addEventListener("keydown", (e) => {
    if ((e.key === "ArrowUp" || e.key === "ArrowDown") && history.length) {
      e.preventDefault();
      if (cursor === history.length) saved = input.value;
      cursor = Math.max(
        0,
        Math.min(history.length, cursor + (e.key === "ArrowUp" ? -1 : 1)),
      );
      input.value = history[cursor] ?? saved;
    }
    if (e.key === "Tab" && !e.shiftKey && input.value) {
      const matches = Object.keys(commands).filter((k) =>
        k.startsWith(input.value.toLowerCase()),
      );
      if (matches.length === 1 && matches[0] !== input.value) {
        e.preventDefault();
        input.value = matches[0];
      }
    }
  });
}
