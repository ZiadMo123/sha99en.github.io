import { getCollection, type CollectionEntry } from "astro:content";
export const href = (route = "") =>
  import.meta.env.BASE_URL.replace(/\/$/, "") + "/" + route.replace(/^\//, "");
export const review =
  import.meta.env.DEV || import.meta.env.PUBLIC_REVIEW_DRAFTS === "1";
export const bio =
  "I’m Ziad Mohamad, a computer engineering graduate focused on penetration testing. I write about Active Directory, web security, and the lessons I take out of the lab.";
export const certs = [
  {
    name: "CPTS",
    issuer: "Hack The Box",
    date: "NOV 2026",
    url: "https://profile.hackthebox.com/profile/019c39a5-c6d3-71b6-bba2-b32b365d1b80/certificate/HTBCERT-74DF8E5953",
  },
  { name: "eCIR", issuer: "INE", date: "MAR 2026", url: "https://certs.ine.com/9a80ab30-bb1a-4e0d-9a0e-dd02b553e667#acc.mxD1CwVe" },
  { name: "eWPT", issuer: "INE", date: "JAN 2026", url: "https://certs.ine.com/a5b61a2d-0807-4255-852e-17ca8d05b48f#acc.2I8HL9Gi" },
];
export const timeline = [
  ...certs.map((c) => [
    c.date,
    "Passed " + (c.name === "CPTS" ? "HTB" : "INE") + " " + c.name,
  ]),
  ["APR 2025", "Completed We Innovate / ITI offensive-security training"],
  ["JUL 2024", "Graduated B.Sc. Computer Engineering, Arab Academy for Science & Technology (AAST)"],
];
export const socials = [
  { name: "GitHub", url: "https://github.com/ZiadMo123" },
  { name: "LinkedIn", url: "https://www.linkedin.com/in/ziad-mohamad/" },
  {
    name: "Hack The Box",
    url: "https://profile.hackthebox.com/profile/019c39a5-c6d3-71b6-bba2-b32b365d1b80?utm_medium=copy_url",
  },
];
export async function published<C extends "notes" | "writeups">(name: C) {
  const posts = await getCollection(name);
  return posts
    .filter((p) => !p.data.draft && p.data.status !== "pending")
    .sort((a, b) => +b.data.date - +a.data.date);
}
export const categories = ["Active Directory", "Windows", "Linux", "Web"];
export function postInfo(p: CollectionEntry<"writeups">) {
  const terms = [p.data.category, p.data.os || "", ...p.data.tags].filter(
    Boolean,
  );
  return {
    title: p.data.title,
    summary: p.data.summary,
    url: href("writeups/" + p.id + "/"),
    terms: terms.map((t) => t.toLowerCase()),
    tags: p.data.tags,
    os: p.data.os || p.data.category,
    difficulty: p.data.difficulty,
  };
}
