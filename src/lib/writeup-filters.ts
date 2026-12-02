export const broadCategories = [
  "Windows", "Linux", "Active Directory", "Web", "AI Security",
  "Privilege Escalation", "Cryptography", "Reverse Engineering", "Forensics",
] as const;

export const difficulties = ["Easy", "Medium", "Hard", "Insane"] as const;

export function normalizeTerm(value: string) {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

const aliases: Record<string, string[]> = {
  "Active Directory": ["active directory", "ad", "bloodhound", "kerberos", "kerberoasting", "as rep roasting", "dcsync", "shadow credentials", "ad cs", "esc16", "rbcd", "ldap", "badsuccessor", "server operators"],
  Web: ["web", "web security", "sql injection", "sqli", "xss", "lfi", "rfi", "ssrf", "ssti", "xxe", "iis", "viewstate", "wordpress", "jenkins", "zoneminder", "motioneye", "api security", "arbitrary file read", "deserialization"],
  "AI Security": ["ai security", "ai", "mcp", "mcpjam", "ocr", "llm", "prompt injection", "machine learning"],
  "Privilege Escalation": ["privilege escalation", "privesc", "windows privileges", "server operators", "sedebugprivilege", "fail2ban", "badsuccessor", "dcsync", "rbcd", "esc16", "suid", "sudo"],
  Cryptography: ["cryptography", "crypto", "hmac", "prng", "predictable password generator", "weak encryption"],
  "Reverse Engineering": ["reverse engineering", "binary analysis", "binary exploitation", "decompilation", "pwn"],
  Forensics: ["forensics", "memory forensics", "volatility", "memory snapshot", "digital forensics"],
};

const includesPhrase = (haystack: string, needle: string) =>
  (` ${haystack} `).includes(` ${normalizeTerm(needle)} `);

export function classifyWriteup(post: { os: string; terms: string[]; summary: string; title: string }) {
  const terms = post.terms.map(normalizeTerm);
  const summary = normalizeTerm(post.summary);
  return broadCategories.filter((category) => {
    if (category === "Windows" || category === "Linux") {
      return normalizeTerm(post.os) === normalizeTerm(category);
    }
    if (terms.includes(normalizeTerm(category))) return true;
    return (aliases[category] || []).some((term) =>
      terms.includes(normalizeTerm(term)) || includesPhrase(summary, term),
    );
  });
}

export function matchesWriteup(post: { categories: string[]; search: string; difficulty: string }, category: string, query: string, difficulty: string) {
  return (category === "all" || post.categories.includes(category)) &&
    (difficulty === "all" || normalizeTerm(post.difficulty) === difficulty) &&
    normalizeTerm(query).split(/\s+/).every((term) => post.search.includes(term));
}

const tagLabels: Record<string, string> = {
  "active directory": "Active Directory", ad: "Active Directory", ads: "ADS",
  smb: "SMB", ldap: "LDAP", dns: "DNS", ssh: "SSH", iis: "IIS", ntfs: "NTFS",
};
Object.assign(tagLabels, {
  rbcd: "RBCD", hmac: "HMAC", prng: "PRNG", lfi: "LFI", xss: "XSS", mcp: "MCP", ocr: "OCR",
  "sql injection": "SQL Injection", sqli: "SQL Injection", jenkins: "Jenkins", groovy: "Groovy",
  keepass: "KeePass", "pass the hash": "Pass-the-Hash", kerberos: "Kerberos", kerberoasting: "Kerberoasting",
  dcsync: "DCSync", bloodhound: "BloodHound", "ad cs": "AD CS", esc16: "ESC16", winrm: "WinRM",
  winpeas: "WinPEAS", "as rep roasting": "AS-REP Roasting", "reverse engineering": "Reverse Engineering",
  fail2ban: "fail2ban", restic: "Restic", htb: "HTB", wordpress: "WordPress", viewstate: "ViewState",
});

export function displayTags(tags: string[]) {
  const seen = new Set<string>();
  return tags.flatMap((tag) => {
    const label = tagLabels[normalizeTerm(tag)] || tag.trim();
    const key = normalizeTerm(label);
    if (!key || seen.has(key)) return [];
    seen.add(key);
    return [label];
  });
}
