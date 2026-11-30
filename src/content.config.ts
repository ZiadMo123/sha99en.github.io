import { defineCollection, z, type SchemaContext } from "astro:content";
import { glob } from "astro/loaders";
const fields = ({ image }: SchemaContext) =>
  z.object({
    title: z.string(),
    date: z.coerce.date(),
    summary: z.string(),
    category: z.string(),
    tags: z.array(z.string()).default([]),
    os: z.enum(["Windows", "Linux", "Other"]).optional(),
    difficulty: z.string().optional(),
    status: z.enum(["retired", "allowed", "pending"]).default("pending"),
    draft: z.boolean().default(true),
    featured: z.boolean().default(false),
    cover: image().optional(),
    coverAlt: z.string().optional(),
    mitre: z.array(z.string()).optional(),
    attackPath: z.array(z.string()).optional(),
  });
const collection = (name: string) =>
  defineCollection({
    loader: glob({ pattern: "**/*.{md,mdx}", base: "./src/content/" + name }),
    schema: fields,
  });
export const collections = {
  writeups: collection("writeups"),
  notes: collection("notes"),
};
