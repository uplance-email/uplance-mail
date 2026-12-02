// Mirrors internal/jobs (public and admin DTOs). Timestamps are unix ms.

export const EMPLOYMENT_TYPES = ["full_time", "part_time", "contract", "internship", "volunteer"] as const;
export type EmploymentType = (typeof EMPLOYMENT_TYPES)[number];

export const WORKPLACES = ["onsite", "hybrid", "remote"] as const;
export type Workplace = (typeof WORKPLACES)[number];

export const POSTING_STATUSES = ["draft", "open", "closed"] as const;
export type PostingStatus = (typeof POSTING_STATUSES)[number];

export const APPLICATION_STATUSES = ["new", "reviewing", "rejected", "hired"] as const;
export type ApplicationStatus = (typeof APPLICATION_STATUSES)[number];

/** GET /api/public/jobs: one open posting. */
export type PublicPosting = {
  slug: string;
  title: string;
  team: string;
  location: string;
  employmentType: EmploymentType;
  workplace: Workplace;
  summary: string;
  publishedAt: number;
};

/** GET /api/public/jobs/{slug}. */
export type PublicPostingDetail = PublicPosting & { body: string };

/** POST /api/public/jobs/{slug}/apply. website is the honeypot (always sent, empty for people). */
export type ApplyInput = {
  name: string;
  email: string;
  links: string[];
  message: string;
  consent: boolean;
  website: string;
};

/**
 * The server's limits of an application (internal/jobs/apply.go, MaxName …)
 * and of a posting (internal/jobs/postings.go, MaxTitle …). Mirrored by
 * hand: change both together. Lengths in characters, links per application.
 */
export const APPLY_LIMITS = { name: 120, email: 254, links: 5, link: 500, message: 5000, note: 5000 } as const;
export const POSTING_LIMITS = { title: 200, team: 100, location: 100, summary: 300, body: 20000, slug: 80 } as const;

/** The most links an application may carry. */
export const MAX_LINKS = APPLY_LIMITS.links;

/** An http(s) URL, or null. Only these are ever rendered as links. */
export function httpUrl(raw: string): URL | null {
  try {
    const u = new URL(raw.trim());
    return u.protocol === "http:" || u.protocol === "https:" ? u : null;
  } catch {
    return null;
  }
}
