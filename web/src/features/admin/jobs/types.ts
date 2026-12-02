// Mirrors internal/jobs (admin DTOs, /api/admin/jobs*). Timestamps are unix ms.

import type { ApplicationStatus, EmploymentType, PostingStatus, Workplace } from "@/features/jobs/types";

export type AdminPosting = {
  id: number;
  slug: string;
  title: string;
  team: string;
  location: string;
  employmentType: EmploymentType;
  workplace: Workplace;
  summary: string;
  /** Present on GET /api/admin/jobs/{id}; may be left out of the list. */
  body?: string;
  status: PostingStatus;
  /** 0 or missing while it was never open. */
  publishedAt?: number | null;
  createdAt: number;
  updatedAt: number;
  applications: { total: number; new: number };
};

/** POST /api/admin/jobs and PUT /api/admin/jobs/{id}. An empty slug lets the server make one from the title. */
export type PostingInput = {
  title: string;
  slug: string;
  team: string;
  location: string;
  employmentType: EmploymentType;
  workplace: Workplace;
  summary: string;
  body: string;
  status: PostingStatus;
};

export type Application = {
  id: number;
  postingId: number;
  name: string;
  email: string;
  links: string[];
  message: string;
  status: ApplicationStatus;
  note: string;
  createdAt: number;
  updatedAt: number;
};
