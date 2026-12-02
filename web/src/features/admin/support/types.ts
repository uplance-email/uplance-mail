// Mirrors internal/support (api.go): the team's view of tickets.

import type { TicketStatus } from "@/features/help/types";

export type { FAQ, TicketStatus } from "@/features/help/types";

export type Person = { id: number; email: string; name: string };

export type Ticket = {
  id: number;
  subject: string;
  status: TicketStatus;
  category: string;
  /** 1 = high (a notice of illegal content): leads the open list. */
  priority: number;
  /** "" for an anonymous notice. */
  requesterEmail: string;
  requesterName: string;
  /** Replies go here instead of requesterEmail (a verified sender's Reply-To). */
  replyTo?: string;
  assignee: Person | null;
  tags: string[];
  unread: boolean;
  source: "mail" | "app";
  supportAddress: string;
  createdAt: string;
  updatedAt: string;
};

export type Filter = "open" | "waiting" | "solved" | "mine" | "unread" | "all" | "spam";
export type Counts = Record<"open" | "waiting" | "solved" | "spam" | "mine" | "unread", number>;

export type TicketList = { items: Ticket[]; nextCursor: string | null; counts: Counts };

export type Attachment = { id: number; filename: string; contentType: string; size: number };

export type Message = {
  id: number;
  kind: "customer" | "staff" | "note" | "system";
  author: Person | null;
  fromEmail: string;
  fromName: string;
  text: string;
  html: string;
  /** false: customer mail whose From could not be authenticated (may be forged). */
  verified: boolean;
  createdAt: string;
  attachments: Attachment[];
};

export type Customer = { email: string; name: string; user: Person | null; tickets: number };

export type TicketDetail = { ticket: Ticket; messages: Message[]; customer: Customer };

export type Snippet = { id: number; title: string; body: string; updatedAt: string };

export type SupportSettings = {
  addresses: string[];
  configured: boolean;
  effective: string[];
  /** Display name of replies; the default when none is saved. */
  fromName: string;
  discord: boolean;
  telegram: boolean;
};
