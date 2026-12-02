// Mirrors internal/support (api.go): the public FAQ, the requester's tickets.

export type FAQ = {
  id: number;
  position: number;
  titleDe: string;
  bodyDe: string;
  titleEn: string;
  bodyEn: string;
  updatedAt: string;
};

export type PublicSupport = { faq: FAQ[]; address: string };

export type SupportMe = { staff: boolean; address: string; categories: string[] };

export type TicketStatus = "open" | "waiting" | "solved" | "spam";

export type MyTicket = {
  id: number;
  subject: string;
  status: TicketStatus;
  category: string;
  unread: boolean;
  createdAt: string;
  updatedAt: string;
};

export type MyMessage = { id: number; kind: "customer" | "staff"; text: string; createdAt: string };

export type MyTicketDetail = { ticket: MyTicket; messages: MyMessage[] };

export const CATEGORIES = ["account", "mail", "domains", "security", "illegal_content", "other"] as const;
export type Category = (typeof CATEGORIES)[number];
