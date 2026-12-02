/** Operator data behind the legal pages (internal/legal, settings "legal.operator"). */
export type Operator = {
  name: string;
  representative: string;
  street: string;
  postalCode: string;
  city: string;
  country: string;
  email: string;
  phone: string;
  vatId: string;
  register: string;
  contentResponsible: string;
  privacyEmail: string;
  supervisoryAuthority: string;
  supervisoryAuthorityUrl: string;
};

/** GET /api/legal and /api/admin/legal. */
export type LegalInfo = {
  operator: Operator;
  /** Name, full address and email are filled in. */
  configured: boolean;
  updatedAt: string | null;
  /**
   * The mail server runs from memory only and the data sits on an encrypted volume
   * (server env UPLANCEMAIL_HOST_RAM_ONLY=1). Only then may the texts say so.
   */
  hostRamOnly: boolean;
  /**
   * Contacts and calendars are sealed (server setting dav.seal = 1, docs/E2EE.md stage D
   * phase 3). Only then may the texts call them sealed.
   */
  davSealed: boolean;
  /** The .onion name when this instance runs an onion service, else "" (server env). */
  onionHost: string;
  /** This page came through the onion service: operator is empty then (never served over Tor). */
  onion?: boolean;
  /** The clearnet site's origin, e.g. https://uplance.email: the legal pages' home on the onion host. */
  clearnetUrl?: string;
};

export const EMPTY_OPERATOR: Operator = {
  name: "", representative: "", street: "", postalCode: "", city: "", country: "", email: "", phone: "",
  vatId: "", register: "", contentResponsible: "", privacyEmail: "", supervisoryAuthority: "", supervisoryAuthorityUrl: "",
};

/** GET /api/legal/transparency (public). */
export type TransparencyInfo = {
  transparency: {
    /** "YYYY-MM-DD" of the last review, or "". */
    reviewedAt: string;
    canary: boolean;
    period: string;
    received: number;
    disclosed: number;
    note: string;
    /** security.txt Contact set here (address or https URL); "" = the environment's or security@<domain>. */
    securityContact?: string;
  };
  /** reviewedAt is set. */
  configured: boolean;
  /** reviewedAt is older than 100 days. */
  stale: boolean;
  updatedAt: string | null;
  /** E-mail address for security reports. */
  securityContact: string;
};
