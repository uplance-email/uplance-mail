// Mirrors the public consumer-law endpoints of internal/billing. Both answer
// the same whether or not the account (or a contract) exists, so the forms
// reveal nothing about other people's accounts.

/** POST /api/billing/cancellation (§ 312k BGB, no sign-in needed). */
export type CancellationRequest = {
  kind: "ordinary" | "extraordinary";
  /** Required for an extraordinary cancellation; "" otherwise. */
  reason: string;
  /** Account number or Uplance address. */
  identity: string;
  contract: string;
  /** "next_possible" or a day, "YYYY-MM-DD". */
  when: string;
  /** An extra address for the confirmation ("" for none); it always goes to the Uplance mailbox too. */
  confirmTo: string;
  lang: string;
};

export type CancellationReceipt = {
  reference: string;
  receivedAt: string;
  /** The full declaration as plain text (what was sent, with date and time). */
  declaration: string;
  /** When the contract ends: only for the signed-in owner of the account, else null. */
  endDate?: string | null;
};

/** POST /api/billing/withdrawal (§ 356a BGB, no sign-in needed). */
export type WithdrawalRequest = {
  /** Optional: accounts are anonymous. */
  name: string;
  identity: string;
  contract: string;
  confirmTo: string;
  lang: string;
};

export type WithdrawalReceipt = {
  reference: string;
  receivedAt: string;
  declaration: string;
  /** Only for the signed-in owner of the account, once processed. */
  refund?: null | { amount: number; currency: string };
};
