import type { ReactNode } from "react";
import { SeasonDecor, SeasonGreeting } from "@/components/effects";
// The one feature import of the shell: the consumer-law links (§ 312k, § 356a BGB)
// must be under every public page, and every public card page is laid out here.
import { ContractLinks } from "@/features/contract/ContractLinks";
import { BRAND } from "@/lib/brand";
import { Brand } from "./Brand";

/** Signed-out pages (sign in, sign up, reset): the brand, then one card, centred. */
export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <main className="auth">
      <Brand />
      {children}
      <ContractLinks />
      <SeasonGreeting from={BRAND} />
    </main>
  );
}

/** The card on an auth page: a plain title, a line, then the form. */
export function AuthCard({ title, text, children }: { title: ReactNode; text?: ReactNode; children: ReactNode }) {
  return (
    <div className="panel auth-card">
      <SeasonDecor slot="card" />
      <div className="auth-head">
        <h1>{title}</h1>
        {text && <p>{text}</p>}
      </div>
      {children}
    </div>
  );
}
