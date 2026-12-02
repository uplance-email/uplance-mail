// The compose autocomplete's view of the sealed contacts (backend.ts
// sealedSuggestions). The first query starts decrypting the summaries and
// waits only briefly; with many contacts it answers before they are there
// (pending). When that load ends, the gate tells every waiting input, which
// asks again: the suggestions then appear without another keystroke.

/** What the gate needs of the store (SealedContacts). */
export type SuggestStore = {
  readonly hasSummaries: boolean;
  suggestions(q: string, limit?: number): Array<{ name: string; email: string }>;
};

export class SuggestGate {
  private listeners = new Set<() => void>();
  private watched: Promise<void> | null = null;

  /** Calls fn when a load of the summaries this gate started or joined has ended. */
  onReady(fn: () => void): () => void {
    this.listeners.add(fn);
    return () => { this.listeners.delete(fn); };
  }

  private ready() {
    for (const fn of [...this.listeners]) fn();
  }

  /**
   * The suggestions for q. load() starts the summaries' load or returns the
   * one in flight; it is awaited at most waitMs. pending: the summaries are
   * not all there yet (onReady follows).
   */
  async suggest(store: SuggestStore, load: () => Promise<void>, q: string, limit: number, waitMs: number):
    Promise<{ items: Array<{ name: string; email: string }>; pending: boolean }> {
    let failed = false;
    if (!store.hasSummaries) {
      const p = load();
      if (p !== this.watched) {
        this.watched = p;
        // Only a load that worked calls the inputs back (a failing one would loop).
        p.then(() => { if (this.watched === p) this.watched = null; this.ready(); }, () => { if (this.watched === p) this.watched = null; });
      }
      await Promise.race([p.then(() => {}, () => { failed = true; }), new Promise(r => setTimeout(r, waitMs))]);
    }
    return { items: store.suggestions(q, limit), pending: !store.hasSummaries && !failed };
  }
}
