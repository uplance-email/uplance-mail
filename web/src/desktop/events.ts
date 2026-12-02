// The server's event stream in the desktop app. Its pages come from a custom
// URI scheme, whose answers cannot stream, so the Rust side holds GET
// /api/events (same session, reconnects with a backoff) and emits each event
// as "uplance:sse" {stream, type, data}. This class gives api/events.ts the
// part of EventSource it uses: named events, onerror, close().

import { accountSlot } from "@/api/account";
import { invoke, listen } from "./bridge";

type Frame = { stream: number; type: string; data: string };

/** Numbers the streams of this page, so frames of a closed one are dropped. */
let streams = 0;

export class DesktopEventSource extends EventTarget {
  onerror: ((ev: Event) => void) | null = null;
  private closed = false;
  private readonly stream = ++streams;
  private unlisten: (() => void) | null = null;

  constructor() {
    super();
    void this.open();
  }

  private async open(): Promise<void> {
    try {
      const un = await listen<Frame>("uplance:sse", f => {
        if (this.closed || f.stream !== this.stream) return;
        if (f.type === "error") this.onerror?.(new Event("error"));
        else this.dispatchEvent(new MessageEvent(f.type, { data: f.data }));
      });
      if (this.closed) { un(); return; }
      this.unlisten = un;
      await invoke("sse_open", { stream: this.stream, slot: accountSlot() });
      // Closed while opening: close() may have reached Rust first.
      if (this.closed) void invoke("sse_close", { stream: this.stream }).catch(() => {});
    } catch {
      if (!this.closed) this.onerror?.(new Event("error"));
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unlisten?.();
    void invoke("sse_close", { stream: this.stream }).catch(() => {});
  }
}
