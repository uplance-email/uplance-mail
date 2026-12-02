// The desktop app's way to its Rust side (Tauri v2 IPC), used only in the
// VITE_DESKTOP build. No @tauri-apps/api package: the few calls go straight
// to the IPC object Tauri puts into the page. In a browser it is absent and
// every call fails quietly.
//
// The Rust side (uplance-mail-desktop, src-tauri) owns the commands named
// here; its capabilities allow nothing else.

type Internals = {
  invoke: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
  transformCallback: (fn: (value: unknown) => void, once?: boolean) => number;
};

function internals(): Internals | null {
  return (window as unknown as { __TAURI_INTERNALS__?: Internals }).__TAURI_INTERNALS__ ?? null;
}

/** Calls a command of the Rust side. */
export function invoke<T = void>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const t = internals();
  if (!t) return Promise.reject(new Error("not in the desktop app"));
  return t.invoke(cmd, args) as Promise<T>;
}

/** Hears an event the Rust side emits; resolves with the unsubscribe. */
export async function listen<T>(event: string, fn: (payload: T) => void): Promise<() => void> {
  const t = internals();
  if (!t) return () => {};
  const handler = t.transformCallback(e => fn((e as { payload: T }).payload));
  const id = (await t.invoke("plugin:event|listen", { event, target: { kind: "Any" }, handler })) as number;
  return () => { void t.invoke("plugin:event|unlisten", { event, eventId: id }).catch(() => {}); };
}
