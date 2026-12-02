// Code splitting by route group. A group is one dynamic import (one chunk,
// e.g. everything under /admin); its pages are that module's exports. The
// route tables stay in the main bundle, the pages load on first visit:
//
//   const page = lazyGroup(() => import("./pages"));
//   { path: "/admin/users", element: admin(page("UsersPage")) }
//
// <LazyPages> (App.tsx) holds the Suspense fallback and the error screen for
// a chunk that fails to load (usually: a new version was deployed).

import { Component, createElement, Suspense, use, type ComponentType, type ReactNode } from "react";
import { useLocation } from "react-router";
import { AuthCard, AuthLayout } from "@/components/shell";
import { Button, Spinner } from "@/components/ui";
import { useT } from "@/i18n";

type AnyComponent = ComponentType<Record<string, never>>;

/** Returns page(name): an element for one export of the group's module. */
export function lazyGroup<M>(load: () => Promise<M>) {
  let mod: M | null = null;
  let pending: Promise<M> | null = null;
  const get = () => (pending ??= load().then(
    m => (mod = m),
    e => { pending = null; throw e; }, // let a later visit try again
  ));
  const cache = new Map<keyof M, AnyComponent>();
  return function page<K extends keyof M>(name: K): ReactNode {
    let C = cache.get(name);
    if (!C) {
      const Lazy = () => createElement((mod ?? use(get()))[name] as AnyComponent);
      Lazy.displayName = `Lazy(${String(name)})`;
      cache.set(name, (C = Lazy));
    }
    return createElement(C);
  };
}

/** While a group loads: the black page with a spinner in the middle (as while the session loads). */
export function PageLoading() {
  return <main className="auth"><Spinner large /></main>;
}

/** Suspense and an error screen around the routes. A failed chunk resets on the next navigation. */
export function LazyPages({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  return (
    <ChunkBoundary path={pathname}>
      <Suspense fallback={<PageLoading />}>{children}</Suspense>
    </ChunkBoundary>
  );
}

class ChunkBoundary extends Component<{ path: string; children: ReactNode }, { failed: boolean; path: string }> {
  state = { failed: false, path: this.props.path };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  static getDerivedStateFromProps(props: { path: string }, state: { failed: boolean; path: string }) {
    return props.path !== state.path ? { failed: false, path: props.path } : null;
  }
  render() {
    return this.state.failed ? <ChunkFailed /> : this.props.children;
  }
}

function ChunkFailed() {
  const t = useT();
  return (
    <AuthLayout>
      <AuthCard title={t("chunk.failed")} text={t("chunk.failedText")}>
        <Button variant="primary" block icon="refresh" onClick={() => window.location.reload()}>{t("action.reload")}</Button>
      </AuthCard>
    </AuthLayout>
  );
}
