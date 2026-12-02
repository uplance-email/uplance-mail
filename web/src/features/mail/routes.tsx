// Feature: mail — the mail client (folders, list, reading, compose, search).
// Owner: the mail agent (backend: internal/webmail). App.tsx only imports
// `mailRoutes`. One route for everything under /mail so the client keeps its
// state while the path changes:
//
//   /mail, /mail/<inbox|sent|drafts|archive|junk|trash|folder id>[/<message id>]
//   /mail/search[/<message id>]?q=<words, from:, to:, subject:, has:attachment, is:unread>
//
// The pages load on first visit (pages.ts is the chunk; see app/lazy.tsx).

import type { RouteObject } from "react-router";
import { RequireAuth } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const mailRoutes: RouteObject[] = [
  { path: "/mail/*", element: <RequireAuth>{page("MailPage")}</RequireAuth> },
];
