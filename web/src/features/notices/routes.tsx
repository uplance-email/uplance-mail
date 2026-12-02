// Feature: notices — decisions about the account with their reasons
// (statements of reasons, DSA Art. 17) and held outgoing mail (allow a
// review or withdraw). Backend: internal/notices (/api/notices*),
// internal/outbound (/api/outbound/held*). Path: /notices (signed in); the
// banner (NoticesBanner) is rendered by AppPage.

import type { RouteObject } from "react-router";
import { RequireAuth } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const noticesRoutes: RouteObject[] = [
  { path: "/notices", element: <RequireAuth>{page("NoticesPage")}</RequireAuth> },
  { path: "/mitteilungen", element: <RequireAuth>{page("NoticesPage")}</RequireAuth> },
];
