// Feature: home — the public homepage with the 3D scene (three.js, loaded
// on this page only). Backend: internal/publicstats (GET /api/public/stats)
// and internal/homecontent (GET /api/public/home; edited on /admin/home).
// Paths: "/" and "/home" show it to everyone; signed-in visitors get a button
// to their mailbox instead of sign-up / sign-in. "/status" is the public
// status page (internal/news, GET /api/public/status). App.tsx only imports `homeRoutes`.

import { Navigate, type RouteObject } from "react-router";
import { HOME_PATH } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./HomePage"));
const statusPage = lazyGroup(() => import("./StatusPage"));

export const homeRoutes: RouteObject[] = [
  // The desktop app (VITE_DESKTOP build) opens on the mailbox (or the sign-in page), not the homepage.
  { path: "/", element: import.meta.env.VITE_DESKTOP === "1" ? <Navigate to={HOME_PATH} replace /> : page("HomePage") },
  { path: "/home", element: page("HomePage") },
  { path: "/status", element: statusPage("StatusPage") },
];
