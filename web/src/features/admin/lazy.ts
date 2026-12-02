import { lazyGroup } from "@/app/lazy";

/** The admin pages: one chunk (pages.ts) for every /admin route. */
export const adminPage = lazyGroup(() => import("./pages"));
