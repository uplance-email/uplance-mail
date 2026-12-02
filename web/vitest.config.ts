// Vitest: `npm test` (once) or `npx vitest` (watch). Reuses vite.config.ts
// (the "@/" alias, the React plugin; its own plugins only act on builds).
// Tests sit next to the code as *.test.ts and run on jsdom, so DOMPurify,
// DOMParser and localStorage are there.

import { defineConfig, mergeConfig } from "vitest/config";
import viteConfig from "./vite.config.ts";

export default mergeConfig(viteConfig, defineConfig({
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    restoreMocks: true,
    unstubGlobals: true,
  },
}));
