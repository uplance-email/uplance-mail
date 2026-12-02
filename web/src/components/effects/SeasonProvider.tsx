import { createContext, useContext, useLayoutEffect, type ReactNode } from "react";
import { useLocation } from "react-router";
import { applyLook, resolveLook, useEffectsChoice, type Look } from "./season";

const SeasonContext = createContext<Look>("off");

/**
 * Works out the look (the ?season= preview, else the stored choice, else
 * today's season), puts it on <html data-season> for styles/seasons.css and
 * hands it to the decorations through useSeason().
 */
export function SeasonProvider({ children }: { children: ReactNode }) {
  const choice = useEffectsChoice();
  const { search } = useLocation();
  const look = resolveLook(choice, search);
  useLayoutEffect(() => applyLook(look), [look]);
  return <SeasonContext.Provider value={look}>{children}</SeasonContext.Provider>;
}

/** The look on screen: a season, or "off". */
export function useSeason(): Look {
  return useContext(SeasonContext);
}
