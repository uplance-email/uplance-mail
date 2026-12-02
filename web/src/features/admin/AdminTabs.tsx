// The open admin group's pages as a row of links above the page title (the
// sidebar has one entry per group; app/adminNav.ts is the map). Only the
// pages the viewer may open, nothing when that is a single page. Views inside
// a page stay below its title (underlined tabs, segmented pills), so the two
// levels never look alike. On a phone the row scrolls sideways inside itself
// (the page never does), with the open page in view and a fade at the edge
// that has more.

import { useLayoutEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router";
import { useUser } from "@/api";
import { adminGroupsFor, adminPageAt } from "@/app/adminNav";
import { useT } from "@/i18n";
import "./admin-tabs.css";

type Fade = "start" | "end" | "both";

export function AdminTabs() {
  const user = useUser();
  const { pathname } = useLocation();
  const t = useT();
  const list = useRef<HTMLUListElement>(null);
  const [fade, setFade] = useState<Fade>();
  const here = adminPageAt(pathname);
  const group = here ? adminGroupsFor(user).find(g => g.id === here.group.id) : undefined;
  const current = here?.page.href;

  useLayoutEffect(() => {
    const el = list.current;
    if (!el) return;
    const cur = el.querySelector<HTMLElement>("[aria-current]");
    if (cur && el.scrollWidth > el.clientWidth) el.scrollLeft = cur.offsetLeft - (el.clientWidth - cur.offsetWidth) / 2;
    const update = () => {
      const start = el.scrollLeft > 1;
      const end = el.scrollLeft < el.scrollWidth - el.clientWidth - 1;
      setFade(start && end ? "both" : start ? "start" : end ? "end" : undefined);
    };
    update();
    el.addEventListener("scroll", update, { passive: true });
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => { el.removeEventListener("scroll", update); ro.disconnect(); };
  }, [group?.id, current]);

  if (!group || group.pages.length < 2) return null;
  return (
    <nav className="adm-tabs" aria-label={t(group.label)}>
      <ul ref={list} data-fade={fade}>
        {group.pages.map(p => (
          <li key={p.href}>
            <Link to={p.href} aria-current={p.href === current ? "page" : undefined}>{t(p.label)}</Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}
