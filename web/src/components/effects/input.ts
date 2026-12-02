// What the season backdrops (the 3D engine and the 2D canvases) share about
// the page: whether a click landed on bare background, and whether a page
// covers the backdrop entirely. Small on purpose: the 2D path imports it
// without pulling in three.js.

/** Elements a click on which is meant for the app, never for the backdrop. */
const CONTROLS = "a,button,input,select,textarea,label,summary,details,option,iframe,video,audio,dialog,[contenteditable],[tabindex],"
  + "[role=button],[role=link],[role=menuitem],[role=tab],[role=checkbox],[role=radio],[role=switch],[role=option],[role=slider],"
  + "[role=textbox],[role=dialog],[role=menu],[role=listbox],[role=grid]";

function opaque(el: Element): boolean {
  const bg = getComputedStyle(el).backgroundColor.replace(/^color\(\S+/, "");
  const n = bg.match(/[\d.]+/g);
  return !!n && n.length >= 3 && (n.length < 4 || parseFloat(n[3]) > 0.5);
}

/** True if the click hit bare page background: not a control, not text, not inside a panel or card. */
export function onBackground(t: EventTarget | null): boolean {
  if (!(t instanceof Element) || t.closest(CONTROLS)) return false;
  if (getSelection()?.isCollapsed === false) return false;
  if (Array.from(t.childNodes).some(n => n.nodeType === Node.TEXT_NODE && n.textContent?.trim())) return false;
  for (let el: Element | null = t; el && el !== document.body && el !== document.documentElement; el = el.parentElement) {
    if (opaque(el)) return false;
  }
  return true;
}

/** Pages that paint over the whole backdrop (the homepage has its own stage). */
export const covered = () => !!document.querySelector(".home, [data-fx-cover]");
