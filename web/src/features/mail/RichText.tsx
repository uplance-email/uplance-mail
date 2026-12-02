import { useEffect, useRef, useState, type ClipboardEvent, type DragEvent, type FormEvent, type RefObject } from "react";
import { Button, Dialog, Field, Input } from "@/components/ui";
import { trustedQuoteHtml } from "@/crypto/sanitize";
import { dom } from "@/lib/tt";
import { useT } from "./i18n";
import "./mail-client.css";

/** Runs a formatting command in a contenteditable (the compose editor's toolbar). */
function exec(editor: RefObject<HTMLDivElement | null>, cmd: string, value?: string) {
  editor.current?.focus();
  document.execCommand(cmd, false, value);
}

/**
 * The formatting buttons of the compose editor: bold, italic, link, lists,
 * clear formatting. Shared by Compose and the signature editor in Settings.
 */
export function FormatButtons({ editor, onChange }: { editor: RefObject<HTMLDivElement | null>; onChange: () => void }) {
  const t = useT();
  const run = (cmd: string, value?: string) => { exec(editor, cmd, value); onChange(); };
  // The link's address in the app's own dialog (never window.prompt); the
  // editor's selection is kept meanwhile and put back before the link is made.
  const [linkOpen, setLinkOpen] = useState(false);
  const [url, setUrl] = useState("https://");
  const saved = useRef<Range | null>(null);
  const link = () => {
    const sel = getSelection();
    saved.current = sel && sel.rangeCount > 0 ? sel.getRangeAt(0).cloneRange() : null;
    setUrl("https://");
    setLinkOpen(true);
  };
  const addLink = (e: FormEvent) => {
    e.preventDefault();
    setLinkOpen(false);
    const u = url.trim();
    if (!/^(https?:\/\/|mailto:)/i.test(u)) return;
    editor.current?.focus();
    if (saved.current) {
      getSelection()?.removeAllRanges();
      getSelection()?.addRange(saved.current);
    }
    run("createLink", u);
  };
  const keep = (e: { preventDefault: () => void }) => e.preventDefault(); // keep the selection in the editor
  return (
    <>
      <Button size="sm" variant="plain" square icon="bold" aria-label={t("format.bold")} tooltip={t("format.boldTip")} onMouseDown={keep} onClick={() => run("bold")} />
      <Button size="sm" variant="plain" square icon="italic" aria-label={t("format.italic")} tooltip={t("format.italicTip")} onMouseDown={keep} onClick={() => run("italic")} />
      <Button size="sm" variant="plain" square icon="link" aria-label={t("format.link")} tooltip={t("format.link")} onMouseDown={keep} onClick={link} />
      <Button size="sm" variant="plain" square icon="list-bullets" aria-label={t("format.bullets")} tooltip={t("format.bullets")} onMouseDown={keep} onClick={() => run("insertUnorderedList")} />
      <Button size="sm" variant="plain" square icon="list-ordered" aria-label={t("format.numbers")} tooltip={t("format.numbers")} onMouseDown={keep} onClick={() => run("insertOrderedList")} />
      <Button size="sm" variant="plain" square icon="remove-formatting" aria-label={t("format.clear")} tooltip={t("format.clear")} onMouseDown={keep} onClick={() => run("removeFormat")} />
      <Dialog open={linkOpen} onClose={() => setLinkOpen(false)} title={t("format.link")}>
        <form className="stack" onSubmit={addLink}>
          <Field label={t("format.linkPrompt")}>
            <Input type="url" autoFocus value={url} onChange={e => setUrl(e.target.value)} />
          </Field>
          <div className="btn-row">
            <Button onClick={() => setLinkOpen(false)}>{t("action.cancel")}</Button>
            <Button type="submit" variant="primary" disabled={!/^(https?:\/\/.+|mailto:.+)/i.test(url.trim())}>{t("format.link")}</Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}

/** Inserts HTML from outside at the caret, through the strict profile. */
function insertSafe(html: string) {
  document.execCommand("insertHTML", false, dom(trustedQuoteHtml(html)));
}

/** A drag that started in this document (moving text inside an editor): left to the browser. */
let ownDrag = false;

/**
 * Paste and drop handlers for a contenteditable: HTML from the clipboard or
 * another page goes in through the strict profile (sanitizeQuoteHtml), never
 * as the browser would insert it, because the editor is part of the app's own
 * document. Plain text and files are left to the browser and the caller.
 */
export const safeEditorProps = {
  onPaste(e: ClipboardEvent<HTMLElement>) {
    const html = e.clipboardData.getData("text/html");
    if (!html) return;
    e.preventDefault();
    insertSafe(html);
  },
  onDragStart() { ownDrag = true; },
  onDragEnd() { ownDrag = false; },
  onDrop(e: DragEvent<HTMLElement>) {
    if (ownDrag || e.defaultPrevented || e.dataTransfer.files.length) return;
    const html = e.dataTransfer.getData("text/html");
    if (!html) return;
    e.preventDefault();
    // Put the caret where the HTML was dropped.
    const doc = document as Document & { caretPositionFromPoint?: (x: number, y: number) => { offsetNode: Node; offset: number } | null };
    let r: Range | null = null;
    if (doc.caretPositionFromPoint) {
      const p = doc.caretPositionFromPoint(e.clientX, e.clientY);
      if (p) {
        r = document.createRange();
        r.setStart(p.offsetNode, p.offset);
      }
    } else r = document.caretRangeFromPoint?.(e.clientX, e.clientY) ?? null;
    if (r && e.currentTarget.contains(r.startContainer)) {
      getSelection()?.removeAllRanges();
      getSelection()?.addRange(r);
    } else e.currentTarget.focus();
    insertSafe(html);
  },
};

/** Pasted or dropped images have no place in a signature (the server drops them too). */
function stripImages(el: HTMLElement): boolean {
  const imgs = el.querySelectorAll("img, picture, video, iframe, object");
  imgs.forEach(i => i.remove());
  return imgs.length > 0;
}

/**
 * A small rich-text field (the compose editor in a box), for signatures.
 * Uncontrolled: value is read on mount; onChange gets the HTML.
 */
export function RichTextField({ value, onChange, label, placeholder }: {
  value: string;
  onChange: (html: string) => void;
  label: string;
  placeholder?: string;
}) {
  const t = useT();
  const editor = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (editor.current) editor.current.innerHTML = dom(trustedQuoteHtml(value));
    // only on mount: the contenteditable keeps its own DOM afterwards
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const changed = () => {
    const el = editor.current;
    if (!el) return;
    stripImages(el);
    onChange(el.innerHTML);
  };
  return (
    <div className="mc-richfield">
      <div className="mc-tools" role="toolbar" aria-label={t("compose.formatting")}>
        <FormatButtons editor={editor} onChange={changed} />
      </div>
      <div
        ref={editor}
        className="mc-editor"
        contentEditable
        suppressContentEditableWarning
        role="textbox"
        aria-multiline="true"
        aria-label={label}
        data-placeholder={placeholder}
        onInput={changed}
        {...safeEditorProps}
        onDrop={e => {
          if (e.dataTransfer.files.length) e.preventDefault();
          else safeEditorProps.onDrop(e);
        }}
      />
    </div>
  );
}
