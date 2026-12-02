import { useCallback, useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { api, errorMessage, isApiError, useServerEvents } from "@/api";
import { AppPage } from "@/app/AppPage";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, ButtonLink, ButtonRow, Checkbox, Dialog, EmptyState, Field, Input, PageTitle, Panel, PanelHead, Row, Rows, Select, Spinner, Textarea,
} from "@/components/ui";
import { onKeyringChange, requestUnlock } from "@/crypto/keys";
import { composeHref } from "@/features/mail/prefill";
import { cx } from "@/lib/cx";
import { wasmAvailable } from "@/lib/env";
import { ContactsBackendContext, contactsBackend, useContactsBackend, type ContactsBackend } from "./backend";
import { bookName, useT, type Key } from "./i18n";
import type { LoadProgress } from "./sealedStore";
import {
  emptyContact, type AddressBook, type Contact, type ContactFields, type DavInfo, type Duplicate, type Group, type PostalAddress, type TypedValue,
} from "./types";
import "./contacts.css";

/** A .vcf file the import takes (davcore.MaxVCardImportBytes, the server's limit). */
const MAX_VCF_BYTES = 20 << 20;

const PAGE = 200;

/** The contacts list with search, address books and groups, a detail panel, editing, photos, duplicates, vCard import and export.
    Sealed accounts read and write through the sealed store (backend.ts): decrypted in this tab, encrypted before they leave it. */
export function ContactsPage() {
  const [backend, setBackend] = useState<ContactsBackend | null>(null);
  const [modeError, setModeError] = useState<string | null>(null);
  const [keys, setKeys] = useState(0);
  useEffect(() => onKeyringChange(() => setKeys(n => n + 1)), []);
  useEffect(() => { contactsBackend().then(setBackend, e => setModeError(errorMessage(e))); }, []);
  const t = useT();
  if (!backend) {
    return (
      <AppPage title={t("nav.contacts")}>
        <PageTitle title={t("nav.contacts")} text={t("contacts.textLoading")} />
        {modeError ? <Alert tone="error">{modeError}</Alert> : <div className="btn-row"><Spinner /><span className="muted">{t("word.loading")}</span></div>}
      </AppPage>
    );
  }
  return (
    <ContactsBackendContext.Provider value={backend}>
      <Contacts key={keys} />
    </ContactsBackendContext.Provider>
  );
}

/** Decryption progress of the sealed store (null when idle). */
function useProgress(b: ContactsBackend): LoadProgress | null {
  const [p, setP] = useState<LoadProgress | null>(null);
  useEffect(() => b.onProgress(setP), [b]);
  return p;
}

function Contacts() {
  const backend = useContactsBackend();
  // Sealed contacts are read and written with davcore.wasm; without WebAssembly only a notice explains why.
  const noWasm = backend.sealed && !wasmAvailable();
  const progress = useProgress(backend);
  const toast = useToast();
  const confirm = useConfirm();
  const [books, setBooks] = useState<AddressBook[] | null>(null);
  const [bookId, setBookId] = useState<number | 0>(0);
  const [groups, setGroups] = useState<Group[]>([]);
  const [group, setGroup] = useState("");
  const [dups, setDups] = useState<Duplicate[]>([]);
  const [showDups, setShowDups] = useState(false);
  const [q, setQ] = useState("");
  const [items, setItems] = useState<Contact[] | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [edit, setEdit] = useState<Contact | "new" | null>(null);
  const [bookDialog, setBookDialog] = useState<AddressBook | "new" | null>(null);
  const [importing, setImporting] = useState(false);
  const [exporting, setExporting] = useState(false);
  // The sealed contacts need the tab's key, and this tab has none (yet).
  const [locked, setLocked] = useState(false);
  const [lockedCount, setLockedCount] = useState(0);
  const fileRef = useRef<HTMLInputElement>(null);
  const t = useT();

  const fail = useCallback((e: unknown) => {
    if (isApiError(e, "mailbox_locked")) setLocked(true);
    else setError(errorMessage(e));
  }, []);
  const loadBooks = useCallback(() => backend.books().then(b => { setBooks(b); setLockedCount(backend.locked()); }, fail), [backend, fail]);
  const loadMeta = useCallback(() => {
    void backend.groups().then(setGroups, () => {});
    void backend.duplicates().then(setDups, () => {});
  }, [backend]);

  // Each fresh list (new search, book, group, reload) is a new generation: an
  // older answer (a slower search, or "more" of the previous query) is dropped.
  const gen = useRef(0);
  const load = useCallback(async (cursor?: string) => {
    const mine = cursor ? gen.current : ++gen.current;
    try {
      const page = await backend.list({ q, bookId: bookId || undefined, group: group || undefined, cursor, limit: PAGE });
      if (mine !== gen.current) return;
      setItems(prev => (cursor && prev ? [...prev, ...page.items] : page.items));
      setNext(page.nextCursor);
      setError(null);
      setLocked(false);
    } catch (e) {
      if (mine === gen.current) fail(e);
    }
  }, [backend, q, bookId, group, fail]);

  const reloadAll = useCallback(() => { void load(); void loadBooks(); loadMeta(); }, [load, loadBooks, loadMeta]);

  useEffect(() => { void loadBooks(); loadMeta(); }, [loadBooks, loadMeta]);
  useEffect(() => {
    // The cursor belongs to the previous query: no "more" until the new list is in.
    gen.current++;
    setNext(null);
    const timer = setTimeout(() => { void load(); }, q ? 200 : 0);
    return () => clearTimeout(timer);
  }, [load, q]);
  // Changes from phones and other DAV clients show up without a reload (sealed: only what changed is fetched and decrypted).
  useServerEvents(() => { void backend.refresh().then(reloadAll, fail); }, ["dav.changed"]);
  const unlock = () => void requestUnlock().then(ok => { if (ok) { setLocked(false); setError(null); } });

  const remove = async (c: Contact) => {
    if (!(await confirm({ title: c.fullName ? t("contacts.deleteTitle", { name: c.fullName }) : t("contacts.deleteUnnamed"), body: t("contacts.deleteBody"), ok: t("action.delete") }))) return;
    try {
      await backend.remove(c);
      toast(t("contacts.deleted"));
      setEdit(null);
      if (selected === c.id) setSelected(null);
      reloadAll();
    } catch (e) { toast.error(e); }
  };

  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > MAX_VCF_BYTES) { toast(t("contacts.importTooBig"), "error"); return; }
    setImporting(true);
    try {
      const data = await file.text();
      const r = await backend.importVcf(bookId || undefined, data);
      toast(r.skipped
        ? t("contacts.importedSkipped", { created: r.created, updated: r.updated, skipped: r.skipped })
        : t("contacts.imported", { created: r.created, updated: r.updated }));
      reloadAll();
    } catch (err) { toast.error(err); } finally { setImporting(false); }
  };

  const merge = async (d: Duplicate) => {
    const keep = d.names[0] || d.email;
    if (!(await confirm({ title: t("dups.mergeTitle", { count: d.ids.length }), body: t("dups.mergeBody", { name: keep }), ok: t("dups.merge") }))) return;
    try {
      const c = await backend.merge(d.ids);
      toast(t("dups.merged"));
      setSelected(c.id);
      reloadAll();
    } catch (e) { toast.error(e); }
  };

  const currentBook = books?.find(b => b.id === bookId);
  const removeBook = async (b: AddressBook) => {
    if (!(await confirm({ title: t("contacts.deleteTitle", { name: bookName(b, t) }), body: t("book.deleteBody", { count: b.count }), ok: t("action.delete") }))) return;
    try {
      await backend.deleteBook(b);
      setBookId(0);
      toast(t("book.deleted"));
      reloadAll();
    } catch (e) { toast.error(e); }
  };

  const exportVcf = async () => {
    setExporting(true);
    try {
      const skipped = await backend.exportVcf(bookId || undefined);
      if (skipped) toast(t("sealed.exportSkipped", { count: skipped }));
    } catch (e) { toast.error(e); } finally { setExporting(false); }
  };

  const total = books?.reduce((n, b) => n + b.count, 0) ?? 0;
  const listed = items?.find(c => c.id === selected) ?? null;
  // A sealed list holds a shortened summary of a large card: the detail view
  // and the editor read the card itself (backend.details).
  const [full, setFull] = useState<Contact | null>(null);
  useEffect(() => {
    setFull(null);
    if (!listed || !backend.sealed) return;
    let live = true;
    void backend.details(listed).then(c => { if (live) setFull(c); }, () => {});
    return () => { live = false; };
  }, [listed, backend]);
  const current = full && listed && full.id === listed.id ? full : listed;
  const openEdit = (c: Contact) => {
    if (!backend.sealed || c === full) { setEdit(c); return; }
    void backend.details(c).then(setEdit, e => toast.error(e));
  };

  return (
    <AppPage title={t("nav.contacts")}>
      <PageTitle title={t("nav.contacts")} text={books ? t("contacts.count", { count: total }) : t("contacts.textLoading")}
        actions={<ButtonRow>
          <Button icon="upload" loading={importing} disabled={noWasm} onClick={() => fileRef.current?.click()}>{t("contacts.import")}</Button>
          <Button variant="ghost" loading={exporting} onClick={() => void exportVcf()}>{t("contacts.export")}</Button>
          <Button variant="primary" icon="plus" disabled={noWasm} onClick={() => setEdit("new")}>{t("contacts.new")}</Button>
        </ButtonRow>} />
      <input ref={fileRef} type="file" accept=".vcf,.vcard,text/vcard,text/x-vcard" hidden onChange={e => void onFile(e)} />
      {noWasm && <Alert tone="warn" icon="lock">{t("wasm.needed")}</Alert>}
      {locked && (
        <Alert icon="lock" stack>
          <div className="ct-dups-head">
            <span>{t("sealed.unlockText")}</span>
            <Button size="sm" variant="primary" icon="key" onClick={unlock}>{t("sealed.unlock")}</Button>
          </div>
        </Alert>
      )}
      {lockedCount > 0 && <Alert icon="lock">{t("sealed.locked", { count: lockedCount })}</Alert>}
      {dups.length > 0 && (
        <Alert icon="users" stack>
          <div className="ct-dups-head">
            <span>{t("dups.found", { count: dups.length })}</span>
            <Button size="sm" onClick={() => setShowDups(s => !s)}>{showDups ? t("dups.hide") : t("dups.show")}</Button>
          </div>
          {showDups && (
            <ul className="ct-dups">
              {dups.map(d => (
                <li key={d.email}>
                  <span><b>{d.email}</b><small className="muted">{d.names.filter(Boolean).join(" · ")}</small></span>
                  <Button size="sm" onClick={() => void merge(d)}>{t("dups.merge")}</Button>
                </li>
              ))}
            </ul>
          )}
        </Alert>
      )}
      <Panel>
        <div className="ct-toolbar">
          <Input className="ct-search" type="search" placeholder={t("contacts.searchPlaceholder")} value={q} onChange={e => setQ(e.target.value)} aria-label={t("contacts.searchLabel")} />
          {books && books.length > 1 && (
            <Select aria-label={t("book.label")} value={String(bookId)} onChange={e => setBookId(Number(e.target.value))}
              options={[{ value: "0", label: t("contacts.allBooks") }, ...books.map(b => ({ value: String(b.id), label: `${bookName(b, t)} (${b.count})` }))]} />
          )}
          <Button size="sm" icon="plus" onClick={() => setBookDialog("new")}>{t("book.label")}</Button>
          {currentBook && <>
            <Button square size="sm" icon="edit" aria-label={t("book.rename")} tooltip={t("action.rename")} onClick={() => setBookDialog(currentBook)} />
            <Button square size="sm" icon="trash" aria-label={t("book.delete")} tooltip={t("action.delete")} onClick={() => void removeBook(currentBook)} />
          </>}
        </div>
        {groups.length > 0 && (
          <div className="ct-groups" role="radiogroup" aria-label={t("groups.label")}>
            {[{ name: "", count: 0 }, ...groups].map(g => (
              <button key={g.name || "*"} type="button" role="radio" aria-checked={group === g.name} className={cx("ct-group", group === g.name && "is-on")}
                onClick={() => setGroup(g.name)}>
                {g.name || t("groups.all")}{g.name && <small>{g.count}</small>}
              </button>
            ))}
          </div>
        )}
        {error && <Alert tone="error">{error}</Alert>}
        <div className={cx("ct-split", current && "has-detail")}>
          <div className="ct-list">
            {!items ? !error && !locked && (
              <div className="btn-row" role="status">
                <Spinner />
                <span className="muted">{progress ? t("sealed.decrypting", { done: progress.done, total: progress.total }) : t("word.loading")}</span>
              </div>
            ) : items.length === 0 ? (
              q || group ? <EmptyState icon="search" title={t("contacts.noMatches")}>{t("contacts.nobodyMatches", { q: q || group })}</EmptyState> : (
                <EmptyState icon="users" title={t("contacts.empty")}
                  actions={<><Button size="sm" variant="primary" icon="plus" onClick={() => setEdit("new")}>{t("contacts.new")}</Button>
                    <Button size="sm" icon="upload" loading={importing} disabled={noWasm} onClick={() => fileRef.current?.click()}>{t("contacts.importVcard")}</Button></>}>
                  {t("contacts.emptyText")}
                </EmptyState>
              )
            ) : (
              <>
                <Rows>
                  {items.map(c => (
                    <Row key={c.id} leading={<ContactAvatar c={c} />} className={cx("ct-row", c.id === selected && "is-selected")}
                      onClick={() => setSelected(c.id)} tabIndex={0} onKeyDown={e => { if (e.key === "Enter") setSelected(c.id); }}
                      aria-current={c.id === selected || undefined}
                      title={c.fullName || <span className="muted">{t("contacts.noName")}</span>}
                      sub={[c.emails[0]?.value, c.phones[0]?.value, c.org].filter(Boolean).join(" · ") || undefined} />
                  ))}
                </Rows>
                {next && <div className="ct-more"><Button size="sm" onClick={() => void load(next)}>{t("contacts.showMore")}</Button></div>}
              </>
            )}
          </div>
          <div className="ct-detail">
            {current ? <ContactDetail c={current} onBack={() => setSelected(null)} onEdit={() => openEdit(current)} onDelete={() => void remove(current)} />
              : items && items.length > 0 && <p className="muted ct-detail-empty">{t("detail.empty")}</p>}
          </div>
        </div>
      </Panel>
      {books && books.length > 0 && <SyncPanel bookUrl={(currentBook ?? books[0]).url} />}
      {edit && books && (
        <ContactDialog contact={edit === "new" ? null : edit} books={books} groups={groups} defaultBook={bookId || books[0]?.id}
          onClose={() => setEdit(null)} onDelete={c => void remove(c)}
          onSaved={c => { setEdit(null); if (c) setSelected(c.id); reloadAll(); }} />
      )}
      {bookDialog && (
        <BookDialog book={bookDialog === "new" ? null : bookDialog} onClose={() => setBookDialog(null)}
          onSaved={id => { setBookDialog(null); if (id) setBookId(id); void loadBooks(); }} />
      )}
    </AppPage>
  );
}

// ---------------------------------------------------------------- photo

/** The contact's photo (embedded ones only), else the initial. Sealed: decrypted once the avatar is on screen. */
function ContactAvatar({ c, large }: { c: Contact; large?: boolean }) {
  const backend = useContactsBackend();
  const [broken, setBroken] = useState(false);
  const [src, setSrc] = useState<string | null>(null);
  const ref = useRef<HTMLSpanElement>(null);
  const direct = c.hasPhoto && !backend.sealed ? (backend.photo(c) as string) : null;
  useEffect(() => setBroken(false), [c.id, c.updatedAt]);
  useEffect(() => {
    setSrc(null);
    if (!c.hasPhoto || !backend.sealed) return;
    let live = true;
    const el = ref.current;
    const go = () => void Promise.resolve(backend.photo(c)).then(u => { if (live) setSrc(u); });
    if (!el || typeof IntersectionObserver === "undefined") { go(); return () => { live = false; }; }
    const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { io.disconnect(); go(); } }, { rootMargin: "200px" });
    io.observe(el);
    return () => { live = false; io.disconnect(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [c.id, c.updatedAt, c.hasPhoto, backend]);
  const url = direct ?? src;
  return (
    <span ref={ref} className={cx("avatar", large && "avatar-lg ct-avatar-xl")} aria-hidden="true">
      {c.hasPhoto && url && !broken ? <img src={url} alt="" loading="lazy" onError={() => setBroken(true)} /> : (c.fullName.trim().charAt(0) || "?")}
    </span>
  );
}

/** The largest photo file taken; it is shrunk to 256×256 anyway. */
const PHOTO_MAX_BYTES = 15 * 1024 * 1024;

/** shrink's answer for an image without pixel dimensions (an SVG without width and height). */
class NoPixelSize extends Error {}

/** Shrinks an image file to at most 256×256 JPEG (as a data: URL). */
async function shrink(file: File): Promise<string> {
  const url = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = rej; i.src = url; });
    if (!img.naturalWidth || !img.naturalHeight) throw new NoPixelSize();
    const size = 256;
    const side = Math.min(img.naturalWidth, img.naturalHeight);
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = Math.min(size, side);
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("canvas");
    ctx.drawImage(img, (img.naturalWidth - side) / 2, (img.naturalHeight - side) / 2, side, side, 0, 0, canvas.width, canvas.height);
    return canvas.toDataURL("image/jpeg", 0.85);
  } finally {
    URL.revokeObjectURL(url);
  }
}

// ---------------------------------------------------------------- detail

function ContactDetail({ c, onBack, onEdit, onDelete }: { c: Contact; onBack: () => void; onEdit: () => void; onDelete: () => void }) {
  const t = useT();
  const toast = useToast();
  const navigate = useNavigate();
  const copy = (s: string, msg = t("detail.copied")) => { void navigator.clipboard?.writeText(s).then(() => toast(msg), () => {}); };
  // The compose window opens with the address filled in (?compose=1&to=…).
  const sendMail = (email: string) => navigate(composeHref({ to: email }));
  const typeLabel = (x: string) => (TYPE_LABELS[x] ? t(TYPE_LABELS[x]) : x);
  const sub = [c.title, c.org].filter(Boolean).join(" · ");
  return (
    <article className="ct-card" aria-label={c.fullName}>
      <Button size="sm" variant="plain" icon="arrow-left" className="ct-back" onClick={onBack}>{t("detail.back")}</Button>
      <header className="ct-card-head">
        <ContactAvatar c={c} large />
        <div>
          <h2>{c.fullName || t("contacts.noName")}</h2>
          {sub && <p className="muted">{sub}</p>}
          {c.categories.length > 0 && <p className="ct-tags">{c.categories.map(g => <span key={g} className="chip">{g}</span>)}</p>}
        </div>
      </header>
      <ButtonRow>
        {c.emails[0] && <Button size="sm" variant="primary" icon="send" onClick={() => sendMail(c.emails[0].value)}>{t("detail.sendMail")}</Button>}
        <Button size="sm" icon="edit" onClick={onEdit}>{t("detail.edit")}</Button>
        <Button size="sm" square icon="trash" aria-label={t("action.delete")} tooltip={t("action.delete")} onClick={onDelete} />
      </ButtonRow>
      <dl className="ct-facts">
        {c.emails.map((e, i) => (
          <div key={"e" + i}>
            <dt>{t("contact.email")}{e.type && <small> · {typeLabel(e.type)}</small>}</dt>
            <dd>
              <span className="ct-val">{e.value}</span>
              <Button square size="sm" variant="plain" icon="send" aria-label={`${t("detail.sendMail")}: ${e.value}`} tooltip={t("detail.sendMail")} onClick={() => sendMail(e.value)} />
              <Button square size="sm" variant="plain" icon="copy" aria-label={t("action.copy")} tooltip={t("action.copy")} onClick={() => copy(e.value)} />
            </dd>
          </div>
        ))}
        {c.phones.map((p, i) => (
          <div key={"p" + i}>
            <dt>{t("contact.phone")}{p.type && <small> · {typeLabel(p.type)}</small>}</dt>
            <dd><a className="ct-val" href={`tel:${p.value.replace(/[^\d+*#]/g, "")}`} aria-label={`${t("detail.call")}: ${p.value}`}>{p.value}</a></dd>
          </div>
        ))}
        {c.addresses.map((a, i) => (
          <div key={"a" + i}>
            <dt>{t("contact.address")}{a.type && <small> · {typeLabel(a.type)}</small>}</dt>
            <dd><span className="ct-val ct-addr">{[a.street, [a.postalCode, a.city].filter(Boolean).join(" "), a.region, a.country].filter(Boolean).join("\n")}</span></dd>
          </div>
        ))}
        {c.birthday && <div><dt>{t("contact.birthday")}</dt><dd>{birthdayText(c.birthday, t)}</dd></div>}
        {c.urls.map((u, i) => (
          <div key={"u" + i}><dt>{t("contact.website")}</dt><dd>{/^https?:\/\//i.test(u) ? <a className="ct-val" href={u} target="_blank" rel="noopener noreferrer">{u}</a> : <span className="ct-val">{u}</span>}</dd></div>
        ))}
        {c.nickname && <div><dt>{t("contact.nickname")}</dt><dd>{c.nickname}</dd></div>}
        {c.note && <div><dt>{t("contact.notes")}</dt><dd className="ct-note">{c.note}</dd></div>}
      </dl>
    </article>
  );
}

// ---------------------------------------------------------------- editor

/** vCard TYPE values shown in their own words; other types show as they are. */
const TYPE_LABELS: Record<string, Key> = { home: "contact.type.home", work: "contact.type.work", cell: "contact.type.cell" };

function MultiValue({ label, values, onChange, types, inputType, placeholder, maxLength, error }: {
  label: string; values: TypedValue[]; onChange: (v: TypedValue[]) => void; types: string[]; inputType: string; placeholder: string;
  maxLength: number; error?: string;
}) {
  const t = useT();
  const set = (i: number, v: Partial<TypedValue>) => onChange(values.map((x, j) => (j === i ? { ...x, ...v } : x)));
  const rows = values.length ? values : [{ type: types[0], value: "" }];
  return (
    <Field label={label} hint={errorHint(error)}>
      <div className="stack" style={{ gap: ".5rem" }}>
        {rows.map((v, i) => (
          <div className="ct-multi" key={i}>
            <Select aria-label={t("contact.typeLabel", { label })} value={v.type} onChange={e => (values.length ? set(i, { type: e.target.value }) : onChange([{ ...v, type: e.target.value }]))}
              options={[...types, ...(v.type && !types.includes(v.type) ? [v.type] : [])].map(x => ({ value: x, label: TYPE_LABELS[x] ? t(TYPE_LABELS[x]) : x || t("contact.type.other") }))} />
            <Input type={inputType} placeholder={placeholder} value={v.value} aria-label={label} maxLength={maxLength} aria-invalid={!!error || undefined}
              onChange={e => (values.length ? set(i, { value: e.target.value }) : onChange([{ ...v, value: e.target.value }]))} />
            <Button square size="sm" icon="x" aria-label={t("action.remove")} tooltip={t("action.remove")} disabled={!values.length}
              onClick={() => onChange(values.filter((_, j) => j !== i))} />
          </div>
        ))}
        <div><Button size="sm" icon="plus" onClick={() => onChange([...rows, { type: types[0], value: "" }])}>{t("action.add")}</Button></div>
      </div>
    </Field>
  );
}

function Addresses({ values, onChange, error }: { values: PostalAddress[]; onChange: (v: PostalAddress[]) => void; error?: string }) {
  const t = useT();
  const set = (i: number, v: Partial<PostalAddress>) => onChange(values.map((x, j) => (j === i ? { ...x, ...v } : x)));
  return (
    <Field label={t("contact.address")} hint={errorHint(error)}>
      <div className="stack" style={{ gap: ".75rem" }}>
        {values.map((a, i) => (
          <fieldset className="ct-address" key={i}>
            <div className="ct-multi">
              <Select aria-label={t("contact.typeLabel", { label: t("contact.address") })} value={a.type} onChange={e => set(i, { type: e.target.value })}
                options={["home", "work", "", ...(a.type && !["home", "work", ""].includes(a.type) ? [a.type] : [])].map(x => ({ value: x, label: TYPE_LABELS[x] ? t(TYPE_LABELS[x]) : x || t("contact.type.other") }))} />
              <Input value={a.street} onChange={e => set(i, { street: e.target.value })} placeholder={t("contact.street")} aria-label={t("contact.street")} maxLength={MAX.text} />
              <Button square size="sm" icon="x" aria-label={t("action.remove")} tooltip={t("action.remove")} onClick={() => onChange(values.filter((_, j) => j !== i))} />
            </div>
            <div className="ct-addr-grid">
              <Input value={a.postalCode} onChange={e => set(i, { postalCode: e.target.value })} placeholder={t("contact.postalCode")} aria-label={t("contact.postalCode")} maxLength={MAX.text} />
              <Input value={a.city} onChange={e => set(i, { city: e.target.value })} placeholder={t("contact.city")} aria-label={t("contact.city")} maxLength={MAX.text} />
              <Input value={a.region} onChange={e => set(i, { region: e.target.value })} placeholder={t("contact.region")} aria-label={t("contact.region")} maxLength={MAX.text} />
              <Input value={a.country} onChange={e => set(i, { country: e.target.value })} placeholder={t("contact.country")} aria-label={t("contact.country")} maxLength={MAX.text} />
            </div>
          </fieldset>
        ))}
        <div><Button size="sm" icon="plus" onClick={() => onChange([...values, { type: "home", street: "", city: "", region: "", postalCode: "", country: "" }])}>{t("contact.addAddress")}</Button></div>
      </div>
    </Field>
  );
}

/** The server's limits (internal/dav/api.go maxContact*), in characters. */
const MAX = { text: 1000, email: 254, phone: 100, url: 2000, note: 10000 };

/** Server field errors shown under their own field (the others go on top). */
const SHOWN_AT_FIELD = ["fullName", "givenName", "familyName", "nickname", "org", "title", "emails", "phones", "addresses", "urls", "categories", "birthday", "note"];

function errorHint(msg?: string) {
  return msg ? <span className="ct-field-err" role="alert">{msg}</span> : undefined;
}

/** The server's field messages (internal/dav/api.go validate, English) in
    the user's language; an unknown one is shown as it is. */
function fieldMessage(msg: string, t: ReturnType<typeof useT>): string {
  const known: Array<[RegExp, (v: string) => string]> = [
    [/^At most (\d+) characters\.$/, n => t("err.maxChars", { n })],
    [/^At most (\d+) entries\.$/, n => t("err.maxEntries", { n })],
    [/^An email address has at most (\d+) characters\.$/, n => t("err.emailLong", { n })],
    [/^"(.*)" is not an email address\.$/, value => t("err.emailInvalid", { value })],
    [/^A phone number has at most (\d+) characters\.$/, n => t("err.phoneLong", { n })],
    [/^An address line has at most (\d+) characters\.$/, n => t("err.addressLong", { n })],
    [/^A URL has at most (\d+) characters\.$/, n => t("err.urlLong", { n })],
    [/^A group name has at most (\d+) characters\.$/, n => t("err.groupLong", { n })],
    [/^Enter a valid date/, () => t("err.birthday")],
    [/^Enter a name or an email address\.$/, () => t("err.nameOrEmail")],
    [/^The note is too long\.$/, () => t("err.noteLong")],
  ];
  for (const [re, say] of known) {
    const m = re.exec(msg);
    if (m) return say(m[1] ?? "");
  }
  return msg;
}

/** "Year unknown" ticked, nothing chosen yet. */
const NO_YEAR_EMPTY = "--00-00";

/** A birthday to show: "14. März 1990", or "14. März" without a year. */
function birthdayText(b: string, t: ReturnType<typeof useT>): string {
  if (/^\d{4}-\d{2}-\d{2}$/.test(b)) return t.date(b + "T12:00:00", "longDate");
  const m = /^--(\d{2})-(\d{2})$/.exec(b);
  return m ? t.date(new Date(2000, Number(m[1]) - 1, Number(m[2]), 12), { day: "numeric", month: "long" }) : b;
}

/** The birthday: a date, or day and month when the year is unknown (vCard --MM-DD). */
function Birthday({ value, onChange, error }: { value: string; onChange: (v: string) => void; error?: string }) {
  const t = useT();
  const full = /^\d{4}-\d{2}-\d{2}$/.test(value);
  const noYear = value.startsWith("--");
  const [mm, dd] = noYear ? value.slice(2).split("-") : ["00", "00"];
  const days = new Date(2000, Number(mm) || 1, 0).getDate(); // 2000: 29 February exists
  const pad = (n: number) => String(n).padStart(2, "0");
  const set = (m: string, d: string) => onChange(`--${m}-${Number(d) > new Date(2000, Number(m) || 1, 0).getDate() ? "00" : d}`);
  return (
    // Not a <Field> (a label): the checkbox has its own label inside.
    <div className="field ct-bday" role="group" aria-labelledby="ct-bday-label">
      <span className="label" id="ct-bday-label">{t("contact.birthday")}</span>
      {noYear ? (
        <div className="ct-bday-md">
          <Select aria-label={t("contact.day")} value={dd} onChange={e => set(mm, e.target.value)} aria-invalid={!!error || undefined}
            options={[{ value: "00", label: t("contact.day") }, ...Array.from({ length: days }, (_, i) => ({ value: pad(i + 1), label: String(i + 1) }))]} />
          <Select aria-label={t("contact.month")} value={mm} onChange={e => set(e.target.value, dd)} aria-invalid={!!error || undefined}
            options={[{ value: "00", label: t("contact.month") },
              ...Array.from({ length: 12 }, (_, i) => ({ value: pad(i + 1), label: t.date(new Date(2000, i, 1, 12), { month: "long" }) }))]} />
        </div>
      ) : (
        <Input type="date" aria-label={t("contact.birthday")} value={full ? value : ""} onChange={e => onChange(e.target.value)} aria-invalid={!!error || undefined} />
      )}
      <Checkbox label={t("contact.noYear")} checked={noYear}
        onChange={e => onChange(e.target.checked ? (full ? `--${value.slice(5)}` : NO_YEAR_EMPTY) : "")} />
      {error && <small className="hint">{errorHint(error)}</small>}
    </div>
  );
}

function ContactDialog({ contact, books, groups, defaultBook, onClose, onSaved, onDelete }: {
  contact: Contact | null; books: AddressBook[]; groups: Group[]; defaultBook: number; onClose: () => void; onSaved: (c?: Contact) => void; onDelete: (c: Contact) => void;
}) {
  const backend = useContactsBackend();
  const toast = useToast();
  const [f, setF] = useState<ContactFields>(() => (contact ? { ...contact } : emptyContact()));
  const [cats, setCats] = useState(() => (contact?.categories ?? []).join(", "));
  const [bookId, setBookId] = useState(contact?.bookId ?? defaultBook);
  const [photo, setPhoto] = useState<Contact | null>(contact);
  const [busy, setBusy] = useState(false);
  const [photoBusy, setPhotoBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [localErr, setLocalErr] = useState<string | undefined>(undefined);
  const photoRef = useRef<HTMLInputElement>(null);
  const up = (v: Partial<ContactFields>) => setF(prev => ({ ...prev, ...v }));
  const t = useT();

  async function save(e: FormEvent) {
    e.preventDefault();
    // "Year unknown" with only a day or only a month chosen.
    const bday = f.birthday === NO_YEAR_EMPTY ? "" : f.birthday;
    if (/^--(00-\d\d|\d\d-00)$/.test(bday)) { setLocalErr(t("contact.birthdayIncomplete")); return; }
    setLocalErr(undefined);
    setBusy(true);
    setErr(null);
    const categories = cats.split(",").map(s => s.trim()).filter(Boolean);
    const body = { ...f, birthday: bday, bookId, categories, emails: f.emails.filter(x => x.value.trim()), phones: f.phones.filter(x => x.value.trim()), urls: f.urls.filter(u => u.trim()),
      addresses: f.addresses.filter(a => [a.street, a.city, a.region, a.postalCode, a.country].some(s => s.trim())) };
    try {
      const saved = contact ? await backend.update(contact, body) : await backend.create(body);
      toast(contact ? t("contact.saved") : t("contact.added"));
      onSaved(saved);
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  }

  async function onPhoto(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || !contact) return;
    if (file.size > PHOTO_MAX_BYTES) { toast(t("contact.photoTooLarge", { max: 15 }), "error"); return; }
    // An SVG with a width and height would draw (and run nothing in a canvas),
    // but a vector image is no photo: refused, as one without a pixel size.
    if (file.type === "image/svg+xml" || /\.svgz?$/i.test(file.name)) { toast(t("contact.photoNoSize"), "error"); return; }
    setPhotoBusy(true);
    try {
      const data = await shrink(file).catch((err: unknown) => {
        throw new Error(err instanceof NoPixelSize ? t("contact.photoNoSize") : t("contact.photoUnreadable"));
      });
      setPhoto(await backend.setPhoto(photo ?? contact, data));
      toast(t("contact.photoSaved"));
    } catch (e2) { toast.error(e2); } finally { setPhotoBusy(false); }
  }
  async function removePhoto() {
    if (!contact) return;
    setPhotoBusy(true);
    try {
      setPhoto(await backend.removePhoto(photo ?? contact));
      toast(t("contact.photoRemoved"));
    } catch (e2) { toast.error(e2); } finally { setPhotoBusy(false); }
  }

  const fieldErr = (k: string) => {
    const m = (err as { fields?: Record<string, string> } | null)?.fields?.[k];
    return m ? fieldMessage(m, t) : undefined;
  };
  const fields = Object.keys((err as { fields?: Record<string, string> } | null)?.fields ?? {});
  const inv = (k: string) => (fieldErr(k) ? true : undefined);
  return (
    <Dialog open onClose={onClose} title={contact ? contact.fullName || t("contact.title") : t("contacts.new")} className="ct-dialog"
      actions={<>
        <Button onClick={onClose}>{t("action.cancel")}</Button>
        {contact && <Button variant="danger" icon="trash" onClick={() => onDelete(contact)}>{t("action.delete")}</Button>}
        <Button type="submit" form="ct-form" variant="primary" loading={busy}>{t("action.save")}</Button>
      </>}>
      <form id="ct-form" className="stack" tabIndex={-1} onSubmit={e => void save(e)}>
        {err && (fields.length === 0 || fields.some(k => !SHOWN_AT_FIELD.includes(k))) ? <Alert tone="error">{errorMessage(err)}</Alert> : null}
        <div className="ct-photo">
          {photo ? <ContactAvatar c={photo} large /> : <span className="avatar avatar-lg ct-avatar-xl" aria-hidden="true">{f.fullName.trim().charAt(0) || "?"}</span>}
          {contact ? (
            <div className="btn-row">
              <Button size="sm" icon="image" loading={photoBusy} onClick={() => photoRef.current?.click()}>{t("contact.photoUpload")}</Button>
              {photo?.hasPhoto && <Button size="sm" variant="plain" onClick={() => void removePhoto()} disabled={photoBusy}>{t("contact.photoRemove")}</Button>}
              <input ref={photoRef} type="file" accept="image/*" hidden onChange={e => void onPhoto(e)} />
            </div>
          ) : <p className="muted">{t("contact.photoAfterSave")}</p>}
        </div>
        <Field label={t("contact.name")} hint={errorHint(fieldErr("fullName"))}>
          <Input value={f.fullName} onChange={e => up({ fullName: e.target.value })} placeholder={t("contact.namePlaceholder")} data-autofocus
            maxLength={MAX.text} aria-invalid={inv("fullName")} />
        </Field>
        <div className="ct-pair">
          <Field label={t("contact.firstName")} hint={errorHint(fieldErr("givenName"))}>
            <Input value={f.givenName} onChange={e => up({ givenName: e.target.value })} maxLength={MAX.text} aria-invalid={inv("givenName")} />
          </Field>
          <Field label={t("contact.lastName")} hint={errorHint(fieldErr("familyName"))}>
            <Input value={f.familyName} onChange={e => up({ familyName: e.target.value })} maxLength={MAX.text} aria-invalid={inv("familyName")} />
          </Field>
        </div>
        <Field label={t("contact.nickname")} hint={errorHint(fieldErr("nickname"))}>
          <Input value={f.nickname} onChange={e => up({ nickname: e.target.value })} maxLength={MAX.text} aria-invalid={inv("nickname")} />
        </Field>
        <MultiValue label={t("contact.email")} values={f.emails} onChange={emails => up({ emails })} types={["home", "work", ""]} inputType="email" placeholder="name@example.com"
          maxLength={MAX.email} error={fieldErr("emails")} />
        <MultiValue label={t("contact.phone")} values={f.phones} onChange={phones => up({ phones })} types={["cell", "home", "work", ""]} inputType="tel" placeholder={t("contact.phonePlaceholder")}
          maxLength={MAX.phone} error={fieldErr("phones")} />
        <Addresses values={f.addresses} onChange={addresses => up({ addresses })} error={fieldErr("addresses")} />
        <div className="ct-pair">
          <Field label={t("contact.company")} hint={errorHint(fieldErr("org"))}>
            <Input value={f.org} onChange={e => up({ org: e.target.value })} maxLength={MAX.text} aria-invalid={inv("org")} />
          </Field>
          <Field label={t("contact.jobTitle")} hint={errorHint(fieldErr("title"))}>
            <Input value={f.title} onChange={e => up({ title: e.target.value })} maxLength={MAX.text} aria-invalid={inv("title")} />
          </Field>
        </div>
        <div className="ct-pair">
          <Birthday value={f.birthday} onChange={birthday => up({ birthday })} error={fieldErr("birthday") ?? localErr} />
          <Field label={t("contact.website")} hint={errorHint(fieldErr("urls"))}>
            <Input type="url" value={f.urls[0] ?? ""} onChange={e => up({ urls: [e.target.value, ...f.urls.slice(1)] })} placeholder="https://"
              maxLength={MAX.url} aria-invalid={inv("urls")} />
          </Field>
        </div>
        <Field label={t("contact.groups")} hint={errorHint(fieldErr("categories")) ?? t("contact.groupsHint")}>
          <Input value={cats} onChange={e => setCats(e.target.value)} placeholder={t("contact.groupsPlaceholder")} list="ct-group-names" aria-invalid={inv("categories")} />
          <datalist id="ct-group-names">{groups.map(g => <option key={g.name} value={g.name} />)}</datalist>
        </Field>
        <Field label={t("contact.notes")} hint={errorHint(fieldErr("note"))}>
          <Textarea rows={3} value={f.note} onChange={e => up({ note: e.target.value })} maxLength={MAX.note} aria-invalid={inv("note")} />
        </Field>
        {books.length > 1 && (
          <Field label={t("book.label")}>
            <Select value={String(bookId)} onChange={e => setBookId(Number(e.target.value))} options={books.map(b => ({ value: String(b.id), label: bookName(b, t) }))} />
          </Field>
        )}
      </form>
    </Dialog>
  );
}

function BookDialog({ book, onClose, onSaved }: { book: AddressBook | null; onClose: () => void; onSaved: (id?: number) => void }) {
  const backend = useContactsBackend();
  const toast = useToast();
  const t = useT();
  const shown = book ? bookName(book, t) : "";
  const [name, setName] = useState(shown);
  const [busy, setBusy] = useState(false);
  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      if (book) {
        await backend.renameBook(book, name.trim() === shown ? book.displayName : name.trim());
        onSaved();
      } else {
        const b = await backend.createBook(name.trim());
        onSaved(b.id);
      }
      toast(book ? t("book.renamed") : t("book.created"));
    } catch (e2) { toast.error(e2); } finally { setBusy(false); }
  }
  return (
    <Dialog open onClose={onClose} title={book ? t("book.rename") : t("book.new")}
      actions={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button type="submit" form="ct-book" variant="primary" loading={busy} disabled={!name.trim()}>{t("action.save")}</Button></>}>
      <form id="ct-book" onSubmit={e => void save(e)}>
        <Field label={t("contact.name")}><Input value={name} onChange={e => setName(e.target.value)} data-autofocus maxLength={200} /></Field>
      </form>
    </Dialog>
  );
}

// ---------------------------------------------------------------- sync

function SyncPanel({ bookUrl }: { bookUrl: string }) {
  const t = useT();
  const toast = useToast();
  const [info, setInfo] = useState<DavInfo | null>(null);
  useEffect(() => { api.get<DavInfo>("/api/contacts/dav").then(setInfo, () => setInfo(null)); }, []);
  const copy = (s: string) => { void navigator.clipboard?.writeText(s).then(() => toast(t("detail.copied")), () => {}); };
  const row = (label: string, v: string) => (
    <div className="ct-sync-row" key={label}>
      <span className="muted">{label}</span>
      <code>{v}</code>
      <Button square size="sm" variant="plain" icon="copy" aria-label={`${label}: ${t("action.copy")}`} tooltip={t("action.copy")} onClick={() => copy(v)} />
    </div>
  );
  return (
    <Panel>
      <PanelHead title={t("contacts.syncTitle")} icon="phone" />
      <p className="muted">{t("contacts.syncCardText")}</p>
      {info && row(t("contacts.syncServer"), info.server)}
      {info && row(t("contacts.syncHome"), info.carddavUrl)}
      {row(t("contacts.syncBook"), bookUrl)}
      {info && row(t("contacts.syncUser"), info.username)}
      <p><ButtonLink size="sm" icon="key" to="/settings/security">{t("contacts.syncAppPw")}</ButtonLink></p>
    </Panel>
  );
}
