import { useEffect, useId, useRef, useState, type ClipboardEvent, type KeyboardEvent } from "react";
import { Icon } from "@/components/ui";
import { mailApi } from "./api";
import { useT } from "./i18n";
import type { Address } from "./types";
import { addressName, formatAddress, isEmail, parseAddress } from "./util";
import { isInternational } from "./eai";

/** Recipients as chips, with autocomplete from people the user has mailed with. */
export function RecipientInput({ id, value, onChange, label, autoFocus }: {
  id: string;
  value: Address[];
  onChange: (v: Address[]) => void;
  label: string;
  autoFocus?: boolean;
}) {
  const t = useT();
  const [text, setText] = useState("");
  const [suggest, setSuggest] = useState<Address[]>([]);
  const [active, setActive] = useState(0);
  // Sealed contacts still being decrypted (the first query with many of
  // them); ready is bumped when they are there, and the query runs again.
  const [pending, setPending] = useState(false);
  const [ready, setReady] = useState(0);
  useEffect(() => mailApi.onContactsReady(() => setReady(n => n + 1)), []);
  const listId = useId();
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const q = text.trim();
    if (q.length < 1) { setSuggest([]); setPending(false); return; }
    const ctl = new AbortController();
    const timer = setTimeout(() => {
      mailApi.contacts(q, ctl.signal).then(({ items, pending: wait }) => {
        const have = new Set(value.map(a => a.email.toLowerCase()));
        setSuggest(items.filter(a => !have.has(a.email.toLowerCase())));
        setPending(wait);
        setActive(0);
      }).catch(() => {});
    }, 150);
    return () => { clearTimeout(timer); ctl.abort(); };
  }, [text, value, ready]);

  const add = (list: Address[]) => {
    const have = new Set(value.map(a => a.email.toLowerCase()));
    const fresh = list.filter(a => a.email && !have.has(a.email.toLowerCase()) && have.add(a.email.toLowerCase()));
    if (fresh.length) onChange([...value, ...fresh]);
    setText("");
    setSuggest([]);
  };

  const commit = () => {
    const parts = text.split(/[,;\n]+/).map(parseAddress).filter((a): a is Address => a !== null);
    if (parts.length) add(parts);
  };

  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (suggest.length && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      setActive(i => (i + (e.key === "ArrowDown" ? 1 : suggest.length - 1)) % suggest.length);
    } else if (e.key === "Enter" || e.key === "Tab" || e.key === "," || e.key === ";") {
      if (suggest.length && (e.key === "Enter" || e.key === "Tab")) {
        e.preventDefault();
        add([suggest[active]]);
      } else if (text.trim()) {
        e.preventDefault();
        commit();
      }
    } else if (e.key === "Escape" && suggest.length) {
      e.stopPropagation();
      setSuggest([]);
    } else if (e.key === "Backspace" && !text && value.length) {
      onChange(value.slice(0, -1));
    }
  };

  const onPaste = (e: ClipboardEvent<HTMLInputElement>) => {
    const data = e.clipboardData.getData("text");
    if (/[,;\n]/.test(data)) {
      e.preventDefault();
      add(data.split(/[,;\n]+/).map(parseAddress).filter((a): a is Address => a !== null));
    }
  };

  return (
    <div className="mc-chips" onClick={() => input.current?.focus()}>
      {value.map(a => {
        // An international address is valid but cannot be sent to yet (eai.ts).
        const intl = isEmail(a.email) && isInternational(a.email);
        return (
          <span key={a.email} className={"mc-chip" + (isEmail(a.email) && !intl ? "" : " is-bad")}
            title={intl ? `${formatAddress(a)} – ${t("compose.intlChip")}` : formatAddress(a)}>
            <span>{addressName(a)}</span>
            <button type="button" aria-label={t("compose.remove", { name: a.email })} onClick={() => onChange(value.filter(x => x !== a))}><Icon name="x" /></button>
          </span>
        );
      })}
      <input
        ref={input}
        id={id}
        value={text}
        autoFocus={autoFocus}
        autoComplete="off"
        spellCheck={false}
        aria-label={label}
        role="combobox"
        aria-expanded={suggest.length > 0}
        aria-controls={listId}
        aria-activedescendant={suggest.length ? `${listId}-${active}` : undefined}
        onChange={e => setText(e.target.value)}
        onKeyDown={onKey}
        onPaste={onPaste}
        onBlur={() => setTimeout(() => { setSuggest([]); setPending(false); if (input.current && document.activeElement !== input.current) commit(); }, 150)}
      />
      {suggest.length > 0 && (
        <ul className="mc-suggest" id={listId} role="listbox">
          {suggest.map((a, i) => (
            <li key={a.email} id={`${listId}-${i}`} role="option" aria-selected={i === active} onMouseDown={e => { e.preventDefault(); add([a]); }}>
              <span>{a.name || a.email}</span>
              {a.name && <small>{a.email}</small>}
            </li>
          ))}
        </ul>
      )}
      {pending && suggest.length === 0 && text.trim() && (
        <div className="mc-suggest mc-suggest-wait" role="status">{t("compose.contactsLoading")}</div>
      )}
    </div>
  );
}
