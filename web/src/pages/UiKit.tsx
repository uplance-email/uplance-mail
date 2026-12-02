import { useState } from "react";
import { Link } from "react-router";
import { useConfirm, useToast } from "@/components/providers";
import { AuthCard } from "@/components/shell";
import {
  Alert, Avatar, Button, ButtonRow, Checkbox, Chip, CodeBlock, Count, Dialog, Divider, EmptyState, Facts, Field,
  ICON_NAMES, Icon, Input, Meter, PageTitle, Panel, PanelHead, PasswordInput, Row, Rows, Secret, Section, Segmented,
  Select, Spinner, Stat, Stats, Status, Steps, Switch, Tabs, Textarea,
} from "@/components/ui";
import { BRAND } from "@/lib/brand";

/** The visual reference for new pages: each primitive in the variants we use. */
export function UiKit() {
  const toast = useToast();
  const confirm = useConfirm();
  const [loading, setLoading] = useState(false);
  const [dialog, setDialog] = useState(false);
  const [tab, setTab] = useState<"inbox" | "sent" | "spam">("inbox");
  const [seg, setSeg] = useState<"day" | "week" | "month">("week");
  const [on, setOn] = useState(true);

  const load = () => { setLoading(true); setTimeout(() => setLoading(false), 1500); };
  const ask = async () => {
    const ok = await confirm({ title: "Delete this mailbox?", body: "Its mail goes too. This can't be undone.", ok: "Delete" });
    toast(ok ? "Mailbox deleted." : "Kept it.");
  };

  return (
    <div className="kit">
      <PageTitle
        title="UI kit"
        text="The building blocks, as later pages should use them. The app is always dark; check it on black."
        crumb={<><Link to="/">Home</Link><span>/</span><b>UI kit</b></>}
        actions={<><Button onClick={() => toast("Refreshed.")}>Refresh</Button><Button variant="primary">Compose</Button></>}
      />

      <div className="kit-grid">
        <Panel>
          <PanelHead title="Buttons" aside="One primary per surface" />
          <div className="stack">
            <ButtonRow>
              <Button variant="primary">Primary</Button>
              <Button>Secondary</Button>
              <Button variant="plain">Plain</Button>
              <Button variant="danger-ghost">Delete</Button>
            </ButtonRow>
            <ButtonRow>
              <Button variant="primary" size="sm">Small</Button>
              <Button size="sm" icon="reply">Reply</Button>
              <Button disabled>Disabled</Button>
              <Button variant="primary" loading={loading} onClick={load}>{loading ? "Sending" : "Send"}</Button>
            </ButtonRow>
            <ButtonRow>
              <Button square size="sm" icon="archive" aria-label="Archive" tooltip="Archive" />
              <Button square size="sm" icon="trash" aria-label="Delete" tooltip="Delete" />
              <Button square size="sm" icon="more-horizontal" aria-label="More" tooltip="More" tooltipSide="bottom" />
              <span className="muted">Icon buttons for toolbars</span>
            </ButtonRow>
          </div>
        </Panel>

        <Panel>
          <PanelHead title="Status" aside="A dot and words; chips only for tags" />
          <div className="stack">
            <ButtonRow>
              <Status tone="ok">Verified</Status>
              <Status tone="warn">Checking</Status>
              <Status tone="danger">Failed</Status>
              <Status>Paused</Status>
            </ButtonRow>
            <ButtonRow>
              <Chip>admin</Chip>
              <Chip icon="paperclip">2 files</Chip>
              <Count>12</Count>
            </ButtonRow>
            <Meter label="Storage" detail="2.4 of 5 GB" value={48} />
          </div>
        </Panel>
      </div>

      <Stats>
        <Stat label="Storage" value="2.4" unit="GB" hint="of 5 GB" />
        <Stat label="Mailboxes" value="12" hint="3 aliases" />
        <Stat label="Sent today" value="128" hint="Limit 500 a day" />
        <Stat label="Spam caught" value="41" hint="This week" />
      </Stats>

      <div className="kit-grid">
        <Panel>
          <PanelHead title="Rows" aside={<Link to="/ui">See all</Link>} />
          <Rows>
            <Row leading={<Avatar name="Jonas" />} title="Jonas Weber" sub="Re: Contract for the new office" aside={<span className="faint">09:41</span>} />
            <Row leading={<Avatar name="Anna" />} title="Anna Schmidt" sub="Photos from Saturday" aside={<span className="faint">Yesterday</span>} />
            <Row icon="globe" title="example.com" sub="MX, SPF, DKIM, DMARC" aside={<Status tone="warn">Checking</Status>} />
            <Row icon="globe" title="example.org" sub="MX, SPF, DKIM, DMARC" aside={<Status tone="ok">Verified</Status>}
              actions={<Button square size="sm" icon="settings" aria-label="Settings" tooltip="Settings" />} />
          </Rows>
        </Panel>

        <Panel>
          <PanelHead title="Form" />
          <form className="stack" onSubmit={e => { e.preventDefault(); toast("Saved."); }}>
            <Field label="Email address" hint="Letters, numbers, dots and dashes."><Input type="email" placeholder="you@example.com" /></Field>
            <Field label="Password" labelAside={<Link className="label-link" to="/ui">Forgot it?</Link>}><PasswordInput placeholder="At least 10 characters" /></Field>
            <div className="two">
              <Field label="Domain">
                <Select defaultValue="b" options={[{ value: "a", label: "example.org" }, { value: "b", label: "example.com" }]} />
              </Field>
              <Field label="Code"><Input code placeholder="ABC123" maxLength={6} /></Field>
            </div>
            <Field label="Signature"><Textarea placeholder="Best, Maria" /></Field>
            <Switch label="Forward copies" description="Send a copy of every message to another address." checked={on} onChange={e => setOn(e.target.checked)} />
            <Checkbox label="Keep a copy in this mailbox" defaultChecked />
            <Segmented name="range" label="Range" value={seg} onChange={setSeg} options={[{ value: "day", label: "Day" }, { value: "week", label: "Week" }, { value: "month", label: "Month" }]} />
            <ButtonRow end><Button type="reset">Reset</Button><Button type="submit" variant="primary">Save</Button></ButtonRow>
          </form>
        </Panel>
      </div>

      <Panel>
        <PanelHead title="Tabs" aside={<Tabs value={tab} onChange={setTab} items={[{ id: "inbox", label: "Inbox" }, { id: "sent", label: "Sent" }, { id: "spam", label: "Spam" }]} />} />
        <EmptyState icon={tab === "spam" ? "alert-octagon" : tab === "sent" ? "send" : "inbox"} title={`Nothing in ${tab}`} actions={<Button variant="primary" size="sm">Compose</Button>}>
          New mail shows up here by itself.
        </EmptyState>
      </Panel>

      <div className="kit-grid">
        <Panel>
          <PanelHead title="Feedback" />
          <div className="stack">
            <ButtonRow>
              <Button onClick={() => toast("Message sent.")}>Toast</Button>
              <Button onClick={() => toast("Could not reach the server.", "error")}>Error toast</Button>
              <Button onClick={() => setDialog(true)}>Dialog</Button>
              <Button onClick={ask} variant="danger-ghost">Confirm</Button>
            </ButtonRow>
            <ButtonRow><Spinner /><span className="muted">Loading</span></ButtonRow>
            <Alert tone="info">DNS changes can take up to an hour.</Alert>
            <Alert tone="warn">Your mailbox is 83% full.</Alert>
            <Alert tone="error" icon="alert-octagon">This message looks like spam.</Alert>
          </div>
        </Panel>

        <Panel>
          <PanelHead title="Technical values" aside="Mono only here" />
          <div className="stack">
            <Facts items={[{ label: "IMAP", value: "mail.example.com:993", mono: true }, { label: "SMTP", value: "mail.example.com:587", mono: true }]} />
            <Secret value="xq7p-2kfa-9zm4-hh3d"><Button square size="sm" icon="copy" aria-label="Copy" tooltip="Copy" onClick={() => toast("Copied.")} /></Secret>
            <CodeBlock>{`example.com.  MX   10 mail.example.com.\nexample.com.  TXT  "v=spf1 mx -all"`}</CodeBlock>
          </div>
        </Panel>
      </div>

      <Section title="Set up a domain" text="Settings block: words on the left, controls on the right.">
        <Steps items={[{ title: "Add the MX record", text: "Points mail for your domain here.", done: true }, { title: "Add SPF and DKIM", text: "Proves the mail is yours." }, { title: "Check", text: "We look every few minutes." }]} />
      </Section>
      <Section title="Delete account" text="For things that can't be undone." danger>
        <ButtonRow><Button variant="danger" onClick={ask}>Delete account</Button></ButtonRow>
      </Section>

      <div className="kit-grid">
        <div className="auth" style={{ borderRadius: "var(--r-lg)", border: "1px solid var(--line)" }}>
          <AuthCard title={`Sign in to ${BRAND}`} text="Use your email address and password.">
            <form onSubmit={e => e.preventDefault()}>
              <Field label="Email"><Input type="email" placeholder="you@example.com" /></Field>
              <Field label="Password"><PasswordInput /></Field>
              <Button type="submit" variant="primary" block>Sign in</Button>
            </form>
            <Divider>or</Divider>
            <p className="auth-alt">New here? <Link to="/signup">Create a mailbox</Link></p>
          </AuthCard>
        </div>
        <Panel>
          <PanelHead title={`Icons (${ICON_NAMES.length})`} />
          <div className="kit-icons">
            {ICON_NAMES.map(n => <span key={n} title={n}><Icon name={n} />{n}</span>)}
          </div>
        </Panel>
      </div>

      <Dialog open={dialog} onClose={() => setDialog(false)} title="New folder"
        actions={<><Button onClick={() => setDialog(false)}>Cancel</Button><Button variant="primary" onClick={() => { setDialog(false); toast("Folder created."); }}>Create</Button></>}>
        <p>Folders keep mail together. You can rename them later.</p>
        <Field label="Name" className="mt"><Input placeholder="Receipts" /></Field>
      </Dialog>
    </div>
  );
}
