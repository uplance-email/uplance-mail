// The payment pages on the pay origin (internal/billing/payweb):
//   /checkout?lang=de|en#t=TOKEN  – a plan: Stripe's fields (Checkout elements), our order
//                                  summary and our own purchase button (§ 312j BGB);
//                                  voluntary support: Stripe's fields, the amount, the
//                                  notice and our own button (no consent: a gift);
//                                  a new payment method: Stripe's embedded Checkout page
//   /done?session_id=cs_…&lang=…   – the outcome, and the way back to Uplance Mail
// No framework, no inline scripts or handlers; every text is set with
// textContent. The mail app itself never loads Stripe.js: only this page does.
"use strict";

(function () {
  const lang = document.documentElement.lang === "en" ? "en" : "de";
  const WORDS = {
    de: {
      "title": "Zahlung · Uplance Mail",
      "back": "Zurück zu Uplance Mail",
      "note.stripe": "Die Zahlung wird von Stripe abgewickelt. Uplance Mail sieht keine Kartendaten.",
      "note.vat": "Preise inkl. aller Abgaben – gemäß § 19 UStG wird keine Umsatzsteuer berechnet.",
      "checkout.loading": "Zahlung wird vorbereitet …",
      "checkout.lead": "Sicher bezahlen über Stripe.",
      "checkout.paymentMethod": "Zahlungsmethode ändern",
      "checkout.paymentMethodLead": "Die neue Zahlungsmethode gilt ab der nächsten Abbuchung.",
      "checkout.failed": "Das hat nicht geklappt.",
      "checkout.account": "Für das Konto {account}. Prüfe, dass es deins ist, bevor du weitermachst.",
      "interval.month": "monatlich",
      "interval.year": "jährlich",
      "err.token_invalid": "Dieser Link ist abgelaufen oder wurde schon benutzt. Bitte starte den Vorgang erneut in Uplance Mail.",
      "err.already_subscribed": "Du hast schon ein Abo. Ändern kannst du es in Uplance Mail unter Plan & Abrechnung.",
      "err.no_customer": "Es gibt noch kein Abo, dessen Zahlungsmethode du ändern kannst.",
      "err.stripe_unavailable": "Die Zahlungsabwicklung ist gerade nicht erreichbar. Versuch es gleich noch einmal.",
      "err.rate_limited": "Zu viele Versuche. Warte einen Moment und starte den Vorgang dann erneut in Uplance Mail.",
      "err.stripe_js": "Die Zahlungsseite von Stripe ließ sich nicht laden. Prüf deine Verbindung oder einen Inhaltsblocker und versuch es noch einmal.",
      "err.consent": "Deine Bestätigung ließ sich nicht speichern. Setz das Häkchen bitte noch einmal.",
      "err.consent_reload": "Der Text der Bestätigung hat sich geändert. Bitte lade die Seite neu.",
      "err.consent_expired": "Dieser Bestellvorgang ist abgelaufen. Bitte starte den Kauf erneut in Uplance Mail.",
      "form.title": "Deine Angaben",
      "form.contact": "E-Mail für Rechnung und Beleg",
      "form.contactSupport": "E-Mail für den Zahlungsbeleg",
      "form.billing": "Rechnungsadresse",
      "form.payment": "Zahlungsmethode",
      "sum.title": "Deine Bestellung",
      "sum.plan": "Plan",
      "sum.price": "Preis",
      "sum.today": "Heute fällig",
      "sum.perMonth": "{amount} pro Monat",
      "sum.perYear": "{amount} pro Jahr",
      "sum.termMonth": "Laufzeit 1 Monat, verlängert sich monatlich, jederzeit zum Monatsende kündbar.",
      "sum.termYear": "Laufzeit 1 Jahr zu {amount}; danach monatlich zu {monthly}, monatlich kündbar.",
      "sum.vat": "Keine Umsatzsteuer (§ 19 UStG); Endpreise.",
      "sum.terms": "AGB",
      "sum.withdrawal": "Widerrufsbelehrung",
      "sum.privacy": "Datenschutz",
      "sum.submit": "Zahlungspflichtig abonnieren",
      "sum.hint": "Fülle die Angaben oben aus und bestätige das Kästchen, dann kannst du abonnieren.",
      "sum.saving": "Bestätigung wird gespeichert …",
      "feat.storage": "{size} Speicher",
      "feat.storageUnlimited": "Unbegrenzter Speicher",
      "feat.send": "Versand: {hour} Empfänger pro Stunde, {day} pro Tag",
      "feat.rcpts": "Bis zu {count} Empfänger pro Nachricht",
      "feat.domains": "{count} eigene Domains",
      "feat.aliases": "{count} Alias-Adressen",
      "feat.unlimited": "unbegrenzt",
      "feat.bulk": "Massenversand über eigenen Versand-Pool (nach Freigabe)",
      "err.other": "Etwas ist schiefgelaufen. Bitte starte den Vorgang in Uplance Mail neu.",
      "done.loading": "Stand wird abgefragt …",
      "done.paid": "Danke! Zahlung erhalten.",
      "done.paidLead": "Dein Plan wird in wenigen Sekunden aktiviert.",
      "done.method": "Zahlungsmethode gespeichert.",
      "done.methodLead": "Sie gilt ab der nächsten Abbuchung.",
      "done.processing": "Zahlung wird verarbeitet.",
      "done.processingLead": "Zum Beispiel bei einer Lastschrift: Dein Plan startet, sobald die Zahlung bestätigt ist.",
      "done.open": "Nicht abgeschlossen.",
      "done.openLead": "Die Zahlung wurde nicht abgeschlossen. Du kannst es in Uplance Mail noch einmal versuchen.",
      "done.unknown": "Der Stand ließ sich nicht abrufen.",
      "done.unknownLead": "In Uplance Mail siehst du unter Plan & Abrechnung, ob alles geklappt hat.",
      "sup.heading": "Uplance Mail unterstützen",
      "sup.lead": "Freiwillig und einmalig – sicher bezahlen über Stripe.",
      "sup.title": "Freiwillige Unterstützung",
      "sup.amount": "Betrag",
      "sup.notice": "Freiwillige Zahlung ohne Gegenleistung. Steuerlich nicht absetzbar; wir stellen keine Zuwendungsbestätigung aus. Dein Plan und deine Limits ändern sich nicht.",
      "sup.refund": "Auf Wunsch erstatten wir eine Unterstützung innerhalb von 14 Tagen.",
      "sup.submit": "Jetzt {amount} unterstützen",
      "sup.hint": "Fülle die Angaben oben aus, dann kannst du bezahlen.",
      "err.support_unavailable": "Eine Unterstützung ist gerade nicht möglich. Versuch es später noch einmal.",
      "done.support": "Danke für deine Unterstützung!",
      "done.supportLead": "Deine Zahlung ist angekommen. Den Beleg schickt dir Stripe per E-Mail. Dein Plan und deine Limits bleiben, wie sie sind.",
      "done.supportProcessing": "Zahlung wird verarbeitet.",
      "done.supportProcessingLead": "Zum Beispiel bei einer Lastschrift: Sobald die Zahlung bestätigt ist, schickt dir Stripe den Beleg.",
    },
    en: {
      "title": "Payment · Uplance Mail",
      "back": "Back to Uplance Mail",
      "note.stripe": "Payments are handled by Stripe. Uplance Mail never sees card details.",
      "note.vat": "Prices are final. No VAT is charged under the German small business scheme (§ 19 UStG).",
      "checkout.loading": "Preparing payment …",
      "checkout.lead": "Pay securely with Stripe.",
      "checkout.paymentMethod": "Change payment method",
      "checkout.paymentMethodLead": "The new payment method is used from the next charge on.",
      "checkout.failed": "That did not work.",
      "checkout.account": "For the account {account}. Check that it is yours before you go on.",
      "interval.month": "monthly",
      "interval.year": "yearly",
      "err.token_invalid": "This link has expired or was already used. Please start again in Uplance Mail.",
      "err.already_subscribed": "You already have a subscription. Change it in Uplance Mail under Plan & billing.",
      "err.no_customer": "There is no subscription yet whose payment method you could change.",
      "err.stripe_unavailable": "Payments are not reachable right now. Try again in a moment.",
      "err.rate_limited": "Too many attempts. Wait a moment, then start again in Uplance Mail.",
      "err.stripe_js": "Stripe's payment form could not be loaded. Check your connection or content blocker and try again.",
      "err.consent": "Your confirmation could not be saved. Please tick the box again.",
      "err.consent_reload": "The confirmation text has changed. Please reload the page.",
      "err.consent_expired": "This checkout has expired. Please start the purchase again in Uplance Mail.",
      "form.title": "Your details",
      "form.contact": "Email for invoice and receipt",
      "form.contactSupport": "Email for the payment receipt",
      "form.billing": "Billing address",
      "form.payment": "Payment method",
      "sum.title": "Your order",
      "sum.plan": "Plan",
      "sum.price": "Price",
      "sum.today": "Due today",
      "sum.perMonth": "{amount} per month",
      "sum.perYear": "{amount} per year",
      "sum.termMonth": "Term 1 month, renews monthly, cancel at any time to the end of the month.",
      "sum.termYear": "Term 1 year at {amount}; then monthly at {monthly}, cancellable monthly.",
      "sum.vat": "No VAT (§ 19 UStG); prices are final.",
      "sum.terms": "Terms",
      "sum.withdrawal": "Right of withdrawal",
      "sum.privacy": "Privacy",
      "sum.submit": "Subscribe and pay",
      "sum.hint": "Fill in your details above and tick the box, then you can subscribe.",
      "sum.saving": "Saving your confirmation …",
      "feat.storage": "{size} storage",
      "feat.storageUnlimited": "Unlimited storage",
      "feat.send": "Sending: {hour} recipients per hour, {day} per day",
      "feat.rcpts": "Up to {count} recipients per message",
      "feat.domains": "{count} own domains",
      "feat.aliases": "{count} alias addresses",
      "feat.unlimited": "unlimited",
      "feat.bulk": "Bulk sending through a sending pool of your own (after approval)",
      "err.other": "Something went wrong. Please start again in Uplance Mail.",
      "done.loading": "Checking the payment …",
      "done.paid": "Thank you! Payment received.",
      "done.paidLead": "Your plan will be active in a few seconds.",
      "done.method": "Payment method saved.",
      "done.methodLead": "It is used from the next charge on.",
      "done.processing": "Payment is being processed.",
      "done.processingLead": "For example with a direct debit: your plan starts as soon as the payment is confirmed.",
      "done.open": "Not completed.",
      "done.openLead": "The payment was not completed. You can try again in Uplance Mail.",
      "done.unknown": "The payment status could not be loaded.",
      "done.unknownLead": "Plan & billing in Uplance Mail shows whether everything went through.",
      "sup.heading": "Support Uplance Mail",
      "sup.lead": "Voluntary and one-time – pay securely with Stripe.",
      "sup.title": "Voluntary support",
      "sup.amount": "Amount",
      "sup.notice": "Voluntary payment with nothing in return. Not tax-deductible; we issue no receipt for tax purposes. Your plan and your limits stay as they are.",
      "sup.refund": "On request we refund a support payment within 14 days.",
      "sup.submit": "Support with {amount} now",
      "sup.hint": "Fill in your details above, then you can pay.",
      "err.support_unavailable": "Support payments are not possible right now. Try again later.",
      "done.support": "Thank you for your support!",
      "done.supportLead": "Your payment has arrived. Stripe emails you the receipt. Your plan and your limits stay as they are.",
      "done.supportProcessing": "Payment is being processed.",
      "done.supportProcessingLead": "For example with a direct debit: Stripe sends you the receipt once the payment is confirmed.",
    },
  };
  const STRIPE_JS = "https://js.stripe.com/endive/stripe.js";
  const PLAN_NAMES = { free: "Free", business: "Business", business_pro: "Business Pro" };
  const ERRORS = ["token_invalid", "already_subscribed", "no_customer", "stripe_unavailable", "rate_limited", "support_unavailable"];

  const t = key => WORDS[lang][key] ?? WORDS.de[key] ?? key;
  const $ = id => document.getElementById(id);

  document.title = t("title");
  for (const el of document.querySelectorAll("[data-i18n]")) el.textContent = t(el.getAttribute("data-i18n"));

  // Where "back" leads: <PUBLIC_URL>/settings/plan from the server, http(s) only.
  const backBase = (() => {
    const meta = document.querySelector('meta[name="back-url"]');
    try {
      const u = new URL(meta ? meta.getAttribute("content") : "");
      return u.protocol === "https:" || u.protocol === "http:" ? u : null;
    } catch {
      return null;
    }
  })();
  function setBack(param) {
    if (!backBase) {
      for (const a of document.querySelectorAll("[data-back]")) a.hidden = true;
      return;
    }
    const u = new URL(backBase.href);
    if (param) u.searchParams.set(param[0], param[1]);
    for (const a of document.querySelectorAll("[data-back]")) a.href = u.href;
  }
  setBack(null);

  function setText(id, text) {
    const el = $(id);
    if (!el) return;
    el.textContent = text;
    el.hidden = !text;
  }

  async function json(res) {
    try {
      return await res.json();
    } catch {
      return null;
    }
  }

  function errorCode(body, status) {
    const code = body && body.error && typeof body.error.code === "string" ? body.error.code : "";
    if (ERRORS.includes(code)) return code;
    return status === 429 ? "rate_limited" : "other";
  }

  // ------------------------------------------------------------ /checkout

  // Stripe.js is loaded only after the token is out of the address bar, so
  // no third-party script ever sees it.
  function loadStripe() {
    return new Promise((resolve, reject) => {
      if (typeof window.Stripe === "function") return resolve();
      const s = document.createElement("script");
      s.src = STRIPE_JS;
      s.onload = () => (typeof window.Stripe === "function" ? resolve() : reject(new Error("stripe.js")));
      s.onerror = () => reject(new Error("stripe.js"));
      document.head.appendChild(s);
    });
  }

  // "{amount} pro Monat" with the values put in as text (never as markup).
  function fill(text, vars) {
    return text.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
  }

  const LOCALE = lang === "en" ? "en-GB" : "de-DE";

  // Minor units → "19 €" / "€19" (cents only when there are some).
  function money(amount, currency) {
    const cur = String(currency || "eur").toUpperCase();
    let digits = 2;
    try {
      digits = new Intl.NumberFormat("en", { style: "currency", currency: cur }).resolvedOptions().maximumFractionDigits ?? 2;
    } catch {
      digits = 2;
    }
    const value = Number(amount) / 10 ** digits;
    const shown = Number.isInteger(value) ? 0 : digits;
    try {
      return new Intl.NumberFormat(LOCALE, { style: "currency", currency: cur, minimumFractionDigits: shown, maximumFractionDigits: shown }).format(value);
    } catch {
      return value.toFixed(shown) + " " + cur;
    }
  }

  function count(n) {
    return new Intl.NumberFormat(LOCALE).format(n);
  }

  // Binary units as the server counts: "100 GB".
  function size(bytes) {
    for (const [unit, f] of [["TB", 1024 ** 4], ["GB", 1024 ** 3], ["MB", 1024 ** 2]]) {
      if (bytes >= f && bytes % f === 0) return count(bytes / f) + " " + unit;
    }
    return count(Math.round(bytes / 1024 ** 2)) + " MB";
  }

  // The plan's main features, short (-1 = unlimited; quota 0 = unlimited).
  function features(summary) {
    const l = summary.limits || {};
    const n = v => (typeof v === "number" && v < 0 ? t("feat.unlimited") : count(Number(v) || 0));
    const out = [
      Number(l.quotaBytes) > 0 ? fill(t("feat.storage"), { size: size(Number(l.quotaBytes)) }) : t("feat.storageUnlimited"),
      fill(t("feat.send"), { hour: n(l.sendPerHour), day: n(l.sendPerDay) }),
      fill(t("feat.rcpts"), { count: n(l.maxRcpts) }),
      fill(t("feat.domains"), { count: n(l.maxDomains) }),
      fill(t("feat.aliases"), { count: n(l.maxAliases) }),
    ];
    if (summary.bulkEligible) out.push(t("feat.bulk"));
    return out;
  }

  // A link from the server: http(s) only, else "".
  function safeHref(v) {
    try {
      const u = new URL(String(v || ""));
      return u.protocol === "https:" || u.protocol === "http:" ? u.href : "";
    } catch {
      return "";
    }
  }

  // POST JSON to our own API on this origin.
  function postJSON(url, body) {
    return fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
    });
  }

  // The dark look of our pages for Stripe's fields (their frames cannot
  // load our font; they use the system's).
  const APPEARANCE = {
    theme: "night",
    variables: {
      colorPrimary: "#ededed",
      colorBackground: "#050505",
      colorText: "#ededed",
      colorTextSecondary: "#a1a1a1",
      colorTextPlaceholder: "#7c7c7c",
      colorDanger: "#fb5e6b",
      colorSuccess: "#46e0a0",
      fontFamily: 'ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif',
      fontSizeBase: "16px",
      borderRadius: "8px",
      spacingUnit: "4px",
    },
    rules: {
      ".Input": { border: "1px solid #262626", boxShadow: "none" },
      ".Input:focus": { border: "1px solid #525252", boxShadow: "0 0 0 1px #525252" },
      ".Input--invalid": { border: "1px solid #fb5e6b", boxShadow: "none" },
      ".Tab": { border: "1px solid #262626", boxShadow: "none", backgroundColor: "#050505" },
      ".Tab:hover": { color: "#ededed" },
      ".Tab--selected": { border: "1px solid #a1a1a1", boxShadow: "none" },
      ".Label": { color: "#a1a1a1", fontWeight: "500" },
      ".Block": { border: "1px solid #1f1f1f", boxShadow: "none", backgroundColor: "#0a0a0a" },
    },
  };

  async function checkout() {
    // The token is single-use and sits in the fragment (never sent to a
    // server): take it out of the address bar (history, bookmarks) at once.
    const token = new URLSearchParams(location.hash.slice(1)).get("t") || "";
    history.replaceState(null, "", "/checkout?lang=" + lang);
    const stripeReady = loadStripe();
    stripeReady.catch(() => {}); // handled below

    const fail = key => {
      $("pay-spinner").hidden = true;
      $("pay-order").hidden = true;
      setText("pay-title", t("checkout.failed"));
      setText("pay-lead", "");
      $("pay-error-text").textContent = t(key);
      $("pay-error").hidden = false;
      // The card has the way back now; no second link under it.
      for (const a of document.querySelectorAll(".pay-foot .pay-link")) a.hidden = true;
    };
    if (!token) return fail("err.token_invalid");

    let res;
    try {
      res = await postJSON("/api/pay/session", { token, lang });
    } catch {
      return fail("err.stripe_unavailable");
    }
    const body = await json(res);
    if (!res.ok) return fail("err." + errorCode(body, res.status));
    if (!body || typeof body.clientSecret !== "string" || typeof body.publishableKey !== "string") return fail("err.other");

    if (body.purpose === "payment_method") {
      setText("pay-title", t("checkout.paymentMethod"));
      setText("pay-lead", t("checkout.paymentMethodLead"));
    } else if (body.purpose === "support") {
      setText("pay-title", t("sup.heading"));
      setText("pay-lead", t("sup.lead"));
    } else {
      const plan = PLAN_NAMES[body.plan] || String(body.plan || "");
      const interval = body.interval === "year" || body.interval === "month" ? t("interval." + body.interval) : "";
      setText("pay-title", [plan, interval].filter(Boolean).join(" · ") || t("checkout.lead"));
      setText("pay-lead", t("checkout.lead"));
    }
    // Whose account this is (a link someone else sent would show theirs).
    if (typeof body.account === "string" && body.account) {
      setText("pay-account", t("checkout.account").replace("{account}", () => body.account));
    }

    // A purchase is confirmed with our own button under the order summary
    // (Checkout elements); Stripe's embedded page, with its own button, is
    // for changing the payment method only.
    const elements = body.purpose !== "payment_method" && body.uiMode === "elements";
    const support = body.purpose === "support";
    if (support) {
      // No invoice for support: the e-mail is for Stripe's payment receipt.
      const contact = document.querySelector('[data-i18n="form.contact"]');
      if (contact) contact.textContent = t("form.contactSupport");
    }
    let order = null;
    if (elements) {
      order = support ? supportOf(body) : orderOf(body);
      if (!order) return fail("err.other");
    }

    try {
      await stripeReady;
    } catch {
      return fail("err.stripe_js");
    }
    if (elements && support) return supportPay(body, order, fail);
    if (elements) return purchase(body, order, fail);
    try {
      const stripe = window.Stripe(body.publishableKey);
      const options = { fetchClientSecret: async () => body.clientSecret };
      // createEmbeddedCheckoutPage in this Stripe.js version; initEmbeddedCheckout in older ones.
      const create = typeof stripe.createEmbeddedCheckoutPage === "function" ? stripe.createEmbeddedCheckoutPage : stripe.initEmbeddedCheckout;
      if (typeof create !== "function") return fail("err.stripe_js");
      const form = await create.call(stripe, options);
      form.mount("#checkout");
      $("pay-spinner").hidden = true;
    } catch {
      fail("err.stripe_unavailable");
    }
  }

  // The order as the server describes it, checked: everything the summary
  // above the button must show (§ 312j Abs. 2 BGB), else null.
  function orderOf(body) {
    const s = body.summary;
    const links = body.links || {};
    const consent = body.consent || {};
    if (!s || typeof s !== "object" || (s.interval !== "month" && s.interval !== "year")) return null;
    if (typeof s.amount !== "number" || !(s.amount > 0) || typeof s.currency !== "string") return null;
    const after = s.monthlyAfter;
    if (s.interval === "year" && (!after || typeof after.amount !== "number" || !(after.amount > 0))) return null;
    const href = { terms: safeHref(links.terms), withdrawal: safeHref(links.withdrawal), privacy: safeHref(links.privacy) };
    if (!href.terms || !href.withdrawal || !href.privacy) return null;
    const text = lang === "en" ? consent.en : consent.de;
    if (typeof body.checkout !== "string" || !body.checkout || typeof text !== "string" || !text || consent.version == null) return null;
    return { summary: s, href, consentText: text, consentVersion: consent.version, checkout: body.checkout };
  }

  // Shows the summary, mounts Stripe's fields and wires our one button.
  async function purchase(body, order, fail) {
    const s = order.summary;
    const price = money(s.amount, s.currency);
    $("sum-plan").textContent = PLAN_NAMES[s.plan] || String(s.plan || body.plan || "");
    $("sum-price").textContent = fill(t(s.interval === "year" ? "sum.perYear" : "sum.perMonth"), { amount: price });
    $("sum-features").replaceChildren(...features(s).map(f => {
      const li = document.createElement("li");
      li.textContent = f;
      return li;
    }));
    $("sum-term").textContent = s.interval === "year"
      ? fill(t("sum.termYear"), { amount: price, monthly: money(s.monthlyAfter.amount, s.monthlyAfter.currency || s.currency) })
      : t("sum.termMonth");
    $("link-terms").href = order.href.terms;
    $("link-withdrawal").href = order.href.withdrawal;
    $("link-privacy").href = order.href.privacy;
    $("pay-consent-text").textContent = order.consentText;

    const box = $("pay-consent");
    const button = $("pay-submit");
    const state = { consent: false, canConfirm: false, total: false, busy: false, seq: 0, actions: null };
    const update = () => {
      const ready = state.consent && state.canConfirm && state.total && !!state.actions;
      button.disabled = !ready || state.busy;
      button.setAttribute("aria-busy", state.busy ? "true" : "false");
      $("pay-hint").hidden = ready || state.busy;
    };
    const message = (id, text) => {
      const el = $(id);
      el.textContent = text || "";
      el.hidden = !text;
    };

    let checkout;
    try {
      const stripe = window.Stripe(body.publishableKey, { locale: lang });
      if (typeof stripe.initCheckoutElementsSdk !== "function") return fail("err.stripe_js");
      checkout = stripe.initCheckoutElementsSdk({ clientSecret: body.clientSecret, elementsOptions: { appearance: APPEARANCE } });
      checkout.on("change", session => {
        state.canConfirm = !!(session && session.canConfirm);
        // Stripe's own total (with any promotion code): it must be shown.
        const total = session && session.total && session.total.total ? session.total.total.amount : "";
        if (total) {
          $("sum-total").textContent = String(total);
          state.total = true;
        }
        update();
      });
      try {
        checkout.createContactDetailsElement().mount("#contact-element");
      } catch {
        // Stripe knows the customer's e-mail already: no field for it.
        $("contact-element").hidden = true;
        $("contact-element").previousElementSibling.hidden = true;
      }
      checkout.createBillingAddressElement().mount("#billing-element");
      checkout.createPaymentElement().mount("#payment-element");
    } catch {
      return fail("err.stripe_unavailable");
    }
    $("pay-spinner").hidden = true;
    $("pay-order").hidden = false;
    update();

    // The request to start at once (§ 356 Abs. 4, § 357a Abs. 2 BGB) is
    // recorded by our server before the button can be used; unticked, the
    // button is off again.
    box.addEventListener("change", async () => {
      const seq = ++state.seq;
      state.consent = false;
      message("pay-consent-msg", "");
      update();
      if (!box.checked) {
        box.removeAttribute("aria-busy");
        return;
      }
      message("pay-msg", "");
      box.setAttribute("aria-busy", "true");
      let res = null;
      try {
        res = await postJSON("/api/pay/consent", { checkout: order.checkout, version: order.consentVersion });
      } catch {
        res = null;
      }
      if (seq !== state.seq) return; // unticked (or ticked again) meanwhile
      box.removeAttribute("aria-busy");
      if (res && res.ok) {
        state.consent = box.checked;
        update();
        return;
      }
      const err = res ? await json(res) : null;
      if (seq !== state.seq) return;
      const code = err && err.error && typeof err.error.code === "string" ? err.error.code : "";
      box.checked = false;
      message("pay-consent-msg", t(
        !res ? "err.consent"
          : res.status === 429 ? "err.rate_limited"
          : res.status === 422 || code === "validation_failed" ? "err.consent_reload"
          : code === "token_invalid" || res.status === 410 || res.status === 404 ? "err.consent_expired"
          : "err.consent"));
      update();
    });

    let loaded = null;
    try {
      loaded = await checkout.loadActions();
    } catch {
      loaded = null;
    }
    if (!loaded || loaded.type !== "success" || !loaded.actions) return fail("err.stripe_unavailable");
    state.actions = loaded.actions;
    update();

    // The one purchase button. On success Stripe goes on to /done.
    button.addEventListener("click", async () => {
      if (button.disabled || state.busy || !state.actions || !state.consent || !box.checked) return;
      state.busy = true;
      message("pay-msg", "");
      update();
      let result;
      try {
        result = await state.actions.confirm();
      } catch {
        result = { type: "error", error: { message: t("err.stripe_unavailable") } };
      }
      state.busy = false;
      if (result && result.type === "error") {
        const text = result.error && typeof result.error.message === "string" && result.error.message ? result.error.message : t("err.other");
        message("pay-msg", text);
      }
      update();
    });
  }

  // A voluntary support payment as the server describes it, checked: the
  // amount (whole euros, 1 to 500) and the links to the terms and the
  // privacy policy, else null.
  function supportOf(body) {
    const s = body.support;
    const links = body.links || {};
    if (!s || typeof s !== "object" || typeof s.amount !== "number" || !Number.isInteger(s.amount)) return null;
    if (s.amount < 100 || s.amount > 50000 || s.amount % 100 !== 0 || s.currency !== "eur") return null;
    const href = { terms: safeHref(links.terms), privacy: safeHref(links.privacy) };
    if (!href.terms || !href.privacy) return null;
    return { amount: s.amount, currency: s.currency, href };
  }

  // A gift, not a purchase: Stripe's contact and payment fields, the amount
  // and the notice, and one button. No billing address, no consent box.
  async function supportPay(body, sup, fail) {
    const amount = money(sup.amount, sup.currency);
    $("pay-summary").hidden = true;
    $("billing-title").hidden = true;
    $("billing-element").hidden = true;
    $("note-vat").hidden = true;
    $("pay-support").hidden = false;
    $("sup-amount").textContent = amount;
    $("sup-terms").href = sup.href.terms;
    $("sup-privacy").href = sup.href.privacy;
    const button = $("sup-submit");
    button.textContent = fill(t("sup.submit"), { amount });

    const state = { canConfirm: false, busy: false, actions: null };
    const update = () => {
      const ready = state.canConfirm && !!state.actions;
      button.disabled = !ready || state.busy;
      button.setAttribute("aria-busy", state.busy ? "true" : "false");
      $("sup-hint").hidden = ready || state.busy;
    };
    const message = text => {
      const el = $("sup-msg");
      el.textContent = text || "";
      el.hidden = !text;
    };

    let checkout;
    try {
      const stripe = window.Stripe(body.publishableKey, { locale: lang });
      if (typeof stripe.initCheckoutElementsSdk !== "function") return fail("err.stripe_js");
      checkout = stripe.initCheckoutElementsSdk({ clientSecret: body.clientSecret, elementsOptions: { appearance: APPEARANCE } });
      checkout.on("change", session => {
        state.canConfirm = !!(session && session.canConfirm);
        update();
      });
      try {
        checkout.createContactDetailsElement().mount("#contact-element");
      } catch {
        $("contact-element").hidden = true;
        $("contact-element").previousElementSibling.hidden = true;
      }
      checkout.createPaymentElement().mount("#payment-element");
    } catch {
      return fail("err.stripe_unavailable");
    }
    $("pay-spinner").hidden = true;
    $("pay-order").hidden = false;
    update();

    let loaded = null;
    try {
      loaded = await checkout.loadActions();
    } catch {
      loaded = null;
    }
    if (!loaded || loaded.type !== "success" || !loaded.actions) return fail("err.stripe_unavailable");
    state.actions = loaded.actions;
    update();

    // On success Stripe goes on to /done.
    button.addEventListener("click", async () => {
      if (button.disabled || state.busy || !state.actions) return;
      state.busy = true;
      message("");
      update();
      let result;
      try {
        result = await state.actions.confirm();
      } catch {
        result = { type: "error", error: { message: t("err.stripe_unavailable") } };
      }
      state.busy = false;
      if (result && result.type === "error") {
        message(result.error && typeof result.error.message === "string" && result.error.message ? result.error.message : t("err.other"));
      }
      update();
    });
  }

  // ------------------------------------------------------------ /done

  async function done() {
    const id = new URLSearchParams(location.search).get("session_id") || "";
    const show = (state, title, lead, back) => {
      $("pay-dot").className = "pay-dot pay-dot-" + state;
      setText("pay-title", t(title));
      setText("pay-lead", t(lead));
      setBack(back);
    };
    if (!id) return show("unknown", "done.unknown", "done.unknownLead", null);

    let res;
    try {
      res = await fetch("/api/pay/status?session_id=" + encodeURIComponent(id), { credentials: "same-origin", cache: "no-store" });
    } catch {
      return show("unknown", "done.unknown", "done.unknownLead", null);
    }
    const body = await json(res);
    if (!res.ok || !body) return show("unknown", "done.unknown", "done.unknownLead", null);

    const method = body.purpose === "payment_method";
    if (body.status === "complete") {
      if (method) return show("ok", "done.method", "done.methodLead", ["payment_method", "updated"]);
      if (body.purpose === "support") {
        $("note-vat").hidden = true; // nothing was bought
        return body.paymentStatus === "paid"
          ? show("ok", "done.support", "done.supportLead", ["support", "thanks"])
          : show("wait", "done.supportProcessing", "done.supportProcessingLead", null);
      }
      if (body.paymentStatus === "paid" || body.paymentStatus === "no_payment_required") {
        return show("ok", "done.paid", "done.paidLead", ["checkout", "success"]);
      }
      return show("wait", "done.processing", "done.processingLead", ["checkout", "success"]);
    }
    return show("open", "done.open", "done.openLead", null);
  }

  const page = document.body.getAttribute("data-page");
  if (page === "checkout") void checkout();
  else if (page === "done") void done();
})();
