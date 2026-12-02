// The captcha origin's one page (internal/accounts/captcha.go): Cloudflare
// Turnstile runs here, never in the mail app's document. The token goes to
// the sign-up page by postMessage, to the mail app's origin only; the page
// takes only "reset" from that origin, from its parent window.
(function () {
  "use strict";
  var root = document.documentElement;
  var parentOrigin = root.getAttribute("data-parent") || "";
  var siteKey = root.getAttribute("data-sitekey") || "";
  var theme = root.getAttribute("data-theme") === "light" ? "light" : "dark";
  // The form's action (signup, booking): the server accepts a token only
  // for the form it was solved for.
  var action = new URLSearchParams(window.location.search).get("action") || "";
  if (!/^(signup|booking)$/.test(action)) action = "";
  var widget = null;

  function send(msg) {
    if (window.parent === window || !parentOrigin) return;
    msg.type = "uplance-captcha";
    window.parent.postMessage(msg, parentOrigin);
  }

  window.uplanceCaptchaLoaded = function () {
    if (!window.turnstile) {
      send({ error: true });
      return;
    }
    widget = window.turnstile.render("#box", {
      sitekey: siteKey,
      action: action || undefined,
      theme: theme,
      language: root.lang || "de",
      callback: function (token) { send({ token: String(token) }); },
      "expired-callback": function () { send({ token: "" }); },
      "error-callback": function () { send({ token: "", error: true }); },
    });
    send({ ready: true });
  };

  window.addEventListener("message", function (e) {
    if (e.origin !== parentOrigin || e.source !== window.parent) return;
    var d = e.data;
    if (d && d.type === "uplance-captcha-reset" && widget !== null && window.turnstile) {
      window.turnstile.reset(widget);
      send({ token: "" });
    }
  });

  var s = document.createElement("script");
  s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=uplanceCaptchaLoaded";
  s.async = true;
  s.onerror = function () { send({ error: true }); };
  document.head.appendChild(s);
})();
