(() => {
  "use strict";

  const THEME_KEY = "dupliconsole-theme";
  const root = document.documentElement;
  const body = document.body;
  const base = body ? body.dataset.base || "" : "";
  const ui = (key, fallback) => (body && body.dataset[key]) || fallback;

  // ---------- theme ----------
  const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

  function effectiveTheme() {
    return root.dataset.theme || (darkQuery.matches ? "dark" : "light");
  }

  function applyTheme(theme) {
    if (theme === "light" || theme === "dark") {
      root.dataset.theme = theme;
    } else {
      delete root.dataset.theme;
    }
    updateThemeButtons();
  }

  function updateThemeButtons() {
    const current = effectiveTheme();
    const next = current === "dark" ? "light" : "dark";
    const text = ui(next === "dark" ? "jsThemeDark" : "jsThemeLight", `Switch to ${next} theme`);
    document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
      button.setAttribute("aria-label", text);
      button.setAttribute("title", text);
      const label = button.querySelector("span:not(.theme-icon)");
      if (label) label.textContent = text;
    });
  }

  function initTheme() {
    let stored = null;
    try {
      stored = window.localStorage.getItem(THEME_KEY);
    } catch (_) {
      stored = null;
    }
    applyTheme(stored === "light" || stored === "dark" ? stored : "system");
    darkQuery.addEventListener?.("change", () => {
      let chosen = null;
      try {
        chosen = window.localStorage.getItem(THEME_KEY);
      } catch (_) {
        chosen = null;
      }
      if (chosen !== "light" && chosen !== "dark") updateThemeButtons();
    });
  }

  function initThemeToggles() {
    document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
      button.addEventListener("click", () => {
        const next = effectiveTheme() === "dark" ? "light" : "dark";
        try {
          window.localStorage.setItem(THEME_KEY, next);
        } catch (_) {
          // Private mode or storage disabled: the theme still applies this page view.
        }
        applyTheme(next);
        const prefUrl = body ? body.dataset.themePrefUrl : "";
        const csrf = body ? body.dataset.csrf : "";
        if (prefUrl && csrf) {
          const form = new URLSearchParams();
          form.set("csrf", csrf);
          form.set("theme", next);
          fetch(prefUrl, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: form.toString(),
          }).catch(() => {});
        }
      });
    });
  }

  // ---------- mobile navigation ----------
  function initSidebar() {
    const sidebar = document.getElementById("sidebar");
    if (!sidebar) return;
    const backdrop = document.querySelector(".sidebar-backdrop");
    const openButton = document.querySelector("[data-sidebar-toggle]");
    const closeButtons = document.querySelectorAll("[data-sidebar-close]");

    function setOpen(open) {
      sidebar.classList.toggle("is-open", open);
      if (backdrop) backdrop.hidden = !open;
      if (openButton) openButton.setAttribute("aria-expanded", open ? "true" : "false");
      if (open) {
        const first = sidebar.querySelector("a, button");
        if (first) first.focus();
      } else if (openButton && sidebar.contains(document.activeElement)) {
        openButton.focus();
      }
    }

    if (openButton) {
      openButton.setAttribute("aria-expanded", "false");
      openButton.addEventListener("click", () => setOpen(!sidebar.classList.contains("is-open")));
    }
    closeButtons.forEach((button) => button.addEventListener("click", () => setOpen(false)));
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && sidebar.classList.contains("is-open")) setOpen(false);
    });
    window.matchMedia("(min-width: 961px)").addEventListener?.("change", (event) => {
      if (event.matches) setOpen(false);
    });
  }

  // ---------- destructive confirmations ----------
  function initConfirms() {
    document.addEventListener("submit", (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      const message = form.dataset.confirm;
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  }

  // ---------- copy buttons ----------
  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.className = "copy-fallback";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
    } finally {
      area.remove();
    }
  }

  function initCopyButtons() {
    document.addEventListener("click", async (event) => {
      const button = event.target instanceof Element ? event.target.closest("[data-copy-target]") : null;
      if (!button) return;
      const target = document.querySelector(button.dataset.copyTarget || "");
      if (!target) return;
      const text = "value" in target && typeof target.value === "string" ? target.value : (target.textContent || "").trim();
      if (!text) return;
      const label = button.querySelector("span");
      const original = label ? label.textContent : "";
      try {
        await copyText(text);
        button.classList.add("is-copied");
        if (label) label.textContent = ui("jsCopied", "Copied");
      } catch (_) {
        if (label) label.textContent = ui("jsCopyFailed", "Copy failed");
      }
      window.setTimeout(() => {
        button.classList.remove("is-copied");
        if (label) label.textContent = original;
      }, 1600);
    });
  }

  // ---------- live updates ----------
  function initLive() {
    const initial = document.getElementById("live-region");
    if (!initial || !initial.dataset.liveUrl) return;
    const pill = document.getElementById("live-pill");
    const pillLabel = pill ? pill.querySelector("[data-live-label]") : null;

    function setLive(online) {
      if (!pill) return;
      pill.classList.toggle("is-offline", !online);
      pill.querySelector(".live-dot")?.classList.toggle("is-on", online);
      if (pillLabel) pillLabel.textContent = online ? ui("jsLive", "Live") : ui("jsOffline", "Offline");
      pill.title = online ? ui("jsLive", "Live") : ui("jsOffline", "Offline");
    }

    let timer = 0;
    let refreshing = false;
    let pending = false;
    let shellRefreshTimer = 0;

    function scheduleRefresh(delay = 220) {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        if (refreshing) {
          pending = true;
          return;
        }
        void refreshRegion();
      }, delay);
    }

    async function refreshRegion() {
      const current = document.getElementById("live-region");
      if (!current) return;
      refreshing = true;
      pending = false;
      try {
        const response = await fetch(current.dataset.liveUrl, {
          credentials: "same-origin",
          cache: "no-store",
          headers: { Accept: "text/html" },
        });
        if (response.status === 401 || response.status === 403) {
          setLive(false);
          return;
        }
        if (!response.ok || response.redirected) return;
        const type = response.headers.get("content-type") || "";
        if (!type.includes("text/html")) return;
        const html = await response.text();
        const doc = new DOMParser().parseFromString(html, "text/html");
        const next = doc.getElementById("live-region");
        const now = document.getElementById("live-region");
        if (next && now) {
          now.replaceWith(document.importNode(next, true));
        }
        scheduleShellRefresh(80);
      } catch (_) {
        // EventSource will report reconnection state separately. Keep the
        // current snapshot visible instead of blanking the page.
      } finally {
        refreshing = false;
        if (pending) scheduleRefresh(120);
      }
    }

    function scheduleShellRefresh(delay) {
      window.clearTimeout(shellRefreshTimer);
      shellRefreshTimer = window.setTimeout(() => void refreshShell(), delay);
    }

    async function refreshShell() {
      if (!document.querySelector("[data-shell]")) return;
      try {
        const response = await fetch(`${base}/api/v1/overview`, {
          credentials: "same-origin",
          cache: "no-store",
          headers: { Accept: "application/json" },
        });
        if (!response.ok) return;
        const data = await response.json();
        if (!data || !data.machines || !data.jobs) return;
        const values = {
          connected: data.machines.connected,
          active: data.machines.active,
          running: data.jobs.running,
          pending: data.machines.pending,
        };
        document.querySelectorAll("[data-shell]").forEach((element) => {
          const key = element.dataset.shell;
          if (key in values) {
            element.textContent = String(values[key]);
          } else if (key === "pending-badge") {
            element.textContent = String(values.pending);
            element.hidden = values.pending === 0;
          } else if (key === "running-badge") {
            element.textContent = String(values.running);
            element.hidden = values.running === 0;
          }
        });
        const chipDot = document.querySelector(".fleet-chip .live-dot");
        if (chipDot) chipDot.classList.toggle("is-on", values.connected > 0);
      } catch (_) {
        // Leave the last known shell counts in place.
      }
    }

    const source = new EventSource(`${base}/events/stream`, { withCredentials: true });
    source.addEventListener("open", () => setLive(true));
    source.addEventListener("error", () => setLive(false));
    source.addEventListener("update", () => scheduleRefresh());
  }

  // ---------- machine table columns (server-persisted) ----------
  function initColumnChooser() {
    const boxes = Array.from(document.querySelectorAll("[data-col-toggle]"));
    if (!boxes.length) return;
    const tables = Array.from(document.querySelectorAll("[data-columns-table]"));
    const hidden = {};
    boxes.forEach((box) => {
      const name = box.dataset.colToggle;
      hidden[name] = tables.some((table) => table.classList.contains(`hide-col-${name}`));
    });
    function apply() {
      boxes.forEach((box) => {
        box.checked = hidden[box.dataset.colToggle] !== true;
      });
      tables.forEach((table) => {
        boxes.forEach((box) => {
          table.classList.toggle(`hide-col-${box.dataset.colToggle}`, hidden[box.dataset.colToggle] === true);
        });
      });
    }
    function save() {
      const prefUrl = body ? body.dataset.columnsPrefUrl : "";
      const csrf = body ? body.dataset.csrf : "";
      if (!prefUrl || !csrf) return;
      const form = new URLSearchParams();
      form.set("csrf", csrf);
      form.set("table", "machines");
      form.set("hidden_columns", boxes.filter((box) => hidden[box.dataset.colToggle] === true).map((box) => box.dataset.colToggle).join(","));
      fetch(prefUrl, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      }).catch(() => {});
    }
    boxes.forEach((box) => {
      box.addEventListener("change", () => {
        hidden[box.dataset.colToggle] = !box.checked;
        apply();
        save();
      });
    });
    apply();
  }

  // ---------- chart tooltips ----------
  function initChartTooltips() {
    const tip = document.createElement("div");
    tip.className = "chart-tooltip";
    tip.hidden = true;
    tip.setAttribute("role", "status");
    document.body.appendChild(tip);

    let active = null;

    function show(target, x, y) {
      active = target;
      const label = document.createElement("span");
      label.textContent = target.dataset.chartLabel || "";
      const value = document.createElement("strong");
      value.textContent = target.dataset.chartValue || "";
      tip.replaceChildren(label, value);
      tip.style.setProperty("--tip-x", `${Math.max(8, Math.min(x, window.innerWidth - 200))}px`);
      tip.style.setProperty("--tip-y", `${Math.max(44, y)}px`);
      tip.hidden = false;
    }

    function hide() {
      active = null;
      tip.hidden = true;
    }

    document.addEventListener("pointerover", (event) => {
      const target = event.target instanceof Element ? event.target.closest("[data-chart-label]") : null;
      if (target) show(target, event.clientX, event.clientY);
    });
    document.addEventListener("pointermove", (event) => {
      if (!active) return;
      tip.style.setProperty("--tip-x", `${Math.max(8, Math.min(event.clientX, window.innerWidth - 200))}px`);
      tip.style.setProperty("--tip-y", `${Math.max(44, event.clientY)}px`);
    });
    document.addEventListener("pointerout", (event) => {
      if (!active) return;
      const related = event.relatedTarget;
      if (related instanceof Node && active.contains(related)) return;
      hide();
    });
    document.addEventListener("focusin", (event) => {
      const target = event.target instanceof Element ? event.target.closest("[data-chart-label]") : null;
      if (!target) return;
      const rect = target.getBoundingClientRect();
      show(target, rect.left + rect.width / 2, rect.top);
    });
    document.addEventListener("focusout", (event) => {
      if (active && event.target === active) hide();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") hide();
    });
    window.addEventListener("scroll", hide, { passive: true });
    window.addEventListener("resize", hide);
  }

  // ---------- searchable custom pickers ----------
  function initPickers() {
    const pickers = Array.from(document.querySelectorAll("[data-picker]"));
    if (!pickers.length) return;

    function closeOthers(active) {
      pickers.forEach((picker) => {
        if (picker !== active && picker.open) picker.open = false;
      });
    }

    pickers.forEach((picker) => {
      const label = picker.querySelector("[data-picker-label]");
      const placeholder = picker.dataset.placeholder || "Select";
      const multiple = picker.hasAttribute("data-multiple");
      const search = picker.querySelector("[data-picker-search]");
      const empty = picker.querySelector("[data-picker-empty]");
      const options = Array.from(picker.querySelectorAll(".picker-option"));
      const inputs = options.map((option) => option.querySelector("input")).filter(Boolean);

      function selectedLabels() {
        return options
          .filter((option) => option.querySelector("input")?.checked)
          .map((option) => (option.querySelector("[data-picker-text]")?.textContent || option.textContent || "").trim())
          .filter(Boolean);
      }

      function update() {
        const picked = selectedLabels();
        if (label) {
          if (!picked.length) {
            label.textContent = placeholder;
            label.removeAttribute("title");
          } else {
            label.textContent = !multiple || picked.length <= 2
              ? picked.join(", ")
              : `${picked.slice(0, 2).join(", ")} +${picked.length - 2}`;
            label.title = picked.join(", ");
          }
        }
        picker.classList.toggle("has-value", picked.length > 0);
      }

      inputs.forEach((input) => {
        input.addEventListener("change", () => {
          if (!multiple && input.checked) picker.open = false;
          update();
        });
      });

      if (search) {
        search.addEventListener("input", () => {
          const query = search.value.trim().toLowerCase();
          let shown = 0;
          options.forEach((option) => {
            const matches = !query || (option.textContent || "").toLowerCase().includes(query);
            option.hidden = !matches;
            if (matches) shown += 1;
          });
          if (empty) empty.hidden = shown > 0;
        });
        search.addEventListener("keydown", (event) => {
          if (event.key === "Enter") {
            event.preventDefault();
          } else if (event.key === "Escape") {
            event.preventDefault();
            picker.open = false;
            picker.querySelector("summary")?.focus();
          }
        });
      }

      picker.querySelector("[data-picker-clear]")?.addEventListener("click", () => {
        inputs.forEach((input) => { input.checked = false; });
        update();
      });
      picker.querySelector("[data-picker-done]")?.addEventListener("click", () => {
        picker.open = false;
        picker.querySelector("summary")?.focus();
      });

      picker.addEventListener("toggle", () => {
        if (picker.open) {
          closeOthers(picker);
          window.setTimeout(() => search?.focus(), 0);
        } else if (search && search.value) {
          search.value = "";
          options.forEach((option) => { option.hidden = false; });
          if (empty) empty.hidden = true;
        }
      });

      update();
    });

    document.addEventListener("click", (event) => {
      if (!(event.target instanceof Element)) return;
      pickers.forEach((picker) => {
        if (picker.open && !picker.contains(event.target)) picker.open = false;
      });
    });
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      pickers.forEach((picker) => {
        if (!picker.open) return;
        const hadFocus = picker.contains(document.activeElement);
        picker.open = false;
        if (hadFocus) picker.querySelector("summary")?.focus();
      });
    });
  }


  // ---------- WebAuthn / passkeys ----------
  function base64URLToBuffer(value) {
    const text = String(value || "");
    const padded = text + "=".repeat((4 - (text.length % 4)) % 4);
    const binary = atob(padded.replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  function bufferToBase64URL(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function decodeCreationOptions(options) {
    const pk = options.publicKey;
    return {
      ...pk,
      challenge: base64URLToBuffer(pk.challenge),
      user: { ...pk.user, id: base64URLToBuffer(pk.user.id) },
      excludeCredentials: (pk.excludeCredentials || []).map((cred) => ({ ...cred, id: base64URLToBuffer(cred.id) })),
    };
  }

  function decodeRequestOptions(options) {
    const pk = options.publicKey;
    return {
      ...pk,
      challenge: base64URLToBuffer(pk.challenge),
      allowCredentials: (pk.allowCredentials || []).map((cred) => ({ ...cred, id: base64URLToBuffer(cred.id) })),
    };
  }

  function creationResponseJSON(credential) {
    const response = credential.response;
    const out = {
      id: credential.id,
      rawId: bufferToBase64URL(credential.rawId),
      type: credential.type,
      clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {},
      response: {
        clientDataJSON: bufferToBase64URL(response.clientDataJSON),
        attestationObject: bufferToBase64URL(response.attestationObject),
      },
    };
    if (credential.authenticatorAttachment) out.authenticatorAttachment = credential.authenticatorAttachment;
    if (response.getTransports) {
      const transports = response.getTransports();
      if (transports && transports.length) out.response.transports = transports;
    }
    if (response.getAuthenticatorData) out.response.authenticatorData = bufferToBase64URL(response.getAuthenticatorData());
    if (response.getPublicKey) {
      const publicKey = response.getPublicKey();
      if (publicKey) out.response.publicKey = bufferToBase64URL(publicKey);
    }
    if (response.getPublicKeyAlgorithm) out.response.publicKeyAlgorithm = response.getPublicKeyAlgorithm();
    return out;
  }

  function assertionResponseJSON(credential) {
    const response = credential.response;
    return {
      id: credential.id,
      rawId: bufferToBase64URL(credential.rawId),
      type: credential.type,
      clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {},
      response: {
        clientDataJSON: bufferToBase64URL(response.clientDataJSON),
        authenticatorData: bufferToBase64URL(response.authenticatorData),
        signature: bufferToBase64URL(response.signature),
        userHandle: response.userHandle ? bufferToBase64URL(response.userHandle) : undefined,
      },
    };
  }

  function showWebAuthnError(element, message) {
    const root = element.closest(".auth-card, .grant-card, .panel") || document;
    const box = root.querySelector("[data-webauthn-error]");
    if (!box) return;
    const text = box.querySelector("span");
    if (text) text.textContent = message;
    box.hidden = false;
  }

  function webAuthnFailureMessage(code) {
    if (code === "webauthn_unavailable") return ui("jsWebauthnUnsupported", "Passkeys and security keys require HTTPS and a hostname (or localhost).");
    return ui("jsWebauthnFailed", "Passkey or security key verification failed.");
  }

  async function postWebAuthnJSON(url, payload, withCSRF) {
    const headers = { "Content-Type": "application/json" };
    if (withCSRF && body && body.dataset.csrf) headers["X-CSRF-Token"] = body.dataset.csrf;
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers,
      body: JSON.stringify(payload || {}),
    });
    let data = {};
    try { data = await response.json(); } catch (_) { data = {}; }
    return { ok: response.ok, data };
  }

  function initWebAuthn() {
    document.querySelectorAll("[data-webauthn-login]").forEach((button) => {
      button.addEventListener("click", async () => {
        if (!window.PublicKeyCredential || !navigator.credentials) {
          showWebAuthnError(button, webAuthnFailureMessage("webauthn_unavailable"));
          return;
        }
        button.disabled = true;
        try {
          const begin = await postWebAuthnJSON(button.dataset.beginUrl, {}, false);
          if (!begin.ok || !begin.data.publicKey) {
            showWebAuthnError(button, webAuthnFailureMessage(begin.data.error));
            return;
          }
          const credential = await navigator.credentials.get({ publicKey: decodeRequestOptions(begin.data) });
          const finish = await postWebAuthnJSON(button.dataset.finishUrl, assertionResponseJSON(credential), false);
          if (!finish.ok || !finish.data.ok) {
            showWebAuthnError(button, webAuthnFailureMessage(finish.data.error));
            return;
          }
          window.location.assign(finish.data.redirect || "/");
        } catch (_) {
          showWebAuthnError(button, webAuthnFailureMessage(""));
        } finally {
          button.disabled = false;
        }
      });
    });

    document.querySelectorAll("form[data-webauthn-register]").forEach((form) => {
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const submit = form.querySelector('button[type="submit"]');
        if (!window.PublicKeyCredential || !navigator.credentials) {
          showWebAuthnError(form, webAuthnFailureMessage("webauthn_unavailable"));
          return;
        }
        if (submit) submit.disabled = true;
        try {
          const nameInput = form.querySelector('input[name="name"]');
          const begin = await postWebAuthnJSON(form.dataset.beginUrl, { name: nameInput ? nameInput.value : "" }, true);
          if (!begin.ok || !begin.data.publicKey) {
            showWebAuthnError(form, webAuthnFailureMessage(begin.data.error));
            return;
          }
          const credential = await navigator.credentials.create({ publicKey: decodeCreationOptions(begin.data) });
          const finish = await postWebAuthnJSON(form.dataset.finishUrl, creationResponseJSON(credential), true);
          if (!finish.ok || !finish.data.ok) {
            showWebAuthnError(form, webAuthnFailureMessage(finish.data.error));
            return;
          }
          window.location.assign(base + "/preferences?ok=webauthn_added#security");
        } catch (_) {
          showWebAuthnError(form, webAuthnFailureMessage(""));
        } finally {
          if (submit) submit.disabled = false;
        }
      });
    });
  }

  function init() {
    initTheme();
    initThemeToggles();
    initSidebar();
    initConfirms();
    initCopyButtons();
    initColumnChooser();
    initChartTooltips();
    initPickers();
    initWebAuthn();
    initLive();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
