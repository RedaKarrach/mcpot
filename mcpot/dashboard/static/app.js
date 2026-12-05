// mcpot dashboard: shortcuts, table navigation, live session list, theme, chart tooltips.
// No third-party code. The page works without this file; it only adds speed.
"use strict";

(function () {
  const help = document.getElementById("help");
  const search = document.getElementById("search");
  let pendingG = 0;

  function typing(target) {
    return target instanceof HTMLElement &&
      (target.isContentEditable || ["INPUT", "SELECT", "TEXTAREA"].includes(target.tagName));
  }

  // ------------------------------------------------------------ table rows

  function navTable() {
    return document.querySelector("table[data-nav]");
  }

  function rows() {
    const table = navTable();
    return table ? Array.from(table.querySelectorAll("tbody tr[data-href]")) : [];
  }

  function select(index) {
    const all = rows();
    if (!all.length) return;
    const current = all.findIndex((row) => row.classList.contains("is-selected"));
    const next = Math.max(0, Math.min(all.length - 1, index(current, all.length)));
    all.forEach((row) => row.classList.remove("is-selected"));
    all[next].classList.add("is-selected");
    all[next].scrollIntoView({ block: "nearest" });
  }

  function open(row) {
    if (row && row.dataset.href) window.location.assign(row.dataset.href);
  }

  document.addEventListener("click", (event) => {
    const target = event.target;
    if (!(target instanceof Element)) return;
    if (target.closest("a, button, input, select, label, summary")) return;
    const row = target.closest("tr[data-href]");
    if (row) open(row);
  });

  // ------------------------------------------------------------ shortcuts

  const goto = { o: "/", s: "/sessions", r: "/rules", a: "/audit" };

  document.addEventListener("keydown", (event) => {
    if (event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key === "Escape") {
      if (help && help.open) help.close();
      closeDropdowns(null);
      hideTip();
      if (typing(event.target)) event.target.blur();
      return;
    }
    if (typing(event.target)) return;
    const now = Date.now();
    if (pendingG && now - pendingG < 1200 && goto[event.key]) {
      pendingG = 0;
      event.preventDefault();
      const range = new URLSearchParams(window.location.search).get("range");
      window.location.assign(goto[event.key] + (range ? "?range=" + encodeURIComponent(range) : ""));
      return;
    }
    pendingG = 0;
    switch (event.key) {
      case "/":
        if (search) { event.preventDefault(); search.focus(); search.select(); }
        break;
      case "?":
        if (help) { event.preventDefault(); help.open ? help.close() : help.showModal(); }
        break;
      case "g":
        pendingG = now;
        break;
      case "j":
        event.preventDefault();
        select((i) => i + 1);
        break;
      case "k":
        event.preventDefault();
        select((i) => (i < 0 ? 0 : i - 1));
        break;
      case "Enter":
      case "o": {
        const row = rows().find((r) => r.classList.contains("is-selected"));
        if (row) { event.preventDefault(); open(row); }
        break;
      }
    }
  });

  document.querySelectorAll("[data-close-dialog]").forEach((button) => {
    button.addEventListener("click", () => button.closest("dialog").close());
  });
  document.querySelectorAll("[data-open-help]").forEach((button) => {
    button.addEventListener("click", () => { if (help && !help.open) help.showModal(); });
  });

  // ------------------------------------------------------------ theme

  // The server renders <html data-theme> from this cookie, so there is no flash.
  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.addEventListener("click", () => {
      const root = document.documentElement;
      const next = root.dataset.theme === "dark" ? "light" : "dark";
      if (next === "dark") root.dataset.theme = "dark"; else delete root.dataset.theme;
      document.cookie = "mcpot_theme=" + next + "; Path=/; Max-Age=31536000; SameSite=Strict";
    });
  });

  // ------------------------------------------------------------ menus

  function closeDropdowns(except) {
    document.querySelectorAll("details[data-dropdown][open]").forEach((menu) => {
      if (menu !== except) menu.removeAttribute("open");
    });
  }

  document.addEventListener("click", (event) => {
    const target = event.target;
    closeDropdowns(target instanceof Element ? target.closest("details[data-dropdown]") : null);
  });

  // ------------------------------------------------------------ chart tooltips

  // Marks carry data-tip-title and data-tip ("label|value;label|value"); the last
  // row is drawn as a total when its label is "Total". Text only, never HTML.
  const tip = document.getElementById("tooltip");
  let tipFor = null;

  function hideTip() {
    if (tip) tip.hidden = true;
    tipFor = null;
  }

  function fillTip(mark) {
    tip.replaceChildren();
    const title = document.createElement("div");
    title.className = "tooltip-title";
    title.textContent = mark.dataset.tipTitle || "";
    tip.append(title);
    (mark.dataset.tip || "").split(";").filter(Boolean).forEach((pair) => {
      const cut = pair.lastIndexOf("|");
      const row = document.createElement("div");
      const label = document.createElement("span");
      const value = document.createElement("b");
      label.textContent = pair.slice(0, cut);
      value.textContent = pair.slice(cut + 1);
      row.className = "tooltip-row" + (label.textContent === "Total" ? " total" : "");
      row.append(label, value);
      tip.append(row);
    });
  }

  function placeTip(x, y) {
    const pad = 14;
    const box = tip.getBoundingClientRect();
    let left = x + pad;
    let top = y + pad;
    if (left + box.width > window.innerWidth - 8) left = x - box.width - pad;
    if (top + box.height > window.innerHeight - 8) top = y - box.height - pad;
    tip.style.left = Math.max(8, left) + "px";
    tip.style.top = Math.max(8, top) + "px";
  }

  function markAt(target) {
    return target instanceof Element ? target.closest("[data-tip]") : null;
  }

  if (tip) {
    document.addEventListener("mousemove", (event) => {
      const mark = markAt(event.target);
      if (!mark) { if (tipFor) hideTip(); return; }
      if (mark !== tipFor) { fillTip(mark); tip.hidden = false; tipFor = mark; }
      placeTip(event.clientX, event.clientY);
    });
    document.addEventListener("focusin", (event) => {
      const mark = markAt(event.target);
      if (!mark) { hideTip(); return; }
      fillTip(mark);
      tip.hidden = false;
      tipFor = mark;
      const box = mark.getBoundingClientRect();
      placeTip(box.left + box.width / 2, box.top);
    });
    window.addEventListener("scroll", hideTip, { passive: true });
  }

  // ------------------------------------------------------------ filters

  document.querySelectorAll("form[data-autosubmit] select").forEach((field) => {
    field.addEventListener("change", () => field.form.requestSubmit());
  });

  // ------------------------------------------------------------ live list

  const live = document.getElementById("live");
  const table = navTable();
  if (live && table && table.dataset.partial) {
    let timer = 0;
    const key = "mcpot.live";
    live.checked = window.localStorage.getItem(key) !== "off";

    async function refresh() {
      const slow = window.setTimeout(() => table.setAttribute("aria-busy", "true"), 400);
      try {
        const response = await fetch(table.dataset.partial, {
          credentials: "same-origin",
          headers: { accept: "text/html" },
        });
        if (response.redirected || response.status === 401) {
          window.location.reload();
          return;
        }
        if (!response.ok) return;
        const selected = table.querySelector("tr.is-selected");
        const keep = selected ? selected.dataset.href : null;
        const html = await response.text();
        const template = document.createElement("template");
        template.innerHTML = html;
        const body = template.content.querySelector("tbody");
        const count = template.content.querySelector("[data-count]");
        if (body) table.querySelector("tbody").replaceWith(body);
        const target = document.querySelector("[data-count]");
        if (count && target) target.textContent = count.textContent;
        if (keep) {
          const again = table.querySelector(`tr[data-href="${CSS.escape(keep)}"]`);
          if (again) again.classList.add("is-selected");
        }
      } finally {
        window.clearTimeout(slow);
        table.removeAttribute("aria-busy");
      }
    }

    function schedule() {
      window.clearInterval(timer);
      if (live.checked) timer = window.setInterval(refresh, 10000);
    }

    live.addEventListener("change", () => {
      window.localStorage.setItem(key, live.checked ? "on" : "off");
      schedule();
      if (live.checked) refresh();
    });
    schedule();
  }
})();
