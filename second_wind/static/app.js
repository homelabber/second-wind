"use strict";

// --- small helpers -----------------------------------------------------------

/** Creates an element. Text always goes in as text, never as HTML, so names from VMs, disks or logs can't run code. */
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked" || k === "selected") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

class ApiError extends Error {
  constructor(status, data) {
    super(data.error || "Something went wrong");
    this.status = status;
    this.data = data;
  }
}

/** Calls the server and returns its answer. Throws ApiError with a message fit to show. A 401 leads back to sign-in. */
async function api(method, path, body) {
  let r;
  try {
    r = await fetch("/api/" + path, {
      method,
      headers: { "Content-Type": "application/json" },
      body: method === "GET" ? undefined : JSON.stringify(body || {}),
    });
  } catch {
    throw new ApiError(0, { error: "The backup server can't be reached" });
  }
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "login") {
    start();
    throw new ApiError(401, data);
  }
  if (!r.ok) throw new ApiError(r.status, data);
  return data;
}

/** Bytes as MB, GB or TB. */
const size = (n) => {
  if (!n) return "0 MB";
  const units = ["MB", "GB", "TB"];
  let v = n / 2 ** 20,
    i = 0;
  while (v >= 1000 && i < 2) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? Math.round(v) : v >= 1 ? +v.toFixed(1) : "< 1"} ${units[i]}`;
};
const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
const dayKey = (d) => `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
const clock = (d) => d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

/** A moment in the person's own time zone, as "Today 14:05" when it is near. */
function formatTime(iso) {
  if (!iso) return "Never";
  const d = new Date(iso),
    today = new Date(),
    shift = (n) => {
      const x = new Date(today);
      x.setDate(x.getDate() + n);
      return dayKey(x);
    };
  if (dayKey(d) === shift(0)) return `Today ${clock(d)}`;
  if (dayKey(d) === shift(-1)) return `Yesterday ${clock(d)}`;
  if (dayKey(d) === shift(1)) return `Tomorrow ${clock(d)}`;
  const year = d.getFullYear() === today.getFullYear() ? undefined : "numeric";
  return `${d.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short", year })}, ${clock(d)}`;
}

/** The same, for the middle of a sentence. */
const timeInText = (iso) => formatTime(iso).replace(/^(Today|Yesterday|Tomorrow|Never)/, (w) => w.toLowerCase());

/** How long an activity took, or nothing while it runs. */
function lasted(a) {
  if (!a.started || !a.finished) return "";
  const s = Math.round((new Date(a.finished) - new Date(a.started)) / 1000);
  return s < 60
    ? `${s} s`
    : s < 3600
      ? `${Math.round(s / 60)} min`
      : `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
}

/** A short message in the corner that goes away by itself. */
function toast(text) {
  const t = h("div", { class: "toast" }, text);
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), 4500);
}

const STATUS = {
  queued: "Waiting",
  running: "Running",
  success: "Done",
  warning: "Done, with warnings",
  failed: "Failed",
  cancelled: "Cancelled",
};
const KIND = {
  backup: "Backup",
  verify: "Check",
  restore: "Restore",
  replace: "Replace",
  prune: "Retention",
  cleanup: "Clean-up",
  rekey: "New key",
  copy: "Second copy",
  test: "Restore test",
  recover: "Recovery",
};
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const state = (status) => h("span", { class: `state ${status}` }, STATUS[status]);
const button = (text, onclick, cls, extra) => h("button", { type: "button", class: cls, onclick, ...extra }, text);
/** A labelled input. People without a password here confirm in another way; see currentPassword(). */
const field = (label, input, hint) =>
  input.type === "hidden"
    ? [input, confirmNote()]
    : h("label", { class: "field" }, h("span", {}, label), input, hint && h("small", {}, hint));
const check = (label, input, hint) =>
  h(
    "label",
    { class: "check" },
    input,
    h("span", {}, label, hint && h("span", { class: "soft small" }, h("br"), hint)),
  );
const empty = (title, text, action) => h("div", { class: "panel none" }, h("h2", {}, title), h("p", {}, text), action);
/** Whether the Cthulhu theme is on. The server sets the class in the page; applyTheme() follows later changes. */
const themed = () => document.documentElement.classList.contains("cthulhu");
const icon = () => `/static/icon${themed() ? "-cthulhu" : ""}.svg`;
function applyTheme(on) {
  document.documentElement.classList.toggle("cthulhu", on);
  const link = document.querySelector("link[rel=icon]");
  if (link.getAttribute("href") !== icon()) link.href = icon();
}
/** A line of Lovecraft per page, for atmosphere only. Anything a person must act on stays in plain words. */
const OMENS = {
  overview: "In his house at R'lyeh, dead Cthulhu waits dreaming.",
  vms: "The most merciful thing is that they are all accounted for.",
  jobs: "Rites to be performed when the stars are right.",
  backups: "That is not dead which can eternal lie,",
  restore: "and with strange aeons even death may die.",
  reports: "A census of the drowned city.",
  activity: "Recovered from the expedition's journal.",
  settings: "Do not call up that which you cannot put down.",
  audit: "Every hand that touched the seal is written here.",
  account: "The name by which the deep will know you.",
};
const omen = (text) => themed() && text && h("p", { class: "omen" }, text);
const heading = (title, text, ...actions) =>
  h(
    "div",
    { class: "head" },
    h("div", {}, h("h1", {}, title), text && h("p", {}, text), omen(OMENS[route()[0]])),
    h("div", { class: "bar" }, actions),
  );
const table = (columns, rows) =>
  h(
    "div",
    { class: "panel scroll" },
    h(
      "table",
      {},
      h(
        "thead",
        {},
        h(
          "tr",
          {},
          columns.map((c) => h("th", { class: c.num ? "num" : c.wide && "wide", scope: "col" }, c.text ?? c)),
        ),
      ),
      h("tbody", {}, rows),
    ),
  );

/** Runs an action started by a button; errors appear as a toast. */
async function attempt(action, done) {
  try {
    await action();
    if (done) toast(done);
    await refresh();
  } catch (e) {
    toast(e.message);
  }
}

/** A form in a dialog. `submit` may throw; the message then appears in the form. */
function dialog({ title, body, submit, label = "Save", danger, cancel = "Cancel" }) {
  const error = h("p", { class: "note error", role: "alert" });
  const go = submit && h("button", { class: "main" }, label);
  const close = () => {
    box.close();
    box.remove();
  };
  const form = h(
    "form",
    {
      onsubmit: async (e) => {
        e.preventDefault();
        if (!submit) return close();
        error.textContent = "";
        go.disabled = true;
        const before = go.textContent;
        go.textContent = "Working…";
        try {
          if ((await submit()) !== false) {
            close();
            await refresh();
          }
        } catch (x) {
          error.textContent = x.message;
          error.scrollIntoView({ block: "nearest" });
        }
        go.disabled = false;
        go.textContent = before;
      },
    },
    h("header", {}, h("h2", { id: "dialog-title" }, title)),
    h("div", { class: "form" }, body, error),
    h(
      "footer",
      {},
      danger &&
        button(
          danger.label,
          async () => {
            try {
              if ((await danger.action()) !== false) {
                close();
                await refresh();
              }
            } catch (x) {
              error.textContent = x.message;
            }
          },
          "danger",
        ),
      button(cancel, close),
      go,
    ),
  );
  const box = h("dialog", { "aria-labelledby": "dialog-title", oncancel: () => setTimeout(() => box.remove()) }, form);
  document.body.append(box);
  box.showModal();
  return { close };
}

/** Asks before something that is hard to undo. Resolves to true or false. */
const confirmBox = (title, text, label) =>
  new Promise((resolve) => {
    let answer = false;
    dialog({
      title,
      body: h("p", {}, text),
      label,
      submit: () => {
        answer = true;
      },
    });
    document.querySelector("dialog:last-of-type").addEventListener("close", () => resolve(answer));
  });

// --- data --------------------------------------------------------------------

const data = {
  overview: null,
  activities: [],
  vms: null,
  vmError: "",
  backups: null,
  unsigned: [],
  problems: [],
  report: null,
  log: null,
  users: null,
  audit: null,
};
const ui = {
  restore: { vm: "", backup: "", mode: "" },
  restoreSearch: "",
  vmSearch: "",
  backupSearch: "",
  backupStorage: "",
  auditSearch: "",
  shown: 100,
};
let timer = 0,
  drawn = "",
  generation = 0;

const active = () => data.activities.filter((a) => a.status === "running" || a.status === "queued");
const storageName = (id) => data.overview.repositories.find((r) => r.id === id)?.name || "Removed storage";
const connected = () => Boolean(data.overview.nutanix.host);

/** VMs and backups: slow to read, so only loaded at the start and after something changed. */
async function loadLists(fresh) {
  data.users = data.audit = null; // likewise
  data.report = null; // read again when its page is shown
  if (connected()) {
    try {
      data.vms = await api("GET", "vms" + (fresh ? "?fresh" : ""));
      data.vmError = "";
    } catch (e) {
      data.vmError = e.message;
    }
  } else {
    data.vms = null;
    data.vmError = "";
  }
  if (data.overview.repositories.length) {
    const r = await api("GET", "backups");
    // Kept apart, so that a forged backup never counts as protection or gets offered for a restore.
    data.backups = r.backups.filter((b) => b.trusted);
    data.unsigned = r.backups.filter((b) => !b.trusted);
    data.problems = r.problems;
  } else {
    data.backups = [];
    data.unsigned = [];
    data.problems = [];
  }
}

/** What changes by itself. Returns true when an activity has just finished. */
async function loadLive() {
  const wasActive = active().map((a) => a.id);
  [data.overview, data.activities] = await Promise.all([api("GET", "overview"), api("GET", "activities")]);
  applyTheme(data.overview.cthulhu);
  const [page, id] = route();
  data.log = page === "activity" && id ? await api("GET", "activities/" + id).catch(() => null) : null;
  const still = new Set(active().map((a) => a.id));
  return wasActive.some((a) => !still.has(a));
}

/** Reload everything after a change the person made. */
async function refresh() {
  await loadLive();
  draw();
  await loadLists();
  draw();
}

/** Keeps the page up to date: quickly while something runs, slowly otherwise, never in a hidden tab. */
async function poll() {
  clearTimeout(timer);
  const mine = generation;
  if (!document.hidden) {
    try {
      if (await loadLive()) await loadLists();
      if (mine === generation) draw();
    } catch (e) {
      if (e.status === 401) return;
    }
  }
  if (mine === generation) timer = setTimeout(poll, active().length ? 1500 : 8000);
}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && data.overview) poll();
});

// --- frame -------------------------------------------------------------------

/** Each page's title and the role it needs. The server checks roles too; this only hides what wouldn't work. */
const PAGES = {
  overview: ["Overview"],
  vms: ["Virtual machines"],
  jobs: ["Jobs"],
  backups: ["Backups"],
  restore: ["Restore", "operator"],
  reports: ["Reports"],
  activity: ["Activity"],
  audit: ["Audit log", "admin"],
  settings: ["Settings", "admin"],
  account: ["Your account"],
};
const ROLES = { viewer: "Viewer", operator: "Operator", admin: "Administrator" };
/** Whether the signed-in person's role includes this one. */
const can = (role) => {
  const order = Object.keys(ROLES);
  return !role || order.indexOf(data.overview?.me.role) >= order.indexOf(role);
};
/** The page and the id in the address, such as #/activity/1a2b. */
const route = () => {
  const [p, id] = location.hash.replace(/^#\/?/, "").split("/");
  return [Object.hasOwn(PAGES, p) && can(PAGES[p][1]) ? p : "overview", id];
};

/** Redraws everything if anything changed, keeping focus, cursor and the position in the log. */
function draw(force) {
  const [page, id] = route();
  const now = JSON.stringify([page, id, data, ui, new Date().getHours()]);
  if (!force && now === drawn) return;
  drawn = now;
  const focus = document.activeElement,
    keep = focus?.id && !focus.closest("dialog") && [focus.id, focus.selectionStart];
  const logBox = document.querySelector(".log"),
    logTop =
      logBox && (logBox.scrollTop + logBox.clientHeight >= logBox.scrollHeight - 30 ? Infinity : logBox.scrollTop);
  document.title = `${PAGES[page][0]} · Second Wind`;
  const n = active().length;
  document.getElementById("app").replaceChildren(
    h(
      "div",
      { class: "frame" },
      h(
        "div",
        { class: "side" },
        h("div", { class: "brand" }, h("img", { src: icon(), alt: "" }), "Second Wind"),
        h(
          "nav",
          { "aria-label": "Main" },
          Object.entries(PAGES).map(
            ([key, [text, role]]) =>
              can(role) &&
              h(
                "a",
                { href: "#/" + key, "aria-current": key === page && "page" },
                text,
                key === "activity" && n > 0 && h("span", { class: "state running small" }, n),
              ),
          ),
        ),
        h("div", { class: "who soft small" }, data.overview.me.name),
        button(
          "Sign out",
          async () => {
            await api("POST", "logout");
            start();
          },
          "plain out",
        ),
      ),
      h("main", {}, VIEWS[page](id)),
    ),
  );
  if (keep) {
    const el = document.getElementById(keep[0]);
    el?.focus({ preventScroll: true });
    if (keep[1] !== null && keep[1] !== undefined) {
      try {
        el?.setSelectionRange(keep[1], keep[1]);
      } catch {
        /* not a text box */
      }
    }
  }
  const log = document.querySelector(".log");
  if (log) log.scrollTop = logTop === null ? Infinity : logTop === Infinity ? log.scrollHeight : logTop;
}
window.addEventListener("hashchange", () => {
  document.querySelectorAll("dialog").forEach((d) => {
    d.close();
    d.remove();
  });
  if (data.overview) {
    ui.shown = 100;
    scrollTo(0, 0);
    poll();
    draw();
  }
});

// --- overview ----------------------------------------------------------------

const shareOf = (p) => (p.total ? Math.min(100, (100 * p.done) / p.total) : null);
const amountOf = (p) =>
  !p.total ? "" : p.unit ? `${p.done} of ${p.total} ${p.unit}` : `${size(p.done)} of ${size(p.total)}`;

/** A running or waiting activity with its progress and a Cancel button. */
function progressCard(a) {
  const p = a.progress || {},
    several = p.at_once?.length ? p.at_once : null;
  const parts = several
    ? [`${plural(several.length, "VM")} at the same time`, `${p.vm_number - 1} of ${p.vm_count} finished`]
    : [p.vm && (p.vm_count > 1 ? `${p.vm} (${p.vm_number} of ${p.vm_count})` : p.vm), p.step, amountOf(p)];
  return h(
    "div",
    { class: "panel pad job-now" },
    h(
      "div",
      {},
      h(
        "div",
        {},
        h("strong", {}, `${KIND[a.kind]}: ${a.title}`),
        h(
          "div",
          { class: "soft" },
          a.status === "queued" ? "Waiting for its turn" : parts.filter(Boolean).join(" · ") || "Starting",
        ),
      ),
      h(
        "div",
        {},
        h("a", { class: "button", href: "#/activity/" + a.id }, "Details"),
        " ",
        can("operator") &&
          button(
            a.cancelling ? "Cancelling…" : "Cancel",
            () => attempt(() => api("POST", `activities/${a.id}/cancel`)),
            "",
            { disabled: a.cancelling },
          ),
      ),
    ),
    a.status === "running" &&
      (several
        ? several.map((w) =>
            h(
              "div",
              { class: "worker" },
              h("div", { class: "small" }, [w.vm, w.step, amountOf(w)].filter(Boolean).join(" · ")),
              meter(shareOf(w)),
            ),
          )
        : meter(shareOf(p))),
  );
}

/** Progress bar. `share` is a percentage, or null when the end isn't known. */
function meter(share) {
  const fill = h("i");
  if (share !== null) fill.style.width = share + "%";
  return h(
    "div",
    {
      class: "meter" + (share === null ? " busy" : ""),
      role: "progressbar",
      "aria-valuenow": share === null ? null : Math.round(share),
      "aria-valuemin": 0,
      "aria-valuemax": 100,
    },
    fill,
  );
}

/** The first-time steps, or null once they are all done. */
function setupSteps() {
  const o = data.overview;
  if (!can("admin")) return null;
  const steps = [
    [
      connected(),
      "Connect to Nutanix",
      "The address of Prism Central and an account that can manage VMs.",
      "Connect",
      () => nutanixDialog(),
    ],
    [
      o.repositories.length > 0,
      "Choose where backups go",
      "A shared folder on your Synology, or an Azure storage container.",
      "Add storage",
      () => storageDialog(),
    ],
    [
      o.jobs.length > 0,
      "Create a backup job",
      "Pick the VMs, a schedule and how long to keep backups.",
      "Create job",
      () => jobDialog(),
    ],
  ];
  const next = steps.findIndex((s) => !s[0]);
  if (next < 0) return null;
  return [
    heading("Set up your backups", "Three steps, then backups run on their own."),
    h(
      "ol",
      { class: "panel steps" },
      steps.map(([done, title, text, label, go], i) =>
        h(
          "li",
          { class: done && "done" },
          h("b", { "aria-label": done ? "Done" : "Step " + (i + 1) }, done ? "✓" : i + 1),
          h("div", { class: "grow" }, h("h2", {}, title), h("p", { class: "soft" }, text)),
          !done && button(label, go, i === next ? "main" : "", { disabled: i > next }),
        ),
      ),
    ),
    h("div", { class: "bar" }),
  ];
}

/** What needs a look, as [level, title, text, [button, action]]. */
function attention() {
  const o = data.overview,
    list = [];
  if (data.vmError)
    list.push(["failed", "Nutanix can't be read", data.vmError, ["Settings", () => (location.hash = "#/settings")]]);
  for (const p of data.problems)
    list.push([
      "failed",
      `Storage ${p.name} can't be read`,
      p.message,
      ["Settings", () => (location.hash = "#/settings")],
    ]);
  for (const j of o.jobs) {
    if (j.last?.status === "failed" && !j.running)
      list.push([
        "failed",
        `Job ${j.name} failed ${timeInText(j.last.finished)}`,
        j.last.message,
        ["Details", () => (location.hash = "#/activity/" + j.last.id)],
      ]);
    if (!j.schedule)
      list.push([
        "warning",
        `Job ${j.name} has no schedule`,
        "It only runs when you start it.",
        ["Edit job", () => jobDialog(j)],
      ]);
  }
  if (data.unsigned.length)
    list.push([
      "failed",
      `${plural(data.unsigned.length, "backup is", "backups are")} not signed by this server`,
      "They could be forged, so they can't be restored for now.",
      ["Review", () => (location.hash = "#/backups")],
    ]);
  if (o.alerts.problem) list.push(["failed", "Alerts don't get through", o.alerts.problem, ["Settings", alertsDialog]]);
  if (!o.alerts.when && o.jobs.length)
    list.push([
      "warning",
      "Nobody is told when a backup fails",
      "Get an email, or a message in Teams or Slack.",
      ["Set up alerts", alertsDialog],
    ]);
  if (o.refused.length)
    list.push([
      "failed",
      `${plural(o.refused.length, "cluster member has", "cluster members have")} a certificate you haven't approved`,
      `Backups can't download disks from ${o.refused.slice(0, 3).join(", ")} until you do.`,
      ["Review", () => memberCertificates().catch((e) => toast(e.message))],
    ]);
  if (!o.key_saved)
    list.push([
      "warning",
      "Your recovery key isn't saved yet",
      "If this server is lost, a new one needs the key to recognize your backups.",
      ["Show key", recoveryKey],
    ]);
  for (const r of o.repositories) {
    const s = o.space[r.id];
    if (s && (s.free < s.total / 10 || (s.days_left !== null && s.days_left < 14)))
      list.push([
        "warning",
        `Storage ${r.name} is getting full`,
        `${size(s.free)} free of ${size(s.total)}` +
          (s.days_left !== null ? `, full in about ${plural(s.days_left, "day")} at this rate.` : "."),
        ["Reports", () => (location.hash = "#/reports")],
      ]);
  }
  if (o.failed_tests.length)
    list.push([
      "failed",
      `${plural(o.failed_tests.length, "VM", "VMs")} failed the last restore test`,
      o.failed_tests.slice(0, 6).join(", "),
      ["Reports", () => (location.hash = "#/reports")],
    ]);
  for (const j of o.jobs)
    if (j.last_copy?.status === "failed" && !j.copying)
      list.push([
        "failed",
        `The second copy of ${j.name} failed ${timeInText(j.last_copy.finished)}`,
        j.last_copy.message,
        ["Details", () => (location.hash = "#/activity/" + j.last_copy.id)],
      ]);
  const bare = (data.vms || []).filter((v) => !v.jobs.length && !v.itself);
  if (bare.length && o.jobs.length)
    list.push([
      "warning",
      `${plural(bare.length, "VM is", "VMs are")} not in any job`,
      bare
        .slice(0, 6)
        .map((v) => v.name)
        .join(", ") + (bare.length > 6 ? ` and ${bare.length - 6} more` : ""),
      ["Show VMs", () => (location.hash = "#/vms")],
    ]);
  if (can("admin")) return list;
  // Others see what is wrong, but not the buttons and reminders for what only an administrator can do.
  const open = (i) => ["Details", "Reports", "Show VMs"].includes(i[3][0]);
  return list.filter((i) => i[0] === "failed" || open(i)).map((i) => (open(i) ? i : i.slice(0, 3)));
}

function overviewPage() {
  const o = data.overview,
    steps = setupSteps();
  const running = active().map(progressCard);
  if (steps) return [steps, running];
  const newest = data.backups?.[0];
  const issues = attention(),
    bad = issues.filter((i) => i[0] === "failed").length;
  return [
    heading(
      bad
        ? plural(bad, "problem needs", "problems need") + " attention"
        : !data.backups
          ? "Overview"
          : !newest
            ? "Ready for the first backup"
            : issues.length
              ? "Backups are working"
              : "Everything is backed up",
      newest
        ? `Latest backup: ${newest.vm_name}, ${timeInText(newest.created)}.`
        : data.backups
          ? "No backups have been made yet."
          : "Reading your backups…",
    ),
    running.length > 0 && h("section", {}, h("h2", {}, "Now"), h("div", { class: "form" }, running)),
    issues.length > 0 &&
      h(
        "section",
        {},
        h("h2", {}, "Needs attention"),
        h(
          "div",
          { class: "panel rows" },
          issues.map(([level, title, text, act]) =>
            h(
              "div",
              {},
              h(
                "div",
                { class: "grow" },
                h("span", { class: "state " + level }, h("strong", {}, title)),
                h("div", { class: "soft" }, text),
              ),
              act && button(...act),
            ),
          ),
        ),
      ),
    h("section", {}, h("h2", {}, "Jobs"), jobTable()),
    h(
      "section",
      {},
      h("h2", {}, "Storage"),
      h(
        "div",
        { class: "panel rows" },
        o.repositories.map((r) => {
          const mine = (data.backups || []).filter((b) => b.repository === r.id);
          return h(
            "div",
            {},
            h("div", { class: "grow" }, h("strong", {}, r.name), h("div", { class: "soft" }, place(r))),
            h(
              "span",
              { class: "soft" },
              data.backups
                ? `${plural(mine.length, "backup")}, ${size(mine.reduce((s, b) => s + b.written, 0))} added`
                : "",
            ),
          );
        }),
      ),
    ),
  ];
}

const place = (r) =>
  r.type === "smb"
    ? `//${r.server}/${r.share}${r.folder ? "/" + r.folder : ""}`
    : r.type === "azure"
      ? `Azure container ${r.container}, ${r.tier} tier`
      : r.path;

/** How the backups in a storage are protected. */
const protection = (r) =>
  [
    r.has_data_key ? "Encrypted" : "Not encrypted",
    r.lock_days && `files locked for ${plural(r.lock_days, "day")}`,
    r.snapshot_days && "snapshots watched",
  ]
    .filter(Boolean)
    .join(", ");

// --- jobs --------------------------------------------------------------------

function scheduleText(s) {
  if (!s) return "Only by hand";
  const d = s.days,
    days = d.length === 7 ? "Every day" : d.join() === "0,1,2,3,4" ? "Weekdays" : d.map((i) => DAYS[i]).join(", ");
  const at = clock(new Date("2000-01-01T" + s.time));
  if (s.every) return `${days}, every ${s.every === 1 ? "hour" : s.every + " hours"} from ${at}`;
  return `${days} at ${at}`;
}

/** What a job backs up, shortened. */
function jobVms(j) {
  const all = [...j.vms, ...(j.categories || []).map((c) => c.name)];
  return all.slice(0, 3).join(", ") + (all.length > 3 ? ` and ${all.length - 3} more` : "");
}

const RULES = { last: "Most recent", daily: "Days", weekly: "Weeks", monthly: "Months" };
/** The four numbers that say which backups to keep. Returns the element and a function that reads them. */
function retentionFields(saved) {
  const numbers = Object.fromEntries(
    Object.keys(RULES).map((k) => [
      k,
      h("input", { type: "number", min: 0, max: 1000, value: saved[k] || "", placeholder: "0" }),
    ]),
  );
  const box = h(
    "div",
    { class: "pair tight" },
    Object.entries(RULES).map(([k, t]) => field(t, numbers[k])),
  );
  const read = () =>
    Object.fromEntries(
      Object.entries(numbers)
        .filter(([, el]) => el.value)
        .map(([k, el]) => [k, Number(el.value)]),
    );
  return [box, read];
}

/** Days and a time. Returns the element and a function that reads them. */
function scheduleFields(saved, often) {
  const time = h("input", { type: "time", value: saved?.time || "01:00", "aria-label": "Start time" });
  const every = h(
    "select",
    {},
    [0, 12, 8, 6, 4, 3, 2, 1].map((n) =>
      h(
        "option",
        { value: n, selected: n === (saved?.every || 0) },
        n === 0 ? "Once" : n === 1 ? "Every hour" : `Every ${n} hours`,
      ),
    ),
  );
  const days = DAYS.map((d, i) => h("input", { type: "checkbox", checked: saved ? saved.days.includes(i) : true }));
  const box = h(
    "div",
    { class: "form" },
    h(
      "div",
      { class: "pair" },
      field(`Start time (server time, ${data.overview.timezone})`, time),
      often && field("On each of these days", every),
    ),
    h(
      "div",
      { class: "days" },
      days.map((d, i) => h("label", {}, d, h("span", {}, DAYS[i]))),
    ),
  );
  const read = () => ({
    time: time.value,
    days: days.flatMap((d, i) => (d.checked ? [i] : [])),
    every: Number(every.value),
  });
  return [box, read];
}

function jobTable() {
  return table(
    ["Job", "Schedule", "Last run", ""],
    data.overview.jobs.map((j) =>
      h(
        "tr",
        {},
        h(
          "td",
          {},
          h("strong", {}, j.name),
          h(
            "div",
            { class: "soft small" },
            `${jobVms(j)} → ${storageName(j.repository)}${j.copy ? ", copied to " + storageName(j.copy.repository) : ""}`,
          ),
        ),
        h(
          "td",
          {},
          scheduleText(j.schedule),
          j.next && h("div", { class: "soft small" }, `Next: ${timeInText(j.next)}`),
        ),
        h(
          "td",
          {},
          j.running
            ? state(j.running.status)
            : j.last
              ? h("a", { href: "#/activity/" + j.last.id }, state(j.last.status))
              : h("span", { class: "soft" }, "Not yet"),
          !j.running && j.last && h("div", { class: "soft small nowrap" }, formatTime(j.last.finished)),
        ),
        h(
          "td",
          { class: "acts" },
          can("admin") && button("Edit", () => jobDialog(j), "plain"),
          can("operator") &&
            j.copy &&
            button("Copy now", () => attempt(() => api("POST", `jobs/${j.id}/copy`), "Second copy started"), "plain", {
              disabled: Boolean(j.copying),
            }),
          can("operator") &&
            button("Back up now", () => attempt(() => api("POST", `jobs/${j.id}/run`), `${j.name} started`), "", {
              disabled: Boolean(j.running),
            }),
        ),
      ),
    ),
  );
}

function jobsPage() {
  const o = data.overview,
    add = can("admin") && button("Create job", () => jobDialog(), "main");
  return [
    heading("Jobs", "A job backs up a set of VMs to one storage, on a schedule.", o.jobs.length > 0 && add),
    o.jobs.length ? jobTable() : empty("No jobs yet", "Create one to start backing up.", add),
  ];
}

/** For VMs that are Prism Central, or only have its address. */
const ITSELF = {
  yes: "Prism Central, can't be backed up here",
  maybe: "Looks like Prism Central, which can't be backed up here",
};

/** Create or edit a job. `preset` holds VM names to tick for a new one. */
function jobDialog(job, preset = []) {
  const o = data.overview;
  if (!o.repositories.length) return void toast("Add storage first");
  const known = (data.vms || []).map((v) => v.name),
    itself = Object.fromEntries((data.vms || []).filter((v) => v.itself).map((v) => [v.name, v.itself])),
    chosen = new Set((job ? job.vms : preset).filter((n) => itself[n] !== "yes"));
  const j = job || {
    name: o.jobs.length ? "" : "Nightly",
    schedule: { time: "01:00", days: [0, 1, 2, 3, 4, 5, 6] },
    retention: { last: 3, daily: 7, weekly: 4, monthly: 6 },
    consistency: "crash",
  };
  const name = h("input", { value: j.name, required: true, maxlength: 60 });
  const list = h("ul"),
    search = h("input", { type: "search", placeholder: "Find a VM", "aria-label": "Find a VM", oninput: () => fill() });
  const count = h("small");
  const fill = () => {
    const extra = [...chosen].filter((n) => !known.includes(n) && !/[*?[]/.test(n));
    const sizes = Object.fromEntries((data.vms || []).map((v) => [v.name, v.size]));
    list.replaceChildren(
      ...[...new Set(known), ...extra]
        .filter((n) => n.toLowerCase().includes(search.value.toLowerCase()))
        .map((n) =>
          h(
            "li",
            {},
            h(
              "label",
              {},
              h("input", {
                type: "checkbox",
                checked: chosen.has(n),
                disabled: itself[n] === "yes",
                onchange: (e) => {
                  e.target.checked ? chosen.add(n) : chosen.delete(n);
                  tally();
                },
              }),
              n,
              h(
                "small",
                {},
                extra.includes(n) ? "no longer on Nutanix" : itself[n] ? ITSELF[itself[n]] : size(sizes[n]),
              ),
            ),
          ),
        ),
    );
    if (!list.children.length) list.append(h("li", { class: "soft" }, data.vmError || "No VM matches"));
    tally();
  };
  const pattern = h("input", {
    value: [...chosen].filter((n) => !known.includes(n) && /[*?[]/.test(n)).join(", "),
    placeholder: "web-*, sql*",
    oninput: () => tally(),
  });
  [...chosen].forEach((n) => {
    if (!known.includes(n) && /[*?[]/.test(n)) chosen.delete(n);
  });
  const patterns = () =>
    pattern.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  const tally = () => {
    count.textContent =
      plural(chosen.size, "VM") +
      " chosen" +
      (patterns().length ? `, plus every VM matching ${patterns().join(" or ")}` : "");
  };
  fill();
  const storage = h(
    "select",
    {},
    o.repositories.map((r) => h("option", { value: r.id, selected: r.id === j.repository }, r.name)),
  );
  const scheduled = h("input", {
    type: "checkbox",
    checked: Boolean(j.schedule),
    onchange: () => {
      times.hidden = !scheduled.checked;
    },
  });
  const [timing, readSchedule] = scheduleFields(j.schedule, true);
  const stopAt = h("input", { type: "time", value: j.stop_at || "" });
  const times = h("div", { class: "form", hidden: !j.schedule }, timing);
  const [keepBox, readKeep] = retentionFields(j.retention);
  const [copyKeep, readCopyKeep] = retentionFields(j.copy ? j.copy.retention : { daily: 7, weekly: 4, monthly: 12 });
  const second = h(
    "select",
    { onchange: () => (copyRules.hidden = !second.value) },
    h("option", { value: "" }, "No second copy"),
    o.repositories.map((r) => h("option", { value: r.id, selected: r.id === j.copy?.repository }, r.name)),
  );
  const copyRules = h(
    "div",
    { class: "form", hidden: !j.copy },
    copyKeep,
    h("small", { class: "soft" }, "How many copies to keep there. It can be more or fewer than in the first storage."),
  );
  const atOnce = h("input", { type: "number", min: 1, max: 8, value: j.vms_at_once || 1 }),
    retries = h("input", { type: "number", min: 0, max: 5, value: j.retries ?? 2 });
  const groups = new Map((j.categories || []).map((c) => [c.id, c.name]));
  const groupList = h("div", { class: "form" });
  /** Categories come from Nutanix, so they are only read when someone wants to choose some. */
  const showGroups = (all) => {
    if (!all) {
      const load = button("Choose categories…", async () => {
        load.disabled = true;
        try {
          showGroups(await api("GET", "categories"));
        } catch (e) {
          toast(e.message);
          load.disabled = false;
        }
      });
      return groupList.replaceChildren(
        ...(groups.size ? [h("p", {}, `VMs with ${[...groups.values()].join(" or ")}`)] : []),
        load,
      );
    }
    const gone = [...groups].filter(([id]) => !all.some((c) => c.id === id)).map(([id, n]) => ({ id, name: n }));
    groupList.replaceChildren(
      h(
        "div",
        { class: "pick" },
        h(
          "ul",
          {},
          [...gone, ...all].map((c) =>
            h(
              "li",
              {},
              h(
                "label",
                {},
                h("input", {
                  type: "checkbox",
                  checked: groups.has(c.id),
                  onchange: (e) => (e.target.checked ? groups.set(c.id, c.name) : groups.delete(c.id)),
                }),
                c.name,
                gone.includes(c) && h("small", {}, "no longer on Nutanix"),
              ),
            ),
          ),
          !all.length && !gone.length && h("li", { class: "soft" }, "Nutanix has no categories"),
        ),
      ),
    );
  };
  showGroups();
  const app = h("input", { type: "checkbox", checked: j.consistency === "application" });
  const fullRead = h(
    "select",
    {},
    [
      [7, "Once a week, otherwise only what changed"],
      [30, "Once a month, otherwise only what changed"],
      [0, "Every time"],
    ].map(([v, t]) => h("option", { value: v, selected: v === (j.full_read ?? 7) }, t)),
  );
  dialog({
    title: job ? `Edit ${job.name}` : "Create a backup job",
    label: job ? "Save job" : "Create job",
    body: [
      field("Name", name),
      h(
        "fieldset",
        {},
        h("legend", {}, "Virtual machines"),
        h("div", { class: "pick" }, search, list),
        count,
        field(
          "Also include by name pattern",
          pattern,
          "Optional. New VMs that match are picked up automatically. * stands for any text.",
        ),
        h(
          "div",
          { class: "field" },
          h("span", {}, "Also include by Nutanix category"),
          groupList,
          h("small", {}, "Optional. VMs that get the category later are picked up automatically."),
        ),
      ),
      field("Store backups in", storage),
      h("fieldset", {}, h("legend", {}, "Schedule"), check("Run automatically", scheduled), times),
      h(
        "fieldset",
        {},
        h("legend", {}, "Keep"),
        keepBox,
        h(
          "small",
          { class: "soft" },
          "The newest backup of each day, week and month is kept for as many as you enter. Older ones are deleted after each run. Leave all empty to keep everything.",
        ),
      ),
      o.repositories.length > 1 &&
        h(
          "fieldset",
          {},
          h("legend", {}, "Second copy"),
          field("Also copy every backup to", second, "Made after each run. Protects you if the first storage is lost."),
          copyRules,
        ),
      h(
        "fieldset",
        {},
        h("legend", {}, "Running"),
        h(
          "div",
          { class: "pair" },
          field("VMs at the same time", atOnce, "2 to 4 is usually faster. More puts more load on the cluster."),
          field("Try failed VMs again", retries, "How many times, 10 minutes apart."),
        ),
        field(
          "Start no more VMs after",
          stopAt,
          "Optional. VMs already being backed up are finished. The others go first in the next run.",
        ),
      ),
      check(
        "Ask the guest to flush its applications first",
        app,
        "For databases. Needs Nutanix Guest Tools in the VM.",
      ),
      field(
        "Read whole disks",
        fullRead,
        "Reading only changes is much faster, but keeps one recovery point per VM on the cluster. For a job that runs weekly, choose once a month.",
      ),
    ],
    submit: async () => {
      const body = {
        name: name.value,
        vms: [...chosen, ...patterns()],
        categories: [...groups].map(([id, n]) => ({ id, name: n })),
        repository: storage.value,
        retention: readKeep(),
        copy: second.value ? { repository: second.value, retention: readCopyKeep() } : null,
        vms_at_once: Number(atOnce.value),
        retries: Number(retries.value),
        stop_at: stopAt.value,
        full_read: Number(fullRead.value),
        consistency: app.checked ? "application" : "crash",
        schedule: scheduled.checked ? readSchedule() : null,
      };
      await api(job ? "PUT" : "POST", job ? "jobs/" + job.id : "jobs", body);
      toast(job ? "Job saved" : "Job created");
    },
    danger: job && {
      label: "Delete job",
      action: async () => {
        if (
          !(await confirmBox(
            `Delete ${job.name}?`,
            "Its backups stay in storage and can still be restored.",
            "Delete job",
          ))
        )
          return false;
        await api("DELETE", "jobs/" + job.id);
        toast("Job deleted");
      },
    },
  });
}

// --- virtual machines --------------------------------------------------------

/** One small block per day for the last 14 days. */
function strip(backups) {
  const byDay = {};
  for (const b of backups) {
    const k = dayKey(new Date(b.created));
    byDay[k] = byDay[k] || b.warnings.length ? "warn" : "yes";
    if (!b.warnings.length) byDay[k] = "yes";
  }
  const cells = [];
  let hits = 0;
  for (let i = 13; i >= 0; i--) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    const s = byDay[dayKey(d)];
    hits += s ? 1 : 0;
    cells.push(
      h("i", {
        class: s,
        title: `${d.toLocaleDateString([], { day: "numeric", month: "short" })}: ${s === "yes" ? "backed up" : s ? "backed up, with warnings" : "no backup"}`,
      }),
    );
  }
  return h("span", { class: "strip", role: "img", "aria-label": `Backed up on ${hits} of the last 14 days` }, cells);
}

function vmsPage() {
  const top = heading(
    "Virtual machines",
    "Each block is one of the last 14 days. Filled means there is a backup from that day.",
    connected() && button("Reload", () => attempt(() => loadLists(true))),
  );
  if (!connected())
    return [
      top,
      empty(
        "Nutanix isn't connected",
        "Connect to Prism Central to see your VMs.",
        can("admin") && button("Connect", nutanixDialog, "main"),
      ),
    ];
  if (data.vmError) return [top, h("p", { class: "note error" }, data.vmError)];
  if (!data.vms) return [top, h("p", { class: "soft" }, "Reading VMs from Nutanix…")];
  const jobs = Object.fromEntries(data.overview.jobs.map((j) => [j.id, j]));
  const found = data.vms.filter((v) => v.name.toLowerCase().includes(ui.vmSearch.toLowerCase()));
  return [
    top,
    h(
      "div",
      { class: "bar" },
      h("input", {
        id: "vm-search",
        type: "search",
        placeholder: "Find a VM",
        "aria-label": "Find a VM",
        value: ui.vmSearch,
        oninput: (e) => {
          ui.vmSearch = e.target.value;
          draw();
        },
      }),
      h("span", { class: "soft" }, plural(found.length, "VM")),
    ),
    table(
      ["Name", { text: "Disk size", num: true }, "Job", "Last 14 days", "Last backup", ""],
      found.map((v) => {
        const mine = backupsOf(v);
        return h(
          "tr",
          {},
          h(
            "td",
            {},
            h("strong", {}, v.name),
            h("div", { class: "soft small" }, v.power === "ON" ? "Running" : "Off"),
            v.itself &&
              h("div", { class: "soft small nowrap" }, v.itself === "yes" ? "Prism Central" : "Prism Central?"),
          ),
          h("td", { class: "num" }, size(v.size)),
          h(
            "td",
            {},
            v.jobs.length
              ? v.jobs
                  .map((id) => jobs[id]?.name)
                  .filter(Boolean)
                  .join(", ")
              : v.itself
                ? h("span", { class: "soft" }, "Not possible")
                : h("span", { class: "state warning" }, "None"),
          ),
          h("td", {}, strip(mine)),
          h("td", { class: "nowrap" }, mine.length ? formatTime(mine[0].created) : "Never"),
          h(
            "td",
            { class: "acts" },
            mine.length
              ? button(
                  "Backups",
                  () => {
                    ui.backupSearch = v.name;
                    location.hash = "#/backups";
                  },
                  "plain",
                )
              : null,
            can("admin") && !v.jobs.length && v.itself !== "yes" && button("Add to a job", () => addToJob(v.name)),
          ),
        );
      }),
    ),
  ];
}

/** Add a VM to a job, or start a new job with it. */
function addToJob(vm) {
  const jobs = data.overview.jobs;
  if (!jobs.length) return jobDialog(null, [vm]);
  const pick = h(
    "select",
    {},
    jobs.map((j) => h("option", { value: j.id }, j.name)),
    h("option", { value: "" }, "A new job…"),
  );
  const box = dialog({
    title: `Back up ${vm}`,
    label: "Add",
    body: field("Job", pick),
    submit: async () => {
      if (!pick.value) {
        box.close();
        jobDialog(null, [vm]);
        return false;
      }
      const j = jobs.find((x) => x.id === pick.value);
      await api("PUT", "jobs/" + j.id, { ...j, vms: [...j.vms, vm] });
      toast(`${vm} added to ${j.name}`);
    },
  });
}

// --- backups -----------------------------------------------------------------

function backupsPage() {
  const o = data.overview;
  const top = heading(
    "Backups",
    "Every backup is complete on its own and can be restored without the others.",
    can("operator") && o.repositories.length > 0 && button("Check for damage", () => verifyDialog()),
  );
  if (!data.backups) return [top, h("p", { class: "soft" }, "Reading backups…")];
  const found = data.backups.filter(
    (b) =>
      b.vm_name.toLowerCase().includes(ui.backupSearch.toLowerCase()) &&
      (!ui.backupStorage || b.repository === ui.backupStorage),
  );
  return [
    top,
    data.problems.map((p) => h("p", { class: "note error" }, `${p.name}: ${p.message}`)),
    data.unsigned.length > 0 && unsignedNote(),
    !data.backups.length
      ? !data.unsigned.length && empty("No backups yet", "They appear here after a job has run.")
      : [
          h(
            "div",
            { class: "bar" },
            h("input", {
              id: "backup-search",
              type: "search",
              placeholder: "Find by VM name",
              "aria-label": "Find by VM name",
              value: ui.backupSearch,
              oninput: (e) => {
                ui.backupSearch = e.target.value;
                draw();
              },
            }),
            o.repositories.length > 1 &&
              h(
                "select",
                {
                  id: "backup-storage",
                  "aria-label": "Storage",
                  onchange: (e) => {
                    ui.backupStorage = e.target.value;
                    draw();
                  },
                },
                h("option", { value: "" }, "All storage"),
                o.repositories.map((r) => h("option", { value: r.id, selected: r.id === ui.backupStorage }, r.name)),
              ),
            h("span", { class: "soft" }, plural(found.length, "backup")),
          ),
          table(
            ["VM", "Taken", "Storage", { text: "Disk size", num: true }, { text: "New data", num: true }, ""],
            found.slice(0, ui.shown).map((b) =>
              h(
                "tr",
                {},
                h(
                  "td",
                  {},
                  h("strong", {}, b.vm_name),
                  b.warnings.map((w) => h("div", { class: "small state warning" }, h("span", {}, w))),
                ),
                h(
                  "td",
                  { class: "nowrap" },
                  formatTime(b.created),
                  b.consistency === "application" && h("div", { class: "soft small" }, "Application-consistent"),
                ),
                h("td", {}, storageName(b.repository)),
                h("td", { class: "num" }, size(b.size)),
                h("td", { class: "num" }, size(b.written)),
                h(
                  "td",
                  { class: "acts" },
                  can("operator") && button("Disks", () => disksDialog(b), "plain"),
                  can("operator") && button("Restore", () => openRestore(b)),
                ),
              ),
            ),
          ),
          found.length > ui.shown &&
            h(
              "p",
              {},
              h("br"),
              button("Show more", () => {
                ui.shown += 200;
                draw();
              }),
            ),
        ],
  ];
}

function disksDialog(b) {
  dialog({
    title: `Disks of ${b.vm_name}`,
    cancel: "Close",
    body: [
      h(
        "p",
        {},
        "Download a disk image to get at its contents without Nutanix. The file is as large as the disk itself.",
      ),
      h(
        "div",
        { class: "panel rows" },
        b.disks.map((d, i) =>
          h(
            "div",
            {},
            h(
              "div",
              { class: "grow" },
              h("strong", {}, d.address),
              h("div", { class: "soft" }, `${size(d.size)}, ${d.format} image`),
            ),
            h(
              "a",
              { class: "button", href: `/api/repositories/${b.repository}/backups/${b.id}/disks/${i}`, download: "" },
              "Download",
            ),
          ),
        ),
      ),
    ],
  });
}

function verifyDialog() {
  const pick = h(
    "select",
    {},
    data.overview.repositories.map((r) => h("option", { value: r.id }, r.name)),
  );
  const repair = h("input", { type: "checkbox" });
  dialog({
    title: "Check backups for damage",
    label: "Start check",
    body: [
      h(
        "p",
        {},
        "Reads every stored block back and compares it with its checksum. On Azure this downloads all your backup data, which can cost money.",
      ),
      field("Storage", pick),
      can("admin") &&
        check(
          "Remove damaged blocks",
          repair,
          "The next backup then stores them again, if the VM's disk still has the same content.",
        ),
    ],
    submit: async () => {
      const a = await api("POST", `repositories/${pick.value}/verify`, { repair: repair.checked });
      location.hash = "#/activity/" + a.id;
    },
  });
}

// --- restore -----------------------------------------------------------------

const FRESH = {
  vm: "",
  backup: "",
  mode: "",
  name: "",
  cluster: "",
  network: "none",
  mac: false,
  on: false,
  force: false,
  volume: null,
  path: [],
  error: "",
};
const inside = { key: "", volumes: null, entries: null, error: "", turn: 0 };
let places = null; // networks and clusters, read when they are first needed

const backupKey = (b) => `${b.repository}/${b.id}`;
const backupsOf = (v) => (data.backups || []).filter((b) => b.vm_id === v.id || b.vm_name === v.name);
/** The VM a backup would replace, chosen like the server does: a VM kept after a replacement no longer counts. */
const currentVm = (b) => {
  const same = data.vms?.find((v) => v.id === b.vm_id);
  if (same && !/-before-restore-\d{8}-\d{4}$/.test(same.name)) return same;
  const named = (data.vms || []).filter((v) => v.name === b.vm_name);
  return named.length === 1 ? named[0] : undefined;
};
const fileSize = (n) => (n < 1024 ? `${n} B` : n < 2 ** 20 ? `${Math.round(n / 1024)} KB` : size(n));

/** Go to the Restore page with this backup already chosen. */
function openRestore(b, mode = "") {
  Object.assign(ui.restore, FRESH, { vm: b.vm_id, backup: backupKey(b), name: `${b.vm_name.slice(0, 71)}-restored` });
  if (location.hash === "#/restore") draw();
  else location.hash = "#/restore";
  if (mode) chooseMode(mode, b);
}

function chooseMode(mode, b) {
  ui.restore.mode = mode;
  ui.restore.error = "";
  if (mode === "new" && !places) loadPlaces();
  if (mode === "files") openFiles(b);
  draw();
}

async function loadPlaces() {
  places = { networks: [], clusters: [], error: "" };
  try {
    [places.networks, places.clusters] = await Promise.all([api("GET", "networks"), api("GET", "clusters")]);
  } catch (e) {
    places = null;
    toast(`Networks can't be read: ${e.message}`);
  }
  draw(true);
}

/** Load what the file browser shows. Answers that arrive after the person moved on are dropped. */
async function readInside(load) {
  const turn = ++inside.turn;
  inside.error = "";
  draw(true);
  try {
    const found = await load();
    if (turn === inside.turn) Object.assign(inside, found);
  } catch (e) {
    if (turn === inside.turn) inside.error = e.message;
  }
  if (turn === inside.turn) draw(true);
}

/** Open a backup for browsing, unless it already is. */
function openFiles(b) {
  if (inside.key === backupKey(b) && inside.volumes) return;
  Object.assign(ui.restore, { volume: null, path: [] });
  Object.assign(inside, { key: backupKey(b), volumes: null, entries: null });
  readInside(async () => ({ volumes: await api("GET", `repositories/${b.repository}/backups/${b.id}/volumes`) }));
}

/** Address of something inside a backup. The path is encoded, so odd file names stay file names. */
const insideUrl = (b, what, path) =>
  `repositories/${b.repository}/backups/${b.id}/${what}?volume=${ui.restore.volume}&path=${encodeURIComponent(path.join("/"))}`;

function openFolder(b, volume, path) {
  Object.assign(ui.restore, { volume, path });
  inside.entries = null;
  readInside(async () => ({ entries: await api("GET", insideUrl(b, "files", path)) }));
}

const step = (n, title, ...content) =>
  h("section", { class: "step" }, h("h2", {}, h("b", { "aria-hidden": "true" }, n), title), content);
const choice = (name, value, checked, title, text, onchange, disabled) =>
  h(
    "label",
    { class: "choice" + (disabled ? " off" : "") },
    h("input", { type: "radio", name, id: `${name}-${value}`, checked, disabled, onchange }),
    h("span", {}, h("strong", {}, title), h("span", { class: "soft" }, text)),
  );

function restorePage() {
  const r = ui.restore;
  const top = heading("Restore", "Bring back a whole VM, or just a few files from it.");
  if (!data.backups) return [top, h("p", { class: "soft" }, "Reading backups…")];
  if (!data.backups.length)
    return [
      top,
      data.problems.map((p) => h("p", { class: "note error" }, `${p.name}: ${p.message}`)),
      data.unsigned.length > 0 && unsignedNote(),
      empty("Nothing to restore yet", "Backups appear here after a job has run."),
    ];
  const mine = data.backups.filter((b) => b.vm_id === r.vm);
  if (!mine.length) return [top, step(1, "Which VM?", vmPicker())];
  const b = mine.find((x) => backupKey(x) === r.backup) || mine[0];
  return [
    top,
    step(
      1,
      "Which VM?",
      h(
        "div",
        { class: "panel rows" },
        h(
          "div",
          {},
          h("strong", { class: "chosen" }, mine[0].vm_name),
          button("Choose another", () => {
            Object.assign(r, FRESH);
            draw();
          }),
        ),
      ),
    ),
    step(
      2,
      "From when?",
      h(
        "select",
        {
          id: "restore-backup",
          "aria-label": "Backup",
          onchange: (e) => {
            r.backup = e.target.value;
            if (r.mode === "files") openFiles(mine.find((x) => backupKey(x) === r.backup));
            draw();
          },
        },
        mine.map((x) =>
          h(
            "option",
            { value: backupKey(x), selected: x === b },
            `${formatTime(x.created)} · ${storageName(x.repository)}${x.consistency === "application" ? " · application-consistent" : ""}`,
          ),
        ),
      ),
      b.warnings.map((w) => h("p", { class: "note" }, w)),
    ),
    step(3, "What do you need?", modePicker(b)),
    r.mode === "new" && step(4, "Options", newOptions(b)),
    r.mode === "replace" && step(4, "Options", replaceOptions(b)),
    r.mode === "files" && step(4, "Find your files", fileBrowser(b)),
  ];
}

function vmPicker() {
  const groups = new Map();
  for (const b of data.backups) {
    if (!groups.has(b.vm_id)) groups.set(b.vm_id, []);
    groups.get(b.vm_id).push(b);
  }
  const found = [...groups.values()]
    .filter((g) => g[0].vm_name.toLowerCase().includes(ui.restoreSearch.toLowerCase()))
    .sort((a, b) => a[0].vm_name.localeCompare(b[0].vm_name));
  const note = (b) => {
    const now = data.vms && currentVm(b);
    return !data.vms || now?.id === b.vm_id ? "" : now ? ". From before it was replaced" : ". No longer on the cluster";
  };
  return [
    h(
      "div",
      { class: "bar" },
      h("input", {
        id: "restore-search",
        type: "search",
        placeholder: "Find a VM",
        "aria-label": "Find a VM",
        value: ui.restoreSearch,
        oninput: (e) => {
          ui.restoreSearch = e.target.value;
          draw();
        },
      }),
    ),
    h(
      "div",
      { class: "panel rows" },
      found.slice(0, ui.shown).map((g) =>
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            h("strong", {}, g[0].vm_name),
            h(
              "div",
              { class: "soft" },
              `${plural(g.length, "backup")}, latest ${timeInText(g[0].created)}${note(g[0])}`,
            ),
          ),
          button("Choose", () => openRestore(g[0]), "", { "aria-label": `Choose ${g[0].vm_name}` }),
        ),
      ),
      !found.length && h("div", { class: "soft" }, "No VM with backups matches that name."),
    ),
    found.length > ui.shown &&
      button("Show more", () => {
        ui.shown += 200;
        draw();
      }),
  ];
}

function modePicker(b) {
  const r = ui.restore,
    original = currentVm(b);
  const cannot = !connected() ? "Connect to Nutanix first." : data.vmError ? "Nutanix can't be read right now." : "";
  return h(
    "div",
    { class: "choices", role: "radiogroup", "aria-label": "What to restore" },
    choice(
      "restore-mode",
      "new",
      r.mode === "new",
      "A new VM",
      cannot || "Runs next to the original, which isn't touched.",
      () => chooseMode("new", b),
      Boolean(cannot),
    ),
    choice(
      "restore-mode",
      "replace",
      r.mode === "replace",
      "Replace the original",
      cannot ||
        (!can("admin")
          ? "Only an administrator can do this."
          : original
            ? "Goes back to this backup. The current VM is kept under another name."
            : data.vms
              ? "The original VM is no longer on the cluster. Restore a new VM instead."
              : "Reading VMs from Nutanix…"),
      () => chooseMode("replace", b),
      Boolean(cannot) || !original || !can("admin"),
    ),
    choice(
      "restore-mode",
      "files",
      r.mode === "files",
      "Single files",
      "Look inside the backup and download files or folders.",
      () => chooseMode("files", b),
    ),
  );
}

/** The last step. Its error is kept in `ui`, because a redraw replaces the form. */
const restoreForm = (submit, label, ...content) => {
  const go = h("button", { class: "main" }, label);
  return h(
    "form",
    {
      class: "panel pad form narrow",
      onsubmit: async (e) => {
        e.preventDefault();
        ui.restore.error = "";
        go.disabled = true;
        try {
          const a = await submit();
          if (a) {
            Object.assign(ui.restore, FRESH);
            location.hash = "#/activity/" + a.id;
          }
        } catch (x) {
          ui.restore.error = x.message;
        }
        go.disabled = false;
        draw();
      },
    },
    content,
    h("p", { class: "note error", role: "alert" }, ui.restore.error),
    h("div", {}, go),
  );
};

function newOptions(b) {
  const r = ui.restore,
    set = (key, redraw) => (e) => {
      r[key] = e.target.type === "checkbox" ? e.target.checked : e.target.value;
      if (redraw) draw();
    };
  const clusters = places?.clusters || [];
  const clusterName = (id) => (clusters.length > 1 ? clusters.find((c) => c.id === id)?.name : "");
  const networks = (places?.networks || []).filter((n) => !r.cluster || !n.cluster || n.cluster === r.cluster);
  if (r.cluster && r.network !== "none" && !networks.some((n) => n.id === r.network)) r.network = "none";
  const option = (value, text) => h("option", { value, selected: r.network === value }, text);
  return restoreForm(
    () =>
      api("POST", `repositories/${b.repository}/backups/${b.id}/restore`, {
        name: r.name,
        network: r.network,
        keep_mac: r.mac && r.network !== "none",
        power_on: r.on,
        cluster_id: r.cluster,
      }),
    "Restore as a new VM",
    field(
      "Name of the new VM",
      h("input", { id: "restore-name", value: r.name, required: true, maxlength: 80, oninput: set("name") }),
    ),
    clusters.length > 1 &&
      field(
        "Cluster",
        h(
          "select",
          { id: "restore-cluster", onchange: set("cluster", true) },
          h("option", { value: "" }, "The original cluster"),
          clusters.map((c) => h("option", { value: c.id, selected: r.cluster === c.id }, c.name)),
        ),
      ),
    field(
      "Network",
      h(
        "select",
        { id: "restore-network", onchange: set("network", true) },
        option("none", "Not connected"),
        !r.cluster && option("original", "The original networks"),
        networks.map((n) =>
          option(
            n.id,
            [n.name, n.vlan != null && `VLAN ${n.vlan}`, clusterName(n.cluster)].filter(Boolean).join(" · "),
          ),
        ),
      ),
      r.network === "none"
        ? "The VM gets no network card, so it can't clash with anything."
        : "If the VM uses a fixed IP address, it will clash with the original while both are running.",
    ),
    r.network !== "none" &&
      check(
        "Keep the original MAC addresses",
        h("input", { id: "restore-mac", type: "checkbox", checked: r.mac, onchange: set("mac") }),
        "Only when the original VM is gone or stays off.",
      ),
    check(
      "Start the VM when it's ready",
      h("input", { id: "restore-on", type: "checkbox", checked: r.on, onchange: set("on") }),
    ),
  );
}

function replaceOptions(b) {
  const r = ui.restore,
    running = currentVm(b)?.power !== "OFF";
  return restoreForm(
    async () => {
      if (
        !(await confirmBox(
          `Replace ${b.vm_name}?`,
          `${b.vm_name} goes back to ${timeInText(b.created)}. Anything changed since then is only on the current VM, which is kept, powered off, under another name.`,
          "Replace",
        ))
      )
        return null;
      return api("POST", `repositories/${b.repository}/backups/${b.id}/replace`, { force_off: r.force });
    },
    "Replace the original",
    h(
      "ol",
      { class: "plain" },
      h("li", {}, "The backup is copied to the cluster. The current VM keeps running meanwhile."),
      h("li", {}, running ? "The current VM is shut down and renamed." : "The current VM is renamed."),
      h(
        "li",
        {},
        `The restored VM takes over its name, networks and MAC addresses${running ? ", and starts" : ". It stays off, like the current one"}.`,
      ),
    ),
    h(
      "p",
      { class: "soft" },
      "If something goes wrong before the end, the current VM gets its name back" +
        (running ? " and is started again." : ".") +
        " Delete the kept VM in Prism once you're happy; until then it uses space.",
    ),
    running &&
      check(
        "Turn it off if it doesn't shut down within 5 minutes",
        h("input", {
          id: "restore-force",
          type: "checkbox",
          checked: r.force,
          onchange: (e) => {
            r.force = e.target.checked;
          },
        }),
        "Like pulling the plug. Without this, the restore stops and nothing changes.",
      ),
  );
}

/** Volumes first, then the folders of the chosen one. */
function fileBrowser(b) {
  const r = ui.restore;
  if (inside.key !== backupKey(b)) {
    queueMicrotask(() => openFiles(b));
    return h("p", { class: "soft" }, "Opening the backup…");
  }
  const failed = inside.error && h("p", { class: "note error", role: "alert" }, inside.error);
  if (r.volume === null) {
    if (!inside.volumes) return failed || h("p", { class: "soft" }, "Opening the backup…");
    if (!inside.volumes.length)
      return h(
        "p",
        { class: "note" },
        "No readable files on these disks. Restore the whole VM, or download the disks from the Backups page.",
      );
    return h(
      "div",
      { class: "panel rows" },
      inside.volumes.map((v) =>
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            h("strong", {}, v.label),
            h("div", { class: "soft" }, v.problem || `${v.kind}, ${size(v.size)}`),
          ),
          !v.problem && button("Open", () => openFolder(b, v.index, []), "", { "aria-label": `Open ${v.label}` }),
        ),
      ),
    );
  }
  const volume = inside.volumes[r.volume];
  const crumbs = h(
    "nav",
    { class: "crumbs", "aria-label": "Folder" },
    button(
      "All volumes",
      () => {
        inside.turn++;
        Object.assign(r, { volume: null, path: [] });
        inside.error = "";
        draw(true);
      },
      "plain",
    ),
    [volume.label, ...r.path].map((name, i) => [
      "/",
      i === r.path.length
        ? h("strong", {}, name)
        : button(name, () => openFolder(b, r.volume, r.path.slice(0, i)), "plain"),
    ]),
  );
  const get = (path, label, name) =>
    h(
      "a",
      { class: "button", href: "/api/" + insideUrl(b, "file", path), download: "", "aria-label": `${label} ${name}` },
      label,
    );
  return [
    h("div", { class: "bar" }, crumbs),
    failed,
    !inside.entries
      ? !failed && h("p", { class: "soft" }, "Reading…")
      : !inside.entries.length
        ? h("p", { class: "soft" }, "This folder is empty.")
        : [
            table(
              ["Name", { text: "Size", num: true }, { text: "Changed", wide: true }, ""],
              inside.entries.slice(0, ui.shown).map((e) => {
                const path = [...r.path, e.name];
                return h(
                  "tr",
                  {},
                  h(
                    "td",
                    { class: "file" },
                    e.kind === "folder"
                      ? button(
                          e.name,
                          () => {
                            ui.shown = 100;
                            openFolder(b, r.volume, path);
                          },
                          "plain",
                        )
                      : e.name,
                  ),
                  h("td", { class: "num" }, e.kind === "file" ? fileSize(e.size) : ""),
                  h("td", { class: "nowrap wide" }, e.modified ? formatTime(e.modified) : ""),
                  h(
                    "td",
                    { class: "acts" },
                    e.kind === "special"
                      ? h("span", { class: "soft small" }, "Link or special file")
                      : get(path, e.kind === "folder" ? "Download as ZIP" : "Download", e.name),
                  ),
                );
              }),
            ),
            inside.entries.length > ui.shown &&
              h(
                "p",
                {},
                h("br"),
                button("Show more", () => {
                  ui.shown += 200;
                  draw();
                }),
              ),
          ],
  ];
}

// --- activity ----------------------------------------------------------------

function activityPage(id) {
  if (id) return activityDetail();
  if (!data.activities.length)
    return [heading("Activity"), empty("Nothing has run yet", "Backups, checks and restores are listed here.")];
  return [
    heading("Activity", "Everything that ran, newest first."),
    table(
      ["What", "Result", "Started", "Took"],
      data.activities.map((a) =>
        h(
          "tr",
          { class: "link", onclick: () => (location.hash = "#/activity/" + a.id) },
          h(
            "td",
            {},
            h("a", { href: "#/activity/" + a.id }, `${KIND[a.kind]}: ${a.title}`),
            (a.by === "schedule" || a.user) &&
              h("div", { class: "soft small" }, a.by === "schedule" ? "Automatic" : `Started by ${a.user}`),
          ),
          h("td", {}, state(a.status), a.message && h("div", { class: "soft small" }, a.message)),
          h("td", { class: "nowrap" }, formatTime(a.started || a.created)),
          h("td", { class: "nowrap" }, lasted(a)),
        ),
      ),
    ),
  ];
}

function activityDetail() {
  const a = data.log;
  if (!a) return h("p", { class: "soft" }, "Loading…");
  const live = a.status === "running" || a.status === "queued";
  return [
    heading(
      `${KIND[a.kind]}: ${a.title}`,
      live
        ? ""
        : [
            a.user && `Started by ${a.user}`,
            a.message,
            `Finished ${timeInText(a.finished)}${lasted(a) ? " after " + lasted(a) : ""}`,
          ]
            .filter(Boolean)
            .join(". ") + ".",
    ),
    h("section", {}, live ? progressCard(a) : state(a.status)),
    h(
      "section",
      {},
      h("h2", {}, "Log"),
      a.log.length
        ? h(
            "ol",
            { class: "panel log mono", tabindex: "0" },
            a.log.map((l) =>
              h(
                "li",
                { class: l.level },
                h("time", {}, new Date(l.time).toLocaleTimeString([], { hour12: false })),
                h("span", {}, l.text),
              ),
            ),
          )
        : h("p", { class: "soft" }, "Nothing yet."),
    ),
    h("a", { href: "#/activity" }, "All activity"),
  ];
}

// --- settings ----------------------------------------------------------------

/** Runs action; if a certificate isn't trusted yet, shows it and tries again once accepted. */
async function withTrust(action) {
  for (;;) {
    try {
      return await action();
    } catch (e) {
      if (!e.data?.untrusted) throw e;
      if (!(await trust(e.data.untrusted))) throw new Error("The certificate was not accepted");
    }
  }
}

async function trust(address) {
  const c = await api("POST", "certificates/inspect", { address });
  return new Promise((resolve) => {
    let ok = false;
    dialog({
      title: "Trust this certificate?",
      label: "Trust it",
      body: [
        h(
          "p",
          {},
          `${address} uses a certificate this server doesn't know, which is normal for one that made its own. To be sure it is yours, compare this SHA-256 fingerprint with the one your browser shows for the same address.`,
        ),
        h("p", { class: "mono" }, c.fingerprint.match(/../g).join(":").toUpperCase()),
        h("p", { class: "soft" }, "After this, only this exact certificate is accepted."),
      ],
      submit: async () => {
        await api("POST", "certificates", c);
        ok = true;
      },
    });
    document.querySelector("dialog:last-of-type").addEventListener("close", () => resolve(ok));
  });
}

/**
 * Looks up the certificates of all cluster members, to trust them in one go. Backups download disks from them.
 * `quiet` skips the dialog when there is nothing to decide. Members that share a certificate share a line.
 */
async function memberCertificates(quiet) {
  toast("Looking up the cluster's certificates…");
  const all = await api("POST", "certificates/members");
  const open = all.filter((c) => c.state === "new" || c.state === "changed");
  const away = all.filter((c) => c.state === "unreachable");
  if (!open.length && (quiet || !away.length))
    return void toast(all.length ? "All certificates are trusted" : "Nutanix listed no cluster members");
  const groups = new Map();
  for (const c of open) {
    const key = c.state + c.fingerprint;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(c);
  }
  const rows = [...groups.values()].map((g) => ({
    group: g,
    box: h("input", { type: "checkbox", checked: g[0].state === "new" }),
  }));
  dialog({
    title: open.length ? "Trust your cluster's certificates?" : "Some cluster members can't be reached",
    label: "Trust the ticked ones",
    cancel: open.length ? "Not now" : "Close",
    body: [
      open.length > 0 &&
        h(
          "p",
          {},
          "Backups download disks from these cluster members, which Prism Central listed. To be sure nobody sits in between, open the addresses in your browser and compare each SHA-256 fingerprint.",
        ),
      rows.map(({ group, box }) =>
        check(
          group.map((c) => c.address).join(", "),
          box,
          [
            group[0].cluster && `Cluster ${group[0].cluster}. `,
            h("span", { class: "mono" }, group[0].fingerprint.match(/../g).join(":").toUpperCase()),
            group[0].state === "changed" &&
              h("span", { class: "state failed" }, "Differs from the one you trusted before"),
          ].filter(Boolean),
        ),
      ),
      away.length > 0 &&
        h(
          "p",
          { class: "note" },
          `This server can't reach ${away.map((c) => c.address).join(", ")}. Backups need them, so check your firewall.`,
        ),
    ],
    submit:
      open.length > 0 &&
      (async () => {
        const certificates = rows
          .filter((r) => r.box.checked)
          .flatMap((r) => r.group.map(({ address, fingerprint }) => ({ address, fingerprint })));
        if (!certificates.length) throw new Error("Tick at least one, or choose Not now");
        await api("POST", "certificates", { certificates });
        toast(`${plural(certificates.length, "certificate")} trusted`);
      }),
  });
}

/** Saved secrets never come back from the server; an empty box means "keep it". */
function nutanixDialog() {
  const n = data.overview.nutanix;
  const host = h("input", {
      value: n.host || "",
      required: true,
      placeholder: "prism.example.com",
      autocomplete: "off",
    }),
    port = h("input", { type: "number", value: n.port || 9440 });
  const how = h(
    "select",
    { onchange: () => swap() },
    h("option", { value: "password" }, "User name and password"),
    h("option", { value: "api_key", selected: n.has_api_key }, "API key"),
  );
  const user = h("input", { value: n.username || "", autocomplete: "off" }),
    saved = "Leave empty to keep the saved one";
  const password = h("input", {
      type: "password",
      autocomplete: "new-password",
      placeholder: n.has_password ? saved : "",
    }),
    key = h("input", { type: "password", autocomplete: "off", placeholder: n.has_api_key ? saved : "" });
  const a = h("div", { class: "pair" }, field("User name", user), field("Password", password)),
    b = field("API key", key);
  const swap = () => {
    a.hidden = how.value !== "password";
    b.hidden = !a.hidden;
  };
  swap();
  dialog({
    title: "Connect to Prism Central",
    label: "Connect",
    body: [
      h("div", { class: "pair" }, field("Address", host), field("Port", port)),
      field("Sign in with", how),
      a,
      b,
      h(
        "p",
        { class: "soft small" },
        "Use a separate account for backups. It needs to manage VMs, images and recovery points.",
      ),
    ],
    submit: async () => {
      const r = await withTrust(() =>
        api("PUT", "nutanix", {
          host: host.value.trim(),
          port: Number(port.value),
          auth: how.value,
          username: user.value,
          password: password.value,
          api_key: key.value,
        }),
      );
      toast(`Connected. ${plural(r.vms, "VM")} found.`);
      memberCertificates(true).catch((e) => toast(e.message));
    },
  });
}

/** Add or edit a storage. The fields depend on its type. */
function storageDialog(r) {
  const s = r || { type: "smb", tier: "Cool" },
    saved = "Leave empty to keep the saved one";
  const text = (key, props) => h("input", { value: s[key] || "", autocomplete: "off", ...props });
  const secret = (key) =>
    h("input", { type: "password", autocomplete: "new-password", placeholder: s["has_" + key] ? saved : "" });
  const name = text("name", { required: true, maxlength: 60, placeholder: "Synology" });
  const type = h(
    "select",
    { onchange: () => swap(), disabled: Boolean(r) },
    [
      ["smb", "Synology or other shared folder (SMB)"],
      ["azure", "Azure Blob Storage"],
      ["directory", "Folder on the backup server"],
    ].map(([v, t]) => h("option", { value: v, selected: v === s.type }, t)),
  );
  const f = {
    server: text("server", { placeholder: "synology.local or 10.0.0.20" }),
    share: text("share", { placeholder: "backup" }),
    folder: text("folder", { placeholder: "nutanix" }),
    username: text("username"),
    password: secret("password"),
    path: text("path", { placeholder: "/mnt/backup" }),
    account_url: text("account_url", { placeholder: "https://myaccount.blob.core.windows.net" }),
    container: text("container"),
    connection_string: secret("connection_string"),
    sas_token: secret("sas_token"),
    prefix: text("prefix"),
  };
  const tier = h(
    "select",
    {},
    [
      ["Hot", "Hot: quick access, higher storage price"],
      ["Cool", "Cool: lower price, for 30 days or longer"],
      ["Cold", "Cold: lowest price, for 90 days or longer"],
    ].map(([v, t]) => h("option", { value: v, selected: v === s.tier }, t)),
  );
  const how = h(
    "select",
    { onchange: () => swap() },
    [
      ["connection_string", "Connection string"],
      ["sas", "SAS token"],
      ["identity", "Managed identity of this server"],
    ].map(([v, t]) =>
      h(
        "option",
        {
          value: v,
          selected:
            v === (r && !s.has_connection_string ? (s.has_sas_token ? "sas" : "identity") : "connection_string"),
        },
        t,
      ),
    ),
  );
  const snapshots = h("input", { type: "number", min: 0, max: 60, value: s.snapshot_days || "", placeholder: "Off" }),
    locks = h("input", { type: "number", min: 0, max: 365, value: s.lock_days || "", placeholder: "Off" });
  const parts = h("div", { class: "form" });
  const swap = () =>
    parts.replaceChildren(
      ...{
        smb: () => [
          h("div", { class: "pair" }, field("Address of the Synology", f.server), field("Shared folder", f.share)),
          field("Folder inside it", f.folder, "Optional. Created if it doesn't exist."),
          h("div", { class: "pair" }, field("User name", f.username), field("Password", f.password)),
          h(
            "p",
            { class: "soft small" },
            "Use an account that can only reach this folder. The connection is always encrypted, so SMB3 must be on: Control Panel, File Services, SMB, Advanced Settings.",
          ),
          field(
            "Warn if the newest snapshot is older than (days)",
            snapshots,
            "Protection against deletion: snapshots on the Synology survive someone deleting the backups. Set up a schedule in Snapshot Replication, best with immutable snapshots, and turn on “Make snapshot visible” for the shared folder.",
          ),
        ],
        directory: () => [field("Folder", f.path, "A full path on this server, such as a second disk.")],
        azure: () => [
          field("Sign in with", how),
          how.value !== "connection_string" && field("Account address", f.account_url),
          how.value === "connection_string" && field("Connection string", f.connection_string),
          how.value === "sas" && field("SAS token", f.sas_token),
          h("div", { class: "pair" }, field("Container", f.container), field("Folder inside it", f.prefix, "Optional")),
          field("Access tier", tier, "Deleting backups sooner than the tier's minimum still costs the full period."),
          field(
            "Lock files against deletion for (days)",
            locks,
            "Nobody can delete or change locked files, not even you, so storage used by mistake is paid for until the lock ends. The container must have been created with version-level immutability support.",
          ),
        ],
      }
        [type.value]()
        .filter(Boolean),
    );
  swap();
  dialog({
    title: r ? `Edit ${r.name}` : "Add storage",
    label: r ? "Save storage" : "Connect",
    body: [field("Name", name), field("Type", type), parts],
    submit: async () => {
      const body = { name: name.value, type: type.value, auth: how.value, tier: tier.value };
      for (const [k, el] of Object.entries(f)) body[k] = el.value;
      body.snapshot_days = Number(snapshots.value);
      body.lock_days = Number(locks.value);
      for (;;) {
        try {
          await api(r ? "PUT" : "POST", r ? "repositories/" + r.id : "repositories", body);
          break;
        } catch (e) {
          if (e.data?.empty) {
            const answer = await newStorageBox(e.message);
            if (!answer) return false;
            Object.assign(body, answer);
          } else if (e.data?.sealed && !body.recovery_key) {
            body.recovery_key = await sealedBox(e.message);
            if (!body.recovery_key) return false;
          } else throw e;
        }
      }
      toast("Storage saved");
    },
    danger: r && {
      label: "Disconnect",
      action: async () => {
        if (
          !(await confirmBox(
            `Disconnect ${r.name}?`,
            "The backups in it are not deleted. Connect it again to use them.",
            "Disconnect",
          ))
        )
          return false;
        await api("DELETE", "repositories/" + r.id);
        toast("Storage disconnected");
      },
    },
  });
}

/** Like confirmBox, but resolves to what `read` returns, or null. */
const askBox = (options, read) =>
  new Promise((resolve) => {
    let answer = null;
    dialog({
      ...options,
      submit: () => {
        answer = read();
      },
    });
    document.querySelector("dialog:last-of-type").addEventListener("close", () => resolve(answer));
  });

/** Before the first backup goes to a place. Encryption can only be chosen now. */
function newStorageBox(message) {
  const ready = data.overview.key_saved,
    encrypt = h("input", { type: "checkbox", checked: ready, disabled: !ready });
  return askBox(
    {
      title: "Start storing backups here?",
      label: "Use this location",
      body: [
        h("p", {}, `${message} If you expected existing ones, go back and check the location.`),
        check(
          "Encrypt the backups",
          encrypt,
          ready
            ? "Only this server or your recovery key can read them. This can't be changed later."
            : "Save your recovery key first, under Settings. Without it, encrypted backups would be lost with this server.",
        ),
      ],
    },
    () => ({ create: true, encrypt: encrypt.checked }),
  );
}

function sealedBox(message) {
  const key = h("input", { class: "mono", required: true, autocomplete: "off", spellcheck: "false" });
  return askBox(
    { title: "Encrypted storage", label: "Open", body: [h("p", {}, message), field("Recovery key", key)] },
    () => key.value.trim(),
  );
}

/** Brings back the settings of a server that is gone: first shows what there is, then takes them over. */
function lostServerDialog() {
  const o = data.overview;
  if (!o.repositories.length) return void toast("Connect the storage of the old server first");
  const where = h(
    "select",
    {},
    o.repositories.map((r) => h("option", { value: r.id }, r.name)),
  );
  const key = h("input", { class: "mono", required: true, autocomplete: "off", spellcheck: "false" }),
    current = currentPassword();
  dialog({
    title: "Bring back an earlier server's settings",
    label: "Look for them",
    body: [
      field("Storage it used", where),
      field("Recovery key of that server", key, "Only use a key you saved yourself."),
      field("Your password for these pages", current),
    ],
    submit: async () => {
      const path = `repositories/${where.value}/server`,
        body = { key: key.value, current: current.value };
      const found = await api("POST", path, body);
      const list = (names) => names.join(", ") || "none";
      if (
        !(await confirmBox(
          "Use these settings?",
          `Saved ${timeInText(found.saved)} by ${found.host || "a server"}. Jobs: ${list(found.jobs)}. ` +
            `Storage: ${list(found.storages)}. They replace all settings of this server, except your password. ` +
            "Scheduled jobs start running here, so the old server must be off.",
          "Replace settings",
        ))
      )
        return false;
      await api("POST", path, { ...body, apply: true });
      toast("Settings brought back");
    },
  });
}

function limitsDialog() {
  const l = data.overview.limits;
  const speed = h("input", { type: "number", min: 0, max: 100000, value: l.mbps || "", placeholder: "No limit" }),
    from = h("input", { type: "time", value: l.start }),
    until = h("input", { type: "time", value: l.end });
  dialog({
    title: "Speed limit",
    body: [
      field("Megabytes per second", speed, "For all jobs together. Leave empty for no limit."),
      h("div", { class: "pair" }, field("Only from", from), field("Until", until)),
      h("p", { class: "soft small" }, "Leave the times empty to limit all day. Restores are never slowed down."),
    ],
    submit: () =>
      api("PUT", "limits", { mbps: Number(speed.value), start: from.value, end: until.value }).then(() =>
        toast("Saved"),
      ),
  });
}

function testsDialog() {
  const t = data.overview.tests;
  const on = h("input", {
    type: "checkbox",
    checked: Boolean(t.schedule),
    onchange: () => (rest.hidden = !on.checked),
  });
  const [timing, read] = scheduleFields(t.schedule || { time: "10:00", days: [5] }, false);
  const largest = h("input", { type: "number", min: 1, value: t.max_gb }),
    minutes = h("input", { type: "number", min: 1, max: 60, value: t.minutes });
  const rest = h(
    "div",
    { class: "form", hidden: !t.schedule },
    timing,
    h(
      "div",
      { class: "pair" },
      field("Skip VMs larger than (GB)", largest, "The cluster needs that much free space during a test."),
      field("Let it run for (minutes)", minutes),
    ),
  );
  dialog({
    title: "Automatic restore tests",
    body: [
      h(
        "p",
        { class: "soft" },
        "Each test restores the newest backup of one VM as a new VM without a network, starts it, checks that it reads from its disks, and removes it. The VM that has waited longest goes first.",
      ),
      check("Test backups automatically", on),
      rest,
    ],
    submit: () =>
      api("PUT", "tests", {
        on: on.checked,
        schedule: read(),
        max_gb: Number(largest.value),
        minutes: Number(minutes.value),
      }).then(() => toast("Saved")),
  });
}

function limitText() {
  const l = data.overview.limits;
  if (!l.mbps) return "No speed limit";
  return `At most ${l.mbps} MB per second` + (l.start ? ` from ${l.start} to ${l.end}` : "");
}

// --- reports -----------------------------------------------------------------

let reading = false;
/** Slow to read, so only when the page is open, and again after something has finished. */
async function loadReport() {
  if (reading) return;
  reading = true;
  const mine = generation;
  const r = await api("GET", "report").catch((e) => ({ vms: [], storages: [], problem: e.message }));
  reading = false;
  if (mine !== generation) return;
  data.report = r;
  draw();
}

function reportsPage() {
  const r = data.report;
  const top = heading(
    "Reports",
    "Which VMs are protected, and how long the storage will last.",
    can("operator") &&
      button("Test a restore now", () => attempt(() => api("POST", "tests/run"), "Restore test started")),
    button("Reload", loadReport, "", { disabled: !r }),
  );
  if (!r) {
    loadReport();
    return [top, h("p", { class: "soft" }, "Reading VMs and backups…")];
  }
  const verdict = (v) =>
    !v.jobs.length
      ? h("span", { class: "state warning" }, "In no job")
      : v.overdue
        ? h("span", { class: "state failed" }, v.last ? "Overdue" : "Never backed up")
        : v.last
          ? h("span", { class: "state success" }, "Protected")
          : h("span", { class: "soft" }, "No backup yet");
  const tested = (t) =>
    !t
      ? h("span", { class: "soft" }, "Not yet")
      : [
          h(
            "span",
            { class: `state ${t.ok ? "success" : t.ok === false ? "failed" : "warning"}`, title: t.text },
            t.ok ? "Passed" : t.ok === false ? "Failed" : "Uncertain",
          ),
          h("div", { class: "soft small" }, formatTime(t.time)),
          !t.ok && h("div", { class: "soft small" }, t.text),
        ];
  const count = (f) => r.vms.filter(f).length;
  return [
    top,
    r.problem && h("p", { class: "note error" }, r.problem),
    h(
      "section",
      {},
      h("h2", {}, "Virtual machines"),
      h(
        "p",
        { class: "soft" },
        [
          `${count((v) => v.jobs.length && v.last && !v.overdue)} of ${plural(r.vms.length, "VM")} protected`,
          `${count((v) => v.overdue)} overdue`,
          `${count((v) => !v.jobs.length)} in no job`,
          `${count((v) => v.places > 1)} with a second copy`,
        ].join(" · "),
      ),
      table(
        ["VM", "State", "Last backup", { text: "Backups", num: true }, { text: "Storages", num: true }, "Restore test"],
        r.vms.map((v) =>
          h(
            "tr",
            {},
            h("td", {}, h("strong", {}, v.name), h("div", { class: "soft small" }, v.jobs.join(", "))),
            h("td", {}, verdict(v)),
            h("td", { class: "nowrap" }, v.last ? formatTime(v.last) : "Never"),
            h("td", { class: "num" }, v.backups),
            h("td", { class: "num" }, v.places),
            h("td", {}, tested(v.test)),
          ),
        ),
      ),
    ),
    h(
      "section",
      {},
      h("h2", {}, "Storage"),
      h(
        "div",
        { class: "panel rows" },
        r.storages.map((s) =>
          h(
            "div",
            {},
            h(
              "div",
              { class: "grow" },
              h("strong", {}, s.name),
              h("div", { class: "soft" }, `${plural(s.backups, "backup")}, ${size(s.month)} added in the last 30 days`),
              s.space && meter(100 - (100 * s.space.free) / s.space.total),
              s.space &&
                h(
                  "div",
                  { class: "soft small" },
                  `${size(s.space.free)} free of ${size(s.space.total)}` +
                    (s.space.days_left !== null
                      ? `, full in about ${plural(s.space.days_left, "day")} at this rate`
                      : ""),
                ),
            ),
          ),
        ),
      ),
    ),
  ];
}

function settingsPage() {
  const o = data.overview,
    n = o.nutanix,
    certs = Object.entries(n.trusted_certificates || {});
  return [
    heading("Settings"),
    h(
      "section",
      {},
      h("h2", {}, "Nutanix"),
      h(
        "div",
        { class: "panel rows" },
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            h("strong", {}, connected() ? `${n.host}:${n.port}` : "Not connected"),
            h(
              "div",
              { class: "soft" },
              connected()
                ? n.has_api_key
                  ? "Signed in with an API key"
                  : `Signed in as ${n.username}`
                : "Prism Central manages the VMs to back up.",
            ),
            data.vmError && h("span", { class: "state failed" }, data.vmError),
          ),
          button(connected() ? "Change" : "Connect", nutanixDialog, connected() ? "" : "main"),
        ),
        certs.map(([address, print]) =>
          h(
            "div",
            {},
            h(
              "div",
              { class: "grow" },
              `Trusted certificate of ${address}`,
              h("div", { class: "soft mono" }, print.slice(0, 32).match(/../g).join(":").toUpperCase() + "…"),
            ),
            button(
              "Remove",
              async () => {
                if (
                  await confirmBox(
                    "Remove this certificate?",
                    `Backups stop until you trust the certificate of ${address} again.`,
                    "Remove",
                  )
                )
                  attempt(() => api("DELETE", "certificates/" + encodeURIComponent(address)), "Certificate removed");
              },
              "plain danger",
            ),
          ),
        ),
        connected() &&
          h(
            "div",
            {},
            h(
              "div",
              { class: "grow" },
              "Cluster members",
              h(
                "div",
                { class: "soft" },
                "Backups download disks from them, so their certificates need your approval too.",
              ),
            ),
            button("Find certificates", () => memberCertificates().catch((e) => toast(e.message))),
          ),
        connected() &&
          h(
            "div",
            {},
            h(
              "div",
              { class: "grow" },
              "Another certificate",
              h("div", { class: "soft" }, "Needed if a log says a cluster's certificate is not trusted yet."),
            ),
            button("Add", certificateDialog),
          ),
        connected() &&
          h(
            "div",
            {},
            h(
              "div",
              { class: "grow" },
              "Temporary objects",
              h("div", { class: "soft" }, "Copies left behind by an interrupted run are removed every hour."),
            ),
            button("Remove now", () => attempt(() => api("POST", "cleanup"), "Clean-up started")),
          ),
      ),
    ),
    h(
      "section",
      {},
      h("h2", {}, "Storage"),
      h(
        "div",
        { class: "panel rows" },
        o.repositories.map((r) =>
          h(
            "div",
            {},
            h(
              "div",
              { class: "grow" },
              h("strong", {}, r.name),
              h("div", { class: "soft" }, place(r)),
              h("div", { class: "soft small" }, protection(r)),
              data.problems
                .filter((p) => p.repository === r.id)
                .map((p) => h("span", { class: "state failed" }, p.message)),
            ),
            r.lock_days !== undefined &&
              button(
                "Recover…",
                async () => {
                  if (
                    await confirmBox(
                      `Recover deleted backups in ${r.name}?`,
                      "Brings back every backup that was deleted or overwritten while it was locked. Ones that expired normally come back too, until the next run removes them.",
                      "Recover",
                    )
                  )
                    attempt(() => api("POST", `repositories/${r.id}/recover`), "Recovery started");
                },
                "plain",
              ),
            button(
              "Unlock",
              async () => {
                if (
                  await confirmBox(
                    `Unlock ${r.name}?`,
                    "Do this only if a message says the storage is locked by a run on another server that is gone. Unlocking during a real run can damage backups.",
                    "Unlock",
                  )
                )
                  attempt(() => api("POST", `repositories/${r.id}/unlock`), "Unlocked");
              },
              "plain",
            ),
            button("Edit", () => storageDialog(r)),
          ),
        ),
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow soft" },
            o.repositories.length ? "Each job stores to one of these." : "No storage yet.",
          ),
          button("Add storage", () => storageDialog(), o.repositories.length ? "" : "main"),
        ),
      ),
    ),
    h(
      "section",
      {},
      h("h2", {}, "Backups"),
      h(
        "div",
        { class: "panel rows" },
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            limitText(),
            h("div", { class: "soft" }, "For reading from Nutanix and writing second copies."),
          ),
          button("Change", limitsDialog),
        ),
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            o.tests.schedule
              ? `Restore tests: ${scheduleText(o.tests.schedule)}`
              : "Backups are not tested automatically",
            h("div", { class: "soft" }, "A test restores a VM without a network, starts it and removes it again."),
          ),
          button(o.tests.schedule ? "Change" : "Set up", testsDialog),
        ),
      ),
    ),
    h(
      "section",
      {},
      h("h2", {}, "Alerts"),
      h(
        "div",
        { class: "panel rows" },
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            alertText(),
            o.alerts.problem && h("div", {}, h("span", { class: "state failed" }, o.alerts.problem)),
          ),
          button(o.alerts.when ? "Change" : "Set up", alertsDialog, o.alerts.when ? "" : "main"),
        ),
      ),
    ),
    h(
      "section",
      {},
      h("h2", {}, "Restores"),
      h(
        "div",
        { class: "panel rows" },
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            `Nutanix fetches restored disks from ${o.restore.host || "this server's own address"}, port ${o.restore.port}`,
            h("div", { class: "soft" }, "Prism Central and the cluster must be able to reach it."),
          ),
          button("Change", restoreSettings),
        ),
      ),
    ),
    h("section", {}, h("h2", {}, "Users"), userRows()),
    h(
      "section",
      {},
      h("h2", {}, "Appearance"),
      h(
        "div",
        { class: "panel rows" },
        h(
          "div",
          {},
          check(
            "Cthulhu theme",
            h("input", {
              id: "cthulhu",
              type: "checkbox",
              checked: o.cthulhu,
              onchange: (e) =>
                attempt(() => api("PUT", "appearance", { cthulhu: e.target.checked }), "Appearance changed"),
            }),
            "Turn this off for the plain look, which follows your computer's light or dark setting. Applies to everyone.",
          ),
        ),
      ),
    ),
    h(
      "section",
      {},
      h("h2", {}, "Recovery key"),
      h(
        "div",
        { class: "panel rows" },
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            "This server's key",
            h(
              "div",
              { class: "soft" },
              "Backups are signed with it, so forged ones are refused. Keep a copy off this server.",
            ),
            !o.key_saved && h("span", { class: "state warning" }, "Not saved yet"),
          ),
          button("Replace…", replaceKey, "plain"),
          button("Show key", recoveryKey),
        ),
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            "Backups from an earlier server",
            h("div", { class: "soft" }, "Connect their storage first, then enter that server's key."),
          ),
          button("Enter key", enterKey),
        ),
        h(
          "div",
          {},
          h(
            "div",
            { class: "grow" },
            "Settings of an earlier server",
            h(
              "div",
              { class: "soft" },
              "Every storage holds an encrypted copy of the settings. After losing a server, bring them back here.",
            ),
          ),
          button("Bring back", lostServerDialog),
        ),
      ),
    ),
  ];
}

function certificateDialog() {
  const address = h("input", { placeholder: "10.0.0.31:9440", required: true });
  dialog({
    title: "Add a certificate",
    label: "Show it",
    body: field("Address", address, "Copy it from the log message, including the port."),
    submit: async () => {
      await trust(address.value.trim());
    },
  });
}

const WHEN = {
  failed: "Only when something fails",
  warning: "Failures and warnings",
  all: "Every backup, also when all went well",
  off: "Never",
};
const CHAT = { teams: "Microsoft Teams", slack: "Slack" };

/** What the settings page says about alerts. */
function alertText() {
  const a = data.overview.alerts;
  if (!a.when) return "Not set up. Failures only show on these pages.";
  if (a.when === "off") return "Turned off. Failures only show on these pages.";
  return [
    WHEN[a.when],
    a.report && "and a weekly report",
    a.email && "to " + a.email.to.join(", "),
    a.chat && `in ${CHAT[a.chat.kind]}`,
  ]
    .filter(Boolean)
    .join(", ");
}

/** Saving sends a test message first, so alerts that can't work are never saved. */
function alertsDialog() {
  const a = data.overview.alerts,
    m = a.email || {},
    options = (all, chosen) =>
      Object.entries(all).map(([v, t]) => h("option", { value: v, selected: v === chosen }, t));
  const swap = () => {
    ways.hidden = when.value === "off";
    mailPart.hidden = !mail.checked;
    chatPart.hidden = !chat.checked;
    account.hidden = security.value === "none";
  };
  const when = h("select", { onchange: () => swap() }, options(WHEN, a.when || "failed"));
  const mail = h("input", { type: "checkbox", checked: Boolean(a.email) || !a.chat, onchange: () => swap() });
  const chat = h("input", { type: "checkbox", checked: Boolean(a.chat), onchange: () => swap() });
  const to = h("input", { value: (m.to || []).join(", "), placeholder: "you@example.com", autocomplete: "off" }),
    sender = h("input", { value: m.sender || "", placeholder: "backup@example.com", autocomplete: "off" }),
    server = h("input", { value: m.server || "", placeholder: "smtp.example.com", autocomplete: "off" }),
    port = h("input", { type: "number", value: m.port || 587 }),
    username = h("input", { value: m.username || "", autocomplete: "off" }),
    password = h("input", {
      type: "password",
      autocomplete: "new-password",
      placeholder: m.has_password ? "Leave empty to keep the saved one" : "",
    });
  const PORTS = { starttls: 587, tls: 465, none: 25 };
  const security = h(
    "select",
    {
      onchange: () => {
        port.value = PORTS[security.value];
        swap();
      },
    },
    options(
      { starttls: "STARTTLS (usual)", tls: "TLS from the start", none: "None, for a mail relay on your own network" },
      m.security,
    ),
  );
  const kind = h("select", {}, options(CHAT, a.chat?.kind));
  const url = h("input", {
    type: "password",
    autocomplete: "off",
    placeholder: a.chat ? "Leave empty to keep the saved one" : "https://…",
  });
  const account = h("div", { class: "pair" }, field("User name", username), field("Password", password));
  const mailPart = h(
    "div",
    { class: "form" },
    field("Recipients", to, "Separate several with commas."),
    field("Sender", sender),
    h("div", { class: "pair" }, field("Mail server", server), field("Port", port)),
    field("Encryption", security),
    account,
  );
  const chatPart = h(
    "div",
    { class: "form" },
    field("App", kind),
    field(
      "Webhook address",
      url,
      "Teams: in the channel, choose Workflows, then the template that posts when a webhook request is received. Slack: create an app with an incoming webhook.",
    ),
  );
  const report = h("input", { type: "checkbox", checked: a.when ? a.report : true });
  const ways = h(
    "div",
    { class: "form" },
    check(
      "Also send a weekly report",
      report,
      "Mondays at 8: what is protected, what isn't, and how full the storage is.",
    ),
    check("Email", mail),
    mailPart,
    check("Teams or Slack", chat),
    chatPart,
  );
  swap();
  dialog({
    title: "Alerts",
    label: "Test and save",
    body: [field("Send alerts", when), ways],
    submit: async () => {
      await api("PUT", "alerts", {
        when: when.value,
        report: report.checked,
        email: mail.checked
          ? {
              to: to.value,
              sender: sender.value,
              server: server.value,
              port: Number(port.value),
              security: security.value,
              username: security.value === "none" ? "" : username.value,
              password: password.value,
            }
          : null,
        chat: chat.checked ? { kind: kind.value, url: url.value.trim() } : null,
      });
      toast(when.value === "off" ? "Alerts turned off" : "Saved. A test message is on its way");
    },
  });
}

function restoreSettings() {
  const r = data.overview.restore,
    host = h("input", { value: r.host, placeholder: "Find it automatically" }),
    port = h("input", { type: "number", value: r.port });
  dialog({
    title: "Restore connection",
    body: h("div", { class: "pair" }, field("Address of this server", host), field("Port", port)),
    submit: () =>
      api("PUT", "restore-settings", { host: host.value, port: Number(port.value) }).then(() => toast("Saved")),
  });
}

/** Asks for the password again, or for a fresh sign-in at authentik or Entra from people who have none here. */
const currentPassword = () =>
  data.overview.me.sso
    ? h("input", { type: "hidden", value: "" })
    : h("input", { type: "password", autocomplete: "current-password", required: true });

function confirmNote() {
  const me = data.overview.me;
  return me.confirmed
    ? h("p", { class: "soft" }, `You confirmed with ${me.provider} that it's you.`)
    : h(
        "div",
        { class: "note" },
        h("p", {}, `This needs a fresh sign-in with ${me.provider}. After that, come back here within 5 minutes.`),
        button(`Confirm with ${me.provider}`, () => leaveFor(me.sso, true).catch((e) => toast(e.message))),
      );
}

/** Goes to authentik or Entra ID to sign in. The browser comes back by itself. */
async function leaveFor(kind, confirm) {
  const { address } = await api("POST", `sso/${kind}/start`, { confirm: Boolean(confirm) });
  location.href = address;
}

/** What happened there, as the server puts it in the address. Fixed texts, so a link can't make up others. */
const SIGN_IN = {
  confirmed: "Confirmed. Carry on within 5 minutes.",
  denied: "The sign-in was cancelled or refused there.",
  expired: "That took too long, or began in another browser or at another address. Try again.",
  failed: "The sign-in didn't work. An administrator can find the reason in the audit log.",
  secret: "This server's client secret was refused. It may have expired. An administrator must enter a new one.",
  "no-role": "You are in no group that may use Second Wind. Ask an administrator.",
  "no-time":
    "It wasn't said when you signed in, so that can't confirm it's you. An administrator can find more in the audit log.",
  "other-person": "Someone else signed in there. Try again as yourself.",
  "too-many": "Too many tries. Wait a minute, then try again.",
};
function signInNews() {
  const [, reason] = location.hash.match(/^#\/sign-in\/([a-z-]+)$/) || [];
  if (reason) history.replaceState(null, "", "/");
  return Object.hasOwn(SIGN_IN, reason || "") ? SIGN_IN[reason] : "";
}

/** Shows the recovery key, after asking for the password: with the key, someone could forge backups. */
function recoveryKey() {
  const current = currentPassword();
  dialog({
    title: "Show the recovery key",
    label: "Show key",
    body: field("Your password", current),
    submit: async () => {
      const { keys } = await api("POST", "signing/keys", { current: current.value });
      dialog({
        title: keys.length > 1 ? "Your recovery keys" : "Your recovery key",
        label: "I've saved it",
        cancel: "Not yet",
        body: [
          h(
            "p",
            {},
            keys.length > 1
              ? "Write down all of them. Older backups were signed with the other keys."
              : "Write it down or put it in your password manager.",
          ),
          keys.map((k) => h("p", { class: "mono key" }, k)),
          h(
            "p",
            { class: "soft" },
            "Don't keep it on the backup storage. Whoever has both the key and the storage could forge a backup.",
          ),
        ],
        submit: () => api("POST", "signing/saved"),
      });
    },
  });
}

/** Changes to a new key. The person confirms the backups, as someone with the old key could have forged some. */
function replaceKey() {
  const current = currentPassword();
  const known = data.backups || [];
  const boxes = known.map((b) => h("input", { type: "checkbox", checked: true, value: b.fingerprint }));
  dialog({
    title: "Replace the recovery key?",
    label: "Replace key",
    body: [
      h(
        "p",
        {},
        "Do this if someone else may have seen the key. The old key stops working, and you'll need to save the new one.",
      ),
      known.length > 0 && [
        h("p", {}, "Untick any backup you don't recognize. Someone with the old key could have forged it."),
        h(
          "div",
          { class: "pick" },
          h(
            "ul",
            {},
            known.map((b, i) =>
              h(
                "li",
                {},
                h(
                  "label",
                  {},
                  boxes[i],
                  b.vm_name,
                  h("small", {}, `${formatTime(b.created)} · ${storageName(b.repository)}`),
                ),
              ),
            ),
          ),
        ),
      ],
      field("Your password", current),
    ],
    submit: async () => {
      const keep = boxes.filter((x) => x.checked).map((x) => x.value);
      const a = await api("POST", "signing/replace", { keep, current: current.value });
      location.hash = "#/activity/" + a.id;
    },
  });
}

/** Takes over the key of an earlier server. */
function enterKey() {
  const key = h("input", { class: "mono", required: true, autocomplete: "off", spellcheck: "false" }),
    current = currentPassword();
  dialog({
    title: "Enter a recovery key",
    label: "Use this key",
    body: [
      field(
        "Recovery key",
        key,
        "Only use a key you saved yourself. Someone who sends you one could make this server trust their backups.",
      ),
      field("Your password", current),
    ],
    submit: () =>
      api("POST", "signing/adopt", { key: key.value, current: current.value }).then(() => toast("Key accepted")),
  });
}

/** Explains backups without a valid signature, with the two ways out. */
const unsignedNote = () =>
  h(
    "div",
    { class: "panel rows" },
    h(
      "div",
      {},
      h(
        "div",
        { class: "grow" },
        h(
          "span",
          { class: "state failed" },
          h("strong", {}, `${plural(data.unsigned.length, "backup is", "backups are")} not signed by this server`),
        ),
        h(
          "div",
          { class: "soft" },
          "Made by an earlier server? Enter its recovery key. If not, someone may have forged or changed a backup.",
        ),
      ),
      can("admin") && button("Trust some…", trustDialog, "plain"),
      can("admin") && button("Enter key", enterKey),
    ),
  );

/** The way out when the key is lost, or backups are from before signing. Nothing is ticked at first, on purpose. */
function trustDialog() {
  const current = currentPassword();
  const boxes = data.unsigned.map((b) => h("input", { type: "checkbox", value: b.fingerprint }));
  dialog({
    title: "Trust backups without a signature?",
    label: "Trust them",
    body: [
      h("p", {}, "Tick only backups you know are yours. A forged one could put an attacker's VM on your cluster."),
      h(
        "div",
        { class: "pick" },
        h(
          "ul",
          {},
          data.unsigned.map((b, i) =>
            h(
              "li",
              {},
              h(
                "label",
                {},
                boxes[i],
                b.vm_name,
                h("small", {}, `${formatTime(b.created)} · ${storageName(b.repository)}`),
              ),
            ),
          ),
        ),
      ),
      field("Your password", current),
    ],
    submit: () =>
      api("POST", "signing/accept", {
        fingerprints: boxes.filter((x) => x.checked).map((x) => x.value),
        current: current.value,
      }).then(() => toast("Backups trusted")),
  });
}

// --- users, your account and the audit log ------------------------------------

/** Reads something a page needs when it is first shown. */
function need(key, path) {
  const mine = generation;
  api("GET", path)
    .then((found) => {
      if (mine !== generation) return;
      data[key] = found;
      draw();
    })
    .catch((e) => toast(e.message));
}

const ABOUT_ROLES = {
  viewer: "Sees VMs, backups, reports and activity. Changes nothing and can't open backups.",
  operator: "Also starts backups, checks and tests, restores to a new VM, and downloads files and disks from backups.",
  admin: "Everything, including settings, users, deleting, and replacing a VM.",
};

function userRows() {
  if (!data.users) {
    need("users", "users");
    return h("p", { class: "soft" }, "Reading users…");
  }
  return h(
    "div",
    { class: "panel rows" },
    data.users.map((u) =>
      h(
        "div",
        {},
        h(
          "div",
          { class: "grow" },
          h("strong", {}, u.name),
          u.id === data.overview.me.id && " (you)",
          h(
            "div",
            { class: "soft" },
            `${ROLES[u.role]}, ${u.seen ? "last signed in " + timeInText(u.seen) : "never signed in"}`,
          ),
          h(
            "span",
            { class: "small " + (u.two_factor ? "state success" : "soft") },
            u.sso
              ? `Signs in with ${PROVIDERS[u.sso].label}`
              : u.two_factor
                ? "Two-factor sign-in on"
                : "Two-factor sign-in off",
          ),
        ),
        u.sso
          ? u.id !== data.overview.me.id && button("Remove", () => removeUser(u), "plain")
          : button("Edit", () => userDialog(u)),
      ),
    ),
    h(
      "div",
      {},
      h("div", { class: "grow soft" }, "Give everyone their own, so the audit log shows who did what."),
      button("Add user", () => userDialog()),
    ),
    Object.entries(PROVIDERS).map(([kind, p]) => {
      const cfg = data.overview.sso[kind];
      return h(
        "div",
        {},
        h(
          "div",
          { class: "grow" },
          `Sign-in with ${p.label}`,
          h(
            "div",
            { class: "soft" },
            cfg
              ? `On, for ${Object.values(cfg.roles).join(", ")}`
              : "People then use the account they already have, and get their role from their group there.",
          ),
        ),
        button(cfg ? "Change" : "Set up", () => ssoDialog(kind, cfg)),
      );
    }),
  );
}

function removeUser(u) {
  const current = currentPassword();
  dialog({
    title: `Remove ${u.name}?`,
    label: "Remove",
    body: [
      h(
        "p",
        {},
        `They are signed out, but can come back until you take them out of the group in ${PROVIDERS[u.sso].label}.`,
      ),
      field("Your own password", current),
    ],
    submit: () =>
      api("POST", `users/${u.id}/remove`, { current: current.value }).then(() => toast(`${u.name} removed`)),
  });
}

const PROVIDERS = {
  authentik: {
    label: "authentik",
    steps: [
      "In authentik's admin interface, open Applications, Applications and create one with a provider of the type OAuth2/OpenID.",
      "Choose the client type Confidential and a signing key.",
      "Add this redirect URI, with matching mode Strict:",
    ],
    group: "Group name in authentik",
  },
  entra: {
    label: "Microsoft Entra ID",
    steps: [
      "In the Entra admin center, open App registrations and create one for accounts in your organization only.",
      "Under Certificates & secrets, make a client secret. It expires, so note the date.",
      "Under App roles, create a role for users, for each role below that you need. Then assign people or groups to it under Enterprise applications, Users and groups.",
      "Under Token configuration, add the optional claim auth_time to the ID token.",
      "Under Authentication, add this redirect URI for the platform Web:",
    ],
    group: "Value of the app role, or the object ID of a group",
  },
};

/** Connects authentik or Entra ID, with what to do on their side first. */
function ssoDialog(kind, cfg) {
  const p = PROVIDERS[kind],
    current = currentPassword();
  const where = h("input", { value: cfg?.address || location.origin, required: true, spellcheck: "false" }),
    back = h("p", { class: "mono" });
  const show = () => (back.textContent = `${where.value.trim().replace(/\/+$/, "")}/api/sso/${kind}/callback`);
  where.addEventListener("input", show);
  show();
  const text = (value, extra) => h("input", { value: value || "", spellcheck: "false", autocomplete: "off", ...extra });
  const issuer = text(cfg?.issuer, {
      required: true,
      placeholder: "https://authentik.example.com/application/o/second-wind/",
    }),
    tenant = text(cfg?.issuer.split("/")[3], { required: true }),
    client = text(cfg?.client_id, { required: true }),
    secret = h("input", { type: "password", autocomplete: "off", required: !cfg });
  const roles = Object.fromEntries(Object.keys(ROLES).map((r) => [r, text(cfg?.roles[r])]));
  dialog({
    title: `Sign-in with ${p.label}`,
    body: [
      data.overview.me.sso && field("", current), // first, because it leads away from this form
      field("Address of these pages", where, "As people open them. They must always use this one."),
      h(
        "div",
        {},
        h(
          "ol",
          { class: "soft guide" },
          p.steps.map((s) => h("li", {}, s)),
        ),
        back,
      ),
      kind === "entra"
        ? field("Directory (tenant) ID", tenant, "On the app registration's overview page")
        : field("Issuer", issuer, "OpenID Configuration Issuer, on the provider's page in authentik"),
      field(kind === "entra" ? "Application (client) ID" : "Client ID", client),
      field("Client secret", secret, cfg && "Leave empty to keep the current one."),
      h(
        "fieldset",
        {},
        h("legend", {}, "Who gets which role"),
        h(
          "p",
          { class: "soft small" },
          `${p.group}. Leave out what you don't need. People in none of them can't sign in.`,
        ),
        Object.entries(ROLES).map(([r, name]) => field(name, roles[r])),
      ),
      h(
        "p",
        { class: "soft" },
        "Signing in with a password stays possible, for when this can't be reached. Saving signs out everyone who came this way.",
      ),
      !data.overview.me.sso && field("Your own password", current, "To confirm this change"),
    ],
    danger: cfg && {
      label: "Turn off",
      action: async () => {
        await api("POST", `sso/${kind}/remove`, { current: current.value });
        toast(`Sign-in with ${p.label} is off`);
      },
    },
    submit: async () => {
      await withTrust(() =>
        api("PUT", "sso/" + kind, {
          address: where.value,
          issuer: issuer.value,
          tenant: tenant.value,
          client_id: client.value,
          client_secret: secret.value,
          roles: Object.fromEntries(Object.entries(roles).map(([r, input]) => [r, input.value])),
          current: current.value,
        }),
      );
      toast("Saved. Try it in a private window before you rely on it.");
    },
  });
}

/** Adds a user, or changes one. */
function userDialog(u) {
  const mine = u?.id === data.overview.me.id;
  const name = h("input", { value: u?.name || "", required: true, maxlength: 60, autocomplete: "off" }),
    next = h("input", { type: "password", autocomplete: "new-password", minlength: 10, required: !u }),
    keep = h("input", { type: "checkbox", checked: true }),
    current = currentPassword();
  let role = u?.role || "viewer";
  dialog({
    title: u ? `Change ${u.name}` : "Add a user",
    label: u ? "Save" : "Add user",
    body: [
      field("User name", name),
      !mine &&
        h(
          "div",
          { class: "choices", role: "radiogroup", "aria-label": "Role" },
          Object.entries(ROLES).map(([key, text]) =>
            choice("role", key, key === role, text, ABOUT_ROLES[key], () => (role = key)),
          ),
        ),
      !mine &&
        field(
          u ? "New password" : "Password",
          next,
          u ? "Leave empty to keep the current one." : "At least 10 characters. They can change it after signing in.",
        ),
      u?.two_factor &&
        check("Two-factor sign-in", keep, "Untick this if they lost their phone and their one-time codes."),
      field("Your own password", current, "To confirm this change"),
    ],
    danger: u &&
      !mine && {
        label: "Remove",
        action: async () => {
          await api("POST", `users/${u.id}/remove`, { current: current.value });
          toast(`${u.name} removed`);
        },
      },
    submit: async () => {
      await api(u ? "PUT" : "POST", u ? "users/" + u.id : "users", {
        name: name.value,
        role,
        password: next.value,
        two_factor: keep.checked,
        current: current.value,
      });
      toast(u ? "Saved" : `${name.value} added`);
    },
  });
}

function accountPage() {
  const me = data.overview.me;
  return [
    heading("Your account", `You are signed in as ${me.name}. Your role is ${ROLES[me.role].toLowerCase()}.`),
    h(
      "section",
      {},
      h("h2", {}, "Sign-in"),
      me.sso
        ? h(
            "p",
            { class: "soft" },
            `You sign in with ${me.provider}. Your password, second factor and role are managed there.`,
          )
        : h(
            "div",
            { class: "panel rows" },
            h("div", {}, h("div", { class: "grow" }, "Password"), button("Change password", passwordDialog)),
            h(
              "div",
              {},
              h(
                "div",
                { class: "grow" },
                h(
                  "span",
                  { class: me.two_factor ? "state success" : "state warning" },
                  `Two-factor sign-in is ${me.two_factor ? "on" : "off"}`,
                ),
                h(
                  "div",
                  { class: "soft" },
                  me.two_factor
                    ? `${plural(me.codes, "one-time code")} left, for when you don't have your phone.`
                    : "Asks for a code from an app on your phone as well, so a stolen password isn't enough.",
                ),
              ),
              me.two_factor && button("New one-time codes", newCodes, "plain"),
              me.two_factor ? button("Turn off", stopTwoFactor) : button("Set up", startTwoFactor, "main"),
            ),
          ),
    ),
  ];
}

/** Draws a QR code from rows of 0 and 1, always dark on white so that phones can read it. */
function qrCode(rows) {
  const ns = "http://www.w3.org/2000/svg",
    side = rows.length + 8; // four empty pixels all around belong to a QR code
  const svg = document.createElementNS(ns, "svg"),
    path = document.createElementNS(ns, "path");
  svg.setAttribute("viewBox", `0 0 ${side} ${side}`);
  svg.setAttribute("class", "qr");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "QR code for your authenticator app");
  path.setAttribute(
    "d",
    rows.flatMap((row, y) => [...row].map((c, x) => (c === "1" ? `M${x + 4} ${y + 4}h1v1h-1z` : ""))).join(""),
  );
  svg.append(path);
  return svg;
}

const codeInput = (extra) =>
  h("input", { autocomplete: "one-time-code", spellcheck: "false", required: true, maxlength: 20, ...extra });

function startTwoFactor() {
  const current = currentPassword();
  dialog({
    title: "Set up two-factor sign-in",
    label: "Continue",
    body: [
      h(
        "p",
        {},
        "You need an authenticator app on your phone, such as Microsoft Authenticator or Google Authenticator.",
      ),
      field("Your password", current),
    ],
    submit: async () => {
      const { secret, rows } = await api("POST", "two-factor/start", { current: current.value });
      const code = codeInput({ inputmode: "numeric", maxlength: 7 });
      dialog({
        title: "Scan this with the app",
        label: "Turn on",
        body: [
          qrCode(rows),
          h("p", { class: "soft" }, "Can't scan it? Enter this key in the app instead:"),
          h("p", { class: "mono key" }, secret.match(/.{4}/g).join(" ")),
          field("The code the app shows", code, "Six digits"),
        ],
        submit: async () => {
          const { codes } = await api("POST", "two-factor/confirm", { code: code.value });
          showCodes(codes, "Two-factor sign-in is on");
        },
      });
    },
  });
}

function showCodes(codes, title) {
  dialog({
    title,
    label: "I've saved them",
    cancel: "Close",
    body: [
      h(
        "p",
        {},
        "Save these one-time codes now. Each one signs you in once if you don't have your phone, and they aren't shown again.",
      ),
      h("p", { class: "mono key codes" }, codes.join("\n")),
    ],
    submit: () => {},
  });
}

function newCodes() {
  const current = currentPassword();
  dialog({
    title: "Make new one-time codes",
    label: "Make codes",
    body: [h("p", {}, "The ones you have now stop working."), field("Your password", current)],
    submit: async () =>
      showCodes((await api("POST", "two-factor/codes", { current: current.value })).codes, "Your new one-time codes"),
  });
}

function stopTwoFactor() {
  const current = currentPassword();
  dialog({
    title: "Turn off two-factor sign-in",
    label: "Turn off",
    body: [h("p", {}, "Your password alone will then be enough to sign in."), field("Your password", current)],
    submit: () =>
      api("POST", "two-factor/stop", { current: current.value }).then(() => toast("Two-factor sign-in is off")),
  });
}

let auditTimer = 0;
function auditPage() {
  const search = h("input", {
    id: "audit-search",
    type: "search",
    placeholder: "Find a user, address or action",
    "aria-label": "Find a user, address or action",
    value: ui.auditSearch,
    oninput: (e) => {
      ui.auditSearch = e.target.value;
      clearTimeout(auditTimer);
      auditTimer = setTimeout(readAudit, 300);
    },
  });
  if (!data.audit) readAudit();
  return [
    heading(
      "Audit log",
      "Who did what, newest first. It can't be changed or cleared from these pages.",
      h("a", { class: "button", href: "/api/audit/file", download: "" }, "Download all"),
      button("Reload", readAudit),
    ),
    h("div", { class: "bar" }, search),
    !data.audit
      ? h("p", { class: "soft" }, "Reading the audit log…")
      : !data.audit.length
        ? h("p", { class: "soft" }, "Nothing found.")
        : table(
            ["When", "User", "Action", "Address"],
            data.audit.map((e) =>
              h(
                "tr",
                {},
                h("td", { class: "nowrap" }, formatTime(e.time)),
                h("td", {}, e.user || h("span", { class: "soft" }, "Unknown")),
                h("td", {}, e.text, !e.ok && h("div", {}, h("span", { class: "state failed small" }, "Refused"))),
                h("td", { class: "soft" }, e.address),
              ),
            ),
          ),
    data.audit?.length === 200 &&
      h("p", { class: "soft" }, "Only the newest 200 are shown. Search, or download all of them."),
  ];
}
const readAudit = () => need("audit", "audit?find=" + encodeURIComponent(ui.auditSearch));

function passwordDialog() {
  const current = h("input", { type: "password", autocomplete: "current-password", required: true }),
    next = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 10 });
  dialog({
    title: "Change password",
    label: "Change password",
    body: [field("Current password", current), field("New password", next, "At least 10 characters")],
    submit: () =>
      api("POST", "password", { current: current.value, new: next.value }).then(() => toast("Password changed")),
  });
}

// --- sign-in -----------------------------------------------------------------

const VIEWS = {
  overview: overviewPage,
  vms: vmsPage,
  jobs: jobsPage,
  backups: backupsPage,
  restore: restorePage,
  reports: reportsPage,
  activity: activityPage,
  audit: auditPage,
  settings: settingsPage,
  account: accountPage,
};

/** The sign-in page, or the first-time password page when `setup` is set. */
function gate(setup, askName, sso, news) {
  const name = h("input", {
    id: "name",
    autocomplete: "username",
    spellcheck: "false",
    autocapitalize: "none",
    required: setup || askName,
    maxlength: 60,
    value: setup ? "admin" : "",
  });
  const second = codeInput({ id: "second" }),
    secondField = h(
      "div",
      { hidden: true },
      field("Two-factor code", second, "From the app on your phone, or a one-time code"),
    );
  second.required = false; // until the server asks for it
  const code = h("input", {
    id: "code",
    autocomplete: "off",
    spellcheck: "false",
    required: true,
    placeholder: "xxxx-xxxx-xxxx",
  });
  const password = h("input", {
    id: "password",
    type: "password",
    required: true,
    autocomplete: setup ? "new-password" : "current-password",
    minlength: setup ? 10 : null,
  });
  const error = h("p", { class: "note error", role: "alert" }, news);
  document.title = "Sign in · Second Wind";
  document.getElementById("app").replaceChildren(
    h(
      "div",
      { class: "gate" },
      h(
        "form",
        {
          class: "panel form",
          onsubmit: async (e) => {
            e.preventDefault();
            error.textContent = "";
            try {
              const answer = await api("POST", setup ? "setup" : "login", {
                name: name.value,
                password: password.value,
                code: setup ? code.value : second.value,
              });
              if (answer.code_needed) {
                secondField.hidden = false;
                second.required = true;
                return second.focus();
              }
              location.reload(); // an update may have changed these pages since they were opened
            } catch (x) {
              error.textContent = x.message;
            }
          },
        },
        h("div", { class: "brand" }, h("img", { src: icon(), alt: "" }), "Second Wind"),
        h("h1", {}, setup ? "Choose a password" : "Sign in"),
        omen("Ph'nglui mglw'nafh Cthulhu R'lyeh wgah'nagl fhtagn."),
        setup && field("Setup code", code, "Shown by the installer. It proves you own this server."),
        field("User name", name, !setup && !askName && "Can stay empty while only one user has a password."),
        field("Password", password, setup && "At least 10 characters. You'll use it to open this page."),
        !setup && secondField,
        error,
        h("button", { class: "main" }, setup ? "Get started" : "Sign in"),
        !setup &&
          sso.map((p) =>
            button(`Sign in with ${p.label}`, () => leaveFor(p.kind).catch((e) => (error.textContent = e.message))),
          ),
      ),
    ),
  );
  (setup ? code : name).focus();
}

/** Runs at load, after signing in or out, and when a session ends. Drops everything loaded before. */
async function start() {
  generation++;
  clearTimeout(timer);
  drawn = "";
  document.querySelectorAll("dialog").forEach((d) => d.remove());
  Object.assign(ui.restore, FRESH);
  Object.assign(inside, { key: "", volumes: null, entries: null });
  places = null;
  Object.assign(data, {
    overview: null,
    activities: [],
    vms: null,
    backups: null,
    problems: [],
    report: null,
    log: null,
    users: null,
    audit: null,
  });
  const s = await api("GET", "session").catch((e) => {
    document.getElementById("app").replaceChildren(h("div", { class: "gate" }, h("p", {}, e.message)));
  });
  if (!s) return void setTimeout(start, 5000);
  const news = signInNews();
  if (!s.signed_in) return gate(s.setup, s.ask_name, s.sso, news);
  await loadLive();
  draw();
  if (news) toast(news);
  poll();
  await loadLists().catch(() => {});
  draw();
}
start();
