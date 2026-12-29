// Operator console. No dependencies and no build step. Every value reaches the page as text, never as HTML.

const SESSION = "gateway.session";
const SCOPES = {
  "config:read": "Read settings that are not secret",
  "secret:read": "Read secrets, including the server API key",
  "package:read": "List releases, check for updates and download",
  "otp:send": "Send and verify one-time passcodes",
};
const ROLES = ["viewer", "operator", "admin"];
const TABS = { releases: "Releases", settings: "Settings", clients: "Clients", enrollment: "Enrollment", setup: "Setup" };

let session = JSON.parse(sessionStorage.getItem(SESSION) ?? "null");
let view = 0; // increases with every navigation, so a slow answer cannot overwrite a newer page

// ------------------------------------------------------------------ helpers

function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name === "class") node.className = value;
    else if (name in node && typeof value !== "string") node[name] = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function api(method, path, body) {
  let response;
  try {
    response = await fetch(`/v2/admin${path}`, {
      method,
      headers: {
        ...(session && { Authorization: `Bearer ${session.token}` }),
        ...(body !== undefined && { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "The gateway did not answer. Check the connection and try again.");
  }
  if (response.status === 204) return null;
  const answer = await response.json().catch(() => ({}));
  if (response.ok) return answer;
  if (response.status === 401 && session) signOut("Your session has ended. Sign in again.");
  throw new ApiError(response.status, answer.detail ?? `The gateway answered with status ${response.status}.`);
}

const can = (role) => ROLES.indexOf(session.role) >= ROLES.indexOf(role);
const appPath = (slug, rest = "") => `/apps/${encodeURIComponent(slug)}${rest}`;
const lines = (text) => text.split(/[\n,]/).map((line) => line.trim()).filter(Boolean);
const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;

function when(value) {
  if (!value) return h("span", { class: "muted" }, "Never");
  const date = new Date(value);
  const minutes = Math.round((date - Date.now()) / 60000);
  const relative = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  const steps = [[60, "minute", 1], [60 * 24, "hour", 60], [60 * 24 * 30, "day", 60 * 24]];
  const step = steps.find(([limit]) => Math.abs(minutes) < limit);
  const text = step ? relative.format(Math.round(minutes / step[2]), step[1]) : date.toLocaleDateString();
  return h("time", { datetime: value, title: date.toLocaleString(), class: "nowrap" }, text);
}

function toast(message) {
  document.querySelector(".toast")?.remove();
  const node = h("div", { class: "toast", role: "status" }, message);
  document.body.append(node);
  setTimeout(() => node.remove(), 4000);
}

function table(headings, rows, empty) {
  if (!rows.length) return h("div", { class: "table" }, h("p", { class: "empty" }, empty));
  return h("div", { class: "table" }, h("table", {},
    h("thead", {}, h("tr", {}, headings.map((text) => h("th", { scope: "col" }, text)))),
    h("tbody", {}, rows)));
}

const tag = (text, kind = "") => h("span", { class: `tag ${kind}` }, text);
const action = (text, onclick, kind = "") => h("button", { type: "button", class: `link ${kind}`, onclick }, text);

// ------------------------------------------------------------------ forms

let lastId = 0;

/** A control with its label and hint. The hint is linked as a description, so it is not read as part of the name. */
function labelled(control, label, hint, { check = false } = {}) {
  control.id = `field-${++lastId}`;
  const name = h("label", { for: control.id }, label);
  const help = hint && h("span", { class: "hint", id: `${control.id}-hint` }, hint);
  if (help) control.setAttribute("aria-describedby", help.id);
  return check ? h("div", { class: "check" }, control, h("div", {}, name, help)) : h("div", { class: "field" }, name, control, help);
}

/** Builds the inputs of a form. Each field: { name, label, type, value, hint, options, required, ... }. */
function fields(specs) {
  const readers = {};
  const nodes = specs.map((spec) => {
    const { name, label, type = "text", value, hint, options, ...rest } = spec;
    if (type === "checkbox") {
      const input = h("input", { type, checked: Boolean(value) });
      readers[name] = () => input.checked;
      return labelled(input, label, hint, { check: true });
    }
    if (type === "scopes") {
      const boxes = Object.entries(SCOPES).map(([scope, text]) => ({
        scope, text, input: h("input", { type: "checkbox", checked: value.includes(scope) }),
      }));
      const other = h("input", { value: value.filter((scope) => !(scope in SCOPES)).join(", "), placeholder: "service:reports" });
      readers[name] = () => [...boxes.filter((box) => box.input.checked).map((box) => box.scope), ...lines(other.value)];
      return h("fieldset", {}, h("legend", {}, label),
        boxes.map((box) => labelled(box.input, h("code", {}, box.scope), box.text, { check: true })),
        labelled(other, "Internal services"));
    }
    let input;
    if (type === "select") {
      input = h("select", rest, options.map(([key, text]) => h("option", { value: key, selected: key === value }, text)));
    } else if (type === "lines") {
      input = h("textarea", { spellcheck: "false", ...rest }, (value ?? []).join(spec.separator ?? "\n"));
    } else {
      input = h("input", { type, value: String(value ?? ""), autocomplete: "off", ...rest });
    }
    readers[name] = () => {
      if (type === "number") return Number(input.value);
      if (type === "lines") return spec.separator ? pemBlocks(input.value) : lines(input.value);
      return input.value;
    };
    return labelled(input, label, hint);
  });
  return { nodes, read: () => Object.fromEntries(Object.entries(readers).map(([name, reader]) => [name, reader()])) };
}

const pemBlocks = (text) => text.match(/-----BEGIN [^-]+-----[\s\S]+?-----END [^-]+-----/g) ?? lines(text);

function submitter(form, error, button, run) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.textContent = "";
    button.disabled = true;
    try {
      await run();
    } catch (problem) {
      if (!(problem instanceof ApiError)) console.error(problem);
      error.textContent = problem.message;
    } finally {
      button.disabled = false;
    }
  });
}

/** Asks for values in a dialog. `save` runs with them; the dialog stays open with the message when it fails. */
function ask({ title, text, specs = [], submit = "Save", danger = false, save }) {
  const form = fields(specs);
  const error = h("p", { class: "error", role: "alert" });
  const button = h("button", { class: `primary ${danger ? "danger" : ""}` }, submit);
  const body = h("form", { novalidate: true }, h("h2", {}, title), text && h("p", {}, text), form.nodes, error,
    h("footer", {}, h("button", { type: "button", onclick: () => dialog.close() }, "Cancel"), button));
  const dialog = h("dialog", { onclose: () => dialog.remove() }, body);
  submitter(body, error, button, async () => {
    const next = await save(form.read());
    dialog.close();
    if (typeof next === "function") next();
    else {
      if (typeof next === "string") toast(next);
      render();
    }
  });
  document.body.append(dialog);
  dialog.showModal();
}

/** Shows a value that cannot be read again. */
function reveal(title, text, value) {
  const input = h("input", { readOnly: true, value, "aria-label": title, onfocus: () => input.select() });
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      toast("Copied");
    } catch {
      input.focus(); // the clipboard needs HTTPS; the text is selected for copying by hand
    }
  };
  const dialog = h("dialog", { onclose: () => { dialog.remove(); render(); } },
    h("form", { method: "dialog" }, h("h2", {}, title), h("p", {}, text),
      h("div", { class: "secret" }, input, h("button", { type: "button", onclick: copy }, "Copy")),
      h("footer", {}, h("button", { class: "primary" }, "Done"))));
  document.body.append(dialog);
  dialog.showModal();
}

// ------------------------------------------------------------------ session

function signOut(message) {
  session = null;
  sessionStorage.removeItem(SESSION);
  document.querySelectorAll("dialog").forEach((dialog) => dialog.close());
  signIn(message);
}

function signIn(message = "") {
  view += 1;
  const form = fields([
    { name: "username", label: "User name", autocomplete: "username" },
    { name: "password", label: "Password", type: "password", autocomplete: "current-password" },
  ]);
  const error = h("p", { class: "error", role: "alert" }, message);
  const button = h("button", { class: "primary" }, "Sign in");
  const body = h("form", {}, h("header", {}, h("img", { src: "icon.svg", alt: "" }), h("h1", {}, "Service Gateway")),
    form.nodes, error, button);
  submitter(body, error, button, async () => {
    session = await api("POST", "/session", form.read());
    sessionStorage.setItem(SESSION, JSON.stringify(session));
    render();
  });
  document.body.replaceChildren(h("div", { class: "sign-in" }, body));
  body.querySelector("input").focus();
}

// ------------------------------------------------------------------ pages

async function releases(app) {
  const catalog = await api("GET", appPath(app.slug, "/catalog"));
  const total = catalog.releases.reduce((sum, release) => sum + release.devices, 0);
  const channels = catalog.channels.map(({ channel, head }) => h("tr", {},
    h("td", {}, h("strong", {}, channel.name), channel.include_prerelease && h("div", { class: "small muted" }, "with prereleases")),
    h("td", {}, head ? h("code", {}, head) : h("span", { class: "muted" }, "Nothing"),
      channel.pinned_version && h("div", { class: "small muted" }, "pinned")),
    h("td", { class: "number" }, `${channel.rollout_percent}%`),
    h("td", {}, channel.minimum_version ? h("code", {}, channel.minimum_version) : h("span", { class: "muted" }, "None")),
    h("td", {}, channel.blocked_versions.length
      ? channel.blocked_versions.map((version) => tag(version, "bad")) : h("span", { class: "muted" }, "None")),
    h("td", { class: "actions" }, can("operator") && [
      action("Edit", () => editChannel(app, channel)),
      channel.name !== "stable" && action("Remove", () => ask({
        title: `Remove channel ${channel.name}?`, text: "Its clients continue on the stable channel.",
        submit: "Remove channel", danger: true,
        save: async () => { await api("DELETE", appPath(app.slug, `/channels/${channel.name}`)); return "Channel removed"; },
      }), "danger"),
    ])));

  const rows = catalog.releases.map((release) => {
    const heads = catalog.channels.filter(({ head }) => head === release.version).map(({ channel }) => channel.name);
    const blocked = catalog.channels.filter(({ channel }) => channel.blocked_versions.includes(release.version));
    const bar = h("b");
    bar.style.width = `${total ? (release.devices / total) * 100 : 0}%`;
    return h("tr", {},
      h("td", {}, h("code", {}, release.version)),
      h("td", {}, heads.map((name) => tag(name, "on")), release.prerelease && tag("prerelease"),
        blocked.map(({ channel }) => tag(`recalled on ${channel.name}`, "bad"))),
      h("td", { class: "number" }, h("div", { class: "share" }, h("i", { "aria-hidden": "true" }, bar), String(release.devices))),
      h("td", { class: "actions" }, can("operator") && action("Recall", () => recall(app, catalog, release.version), "danger")));
  });

  const signature = {
    valid: tag("signature valid", "good"), unchecked: tag("signature not checked", "warn"),
  }[catalog.signature] ?? (catalog.signature && tag(`signature ${catalog.signature}`, "bad"));
  return [
    catalog.error && h("p", { class: "note bad" }, app.package ? `Releases cannot be read: ${catalog.error}` : catalog.error,
      !app.package && [" ", h("a", { href: `#/apps/${app.slug}/setup` }, "Set up the package source")]),
    h("section", {},
      h("div", { class: "bar" }, h("h2", {}, "Channels"),
        can("operator") && h("button", { type: "button", onclick: () => editChannel(app, null) }, "Add channel")),
      table(["Channel", "Delivers", "Rollout", "Minimum", "Recalled", ""], channels, "")),
    h("section", {},
      h("div", { class: "bar" }, h("h2", {}, "Published releases ", signature),
        h("button", {
          type: "button",
          onclick: async (event) => {
            event.target.disabled = true;
            await api("GET", appPath(app.slug, "/catalog?refresh=true")).catch(() => {});
            render();
          },
        }, "Read again")),
      table(["Version", "Channels", "Computers", ""], rows, "No releases are published in the index yet.")),
  ];
}

const channelBody = ({ name, ...channel }) => channel;

function editChannel(app, channel) {
  ask({
    title: channel ? `Channel ${channel.name}` : "Add channel",
    specs: [
      !channel && { name: "name", label: "Name", placeholder: "beta" },
      { name: "rollout_percent", label: "Rollout (%)", type: "number", min: 0, max: 100, value: channel?.rollout_percent ?? 100,
        hint: "Share of computers that are offered the newest release. The others stay on what they have." },
      { name: "pinned_version", label: "Pinned version", value: channel?.pinned_version,
        hint: "Delivers exactly this version. Leave empty to follow the newest release." },
      { name: "minimum_version", label: "Minimum version", value: channel?.minimum_version,
        hint: "Older computers must update, whatever the rollout share." },
      { name: "blocked_versions", label: "Recalled versions", type: "lines", value: channel?.blocked_versions,
        hint: "One per line. Computers that run one of these go back to the newest allowed release." },
      { name: "include_prerelease", label: "Include prereleases", type: "checkbox", value: channel?.include_prerelease },
    ].filter(Boolean),
    save: async ({ name = channel?.name, pinned_version, minimum_version, ...rest }) => {
      await api("PUT", appPath(app.slug, `/channels/${encodeURIComponent(name)}`),
        { ...rest, pinned_version: pinned_version.trim() || null, minimum_version: minimum_version.trim() || null });
      return `Channel ${name} saved`;
    },
  });
}

function recall(app, catalog, version) {
  const open = catalog.channels.map(({ channel }) => channel).filter((channel) => !channel.blocked_versions.includes(version));
  if (!open.length) return toast(`${version} is recalled on every channel. Edit a channel to allow it again.`);
  ask({
    title: `Recall ${version}?`,
    text: "It can no longer be downloaded, and computers that run it go back to the newest allowed release at their next check.",
    specs: open.map((channel) => ({ name: channel.name, label: `On ${channel.name}`, type: "checkbox", value: true })),
    submit: "Recall release",
    danger: true,
    save: async (chosen) => {
      for (const channel of open.filter(({ name }) => chosen[name])) {
        const body = channelBody(channel);
        body.blocked_versions = [...body.blocked_versions, version];
        if (body.pinned_version === version) body.pinned_version = null;
        await api("PUT", appPath(app.slug, `/channels/${channel.name}`), body);
      }
      return `${version} recalled`;
    },
  });
}

async function settings(app) {
  const items = await api("GET", appPath(app.slug, "/settings"));
  const rows = items.map((item) => h("tr", {},
    h("td", {}, h("code", {}, item.key)),
    h("td", { class: "value" }, item.is_secret ? tag("secret, encrypted") : h("code", {}, JSON.stringify(item.value))),
    h("td", {}, when(item.updated_at), h("div", { class: "small muted" }, item.updated_by)),
    h("td", { class: "actions" },
      can(item.is_secret ? "admin" : "operator") && (typeof item.value === "boolean"
        ? action(item.value ? "Turn off" : "Turn on", () => ask({
          title: `Turn ${item.value ? "off" : "on"} ${item.key}?`, text: `This applies to every ${app.name} client.`,
          submit: item.value ? "Turn off" : "Turn on",
          save: async () => {
            await api("PUT", appPath(app.slug, `/settings/${item.key}`), { value: !item.value });
            return `${item.key} is ${item.value ? "off" : "on"}`;
          },
        }))
        : action(item.is_secret ? "Replace" : "Edit", () => editSetting(app, item))),
      can("admin") && action("Remove", () => ask({
        title: `Remove ${item.key}?`, text: "Clients that read it will no longer find it.", submit: "Remove setting", danger: true,
        save: async () => { await api("DELETE", appPath(app.slug, `/settings/${item.key}`)); return "Setting removed"; },
      }), "danger"))));
  return h("section", {},
    h("div", { class: "bar" },
      h("p", { class: "muted" }, "Clients read these at sign-in and at every configuration sync."),
      can("operator") && h("button", { type: "button", onclick: () => editSetting(app, null) }, "Add setting")),
    table(["Key", "Value", "Changed", ""], rows, "No settings yet."));
}

function parseValue(text) {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function editSetting(app, item) {
  ask({
    title: item ? item.key : "Add setting",
    specs: [
      !item && { name: "key", label: "Key", placeholder: "server.frontend_url" },
      { name: "value", label: "Value", type: item?.is_secret ? "password" : "text", autocomplete: "new-password",
        value: item && !item.is_secret ? (typeof item.value === "string" ? item.value : JSON.stringify(item.value)) : "",
        hint: item?.is_secret ? "The stored value cannot be shown." : "Text, or JSON for numbers, lists and true or false." },
      !item && can("admin") && { name: "secret", label: "Secret", type: "checkbox",
        hint: "Encrypted, never shown here, and readable only by clients with secret:read." },
    ].filter(Boolean),
    save: async ({ key = item?.key, value, secret = item?.is_secret ?? false }) => {
      const keepText = secret || typeof item?.value === "string";
      await api("PUT", appPath(app.slug, `/settings/${encodeURIComponent(key)}`), { value: keepText ? value : parseValue(value), secret });
      return `${key} saved`;
    },
  });
}

const searches = new Map(); // kept per application while the page is rebuilt after a change

async function clients(app) {
  const body = h("div");
  const count = h("span", { class: "muted" });
  const more = h("button", { type: "button", hidden: true }, "Show more");
  const search = h("input", { type: "search", placeholder: "Search by name", "aria-label": "Search clients", value: searches.get(app.slug) ?? "" });
  let items = [];
  let request = 0;

  const load = async (after = "") => {
    const current = ++request;
    const query = new URLSearchParams({ search: search.value.trim(), after });
    const page = await api("GET", appPath(app.slug, `/clients?${query}`));
    if (current !== request) return;
    items = after ? [...items, ...page.items] : page.items;
    count.textContent = plural(page.total, "client");
    more.hidden = !page.next_after;
    more.onclick = () => load(page.next_after);
    body.replaceChildren(table(["Name", "Channel", "Version", "Access", "Last seen", ""], items.map(row),
      search.value ? "No client has this name." : "No clients yet. A computer appears here after its first sign-in."));
  };

  const row = (client) => h("tr", {},
    h("td", {}, h("strong", {}, client.name),
      h("div", {}, client.kind === "service" && tag("service"),
        client.enabled ? !client.has_secret && tag("no secret", "warn") : tag("disabled", "bad"))),
    h("td", {}, client.channel),
    h("td", {}, client.last_version ? h("code", {}, client.last_version) : h("span", { class: "muted" }, "Unknown")),
    h("td", { class: "small" }, client.scopes.length ? client.scopes.join(", ")
      : h("span", { class: "muted" }, client.has_secret ? "None" : "Passwordless access of the application")),
    h("td", {}, when(client.last_seen_at), h("div", { class: "small muted" }, client.last_ip)),
    h("td", { class: "actions" }, can("operator") && action("Edit", () => editClient(app, client))));

  let timer;
  search.addEventListener("input", () => {
    searches.set(app.slug, search.value);
    clearTimeout(timer);
    timer = setTimeout(load, 250);
  });
  await load();
  return h("section", {},
    h("div", { class: "bar" }, h("div", { class: "tools" }, search, count),
      can("admin") && h("button", { type: "button", onclick: () => addClient(app) }, "Add client")),
    body, h("div", {}, more));
}

const channelOptions = async (app) =>
  (await api("GET", appPath(app.slug, "/catalog"))).channels.map(({ channel }) => [channel.name, channel.name]);

async function addClient(app) {
  ask({
    title: "Add client",
    specs: [
      { name: "name", label: "Name", hint: "The computer name, or the name of the service." },
      { name: "kind", label: "Kind", type: "select", value: "device", options: [["device", "Computer"], ["service", "Service"]] },
      { name: "channel", label: "Channel", type: "select", value: "stable", options: await channelOptions(app) },
      { name: "scopes", label: "Access", type: "scopes", value: ["config:read", "package:read"] },
    ],
    submit: "Add client",
    save: async (values) => {
      const { client_secret: secret } = await api("POST", appPath(app.slug, "/clients"), values);
      return () => reveal(`Secret of ${values.name}`, "Copy it now. It cannot be shown again.", secret);
    },
  });
}

async function editClient(app, client) {
  const path = appPath(app.slug, `/clients/${client.id}`);
  const options = await channelOptions(app);
  const other = (title, text, submit, save) => () => {
    document.querySelector("dialog")?.close();
    ask({ title, text, submit, danger: true, save });
  };
  ask({
    title: client.name,
    text: h("span", { class: "bar" },
      action("Sign out", other(`Sign ${client.name} out?`, "Its tokens stop working at once. It can sign in again.", "Sign out",
        async () => { await api("DELETE", `${path}/sessions`); return `${client.name} was signed out`; })),
      can("admin") && action(client.has_secret ? "Replace secret" : "Issue a secret", other(
        `${client.has_secret ? "Replace the" : "Issue a"} secret for ${client.name}?`,
        "Its current sessions end, and from then on it can sign in only with the new secret.", "Create secret",
        async () => {
          const { client_secret: secret } = await api("POST", `${path}/secret`);
          return () => reveal(`Secret of ${client.name}`, "Copy it now. It cannot be shown again.", secret);
        }))),
    specs: [
      { name: "enabled", label: "Enabled", type: "checkbox", value: client.enabled, hint: "A disabled client is signed out and cannot sign in." },
      { name: "channel", label: "Channel", type: "select", value: client.channel, options },
      can("admin") && client.has_secret && { name: "scopes", label: "Access", type: "scopes", value: client.scopes },
    ].filter(Boolean),
    save: async (values) => { await api("PATCH", path, values); return `${client.name} saved`; },
  });
}

async function enrollment(app) {
  const items = await api("GET", appPath(app.slug, "/enrollment-tokens"));
  const state = (item) => {
    if (item.revoked_at) return tag("revoked");
    if (new Date(item.expires_at) < new Date()) return tag("expired");
    return item.uses >= item.max_uses ? tag("used up") : tag("open", "good");
  };
  const rows = items.map((item) => h("tr", {},
    h("td", {}, item.description || h("span", { class: "muted" }, "No description"), h("div", { class: "small muted" }, item.created_by)),
    h("td", {}, state(item)),
    h("td", { class: "number" }, `${item.uses} of ${item.max_uses}`),
    h("td", {}, item.channel),
    h("td", { class: "small" }, item.scopes.join(", ")),
    h("td", {}, when(item.expires_at)),
    h("td", { class: "actions" }, can("admin") && !item.revoked_at && action("Revoke", () => ask({
      title: "Revoke this enrollment token?", text: "Computers that are already enrolled keep their access.", submit: "Revoke token", danger: true,
      save: async () => { await api("DELETE", appPath(app.slug, `/enrollment-tokens/${item.id}`)); return "Token revoked"; },
    }), "danger"))));
  return h("section", {},
    h("div", { class: "bar" },
      h("p", { class: "muted" }, "An installer exchanges an enrollment token for a secret of its own, one per computer."),
      can("admin") && h("button", { type: "button", onclick: () => addEnrollment(app) }, "Create token")),
    table(["Description", "State", "Uses", "Channel", "Access", "Expires", ""], rows, "No enrollment tokens yet."));
}

async function addEnrollment(app) {
  ask({
    title: "Create enrollment token",
    specs: [
      { name: "description", label: "Description", placeholder: "Lab 3, spring rollout" },
      { name: "max_uses", label: "Computers", type: "number", min: 1, value: 1, hint: "How many computers may enroll with it." },
      { name: "expires_in_hours", label: "Valid for (hours)", type: "number", min: 1, value: 24 },
      { name: "channel", label: "Channel", type: "select", value: "stable", options: await channelOptions(app) },
      { name: "scopes", label: "Access", type: "scopes", value: ["config:read", "package:read"] },
    ],
    submit: "Create token",
    save: async (values) => {
      const { token } = await api("POST", appPath(app.slug, "/enrollment-tokens"), values);
      return () => reveal("Enrollment token", "Copy it now. It cannot be shown again.", token);
    },
  });
}

function panel(title, specs, save, note) {
  const form = fields(specs.flat());
  const error = h("p", { class: "error", role: "alert" });
  const button = h("button", { class: "primary", disabled: !can("admin") }, "Save");
  const nodes = [...form.nodes];
  const body = h("form", { class: "panel" }, h("h2", {}, title), note,
    specs.map((spec) => (Array.isArray(spec) ? h("div", { class: "pair" }, spec.map(() => nodes.shift())) : nodes.shift())),
    error, h("footer", {}, button, !can("admin") && h("span", { class: "muted" }, "Changes need the admin role.")));
  submitter(body, error, button, async () => {
    toast(await save(form.read()));
    render();
  });
  return body;
}

function setup(app) {
  const source = app.package ?? {
    base_url: "", repository: "", package_name: "", metadata_dir: "tool-metadata", package_dir: "tool-packages",
    username: "", signature_mode: "require", public_keys: [], delivery: "proxy",
  };
  const credential = (name, label, hint) => ({
    name, label, type: "password", autocomplete: "new-password", hint,
    placeholder: source[`${name}_set`] ? "Stored. Leave empty to keep it" : "",
  });
  return [
    panel("Application", [
      { name: "name", label: "Name", value: app.name },
      { name: "enabled", label: "Enabled", type: "checkbox", value: app.enabled, hint: "A disabled application refuses all its clients." },
    ], async (values) => { await api("PATCH", appPath(app.slug), values); return "Application saved"; }),
    panel("Passwordless sign-in", [
      { name: "allow_passwordless", label: "Allow sign-in with a computer name only", type: "checkbox", value: app.auth.allow_passwordless,
        hint: "For installed versions that cannot send a secret yet. A computer that has a secret can no longer use this." },
      { name: "passwordless_networks", label: "From these networks", type: "lines", value: app.auth.passwordless_networks,
        hint: "One per line, such as 10.0.0.0/8. Without a network nobody can use it." },
      { name: "passwordless_scopes", label: "Access", type: "scopes", value: app.auth.passwordless_scopes },
    ], async (auth) => { await api("PATCH", appPath(app.slug), { auth }); return "Sign-in saved"; }),
    panel("Package source", [
      { name: "base_url", label: "Artifactory URL", value: source.base_url, placeholder: "https://artifactory.example.com/artifactory" },
      [{ name: "repository", label: "Repository", value: source.repository },
        { name: "package_name", label: "Package name", value: source.package_name }],
      [{ name: "metadata_dir", label: "Metadata folder", value: source.metadata_dir },
        { name: "package_dir", label: "Package folder", value: source.package_dir }],
      [{ name: "username", label: "User name", value: source.username, hint: "Only for basic authentication. Leave empty for a token." },
        credential("credential", "Access token", "A read-only token. Devices never receive it.")],
      { name: "signature_mode", label: "Index signature", type: "select", value: source.signature_mode,
        options: [["require", "Require a valid signature"], ["warn", "Report a bad signature, deliver anyway"], ["off", "Do not check"]] },
      { name: "public_keys", label: "Public keys", type: "lines", separator: "\n", value: source.public_keys,
        hint: "Ed25519, PEM. Add the next key before you change the signing key." },
      { name: "delivery", label: "Delivery", type: "select", value: source.delivery,
        options: [["proxy", "Through the gateway"], ["direct", "Straight from Artifactory"]] },
      credential("direct_credential", "Token for direct delivery", "Handed to every device that updates. Not needed for delivery through the gateway."),
    ], async (values) => {
      for (const name of ["credential", "direct_credential"]) if (!values[name]) delete values[name];
      await api("PUT", appPath(app.slug, "/package"), values);
      return "Package source saved";
    }),
  ];
}

async function audit(slug) {
  const body = h("tbody");
  const more = h("button", { type: "button" }, "Show older");
  let last = "";
  const load = async () => {
    const query = new URLSearchParams({ limit: 50, ...(last && { before: last }), ...(slug && { app: slug }) });
    const items = await api("GET", `/audit?${query}`);
    last = items.at(-1)?.id ?? last;
    more.hidden = items.length < 50;
    body.append(...items.map((item) => h("tr", {},
      h("td", {}, when(item.at)),
      h("td", {}, item.actor, h("div", { class: "small muted" }, item.ip)),
      h("td", {}, h("code", {}, item.action)),
      h("td", {}, item.app_slug ?? "", item.target && item.target !== item.app_slug && h("div", {}, item.target)),
      h("td", { class: "value small" }, Object.keys(item.detail).length ? h("code", {}, JSON.stringify(item.detail)) : ""))));
  };
  more.addEventListener("click", load);
  await load();
  return [h("div", { class: "table" }, h("table", {}, h("thead", {}, h("tr", {},
    ["When", "Who", "Action", "Target", "Details"].map((text) => h("th", { scope: "col" }, text)))), body)), h("div", {}, more)];
}

async function operators() {
  const roleOptions = [["viewer", "Viewer: read only"], ["operator", "Operator: releases, settings, clients"], ["admin", "Admin: everything"]];
  const items = await api("GET", "/operators");
  const edit = (item) => ask({
    title: item.username,
    text: "Saving signs this account out everywhere.",
    specs: [
      { name: "role", label: "Role", type: "select", value: item.role, options: roleOptions },
      { name: "enabled", label: "Enabled", type: "checkbox", value: item.enabled },
      { name: "password", label: "New password", type: "password", autocomplete: "new-password", hint: "At least 12 characters. Leave empty to keep it." },
    ],
    save: async ({ password, ...values }) => {
      await api("PATCH", `/operators/${encodeURIComponent(item.username)}`, { ...values, ...(password && { password }) });
      return `${item.username} saved`;
    },
  });
  const add = () => ask({
    title: "Add operator",
    specs: [
      { name: "username", label: "User name" },
      { name: "password", label: "Password", type: "password", autocomplete: "new-password", hint: "At least 12 characters." },
      { name: "role", label: "Role", type: "select", value: "viewer", options: roleOptions },
    ],
    submit: "Add operator",
    save: async (values) => { await api("POST", "/operators", values); return `${values.username} added`; },
  });
  return h("section", {}, h("div", { class: "bar" }, h("span"), h("button", { type: "button", onclick: add }, "Add operator")),
    table(["User name", "Role", "Last sign-in", ""], items.map((item) => h("tr", {},
      h("td", {}, h("strong", {}, item.username), " ", !item.enabled && tag("disabled", "bad")),
      h("td", {}, item.role), h("td", {}, when(item.last_login_at)),
      h("td", { class: "actions" }, action("Edit", () => edit(item))))), ""));
}

function addApp() {
  ask({
    title: "Add application",
    specs: [
      { name: "name", label: "Name", placeholder: "Lab Mango" },
      { name: "slug", label: "Identifier", placeholder: "lab-mango", hint: "Part of the address clients call. It cannot be changed later." },
    ],
    submit: "Add application",
    save: async (values) => {
      await api("POST", "/apps", values);
      return () => { location.hash = `#/apps/${values.slug}/setup`; };
    },
  });
}

// ------------------------------------------------------------------ shell

const PAGES = { releases, settings, clients, enrollment, setup };

async function render() {
  if (!session) return signIn();
  const current = ++view;
  const [area = "", slug, page] = location.hash.replace(/^#\//, "").split("/").map(decodeURIComponent);
  try {
    const apps = await api("GET", "/apps");
    if (!area && apps.length) return void location.replace(`#/apps/${apps[0].slug}/releases`);

    const link = (href, text, active, extra) => h("a", { href, "aria-current": active ? "page" : undefined }, text, extra);
    const side = h("aside", { class: "side" },
      h("div", { class: "brand" }, h("img", { src: "icon.svg", alt: "" }), "Service Gateway"),
      h("nav", { "aria-label": "Applications" },
        h("h2", {}, "Applications", can("admin") && action("Add", addApp)),
        apps.map((app) => link(`#/apps/${app.slug}/releases`, app.name, area === "apps" && slug === app.slug,
          h("span", { class: "muted small" }, app.enabled ? String(app.clients) : "off")))),
      h("nav", { "aria-label": "Gateway" }, h("h2", {}, "Gateway"),
        can("admin") && link("#/operators", "Operators", area === "operators"),
        link("#/audit", "Audit log", area === "audit")),
      h("div", { class: "who" }, h("strong", {}, session.username), h("span", { class: "small muted" }, session.role),
        action("Sign out", () => signOut())));

    let content;
    if (area === "apps" && slug) {
      const app = await api("GET", appPath(slug));
      const tab = page in PAGES ? page : "releases";
      content = [
        h("header", {}, h("h1", {}, app.name), h("span", { class: "muted" }, h("code", {}, app.slug), " ", !app.enabled && tag("disabled", "bad"))),
        h("nav", { class: "tabs", "aria-label": "Application" },
          Object.entries(TABS).map(([key, text]) => link(`#/apps/${slug}/${key}`, text, key === tab))),
        app.auth.allow_passwordless && app.auth.passwordless_scopes.includes("secret:read") && tab !== "clients" && h("p", { class: "note warn" },
          "Any computer in the allowed networks can read this application's secrets without a password. ",
          h("a", { href: `#/apps/${slug}/setup` }, "Change passwordless sign-in")),
        await PAGES[tab](app),
      ];
    } else if (area === "operators") {
      content = [h("header", {}, h("h1", {}, "Operators")), await operators()];
    } else if (area === "audit") {
      content = [h("header", {}, h("h1", {}, "Audit log")), h("section", {}, await audit())];
    } else {
      content = [h("header", {}, h("h1", {}, "Applications")),
        h("p", { class: "muted" }, can("admin") ? "Add the first application to begin." : "No application has been added yet.")];
    }
    if (current !== view) return;
    document.body.replaceChildren(h("div", { class: "shell" }, side,
      h("main", {}, content.flat(Infinity).filter(Boolean))), ...document.querySelectorAll(".toast"));
  } catch (problem) {
    if (!session || current !== view) return;
    if (!(problem instanceof ApiError)) console.error(problem);
    document.body.replaceChildren(h("div", { class: "shell" }, h("aside", { class: "side" }, h("div", { class: "brand" }, "Service Gateway"),
      h("nav", {}, h("a", { href: "#/" }, "Applications")), h("div", { class: "who" }, action("Sign out", () => signOut()))),
    h("main", {}, h("h1", {}, "This page could not be loaded"), h("p", { class: "note bad" }, problem.message),
      h("div", {}, h("button", { type: "button", onclick: render }, "Try again")))));
  }
}

addEventListener("hashchange", render);
render();
