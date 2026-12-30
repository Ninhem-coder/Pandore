/**
 * Opens every page of the demo build in a real browser, in French and in English, and fails on a
 * blank page, an uncaught exception, a console error or an untranslated message key.
 *
 *   npm run build:demo && npm run smoke:demo
 *
 * Drives the installed Chrome or Edge through the DevTools protocol: no dependency to install.
 * Set CHROME_PATH if the browser is somewhere else.
 */
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { preview } from "vite";
import en from "../src/i18n/messages/en/index.js";
import fr from "../src/i18n/messages/fr/index.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WORKERS = 4;
const PAGE_TIMEOUT_MS = 20_000;
const MIN_TEXT_LENGTH = 80;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Page keys come from the dashboard's own tables, so a new page is covered without a change here. */
function pageKeys() {
  const source = readFileSync(join(ROOT, "src/pages/Dashboard.jsx"), "utf8");
  const keys = ["TABS", "VANITAS_TABS"].flatMap((table) => {
    const body = source.match(new RegExp(`const ${table} = \\{([\\s\\S]*?)\\n\\};`))?.[1];
    if (!body) throw new Error(`${table} not found in Dashboard.jsx`);
    return [...body.matchAll(/^ {2}"?([\w-]+)"?:/gm)].map((match) => match[1]);
  });
  if (keys.length < 20) throw new Error(`Only ${keys.length} pages found in Dashboard.jsx`);
  return keys;
}

function browserPath() {
  const candidates = [
    process.env.CHROME_PATH,
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  ];
  const found = candidates.find((path) => path && existsSync(path));
  if (!found) throw new Error("No Chrome or Edge found; set CHROME_PATH.");
  return found;
}

/** Minimal DevTools protocol client: one WebSocket, one session per tab. */
async function connect(url) {
  const socket = new WebSocket(url);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = () => reject(new Error("DevTools connection refused"));
  });
  const pending = new Map();
  const listeners = new Map();
  let nextId = 0;
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (!message.id) return listeners.get(message.sessionId)?.(message);
    const { resolve, reject } = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) reject(new Error(message.error.message));
    else resolve(message.result);
  };
  const send = (method, params = {}, sessionId) =>
    new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params, sessionId }));
    });
  return { send, listeners, close: () => socket.close() };
}

async function checkPage(browser, origin, page, lang) {
  const problems = [];
  // One context per page: tabs of the same context would share the stored language.
  const { browserContextId } = await browser.send("Target.createBrowserContext");
  const { targetId } = await browser.send("Target.createTarget", { url: "about:blank", browserContextId });
  const { sessionId } = await browser.send("Target.attachToTarget", { targetId, flatten: true });
  const send = (method, params) => browser.send(method, params, sessionId);

  browser.listeners.set(sessionId, ({ method, params }) => {
    if (method === "Runtime.exceptionThrown") {
      const { exception, text } = params.exceptionDetails;
      problems.push(`exception: ${exception?.description ?? text}`);
    } else if (method === "Runtime.consoleAPICalled" && params.type === "error") {
      problems.push(`console: ${params.args.map((arg) => arg.value ?? arg.description).join(" ")}`);
    } else if (method === "Log.entryAdded" && params.entry.level === "error") {
      // The web fonts are the only external resource; an outage there is not a defect here.
      if (!params.entry.url || params.entry.url.startsWith(origin)) problems.push(`log: ${params.entry.text}`);
    }
  });
  await send("Runtime.enable");
  await send("Log.enable");
  await send("Page.enable");
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source: `localStorage.setItem("pandore.lang", "${lang}")`,
  });
  await send("Page.navigate", { url: `${origin}/?page=${page}` });

  // Settled = no loading panel and the same text, long enough, three times in a row.
  let state = null;
  let stable = 0;
  const deadline = Date.now() + PAGE_TIMEOUT_MS;
  while (stable < 3 && Date.now() < deadline) {
    await sleep(150);
    const { result } = await send("Runtime.evaluate", {
      returnByValue: true,
      expression: `({
        lang: document.documentElement.lang,
        loading: !!document.querySelector(".loading-panel"),
        text: document.querySelector("main")?.innerText ?? "",
        all: document.body?.innerText ?? "",
      })`,
    });
    const next = result.value;
    stable = next && !next.loading && next.text.trim().length >= MIN_TEXT_LENGTH && next.text === state?.text ? stable + 1 : 0;
    state = next;
  }
  if (stable < 3) problems.push(`page never settled (${state?.text.trim().length ?? 0} characters shown)`);
  if (state?.lang !== lang) problems.push(`language is "${state?.lang}"`);
  const keys = new Set((state?.all ?? "").split(/\s+/).filter((word) => word.includes(".") && (word in fr || word in en)));
  if (keys.size) problems.push(`untranslated: ${[...keys].slice(0, 5).join(", ")}`);

  browser.listeners.delete(sessionId);
  await browser.send("Target.disposeBrowserContext", { browserContextId });
  return problems;
}

async function launchBrowser(profile) {
  const child = spawn(
    browserPath(),
    ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--no-first-run",
      "--window-size=1400,900", "about:blank"],
    { stdio: "ignore" },
  );
  const portFile = join(profile, "DevToolsActivePort");
  for (let i = 0; i < 100; i++) {
    if (existsSync(portFile)) {
      const [port, path] = readFileSync(portFile, "utf8").trim().split("\n");
      if (path) return { child, url: `ws://127.0.0.1:${port}${path}` };
    }
    await sleep(100);
  }
  child.kill();
  throw new Error("The browser did not start.");
}

const server = await preview({
  root: ROOT, mode: "demo", logLevel: "error",
  build: { outDir: "dist-demo" },
  preview: { port: 5199, strictPort: true, host: "127.0.0.1" },
});
const profile = mkdtempSync(join(tmpdir(), "pandore-smoke-"));
let failures = 0;
let child;
try {
  const launched = await launchBrowser(profile);
  child = launched.child;
  const browser = await connect(launched.url);
  const jobs = pageKeys().flatMap((page) => ["fr", "en"].map((lang) => ({ page, lang })));
  const total = jobs.length;
  await Promise.all(Array.from({ length: WORKERS }, async () => {
    for (let job = jobs.shift(); job; job = jobs.shift()) {
      const problems = await checkPage(browser, "http://127.0.0.1:5199", job.page, job.lang);
      if (!problems.length) continue;
      failures++;
      console.error(`FAILED ${job.page} (${job.lang})\n  ${problems.slice(0, 5).join("\n  ")}`);
    }
  }));
  console.log(`${total - failures}/${total} pages OK`);
  const exited = new Promise((resolve) => child.once("exit", resolve));
  await browser.send("Browser.close").catch(() => {});
  browser.close();
  await Promise.race([exited, sleep(5000)]);
} finally {
  child?.kill();
  await server.close();
  rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}
process.exit(failures ? 1 : 0);
