// The page of `moat web`: the list of the sessions, one of them, its questions and its log.
//
// Everything that comes from moat-web can have words of the agent in it. It is only ever put in as text.

import { Terminal } from "/terminal.js";

const $ = (id) => document.getElementById(id);
const wait = (ms) => new Promise((done) => setTimeout(done, ms));

/** How long a question has to be on the screen before an answer counts. moat-web does not take one before that either. */
const READING = 500;
/** How often the list is asked for. */
const LIST = 2000;
/** The keys that a browser keeps for itself, or a phone does not have. */
const MORE_KEYS = [
  ["Esc", { key: "Escape" }],
  ["Tab", { key: "Tab" }],
  ["Shift-Tab", { key: "Tab", shift: true }],
  ["Ctrl-C", { key: "c", ctrl: true }],
  ["Ctrl-N", { key: "n", ctrl: true }],
  ["Ctrl-T", { key: "t", ctrl: true }],
  ["Ctrl-V", { key: "v", ctrl: true }],
  ["Ctrl-W", { key: "w", ctrl: true }],
  ["←", { key: "ArrowLeft" }],
  ["↑", { key: "ArrowUp" }],
  ["↓", { key: "ArrowDown" }],
  ["→", { key: "ArrowRight" }],
];

// Asking moat-web.

const KEY = "moat-key";
/**
 * What only the moat-web knows that has given out the key. It comes with every answer. When moat-web has ended, somebody
 * else can take its port, and a connection does not show the difference.
 */
const PROOF = "moat-proof";
/** So often in a row there may be no answer, such as when a laptop wakes up or changes networks. */
const MISSES = 6;
let missed = 0;
/** Nothing leaves this page any more. */
let hasEnded = false;

/** An answer that is an error. */
class Problem extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/** Forgets the session that is shown, so that nothing is typed into it any more. */
function drop() {
  view?.leave.abort();
  view = null;
  queue = [];
  question(null);
}

/** Whoever listens at the port now is not the one the user has trusted. */
function end() {
  hasEnded = true;
  drop();
  show("ended");
  say("");
}

/**
 * `body` makes it a POST. What the user types and answers is sent only as long as the answer for the view goes on: it
 * had the proof, so moat-web is there and has its port.
 */
async function ask(path, body, signal) {
  const gone = () => new Problem(0, "moat web does not answer. If it has ended, start it again and open its new link.");
  if (hasEnded) {
    throw gone();
  }
  const proof = localStorage.getItem(PROOF);
  const headers = { Authorization: `Bearer ${localStorage.getItem(KEY) ?? ""}` };
  const request = { headers, signal, cache: "no-store" };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    request.method = "POST";
    request.body = JSON.stringify(body);
  }
  let answer;
  try {
    answer = await fetch(`/api/${path}`, request);
  } catch (error) {
    if (signal?.aborted) {
      throw error;
    }
    // Many keys can get lost at once. What has become of moat-web shows the next request for the list or a view.
    missed += path.startsWith("views/") ? 0 : 1;
    if (missed >= MISSES) {
      end();
    }
    throw gone();
  }
  // Without a key there is no proof: before there is one, and when moat-web does not know it.
  if (path !== "key" && answer.status !== 401 && (proof === null || answer.headers.get(PROOF) !== proof)) {
    end();
    throw gone();
  }
  missed = 0;
  if (answer.ok) {
    return answer;
  }
  const { error } = await answer.json().catch(() => ({ error: `moat web answers with ${answer.status}` }));
  if (answer.status === 401) {
    localStorage.removeItem(KEY);
    localStorage.removeItem(PROOF);
    drop();
    show("sign-in");
  }
  throw new Problem(answer.status, error);
}

const read = async (path, body) => (await ask(path, body)).json();

// What is shown.

function show(wanted) {
  const name = hasEnded ? "ended" : wanted;
  for (const main of document.querySelectorAll("main")) {
    main.hidden = main.id !== name;
  }
  $("leave").hidden = name !== "session" && name !== "log";
  $("leave").textContent = name === "log" ? "Back" : "Leave";
  $("show-log").hidden = name !== "session";
  $("stop").hidden = name !== "session";
  $("where").textContent = "";
}

const isShown = (name) => !$(name).hidden;

function say(text) {
  if (hasEnded) {
    text = ""; // the page says what there is to say
  }
  $("notice").textContent = text.slice(0, 1).toUpperCase() + text.slice(1);
  $("notice").hidden = text === "";
}

function button(text, click, kind = "") {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = text;
  button.className = kind;
  button.addEventListener("click", click);
  return button;
}

/**
 * The first click only asks. The second one has to come later than that of a double click. Returns a function that
 * forgets the first one.
 */
function twice(button, act) {
  const text = button.textContent;
  let asked = 0;
  let timer;
  const forget = () => {
    clearTimeout(timer);
    asked = 0;
    button.textContent = text;
    button.classList.remove("sure");
  };
  button.addEventListener("click", () => {
    if (asked === 0) {
      asked = performance.now();
      button.textContent = "Really stop?";
      button.classList.add("sure");
      timer = setTimeout(forget, 5000);
    } else if (performance.now() - asked > READING) {
      forget();
      act();
    }
  });
  return forget;
}

async function stop(name) {
  try {
    await ask(`sessions/${name}/stop`, {});
    say(`Session ${called(name)} was told to end. This can take some seconds.`);
  } catch (error) {
    say(error.message);
  }
}

// The list.

/** What the user calls the sessions, by the name of the session. One that has ended keeps it here. */
const labels = new Map();

/** Both names of a session, for people. Addresses have only the first one. */
function called(name) {
  const label = labels.get(name);
  return label === undefined ? name : `${label} (${name})`;
}

/** The rows that are shown, by the name of the session: a button must not go away between two clicks. */
const listed = new Map();
/** Sessions that were stopped here. When they are gone, the page says what has become of them. */
const stopped = new Set();

function makeRow(name) {
  const row = document.createElement("tr");
  const cells = Array.from({ length: 8 }, () => document.createElement("td"));
  cells[0].textContent = called(name);
  cells[0].className = "name";
  cells[6].className = "path";
  const open = button("Open", () => openSession(name, false));
  const end = button("Stop", () => {}, "danger");
  twice(end, () => {
    stopped.add(name);
    stop(name);
  });
  cells[7].append(open, button("Log", () => openLog(name)), end);
  row.append(...cells);
  return { row, cells, open };
}

function fillRow({ cells, open }, session) {
  const texts = session.error === undefined
    ? [session.agent, session.state, session.since, session.cpu ?? "–", session.memory ?? "–", session.repository]
    : ["?", "?", "", "", "", session.error];
  texts.forEach((text, at) => {
    cells[at + 1].textContent = text;
  });
  open.disabled = session.opens !== true;
  if (session.questions > 0) {
    const asks = document.createElement("span");
    asks.className = "asks";
    asks.textContent = session.questions === 1 ? ", 1 question" : `, ${session.questions} questions`;
    cells[2].append(asks);
  }
}

async function refreshList() {
  const sessions = await read("sessions");
  const names = new Set(sessions.map(({ name }) => name));
  for (const [name, { row }] of listed) {
    if (!names.has(name)) {
      row.remove();
      listed.delete(name);
    }
  }
  for (const session of sessions) {
    if (session.label !== null) {
      labels.set(session.name, session.label);
    }
    if (!listed.has(session.name)) {
      const made = makeRow(session.name);
      listed.set(session.name, made);
      $("sessions").append(made.row);
    }
    fillRow(listed.get(session.name), session);
  }
  $("none").hidden = sessions.length > 0;
  for (const name of stopped) {
    if (!names.has(name)) {
      stopped.delete(name);
      const words = await read(`sessions/${name}/words`);
      say(`Session ${called(name)} has ended. ${words === null ? "" : words.trim().split("\n").slice(-3).join(" · ")}`);
    }
  }
}

async function keepList() {
  let lost = false;
  while (!hasEnded) {
    if (isShown("list") && document.visibilityState === "visible") {
      try {
        await refreshList();
        if (lost) {
          say("");
        }
        lost = false;
      } catch (error) {
        lost = true;
        say(error.message);
      }
    }
    await wait(LIST);
  }
}

async function openList() {
  show("list");
  await refreshList().catch((error) => say(error.message));
}

// One session.

/** The session that is shown: `name`, `number` of the view, `leave` to end it. */
let view = null;
/** The button that ends it. A click in one session does not count for the next. */
const forgetStop = twice($("stop"), () => {
  if (view) {
    stop(view.name);
  }
  terminal.focus();
});
const terminal = new Terminal(typed, (size) => {
  if (view?.number) {
    ask(`views/${view.number}/size`, size).catch(() => {});
  }
});

/** What the user has typed and was not sent yet. */
let queue = [];
let isSending = false;

function typed(what) {
  if (!view?.number) {
    return;
  }
  const last = queue.at(-1);
  if (what.text !== undefined && last?.text !== undefined) {
    last.text += what.text;
  } else if (what.mouse?.action === "move" && last?.mouse?.action === "move") {
    // Only where it is now counts.
    last.mouse = what.mouse;
  } else {
    queue.push(what);
  }
  send();
}

/** One request at a time, so that everything arrives in its order. */
async function send() {
  if (isSending) {
    return;
  }
  isSending = true;
  while (queue.length > 0 && view?.number) {
    const typed = queue;
    queue = [];
    try {
      await ask(`views/${view.number}/input`, { typed });
      if (view?.isDeaf) {
        view.isDeaf = false;
        say("");
      }
    } catch (error) {
      // What the end of the view was says somebody else.
      if (view && error.status !== 410 && error.status !== 0) {
        view.isDeaf = true;
        say(`${error.message}. What you have typed is lost.`);
      }
    }
  }
  isSending = false;
}

async function openSession(name, take) {
  view?.leave.abort();
  queue = [];
  const mine = { name, number: null, leave: new AbortController(), over: false };
  view = mine;
  show("session");
  $("where").textContent = `session ${called(name)}`;
  $("elsewhere").hidden = true;
  $("words").hidden = true;
  $("words").textContent = "";
  $("stop").disabled = false;
  forgetStop();
  say("");
  terminal.clear();
  question(null);
  let tries = 0;
  while (view === mine) {
    let problem = null;
    try {
      const signal = mine.leave.signal;
      mine.size = terminal.room();
      const answer = await ask(`sessions/${name}/view`, { size: mine.size, take }, signal);
      if (tries > 0) {
        say("");
      }
      tries = 0;
      terminal.focus();
      await follow(mine, answer.body);
    } catch (error) {
      problem = error;
    }
    mine.number = null;
    if (view !== mine || mine.over) {
      return;
    }
    question(null);
    if (problem instanceof Problem && problem.status === 409) {
      return elsewhere("This session is shown somewhere else. If you take it over, it leaves that.");
    }
    if (problem instanceof Problem && problem.status !== 0) {
      return over(problem.message);
    }
    // The connection is gone. Only if nobody else has the session meanwhile, it comes back by itself.
    take = false;
    tries += 1;
    say(problem?.status === 0 ? problem.message : "The connection is gone. Trying again.");
    await wait(Math.min(5000, 300 * tries));
  }
}

/** Reads the lines of a view until it ends. */
async function follow(mine, body) {
  const reader = body.pipeThrough(new TextDecoderStream()).getReader();
  let rest = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done || view !== mine) {
      return;
    }
    const lines = (rest + value).split("\n");
    rest = lines.pop();
    for (const line of lines) {
      if (line !== "") {
        news(mine, JSON.parse(line));
      }
    }
  }
}

function news(mine, { view: number, screen, question: asked, words, has_terminal: hasTerminal, end }) {
  if (number !== undefined) {
    mine.number = number;
    // What has happened while there was no number.
    const size = terminal.room();
    if (size.rows !== mine.size.rows || size.cols !== mine.size.cols) {
      ask(`views/${number}/size`, size).catch(() => {});
    }
    typed({ focus: terminal.isFocused() });
    return;
  }
  if (screen !== undefined) {
    terminal.draw(screen);
    $("where").textContent = `session ${called(mine.name)}${screen.below > 0 ? `, ${screen.below} lines back` : ""}`;
  }
  if (asked !== undefined) {
    question(asked);
  }
  if (words !== undefined) {
    $("words").hidden = false;
    $("words").textContent += words.map((line) => `${line}\n`).join("");
    $("words").scrollTop = $("words").scrollHeight;
  }
  if (hasTerminal === false && end === undefined) {
    $("stop").disabled = true;
    say("The agent has ended. Its work is being fetched.");
  }
  if (end?.how === "over") {
    mine.over = true;
    over(`The session is over, with exit code ${end.code}.`);
  } else if (end?.how === "displaced") {
    mine.over = true;
    elsewhere("This session is shown somewhere else now.");
  }
}

function elsewhere(why) {
  $("elsewhere-why").textContent = why;
  $("elsewhere").hidden = false;
}

function over(why) {
  $("stop").disabled = true;
  question(null);
  say(why);
}

// A question. The agent has a part in when it comes and in what it says, but not in where it is. A yes counts only after
// the whole question with this request was visible for a while, a no after the question was.

let asked = null;
/** Since when the question is there, and since when all of it is visible as it is now. */
let since = 0;
let wholeSince = null;

const observer = new IntersectionObserver(([entry]) => {
  const isWhole = entry.isIntersecting && entry.intersectionRatio > 0.99;
  if (isWhole !== (wholeSince !== null)) {
    wholeSince = isWhole ? performance.now() : null;
    allow();
  }
}, { threshold: [0, 0.5, 0.99, 1] });
observer.observe($("question"));

document.addEventListener("visibilitychange", () => {
  // Nobody has read it in a tab that was not visible.
  since = performance.now();
  if (wholeSince !== null) {
    wholeSince = since;
  }
  allow();
});

function question(next) {
  const before = asked;
  asked = next === null ? null : next[0];
  document.title = asked === null ? "Moat" : "Moat has a question";
  if (asked === null) {
    $("question").hidden = true;
    if (before !== null) {
      terminal.focus();
    }
    return;
  }
  const isOther = before?.question !== asked.question;
  const isChanged = JSON.stringify(before) !== JSON.stringify(asked);
  $("asks-open").textContent = next[1] > 1 ? `(1 of ${next[1]})` : "";
  if (!isChanged) {
    return;
  }
  const now = performance.now();
  if (isOther) {
    since = now;
  }
  if (wholeSince !== null) {
    wholeSince = now;
  }
  // A button that has the keyboard would take the next key for something else. Only a no stays one.
  if (isOther ? $("question").contains(document.activeElement) : document.activeElement?.dataset.yes === "true") {
    terminal.focus();
  }
  $("asks-before").textContent = asked.before;
  $("asks-name").textContent = asked.name;
  $("asks-after").textContent = asked.after;
  const rest = asked.hidden > 0 ? `... (${asked.hidden} more characters)` : "";
  $("asks-request").textContent = `${asked.method} ${asked.url}${rest}`;
  $("asks-notes").replaceChildren(...asked.notes.map((note) => {
    const item = document.createElement("li");
    item.textContent = note;
    return item;
  }));
  const { question: id, request } = asked;
  // The one that writes a rule into moat.toml is only in the terminal.
  const choices = asked.choices.filter(({ key }) => key !== "p");
  const make = ({ key, text, is_yes: isYes }) => {
    const choice = button(text[0].toUpperCase() + text.slice(1), () => answer(id, request, key));
    choice.dataset.yes = isYes;
    return choice;
  };
  // For another request to the same question the ones for a no stay, and what they are above can become longer without
  // moving them: an agent that changes its request all the time must not be able to take them away from under the mouse.
  // A no counts whatever the request is. A yes that was begun for another request does not, so those are new each time.
  if (isOther) {
    $("asks-no").replaceChildren(...choices.filter((choice) => !choice.is_yes).map(make));
  }
  $("asks-yes").replaceChildren(...choices.filter((choice) => choice.is_yes).map(make));
  $("question").hidden = false;
  allow();
}

let allowing;

/** Turns the buttons on whose time has come. */
function allow() {
  clearTimeout(allowing);
  if (asked === null) {
    return;
  }
  const now = performance.now();
  const isVisible = document.visibilityState === "visible";
  const no = isVisible && now - since >= READING;
  const yes = no && wholeSince !== null && now - wholeSince >= READING;
  for (const choice of $("question").querySelectorAll("button")) {
    choice.disabled = !(choice.dataset.yes === "true" ? yes : no);
  }
  $("asks-larger").hidden = wholeSince !== null || now - since < READING;
  if (!yes && isVisible) {
    allowing = setTimeout(allow, 50);
  }
}

async function answer(question, request, key) {
  terminal.focus();
  if (!view?.number) {
    return;
  }
  try {
    const { counts } = await read(`views/${view.number}/answer`, { question, request, key });
    if (!counts) {
      say("The question has changed, so this answer did not count.");
      setTimeout(() => say(""), 4000);
    }
  } catch (error) {
    say(error.message);
  }
}

// The log.

let logged = null;
/** The number of the last request for it. An answer to an earlier one is of no use. */
let logRequest = 0;

async function openLog(name) {
  logged = name;
  view?.leave.abort();
  view = null;
  question(null);
  say("");
  show("log");
  $("where").textContent = `log of session ${called(name)}`;
  $("lines").textContent = "";
  await refreshLog();
}

async function refreshLog() {
  const name = logged;
  logRequest += 1;
  const mine = logRequest;
  try {
    const log = await read(`sessions/${name}/log${$("denied").checked ? "?denied" : ""}`);
    if (logged !== name || logRequest !== mine) {
      return;
    }
    $("lines").textContent = log.lines.join("\n");
    $("lines").scrollTop = $("lines").scrollHeight;
    $("left-out").textContent = log.left_out > 0 ? `${log.left_out} earlier lines are left out: moat log ${name}` : "";
  } catch (error) {
    say(error.message);
  }
}

// The start.

async function start() {
  for (const [name, key] of MORE_KEYS) {
    const made = button(name, () => typed({ key }));
    // The keyboard stays where it is, which matters on a phone.
    made.addEventListener("pointerdown", (event) => event.preventDefault());
    made.addEventListener("mousedown", (event) => event.preventDefault());
    $("more-keys").append(made);
  }
  $("leave").addEventListener("click", () => {
    view?.leave.abort();
    view = null;
    logged = null;
    question(null);
    say("");
    openList();
  });
  $("show-log").addEventListener("click", () => view && openLog(view.name));
  $("take").addEventListener("click", () => view && openSession(view.name, true));
  $("denied").addEventListener("change", refreshLog);
  $("again").addEventListener("click", refreshLog);

  const code = location.hash.slice(1);
  if (code !== "") {
    // It must not stay in the history.
    history.replaceState(null, "", "/");
    try {
      const { key, proof } = await read("key", { code });
      localStorage.setItem(KEY, key);
      localStorage.setItem(PROOF, proof);
    } catch (error) {
      say(error.message);
    }
  }
  if (localStorage.getItem(KEY) === null || localStorage.getItem(PROOF) === null) {
    show("sign-in");
  } else {
    await openList();
  }
  // The link of a browser that has lost its key is opened in the same tab.
  window.addEventListener("hashchange", () => location.reload());
  keepList();
}

start();
