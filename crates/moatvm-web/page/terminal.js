// The agent's terminal: draws what moat-web says is in the cells, and reports what the user types.
//
// The agent decides about the text here. It only ever becomes the text of an element, and colors are numbers.

/** Keys that make no character. Everything else that has a longer name is not for the agent. */
const NAMED = new Set([
  "Enter", "Tab", "Backspace", "Escape", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Home", "End", "Insert",
  "Delete", "PageUp", "PageDown", "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11", "F12",
]);

const IS_MAC = /Mac|iPhone|iPad/.test(navigator.platform);

const PALETTE = [
  "#20242a", "#f0716b", "#7fca78", "#e2b45c", "#6cabf2", "#c98be0", "#5cc1c9", "#cfd4db",
  "#6c7480", "#ff9b95", "#a4e39d", "#f7d38a", "#9cc9ff", "#e0b0f2", "#8fe0e6", "#ffffff",
];
const TEXT = "#d8dce2";
const BACK = "#101214";

/** A number of the palette, or 0x1000000 and more for a color of its own. */
function css(color) {
  if (color >= 0x1000000) {
    return "#" + (color & 0xffffff).toString(16).padStart(6, "0");
  }
  if (color < 16) {
    return PALETTE[color];
  }
  if (color < 232) {
    const level = (n) => (n === 0 ? 0 : 55 + 40 * n);
    const at = color - 16;
    return `rgb(${level(Math.floor(at / 36))} ${level(Math.floor(at / 6) % 6)} ${level(at % 6)})`;
  }
  const gray = 8 + 10 * (color - 232);
  return `rgb(${gray} ${gray} ${gray})`;
}

export class Terminal {
  /** `typed` gets everything the user does, `resized` the rows and columns there is room for. */
  constructor(typed, resized) {
    this.box = document.getElementById("terminal");
    this.rows = document.getElementById("rows");
    this.cursor = document.getElementById("cursor");
    this.keys = document.getElementById("keys");
    this.typed = typed;
    this.screen = null;
    this.cell = { width: 8, height: 18 };
    /** The cell of the last report of the mouse, and the button that is held. */
    this.last = "";
    this.button = null;
    this.turned = 0;

    this.keys.addEventListener("keydown", (event) => this.keyDown(event));
    this.keys.addEventListener("input", (event) => this.input(event));
    this.keys.addEventListener("compositionend", () => this.takeText());
    this.keys.addEventListener("paste", (event) => this.paste(event));
    this.keys.addEventListener("focus", () => this.focused(true));
    this.keys.addEventListener("blur", () => this.focused(false));
    this.box.addEventListener("mousedown", (event) => this.mouseDown(event));
    window.addEventListener("mouseup", (event) => this.mouseUp(event));
    this.box.addEventListener("mousemove", (event) => this.mouseMove(event));
    this.box.addEventListener("wheel", (event) => this.wheel(event), { passive: false });
    this.box.addEventListener("contextmenu", (event) => {
      if (this.reports(event)) {
        event.preventDefault();
      }
    });
    // Where text is selected, nothing has the keyboard. The next key is for the agent again.
    document.addEventListener("keydown", (event) => {
      if (this.isShown() && document.activeElement === document.body && !event.metaKey) {
        this.keyDown(event);
      }
    });
    let timer;
    new ResizeObserver(() => {
      clearTimeout(timer);
      timer = setTimeout(() => this.isShown() && resized(this.room()), 100);
    }).observe(this.box);
  }

  isShown() {
    return this.box.offsetParent !== null;
  }

  focus() {
    this.keys.focus({ preventScroll: true });
  }

  focused(on) {
    this.box.classList.toggle("focused", on);
    this.typed({ focus: on });
  }

  isFocused() {
    return document.hasFocus() && document.activeElement === this.keys;
  }

  /** How many cells there is room for. */
  room() {
    const probe = document.createElement("span");
    probe.textContent = "x".repeat(100);
    const row = document.createElement("div");
    row.className = "row";
    row.append(probe);
    this.rows.append(row);
    const { width, height } = probe.getBoundingClientRect();
    row.remove();
    this.cell = { width: width / 100 || 8, height: height || 18 };
    const count = (space, size) => Math.max(1, Math.min(500, Math.floor(space / size)));
    return {
      rows: count(this.box.clientHeight, this.cell.height),
      cols: count(this.box.clientWidth, this.cell.width),
    };
  }

  clear() {
    this.rows.replaceChildren();
    this.cursor.hidden = true;
    this.screen = null;
    this.keys.value = "";
  }

  draw(screen) {
    const [rows] = screen.size;
    while (this.rows.childElementCount > rows) {
      this.rows.lastElementChild.remove();
    }
    while (this.rows.childElementCount < rows) {
      const row = document.createElement("div");
      row.className = "row";
      this.rows.append(row);
    }
    for (const [at, runs] of screen.rows) {
      this.rows.children[at]?.replaceChildren(...runs.map((run) => this.run(run)));
    }
    this.box.classList.toggle("reverse", screen.reverse);
    this.screen = screen;
    this.drawCursor(screen.cursor);
  }

  run({ text, width, color, behind, style = 0 }) {
    const isPlain = color === undefined && behind === undefined && style === 0;
    if (isPlain && width === text.length && /^[ -~]*$/.test(text)) {
      return document.createTextNode(text);
    }
    const span = document.createElement("span");
    span.textContent = text;
    // Fonts do not agree about the width of all characters, and the next one has to be in its place.
    span.style.width = `${width * this.cell.width}px`;
    let [front, back] = [color === undefined ? "" : css(color), behind === undefined ? "" : css(behind)];
    if (style & 32) {
      [front, back] = [back || BACK, front || TEXT];
    }
    span.style.color = front;
    span.style.backgroundColor = back;
    if (style & 1) {
      span.style.fontWeight = "bold";
    }
    if (style & 2) {
      span.style.opacity = "0.65";
    }
    if (style & 4) {
      span.style.fontStyle = "italic";
    }
    const lines = [style & 8 && "underline", style & 64 && "line-through"].filter(Boolean);
    span.style.textDecoration = lines.join(" ");
    return span;
  }

  drawCursor(cursor) {
    this.cursor.hidden = cursor === null;
    if (cursor === null) {
      return;
    }
    const [left, top] = [`${cursor.col * this.cell.width}px`, `${cursor.row * this.cell.height}px`];
    for (const { style } of [this.cursor, this.keys]) {
      style.left = left;
      style.top = top;
    }
    this.cursor.style.width = `${this.cell.width}px`;
    this.cursor.style.height = `${this.cell.height}px`;
    this.cursor.className = ["", "", "", "underline", "underline", "bar", "bar"][cursor.shape] ?? "";
  }

  // The keyboard. Characters come from the browser as text, so that every layout, dead keys and other ways to write
  // work. Only what makes none is reported as a key.

  keyDown(event) {
    if (event.isComposing || event.keyCode === 229 || event.metaKey) {
      return;
    }
    const { key, shiftKey: shift, altKey: alt, ctrlKey: ctrl } = event;
    if ([...key].length === 1) {
      const makesText = event.getModifierState("AltGraph") || (!ctrl && (!alt || IS_MAC));
      const lower = key.toLowerCase();
      // On a Mac pasting is Cmd-V, and Ctrl-V is a key as any other.
      if (makesText || (ctrl && !alt && lower === "v" && !IS_MAC)) {
        // Now it is the text field that gets it.
        this.focus();
        return;
      }
      if (ctrl && !alt && lower === "c" && !IS_MAC && this.selection()) {
        // The browser copies. The next time it is for the agent.
        setTimeout(() => {
          document.getSelection().removeAllRanges();
          this.focus();
        });
        return;
      }
    } else if (!NAMED.has(key)) {
      return;
    }
    event.preventDefault();
    this.focus();
    const canGoBack = this.screen !== null && this.screen.mouse === null && !this.screen.alternate;
    if (shift && (key === "PageUp" || key === "PageDown") && canGoBack) {
      const lines = Math.max(1, this.screen.size[0] - 1);
      this.typed({ mouse: { action: { wheel: key === "PageUp" ? -lines : lines }, row: 0, col: 0 } });
      return;
    }
    this.typed({ key: { key, shift, alt, ctrl } });
  }

  input(event) {
    if (!event.isComposing) {
      this.takeText();
    }
  }

  takeText() {
    const text = this.keys.value;
    this.keys.value = "";
    if (text !== "") {
      this.typed({ text });
    }
  }

  paste(event) {
    event.preventDefault();
    const text = event.clipboardData?.getData("text/plain") ?? "";
    if (text !== "") {
      this.typed({ paste: text });
    }
  }

  selection() {
    const selection = document.getSelection();
    return !selection.isCollapsed && this.rows.contains(selection.anchorNode);
  }

  // The mouse is for the program in the terminal if that has asked for it. With Shift it selects text in any case.

  reports(event) {
    return this.screen !== null && this.screen.mouse !== null && !event.shiftKey;
  }

  report(event, action, button) {
    const box = this.box.getBoundingClientRect();
    const at = (from, size, most) => Math.max(0, Math.min(most - 1, Math.floor(from / size)));
    const [rows, cols] = this.screen.size;
    const row = at(event.clientY - box.top, this.cell.height, rows);
    const col = at(event.clientX - box.left, this.cell.width, cols);
    const cell = `${row},${col}`;
    if (action === "move" && cell === this.last) {
      return;
    }
    this.last = cell;
    this.typed({
      mouse: { action, button, row, col, shift: event.shiftKey, alt: event.altKey, ctrl: event.ctrlKey },
    });
  }

  mouseDown(event) {
    if (this.reports(event)) {
      event.preventDefault();
      this.focus();
      this.button = event.button;
      this.report(event, "down", event.button);
    } else if (event.shiftKey) {
      // Otherwise Shift would go on with an older selection.
      document.getSelection().removeAllRanges();
    }
  }

  mouseUp(event) {
    if (this.button !== null && this.screen !== null) {
      this.report(event, "up", this.button);
      this.button = null;
    } else if (this.box.contains(event.target) && !this.selection()) {
      this.focus();
    }
  }

  mouseMove(event) {
    const isWanted = this.screen?.mouse === 1003 || (this.screen?.mouse === 1002 && this.button !== null);
    if (isWanted && this.reports(event)) {
      this.report(event, "move", this.button);
    }
  }

  wheel(event) {
    if (this.screen === null || event.ctrlKey) {
      return;
    }
    event.preventDefault();
    const unit = [this.cell.height, 1, this.screen.size[0]][event.deltaMode];
    this.turned += event.deltaMode === 0 ? event.deltaY / unit : event.deltaY * unit;
    const lines = Math.trunc(this.turned);
    if (lines !== 0) {
      this.turned -= lines;
      this.report(event, { wheel: Math.max(-50, Math.min(50, lines)) }, null);
    }
  }
}
