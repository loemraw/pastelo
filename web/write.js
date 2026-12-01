import { encrypt } from "./crypto.js";

const textArea = document.getElementById("text");
const createButton = document.getElementById("create");
const problem = document.getElementById("problem");
const problemText = document.getElementById("problem-text");
const result = document.getElementById("result");
const linkBox = document.getElementById("link");
const copyButton = document.getElementById("copy");
const newButton = document.getElementById("new");
const shortButton = document.getElementById("create-short");
const shortProblem = document.getElementById("short-problem");
const shortProblemText = document.getElementById("short-problem-text");
const shortResult = document.getElementById("short-result");
const shortBox = document.getElementById("short");
const shortUntil = document.getElementById("short-until");
const copyShortButton = document.getElementById("copy-short");

const NOT_SECURE = "This page needs https or localhost: browsers allow its encryption only there.";
const NETWORK_ERROR =
  "Couldn't save the paste. Reload the page, signing in again if asked, and try again.";

let working = false;
let shortWorking = false;
// The paste just created, { id, key }, for its short link.
let created = null;
let shortLink = "";
const copiedTimers = new Map();

function show(notice, noticeText, message) {
  noticeText.textContent = message;
  notice.hidden = false;
}

function hide(notice, noticeText) {
  noticeText.textContent = "";
  notice.hidden = true;
}

// Resolves to the answer's JSON when it is a 201 holding `wanted`; otherwise throws an
// Error whose message is for the reader.
async function post(path, body, wanted) {
  let response;
  try {
    response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      // An expired sign-in at the reverse proxy answers with a redirect.
      redirect: "error",
    });
  } catch {
    throw new Error(NETWORK_ERROR);
  }

  const answer = await response.json().catch(() => null);
  if (response.status === 201 && typeof answer?.[wanted] === "string") {
    return answer;
  }
  if (typeof answer?.error === "string") {
    throw new Error(answer.error);
  }
  throw new Error(`Couldn't save the paste (HTTP ${response.status}).`);
}

// A working button keeps the keyboard, so it is marked aria-disabled, not disabled.
function markWorking(button, words) {
  button.textContent = words;
  button.setAttribute("aria-disabled", "true");
}

function showCopied(button, words) {
  button.textContent = "Copied";
  clearTimeout(copiedTimers.get(button));
  copiedTimers.set(
    button,
    setTimeout(() => {
      button.textContent = words;
    }, 2000),
  );
}

function resetCopied(button, words) {
  clearTimeout(copiedTimers.get(button));
  button.textContent = words;
}

async function createLink() {
  const text = textArea.value;
  if (text === "" || working || createButton.disabled) {
    return;
  }
  working = true;
  markWorking(createButton, "Creating link…");
  // The link will hold the text as it is now.
  textArea.readOnly = true;
  hide(problem, problemText);

  try {
    const { key, iv, ciphertext } = await encrypt(text);
    const { id } = await post("/api/pastes", { iv, ciphertext }, "id");
    created = { id, key };
    linkBox.textContent = `${location.origin}/p/${id}#${key}`;
    createButton.textContent = "Link created";
    createButton.disabled = true;
    result.hidden = false;
    copyButton.focus();
  } catch (error) {
    createButton.textContent = "Create link";
    textArea.readOnly = false;
    show(problem, problemText, error.message);
  } finally {
    working = false;
    createButton.removeAttribute("aria-disabled");
  }
}

async function createShortLink() {
  if (created === null || shortWorking || shortButton.disabled) {
    return;
  }
  shortWorking = true;
  markWorking(shortButton, "Creating short link…");
  hide(shortProblem, shortProblemText);

  const forPaste = created;
  try {
    const { code, expires } = await post("/api/short-links", forPaste, "code");
    // "New paste" was pressed while this was working.
    if (created !== forPaste) {
      return;
    }
    shortLink = `${location.origin}/p/${code}`;
    // Without the scheme, for reading off a screen.
    shortBox.textContent = `${location.host}/p/${code}`;
    const until = new Date(expires * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    shortUntil.textContent = `Works until ${until}.`;
    shortButton.textContent = "Short link created";
    shortButton.disabled = true;
    shortResult.hidden = false;
    copyShortButton.focus();
  } catch (error) {
    if (created !== forPaste) {
      return;
    }
    shortButton.textContent = "Create short link";
    show(shortProblem, shortProblemText, error.message);
  } finally {
    shortWorking = false;
    shortButton.removeAttribute("aria-disabled");
  }
}

async function copyLink() {
  try {
    await navigator.clipboard.writeText(linkBox.textContent);
  } catch {
    window.getSelection().selectAllChildren(linkBox);
    return;
  }
  showCopied(copyButton, "Copy link");
}

async function copyShortLink() {
  try {
    await navigator.clipboard.writeText(shortLink);
  } catch {
    window.getSelection().selectAllChildren(shortBox);
    return;
  }
  showCopied(copyShortButton, "Copy short link");
}

function newPaste() {
  created = null;
  shortLink = "";
  resetCopied(copyButton, "Copy link");
  resetCopied(copyShortButton, "Copy short link");
  linkBox.textContent = "";
  shortBox.textContent = "";
  shortUntil.textContent = "";
  shortResult.hidden = true;
  hide(shortProblem, shortProblemText);
  shortButton.textContent = "Create short link";
  shortButton.disabled = false;
  result.hidden = true;
  hide(problem, problemText);
  createButton.textContent = "Create link";
  createButton.disabled = false;
  textArea.value = "";
  textArea.readOnly = false;
  textArea.focus();
}

createButton.addEventListener("click", createLink);
textArea.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
    event.preventDefault();
    createLink();
  }
});
copyButton.addEventListener("click", copyLink);
newButton.addEventListener("click", newPaste);
shortButton.addEventListener("click", createShortLink);
copyShortButton.addEventListener("click", copyShortLink);

if (!window.isSecureContext) {
  show(problem, problemText, NOT_SECURE);
  createButton.disabled = true;
}
