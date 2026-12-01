import { encrypt } from "./crypto.js";

const textArea = document.getElementById("text");
const createButton = document.getElementById("create");
const problem = document.getElementById("problem");
const problemText = document.getElementById("problem-text");
const result = document.getElementById("result");
const linkField = document.getElementById("link");
const copyButton = document.getElementById("copy");
const newButton = document.getElementById("new");

const NOT_SECURE = "This page needs https or localhost: browsers allow its encryption only there.";
const NETWORK_ERROR =
  "Couldn't save the paste. Reload the page, signing in again if asked, and try again.";

let working = false;
let copiedTimer;

function showProblem(message) {
  problemText.textContent = message;
  problem.hidden = false;
}

function hideProblem() {
  problemText.textContent = "";
  problem.hidden = true;
}

// Resolves to the new paste's ID; throws an Error whose message is for the reader.
async function upload(iv, ciphertext) {
  let response;
  try {
    response = await fetch("/api/pastes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ iv, ciphertext }),
      // An expired sign-in at the reverse proxy answers with a redirect.
      redirect: "error",
    });
  } catch {
    throw new Error(NETWORK_ERROR);
  }

  const body = await response.json().catch(() => null);
  if (response.status === 201 && typeof body?.id === "string") {
    return body.id;
  }
  if (typeof body?.error === "string") {
    throw new Error(body.error);
  }
  throw new Error(`Couldn't save the paste (HTTP ${response.status}).`);
}

async function createLink() {
  const text = textArea.value;
  if (text === "" || working || createButton.disabled) {
    return;
  }
  // A working button keeps the keyboard, so it is marked aria-disabled, not disabled.
  working = true;
  createButton.textContent = "Creating link…";
  createButton.setAttribute("aria-disabled", "true");
  // The link will hold the text as it is now.
  textArea.readOnly = true;
  hideProblem();

  try {
    const { key, iv, ciphertext } = await encrypt(text);
    const id = await upload(iv, ciphertext);
    linkField.value = `${location.origin}/p/${id}#${key}`;
    createButton.textContent = "Link created";
    createButton.disabled = true;
    result.hidden = false;
    linkField.focus();
    linkField.select();
  } catch (error) {
    createButton.textContent = "Create link";
    textArea.readOnly = false;
    showProblem(error.message);
  } finally {
    working = false;
    createButton.removeAttribute("aria-disabled");
  }
}

async function copyLink() {
  try {
    await navigator.clipboard.writeText(linkField.value);
  } catch {
    linkField.focus();
    linkField.select();
    return;
  }
  copyButton.textContent = "Copied";
  clearTimeout(copiedTimer);
  copiedTimer = setTimeout(() => {
    copyButton.textContent = "Copy link";
  }, 2000);
}

function newPaste() {
  clearTimeout(copiedTimer);
  copyButton.textContent = "Copy link";
  linkField.value = "";
  result.hidden = true;
  hideProblem();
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
linkField.addEventListener("focus", () => linkField.select());
copyButton.addEventListener("click", copyLink);
newButton.addEventListener("click", newPaste);

if (!window.isSecureContext) {
  showProblem(NOT_SECURE);
  createButton.disabled = true;
}
