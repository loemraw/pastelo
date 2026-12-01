import { encrypt } from "./crypto.js";

const textArea = document.getElementById("text");
const createButton = document.getElementById("create");
const errorMessage = document.getElementById("error");
const result = document.getElementById("result");
const linkField = document.getElementById("link");
const copyButton = document.getElementById("copy");
const newButton = document.getElementById("new");

const NOT_SECURE = "This page needs https or localhost: browsers allow its encryption only there.";
const NETWORK_ERROR =
  "Couldn't save the paste. Reload the page, signing in again if asked, and try again.";

function showError(message) {
  errorMessage.textContent = message;
  errorMessage.hidden = message === "";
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
  if (text === "" || createButton.disabled) {
    return;
  }
  createButton.disabled = true;
  showError("");

  try {
    const { key, iv, ciphertext } = await encrypt(text);
    const id = await upload(iv, ciphertext);
    linkField.value = `${location.origin}/p/${id}#${key}`;
    textArea.readOnly = true;
    result.hidden = false;
    linkField.focus();
  } catch (error) {
    showError(error.message);
    createButton.disabled = false;
  }
}

async function copyLink() {
  try {
    await navigator.clipboard.writeText(linkField.value);
    copyButton.textContent = "Copied";
    setTimeout(() => {
      copyButton.textContent = "Copy";
    }, 2000);
  } catch {
    linkField.select();
  }
}

function newPaste() {
  textArea.value = "";
  textArea.readOnly = false;
  linkField.value = "";
  result.hidden = true;
  copyButton.textContent = "Copy";
  showError("");
  createButton.disabled = false;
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
  showError(NOT_SECURE);
  createButton.disabled = true;
}
