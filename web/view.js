import { decrypt } from "./crypto.js";

const statusLine = document.getElementById("status");
const problem = document.getElementById("problem");
const problemText = document.getElementById("problem-text");
const paste = document.getElementById("paste");
const textBlock = document.getElementById("text");
const copyButton = document.getElementById("copy");

const NOT_SECURE = "This page needs https or localhost: browsers allow its decryption only there.";
const SHORT_LINK_EXPIRED =
  "This short link has expired. Short links work for 10 minutes: ask for a new one, or for the full link.";
// The server serves this page at a short link only once the short link has expired.
const SHORT_LINK_PATH = /^\/p\/[23456789abcdefghjkmnpqrstuvwxyz]{6}$/;

let copiedTimer;

function showProblem(message) {
  statusLine.hidden = true;
  problemText.textContent = message;
  problem.hidden = false;
}

// Resolves to the paste's text; throws an Error whose message is for the reader.
async function loadPaste(id, key) {
  if (key === "") {
    throw new Error("This link is missing its key, the part after the #. Ask for the whole link.");
  }

  let response;
  try {
    response = await fetch(`/p/${id}/data`, { redirect: "error" });
  } catch {
    throw new Error("Couldn't load the paste. Check your connection and reload the page.");
  }
  if (response.status === 404) {
    throw new Error("There's no paste at this link.");
  }
  const data = response.ok ? await response.json().catch(() => null) : null;
  if (data === null) {
    throw new Error(`Couldn't load the paste (HTTP ${response.status}).`);
  }

  try {
    return await decrypt(key, data.iv, data.ciphertext);
  } catch {
    throw new Error("Couldn't decrypt the paste: the link's key is wrong or cut short.");
  }
}

async function showPaste() {
  // The page is served at /p/<id>.
  const id = location.pathname.split("/")[2];
  const key = location.hash.slice(1);

  try {
    textBlock.textContent = await loadPaste(id, key);
  } catch (error) {
    showProblem(error.message);
    return;
  }
  statusLine.hidden = true;
  paste.hidden = false;
}

async function copyText() {
  try {
    await navigator.clipboard.writeText(textBlock.textContent);
  } catch {
    window.getSelection().selectAllChildren(textBlock);
    return;
  }
  copyButton.textContent = "Copied";
  clearTimeout(copiedTimer);
  copiedTimer = setTimeout(() => {
    copyButton.textContent = "Copy text";
  }, 2000);
}

copyButton.addEventListener("click", copyText);

if (SHORT_LINK_PATH.test(location.pathname)) {
  showProblem(SHORT_LINK_EXPIRED);
} else if (window.isSecureContext) {
  showPaste();
} else {
  showProblem(NOT_SECURE);
}
