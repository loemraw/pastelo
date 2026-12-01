import { decrypt } from "./crypto.js";

const message = document.getElementById("message");
const paste = document.getElementById("paste");
const textBlock = document.getElementById("text");
const copyButton = document.getElementById("copy");

const NOT_SECURE = "This page needs https or localhost: browsers allow its decryption only there.";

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
    message.hidden = true;
    paste.hidden = false;
  } catch (error) {
    message.textContent = error.message;
    message.classList.add("error");
  }
}

async function copyText() {
  try {
    await navigator.clipboard.writeText(textBlock.textContent);
    copyButton.textContent = "Copied";
    setTimeout(() => {
      copyButton.textContent = "Copy text";
    }, 2000);
  } catch {
    window.getSelection().selectAllChildren(textBlock);
  }
}

copyButton.addEventListener("click", copyText);

if (window.isSecureContext) {
  showPaste();
} else {
  message.textContent = NOT_SECURE;
  message.classList.add("error");
}
