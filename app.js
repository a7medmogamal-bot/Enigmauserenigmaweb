import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import {
  getAuth,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  onAuthStateChanged,
  signOut
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import {
  getFirestore,
  collection,
  doc,
  getDoc,
  setDoc,
  addDoc,
  onSnapshot,
  query,
  orderBy,
  serverTimestamp,
  limit
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyAerZYYs0mbIsrsCKCaspDaHiWTlDVWRMA",
  authDomain: "enigma-442cf.firebaseapp.com",
  projectId: "enigma-442cf",
  storageBucket: "enigma-442cf.firebasestorage.app",
  messagingSenderId: "537067436889",
  appId: "1:537067436889:web:bb3d3ca6ea30cb9d9c2a48"
};

const app  = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db   = getFirestore(app);

const $ = (id) => document.getElementById(id);

const screenAccess = $("screen-access");
const screenChat   = $("screen-chat");
const accessForm   = $("access-form");
const accessCode   = $("access-code");
const accessSubmit = $("access-submit");
const accessError  = $("access-error");
const chatTitle    = $("chat-title");
const connDot      = $("conn-dot");
const connText     = $("conn-text");
const lockedBadge  = $("locked-badge");
const announcement = $("announcement");
const messagesEl   = $("messages");
const emptyState   = $("empty-state");
const composerForm = $("composer-form");
const messageInput = $("message-input");
const sendBtn      = $("send-btn");
const lockBar      = $("lock-bar");
const overlayMaint = $("overlay-maintenance");
const overlayFatal = $("overlay-fatal");
const fatalTitle   = $("fatal-title");
const fatalMessage = $("fatal-message");
const toastStack   = $("toast-stack");

let currentUser    = null;
let privateKey     = null;
let publicKeyJwk   = null;
let aesKey         = null;
let chatLocked     = false;
let isUnlocking    = false;   // guards the auth listener
let unsubMessages  = null;
let unsubConfig    = null;
const renderedIds  = new Set();

/* ---------------- UI ---------------- */
function showToast(msg, isErr = false) {
  const t = document.createElement("div");
  t.className = "toast" + (isErr ? " toast--err" : "");
  t.textContent = msg;
  toastStack.appendChild(t);
  setTimeout(() => {
    t.classList.add("is-out");
    setTimeout(() => t.remove(), 300);
  }, 3200);
}

function setConnection(state, text) {
  connDot.className = "dot " + (
    state === "on" ? "dot--on" :
    state === "off" ? "dot--off" : "dot--wait"
  );
  connText.textContent = text;
}

function showScreen(name) {
  screenAccess.classList.toggle("is-active", name === "access");
  screenChat.classList.toggle("is-active", name === "chat");
}

function formatTime(ts) {
  if (!ts) return "";
  const d = ts.toDate ? ts.toDate() : new Date(ts);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

/* ---------------- Crypto ---------------- */
async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

function normalizeCode(raw) {
  return raw.replace(/[^A-Z0-9]/gi, "").toUpperCase();
}

async function generateKeyPair() {
  return crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
}

async function exportJwk(key) {
  return crypto.subtle.exportKey("jwk", key);
}

async function importPrivateJwk(jwk) {
  return crypto.subtle.importKey(
    "jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
}

async function importPublicJwk(jwk) {
  return crypto.subtle.importKey(
    "jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, []
  );
}

async function deriveAesKey(privateKeyObj, publicKeyObj) {
  const bits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: publicKeyObj }, privateKeyObj, 256
  );
  return crypto.subtle.importKey(
    "raw", new Uint8Array(bits), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]
  );
}

function bufToB64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}
function b64ToBuf(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr.buffer;
}

async function encryptText(plain, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, key, new TextEncoder().encode(plain)
  );
  return { ciphertext: bufToB64(ct), iv: bufToB64(iv) };
}

async function decryptText(cipherB64, ivB64, key) {
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBuf(ivB64) }, key, b64ToBuf(cipherB64)
    );
    return new TextDecoder().decode(pt);
  } catch { return null; }
}

/* ---------------- Key storage ---------------- */
function openKeyDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("enigma_user_keys", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("keys");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function storeKeyPair(privJwk, pubJwk) {
  const db = await openKeyDB();
  await new Promise((res, rej) => {
    const tx = db.transaction("keys", "readwrite");
    tx.objectStore("keys").put({ privJwk, pubJwk }, "current");
    tx.oncomplete = res;
    tx.onerror = () => rej(tx.error);
  });
}

async function loadKeyPair() {
  const db = await openKeyDB();
  return new Promise((res, rej) => {
    const tx = db.transaction("keys", "readonly");
    const req = tx.objectStore("keys").get("current");
    req.onsuccess = () => res(req.result || null);
    req.onerror = () => rej(req.error);
  });
}

/* ---------------- Device ---------------- */
function getDeviceId() {
  let id = localStorage.getItem("enigma_device_id");
  if (!id) {
    const buf = crypto.getRandomValues(new Uint8Array(16));
    id = Array.from(buf).map(b => b.toString(16).padStart(2, "0")).join("");
    localStorage.setItem("enigma_device_id", id);
  }
  return id;
}

/* ---------------- Access ---------------- */
accessForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  accessError.textContent = "";
  accessSubmit.classList.remove("is-loading");

  const raw = accessCode.value.trim();
  const code = normalizeCode(raw);
  if (code.length < 16) {
    accessError.textContent = "Invalid access code format.";
    return;
  }

  accessSubmit.classList.add("is-loading");
  accessSubmit.disabled = true;
  isUnlocking = true;

  try {
    await handleAccessCode(code);
  } catch (err) {
    console.error(err);
    isUnlocking = false;
    accessSubmit.classList.remove("is-loading");
    accessSubmit.disabled = false;

    if (err.code === "auth/operation-not-allowed") {
      accessError.textContent = "Email/Password sign-in is disabled. Enable it in Firebase Console.";
    } else if (err.code === "auth/network-request-failed") {
      accessError.textContent = "Network error. Check your connection.";
    } else {
      accessError.textContent = err.message || "Unable to unlock.";
    }
  }
});

async function handleAccessCode(normalizedCode) {
  const codeHash = await sha256Hex(normalizedCode);

  // 1) Look up access code document by hash
  const codeRef = doc(db, "accessCodes", codeHash);
  let codeSnap;
  try {
    codeSnap = await getDoc(codeRef);
  } catch (err) {
    throw new Error("Cannot read access codes. Check Firestore rules.");
  }

  if (!codeSnap.exists()) {
    throw new Error("This access code is not valid.");
  }

  const codeData = codeSnap.data();
  if (codeData.banned === true) {
    throw new Error("This access code has been revoked.");
  }

  // 2) Sign in / create synthetic account
  const email = `${codeHash.slice(0, 24)}@enigma.local`;
  const password = codeHash;

  let cred;
  try {
    cred = await signInWithEmailAndPassword(auth, email, password);
  } catch (err) {
    if (
      err.code === "auth/user-not-found" ||
      err.code === "auth/invalid-credential" ||
      err.code === "auth/wrong-password"
    ) {
      cred = await createUserWithEmailAndPassword(auth, email, password);
    } else {
      throw err;
    }
  }

  const uid = cred.user.uid;
  currentUser = cred.user;

  // 3) ECDH keys
  let keys = await loadKeyPair();
  if (!keys) {
    const kp = await generateKeyPair();
    const privJwk = await exportJwk(kp.privateKey);
    const pubJwk  = await exportJwk(kp.publicKey);
    await storeKeyPair(privJwk, pubJwk);
    keys = { privJwk, pubJwk };
  }
  privateKey   = await importPrivateJwk(keys.privJwk);
  publicKeyJwk = keys.pubJwk;

  // 4) Persist user record
  const userRef = doc(db, "users", uid);
  const userSnap = await getDoc(userRef);
  const deviceId = getDeviceId();

  if (!userSnap.exists()) {
    await setDoc(userRef, {
      uid,
      deviceId,
      publicKey: publicKeyJwk,
      codeHash,
      role: "user",
      banned: false,
      createdAt: serverTimestamp()
    });
  } else {
    const data = userSnap.data();
    if (data.banned === true) {
      await signOut(auth);
      throw new Error("This account has been banned.");
    }
    if (data.deviceId && data.deviceId !== deviceId) {
      await signOut(auth);
      throw new Error("This account is bound to another device.");
    }
    if (!data.publicKey) {
      await setDoc(userRef, { publicKey: publicKeyJwk }, { merge: true });
    }
  }

  // 5) Mark code as used
  if (!codeData.usedBy) {
    await setDoc(codeRef, { usedBy: uid, usedAt: serverTimestamp() }, { merge: true });
  }

  // 6) Enter chat
  accessSubmit.classList.remove("is-loading");
  accessSubmit.disabled = false;
  isUnlocking = false;
  showScreen("chat");
  setConnection("wait", "Connecting");

  await startConversation();
}

/* ---------------- Conversation ---------------- */
async function startConversation() {
  // Live config listener (always)
  if (unsubConfig) unsubConfig();
  unsubConfig = onSnapshot(doc(db, "config", "main"), (snap) => {
    if (!snap.exists()) return;
    const cfg = snap.data();

    overlayMaint.hidden = !cfg.maintenance;

    chatLocked = !!cfg.locked;
    lockedBadge.classList.toggle("badge--hidden", !chatLocked);
    lockBar.hidden = !chatLocked;
    messageInput.disabled = chatLocked;
    sendBtn.disabled = chatLocked;

    if (cfg.chatTitle) {
      chatTitle.textContent = cfg.chatTitle;
      $("peer-initial").textContent = cfg.chatTitle.trim().charAt(0).toUpperCase();
    }

    if (cfg.announcement) {
      announcement.textContent = cfg.announcement;
      announcement.hidden = false;
    } else {
      announcement.hidden = true;
    }

    // If the owner UID appears later, derive AES key
    if (cfg.ownerUid && !aesKey) {
      deriveAesFromOwner(cfg.ownerUid).catch((e) => {
        console.warn("owner key not ready:", e.message);
        setConnection("wait", "Waiting for owner");
      });
    }
  }, (err) => {
    console.error(err);
    setConnection("off", "Config error");
  });

  // Live messages listener (always)
  if (unsubMessages) unsubMessages();
  const q = query(
    collection(db, "messages"),
    orderBy("createdAt", "asc"),
    limit(500)
  );
  unsubMessages = onSnapshot(q, async (snap) => {
    const additions = [];
    snap.docChanges().forEach((change) => {
      const id = change.doc.id;
      if (change.type === "removed") removeMessageElement(id);
      else if (change.type === "added") additions.push({ id, data: change.doc.data() });
    });

    for (const item of additions) {
      await renderMessage(item.id, item.data);
    }

    if (aesKey) setConnection("on", "Connected");
    else setConnection("wait", "Waiting for owner");

    if (renderedIds.size === 0) emptyState.classList.remove("is-hidden");
  }, (err) => {
    console.error(err);
    setConnection("off", "Disconnected");
  });

  // Try to derive AES key immediately (may fail if owner hasn't logged in yet)
  try {
    const cfgSnap = await getDoc(doc(db, "config", "main"));
    if (cfgSnap.exists() && cfgSnap.data().ownerUid) {
      await deriveAesFromOwner(cfgSnap.data().ownerUid);
      setConnection("on", "Connected");
    } else {
      setConnection("wait", "Waiting for owner");
    }
  } catch (err) {
    console.warn("Could not derive AES key yet:", err.message);
    setConnection("wait", "Waiting for owner");
  }
}

async function deriveAesFromOwner(ownerUid) {
  if (!privateKey) throw new Error("Private key not ready.");
  const ownerSnap = await getDoc(doc(db, "users", ownerUid));
  if (!ownerSnap.exists() || !ownerSnap.data().publicKey) {
    throw new Error("Owner public key not published yet.");
  }
  const ownerPub = await importPublicJwk(ownerSnap.data().publicKey);
  aesKey = await deriveAesKey(privateKey, ownerPub);
}

/* ---------------- Render ---------------- */
async function renderMessage(id, data) {
  if (renderedIds.has(id)) return;
  renderedIds.add(id);

  const isOut = data.senderRole === "user";
  const wrap = document.createElement("div");
  wrap.className = "msg " + (isOut ? "msg--out enter-out" : "msg--in enter-in");
  wrap.dataset.id = id;

  const bubble = document.createElement("div");
  bubble.className = "bubble";

  const textNode = document.createElement("span");
  textNode.textContent = "••••••";
  bubble.appendChild(textNode);

  const time = document.createElement("span");
  time.className = "bubble-time";
  time.textContent = formatTime(data.createdAt);
  bubble.appendChild(time);

  wrap.appendChild(bubble);
  messagesEl.appendChild(wrap);

  requestAnimationFrame(() => wrap.classList.add("is-settled"));

  if (data.ciphertext && data.iv) {
    if (aesKey) {
      const plain = await decryptText(data.ciphertext, data.iv, aesKey);
      textNode.textContent = plain !== null ? plain : "[unable to decrypt]";
      if (plain === null) textNode.style.color = "var(--txt-3)";
    } else {
      textNode.textContent = "[encrypted]";
      textNode.style.color = "var(--txt-3)";
    }
  }

  emptyState.classList.add("is-hidden");
  scrollToBottom();
}

function removeMessageElement(id) {
  const el = messagesEl.querySelector(`.msg[data-id="${id}"]`);
  if (!el) return;
  el.classList.add("removing");
  setTimeout(() => {
    el.remove();
    renderedIds.delete(id);
    if (messagesEl.querySelectorAll(".msg").length === 0) {
      emptyState.classList.remove("is-hidden");
    }
  }, 240);
}

function scrollToBottom() {
  requestAnimationFrame(() => {
    messagesEl.scrollTop = messagesEl.scrollHeight;
  });
}

/* ---------------- Send ---------------- */
messageInput.addEventListener("input", () => {
  messageInput.style.height = "auto";
  messageInput.style.height = Math.min(messageInput.scrollHeight, 160) + "px";
});

composerForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!currentUser) return;
  if (chatLocked) return showToast("Conversation is locked.", true);
  if (!aesKey)   return showToast("Waiting for the owner. Try again shortly.", true);

  const text = messageInput.value.trim();
  if (!text) return;

  sendBtn.classList.add("is-sending");
  setTimeout(() => sendBtn.classList.remove("is-sending"), 500);

  const saved = messageInput.value;
  messageInput.value = "";
  messageInput.style.height = "auto";

  try {
    const { ciphertext, iv } = await encryptText(text, aesKey);
    await addDoc(collection(db, "messages"), {
      senderUid: currentUser.uid,
      senderRole: "user",
      ciphertext,
      iv,
      createdAt: serverTimestamp()
    });
  } catch (err) {
    console.error(err);
    messageInput.value = saved; // restore on failure
    showToast("Failed to send: " + err.message, true);
  }
});

/* ---------------- Auth listener (guarded) ---------------- */
onAuthStateChanged(auth, (user) => {
  currentUser = user;

  // Only react when a session is restored AND the user was already unlocking.
  // If we're on the access screen and no code was submitted, stay there.
  if (!user) {
    showScreen("access");
    return;
  }

  // If user is signed in but we never unlocked (no AES key), force back to access
  // unless the unlock flow is currently in progress.
  if (!isUnlocking && !aesKey) {
    // A stale session — sign out so the user can enter the code cleanly.
    signOut(auth).catch(() => {});
  }
});
