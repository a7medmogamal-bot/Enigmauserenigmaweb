import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import {
  getAuth, signInAnonymously, onAuthStateChanged
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import {
  getFirestore, collection, doc, getDoc, setDoc, addDoc, onSnapshot,
  query, orderBy, serverTimestamp, deleteDoc
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyAerZYYs0mbIsrsCKCaspDaHiWTlDVWRMA",
  authDomain: "enigma-442cf.firebaseapp.com",
  projectId: "enigma-442cf",
  storageBucket: "enigma-442cf.firebasestorage.app",
  messagingSenderId: "537067436889",
  appId: "1:537067436889:web:bb3d3ca6ea30cb9d9c2a48"
};

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db  = getFirestore(app);

/* ---------- DOM ---------- */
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

/* ---------- State ---------- */
let currentUser = null;
let privateKey  = null;
let publicKeyJwk = null;
let unsubMessages = null;
let unsubConfig   = null;
let chatLocked    = false;
let maintenance   = false;
let isAuthed      = false;

/* ---------- Device identity ---------- */
function getDeviceId() {
  let id = localStorage.getItem("enigma_device_id");
  if (!id) {
    const buf = crypto.getRandomValues(new Uint8Array(16));
    id = Array.from(buf).map(b => b.toString(16).padStart(2, "0")).join("");
    localStorage.setItem("enigma_device_id", id);
  }
  return id;
}

/* ---------- Crypto (ECDH P-256 + AES-GCM) ---------- */
async function generateKeyPair() {
  return crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveKey", "deriveBits"]
  );
}

async function exportPublicJwk(pub) {
  return crypto.subtle.exportKey("jwk", pub);
}

async function importPublicJwk(jwk) {
  return crypto.subtle.importKey(
    "jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, []
  );
}

async function deriveAesKey(privateKeyObj, publicKeyObj) {
  const bits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: publicKeyObj },
    privateKeyObj,
    256
  );
  const raw = new Uint8Array(bits);
  return crypto.subtle.importKey(
    "raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]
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

async function encryptMessage(plaintext, aesKey) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    new TextEncoder().encode(plaintext)
  );
  return {
    ciphertext: bufToB64(ct),
    iv: bufToB64(iv)
  };
}

async function decryptMessage(ciphertextB64, ivB64, aesKey) {
  try {
    const ct = b64ToBuf(ciphertextB64);
    const iv = b64ToBuf(ivB64);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      aesKey,
      ct
    );
    return new TextDecoder().decode(pt);
  } catch {
    return null;
  }
}

/* ---------- Key storage (IndexedDB) ---------- */
function openKeyDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("enigma_keys", 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore("keys");
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror   = () => reject(req.error);
  });
}

async function storeKeys(priv, pub) {
  const db = await openKeyDB();
  const privJwk = await crypto.subtle.exportKey("jwk", priv);
  const pubJwk  = await exportPublicJwk(pub);
  await new Promise((res, rej) => {
    const tx = db.transaction("keys", "readwrite");
    tx.objectStore("keys").put({ privJwk, pubJwk }, "current");
    tx.oncomplete = res;
    tx.onerror = () => rej(tx.error);
  });
}

async function loadKeys() {
  const db = await openKeyDB();
  return new Promise((res, rej) => {
    const tx = db.transaction("keys", "readonly");
    const req = tx.objectStore("keys").get("current");
    req.onsuccess = () => res(req.result || null);
    req.onerror = () => rej(req.error);
  });
}

async function restoreKeyPair(privJwk, pubJwk) {
  const priv = await crypto.subtle.importKey(
    "jwk", privJwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
  const pub = await importPublicJwk(pubJwk);
  return { priv, pub };
}

/* ---------- UI helpers ---------- */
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

function formatTime(ts) {
  if (!ts) return "";
  const d = ts.toDate ? ts.toDate() : new Date(ts);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

/* ---------- Message rendering ---------- */
const renderedIds = new Set();

function renderMessage(id, data, aesKey) {
  if (renderedIds.has(id)) return;
  renderedIds.add(id);

  const isOut = currentUser && data.senderUid === currentUser.uid;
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

  requestAnimationFrame(() => {
    wrap.classList.add("is-settled");
  });

  if (data.ciphertext && data.iv && aesKey) {
    decryptMessage(data.ciphertext, data.iv, aesKey).then((pt) => {
      if (pt !== null) {
        textNode.textContent = pt;
      } else {
        textNode.textContent = "[unable to decrypt]";
        textNode.style.color = "var(--txt-3)";
      }
    });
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

/* ---------- Auth + key bootstrap ---------- */
async function bootstrapKeys() {
  const existing = await loadKeys();
  if (existing) {
    const { priv, pub } = await restoreKeyPair(existing.privJwk, existing.pubJwk);
    privateKey = priv;
    publicKeyJwk = existing.pubJwk;
    return;
  }
  const kp = await generateKeyPair();
  privateKey = kp.privateKey;
  publicKeyJwk = await exportPublicJwk(kp.publicKey);
  await storeKeys(kp.privateKey, kp.publicKey);
}

/* ---------- Firebase user record ---------- */
async function ensureUserRecord(uid) {
  const ref = doc(db, "users", uid);
  const snap = await getDoc(ref);
  const deviceId = getDeviceId();

  if (!snap.exists()) {
    await setDoc(ref, {
      uid,
      deviceId,
      publicKey: publicKeyJwk,
      createdAt: serverTimestamp()
    });
    return;
  }

  const data = snap.data();
  if (data.deviceId && data.deviceId !== deviceId) {
    throw new Error("DEVICE_MISMATCH");
  }
  if (!data.publicKey) {
    await setDoc(ref, { publicKey: publicKeyJwk }, { merge: true });
  }
}

/* ---------- Access flow ---------- */
async function unlockWithCode(code) {
  setConnection("wait", "Connecting");
  await signInAnonymously(auth);
}

accessForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  accessError.textContent = "";
  const code = accessCode.value.trim();
  if (!code) {
    accessError.textContent = "Enter your access code.";
    return;
  }

  accessSubmit.classList.add("is-loading");
  accessSubmit.disabled = true;

  try {
    await bootstrapKeys();
    await unlockWithCode(code);
  } catch (err) {
    console.error(err);
    accessSubmit.classList.remove("is-loading");
    accessSubmit.disabled = false;
    if (err.message === "DEVICE_MISMATCH") {
      accessError.textContent = "This account is bound to another device.";
    } else {
      accessError.textContent = "Unable to unlock. Try again.";
    }
  }
});

/* ---------- Auth listener ---------- */
onAuthStateChanged(auth, async (user) => {
  if (!user || isAuthed) return;
  isAuthed = true;
  currentUser = user;

  try {
    await ensureUserRecord(user.uid);
  } catch (err) {
    if (err.message === "DEVICE_MISMATCH") {
      fatalTitle.textContent = "Access Denied";
      fatalMessage.textContent = "This account is already active on another device.";
      overlayFatal.hidden = false;
      return;
    }
  }

  accessSubmit.classList.remove("is-loading");
  screenAccess.classList.remove("is-active");
  screenChat.classList.add("is-active");

  await startConversation();
});

/* ---------- Conversation startup ---------- */
async function startConversation() {
  await loadConfig();
  await loadMessages();
}

async function loadConfig() {
  if (unsubConfig) unsubConfig();
  const ref = doc(db, "config", "main");
  unsubConfig = onSnapshot(ref, (snap) => {
    if (!snap.exists()) return;
    const data = snap.data();

    if (typeof data.chatTitle === "string" && data.chatTitle.trim()) {
      chatTitle.textContent = data.chatTitle;
      $("peer-initial").textContent = data.chatTitle.trim().charAt(0).toUpperCase();
    }

    maintenance = !!data.maintenance;
    overlayMaint.hidden = !maintenance;

    chatLocked = !!data.locked;
    lockedBadge.classList.toggle("badge--hidden", !chatLocked);
    lockBar.hidden = !chatLocked;
    messageInput.disabled = chatLocked;
    sendBtn.disabled = chatLocked;
    messageInput.placeholder = chatLocked ? "Locked." : "Write a message…";

    if (typeof data.announcement === "string" && data.announcement.trim()) {
      announcement.textContent = data.announcement.trim();
      announcement.hidden = false;
    } else {
      announcement.hidden = true;
    }
  });
}

async function loadMessages() {
  if (unsubMessages) unsubMessages();

  if (!publicKeyJwk) {
    // wait until keys are ready
    await bootstrapKeys();
  }

  const ref = collection(db, "messages");
  const q = query(ref, orderBy("createdAt", "asc"));

  // We compute AES key lazily per message (ECDH with sender's public key)
  const senderPubCache = new Map();

  async function getAesKeyFor(senderUid) {
    if (!senderPubCache.has(senderUid)) {
      const uSnap = await getDoc(doc(db, "users", senderUid));
      if (!uSnap.exists()) return null;
      const senderJwk = uSnap.data().publicKey;
      if (!senderJwk) return null;
      const senderPub = await importPublicJwk(senderJwk);
      const aes = await deriveAesKey(privateKey, senderPub);
      senderPubCache.set(senderUid, aes);
    }
    return senderPubCache.get(senderUid);
  }

  unsubMessages = onSnapshot(q, async (snap) => {
    const currentIds = new Set();
    const additions = [];

    snap.docChanges().forEach((change) => {
      const id = change.doc.id;
      currentIds.add(id);
      if (change.type === "removed") {
        removeMessageElement(id);
      } else if (change.type === "added") {
        additions.push({ id, data: change.doc.data() });
      }
    });

    for (const item of additions) {
      const sender = item.data.senderUid;
      let aes = null;
      try { aes = await getAesKeyFor(sender); } catch {}
      renderMessage(item.id, item.data, aes);
    }

    setConnection("on", "Connected");
    if (renderedIds.size === 0) {
      emptyState.classList.remove("is-hidden");
    }
  }, (err) => {
    console.error(err);
    setConnection("off", "Disconnected");
  });
}

/* ---------- Send message ---------- */
messageInput.addEventListener("input", () => {
  messageInput.style.height = "auto";
  messageInput.style.height = Math.min(messageInput.scrollHeight, 160) + "px";
});

composerForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!currentUser || chatLocked) return;
  const text = messageInput.value.trim();
  if (!text) return;

  sendBtn.classList.add("is-sending");
  setTimeout(() => sendBtn.classList.remove("is-sending"), 500);

  messageInput.value = "";
  messageInput.style.height = "auto";

  try {
    const meSnap = await getDoc(doc(db, "users", currentUser.uid));
    const myJwk = meSnap.data().publicKey;
    const myPub = await importPublicJwk(myJwk);
    const aes = await deriveAesKey(privateKey, myPub);

    const { ciphertext, iv } = await encryptMessage(text, aes);

    await addDoc(collection(db, "messages"), {
      senderUid: currentUser.uid,
      ciphertext,
      iv,
      createdAt: serverTimestamp()
    });
  } catch (err) {
    console.error(err);
    showToast("Failed to send message.", true);
  }
});

/* ---------- Online/offline ---------- */
window.addEventListener("online", () => setConnection("wait", "Reconnecting"));
window.addEventListener("offline", () => setConnection("off", "Offline"));
