
import { auth, rtdb } from "../../js/firebase-config.js";
import { ref, onValue, set, get, update, remove} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-database.js";
import { onAuthStateChanged} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js";
import { uploadMedia, downloadMedia, deleteMedia} from "../../js/media-api.js";
import { getVaultKey, recordVaultActivity} from "../../scripts/vault-session.js";


let notes = [];
let editingNoteId = null;
let cleanupFunctions = [];
let expandedNoteIds = new Set();
let modalMovedToBody = false;

let activeUid = null;
let authUnsubscribe = null;
let notesUnsubscribe = null;

let pendingNoteFiles = [];
let keptNoteAttachments = {};
let removedNoteAttachments = [];
let noteSaving = false;
let noteLastSavedId = null;
let activeNoteContextId = null;
// =========================================================
// SMARTBOOK AI - NOTE ADAPTER
// =========================================================


let noteAIReadyPromise = Promise.resolve(false);
let noteAIReadyResolve = null;
let noteAIReadyUid = null;
let noteAIReadyFailedUid = null;
let noteAIAdapterRef = null;

function resetNoteAIReady() {
  if (noteAIReadyResolve) noteAIReadyResolve(false);

  noteAIReadyUid = null;
  noteAIReadyFailedUid = null;

  noteAIReadyPromise = new Promise(resolve => {
    noteAIReadyResolve = resolve;
  });
}

function finishNoteAIReady(uid, success) {
  noteAIReadyUid = success ? uid : null;
  noteAIReadyFailedUid = success ? null : uid;

  if (noteAIReadyResolve) {
    noteAIReadyResolve(Boolean(success));
    noteAIReadyResolve = null;
  }
}

async function waitForNoteAIReady(timeoutMs = 15000) {
  const started = Date.now();

  while (Date.now() - started < timeoutMs) {
    const uid = auth.currentUser?.uid;

    if (
      uid &&
      activeUid === uid &&
      noteAIReadyUid === uid
    ) {
      return true;
    }

    if (!uid) {
      throw new Error(
        "Vui lòng đăng nhập trước khi sử dụng AI Note."
      );
    }

    if (noteAIReadyFailedUid === uid) {
      throw new Error(
        "Không thể giải mã Note. Anh kiểm tra trạng thái mở khóa Vault và Master Key."
      );
    }

    await new Promise(resolve => setTimeout(resolve, 100));
  }

  throw new Error(
    "Note chưa tải xong. Anh kiểm tra kết nối và trạng thái Vault rồi thử lại."
  );
}


/* =========================================================
   NOTE - MÃ HÓA NỘI DUNG BẰNG MASTER KEY CỦA VAULT
   - HKDF SHA-256 dẫn xuất khóa AES riêng cho từng Note.
   - AES-256-GCM mã hóa nội dung.
   - Không gửi nội dung gốc lên Firebase RTDB.
   ========================================================= */

const NOTE_CRYPTO_VERSION = 1;

function noteBytesToBase64(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

function noteBase64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

async function deriveNoteEncryptionKey(masterKey, salt, uid, noteId) {
  if (
    !masterKey ||
    masterKey.algorithm?.name !== "HKDF" ||
    masterKey.extractable !== false
  ) {
    throw new Error("NOTE_VAULT_MASTER_KEY_INVALID");
  }

  return await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: new TextEncoder().encode(
        `SMARTBOOK|NOTE|${NOTE_CRYPTO_VERSION}|${uid}|${noteId}`
      )
    },
    masterKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

function getNoteAdditionalData(uid, noteId) {
  return new TextEncoder().encode(
    JSON.stringify({
      app: "SMARTBOOK",
      page: "note",
      uid,
      noteId,
      version: NOTE_CRYPTO_VERSION
    })
  );
}

/* Mã hóa nội dung riêng tư của Note trước khi lưu RTDB. */
async function encryptNoteContent(content, uid, noteId) {
  if (auth.currentUser?.uid !== uid) {
    throw new Error("NOTE_ACCOUNT_CHANGED");
  }

  const masterKey = await getVaultKey();

  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encryptionKey = await deriveNoteEncryptionKey(
    masterKey,
    salt,
    uid,
    noteId
  );

  const plaintext = new TextEncoder().encode(
    JSON.stringify(content)
  );

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: getNoteAdditionalData(uid, noteId),
      tagLength: 128
    },
    encryptionKey,
    plaintext
  );

  recordVaultActivity();

  return {
    encrypted: true,
    version: NOTE_CRYPTO_VERSION,
    algorithm: "AES-256-GCM",
    keyDerivation: "HKDF-SHA-256",
    salt: noteBytesToBase64(salt),
    iv: noteBytesToBase64(iv),
    ciphertext: noteBytesToBase64(
      new Uint8Array(ciphertext)
    )
  };
}

/* Giải mã nội dung Note sau khi lấy từ RTDB. */
async function decryptNoteContent(note, uid, noteId) {
  // Tương thích các Note cũ chưa mã hóa.
  if (note?.content?.encrypted !== true) {
    return {
      title: note?.title || "",
      body: note?.body || "",
      reminderAt: note?.reminderAt || "",
      attachmentNames: Object.fromEntries(
        Object.entries(note?.attachments || {}).map(
          ([id, item]) => [id, item?.name || ""]
        )
      )
    };
  }

  const envelope = note.content;

  if (
    envelope.version !== NOTE_CRYPTO_VERSION ||
    envelope.algorithm !== "AES-256-GCM" ||
    envelope.keyDerivation !== "HKDF-SHA-256"
  ) {
    throw new Error("NOTE_ENCRYPTION_VERSION_UNSUPPORTED");
  }

  if (auth.currentUser?.uid !== uid) {
    throw new Error("NOTE_ACCOUNT_CHANGED");
  }

  const masterKey = await getVaultKey();

  const salt = noteBase64ToBytes(envelope.salt);
  const iv = noteBase64ToBytes(envelope.iv);
  const ciphertext = noteBase64ToBytes(envelope.ciphertext);

  const encryptionKey = await deriveNoteEncryptionKey(
    masterKey,
    salt,
    uid,
    noteId
  );

  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: getNoteAdditionalData(uid, noteId),
      tagLength: 128
    },
    encryptionKey,
    ciphertext
  );

  const content = JSON.parse(
    new TextDecoder().decode(plaintext)
  );

  recordVaultActivity();

  return content;
}


// Lưu metadata media trong bộ nhớ để dùng khi giải mã.
const noteAttachmentRegistry = new Map();

// Theo dõi các Object URL được tạo sau giải mã.
const noteMediaObjectUrls = new Set();

function createId() {
  return `note-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function localDateValue(value = new Date()) {
  const date = new Date(value);
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function escapeNoteText(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;"
  })[char]);
}

function formatDate(value) {
  if (!value) return "Chưa có ngày";

  const date = new Date(`${value}T00:00:00`);
  if (Number.isNaN(date.getTime())) return escapeNoteText(value);

  return date.toLocaleDateString("vi-VN", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric"
  });
}

function formatReminder(value) {
  if (!value) return "";

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";

  return date.toLocaleString("vi-VN", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  });
}


function renderNoteAttachments(attachments) {
  if (!attachments || typeof attachments !== "object") {
    return "";
  }

  const items = Object.entries(attachments);

  const links = items.map(([id, item]) => {
    if (!item || typeof item !== "object") return "";

    const url = getAttachmentUrl(item);
    const name = escapeNoteText(item.name || "Tệp đính kèm");
    const category = getAttachmentCategory(item);

    // Đăng ký metadata để hàm hydrate dùng khi giải mã.
    const mediaKey = createId();

    noteAttachmentRegistry.set(mediaKey, {
      ...item,
      category,
      page: "note"
    });

    const encrypted = item.encrypted === true;

    // Media mã hóa không được gán URL Cloudinary trực tiếp.
    const mediaUrl = encrypted ? "" : url;
    const mediaKeyAttr = encrypted
      ? `data-note-media-key="${mediaKey}"`
      : "";

    if (category === "image") {
      return `
        <div class="note-attachment-item">
          <a
            class="note-attachment-image-link"
            ${mediaKeyAttr}
            href="${escapeNoteText(mediaUrl)}"
            target="_blank"
            rel="noopener noreferrer"
            title="${name}"
          >
            <img
              class="note-attachment-image"
              ${mediaKeyAttr}
              src="${escapeNoteText(mediaUrl)}"
              alt="${name}"
              loading="lazy"
            >
          </a>
          <div class="note-attachment-name">🖼️ ${name}</div>
        </div>
      `;
    }

    if (category === "video") {
      return `
        <div class="note-attachment-item">
          <video
            class="note-attachment-video"
            controls
            preload="metadata"
            ${mediaKeyAttr}
            src="${escapeNoteText(mediaUrl)}"
          ></video>
          <div class="note-attachment-name">🎬 ${name}</div>
        </div>
      `;
    }

    return `
      <div class="note-attachment-item">
        <a
          class="note-attachment-link"
          ${mediaKeyAttr}
          href="${escapeNoteText(mediaUrl)}"
          target="_blank"
          rel="noopener noreferrer"
        >📎 ${name}</a>
      </div>
    `;
  }).filter(Boolean).join("");

  if (!links) return "";

  return `
    <div class="note-attachments-display">
      <strong>📎 Tệp đính kèm:</strong>
      <div class="note-attachments-list">
        ${links}
      </div>
    </div>
  `;
}


function getElements() {
  return {
    page: document.querySelector(".note-page"),
    createBtn: document.getElementById("note-create-btn"),
    search: document.getElementById("note-search"),
    count: document.getElementById("note-count"),
    list: document.getElementById("note-list"),
    modal: document.getElementById("note-modal"),
    modalTitle: document.getElementById("note-modal-title"),
    modalClose: document.getElementById("note-modal-close"),
    form: document.getElementById("note-form"),
    title: document.getElementById("note-title"),
    date: document.getElementById("note-date"),
    body: document.getElementById("note-body"),
    reminder: document.getElementById("note-reminder"),
    attachments: document.getElementById("note-attachments"),
    attachmentSelection: document.getElementById("note-attachment-selection"),
    attachmentPreview: document.getElementById("note-attachment-preview"),
    cancelBtn: document.getElementById("note-cancel-btn")
  };
}

function sortNotes(items) {
  return [...items].sort((a, b) => {
    if (Boolean(a.pinned) !== Boolean(b.pinned)) {
      return a.pinned ? -1 : 1;
    }

    return new Date(b.updatedAt) - new Date(a.updatedAt);
  });
}

function renderNoteList(elements) {
  const keyword = elements.search.value.trim().toLowerCase();

  const filtered = sortNotes(notes).filter(note => {
    const title = (note.title || "").toLowerCase();
const body = (note.body || "").toLowerCase();
const date = String(note.date || "").toLowerCase();
const reminder = String(note.reminderAt || "").toLowerCase();

return (
  !keyword ||
  title.includes(keyword) ||
  body.includes(keyword) ||
  date.includes(keyword) ||
  reminder.includes(keyword)
);
  });

  elements.count.textContent = String(notes.length);

  if (!filtered.length) {
    elements.list.innerHTML = `
      <div class="note-empty">
        <span>📝</span>
        <p>${keyword ? "Không tìm thấy ghi chú phù hợp" : "Chưa có ghi chú"}</p>
        <small>${keyword ? "Anh thử từ khóa khác nhé." : "Bấm “Ghi nhanh” để tạo ghi chú đầu tiên."}</small>
      </div>
    `;
    return;
  }

  elements.list.innerHTML = filtered.map(note => {
    const expanded = expandedNoteIds.has(note.id);
    const selected = activeNoteContextId === note.id;
    const title = escapeNoteText(note.title || "Ghi chú chưa có tên");
    const content = escapeNoteText(note.body || "Chưa có nội dung.");
    const date = escapeNoteText(formatDate(note.date));
    const previewText = String(note.body || "")
      .replace(/\s+/g, " ")
      .trim();
    const preview = escapeNoteText(previewText.slice(0, 150));
    const reminder = formatReminder(note.reminderAt);
    const attachmentsHtml = renderNoteAttachments(note.attachments);
    const reminderHtml = reminder
      ? `<div class="note-reminder-display">⏰ Nhắc nhở: ${escapeNoteText(reminder)}</div>`
      : "";
    const attachmentCount = Object.keys(note.attachments || {}).length;

    return `
      <article class="note-card ${selected ? "is-selected" : ""}" data-note-card="${escapeNoteText(note.id)}">
        <div class="note-card-heading">
          <button
            class="note-expand-btn"
            type="button"
            data-note-action="toggle"
            data-note-id="${escapeNoteText(note.id)}"
            aria-expanded="${expanded}"
            title="${expanded ? "Thu gọn" : "Mở nội dung"}"
          >${expanded ? "−" : "+"}</button>

          <div class="note-card-main">
            <button
              class="note-card-title"
              type="button"
              data-note-action="toggle"
              data-note-id="${escapeNoteText(note.id)}"
              aria-expanded="${expanded}"
            >${title}</button>
            <div class="note-card-meta">📅 ${date}${reminder ? ` · ⏰ ${escapeNoteText(reminder)}` : ""}${attachmentCount ? ` · 📎 ${attachmentCount} tệp` : ""}</div>
            ${!expanded && preview ? `<div class="note-card-preview">${preview}${previewText.length > 150 ? "…" : ""}</div>` : ""}
          </div>

          ${note.pinned ? '<span class="note-pin-label" title="Đã ghim">📌</span>' : ""}

          <div class="note-card-actions">
            <button type="button" data-note-action="pin" data-note-id="${escapeNoteText(note.id)}" title="${note.pinned ? "Bỏ ghim" : "Ghim ghi chú"}">${note.pinned ? "📌" : "☆"}</button>
            <button type="button" data-note-action="edit" data-note-id="${escapeNoteText(note.id)}" title="Sửa ghi chú">✎</button>
            <button type="button" class="note-delete-action" data-note-action="delete" data-note-id="${escapeNoteText(note.id)}" title="Xóa ghi chú">×</button>
          </div>
        </div>

        ${expanded ? `
          <div class="note-card-content">
            <div class="note-card-body">${content}</div>
            ${reminderHtml}
            ${attachmentsHtml}
          </div>
        ` : ""}
      </article>
    `;
  }).join("");
// Sau khi dựng danh sách, giải mã các tệp đính kèm đã mã hóa.
hydrateNoteAttachmentMedia(elements.list);
}

function getAttachmentUrl(item) {
  const url = item?.secureUrl || item?.url || "";

  try {
    const parsed = new URL(url);

    if (parsed.protocol !== "https:") return "";

    return parsed.href;
  } catch {
    return "";
  }
}

function getAttachmentCategory(item) {
  if (item.category) return item.category;

  const type = item.type || "";

  if (type.startsWith("image/")) return "image";
  if (type.startsWith("video/")) return "video";

  return "file";
}

// Tải ciphertext, giải mã bằng Vault và gắn Object URL vào giao diện.
async function hydrateNoteAttachmentMedia(container) {
  if (!container) return;

  const elements = Array.from(
    container.querySelectorAll("[data-note-media-key]")
  );

  const keys = [
    ...new Set(
      elements.map(element => element.dataset.noteMediaKey)
    )
  ];

  for (const key of keys) {
    const media = noteAttachmentRegistry.get(key);

    if (!media) continue;

    // Chỉ tải và giải mã media mới.
    if (media.encrypted !== true) continue;

    try {
      if (!media.encryption) {
        throw new Error("MEDIA_ENCRYPTION_METADATA_MISSING");
      }

      const blob = await downloadMedia({
        ...media,
        category: getAttachmentCategory(media),
        page: "note"
      });

      const objectUrl = URL.createObjectURL(blob);

      noteMediaObjectUrls.add(objectUrl);

      // Giao diện có thể đã được render lại trong lúc tải.
      const targets = Array.from(
        container.querySelectorAll("[data-note-media-key]")
      ).filter(element =>
        element.dataset.noteMediaKey === key &&
        element.isConnected
      );

      if (!targets.length) {
        URL.revokeObjectURL(objectUrl);
        noteMediaObjectUrls.delete(objectUrl);
        continue;
      }

      for (const element of targets) {
        if (element.tagName === "IMG") {
          element.src = objectUrl;
        } else if (element.tagName === "VIDEO") {
          element.src = objectUrl;
          element.load();
        } else if (element.tagName === "A") {
          element.href = objectUrl;
        }
      }

    } catch (error) {
      console.error(
        "Không thể giải mã tệp đính kèm Note:",
        media.name,
        error
      );

      const targets = Array.from(
        container.querySelectorAll("[data-note-media-key]")
      ).filter(element =>
        element.dataset.noteMediaKey === key
      );

      for (const element of targets) {
        if (element.tagName === "IMG") {
          element.alt = "Không thể giải mã ảnh. Kiểm tra Vault và metadata.";
        } else if (element.tagName === "VIDEO") {
          element.poster = "";
        } else if (element.tagName === "A") {
          element.textContent = "Không thể giải mã tệp đính kèm";
          element.removeAttribute("href");
        }
      }
    }
  }
}

function renderAttachmentPreview(elements) {
  const container = elements.attachmentPreview;

  if (!container) return;

  const existing = Object.entries(keptNoteAttachments).map(
    ([id, item]) => ({
      id,
      item,
      pending: false
    })
  );

  const pending = pendingNoteFiles.map(entry => ({
    id: entry.id,
    item: entry,
    pending: true
  }));

  const allItems = [...existing, ...pending];

  container.innerHTML = allItems.map(entry => {
    const item = entry.item;

    const category = entry.pending
      ? (
          item.file.type.startsWith("image/") ? "image" :
          item.file.type.startsWith("video/") ? "video" : "file"
        )
      : getAttachmentCategory(item);

    const name = escapeNoteText(
      entry.pending
        ? item.file.name
        : (item.name || "Tệp đính kèm")
    );

    let url = "";
    let mediaKeyAttr = "";

    if (entry.pending) {
      url = item.previewUrl;
    } else {
      url = getAttachmentUrl(item);

      if (item.encrypted === true) {
        const mediaKey = createId();

        noteAttachmentRegistry.set(mediaKey, {
          ...item,
          category,
          page: "note"
        });

        mediaKeyAttr =
          `data-note-media-key="${mediaKey}"`;

        url = "";
      }
    }

    let preview = "";

    if (category === "image" && (url || mediaKeyAttr)) {
      preview = `
        <img
          ${mediaKeyAttr}
          src="${escapeNoteText(url)}"
          alt="${name}"
        >
      `;
    } else if (category === "video" && (url || mediaKeyAttr)) {
      preview = `
        <video
          ${mediaKeyAttr}
          src="${escapeNoteText(url)}"
          controls
          preload="metadata"
        ></video>
      `;
    } else {
      preview = `
        <div class="note-attachment-file">
          <span style="font-size:30px">📄</span>
          <span>Tài liệu</span>
        </div>
      `;
    }

    return `
      <div class="note-attachment-item">
        <button
          type="button"
          class="note-attachment-remove"
          data-note-attachment-remove="${entry.pending ? "pending" : "existing"}"
          data-attachment-id="${escapeNoteText(entry.id)}"
          title="Bỏ tệp này"
        >×</button>

        ${preview}

        <span class="note-attachment-name" title="${name}">
          ${name}
        </span>
      </div>
    `;
  }).join("");

  // Giải mã các media cũ đang được giữ lại khi sửa Note.
  hydrateNoteAttachmentMedia(container);

  const count = allItems.length;

  if (elements.attachmentSelection) {
    elements.attachmentSelection.textContent = count
      ? `Currently available ${count} attachment. can choose more or click × to delete.`
      : "Can choose more Images, clips or files";
  }
}

function clearNoteAttachmentDraft(elements) {
  pendingNoteFiles.forEach(entry => {
    if (entry.previewUrl) {
      URL.revokeObjectURL(entry.previewUrl);
    }
  });

  pendingNoteFiles = [];
  keptNoteAttachments = {};
  removedNoteAttachments = [];

  if (elements?.attachments) {
    elements.attachments.value = "";
  }

  renderAttachmentPreview(elements);
}

function addSelectedNoteFiles(elements) {
  const files = Array.from(elements.attachments?.files || []);

  for (const file of files) {
    const duplicate = pendingNoteFiles.some(entry =>
      entry.file.name === file.name &&
      entry.file.size === file.size &&
      entry.file.lastModified === file.lastModified
    );

    if (duplicate) continue;

    const previewUrl = URL.createObjectURL(file);

    pendingNoteFiles.push({
      id: createId(),
      file,
      previewUrl
    });
  }

  // Cho phép chọn lại cùng một tệp nếu người dùng muốn.
  elements.attachments.value = "";

  renderAttachmentPreview(elements);
}

function removeNoteAttachment(elements, type, id) {
  if (type === "pending") {
    const entry = pendingNoteFiles.find(item => item.id === id);

    if (entry?.previewUrl) {
      URL.revokeObjectURL(entry.previewUrl);
    }

    pendingNoteFiles = pendingNoteFiles.filter(
      item => item.id !== id
    );
  }

  if (type === "existing") {
    const item = keptNoteAttachments[id];

    if (item) {
      removedNoteAttachments.push(item);
      delete keptNoteAttachments[id];
    }
  }

  renderAttachmentPreview(elements);
}

function openNoteModal(elements, note = null) {
  clearNoteAttachmentDraft(elements);

  editingNoteId = note ? note.id : null;

  elements.modalTitle.textContent = note
    ? "Sửa ghi chú"
    : "Ghi chú mới";

  elements.title.value = note?.title || "";
  elements.date.value = note?.date || localDateValue();
  elements.body.value = note?.body || "";
  elements.reminder.value = note?.reminderAt || "";

  // Giữ lại các tệp cũ khi mở chế độ sửa.
  if (note?.attachments && typeof note.attachments === "object") {
    keptNoteAttachments = { ...note.attachments };
  }

  renderAttachmentPreview(elements);

  elements.modal.classList.add("is-open");
  elements.modal.setAttribute("aria-hidden", "false");
  document.body.classList.add("note-modal-open");

  requestAnimationFrame(() => (note ? elements.title : elements.body).focus());
}

function closeNoteModal(elements) {
  elements.modal.classList.remove("is-open");
  elements.modal.setAttribute("aria-hidden", "true");
  document.body.classList.remove("note-modal-open");

  elements.form.reset();

  clearNoteAttachmentDraft(elements);

  editingNoteId = null;
}


async function saveNoteFromForm(elements) {
  if (noteSaving) return false;

  if (!activeUid) {
    alert("Vui lòng đăng nhập trước khi lưu note.");
    return false;
  }

  const bodyText = String(elements.body.value || "").trim();
  const typedTitle = elements.title.value.trim();
  const firstLine = bodyText.split(/\r?\n/).map(line => line.trim()).find(Boolean) || "";
  const generatedTitle = (firstLine.replace(/^(?:[-*•]\s*|\d+[.)\-:]\s*)/, "") || "Ghi chú ngày " + formatDate(localDateValue()))
    .replace(/\s+/g, " ")
    .slice(0, 60);
  const title = typedTitle || generatedTitle;

  if (!typedTitle) elements.title.value = title;

  const uid = activeUid;
  const now = new Date().toISOString();
  const noteId = editingNoteId || createId();

  const existingNote = editingNoteId
    ? notes.find(item => item.id === noteId)
    : null;

  if (editingNoteId && !existingNote) {
  closeNoteModal(elements);
  return false;
}

  const values = {
  date: elements.date.value || localDateValue(),
  updatedAt: now
};

  const uploadedAssets = [];
  let uploadCommitted = false;

  const saveButton = elements.form.querySelector(
    'button[type="submit"]'
  );

  noteSaving = true;

  if (saveButton) {
    saveButton.disabled = true;
    saveButton.dataset.originalText = saveButton.textContent;
    saveButton.textContent = "Đang tải tệp và lưu...";
  }

  try {
    // 1. Upload tất cả tệp mới.
    const newAttachments = {};

    for (const entry of pendingNoteFiles) {
      const file = entry.file;

      const category = file.type.startsWith("image/")
        ? "image"
        : file.type.startsWith("video/")
          ? "video"
          : "file";

      const uploaded = await uploadMedia(file, {
        category,
        page: "note"
      });

      const secureUrl = uploaded.secureUrl || uploaded.url;

      if (!secureUrl || !uploaded.publicId) {
        throw new Error(
          `Upload không trả về đủ thông tin: ${file.name}`
        );
      }

      const asset = {
  category,
  publicId: uploaded.publicId,
  secureUrl,
  encrypted: uploaded.encrypted === true
};

      uploadedAssets.push(asset);

      const attachmentId = createId();

      newAttachments[attachmentId] = {
  name: file.name,

  url: secureUrl,
  secureUrl,

  publicId: uploaded.publicId,

  category,
  resourceType: uploaded.resourceType || "raw",
  format: uploaded.format || "",

  size: uploaded.bytes || file.size,

  // Trạng thái mã hóa.
  encrypted: uploaded.encrypted === true,

  // Metadata bắt buộc để giải mã trên thiết bị khác.
  encryption: uploaded.encryption || null,

  // MIME type gốc để tạo Blob sau giải mã.
  mimeType:
    uploaded.encryption?.mimeType ||
    file.type ||
    "application/octet-stream",

  uploadedAt: new Date().toISOString()
};
    }

    if (activeUid !== uid) {
      throw new Error("NOTE_ACCOUNT_CHANGED");
    }

    // 2. Giữ các tệp cũ còn lại và ghép tệp mới.
    const attachments = {
      ...keptNoteAttachments,
      ...newAttachments
    };

// Mã hóa tiêu đề, nội dung, nhắc nhở và tên tệp đính kèm.
const privateContent = {
  title,
  body: elements.body.value,
  reminderAt: elements.reminder.value || "",

  attachmentNames: Object.fromEntries(
    Object.entries(attachments).map(([id, item]) => [
      id,
      item.name || ""
    ])
  )
};

const encryptedContent = await encryptNoteContent(
  privateContent,
  uid,
  noteId
);

// Không lưu tên file dạng chữ thuần trong RTDB.
const encryptedAttachments = Object.fromEntries(
  Object.entries(attachments).map(([id, item]) => [
    id,
    {
      ...item,
      name: null
    }
  ])
);


    // 3. Ghi dữ liệu đã mã hóa vào RTDB.
if (editingNoteId) {
  await update(
    ref(rtdb, `notes/${uid}/${noteId}`),
    {
      ...values,

      // Xóa các trường plaintext cũ.
      title: null,
      body: null,
      reminderAt: null,

      content: encryptedContent,
      attachments: encryptedAttachments
    }
  );

} else {
  await set(
    ref(rtdb, `notes/${uid}/${noteId}`),
    {
      id: noteId,
      ...values,
      content: encryptedContent,
      attachments: encryptedAttachments,
      pinned: false,
      createdAt: now
    }
  );
}

    uploadCommitted = true;
    noteLastSavedId = noteId;

    // 4. Chỉ xóa tệp cũ sau khi RTDB cập nhật thành công.
    let cleanupFailed = false;

    for (const asset of removedNoteAttachments) {
      try {
        if (!asset.publicId) continue;

        const result = await deleteMedia({
          category: asset.category || "file",
          page: "note",
          publicId: asset.publicId,
          secureUrl: asset.secureUrl || asset.url,
 	  encrypted: asset.encrypted === true
        });

        if (result?.success === false || result?.deleted === false) {
          cleanupFailed = true;
        }
      } catch (error) {
  cleanupFailed = true;
  console.error("Lỗi xóa tệp cũ:", error);
}
}

    if (activeUid !== uid) return false;

    closeNoteModal(elements);

    if (cleanupFailed) {
      alert(
        "Note đã được cập nhật, nhưng có tệp cũ chưa xóa được khỏi Cloudinary."
      );
    }
return true;
    // Danh sách note vẫn do onValue() cập nhật.

  } catch (error) {
    console.error("Lỗi lưu note:", error);

    // Chỉ dọn các tệp mới nếu RTDB chưa ghi thành công.
    if (!uploadCommitted) {
      for (const asset of uploadedAssets) {
        try {
          await deleteMedia({
            category: asset.category,
            page: "note",
            publicId: asset.publicId,
            secureUrl: asset.secureUrl
          });
        } catch (cleanupError) {
          console.error("Lỗi dọn tệp upload:", cleanupError);
        }
      }
    }

    if (error.message !== "NOTE_ACCOUNT_CHANGED") {
      alert(
        `Không thể lưu note hoặc upload tệp: ${error.message || "Lỗi không xác định"}`
      );
    }
	return false;

  } finally {
    noteSaving = false;

    if (saveButton) {
      saveButton.disabled = false;
      saveButton.textContent =
        saveButton.dataset.originalText || "Lưu";
      delete saveButton.dataset.originalText;
    }
  }
}

function toggleNoteExpanded(noteId, elements) {
  if (notes.some(note => note.id === noteId)) {
    activeNoteContextId = noteId;
  }
  if (expandedNoteIds.has(noteId)) {
    expandedNoteIds.delete(noteId);
  } else {
    expandedNoteIds.add(noteId);
  }

  renderNoteList(elements);
}

function editNote(noteId, elements) {
  const note = notes.find(item => item.id === noteId);

  if (note) {
    activeNoteContextId = note.id;
    openNoteModal(elements, note);
  }
}

async function toggleNotePinned(noteId, elements) {
  const note = notes.find(item => item.id === noteId);

  if (!note || !activeUid) return;

  activeNoteContextId = note.id;
  const uid = activeUid;
  const newPinned = !note.pinned;

  try {
    await update(
      ref(rtdb, `notes/${uid}/${noteId}`),
      {
        pinned: newPinned,
        updatedAt: new Date().toISOString()
      }
    );

    // onValue() tự cập nhật giao diện từ RTDB.

  } catch (error) {
    console.error("Lỗi ghim note:", error);
    alert("Không thể cập nhật trạng thái ghim. Vui lòng thử lại.");
  }
}


async function deleteNote(noteId, elements, options = {}) {
  const note = notes.find(item => item.id === noteId);

  if (!note || !activeUid) return false;

  // Xóa từ AI đã được xác nhận trong khung chat; không hỏi xác nhận lần hai.
  const confirmed = options.skipConfirm === true
    ? true
    : window.confirm(
        `Bạn có chắc muốn xóa note "${note.title || "Chưa có tên"}" và toàn bộ tệp đính kèm?`
      );

  if (!confirmed) return false;

  const uid = activeUid;

  try {
    // Xóa Note trên RTDB trước.
    await remove(ref(rtdb, `notes/${uid}/${noteId}`));

    if (activeUid !== uid || auth.currentUser?.uid !== uid) {
      return false;
    }

    notes = notes.filter(item => item.id !== noteId);
    expandedNoteIds.delete(noteId);
    if (activeNoteContextId === noteId) activeNoteContextId = null;
    renderNoteList(elements);

    // Sau đó mới xóa tệp đính kèm.
    const attachments = Object.values(note.attachments || {});
    let cleanupFailed = false;

    for (const asset of attachments) {
      try {
        if (!asset.publicId) continue;

        const result = await deleteMedia({
          category: asset.category || "file",
          page: "note",
          publicId: asset.publicId,
          secureUrl: asset.secureUrl || asset.url,
          encrypted: asset.encrypted === true
        });

        if (
          result?.success === false ||
          result?.deleted === false
        ) {
          cleanupFailed = true;
        }

      } catch (error) {
        cleanupFailed = true;
        console.error("Lỗi xóa tệp đính kèm:", error);
      }
    }

    if (cleanupFailed) {
      alert(
        "Đã xóa ghi chú, nhưng có tệp đính kèm chưa xóa được khỏi dịch vụ lưu trữ."
      );
    }

    return true;

  } catch (error) {
    console.error("Lỗi xóa note:", error);
    alert("Không thể xóa note. Vui lòng thử lại.");
    return false;
  }
}




/* =========================================================
   SMARTBOOK AI - NOTE ADAPTER
   Dữ liệu riêng tư chỉ xử lý trong trình duyệt.
========================================================= */

function createNoteAIAdapter(elements) {

  async function ensureReady() {
    await waitForNoteAIReady();
  }

  function findMatches(query) {
    const keyword = String(query || "")
      .trim()
      .toLocaleLowerCase("vi");

    if (!keyword) return [];

    const exact = notes.filter(note =>
      String(note.title || "")
        .trim()
        .toLocaleLowerCase("vi") === keyword
    );

    if (exact.length) return exact;

    const directMatches = notes.filter(note => {
      const haystack = [
        note.title,
        note.body,
        note.date,
        note.reminderAt
      ].map(value => String(value || "").toLocaleLowerCase("vi"));
      return haystack.some(value => value.includes(keyword));
    });
    if (directMatches.length) return directMatches;

    return notes.map(note => ({
      note,
      score: noteMatchScore(keyword, note.title)
    })).filter(item => item.score >= 0.55)
      .sort((a, b) => b.score - a.score)
      .map(item => item.note);
  }

  function normalizeNoteMatch(value) {
    return String(value || "")
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/đ/g, "d")
      .toLocaleLowerCase("vi")
      .replace(/[^a-z0-9\s]/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function noteMatchScore(query, candidate) {
    const q = normalizeNoteMatch(query);
    const c = normalizeNoteMatch(candidate);
    if (!q || !c) return 0;
    if (q === c) return 1;
    if (c.includes(q)) return 0.96;
    if (q.includes(c)) return 0.88;
    const qTokens = [...new Set(q.split(" ").filter(token => token.length > 1))];
    const cTokens = new Set(c.split(" ").filter(token => token.length > 1));
    if (!qTokens.length) return 0;
    const overlap = qTokens.filter(token => cTokens.has(token)).length;
    return overlap / qTokens.length;
  }

  function splitNoteBodyItems(body) {
    const text = String(body || "")
      .replace(/\s+(?=\d+\s*[.)\-:]\s*\S)/g, "\n")
      .replace(/\r/g, "");
    return text.split("\n").map(line => line.trim()).filter(Boolean);
  }

  // Tóm tắt trích xuất ngay trên trình duyệt.
  // Không gửi nội dung Note lên OpenRouter.
  function summarizeText(body, maxSentences = 3) {
    const text = String(body || "")
      .replace(/\s+/g, " ")
      .trim();

    if (!text) return "Ghi chú chưa có nội dung.";

    const sentences =
      text.match(/[^.!?]+[.!?]+|[^.!?]+$/g) || [text];

    if (sentences.length <= maxSentences) {
      return text.slice(0, 700);
    }

    const stopWords = new Set([
      "của", "và", "là", "có", "cho", "với",
      "trong", "được", "những", "các", "một",
      "này", "đó", "thì", "mà", "để", "khi",
      "the", "and", "for", "with", "from"
    ]);

    const words = sentence => (
      sentence.toLocaleLowerCase("vi")
        .match(/[\p{L}\p{N}]{3,}/gu) || []
    ).filter(word => !stopWords.has(word));

    const frequency = {};

    sentences.forEach(sentence => {
      words(sentence).forEach(word => {
        frequency[word] = (frequency[word] || 0) + 1;
      });
    });

    const ranked = sentences.map((sentence, index) => {
      const tokens = words(sentence);

      const score = tokens.reduce(
        (total, word) => total + (frequency[word] || 0),
        0
      ) / Math.sqrt(Math.max(tokens.length, 1));

      return { index, sentence: sentence.trim(), score };
    });

    return ranked
      .sort((a, b) => b.score - a.score)
      .slice(0, maxSentences)
      .sort((a, b) => a.index - b.index)
      .map(item => item.sentence)
      .join(" ")
      .slice(0, 700);
  }

  function summarizeMatches(items) {
    return items.slice(0, 20).map(note => ({
      id: note.id,
      title: note.title || "Note chưa có tên",
      date: note.date || "",
      reminderAt: note.reminderAt || "",
      excerpt: String(note.body || "")
        .replace(/\s+/g, " ")
        .slice(0, 180),
      pinned: Boolean(note.pinned)
    }));
  }

  function resolveOne(query, noteId = "") {
    if (noteId) {
      const byId = notes.find(note => note.id === noteId);

      return byId
        ? { ok: true, note: byId }
        : {
            ok: false,
            message: "Ghi chú đã chọn không còn tồn tại."
          };
    }

    const matches = findMatches(query);

    if (!matches.length) {
      return {
        ok: false,
        message: "Không tìm thấy ghi chú phù hợp."
      };
    }

    if (matches.length > 1) {
      return {
        ok: false,
        ambiguous: true,
        message: "Có nhiều ghi chú phù hợp. Anh chọn đúng ghi chú trong danh sách nhé.",
        choices: summarizeMatches(matches)
      };
    }

    return {
      ok: true,
      note: matches[0]
    };
  }

  async function search(query) {
    await ensureReady();

    const keyword = String(query || "").trim();

    if (!keyword) {
      return {
        ok: false,
        message: "Anh vui lòng cung cấp từ khóa tìm kiếm."
      };
    }

    const matches = findMatches(keyword);

    // Kết quả tìm kiếm chưa phải là một ghi chú được chọn cụ thể.
    activeNoteContextId = null;
    elements.search.value = keyword;

    expandedNoteIds = new Set(
      matches.slice(0, 20).map(note => note.id)
    );

    renderNoteList(elements);

    return {
      ok: true,
      count: matches.length,
      results: summarizeMatches(matches),
      message: matches.length
        ? `Tìm thấy ${matches.length} ghi chú phù hợp.`
        : "Không tìm thấy ghi chú phù hợp."
    };
  }

  async function read(query, noteId = "") {
    await ensureReady();

    const result = resolveOne(query, noteId);

    if (!result.ok) return result;

    const note = result.note;

    activeNoteContextId = note.id;
    expandedNoteIds.add(note.id);
    renderNoteList(elements);

    return {
      ok: true,
      note: {
        id: note.id,
        title: note.title,
        date: note.date,
        body: note.body,
        summary: summarizeText(note.body),
        reminderAt: note.reminderAt,
        pinned: Boolean(note.pinned),
        attachments: Object.values(note.attachments || {})
          .map(item => ({
            name: item.name || "Tệp đính kèm",
            category: item.category || "file",
            size: item.size || 0
          }))
      }
    };
  }

  async function create(args = {}) {
    await ensureReady();

    const body = String(args.body || "").trim();
    const firstLine = body.split(/\r?\n/).map(line => line.trim()).find(Boolean) || "";
    const title = String(args.title || "").trim() ||
      firstLine.replace(/^(?:[-*•]\s*|\d+[.)\-:]\s*)/, "").replace(/[.!?]+$/, "").slice(0, 60) ||
      `Ghi chú ngày ${formatDate(localDateValue())}`;

    openNoteModal(elements);

    elements.title.value = title;
    elements.body.value = body;
    elements.date.value = localDateValue();
    elements.reminder.value = String(args.reminderAt || "");

    const saved = await saveNoteFromForm(elements);
    if (saved === true) activeNoteContextId = noteLastSavedId;

    return {
      ok: saved === true,
      message: saved
        ? `Đã tạo ghi chú "${title}".`
        : "Chưa lưu được ghi chú. Anh kiểm tra lại nội dung nhé.",
      noteContext: saved === true ? {
        id: noteLastSavedId,
        title,
        date: elements.date.value || localDateValue(),
        body,
        reminderAt: String(args.reminderAt || "")
      } : null
    };
  }

  async function updateNote(args = {}) {
    await ensureReady();

    const result = resolveOne(args.query, args.noteId);

    if (!result.ok) return result;

    const note = result.note;

    openNoteModal(elements, note);

    if (
      Object.prototype.hasOwnProperty.call(args, "title")
    ) {
      const title = String(args.title || "").trim();

      if (!title) {
        return {
          ok: false,
          message: "Tiêu đề không được để trống."
        };
      }

      elements.title.value = title;
    }

    if (
      Object.prototype.hasOwnProperty.call(args, "body")
    ) {
      elements.body.value = String(args.body || "");
    }

    if (typeof args.appendBody === "string" && args.appendBody.trim()) {
      const currentBody = String(elements.body.value || "").trimEnd();
      const addition = args.appendBody.trim();
      elements.body.value = currentBody ? `${currentBody}\n${addition}` : addition;
    }

    if (
      Object.prototype.hasOwnProperty.call(args, "reminderAt")
    ) {
      elements.reminder.value = String(args.reminderAt || "");
    }

    const savedTitle = elements.title.value;
    const savedDate = elements.date.value || localDateValue();
    const savedBody = elements.body.value;
    const savedReminder = elements.reminder.value || "";
    const saved = await saveNoteFromForm(elements);
    if (saved === true) activeNoteContextId = noteLastSavedId || note.id;

    return {
      ok: saved === true,
      message: saved
        ? `Đã cập nhật ghi chú "${savedTitle}".`
        : "Chưa cập nhật được ghi chú.",
      noteContext: saved === true ? {
        id: noteLastSavedId || note.id,
        title: savedTitle,
        date: savedDate,
        body: savedBody,
        reminderAt: savedReminder
      } : null
    };
  }

  async function setReminder(args = {}) {
    await ensureReady();
	if (
  !Object.prototype.hasOwnProperty.call(args, "reminderAt")
) {
  return {
    ok: false,
    message: "Chưa xác định thời gian nhắc nhở. Anh vui lòng cung cấp thời gian cụ thể."
  };
}

    const result = resolveOne(args.query, args.noteId);

    if (!result.ok) return result;

    const reminderAt = String(args.reminderAt || "");

    if (
      reminderAt &&
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(reminderAt)
    ) {
      return {
        ok: false,
        message: "Thời gian nhắc nhở chưa đúng định dạng ngày giờ."
      };
    }

    const note = result.note;

    openNoteModal(elements, note);
    elements.reminder.value = reminderAt;

    const saved = await saveNoteFromForm(elements);

    return {
      ok: saved === true,
      message: saved
        ? reminderAt
          ? `Đã cập nhật nhắc nhở cho ghi chú "${note.title}".`
          : `Đã bỏ nhắc nhở của ghi chú "${note.title}".`
        : "Không thể cập nhật nhắc nhở."
    };
  }

  async function previewDeleteTargets(args = {}) {
    await ensureReady();

    const query = String(args.query || args.itemQuery || "").trim();
    const itemQuery = String(args.itemQuery || query)
      .replace(/^\d+\s*[.)\-:]\s*/, "")
      .trim();
    const forceItem = args.targetType === "item" || args.action === "note_remove_item";
    const noteQuery = String(args.noteQuery || (
      forceItem && args.itemQuery && query !== args.itemQuery ? query : ""
    )).trim();

    if (!query && !itemQuery && !args.noteId) {
      return { ok: false, message: "Anh cho em vài chữ trong tiêu đề hoặc nội dung cần xóa nhé." };
    }

    let candidateNotes = [];
    if (args.noteId) {
      const note = notes.find(item => item.id === args.noteId);
      if (note) candidateNotes = [note];
    } else if (noteQuery) {
      const resolved = resolveOne(noteQuery);
      if (!resolved.ok) {
        if (resolved.ambiguous) {
          return {
            ok: true,
            ambiguous: true,
            message: resolved.message,
            choices: (resolved.choices || []).map(choice => ({
              ...choice,
              kind: "note",
              action: forceItem ? "note_remove_item" : "note_delete"
            }))
          };
        }
        return resolved;
      }
      candidateNotes = [resolved.note];
    } else {
      candidateNotes = notes.slice();
    }

    const noteCandidates = [];
    const itemCandidates = [];

    for (const note of candidateNotes) {
      const titleScore = noteMatchScore(query, note.title);
      if (!forceItem && (args.noteId ? note.id === args.noteId : titleScore >= 0.45)) {
        noteCandidates.push({
          kind: "note",
          action: "note_delete",
          id: note.id,
          title: note.title || "Ghi chú chưa có tên",
          date: note.date || "",
          excerpt: String(note.body || "").replace(/\s+/g, " ").slice(0, 160),
          score: titleScore
        });
      }

      const lines = splitNoteBodyItems(note.body);
      lines.forEach((line, index) => {
        const itemText = line.replace(/^\d+\s*[.)\-:]\s*/, "").replace(/^[-*•]\s*/, "").trim();
        const score = noteMatchScore(itemQuery, itemText);
        if (itemText && score >= 0.45) {
          itemCandidates.push({
            kind: "item",
            action: "note_remove_item",
            id: note.id,
            title: note.title || "Ghi chú chưa có tên",
            date: note.date || "",
            excerpt: itemText,
            itemIndex: index,
            itemText,
            score
          });
        }
      });
    }

    // Tìm cả tiêu đề và đầu việc; nếu nhiều kết quả gần mức phù hợp, để người dùng chọn.
    let candidates = forceItem ? itemCandidates : [...noteCandidates, ...itemCandidates];
    candidates.sort((a, b) => b.score - a.score);
    candidates = candidates.filter(candidate => candidate.score >= (candidates[0]?.score || 0) - 0.12).slice(0, 10);

    if (!candidates.length) {
      return { ok: false, message: "Không tìm thấy ghi chú hoặc đầu việc phù hợp. Chưa có dữ liệu nào bị xóa." };
    }

    return {
      ok: true,
      ambiguous: candidates.length > 1,
      message: candidates.length > 1
        ? "Có nhiều mục gần giống. Anh chọn đúng mục cần xóa nhé."
        : "Đã xác định được mục cần xóa.",
      choices: candidates,
      target: candidates.length === 1 ? candidates[0] : null
    };
  }

  async function removeNoteItem(args = {}) {
    await ensureReady();

    const note = notes.find(item => item.id === args.noteId);
    if (!note) {
      return { ok: false, message: "Ghi chú cần sửa không còn tồn tại. Chưa có dữ liệu nào bị thay đổi." };
    }

    const lines = splitNoteBodyItems(note.body);
    const index = Number(args.itemIndex);
    if (!Number.isInteger(index) || index < 0 || index >= lines.length) {
      return { ok: false, message: "Đầu việc cần xóa không còn ở vị trí đã chọn. Chưa có dữ liệu nào bị thay đổi." };
    }

    const removedLine = lines[index];
    const removedText = removedLine.replace(/^\d+\s*[.)\-:]\s*/, "").replace(/^[-*•]\s*/, "").trim();
    const remaining = lines.filter((_, lineIndex) => lineIndex !== index);
    const numbered = lines.some(line => /^\d+\s*[.)\-:]/.test(line));
    const nextBody = numbered
      ? remaining.map((line, lineIndex) => {
          const content = line.replace(/^\d+\s*[.)\-:]\s*/, "").trim();
          return `${lineIndex + 1}. ${content}`;
        }).join("\n")
      : remaining.join("\n");

    openNoteModal(elements, note);
    elements.body.value = nextBody;
    const saved = await saveNoteFromForm(elements);
    if (saved === true) activeNoteContextId = note.id;

    return {
      ok: saved === true,
      message: saved
        ? `Đã xóa đầu việc "${removedText}" trong ghi chú "${note.title}".`
        : "Không thể xóa đầu việc. Nội dung ghi chú vẫn được giữ nguyên.",
      noteContext: saved === true ? {
        id: note.id,
        title: note.title || "",
        date: note.date || localDateValue(),
        body: nextBody,
        reminderAt: note.reminderAt || ""
      } : null
    };
  }

  async function deleteNoteByQuery(query, noteId = "") {
    await ensureReady();

    const result = resolveOne(query, noteId);

    if (!result.ok) return result;

    const note = result.note;
    const deleted = await deleteNote(note.id, elements, { skipConfirm: true });

    return {
      ok: deleted === true,
      cancelled: deleted === false,
      message: deleted
        ? `Đã xóa ghi chú "${note.title}".`
        : "Ghi chú chưa bị xóa. Có thể anh đã hủy xác nhận hoặc thao tác gặp lỗi."
    };
  }

  async function execute(action, args = {}) {
    switch (action) {
      case "note_search":
        return search(args.query);

      case "note_read":
        return read(args.query, args.noteId);

      case "note_create":
        return create(args);

      case "note_update":
        return updateNote(args);

      case "note_reminder":
        return setReminder(args);

      case "note_delete":
        return deleteNoteByQuery(args.query, args.noteId);

      case "note_remove_item":
        return removeNoteItem(args);

      default:
        return {
          ok: false,
          message: "Chức năng Note này chưa được hỗ trợ."
        };
    }
  }

  function setActiveContext(noteId) {
    const note = notes.find(item => item.id === noteId);
    if (!note) return null;
    activeNoteContextId = note.id;
    return { noteId: note.id, title: note.title || "" };
  }

  function getContext() {
    const note = notes.find(item => item.id === activeNoteContextId);
    return note ? { noteId: note.id, title: note.title || "" } : null;
  }

  return {
    get ready() {
      return waitForNoteAIReady();
    },
    execute,
    search,
    read,
    previewDeleteTargets,
    setActiveContext,
    getContext
  };
}


function bindEvent(target, eventName, handler) {
  if (!target) return;

  target.addEventListener(eventName, handler);

  cleanupFunctions.push(() =>
    target.removeEventListener(eventName, handler)
  );
}


function startNotesListener(uid, elements) {
  // Hủy listener cũ trước khi đăng ký listener mới.
  if (notesUnsubscribe) {
    notesUnsubscribe();
    notesUnsubscribe = null;
  }

  // Khởi tạo trạng thái Note cho tài khoản hiện tại.
  activeUid = uid;
  notes = [];
  activeNoteContextId = null;
  expandedNoteIds = new Set();

  renderNoteList(elements);

  const notesRef = ref(rtdb, `notes/${uid}`);

  notesUnsubscribe = onValue(
    notesRef,

    // Nhận dữ liệu từ RTDB và giải mã từng Note.
    async (snapshot) => {
      if (activeUid !== uid) return;

      try {
        const data = snapshot.val() || {};

        const decryptedNotes = await Promise.all(
          Object.entries(data).map(async ([id, note]) => {
            // Bỏ qua dữ liệu không hợp lệ.
            if (!note || typeof note !== "object") {
              return null;
            }

            // Giải mã nội dung riêng tư.
            const privateContent = await decryptNoteContent(
              note,
              uid,
              id
            );

            // Khôi phục tên file trong bộ nhớ trình duyệt.
            const attachments = Object.fromEntries(
              Object.entries(note.attachments || {}).map(
                ([attachmentId, item]) => [
                  attachmentId,
                  {
                    ...item,
                    name:
                      privateContent.attachmentNames?.[attachmentId]
                      ?? item.name
                      ?? ""
                  }
                ]
              )
            );

            return {
              ...note,
              id,

              title: privateContent.title || "",
              body: privateContent.body || "",
              reminderAt: privateContent.reminderAt || "",

              attachments,

              date:
                note.date ||
                localDateValue(
                  note.updatedAt ||
                  note.createdAt ||
                  new Date()
                ),

              createdAt:
                note.createdAt ||
                new Date().toISOString(),

              updatedAt:
                note.updatedAt ||
                note.createdAt ||
                new Date().toISOString(),

              pinned: Boolean(note.pinned)
            };
          })
        );

        // Không cập nhật giao diện nếu tài khoản đã thay đổi.
        if (activeUid !== uid) return;

        notes = decryptedNotes.filter(Boolean);
        if (activeNoteContextId && !notes.some(note => note.id === activeNoteContextId)) {
          activeNoteContextId = null;
        }

	// Báo cho AI biết Note đã tải và giải mã thành công
	finishNoteAIReady(uid, true);
	renderNoteList(elements);


      } catch (error) {
        console.error("Lỗi giải mã Note:", error);
	finishNoteAIReady(uid, false);

        if (activeUid === uid) {
          elements.list.innerHTML = `
            <div class="note-empty">
              <span>🔐</span>
              <p>Không thể giải mã ghi chú</p>
              <small>
                Hãy kiểm tra trạng thái mở khóa Vault và Master Key.
              </small>
            </div>
          `;
        }
      }
    },

    // Xử lý lỗi đồng bộ Firebase.
    (error) => {
      console.error("Lỗi đọc dữ liệu Note từ RTDB:", error);
      finishNoteAIReady(uid, false);
      if (activeUid === uid) {
        elements.list.innerHTML = `
          <div class="note-empty">
            <span>⚠️</span>
            <p>Không thể tải ghi chú</p>
            <small>Vui lòng kiểm tra kết nối và quyền truy cập.</small>
          </div>
        `;
      }
    }
  );
}


export function initPage() {
  destroyPage();

  const elements = getElements();

  if (!elements.list || !elements.form || !elements.modal) {
    console.error("Không tìm thấy các thành phần của trang Note.");
    return;
  }

// Khởi tạo trạng thái sẵn sàng cho Note Adapter.
resetNoteAIReady();

// Đăng ký Note Adapter toàn cục.
noteAIAdapterRef = createNoteAIAdapter(elements);
window.smartbookNoteAI = noteAIAdapterRef;

  // Đưa modal ra body để tránh bị cắt bởi vùng chứa trang.
  if (elements.modal.parentElement !== document.body) {
    document.body.appendChild(elements.modal);
    modalMovedToBody = true;
  }

  notes = [];
  activeUid = null;
  activeNoteContextId = null;
  expandedNoteIds = new Set();

  renderNoteList(elements);

  bindEvent(elements.createBtn, "click", () => {
    if (!activeUid) {
      alert("Vui lòng đăng nhập để sử dụng Note.");
      return;
    }

    openNoteModal(elements);
  });

  bindEvent(elements.modalClose, "click", () =>
    closeNoteModal(elements)
  );

  bindEvent(elements.cancelBtn, "click", () =>
    closeNoteModal(elements)
  );

  bindEvent(elements.modal, "click", event => {
    if (event.target.closest("[data-note-modal-close]")) {
      closeNoteModal(elements);
    }
  });

  bindEvent(elements.form, "submit", event => {
    event.preventDefault();
    saveNoteFromForm(elements);
  });

bindEvent(elements.attachments, "change", () => {
  addSelectedNoteFiles(elements);
});

bindEvent(elements.attachmentPreview, "click", event => {
  const button = event.target.closest(
    "[data-note-attachment-remove]"
  );

  if (!button) return;

  removeNoteAttachment(
    elements,
    button.dataset.noteAttachmentRemove,
    button.dataset.attachmentId
  );
});

  bindEvent(elements.search, "input", () => {
    activeNoteContextId = null;
    renderNoteList(elements);
  });
  
  bindEvent(elements.attachments, "change", () => {
  if (!elements.attachmentSelection) return;

  const files = Array.from(elements.attachments.files || []);

  elements.attachmentSelection.textContent = files.length
    ? `chosen ${files.length} new files.`
    : "Can choose more images,clips and files.";
   });

  bindEvent(elements.list, "click", event => {
    const actionButton = event.target.closest("[data-note-action]");

    if (!actionButton) return;

    const noteId = actionButton.dataset.noteId;
    const action = actionButton.dataset.noteAction;

    if (action === "toggle") {
      toggleNoteExpanded(noteId, elements);
    }
    if (action === "pin") {
     toggleNotePinned(noteId, elements);
    }
    if (action === "edit") {
      editNote(noteId, elements);
    }

    if (action === "delete") {
      deleteNote(noteId, elements);
    }
  });

  bindEvent(document, "keydown", event => {
    if (
      event.key === "Escape" &&
      elements.modal.classList.contains("is-open")
    ) {
      closeNoteModal(elements);
    }
  });

  // Theo dõi trạng thái đăng nhập và chuyển tài khoản.
  authUnsubscribe = onAuthStateChanged(auth, user => {
     resetNoteAIReady();
    if (notesUnsubscribe) {
      notesUnsubscribe();
      notesUnsubscribe = null;
    }

    activeUid = null;
    notes = [];
    activeNoteContextId = null;
    expandedNoteIds = new Set();

    closeNoteModal(elements);
    renderNoteList(elements);

    if (!user) {
  finishNoteAIReady(null, false);

  elements.list.innerHTML = `
    <div class="note-empty">
      <span>🔐</span>
      <p>Vui lòng đăng nhập</p>
      <small>Đăng nhập để xem và quản lý ghi chú của bạn.</small>
    </div>
  `;
  return;
}

    startNotesListener(user.uid, elements);
  });
}

export function destroyPage() {
if (
  noteAIAdapterRef &&
  window.smartbookNoteAI === noteAIAdapterRef
) {
  delete window.smartbookNoteAI;
}

noteAIAdapterRef = null;

if (noteAIReadyResolve) {
  noteAIReadyResolve(false);
  noteAIReadyResolve = null;
}

noteAIReadyUid = null;
noteAIReadyFailedUid = null;
  cleanupFunctions.forEach(cleanup => cleanup());
  cleanupFunctions = [];

  if (authUnsubscribe) {
    authUnsubscribe();
    authUnsubscribe = null;
  }

  if (notesUnsubscribe) {
    notesUnsubscribe();
    notesUnsubscribe = null;
  }

  activeUid = null;
  notes = [];
  activeNoteContextId = null;

  const modal = document.getElementById("note-modal");
  const page = document.querySelector(".note-page");

  if (modal && page && modalMovedToBody) {
    page.appendChild(modal);
  }

  modalMovedToBody = false;

  document.body.classList.remove("note-modal-open");

// Thu hồi các URL tạm được tạo sau giải mã media.
for (const objectUrl of noteMediaObjectUrls) {
  URL.revokeObjectURL(objectUrl);
}

noteMediaObjectUrls.clear();
noteAttachmentRegistry.clear();
}
