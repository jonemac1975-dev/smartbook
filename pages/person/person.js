/* =========================================================
   SMARTBOOK - PERSON
   Quản lý hồ sơ cá nhân và giấy tờ định danh.

   Bảo mật:
   - Hồ sơ và metadata giấy tờ được mã hóa AES-256-GCM.
   - Khóa dẫn xuất từ Master Key của Vault bằng HKDF-SHA-256.
   - Ảnh được mã hóa và upload bằng media-api.js.
   - Firestore chỉ lưu privateData đã mã hóa.
   - Khi Vault khóa: xóa dữ liệu giải mã và thu hồi Object URL.
   ========================================================= */

import { auth, db } from "../../js/firebase-config.js";
import { onAuthStateChanged} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js";
import { doc, getDoc, updateDoc, serverTimestamp, deleteField} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-firestore.js";
import { getVaultKey, recordVaultActivity, onVaultLocked, isVaultUnlocked} from "../../scripts/vault-session.js";
import { uploadMedia, downloadMedia, deleteMedia} from "../../js/media-api.js";


/* =========================================================
   1. TRẠNG THÁI
   ========================================================= */

let personInitialized = false;
let authUnsubscribe = null;
let vaultUnsubscribe = null;

let personCurrentUser = null;
let personCurrentAccount = {};

let personPrivateData = {
  profile: {},
  documents: []
};

let personPrivateLoaded = false;
let personLoading = false;

let personSelectedAvatarFile = null;
let personRemoveAvatar = false;

let personSelectedDocumentFiles = [];
let personEditingDocumentId = null;

let personSavingProfile = false;
let personSavingDocument = false;

const personDeletingDocuments = new Set();
const personDeletingImages = new Set();

// Object URL được chia riêng theo mục đích để tránh thu hồi nhầm.
const personAvatarDisplayUrls = new Set();
const personDocumentDisplayUrls = new Set();
const personDocumentPreviewUrls = new Set();

let personAvatarPreviewUrl = null;

const personExpandedDocuments = new Map();

const PERSON_PRIVATE_RECORD_ID = "person-private-v1";
const PERSON_PRIVATE_RECORD_TYPE = "profile-and-documents";
const PERSON_PRIVATE_VERSION = 1;


/* =========================================================
   2. TIỆN ÍCH
   ========================================================= */

function personElement(id) {
  return document.getElementById(id);
}

function personSetText(id, value) {
  const element = personElement(id);
  if (element) element.textContent = value ?? "";
}

function personEscapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;"
  })[char]);
}

function personCreateId() {
  return crypto.randomUUID
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

function personFormatDate(value) {
  if (!value) return "Chưa cập nhật";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return "Not yet updated";
  }

  return date.toLocaleDateString("vi-VN");
}

function personCreateObjectUrl(blob, collection) {
  const url = URL.createObjectURL(blob);
  collection.add(url);
  return url;
}

function personRevokeObjectUrl(url, collection) {
  if (!url || !collection.has(url)) return;

  URL.revokeObjectURL(url);
  collection.delete(url);
}

function personRevokeCollection(collection) {
  for (const url of collection) {
    URL.revokeObjectURL(url);
  }

  collection.clear();
}

// Thu hồi tất cả URL khi Vault khóa hoặc rời trang.
function personRevokeAllObjectUrls() {
  personRevokeCollection(personAvatarDisplayUrls);
  personRevokeCollection(personDocumentDisplayUrls);
  personRevokeCollection(personDocumentPreviewUrls);

  if (personAvatarPreviewUrl) {
    URL.revokeObjectURL(personAvatarPreviewUrl);
    personAvatarPreviewUrl = null;
  }
}

// Chỉ thu hồi URL ảnh giấy tờ, không ảnh hưởng avatar.
function personRevokeDocumentDisplayUrls() {
  personRevokeCollection(personDocumentDisplayUrls);
}

function personRequireVault() {
  recordVaultActivity();

  const key = getVaultKey();

  if (
    !key ||
    key.algorithm?.name !== "HKDF" ||
    key.extractable !== false ||
    !key.usages.includes("deriveKey")
  ) {
    throw new Error("PERSON_VAULT_KEY_INVALID");
  }

  return key;
}

function personShowOperationStatus(message, type = "info") {
  let status = personElement("person-operation-status");

  if (!status) {
    status = document.createElement("div");
    status.id = "person-operation-status";
    status.className = "person-operation-status";

    const list = personElement("person-documents-list");

    if (list?.parentNode) {
      list.parentNode.insertBefore(status, list);
    }
  }

  if (!status) return;

  status.textContent = message;
  status.dataset.type = type;
  status.hidden = !message;
}

function personSetEditMessage(message) {
  personSetText("person-edit-message", message);
}

function personSetDocumentMessage(message) {
  const element = personElement("person-document-message");

  if (!element) return;

  element.textContent = message || "";
  element.hidden = !message;
}

function personGetCurrentUid() {
  return personCurrentUser?.uid || null;
}

function personIsCurrentSession(uid) {
  return Boolean(
    uid &&
    personGetCurrentUid() === uid &&
    isVaultUnlocked()
  );
}

function personGetDeleteMediaPayload(media, category) {
  return {
    category,
    page: "person",
    publicId: media?.publicId,
    secureUrl: media?.secureUrl || media?.url,
    encrypted: media?.encrypted === true
  };
}

// Khóa nút và thay nội dung trong thời gian xử lý.
function personSetButtonBusy(button, busy, busyText, normalText) {
  if (!button) return;

  if (busy) {
    button.disabled = true;
    button.dataset.normalText = normalText || button.textContent.trim();
    button.textContent = busyText;
    button.setAttribute("aria-busy", "true");
  } else {
    button.disabled = false;
    button.textContent = normalText || button.dataset.normalText || "Save";
    button.removeAttribute("aria-busy");
  }
}

/* =========================================================
   3. MÃ HÓA DỮ LIỆU RIÊNG TƯ PERSON
   ========================================================= */

// Dẫn xuất khóa AES riêng cho dữ liệu Person.
async function personDeriveKey(masterKey, salt, uid) {
  const info = new TextEncoder().encode(
    `SMARTBOOK|PERSON|1|${uid}|${PERSON_PRIVATE_RECORD_ID}|${PERSON_PRIVATE_RECORD_TYPE}`
  );

  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info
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

// AAD ràng buộc ciphertext với tài khoản và trang Person.
function personCreateAAD(uid) {
  return new TextEncoder().encode(JSON.stringify({
    app: "SMARTBOOK",
    page: "person",
    uid,
    recordId: PERSON_PRIVATE_RECORD_ID,
    recordType: PERSON_PRIVATE_RECORD_TYPE,
    version: PERSON_PRIVATE_VERSION
  }));
}

function personBytesToBase64(bytes) {
  let binary = "";

  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(
      ...bytes.subarray(i, Math.min(i + 0x8000, bytes.length))
    );
  }

  return btoa(binary);
}

function personBase64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

// Mã hóa toàn bộ hồ sơ và danh sách giấy tờ thành một gói.
async function personEncryptPrivateData(data, uid) {
  const masterKey = personRequireVault();

  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const aesKey = await personDeriveKey(masterKey, salt, uid);

  const plaintext = new TextEncoder().encode(
    JSON.stringify(data)
  );

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: personCreateAAD(uid),
      tagLength: 128
    },
    aesKey,
    plaintext
  );

  getVaultKey();

  return {
    encrypted: true,
    version: PERSON_PRIVATE_VERSION,
    algorithm: "AES-256-GCM",
    keyDerivation: "HKDF-SHA-256",
    salt: personBytesToBase64(salt),
    iv: personBytesToBase64(iv),
    ciphertext: personBytesToBase64(
      new Uint8Array(ciphertext)
    )
  };
}

// Giải mã gói dữ liệu Person.
async function personDecryptPrivateData(envelope, uid) {
  if (
    !envelope ||
    envelope.encrypted !== true ||
    envelope.version !== PERSON_PRIVATE_VERSION ||
    envelope.algorithm !== "AES-256-GCM" ||
    envelope.keyDerivation !== "HKDF-SHA-256" ||
    !envelope.salt ||
    !envelope.iv ||
    !envelope.ciphertext
  ) {
    throw new Error("PERSON_PRIVATE_DATA_INVALID");
  }

  const masterKey = personRequireVault();

  const salt = personBase64ToBytes(envelope.salt);
  const iv = personBase64ToBytes(envelope.iv);
  const ciphertext = personBase64ToBytes(envelope.ciphertext);

  if (salt.length !== 32 || iv.length !== 12) {
    throw new Error("PERSON_ENCRYPTION_PARAMETERS_INVALID");
  }

  const aesKey = await personDeriveKey(masterKey, salt, uid);

  let plaintext;

  try {
    plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: personCreateAAD(uid),
        tagLength: 128
      },
      aesKey,
      ciphertext
    );
  } catch {
    throw new Error("PERSON_DECRYPT_FAILED");
  }

  getVaultKey();
  recordVaultActivity();

  return JSON.parse(
    new TextDecoder().decode(plaintext)
  );
}


/* =========================================================
   4. TRẠNG THÁI TÀI KHOẢN
   ========================================================= */

function personRenderStatus(account = {}) {
  const status = account.status || "pending";

  const statusMap = {
    pending: {
      label: "Awaiting approval",
      message: "Account awaiting administrator approval."
    },
    approved: {
      label: "Approved",
      message: "The account has been activated."
    },
    rejected: {
      label: "Not approved",
      message: "Account has not been approved by an administrator."
    },
    suspended: {
      label: "Currently locked",
      message: "The account is currently temporarily locked.."
    }
  };

  const item = statusMap[status] || statusMap.pending;

  personSetText("person-account-status", item.label);
  personSetText("person-account-message", item.message);
  personSetText(
    "person-account-email",
    account.email || "Undetermined"
  );
  personSetText("person-account-role", account.role || "member");

  const statusElement = personElement("person-account-status");

  if (statusElement) {
    statusElement.className = `person-access-status ${status}`;
  }
}


/* =========================================================
   5. HIỂN THỊ HỒ SƠ
   ========================================================= */

function personRenderAvatar(url) {
  const avatar = personElement("person-profile-avatar");
  if (!avatar) return;

  avatar.replaceChildren();

  if (url) {
    const image = document.createElement("img");

    image.src = url;
    image.alt = "Avatar";
    image.className = "person-avatar-image";

    avatar.appendChild(image);
    avatar.classList.remove("is-empty");
  } else {
    const placeholder = document.createElement("span");

    placeholder.textContent = "👤";
    placeholder.className = "person-avatar-placeholder";

    avatar.appendChild(placeholder);
    avatar.classList.add("is-empty");
  }
}

function personRenderProfile(profile = {}) {
  personSetText(
    "person-profile-name",
    profile.name || "Not yet updated"
  );

  personSetText(
    "person-profile-subtitle",
    profile.phone || "Not yet updated phone No"
  );

  personSetText(
    "person-profile-gender",
    profile.gender || "Not yet updated"
  );

  personSetText(
    "person-profile-birth-date",
    personFormatDate(profile.birthDate)
  );

  personSetText(
    "person-profile-blood-group",
    profile.bloodGroup || "Not yet updated"
  );

  personSetText(
    "person-profile-address",
    profile.address || "Not yet updated"
  );

  // Hiển thị liên kết VNeID dưới dạng đường dẫn có thể truy cập.

  // Hiển thị liên kết VNeID nếu đang ở trang Person.
  const vnidElement = document.getElementById("person-profile-vnid");
  const vnidValue = personPrivateData.profile?.vnid?.trim();

  // Map không có phần tử giao diện hồ sơ Person.
  // Vì vậy chỉ cập nhật khi phần tử thực sự tồn tại.
  if (vnidElement) {
    vnidElement.replaceChildren();

    if (vnidValue) {
      const link = document.createElement("a");
      link.href = "https://vneid.gov.vn/";
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = vnidValue;
      link.title = "Open the Public Service Portal VNeID";
      vnidElement.appendChild(link);
    } else {
      vnidElement.textContent = "Not yet updated";
    }
  }

  personSetText("person-profile-id-number", "");
  personSetText("person-profile-issue-date", "");
  personSetText("person-profile-issue-place", "");
}

function personRenderLockedProfile() {
  personPrivateLoaded = false;

  personPrivateData = {
    profile: {},
    documents: []
  };

  personRevokeAllObjectUrls();

  personRenderAvatar(null);
  personRenderProfile({});
  personRenderDocuments();

  personSetEditMessage(
    "Unlock the Vault to view or edit your personal profile."
  );
}

function personResetProfile() {
  personRenderLockedProfile();
}


/* =========================================================
   6. ĐỌC VÀ GIẢI MÃ HỒ SƠ
   ========================================================= */

async function personLoadPrivateData() {
  if (!personCurrentUser || personLoading) return false;

  if (!isVaultUnlocked()) {
    personRenderLockedProfile();
    return false;
  }

  const uid = personCurrentUser.uid;

  personLoading = true;

  try {
    const userRef = doc(db, "users", uid);
    const snapshot = await getDoc(userRef);

    if (!personIsCurrentSession(uid)) return false;

    if (!snapshot.exists()) {
      throw new Error("PERSON_ACCOUNT_NOT_FOUND");
    }

    const accountData = snapshot.data();

    if (!accountData.privateData) {
      personPrivateData = {
        profile: {},
        documents: []
      };

      personPrivateLoaded = true;

      personRenderProfile({});
      personRenderAvatar(null);
      await personRenderDocuments();

      personSetEditMessage(
        "The private profile has not been initialized yet. Please update your profile to begin saving data using Vault encryption."
      );

      return true;
    }

    const decrypted = await personDecryptPrivateData(
      accountData.privateData,
      uid
    );

    if (!personIsCurrentSession(uid)) return false;

    personPrivateData = {
      profile: decrypted.profile || {},
      documents: Array.isArray(decrypted.documents)
        ? decrypted.documents
        : []
    };

    personPrivateLoaded = true;

    personRenderProfile(personPrivateData.profile);

    await personLoadAvatar();
    await personRenderDocuments();

    return true;

  } catch (error) {
    console.error("[Person] Unable to load profile:", error);

    personPrivateLoaded = false;

    personSetEditMessage(
      error.message === "PERSON_DECRYPT_FAILED"
        ? "Unable to decrypt the file. Please check that the Vault is unlocked with the correct key."
        : "Unable to load private data."
    );

    return false;

  } finally {
    personLoading = false;
  }
}

// Tải ảnh đại diện đã mã hóa và hiển thị.
async function personLoadAvatar() {
  const avatar = personPrivateData.profile?.avatar;

  // Thu hồi URL avatar hiển thị cũ trước khi thay thế.
  personRevokeCollection(personAvatarDisplayUrls);

  if (!avatar) {
    personRenderAvatar(null);
    return;
  }

  const uid = personGetCurrentUid();

  try {
    const blob = await downloadMedia(avatar);

    if (!personIsCurrentSession(uid)) return;

    const url = personCreateObjectUrl(
      blob,
      personAvatarDisplayUrls
    );

    personRenderAvatar(url);

  } catch (error) {
    console.error("[Person] Lỗi tải avatar:", error);
    personRenderAvatar(null);
  }
}



/* =========================================================
   CUNG CẤP AVATAR CHO SMARTBOOK MAP
   Tự tải hồ sơ nếu Vault đã mở nhưng dữ liệu chưa tải.
   Chỉ cung cấp avatar đã giải mã và tên hiển thị.
   ========================================================= */

export async function personGetMapShareProfile() {
  const user = auth.currentUser;

  if (!user) {
    throw new Error("PERSON_SESSION_INVALID");
  }

  // Kiểm tra Vault trước khi đọc dữ liệu riêng tư.
  if (!isVaultUnlocked()) {
    throw new Error("PERSON_VAULT_LOCKED");
  }

  // Đồng bộ người dùng hiện tại nếu Person chưa được khởi tạo.
  if (
    !personCurrentUser ||
    personCurrentUser.uid !== user.uid
  ) {
    personCurrentUser = user;
  }

  // Nếu hồ sơ chưa tải, chủ động tải và giải mã.
  if (!personPrivateLoaded) {
    const loaded = await personLoadPrivateData();

    if (!loaded || !personPrivateLoaded) {
      throw new Error("PERSON_PRIVATE_DATA_NOT_LOADED");
    }
  }

  // Kiểm tra lại phiên đăng nhập và trạng thái Vault.
  if (
    !isVaultUnlocked() ||
    !personIsCurrentSession(user.uid)
  ) {
    throw new Error("PERSON_SESSION_CHANGED");
  }

  const avatar = personPrivateData.profile?.avatar;

  const displayName =
    personPrivateData.profile?.name?.trim() ||
    "Member Smartbook";

  if (!avatar) {
    throw new Error("PERSON_AVATAR_NOT_FOUND");
  }

  // Tải và giải mã avatar bằng cơ chế hiện có.
  const blob = await downloadMedia(avatar);

  // Kiểm tra lại sau khi tải ảnh.
  if (
    !isVaultUnlocked() ||
    !personIsCurrentSession(user.uid)
  ) {
    throw new Error("PERSON_SESSION_CHANGED");
  }

  return {
    blob,
    displayName
  };
}



/* =========================================================
   7. TẢI HỒ SƠ TÀI KHOẢN
   ========================================================= */

async function personLoadProfile(user) {
  personCurrentUser = user;

  if (!user) {
    personCurrentAccount = {};
    personResetProfile();
    personRenderStatus({});
    return;
  }

  const uid = user.uid;

  try {
    const snapshot = await getDoc(
      doc(db, "users", uid)
    );

    if (personGetCurrentUid() !== uid) return;

    const data = snapshot.exists()
      ? snapshot.data()
      : {};

    const account = data.account || {};

    personCurrentAccount = {
      email: data.email || user.email || "",
      role: account.role || data.role || "member",
      status: account.status || data.status || "pending"
    };

    personRenderStatus(personCurrentAccount);

    if (isVaultUnlocked()) {
      await personLoadPrivateData();
    } else {
      personRenderLockedProfile();
    }

  } catch (error) {
    console.error("[Person] Error Account:", error);

    personSetText(
      "person-account-message",
      "Unable to load account information."
    );
  }
}


/* =========================================================
   8. FORM HỒ SƠ
   ========================================================= */

// Hiển thị ảnh đại diện hiện tại trong form chỉnh sửa.
async function personLoadEditAvatarPreview() {
  const preview = personElement("person-edit-avatar-preview");
  const placeholder = personElement("person-edit-avatar-placeholder");

  if (!preview || !placeholder) return;

  const avatar = personPrivateData.profile?.avatar;

  if (!avatar) {
    preview.removeAttribute("src");
    preview.hidden = true;
    placeholder.hidden = false;
    return;
  }

  const uid = personGetCurrentUid();

  try {
    const blob = await downloadMedia(avatar);

    if (
      !personIsCurrentSession(uid) ||
      personElement("person-edit-form")?.hidden
    ) {
      return;
    }

    if (personAvatarPreviewUrl) {
      personRevokeObjectUrl(
        personAvatarPreviewUrl,
        personAvatarDisplayUrls
      );

      personRevokeObjectUrl(
        personAvatarPreviewUrl,
        personDocumentDisplayUrls
      );

      personRevokeObjectUrl(
        personAvatarPreviewUrl,
        personDocumentPreviewUrls
      );

      URL.revokeObjectURL(personAvatarPreviewUrl);
      personAvatarPreviewUrl = null;
    }

    personAvatarPreviewUrl = URL.createObjectURL(blob);

    preview.src = personAvatarPreviewUrl;
    preview.hidden = false;
    placeholder.hidden = true;

  } catch (error) {
    console.error("[Person] Unable to load preview image:", error);

    preview.removeAttribute("src");
    preview.hidden = true;
    placeholder.hidden = false;
  }
}

async function personOpenEditForm() {
  if (!personPrivateLoaded || !isVaultUnlocked()) {
    personSetEditMessage(
      "Unlock the Vault before editing the profile."
    );
    return;
  }

  const form = personElement("person-edit-form");
  if (!form) return;

  const profile = personPrivateData.profile || {};

  form.hidden = false;

// Cuộn đến form và đưa con trỏ vào ô họ tên.
requestAnimationFrame(() => {
  const form = document.getElementById("person-edit-form");

  form.scrollIntoView({
    behavior: "smooth",
    block: "start"
  });

  document.getElementById("person-edit-name")?.focus({
    preventScroll: true
  });
});

  const fields = {
    "person-edit-name": profile.name,
    "person-edit-phone": profile.phone,
    "person-edit-gender": profile.gender,
    "person-edit-birth-date": profile.birthDate,
    "person-edit-blood-group": profile.bloodGroup,
    "person-edit-address": profile.address,
    "person-edit-vnid": profile.vnid
  };

  for (const [id, value] of Object.entries(fields)) {
    const element = personElement(id);

    if (element) {
      element.value = value || "";
    }
  }

  personSelectedAvatarFile = null;
  personRemoveAvatar = false;

  if (personAvatarPreviewUrl) {
    URL.revokeObjectURL(personAvatarPreviewUrl);
    personAvatarPreviewUrl = null;
  }

  const avatarInput = personElement("person-edit-avatar-file");

  if (avatarInput) {
    avatarInput.value = "";
  }

  await personLoadEditAvatarPreview();
}

function personCloseEditForm() {
  const form = personElement("person-edit-form");

  if (form) form.hidden = true;

  personSelectedAvatarFile = null;
  personRemoveAvatar = false;

  if (personAvatarPreviewUrl) {
    URL.revokeObjectURL(personAvatarPreviewUrl);
    personAvatarPreviewUrl = null;
  }

  const input = personElement("person-edit-avatar-file");
  const preview = personElement("person-edit-avatar-preview");
  const placeholder = personElement("person-edit-avatar-placeholder");

  if (input) input.value = "";

  if (preview) {
    preview.removeAttribute("src");
    preview.hidden = true;
  }

  if (placeholder) placeholder.hidden = false;
}

// Hiển thị preview khi người dùng chọn ảnh đại diện mới.
function personHandleAvatarSelection(event) {
  const file = event.target.files?.[0];
  if (!file) return;

  const allowedTypes = [
    "image/jpeg",
    "image/png",
    "image/webp"
  ];

  if (!allowedTypes.includes(file.type)) {
    personSetEditMessage("Only JPG, PNG, or WebP images are supported.");
    event.target.value = "";
    return;
  }

  if (personAvatarPreviewUrl) {
    URL.revokeObjectURL(personAvatarPreviewUrl);
    personAvatarPreviewUrl = null;
  }

  personSelectedAvatarFile = file;
  personRemoveAvatar = false;

  const preview = personElement("person-edit-avatar-preview");
  const placeholder = personElement("person-edit-avatar-placeholder");

  personAvatarPreviewUrl = URL.createObjectURL(file);

  if (preview) {
    preview.src = personAvatarPreviewUrl;
    preview.hidden = false;
  }

  if (placeholder) placeholder.hidden = true;

  personSetEditMessage(
    "Profile picture selected. Tap Save to update."
  );
}

// Đánh dấu gỡ ảnh đại diện hiện tại khi lưu.
function personHandleRemoveAvatar() {
  personSelectedAvatarFile = null;
  personRemoveAvatar = true;

  if (personAvatarPreviewUrl) {
    URL.revokeObjectURL(personAvatarPreviewUrl);
    personAvatarPreviewUrl = null;
  }

  const input = personElement("person-edit-avatar-file");
  const preview = personElement("person-edit-avatar-preview");
  const placeholder = personElement("person-edit-avatar-placeholder");

  if (input) input.value = "";

  if (preview) {
    preview.removeAttribute("src");
    preview.hidden = true;
  }

  if (placeholder) placeholder.hidden = false;

  personSetEditMessage(
    "The profile picture will be removed when saving the profile."
  );
}


/* =========================================================
   9. LƯU HỒ SƠ ĐÃ MÃ HÓA
   ========================================================= */

async function personSaveProfile(event) {
  event?.preventDefault();

  if (!personCurrentUser || personSavingProfile) return;

  if (!isVaultUnlocked()) {
    personSetEditMessage("The vault is locked. Please unlock it before saving.");
    return;
  }

  personSavingProfile = true;

const saveButton = document.getElementById("person-save-edit-btn");
personSetButtonBusy(
  saveButton,
  true,
  "Updating...",
  "Save information"
);

  personShowOperationStatus("Saving file...", "loading");

  let newlyUploadedAvatar = null;
  let oldAvatarToDelete = null;
  let committed = false;

  try {
    if (!personPrivateLoaded) {
      const loaded = await personLoadPrivateData();

      if (!loaded) {
        throw new Error("PERSON_PRIVATE_DATA_NOT_LOADED");
      }
    }

    const uid = personGetCurrentUid();

    const profile = {
      ...personPrivateData.profile,

      name: personElement("person-edit-name")?.value.trim() || "",
      phone: personElement("person-edit-phone")?.value.trim() || "",
      gender: personElement("person-edit-gender")?.value || "",
      birthDate: personElement("person-edit-birth-date")?.value || "",
      bloodGroup: personElement("person-edit-blood-group")?.value || "",
      address: personElement("person-edit-address")?.value.trim() || "",
      vnid: personElement("person-edit-vnid")?.value.trim() || ""
    };

    const oldAvatar = personPrivateData.profile?.avatar || null;

    if (personSelectedAvatarFile) {
      newlyUploadedAvatar = await uploadMedia(
        personSelectedAvatarFile,
        {
          category: "avatar",
          page: "person"
        }
      );

      if (!personIsCurrentSession(uid)) {
        throw new Error("PERSON_VAULT_LOCKED_DURING_SAVE");
      }

      profile.avatar = newlyUploadedAvatar;
      oldAvatarToDelete = oldAvatar;

    } else if (personRemoveAvatar) {
      profile.avatar = null;
      oldAvatarToDelete = oldAvatar;
    }

    const nextPrivateData = {
      profile,
      documents: personPrivateData.documents || []
    };

    const envelope = await personEncryptPrivateData(
      nextPrivateData,
      uid
    );

    if (!personIsCurrentSession(uid)) {
      throw new Error("PERSON_VAULT_LOCKED_DURING_SAVE");
    }

    await updateDoc(
      doc(db, "users", uid),
      {
        privateData: envelope,
        privateUpdatedAt: serverTimestamp(),
        profile: deleteField()
      }
    );

    committed = true;

    personPrivateData = nextPrivateData;
    personPrivateLoaded = true;

    if (!personIsCurrentSession(uid)) {
      personRenderLockedProfile();
      return;
    }

    personRenderProfile(profile);

    await personLoadAvatar();

    personCloseEditForm();

    personSetEditMessage("Profile saved securely.");
    personShowOperationStatus("Profile saved successfully.", "success");

    // Chỉ xóa avatar cũ sau khi Firestore đã lưu thành công.
    if (oldAvatarToDelete?.publicId) {
      try {
        await deleteMedia(
          personGetDeleteMediaPayload(
            oldAvatarToDelete,
            "avatar"
          )
        );
      } catch (error) {
        console.warn("[Person] Cannot delete the old avatar:", error);
      }
    }

  } catch (error) {
    console.error("[Person] Error save the file :", error);

    // Chỉ dọn ảnh vừa upload nếu Firestore chưa commit.
    if (!committed && newlyUploadedAvatar?.publicId) {
      try {
        await deleteMedia(
          personGetDeleteMediaPayload(
            newlyUploadedAvatar,
            "avatar"
          )
        );
      } catch (deleteError) {
        console.warn(
          "[Person] Unable to clear the new avatar:",
          deleteError
        );
      }
    }

    personSetEditMessage(
      error.message === "PERSON_VAULT_LOCKED_DURING_SAVE"
        ? "The vault was locked during the save process. Please unlock it and try again."
        : "Unable to save the profile. Please try again."
    );

    personShowOperationStatus(
      "Failed to save the record.",
      "error"
    );

  } finally {
    if (saveButton) saveButton.disabled = false;
    personSavingProfile = false;
    personSetButtonBusy(
    saveButton,
    false,
    "",
    "Save information"
    );
  }
}


/* =========================================================
   10. LOẠI GIẤY TỜ
   ========================================================= */

const PERSON_DOCUMENT_TYPES = {
  cccd: "Citizen Identity Card",
  passport: "Passport",
  driver_license: "Driving license",
  birth_certificate: "Birth certificate",
  health_insurance: "Health insurance card",
  certificate: "Diplomas / Certificates",
  other: "Other"
};

function personDocumentTypeLabel(type) {
  return PERSON_DOCUMENT_TYPES[type] || "Other";
}


/* =========================================================
   11. HIỂN THỊ DANH SÁCH GIẤY TỜ
   ========================================================= */

// Mỗi nhóm giấy tờ có nút thu gọn, thêm ảnh và xóa từng ảnh.
async function personRenderDocuments() {
  const container = personElement("person-documents-list");
  if (!container) return;

  personRevokeDocumentDisplayUrls();

  if (!personPrivateLoaded || !isVaultUnlocked()) {
    container.innerHTML = `
      <div class="person-empty-state">
        <div class="person-empty-icon">▤</div>
        <h3>Vault is locked</h3>
        <p>Unlock the Vault to view personal documents.</p>
      </div>
    `;
    return;
  }

  const documents = personPrivateData.documents || [];

  if (!documents.length) {
    container.innerHTML = `
      <div class="person-empty-state">
        <div class="person-empty-icon">▤</div>
        <h3>No documents yet</h3>
        <p>Personal documents are stored here in encrypted form.</p>
      </div>
    `;
    return;
  }

  // Dựng giao diện nhóm giấy tờ.
  container.innerHTML = documents.map(docItem => {
    const id = personEscapeHtml(docItem.id);
    const expanded = personExpandedDocuments.get(docItem.id) !== false;
    const imageCount = (docItem.images || []).length;

    return `
      <article
        class="person-document-item"
        data-document-id="${id}"
      >

        <div class="person-document-heading">

          <button
            type="button"
            class="person-document-toggle"
            data-document-toggle="${id}"
            aria-expanded="${expanded}"
            aria-label="${expanded ? "Collapse" : "Expand"} photos of documents"
          >
            <span class="person-document-arrow">
              ${expanded ? "▼" : "▶"}
            </span>
          </button>

          <div class="person-document-title">
            <h3>${personEscapeHtml(personDocumentTypeLabel(docItem.type))}</h3>
            <p>${imageCount} Images</p>
          </div>

          <button
            type="button"
            class="person-document-add-btn"
            data-document-add="${id}"
            aria-label="Add images ${personEscapeHtml(personDocumentTypeLabel(docItem.type))}"
            title="Add images"
          >
            +
          </button>

        </div>

        <div
          class="person-document-images"
          data-document-images="${id}"
          ${expanded ? "" : "hidden"}
        >
          <p class="person-image-loading">Loading image...</p>
        </div>

      </article>
    `;
  }).join("");

  const uid = personGetCurrentUid();

  // Tải và giải mã ảnh của từng nhóm.
  for (const docItem of documents) {
    if (!personIsCurrentSession(uid)) return;

    const imageContainer = container.querySelector(
      `[data-document-images="${CSS.escape(docItem.id)}"]`
    );

    if (!imageContainer) continue;

    imageContainer.replaceChildren();

    const images = docItem.images || [];

    if (!images.length) {
      imageContainer.textContent = "Not yet image.";
      continue;
    }

    for (let index = 0; index < images.length; index++) {
      const media = images[index];

      if (!personIsCurrentSession(uid)) return;

      try {
        const blob = await downloadMedia(media);

        if (
          !personIsCurrentSession(uid) ||
          !imageContainer.isConnected
        ) {
          return;
        }

        const url = personCreateObjectUrl(
          blob,
          personDocumentDisplayUrls
        );

        const card = document.createElement("div");
        card.className = "person-document-image-card";

        const image = document.createElement("img");

        image.src = url;
        image.alt = `Image ${personDocumentTypeLabel(docItem.type)} ${index + 1}`;
        image.loading = "lazy";
        image.className = "person-document-image";

        const removeButton = document.createElement("button");

        removeButton.type = "button";
        removeButton.className = "person-document-image-delete";
        removeButton.textContent = "×";
        removeButton.dataset.imageDelete = docItem.id;
        removeButton.dataset.imageIndex = String(index);
        removeButton.setAttribute(
          "aria-label",
          `Remove image ${index + 1} của ${personDocumentTypeLabel(docItem.type)}`
        );
        removeButton.title = "Remove image";

        card.append(image, removeButton);
        imageContainer.appendChild(card);

      } catch (error) {
        console.error("[Person] Error uploading document images:", error);

        const errorItem = document.createElement("span");

        errorItem.className = "person-image-error";
        errorItem.textContent = "Unable to download the image";

        imageContainer.appendChild(errorItem);
      }
    }
  }
}


/* =========================================================
   12. CHỌN NHIỀU ẢNH GIẤY TỜ
   ========================================================= */

function personHandleDocumentImageSelection(event) {
  const files = Array.from(event.target.files || []);

  const allowedTypes = [
    "image/jpeg",
    "image/png",
    "image/webp"
  ];

  let rejected = false;

  for (const file of files) {
    if (!allowedTypes.includes(file.type)) {
      rejected = true;
      continue;
    }

    personSelectedDocumentFiles.push(file);
  }

  event.target.value = "";

  if (rejected) {
    personSetDocumentMessage(
      "Some files are invalid. Only JPG, PNG, or WebP are supported."
    );
  } else {
    personSetDocumentMessage("");
  }

  personRenderDocumentImagePreview();
}

// Hiển thị ảnh preview dạng thumbnail nhỏ.
function personRenderDocumentImagePreview() {
  const container = personElement(
    "person-document-images-preview"
  );

  if (!container) return;

  personRevokeCollection(personDocumentPreviewUrls);
  container.replaceChildren();

  personSelectedDocumentFiles.forEach((file, index) => {
    const url = personCreateObjectUrl(
      file,
      personDocumentPreviewUrls
    );

    const item = document.createElement("div");
    item.className = "person-document-preview-item";

    const image = document.createElement("img");

    image.src = url;
    image.alt = `Preview image ${index + 1}`;

    const removeButton = document.createElement("button");

    removeButton.type = "button";
    removeButton.className = "person-document-image-remove";
    removeButton.textContent = "×";
    removeButton.setAttribute("aria-label", "Remove this image");

    removeButton.addEventListener("click", () => {
      personSelectedDocumentFiles.splice(index, 1);
      personRenderDocumentImagePreview();
    });

    item.append(image, removeButton);
    container.appendChild(item);
  });
}


/* =========================================================
   13. MỞ / ĐÓNG FORM GIẤY TỜ
   ========================================================= */

function personResetDocumentModal() {
  personSelectedDocumentFiles = [];
  personEditingDocumentId = null;

  const form = personElement("person-document-form");
  const input = personElement("person-document-images");
  const type = personElement("person-document-type");
  const preview = personElement("person-document-images-preview");

  if (form) form.reset();
  if (input) input.value = "";
  if (type) type.disabled = false;

  personRevokeCollection(personDocumentPreviewUrls);

  if (preview) preview.replaceChildren();

  personSetDocumentMessage("");
}

function personOpenDocumentModal(documentId = null) {
  if (!personPrivateLoaded || !isVaultUnlocked()) {
    personSetDocumentMessage("Unlock the Vault first.");
    return;
  }

  personResetDocumentModal();

  personEditingDocumentId = documentId;

  const modal = personElement("person-document-modal");
  const title = personElement("person-document-modal-title");
  const type = personElement("person-document-type");

  const existing = documentId
    ? personPrivateData.documents.find(item => item.id === documentId)
    : null;

  if (documentId && !existing) return;

  if (existing && type) {
    type.value = existing.type;
    type.disabled = true;
  }

  if (title) {
    title.textContent = existing
      ? `Add image - ${personDocumentTypeLabel(existing.type)}`
      : "Add image";
  }

  if (modal) {
    modal.hidden = false;
    modal.classList.add("is-open");
  }
}

function personCloseDocumentModal() {
  const modal = personElement("person-document-modal");

  if (modal) {
    modal.classList.remove("is-open");
    modal.hidden = true;
  }

  personResetDocumentModal();
}


/* =========================================================
   14. LƯU / BỔ SUNG ẢNH GIẤY TỜ
   ========================================================= */

async function personSaveDocument(event) {
  event?.preventDefault();

  if (personSavingDocument) return;

  if (!personCurrentUser || !isVaultUnlocked()) {
    personSetDocumentMessage("Unlock the Vault before saving.");
    return;
  }

  if (!personPrivateLoaded) {
    personSetDocumentMessage("Profile data is not yet ready.");
    return;
  }

  const typeInput = personElement("person-document-type");
  const type = typeInput?.value;

  if (!type || !PERSON_DOCUMENT_TYPES[type]) {
    personSetDocumentMessage("Please select the type of document.");
    return;
  }

  if (!personSelectedDocumentFiles.length) {
    personSetDocumentMessage("Please select at least one image.");
    return;
  }

  personSavingDocument = true;

  const uid = personGetCurrentUid();
  const saveButton = document.getElementById("person-document-save-btn");
personSetButtonBusy(
  saveButton,
  true,
  "Saving...",
  "Saved document"
);
  personSetDocumentMessage("");
  personShowOperationStatus(
    "Encrypting and saving document images...",
    "loading"
  );

  const uploadedMedia = [];
  let committed = false;

  try {
    // Sao chép sâu để không sửa dữ liệu đang hiển thị trước khi commit.
    const documents = structuredClone(
      personPrivateData.documents || []
    );

    let target = personEditingDocumentId
      ? documents.find(item => item.id === personEditingDocumentId)
      : null;

    if (!target) {
      target = {
        id: personCreateId(),
        type,
        images: []
      };

      documents.push(target);
    }

    // Mỗi ảnh được mã hóa và upload riêng.
    for (const file of personSelectedDocumentFiles) {
      if (!personIsCurrentSession(uid)) {
        throw new Error("PERSON_VAULT_LOCKED_DURING_UPLOAD");
      }

      const uploaded = await uploadMedia(file, {
        category: "image",
        page: "person"
      });

      uploadedMedia.push(uploaded);

      if (!personIsCurrentSession(uid)) {
        throw new Error("PERSON_VAULT_LOCKED_DURING_UPLOAD");
      }

      target.images.push(uploaded);
    }

    const nextPrivateData = {
      profile: personPrivateData.profile || {},
      documents
    };

    const envelope = await personEncryptPrivateData(
      nextPrivateData,
      uid
    );

    if (!personIsCurrentSession(uid)) {
      throw new Error("PERSON_VAULT_LOCKED_DURING_SAVE");
    }

    await updateDoc(
      doc(db, "users", uid),
      {
        privateData: envelope,
        privateUpdatedAt: serverTimestamp()
      }
    );

    committed = true;

    personPrivateData = nextPrivateData;
    personPrivateLoaded = true;

    personCloseDocumentModal();

    if (!personIsCurrentSession(uid)) {
      personRenderLockedProfile();
      return;
    }

    await personRenderDocuments();

    personShowOperationStatus(
      "Document image saved successfully.",
      "success"
    );

  } catch (error) {
    console.error("[Person] Document filing error:", error);

    // Chỉ xóa media mới nếu Firestore chưa commit.
    if (!committed) {
      for (const media of uploadedMedia) {
        try {
          await deleteMedia(
            personGetDeleteMediaPayload(media, "image")
          );
        } catch (deleteError) {
          console.warn(
            "[Person] Unable to delete the recently uploaded photo:",
            deleteError
          );
        }
      }
    }

    personSetDocumentMessage(
      error.message === "PERSON_VAULT_LOCKED_DURING_UPLOAD" ||
      error.message === "PERSON_VAULT_LOCKED_DURING_SAVE"
        ? "The vault was locked during the save process. Please unlock it and try again.."
        : "Unable to save documents. Please try again."
    );

    personShowOperationStatus(
      "Failed to save documents.",
      "error"
    );

  } finally {
    if (saveButton) saveButton.disabled = false;
    personSavingDocument = false;
    personSetButtonBusy(
    saveButton,
    false,
    "",
    "save documents"
    );
  }
}


/* =========================================================
   15. XÓA RIÊNG MỘT ẢNH GIẤY TỜ
   ========================================================= */

async function personDeleteDocumentImage(documentId, imageIndex) {
  if (!personPrivateLoaded || !isVaultUnlocked()) return;

  const deleteKey = `${documentId}:${imageIndex}`;

  if (personDeletingImages.has(deleteKey)) return;

  const sourceDocument = personPrivateData.documents.find(
    item => item.id === documentId
  );

  if (!sourceDocument) return;

  const media = sourceDocument.images?.[imageIndex];

  if (!media) return;

  if (!confirm("Are you sure you want to delete this image of the document?")) {
    return;
  }

  personDeletingImages.add(deleteKey);

  personShowOperationStatus(
    "Updating document...",
    "loading"
  );

  const uid = personGetCurrentUid();

  let committed = false;

  try {
    const documents = structuredClone(
      personPrivateData.documents || []
    );

    const target = documents.find(
      item => item.id === documentId
    );

    if (!target || !target.images?.[imageIndex]) return;

    const [removedMedia] = target.images.splice(imageIndex, 1);

    const envelope = await personEncryptPrivateData(
      {
        profile: personPrivateData.profile || {},
        documents
      },
      uid
    );

    if (!personIsCurrentSession(uid)) return;

    await updateDoc(
      doc(db, "users", uid),
      {
        privateData: envelope,
        privateUpdatedAt: serverTimestamp()
      }
    );

    committed = true;

    personPrivateData.documents = documents;

    if (!personIsCurrentSession(uid)) {
      personRenderLockedProfile();
      return;
    }

    await personRenderDocuments();

    // Xóa media Cloudinary sau khi Firestore đã commit.
    try {
      await deleteMedia(
        personGetDeleteMediaPayload(removedMedia, "image")
      );
    } catch (error) {
      console.warn("[Person] Unable to delete media:", error);
    }

    personShowOperationStatus(
      "Document photo deleted.",
      "success"
    );

  } catch (error) {
    console.error("[Person] Error deleting photo:", error);

    personShowOperationStatus(
      committed
        ? "Data has been updated, but the image could not be deleted from the storage repository.."
        : "Unable to delete the photo. Please try again.",
      "error"
    );

  } finally {
    personDeletingImages.delete(deleteKey);
  }
}


/* =========================================================
   16. XÓA TOÀN BỘ MỘT LOẠI GIẤY TỜ
   ========================================================= */

async function personDeleteDocument(documentId) {
  if (!personPrivateLoaded || !isVaultUnlocked()) return;

  if (personDeletingDocuments.has(documentId)) return;

  const target = personPrivateData.documents.find(
    item => item.id === documentId
  );

  if (!target) return;

  if (!confirm(
    `Are you sure you want to delete ${personDocumentTypeLabel(target.type)} and the entire image of this document?`
  )) {
    return;
  }

  personDeletingDocuments.add(documentId);

  const uid = personGetCurrentUid();

  try {
    const nextDocuments = personPrivateData.documents.filter(
      item => item.id !== documentId
    );

    const envelope = await personEncryptPrivateData(
      {
        profile: personPrivateData.profile || {},
        documents: nextDocuments
      },
      uid
    );

    if (!personIsCurrentSession(uid)) return;

    await updateDoc(
      doc(db, "users", uid),
      {
        privateData: envelope,
        privateUpdatedAt: serverTimestamp()
      }
    );

    personPrivateData.documents = nextDocuments;

    if (!personIsCurrentSession(uid)) {
      personRenderLockedProfile();
      return;
    }

    await personRenderDocuments();

    // Xóa media sau khi Firestore đã cập nhật thành công.
    for (const media of target.images || []) {
      try {
        await deleteMedia(
          personGetDeleteMediaPayload(media, "image")
        );
      } catch (error) {
        console.warn("[Person] Không xóa được media:", error);
      }
    }

    personShowOperationStatus(
      "Documents deleted.",
      "success"
    );

  } catch (error) {
    console.error("[Person] Error in deleting documents:", error);

    personShowOperationStatus(
      "Unable to delete documents. Please try again.",
      "error"
    );

  } finally {
    personDeletingDocuments.delete(documentId);
  }
}


/* =========================================================
   17. SỰ KIỆN DANH SÁCH GIẤY TỜ
   ========================================================= */

function personHandleDocumentListClick(event) {
  // Thu gọn hoặc mở rộng ảnh.
  const toggleButton = event.target.closest(
    "[data-document-toggle]"
  );

  if (toggleButton) {
    const documentId = toggleButton.dataset.documentToggle;

    const item = toggleButton.closest(".person-document-item");

    const imageContainer = item?.querySelector(
      `[data-document-images="${CSS.escape(documentId)}"]`
    );

    if (!imageContainer) return;

    const isExpanded =
      toggleButton.getAttribute("aria-expanded") === "true";

    const nextExpanded = !isExpanded;

    toggleButton.setAttribute(
      "aria-expanded",
      String(nextExpanded)
    );

    imageContainer.hidden = !nextExpanded;

    personExpandedDocuments.set(
      documentId,
      nextExpanded
    );

    const arrow = toggleButton.querySelector(
      ".person-document-arrow"
    );

    if (arrow) {
      arrow.textContent = nextExpanded ? "▼" : "▶";
    }

    toggleButton.setAttribute(
      "aria-label",
      nextExpanded
        ? "Thu gọn ảnh giấy tờ"
        : "Mở rộng ảnh giấy tờ"
    );

    return;
  }

  // Nút [+] mở modal bổ sung ảnh đúng loại giấy tờ.
  const addButton = event.target.closest(
    "[data-document-add]"
  );

  if (addButton) {
    personOpenDocumentModal(addButton.dataset.documentAdd);
    return;
  }

  // Nút [×] xóa riêng ảnh được chọn.
  const imageDeleteButton = event.target.closest(
    "[data-image-delete]"
  );

  if (imageDeleteButton) {
    const documentId = imageDeleteButton.dataset.imageDelete;
    const imageIndex = Number(imageDeleteButton.dataset.imageIndex);

    if (Number.isInteger(imageIndex)) {
      personDeleteDocumentImage(documentId, imageIndex);
    }

    return;
  }
}


/* =========================================================
   18. VAULT KHÓA
   ========================================================= */

function personHandleVaultLocked() {
  personPrivateLoaded = false;

  personPrivateData = {
    profile: {},
    documents: []
  };

  personSelectedAvatarFile = null;
  personSelectedDocumentFiles = [];
  personRemoveAvatar = false;

  personExpandedDocuments.clear();

  personRevokeAllObjectUrls();

  personCloseEditForm();
  personCloseDocumentModal();

  personRenderLockedProfile();

  personShowOperationStatus("", "info");

  console.info(
    "[Person] Vault locked - private data cleared."
  );
}


/* =========================================================
   19. KIỂM TRA LẠI KHI VAULT ĐƯỢC MỞ KHÓA
   ========================================================= */

async function personRefreshPrivateData() {
  if (
    !personCurrentUser ||
    !isVaultUnlocked() ||
    personPrivateLoaded ||
    personLoading
  ) {
    return;
  }

  await personLoadPrivateData();
}


/* =========================================================
   20. KHỞI TẠO TRANG
   ========================================================= */

export function initPage() {
  if (personInitialized) return;

  personInitialized = true;

  // Theo dõi trạng thái đăng nhập.
  authUnsubscribe = onAuthStateChanged(auth, async user => {
    personCurrentUser = user;

    if (user) {
      await personLoadProfile(user);
    } else {
      personCurrentAccount = {};
      personRenderStatus({});
      personResetProfile();
    }
  });

  // Theo dõi lúc Vault bị khóa.
  vaultUnsubscribe = onVaultLocked(() => {
    personHandleVaultLocked();
  });

  personElement("person-edit-btn")?.addEventListener(
    "click",
    personOpenEditForm
  );

  personElement("person-cancel-edit-btn")?.addEventListener(
    "click",
    personCloseEditForm
  );

  // Chỉ dùng sự kiện submit của form, không gắn click lần thứ hai.
  personElement("person-edit-form")?.addEventListener(
    "submit",
    personSaveProfile
  );

  personElement("person-edit-avatar-file")?.addEventListener(
    "change",
    personHandleAvatarSelection
  );

  personElement("person-remove-avatar-btn")?.addEventListener(
    "click",
    personHandleRemoveAvatar
  );

  personElement("person-add-document-btn")?.addEventListener(
    "click",
    () => personOpenDocumentModal()
  );

  personElement("person-document-close-btn")?.addEventListener(
    "click",
    personCloseDocumentModal
  );

  personElement("person-document-cancel-btn")?.addEventListener(
    "click",
    personCloseDocumentModal
  );

  personElement("person-document-form")?.addEventListener(
    "submit",
    personSaveDocument
  );

  personElement("person-document-images")?.addEventListener(
    "change",
    personHandleDocumentImageSelection
  );

  personElement("person-documents-list")?.addEventListener(
    "click",
    personHandleDocumentListClick
  );

  // Khi quay lại trang sau khi Vault được mở khóa.
  document.addEventListener(
    "visibilitychange",
    personRefreshPrivateData
  );

  document.addEventListener(
    "click",
    personRefreshPrivateData
  );
}


/* =========================================================
   21. HỦY TRANG
   ========================================================= */

export function destroyPage() {
  if (!personInitialized) return;

  authUnsubscribe?.();
  authUnsubscribe = null;

  vaultUnsubscribe?.();
  vaultUnsubscribe = null;

  document.removeEventListener(
    "visibilitychange",
    personRefreshPrivateData
  );

  document.removeEventListener(
    "click",
    personRefreshPrivateData
  );

  personRevokeAllObjectUrls();

  personCurrentUser = null;
  personCurrentAccount = {};

  personPrivateLoaded = false;
  personLoading = false;

  personSavingProfile = false;
  personSavingDocument = false;

  personPrivateData = {
    profile: {},
    documents: []
  };

  personInitialized = false;
}